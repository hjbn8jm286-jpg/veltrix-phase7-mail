"""Public DNS resolver (dnspython) for production MX / SPF / DKIM / DMARC lookups."""
from __future__ import annotations

from typing import Any

import dns.exception
import dns.rdatatype
import dns.resolver

from .errors import ValidationError
from .security import normalize_domain


class DnsTemporaryError(Exception):
    """Transient DNS failure (timeout, SERVFAIL) — callers should retry."""


class DnsPermanentError(Exception):
    """Permanent DNS failure (NXDOMAIN / no usable MX) — callers should bounce."""


class PublicDnsResolver:
    """Resolve public MX, A/AAAA, and TXT records. Never mutates DNS."""

    def __init__(
        self,
        *,
        timeout: float = 5.0,
        nameservers: list[str] | None = None,
        resolver: dns.resolver.Resolver | None = None,
    ):
        self.timeout = float(timeout)
        if resolver is not None:
            self._resolver = resolver
        else:
            self._resolver = dns.resolver.Resolver(configure=True)
            self._resolver.lifetime = self.timeout
            self._resolver.timeout = min(self.timeout, 3.0)
            if nameservers:
                self._resolver.nameservers = list(nameservers)

    def _resolve(self, qname: str, rdtype: str) -> Any:
        try:
            return self._resolver.resolve(qname, rdtype, lifetime=self.timeout)
        except dns.resolver.NXDOMAIN as exc:
            raise DnsPermanentError(f"NXDOMAIN for {qname} {rdtype}") from exc
        except dns.resolver.NoAnswer:
            return None
        except dns.resolver.NoNameservers as exc:
            raise DnsTemporaryError(f"no nameservers for {qname} {rdtype}") from exc
        except (dns.resolver.LifetimeTimeout, dns.exception.Timeout) as exc:
            raise DnsTemporaryError(f"DNS timeout for {qname} {rdtype}") from exc
        except dns.exception.DNSException as exc:
            raise DnsTemporaryError(f"DNS error for {qname} {rdtype}: {exc}") from exc

    def _addresses(self, host: str) -> list[str]:
        ips: list[str] = []
        for rdtype in ("A", "AAAA"):
            try:
                ans = self._resolve(host, rdtype)
            except DnsPermanentError:
                continue
            if not ans:
                continue
            for rr in ans:
                ips.append(str(rr))
        return ips

    def query_mx(self, domain: str) -> list[dict[str, Any]]:
        try:
            dom = normalize_domain(domain)
        except ValidationError as exc:
            raise DnsPermanentError(f"invalid domain for MX lookup: {domain}") from exc

        try:
            answers = self._resolve(dom, "MX")
        except DnsPermanentError:
            raise
        except DnsTemporaryError:
            raise

        out: list[dict[str, Any]] = []
        if answers:
            ranked = sorted(answers, key=lambda rr: int(rr.preference))
            ttl = int(getattr(answers, "rrset", None).ttl) if getattr(answers, "rrset", None) is not None else 300
            null_mx = False
            for rr in ranked:
                host = str(rr.exchange).rstrip(".").lower()
                pref = int(rr.preference)
                if host in ("", "."):
                    null_mx = True
                    continue
                ips = self._addresses(host)
                if not ips:
                    # Keep the hostname so a relay can still be attempted; mark unresolved.
                    out.append(
                        {
                            "rdata": {
                                "host": host,
                                "ip": "",
                                "port": 25,
                                "tls_mode": "starttls",
                            },
                            "priority": pref,
                            "ttl": ttl,
                        }
                    )
                    continue
                for ip in ips:
                    out.append(
                        {
                            "rdata": {
                                "host": host,
                                "ip": ip,
                                "port": 25,
                                "tls_mode": "starttls",
                            },
                            "priority": pref,
                            "ttl": ttl,
                        }
                    )
            if null_mx and not out:
                raise DnsPermanentError(f"null MX for {dom}")
            if out:
                return out

        # RFC 5321 implicit MX: fall back to A/AAAA of the domain itself.
        ips = self._addresses(dom)
        if not ips:
            raise DnsPermanentError(f"no MX or address record for {dom}")
        return [
            {
                "rdata": {"host": dom, "ip": ip, "port": 25, "tls_mode": "starttls"},
                "priority": 0,
                "ttl": 300,
            }
            for ip in ips
        ]

    def query_txt(self, qname: str) -> list[str]:
        name = str(qname or "").strip().lower().rstrip(".")
        if not name:
            return []
        try:
            answers = self._resolve(name, "TXT")
        except DnsPermanentError:
            return []
        if not answers:
            return []
        out: list[str] = []
        for rr in answers:
            chunks = getattr(rr, "strings", None)
            if chunks:
                out.append(b"".join(chunks).decode("utf-8", errors="replace"))
            else:
                text = str(rr).strip()
                if text.startswith('"') and text.endswith('"'):
                    text = text[1:-1]
                out.append(text.replace('" "', ""))
        return out

    def query_raw(self, qname: str, rtype: str) -> list[dict[str, Any]]:
        rt = str(rtype or "").upper()
        qn = str(qname or "").strip().lower().rstrip(".")
        if rt == "MX":
            try:
                return self.query_mx(qn)
            except DnsPermanentError:
                return []
        if rt == "TXT":
            return [{"rdata": t, "priority": 10, "ttl": 300} for t in self.query_txt(qn)]
        if rt in ("A", "AAAA"):
            try:
                answers = self._resolve(qn, rt)
            except DnsPermanentError:
                return []
            if not answers:
                return []
            ttl = int(getattr(answers, "rrset", None).ttl) if getattr(answers, "rrset", None) is not None else 300
            return [{"rdata": {"ip": str(rr)}, "priority": 10, "ttl": ttl} for rr in answers]
        return []

    def dkim_dnsfunc(self, qname: bytes | str, timeout: int = 5) -> bytes | None:
        name = qname.decode("ascii", errors="ignore") if isinstance(qname, bytes) else str(qname)
        txts = self.query_txt(name)
        for t in txts:
            if "DKIM1" in t or "p=" in t:
                return t.encode("utf-8")
        return txts[0].encode("utf-8") if txts else None

    def spf_dnslookup(self, name: str, qtype: str, tcpfallback: bool = True, timeout: int = 20) -> list[Any]:
        qn = str(name).lower().rstrip(".")
        qt = str(qtype).upper()
        res: list[Any] = []
        if qt in ("A", "AAAA"):
            for r in self.query_raw(qn, qt):
                rd = r["rdata"]
                addr = rd.get("ip") if isinstance(rd, dict) else str(rd)
                if addr:
                    res.append(((name, qt), addr))
        elif qt == "MX":
            try:
                rows = self.query_mx(qn)
            except (DnsPermanentError, DnsTemporaryError):
                rows = []
            seen: set[tuple[int, str]] = set()
            for r in rows:
                rd = r["rdata"]
                host = rd.get("host") if isinstance(rd, dict) else str(rd)
                key = (int(r["priority"]), str(host))
                if key in seen:
                    continue
                seen.add(key)
                res.append(((name, "MX"), (int(r["priority"]), host)))
        elif qt in ("TXT", "SPF"):
            for t in self.query_txt(qn):
                chunks = [t[i : i + 255].encode("utf-8") for i in range(0, len(t), 255)] or [b""]
                res.append(((name, qt), chunks))
        return res

"""Hybrid DNS: local isolated registry for hosted/test zones, public DNS otherwise."""
from __future__ import annotations

from typing import Any

from .dns_auth import LocalDnsRegistry
from .dns_public import DnsPermanentError, DnsTemporaryError, PublicDnsResolver


class HybridDnsResolver:
    """Read path prefers LocalDnsRegistry, then optional public DNS.

    Writes always go to the local registry so unit tests and hosted-domain
    provisioning stay isolated from public DNS.
    """

    def __init__(
        self,
        local: LocalDnsRegistry,
        *,
        mode: str = "local",
        public: PublicDnsResolver | None = None,
    ):
        mode_n = str(mode or "local").strip().lower()
        if mode_n not in ("local", "public", "hybrid"):
            raise ValueError(f"unsupported dns_mode: {mode}")
        self._local = local
        self.mode = mode_n
        self.public = public if public is not None else (PublicDnsResolver() if mode_n != "local" else None)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._local, name)

    @property
    def store(self):
        return self._local.store

    @property
    def shared_hub(self):
        return self._local.shared_hub

    def _use_public(self) -> bool:
        return self.mode in ("public", "hybrid") and self.public is not None

    def query_raw(self, qname: str, rtype: str, *, include_hub: bool = True) -> list[dict[str, Any]]:
        rows = self._local.query_raw(qname, rtype, include_hub=include_hub)
        if rows:
            return rows
        if not self._use_public():
            return []
        try:
            return self.public.query_raw(qname, rtype)
        except DnsTemporaryError:
            raise
        except DnsPermanentError:
            return []

    def query_mx(self, domain: str) -> list[dict[str, Any]]:
        rows = self._local.query_mx(domain)
        if rows:
            return rows
        if not self._use_public():
            return []
        return self.public.query_mx(domain)

    def query_txt(self, qname: str) -> list[str]:
        rows = self._local.query_txt(qname)
        if rows:
            return rows
        if not self._use_public():
            return []
        try:
            return self.public.query_txt(qname)
        except (DnsPermanentError, DnsTemporaryError):
            return []

    def dkim_dnsfunc(self, qname: bytes | str, timeout: int = 5) -> bytes | None:
        local = self._local.dkim_dnsfunc(qname, timeout=timeout)
        if local:
            return local
        if not self._use_public():
            return None
        return self.public.dkim_dnsfunc(qname, timeout=timeout)

    def spf_dnslookup(self, name: str, qtype: str, tcpfallback: bool = True, timeout: int = 20) -> list[Any]:
        local = self._local.spf_dnslookup(name, qtype, tcpfallback=tcpfallback, timeout=timeout)
        if local:
            return local
        if not self._use_public():
            return []
        return self.public.spf_dnslookup(name, qtype, tcpfallback=tcpfallback, timeout=timeout)

"""Core V-Mail Global Mail Engine: Multi-Tenant Domains, Mailboxes, FTS5, Queue, SMTP Delivery & Federation Fusion."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import smtplib
import socket
import ssl
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from . import (
    DEFAULT_MAILBOXES,
    ROUTING_POLICIES,
    SEC_FEDERATION_HPKE_E2EE,
    SEC_FEDERATION_MLS_E2EE,
    SEC_LOCAL,
    SEC_STANDARD_CLEAR,
    SEC_STANDARD_TLS,
)
from .dns_auth import DomainTlsManager, EmailAuthService, LocalDnsRegistry, SharedDnsHub
from .dns_hybrid import HybridDnsResolver
from .dns_public import DnsPermanentError, DnsTemporaryError, PublicDnsResolver
from .errors import (
    Conflict,
    Forbidden,
    NotFound,
    RateLimitError,
    SecurityError,
    Unauthorized,
    UnavailableError,
    ValidationError,
)
from .mime_codec import build_rfc5322, parse_rfc5322
from .outbound_relay import (
    OutboundRelayAdapter,
    RelayConfig,
    SmtpPermanentError,
    SmtpTemporaryError,
    classify_smtp_failure,
)
from .pair import (
    DURABILITY_D3,
    HPKE_STUB_BODY,
    HPKE_STUB_SUBJECT,
    HPKE_SUITE,
    PAIR_STATUS_ACTIVE,
    PAIR_STATUS_REVOKED,
    assert_no_letter_plaintext,
    derive_pair_label,
    envelope_content_digest,
    normalize_pair_id,
    normalize_pair_label,
    pair_domain_for,
    validate_hpke_envelope,
    validate_hpke_public_key,
)
from .ratelimit import ConnectionLimiter
from .security import (
    MAX_MESSAGE_BYTES,
    assert_no_crlf,
    assert_safe_rfc5322_headers,
    hash_password,
    normalize_domain,
    normalize_email,
    sanitize_audit_detail,
    score_inbound_spam_and_quarantine,
    split_email,
    validate_mailbox_name,
    verify_password,
)
from .tls_certs import ExternalCertificateStore, TlsCertificateError
from .store import MailStore, new_id, utc_now


class MailEngine:
    def __init__(
        self,
        store: MailStore,
        *,
        secure_dir: str | Path,
        hostname: str = "mail.veltrix.test",
        shared_dns_hub: SharedDnsHub | None = None,
        genesis_engine=None,
        identity_engine=None,
        vault_engine=None,
        pulse_engine=None,
        treaty_engine=None,
        rate_limit_per_min: int = 120,
        dns_mode: str = "local",
        public_dns: PublicDnsResolver | None = None,
        relay_config: RelayConfig | None = None,
        tls_cert_path: str | Path | None = None,
        tls_key_path: str | Path | None = None,
        production: bool = False,
        ip_rate_limit_per_min: int | None = None,
        user_rate_limit_per_min: int | None = None,
        max_connections_per_ip: int = 20,
        max_accepts_per_min_per_ip: int = 60,
    ):
        self.store = store
        self.secure_dir = Path(secure_dir)
        self.secure_dir.mkdir(parents=True, exist_ok=True)
        self.hostname = hostname
        self.production = bool(production)
        self.dns_mode = str(dns_mode or "local").strip().lower()
        self.local_dns = LocalDnsRegistry(store, shared_hub=shared_dns_hub)
        self.dns = HybridDnsResolver(self.local_dns, mode=self.dns_mode, public=public_dns)
        self.tls = DomainTlsManager(self.secure_dir)
        self.auth = EmailAuthService(store, self.dns, secure_dir=self.secure_dir, hostname=hostname)
        self.genesis = genesis_engine
        self.identity = identity_engine
        self.vault = vault_engine
        self.pulse = pulse_engine
        self.treaty = treaty_engine
        self.rate_limit_per_min = rate_limit_per_min
        self.ip_rate_limit_per_min = int(ip_rate_limit_per_min or max(rate_limit_per_min * 2, 60))
        self.user_rate_limit_per_min = int(user_rate_limit_per_min or rate_limit_per_min)
        self.max_message_bytes = MAX_MESSAGE_BYTES
        self.connection_limiter = ConnectionLimiter(
            max_concurrent_per_ip=max_connections_per_ip,
            max_accepts_per_min_per_ip=max_accepts_per_min_per_ip,
        )
        self.relay_config = relay_config
        self.relay = (
            OutboundRelayAdapter(relay_config, hostname=hostname) if relay_config and relay_config.enabled else None
        )
        if self.relay is not None:
            ca = str(self.tls.ca_crt_path)
            if ca not in self.relay.extra_ca_files:
                self.relay.extra_ca_files.append(ca)

        self._idle_lock = threading.RLock()
        self._queue_lock = threading.Lock()
        self._idle_waiters: dict[str, list[threading.Event]] = {}
        self._worker_stop = threading.Event()
        self._worker_thread: threading.Thread | None = None
        self._tls_watch_stop = threading.Event()
        self._tls_watch_thread: threading.Thread | None = None
        self._pair_provisioning = False
        self._extra_ca_files: list[str] = [str(self.tls.ca_crt_path)]
        self.external_certs: ExternalCertificateStore | None = None
        if tls_cert_path or tls_key_path or self.production:
            self.external_certs = ExternalCertificateStore(
                tls_cert_path, tls_key_path, production=self.production
            )
            if self.production and (self.external_certs is None or not self.external_certs.available):
                raise TlsCertificateError("production mode requires readable external TLS certificates")

    def server_ssl_context(self, default_domain: str = "localhost.veltrix.test"):
        if self.external_certs is not None and self.external_certs.available:
            return self.external_certs.context
        if self.production:
            raise TlsCertificateError("production mode refuses self-signed DomainTlsManager certificates")
        return self.tls.server_ssl_context(default_domain=default_domain)

    def reload_tls(self) -> bool:
        if self.external_certs is None:
            return False
        return self.external_certs.maybe_reload() or True

    def start_tls_watcher(self, *, interval_s: float = 2.0) -> None:
        if self.external_certs is None or (self._tls_watch_thread and self._tls_watch_thread.is_alive()):
            return
        self._tls_watch_stop.clear()

        def _loop() -> None:
            while not self._tls_watch_stop.is_set():
                try:
                    self.external_certs.maybe_reload()
                except Exception:
                    if self.production:
                        pass
                self._tls_watch_stop.wait(interval_s)

        self._tls_watch_thread = threading.Thread(target=_loop, daemon=True, name="vmail-tls-watch")
        self._tls_watch_thread.start()

    def stop_tls_watcher(self) -> None:
        self._tls_watch_stop.set()
        if self._tls_watch_thread and self._tls_watch_thread.is_alive():
            self._tls_watch_thread.join(timeout=3.0)
        self._tls_watch_thread = None

    def register_trusted_ca(self, ca_path: str | Path) -> None:
        p = str(ca_path)
        if p not in self._extra_ca_files:
            self._extra_ca_files.append(p)
        if self.relay is not None and p not in self.relay.extra_ca_files:
            self.relay.extra_ca_files.append(p)

    # ----- audit & rate limit -----
    def audit(
        self,
        actor: str,
        action: str,
        target: str,
        *,
        tenant_id: str | None = None,
        result: str = "ok",
        detail: dict[str, Any] | None = None,
    ) -> None:
        safe = sanitize_audit_detail(detail)
        self.store.execute(
            "INSERT INTO mail_audit(event_id, ts, tenant_id, actor, action, target, result, detail_json) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (new_id("maud-"), utc_now(), tenant_id, actor, action, target, result, MailStore.dumps(safe)),
        )

    def check_rate_limit(self, bucket: str, *, limit: int | None = None) -> None:
        cap = int(limit or self.rate_limit_per_min)
        now = time.time()
        with self.store.tx() as conn:
            row = conn.execute(
                "SELECT window_start, count FROM mail_rate_limits WHERE bucket=?", (bucket,)
            ).fetchone()
            if not row or now - float(row["window_start"]) >= 60.0:
                conn.execute(
                    "INSERT INTO mail_rate_limits(bucket, window_start, count) VALUES (?,?,1) "
                    "ON CONFLICT(bucket) DO UPDATE SET window_start=excluded.window_start, count=1",
                    (bucket, now),
                )
                return
            if int(row["count"]) >= cap:
                raise RateLimitError("rate limit exceeded", bucket=bucket)
            conn.execute("UPDATE mail_rate_limits SET count=count+1 WHERE bucket=?", (bucket,))

    # ----- IMAP IDLE notification hooks -----
    def subscribe_idle(self, account_id: str) -> threading.Event:
        ev = threading.Event()
        with self._idle_lock:
            self._idle_waiters.setdefault(account_id, []).append(ev)
        return ev

    def unsubscribe_idle(self, account_id: str, ev: threading.Event) -> None:
        with self._idle_lock:
            lst = self._idle_waiters.get(account_id)
            if lst and ev in lst:
                lst.remove(ev)

    def _notify_idle(self, account_id: str) -> None:
        with self._idle_lock:
            for ev in list(self._idle_waiters.get(account_id, [])):
                ev.set()

    # ----- 7.0.2 Multi-Tenancy, Custom Domains & Isolated DNS -----
    def create_domain(
        self,
        *,
        domain_name: str,
        display_name: str = "",
        domain_id: str | None = None,
        parent_domain: str | None = None,
        mx_host: str | None = None,
        mx_port: int = 2525,
        mx_tls_mode: str = "starttls",
        spf_policy: str = "v=spf1 ip4:127.0.0.1 a mx -all",
        dmarc_policy: str = "quarantine",
        dkim_selector: str = "v1",
        dkim_algorithm: str = "rsa-sha256",
        actor: str = "system",
    ) -> dict[str, Any]:
        dom = normalize_domain(domain_name)
        if self.store.fetchone("SELECT domain_name FROM mail_domains WHERE domain_name=?", (dom,)):
            raise Conflict("mail domain already exists", domain_name=dom)
        if dmarc_policy not in ("none", "quarantine", "reject"):
            raise ValidationError("invalid dmarc_policy", dmarc_policy=dmarc_policy)

        parent_norm: str | None = None
        is_sub = 0
        tenant_id: str
        if parent_domain:
            parent_norm = normalize_domain(parent_domain)
            prow = self.store.fetchone("SELECT * FROM mail_domains WHERE domain_name=?", (parent_norm,))
            if not prow:
                raise NotFound("parent mail domain not found", parent_domain=parent_norm)
            if not dom.endswith("." + parent_norm):
                raise ValidationError("subdomain must be under parent_domain", domain=dom, parent=parent_norm)
            tenant_id = prow["tenant_id"]
            is_sub = 1
        else:
            tenant_id = new_id("mten-")

        if domain_id is None and self.genesis is not None:
            # Best-effort lookup of matching genesis domain by full_name if exists
            try:
                grow = self.genesis.store.execute_one(
                    "SELECT domain_id FROM domains WHERE full_name=? AND lifecycle_status!='deleted'",
                    (dom,),
                )
                if grow:
                    domain_id = str(grow["domain_id"])
            except Exception:
                pass

        crt_path, key_path = self.tls.ensure_domain_cert(dom)
        self.tls.register_domain_context(dom)
        mhost = assert_no_crlf(mx_host or f"mail.{dom}", "mx_host")
        mx_entry = {"host": mhost, "ip": "127.0.0.1", "port": int(mx_port), "tls_mode": mx_tls_mode}
        now = utc_now()

        with self.store.tx() as conn:
            if not is_sub:
                conn.execute(
                    "INSERT INTO mail_tenants(tenant_id, domain_id, domain_name, display_name, status, created_at) "
                    "VALUES (?,?,?,?, 'active', ?)",
                    (tenant_id, domain_id, dom, display_name or dom, now),
                )
            conn.execute(
                "INSERT INTO mail_domains(domain_name, tenant_id, domain_id, is_subdomain, parent_domain, "
                "spf_policy, dmarc_policy, dmarc_pct, tls_cert_pem, tls_key_path, mx_hosts_json, status, created_at) "
                "VALUES (?,?,?,?,?,?,?,100,?,?,?, 'active', ?)",
                (
                    dom,
                    tenant_id,
                    domain_id,
                    is_sub,
                    parent_norm,
                    spf_policy,
                    dmarc_policy,
                    crt_path.read_text(encoding="utf-8"),
                    str(key_path),
                    MailStore.dumps([mx_entry]),
                    now,
                ),
            )

        # Publish isolated local DNS records (MX, A, SPF TXT, DMARC TXT) + initial DKIM key
        if self.dns.shared_hub is not None:
            self.dns.shared_hub.register_ca(self.tls.ca_crt_path)
        self.dns.upsert_record(dom, "MX", mx_entry, priority=10)
        self.dns.upsert_record(mhost, "A", {"ip": "127.0.0.1"})
        self.dns.upsert_record(dom, "TXT", spf_policy, priority=10)
        self.dns.upsert_record(f"_dmarc.{dom}", "TXT", f"v=DMARC1; p={dmarc_policy}; adkim=r; aspf=r", priority=10)
        dkim_info = self.auth.create_dkim_key(dom, selector=dkim_selector, algorithm=dkim_algorithm)

        self.audit(actor, "mail.domain.create", dom, tenant_id=tenant_id, detail={"is_subdomain": bool(is_sub)})
        return self.get_domain(dom) | {"dkim_active": dkim_info}

    def update_domain_mx(self, domain_name: str, *, host: str = "127.0.0.1", port: int, tls_mode: str = "starttls") -> dict[str, Any]:
        dom = normalize_domain(domain_name)
        row = self.get_domain(dom)
        mx_entry = {"host": host, "ip": "127.0.0.1", "port": int(port), "tls_mode": tls_mode}
        self.store.execute(
            "UPDATE mail_domains SET mx_hosts_json=? WHERE domain_name=?",
            (MailStore.dumps([mx_entry]), dom),
        )
        self.dns.upsert_record(dom, "MX", mx_entry, priority=10)
        self.dns.upsert_record(host, "A", {"ip": "127.0.0.1"})
        return self.get_domain(dom)

    def get_domain(self, domain_name: str) -> dict[str, Any]:
        dom = normalize_domain(domain_name)
        row = self.store.fetchone("SELECT * FROM mail_domains WHERE domain_name=?", (dom,))
        if not row:
            raise NotFound("mail domain not found", domain_name=dom)
        row["mx_hosts"] = json.loads(row.pop("mx_hosts_json"))
        row.pop("tls_key_path", None)
        dkims = self.store.fetchall(
            "SELECT key_id, selector, algorithm, public_key_b64, dns_txt_value, status, created_at, rotated_at "
            "FROM dkim_keys WHERE domain_name=? ORDER BY created_at DESC",
            (dom,),
        )
        row["dkim_keys"] = dkims
        return row

    def list_domains(self, *, tenant_id: str | None = None) -> list[dict[str, Any]]:
        if tenant_id:
            rows = self.store.fetchall(
                "SELECT domain_name FROM mail_domains WHERE tenant_id=? ORDER BY created_at ASC", (tenant_id,)
            )
        else:
            rows = self.store.fetchall("SELECT domain_name FROM mail_domains ORDER BY created_at ASC")
        return [self.get_domain(r["domain_name"]) for r in rows]

    def rotate_dkim(
        self,
        domain_name: str,
        *,
        new_selector: str,
        algorithm: str = "ed25519-sha256",
        revoke_old: bool = False,
        actor: str = "system",
    ) -> dict[str, Any]:
        dom = normalize_domain(domain_name)
        d = self.get_domain(dom)
        res = self.auth.rotate_dkim_key(
            dom, new_selector=new_selector, algorithm=algorithm, revoke_old=revoke_old
        )
        self.audit(actor, "mail.dkim.rotate", dom, tenant_id=d["tenant_id"], detail={"selector": new_selector, "algorithm": algorithm})
        return res

    # ----- Accounts & Federation Identity Bindings -----
    def _is_identity_revoked(self, identity_id: str | None) -> bool:
        if not identity_id or self.identity is None:
            return False
        try:
            row = self.identity.get_identity(identity_id)
        except Exception:
            return False
        status = str(row.get("lifecycle_status") or row.get("status") or "").lower()
        return status in ("revoked", "suspended")

    def create_account(
        self,
        *,
        email_address: str,
        password: str,
        display_name: str = "",
        identity_id: str | None = None,
        vault_hpke_pk: str | None = None,
        routing_policy: str = "auto",
        quota_bytes: int = 104857600,
        actor: str = "system",
    ) -> dict[str, Any]:
        addr = normalize_email(email_address)
        local_part, dom = split_email(addr)
        drow = self.store.fetchone("SELECT * FROM mail_domains WHERE domain_name=? AND status='active'", (dom,))
        if not drow:
            raise NotFound("hosted mail domain not found", domain_name=dom)
        if self.lookup_pair_by_domain(dom) is not None and not self._pair_provisioning:
            raise Forbidden("pair subdomain accounts can only be created by pair provisioning")
        if routing_policy not in ROUTING_POLICIES:
            raise ValidationError("invalid routing_policy", routing_policy=routing_policy)
        if self.store.fetchone("SELECT account_id FROM mail_accounts WHERE email_address=?", (addr,)):
            raise Conflict("mail account already exists", email_address=addr)
        if identity_id and self._is_identity_revoked(identity_id):
            raise Forbidden("cannot bind revoked identity", identity_id=identity_id)

        # Auto-fetch active Vault X25519 key if identity_id provided without explicit pk
        if identity_id and not vault_hpke_pk and self.vault is not None:
            try:
                pks = self.vault.list_public_keys(identity_id)
                for k in pks:
                    if k.get("algorithm") == "X25519" and (k.get("key_status") or k.get("status")) == "active":
                        vault_hpke_pk = str(k["public_key"])
                        break
            except Exception:
                pass

        acc_id = new_id("macc-")
        pw_hash = hash_password(password)
        now = utc_now()
        uv_base = int(time.time()) & 0x7FFFFFFF

        with self.store.tx() as conn:
            conn.execute(
                "INSERT INTO mail_accounts(account_id, tenant_id, domain_name, email_address, local_part, "
                "display_name, password_hash, identity_id, vault_hpke_pk, routing_policy, quota_bytes, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    acc_id,
                    drow["tenant_id"],
                    dom,
                    addr,
                    local_part,
                    assert_no_crlf(display_name or local_part, "display_name"),
                    pw_hash,
                    identity_id,
                    vault_hpke_pk,
                    routing_policy,
                    int(quota_bytes),
                    now,
                ),
            )
            for idx, (mb_name, role) in enumerate(DEFAULT_MAILBOXES):
                conn.execute(
                    "INSERT INTO mailboxes(mailbox_id, account_id, name, role, uidvalidity, uidnext, subscribed, created_at) "
                    "VALUES (?,?,?,?,?,1,1,?)",
                    (new_id("mbox-"), acc_id, mb_name, role, uv_base + idx + 1, now),
                )

        self.audit(actor, "mail.account.create", addr, tenant_id=drow["tenant_id"], detail={"account_id": acc_id})
        return self.get_account(acc_id)

    def get_account(self, account_id_or_email: str) -> dict[str, Any]:
        key = str(account_id_or_email).strip()
        row = self.store.fetchone(
            "SELECT * FROM mail_accounts WHERE account_id=? OR email_address=?",
            (key, key.lower()),
        )
        if not row:
            raise NotFound("mail account not found", account=key)
        row.pop("password_hash", None)
        row["locked_until"] = int(float(row.get("locked_until") or 0))
        return row

    def public_directory_lookup(self, query: str) -> dict[str, Any]:
        """Public Treaty-peer directory lookup (never exposes passwords, private keys, or mail)."""
        q = str(query or "").strip()
        if not q:
            return {"found": False}
        row = self.store.fetchone(
            "SELECT account_id, domain_name, email_address, identity_id, vault_hpke_pk, status "
            "FROM mail_accounts WHERE email_address=? OR identity_id=? LIMIT 1",
            (q.lower(), q),
        )
        ident_id = row.get("identity_id") if row else (q if q.startswith("id-") else None)
        if row and row.get("status") != "active":
            return {"found": False, "revoked": True}
        if ident_id and self._is_identity_revoked(ident_id):
            return {"found": False, "revoked": True, "identity_id": ident_id}

        pk = row.get("vault_hpke_pk") if row else None
        dom_name = row.get("domain_name") if row else None
        dom_id = None
        if dom_name:
            drow = self.store.fetchone("SELECT domain_id FROM mail_domains WHERE domain_name=?", (dom_name,))
            if drow:
                dom_id = drow.get("domain_id")

        if ident_id and not pk and self.vault is not None:
            try:
                for k in self.vault.list_public_keys(ident_id):
                    if k.get("algorithm") == "X25519" and (k.get("key_status") or k.get("status")) == "active":
                        pk = str(k["public_key"])
                        dom_id = dom_id or k.get("domain_id")
                        break
            except Exception:
                pass
        if not dom_id and self.treaty is not None:
            try:
                dom_id = self.treaty.local_node().get("domain_id")
            except Exception:
                pass

        if not ident_id or not pk:
            return {"found": False, "revoked": False}
        return {
            "found": True,
            "revoked": False,
            "identity_id": ident_id,
            "domain_id": dom_id,
            "domain_name": dom_name,
            "vault_hpke_pk": pk,
        }

    def list_accounts(self, *, tenant_id: str | None = None, domain_name: str | None = None) -> list[dict[str, Any]]:
        if tenant_id:
            rows = self.store.fetchall(
                "SELECT account_id FROM mail_accounts WHERE tenant_id=? ORDER BY created_at ASC", (tenant_id,)
            )
        elif domain_name:
            rows = self.store.fetchall(
                "SELECT account_id FROM mail_accounts WHERE domain_name=? ORDER BY created_at ASC",
                (normalize_domain(domain_name),),
            )
        else:
            rows = self.store.fetchall("SELECT account_id FROM mail_accounts ORDER BY created_at ASC")
        return [self.get_account(r["account_id"]) for r in rows]

    def bind_identity(
        self,
        account_id_or_email: str,
        *,
        identity_id: str,
        vault_hpke_pk: str | None = None,
        routing_policy: str | None = None,
        actor: str = "system",
    ) -> dict[str, Any]:
        acc = self.get_account(account_id_or_email)
        if self._is_identity_revoked(identity_id):
            raise Forbidden("identity is revoked or suspended", identity_id=identity_id)
        if not vault_hpke_pk and self.vault is not None:
            try:
                for k in self.vault.list_public_keys(identity_id):
                    if k.get("algorithm") == "X25519" and (k.get("key_status") or k.get("status")) == "active":
                        vault_hpke_pk = str(k["public_key"])
                        break
            except Exception:
                pass
        pol = routing_policy or acc["routing_policy"]
        if pol not in ROUTING_POLICIES:
            raise ValidationError("invalid routing_policy", routing_policy=pol)
        self.store.execute(
            "UPDATE mail_accounts SET identity_id=?, vault_hpke_pk=?, routing_policy=? WHERE account_id=?",
            (identity_id, vault_hpke_pk, pol, acc["account_id"]),
        )
        self.audit(actor, "mail.identity.bind", acc["email_address"], tenant_id=acc["tenant_id"], detail={"identity_id": identity_id})
        return self.get_account(acc["account_id"])

    def authenticate_account(self, email_address: str, password: str) -> dict[str, Any]:
        addr = normalize_email(email_address)
        row = self.store.fetchone("SELECT * FROM mail_accounts WHERE email_address=?", (addr,))
        if not row:
            raise Unauthorized("invalid mail credentials")
        if row["status"] != "active":
            raise Forbidden("mail account disabled", status=row["status"])
        if self._is_identity_revoked(row.get("identity_id")):
            self.store.execute("UPDATE mail_accounts SET status='revoked' WHERE account_id=?", (row["account_id"],))
            self.audit(addr, "mail.auth.revoked", addr, tenant_id=row["tenant_id"], result="deny")
            raise Forbidden("bound Veltrix identity revoked", identity_id=row.get("identity_id"))

        now = time.time()
        if float(row["locked_until"]) > now:
            raise Forbidden("account temporarily locked due to failed logins")

        if not verify_password(password, row["password_hash"]):
            fails = int(row["failed_logins"]) + 1
            lock_until = now + 60.0 if fails >= 5 else 0.0
            self.store.execute(
                "UPDATE mail_accounts SET failed_logins=?, locked_until=? WHERE account_id=?",
                (fails, lock_until, row["account_id"]),
            )
            self.audit(addr, "mail.auth.fail", addr, tenant_id=row["tenant_id"], result="deny", detail={"attempts": fails})
            raise Unauthorized("invalid mail credentials")

        if int(row["failed_logins"]) > 0 or float(row["locked_until"]) > 0:
            self.store.execute(
                "UPDATE mail_accounts SET failed_logins=0, locked_until=0 WHERE account_id=?",
                (row["account_id"],),
            )
        row.pop("password_hash", None)
        return row

    def assert_tenant_access(self, account_id: str, actor_tenant_id: str | None) -> dict[str, Any]:
        acc = self.get_account(account_id)
        if actor_tenant_id is not None and acc["tenant_id"] != actor_tenant_id:
            raise Forbidden("cross-tenant mailbox access denied")
        if acc["status"] != "active" or self._is_identity_revoked(acc.get("identity_id")):
            raise Forbidden("account inactive or identity revoked")
        return acc

    # ----- Mailboxes & Messages -----
    def list_mailboxes(self, account_id: str) -> list[dict[str, Any]]:
        rows = self.store.fetchall(
            "SELECT m.*, "
            "(SELECT COUNT(*) FROM mailbox_messages mm WHERE mm.mailbox_id=m.mailbox_id AND mm.deleted_flag=0) AS total_emails, "
            "(SELECT COUNT(*) FROM mailbox_messages mm WHERE mm.mailbox_id=m.mailbox_id AND mm.deleted_flag=0 AND mm.flags_json NOT LIKE '%\\Seen%') AS unread_emails "
            "FROM mailboxes m WHERE m.account_id=? ORDER BY m.created_at ASC",
            (account_id,),
        )
        return rows

    def get_mailbox(self, account_id: str, name_or_id: str) -> dict[str, Any]:
        row = self.store.fetchone(
            "SELECT * FROM mailboxes WHERE account_id=? AND (mailbox_id=? OR lower(name)=lower(?))",
            (account_id, name_or_id, name_or_id),
        )
        if not row:
            raise NotFound("mailbox not found", mailbox=name_or_id)
        return row

    def create_mailbox(self, account_id: str, name: str, *, role: str = "custom") -> dict[str, Any]:
        self.get_account(account_id)
        clean = validate_mailbox_name(name)
        if self.store.fetchone(
            "SELECT mailbox_id FROM mailboxes WHERE account_id=? AND lower(name)=lower(?)",
            (account_id, clean),
        ):
            raise Conflict("mailbox already exists", mailbox=clean)
        mb_id = new_id("mbox-")
        uv = (int(time.time() * 1000) & 0x7FFFFFFF) or 1
        self.store.execute(
            "INSERT INTO mailboxes(mailbox_id, account_id, name, role, uidvalidity, uidnext, subscribed, created_at) "
            "VALUES (?,?,?,?,?,1,1,?)",
            (mb_id, account_id, clean, role, uv, utc_now()),
        )
        return self.get_mailbox(account_id, mb_id)

    def rename_mailbox(self, account_id: str, old_name: str, new_name: str) -> dict[str, Any]:
        mb = self.get_mailbox(account_id, old_name)
        if mb["name"].upper() == "INBOX":
            raise Forbidden("cannot rename INBOX")
        clean = validate_mailbox_name(new_name)
        if self.store.fetchone(
            "SELECT mailbox_id FROM mailboxes WHERE account_id=? AND lower(name)=lower(?)",
            (account_id, clean),
        ):
            raise Conflict("target mailbox exists", mailbox=clean)
        self.store.execute("UPDATE mailboxes SET name=? WHERE mailbox_id=?", (clean, mb["mailbox_id"]))
        return self.get_mailbox(account_id, mb["mailbox_id"])

    def delete_mailbox(self, account_id: str, name_or_id: str) -> dict[str, Any]:
        mb = self.get_mailbox(account_id, name_or_id)
        if mb["role"] in ("inbox", "sent", "drafts", "trash", "junk"):
            raise Forbidden("cannot delete system mailbox", mailbox=mb["name"])
        with self.store.tx() as conn:
            conn.execute("DELETE FROM mailbox_messages WHERE mailbox_id=?", (mb["mailbox_id"],))
            conn.execute("DELETE FROM mailboxes WHERE mailbox_id=?", (mb["mailbox_id"],))
        return {"deleted": True, "mailbox_id": mb["mailbox_id"]}

    def store_blob(
        self,
        *,
        account_id: str,
        tenant_id: str,
        content_type: str,
        filename: str | None,
        data: bytes,
    ) -> str:
        blob_id = f"blob-{hashlib.sha256(data).hexdigest()[:20]}-{uuid.uuid4().hex[:8]}"
        sha = hashlib.sha256(data).hexdigest()
        self.store.execute(
            "INSERT INTO blobs(blob_id, tenant_id, account_id, size_bytes, sha256, content_type, filename, data, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (blob_id, tenant_id, account_id, len(data), sha, content_type, filename, data, utc_now()),
        )
        return blob_id

    def get_blob(self, account_id: str, blob_id: str) -> dict[str, Any]:
        row = self.store.fetchone(
            "SELECT * FROM blobs WHERE blob_id=? AND account_id=?", (blob_id, account_id)
        )
        if not row:
            raise NotFound("blob not found", blob_id=blob_id)
        return row

    def _resolve_thread_id(self, account_id: str, in_reply_to: str, references: list[str]) -> str:
        candidates = ([in_reply_to] if in_reply_to else []) + list(references)
        for cand in candidates:
            if not cand:
                continue
            row = self.store.fetchone(
                "SELECT thread_id FROM messages WHERE account_id=? AND message_id_hdr=? LIMIT 1",
                (account_id, cand),
            )
            if row:
                return str(row["thread_id"])
        return new_id("thr-")

    def _store_parsed_message(
        self,
        *,
        account_id: str,
        mailbox_name: str,
        raw_bytes: bytes,
        security_level: str,
        transport_protocol: str,
        flags: list[str] | None = None,
        auth_results: dict[str, Any] | None = None,
        spam_score: int = 0,
        quarantined: bool = False,
        federation_msg_id: str | None = None,
        hpke_envelope: dict[str, Any] | None = None,
        bcc_addrs: list[str] | None = None,
        durability_level: str | None = None,
        receipt_id: str | None = None,
    ) -> dict[str, Any]:
        acc = self.get_account(account_id)
        parsed = parse_rfc5322(raw_bytes)
        mb = self.get_mailbox(account_id, mailbox_name)

        att_records: list[dict[str, Any]] = []
        att_names: list[str] = []
        for att in parsed.attachments:
            bid = self.store_blob(
                account_id=account_id,
                tenant_id=acc["tenant_id"],
                content_type=att.content_type,
                filename=att.filename,
                data=att.content,
            )
            att_records.append(
                {
                    "blob_id": bid,
                    "filename": att.filename,
                    "content_type": att.content_type,
                    "size_bytes": att.size_bytes,
                    "sha256": att.sha256,
                }
            )
            att_names.append(att.filename)

        raw_blob_id = self.store_blob(
            account_id=account_id,
            tenant_id=acc["tenant_id"],
            content_type="message/rfc822",
            filename="message.eml",
            data=raw_bytes,
        )

        msg_id = new_id("mmsg-")
        thread_id = self._resolve_thread_id(account_id, parsed.in_reply_to, parsed.references)
        preview = " ".join((parsed.text_body or parsed.subject).split())[:160]
        now = utc_now()
        flag_list = list(flags or [])

        with self.store.tx() as conn:
            uid_row = conn.execute("SELECT uidnext FROM mailboxes WHERE mailbox_id=?", (mb["mailbox_id"],)).fetchone()
            uid = int(uid_row["uidnext"])
            conn.execute("UPDATE mailboxes SET uidnext=uidnext+1 WHERE mailbox_id=?", (mb["mailbox_id"],))
            modseq = self.store.next_modseq(conn)

            conn.execute(
                "INSERT INTO messages(msg_id, tenant_id, account_id, thread_id, message_id_hdr, in_reply_to, "
                "references_json, from_addr, to_addrs_json, cc_addrs_json, bcc_addrs_json, subject, preview, "
                "text_body, html_body, raw_blob_id, attachments_json, size_bytes, security_level, transport_protocol, "
                "auth_results_json, spam_score, quarantined, federation_msg_id, hpke_envelope_json, created_at, received_at, "
                "durability_level, receipt_id) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    msg_id,
                    acc["tenant_id"],
                    account_id,
                    thread_id,
                    parsed.message_id,
                    parsed.in_reply_to,
                    MailStore.dumps(parsed.references),
                    parsed.from_addr,
                    MailStore.dumps(parsed.to_addrs),
                    MailStore.dumps(parsed.cc_addrs),
                    MailStore.dumps(bcc_addrs or []),
                    parsed.subject,
                    preview,
                    parsed.text_body,
                    parsed.html_body,
                    raw_blob_id,
                    MailStore.dumps(att_records),
                    len(raw_bytes),
                    security_level,
                    transport_protocol,
                    MailStore.dumps(auth_results or {}),
                    int(spam_score),
                    1 if quarantined else 0,
                    federation_msg_id,
                    MailStore.dumps(hpke_envelope) if hpke_envelope else None,
                    now,
                    now,
                    durability_level,
                    receipt_id,
                ),
            )
            conn.execute(
                "INSERT INTO mailbox_messages(mailbox_id, uid, msg_id, flags_json, modseq, deleted_flag, added_at) "
                "VALUES (?,?,?,?,?,0,?)",
                (mb["mailbox_id"], uid, msg_id, MailStore.dumps(flag_list), modseq, now),
            )
            conn.execute(
                "INSERT INTO messages_fts(msg_id, account_id, subject, text_body, from_addr, to_addrs, attachment_names) "
                "VALUES (?,?,?,?,?,?,?)",
                (
                    msg_id,
                    account_id,
                    parsed.subject,
                    parsed.text_body,
                    parsed.from_addr,
                    " ".join(parsed.to_addrs + parsed.cc_addrs),
                    " ".join(att_names),
                ),
            )
            conn.execute(
                "UPDATE mail_accounts SET used_bytes = used_bytes + ? WHERE account_id=?",
                (len(raw_bytes), account_id),
            )

        self._notify_idle(account_id)
        return self.get_message(account_id, msg_id)

    def _hydrate_msg_row(self, row: dict[str, Any]) -> dict[str, Any]:
        out = dict(row)
        for src, dst in (
            ("references_json", "references"),
            ("to_addrs_json", "to_addrs"),
            ("cc_addrs_json", "cc_addrs"),
            ("bcc_addrs_json", "bcc_addrs"),
            ("attachments_json", "attachments"),
            ("auth_results_json", "auth_results"),
        ):
            if src in out:
                out[dst] = json.loads(out.pop(src) or "[]")
        if "hpke_envelope_json" in out:
            raw_env = out.pop("hpke_envelope_json")
            out["hpke_envelope"] = json.loads(raw_env) if raw_env else None
        if "flags_json" in out:
            out["flags"] = json.loads(out.pop("flags_json") or "[]")
        out["quarantined"] = bool(out.get("quarantined"))
        receipt = None
        if out.get("receipt_id"):
            receipt = self.get_receipt(str(out["receipt_id"]))
        elif out.get("msg_id"):
            receipt = self.get_receipt_for_message(str(out["msg_id"]))
        if receipt:
            out["receipt"] = receipt
            out["durability_level"] = receipt.get("durability_level") or out.get("durability_level")
            out["receipt_id"] = receipt.get("receipt_id")
        return out

    def get_message(self, account_id: str, msg_id: str) -> dict[str, Any]:
        row = self.store.fetchone(
            "SELECT m.*, mm.mailbox_id, mm.uid, mm.flags_json, mm.modseq, mb.name AS mailbox_name "
            "FROM messages m "
            "LEFT JOIN mailbox_messages mm ON mm.msg_id=m.msg_id AND mm.deleted_flag=0 "
            "LEFT JOIN mailboxes mb ON mb.mailbox_id=mm.mailbox_id "
            "WHERE m.account_id=? AND m.msg_id=? LIMIT 1",
            (account_id, msg_id),
        )
        if not row:
            raise NotFound("message not found", msg_id=msg_id)
        return self._hydrate_msg_row(row)

    def list_messages(
        self,
        account_id: str,
        *,
        mailbox_name: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        if mailbox_name:
            mb = self.get_mailbox(account_id, mailbox_name)
            rows = self.store.fetchall(
                "SELECT m.*, mm.mailbox_id, mm.uid, mm.flags_json, mm.modseq, ? AS mailbox_name "
                "FROM mailbox_messages mm JOIN messages m ON m.msg_id=mm.msg_id "
                "WHERE mm.mailbox_id=? AND mm.deleted_flag=0 ORDER BY mm.uid ASC LIMIT ? OFFSET ?",
                (mb["name"], mb["mailbox_id"], int(limit), int(offset)),
            )
        else:
            rows = self.store.fetchall(
                "SELECT m.*, mm.mailbox_id, mm.uid, mm.flags_json, mm.modseq, mb.name AS mailbox_name "
                "FROM messages m "
                "JOIN mailbox_messages mm ON mm.msg_id=m.msg_id AND mm.deleted_flag=0 "
                "JOIN mailboxes mb ON mb.mailbox_id=mm.mailbox_id "
                "WHERE m.account_id=? ORDER BY m.received_at DESC LIMIT ? OFFSET ?",
                (account_id, int(limit), int(offset)),
            )
        return [self._hydrate_msg_row(r) for r in rows]

    def search_messages(self, account_id: str, query: str, *, limit: int = 50) -> list[dict[str, Any]]:
        q = str(query or "").strip()
        if not q:
            return self.list_messages(account_id, limit=limit)
        # Safe FTS5 query quoting to avoid syntax errors on email symbols like '@' or '.'
        tokens = [t.strip('"') for t in q.split() if t.strip('"')]
        if not tokens:
            return []
        fts_expr = " AND ".join('"' + t.replace('"', '""') + '"' for t in tokens)
        rows = self.store.fetchall(
            "SELECT m.*, mm.mailbox_id, mm.uid, mm.flags_json, mm.modseq, mb.name AS mailbox_name "
            "FROM messages_fts f "
            "JOIN messages m ON m.msg_id=f.msg_id "
            "LEFT JOIN mailbox_messages mm ON mm.msg_id=m.msg_id AND mm.deleted_flag=0 "
            "LEFT JOIN mailboxes mb ON mb.mailbox_id=mm.mailbox_id "
            "WHERE f.account_id=? AND messages_fts MATCH ? "
            "ORDER BY m.received_at DESC LIMIT ?",
            (account_id, fts_expr, int(limit)),
        )
        return [self._hydrate_msg_row(r) for r in rows]

    def update_flags(
        self,
        account_id: str,
        msg_id: str,
        *,
        add: list[str] | None = None,
        remove: list[str] | None = None,
        replace: list[str] | None = None,
    ) -> dict[str, Any]:
        self.get_message(account_id, msg_id)
        with self.store.tx() as conn:
            row = conn.execute(
                "SELECT mailbox_id, uid, flags_json FROM mailbox_messages WHERE msg_id=? AND deleted_flag=0 LIMIT 1",
                (msg_id,),
            ).fetchone()
            if not row:
                raise NotFound("mailbox link not found", msg_id=msg_id)
            cur = set(json.loads(row["flags_json"] or "[]"))
            if replace is not None:
                cur = set(replace)
            if add:
                cur.update(add)
            if remove:
                cur.difference_update(remove)
            modseq = self.store.next_modseq(conn)
            conn.execute(
                "UPDATE mailbox_messages SET flags_json=?, modseq=? WHERE mailbox_id=? AND uid=?",
                (MailStore.dumps(sorted(cur)), modseq, row["mailbox_id"], row["uid"]),
            )
        return self.get_message(account_id, msg_id)

    def move_message(self, account_id: str, msg_id: str, target_mailbox: str) -> dict[str, Any]:
        msg = self.get_message(account_id, msg_id)
        dst = self.get_mailbox(account_id, target_mailbox)
        if msg.get("mailbox_id") == dst["mailbox_id"]:
            return msg
        with self.store.tx() as conn:
            cur_flags = MailStore.dumps(msg.get("flags") or [])
            modseq = self.store.next_modseq(conn)
            conn.execute(
                "UPDATE mailbox_messages SET deleted_flag=1, modseq=? WHERE msg_id=? AND deleted_flag=0",
                (modseq, msg_id),
            )
            uid_row = conn.execute("SELECT uidnext FROM mailboxes WHERE mailbox_id=?", (dst["mailbox_id"],)).fetchone()
            uid = int(uid_row["uidnext"])
            conn.execute("UPDATE mailboxes SET uidnext=uidnext+1 WHERE mailbox_id=?", (dst["mailbox_id"],))
            conn.execute(
                "INSERT INTO mailbox_messages(mailbox_id, uid, msg_id, flags_json, modseq, deleted_flag, added_at) "
                "VALUES (?,?,?,?,?,0,?)",
                (dst["mailbox_id"], uid, msg_id, cur_flags, modseq, utc_now()),
            )
        self._notify_idle(account_id)
        return self.get_message(account_id, msg_id)

    def expunge_mailbox(self, account_id: str, mailbox_name: str) -> list[int]:
        mb = self.get_mailbox(account_id, mailbox_name)
        removed_uids: list[int] = []
        with self.store.tx() as conn:
            rows = conn.execute(
                "SELECT uid, msg_id, flags_json FROM mailbox_messages WHERE mailbox_id=? AND deleted_flag=0 ORDER BY uid ASC",
                (mb["mailbox_id"],),
            ).fetchall()
            for r in rows:
                flags = json.loads(r["flags_json"] or "[]")
                if "\\Deleted" in flags:
                    removed_uids.append(int(r["uid"]))
                    modseq = self.store.next_modseq(conn)
                    conn.execute(
                        "UPDATE mailbox_messages SET deleted_flag=1, modseq=? WHERE mailbox_id=? AND uid=?",
                        (modseq, mb["mailbox_id"], r["uid"]),
                    )
                    still = conn.execute(
                        "SELECT 1 FROM mailbox_messages WHERE msg_id=? AND deleted_flag=0 LIMIT 1",
                        (r["msg_id"],),
                    ).fetchone()
                    if not still:
                        conn.execute("DELETE FROM messages_fts WHERE msg_id=?", (r["msg_id"],))
                        conn.execute("DELETE FROM messages WHERE msg_id=?", (r["msg_id"],))
        return removed_uids

    def append_message(
        self,
        account_id: str,
        *,
        mailbox_name: str = "INBOX",
        raw_bytes: bytes,
        flags: list[str] | None = None,
        security_level: str = SEC_STANDARD_TLS,
    ) -> dict[str, Any]:
        acc = self.get_account(account_id)
        if self.lookup_pair_by_domain(acc["domain_name"]) is not None and mailbox_name.upper() != "DRAFTS":
            raise Forbidden("pair subdomain mailboxes reject IMAP APPEND outside Drafts; Letters must be HPKE-sealed via API")
        return self._store_parsed_message(
            account_id=account_id,
            mailbox_name=mailbox_name,
            raw_bytes=raw_bytes,
            security_level=security_level,
            transport_protocol="imap_append",
            flags=flags or [],
        )

    # ----- Inbound SMTP / MTA Pipeline -----
    def is_local_domain(self, domain: str) -> bool:
        dom = normalize_domain(domain)
        return bool(self.store.fetchone("SELECT 1 FROM mail_domains WHERE domain_name=? AND status='active'", (dom,)))

    def receive_smtp_message(
        self,
        *,
        mail_from: str,
        rcpt_tos: list[str],
        raw_bytes: bytes,
        peer_ip: str = "127.0.0.1",
        helo_host: str = "localhost",
        tls_active: bool = False,
        authenticated_account: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        # Validate CRLF / address syntax
        if len(raw_bytes) > self.max_message_bytes:
            raise SecurityError(
                "message exceeds MAX_MESSAGE_BYTES",
                size=len(raw_bytes),
                limit=self.max_message_bytes,
                code="552 5.3.4",
            )
        assert_safe_rfc5322_headers(raw_bytes)
        if peer_ip:
            self.check_rate_limit(f"smtp_msg_ip:{peer_ip}", limit=self.ip_rate_limit_per_min)
        if authenticated_account is not None:
            self.check_rate_limit(
                f"smtp_user:{authenticated_account['account_id']}",
                limit=self.user_rate_limit_per_min,
            )
        norm_from = normalize_email(mail_from) if mail_from else ""
        norm_rcpts = [normalize_email(r) for r in rcpt_tos]
        if not norm_rcpts:
            raise ValidationError("no recipients")

        # Anti-open-relay & anti-spoofing checks
        local_rcpts: list[str] = []
        external_rcpts: list[str] = []
        for r in norm_rcpts:
            _, rdom = split_email(r)
            if self.is_local_domain(rdom):
                local_rcpts.append(r)
            else:
                external_rcpts.append(r)

        if external_rcpts and authenticated_account is None:
            self.audit(norm_from or peer_ip, "mail.smtp.relay_deny", ",".join(external_rcpts), result="deny")
            raise Forbidden("Relaying denied (authentication required)", code="550 5.7.1")

        if authenticated_account is not None:
            if norm_from and norm_from != authenticated_account["email_address"]:
                raise Forbidden("Sender address does not match authenticated account", code="553 5.7.1")

        sender_for_pair = (
            authenticated_account["email_address"] if authenticated_account is not None else (norm_from or "")
        )
        self.enforce_pair_transport_policy(
            sender=sender_for_pair,
            recipients=norm_rcpts,
            channel="smtp",
        )

        # Parse & validate MIME + attachment safety
        parsed = parse_rfc5322(raw_bytes)
        if authenticated_account is not None and parsed.from_addr != authenticated_account["email_address"]:
            raise Forbidden("Header From spoofing denied", code="553 5.7.1")
        self.enforce_pair_transport_policy(
            sender=sender_for_pair,
            recipients=norm_rcpts,
            channel="smtp",
            header_from=parsed.from_addr,
        )

        delivered_ids: list[str] = []
        queued_jobs: list[str] = []

        # Local inbound delivery runs full SPF + DKIM + DMARC + spam/quarantine pipeline
        if local_rcpts:
            env_dom = split_email(norm_from)[1] if norm_from else ""
            hdr_dom = split_email(parsed.from_addr)[1]
            auth_res = self.auth.authenticate_inbound(
                raw_bytes=raw_bytes,
                peer_ip=peer_ip,
                helo_host=helo_host,
                envelope_from=norm_from or parsed.from_addr,
                header_from=parsed.from_addr,
            )
            att_flags = [f for a in parsed.attachments for f in a.flags]
            verdict = score_inbound_spam_and_quarantine(
                spf_result=auth_res["spf"]["result"],
                dkim_result=auth_res["dkim"]["result"],
                dmarc_result=auth_res["dmarc"]["result"],
                dmarc_policy=auth_res["dmarc"]["policy"],
                subject=parsed.subject,
                text_body=parsed.text_body,
                attachment_flags=att_flags,
                header_from_domain=hdr_dom,
                envelope_from_domain=env_dom,
            )
            if verdict["action"] == "reject":
                self.audit(parsed.from_addr, "mail.inbound.dmarc_reject", ",".join(local_rcpts), result="reject", detail=verdict)
                raise SecurityError("Message rejected by DMARC policy (p=reject)", code="550 5.7.1", auth=auth_res)

            # Prepend Authentication-Results header cleanly
            ar_line = auth_res["authentication_results_header"].encode("utf-8") + b"\r\n"
            stamped_raw = ar_line + raw_bytes
            sec_lvl = SEC_STANDARD_TLS if tls_active else SEC_STANDARD_CLEAR
            proto = "smtps/starttls" if tls_active else "smtp"
            target_folder = "Junk" if verdict["action"] == "quarantine" else "INBOX"
            flags = ["$Quarantined"] if verdict["action"] == "quarantine" else []

            for rcpt in local_rcpts:
                acc_row = self.store.fetchone(
                    "SELECT account_id, status FROM mail_accounts WHERE email_address=?", (rcpt,)
                )
                if not acc_row or acc_row["status"] != "active":
                    raise NotFound(f"Recipient mailbox unavailable: {rcpt}", code="550 5.1.1")
                stored = self._store_parsed_message(
                    account_id=acc_row["account_id"],
                    mailbox_name=target_folder,
                    raw_bytes=stamped_raw,
                    security_level=sec_lvl,
                    transport_protocol=proto,
                    flags=flags,
                    auth_results=auth_res,
                    spam_score=verdict["score"],
                    quarantined=(verdict["action"] == "quarantine"),
                )
                delivered_ids.append(stored["msg_id"])

        # Authenticated external submission -> DKIM sign + store in Sent + enqueue for SMTP delivery
        if external_rcpts and authenticated_account is not None:
            _, sdom = split_email(authenticated_account["email_address"])
            signed_raw, dkim_meta = self.auth.sign_message(sdom, raw_bytes)
            sec_lvl = SEC_STANDARD_TLS if tls_active else SEC_STANDARD_CLEAR
            sent_msg = self._store_parsed_message(
                account_id=authenticated_account["account_id"],
                mailbox_name="Sent",
                raw_bytes=signed_raw,
                security_level=sec_lvl,
                transport_protocol="smtp_submit",
                flags=["\\Seen"],
                auth_results={"dkim_signed": dkim_meta},
            )
            by_dom: dict[str, list[str]] = {}
            for r in external_rcpts:
                _, rdom = split_email(r)
                by_dom.setdefault(rdom, []).append(r)
            for tdom, rlist in by_dom.items():
                jid = self._enqueue_outbound(
                    tenant_id=authenticated_account["tenant_id"],
                    account_id=authenticated_account["account_id"],
                    msg_id=sent_msg["msg_id"],
                    from_addr=authenticated_account["email_address"],
                    rcpts=rlist,
                    target_domain=tdom,
                    raw_bytes=signed_raw,
                )
                queued_jobs.append(jid)

        return {"ok": True, "delivered_msg_ids": delivered_ids, "queued_jobs": queued_jobs}

    # ----- Outbound Queue & Real SMTP Client Delivery -----
    def _enqueue_outbound(
        self,
        *,
        tenant_id: str,
        account_id: str,
        msg_id: str,
        from_addr: str,
        rcpts: list[str],
        target_domain: str,
        raw_bytes: bytes,
        initial_state: str = "queued",
    ) -> str:
        blob_id = self.store_blob(
            account_id=account_id,
            tenant_id=tenant_id,
            content_type="message/rfc822",
            filename="outbound.eml",
            data=raw_bytes,
        )
        job_id = new_id("mjob-")
        now_iso = utc_now()
        self.store.execute(
            "INSERT INTO outbound_queue(job_id, tenant_id, account_id, msg_id, from_addr, rcpt_addrs_json, "
            "target_domain, raw_blob_id, route_mode, state, attempts, max_attempts, next_attempt_at, last_error, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?,?, 'smtp', ?, 0, 5, ?, '', ?, ?)",
            (
                job_id,
                tenant_id,
                account_id,
                msg_id,
                from_addr,
                MailStore.dumps(rcpts),
                target_domain,
                blob_id,
                initial_state,
                time.time(),
                now_iso,
                now_iso,
            ),
        )
        return job_id

    def list_queue(self, *, account_id: str | None = None) -> list[dict[str, Any]]:
        if account_id:
            rows = self.store.fetchall(
                "SELECT * FROM outbound_queue WHERE account_id=? ORDER BY created_at DESC", (account_id,)
            )
        else:
            rows = self.store.fetchall("SELECT * FROM outbound_queue ORDER BY created_at DESC")
        for r in rows:
            r["rcpt_addrs"] = json.loads(r.pop("rcpt_addrs_json"))
        return rows

    def _deliver_via_relay(self, *, from_addr: str, rcpts: list[str], target_domain: str, raw_bytes: bytes) -> str:
        if self.relay is None:
            raise SmtpTemporaryError("outbound relay is not configured")
        if self.dns_mode in ("public", "hybrid") and not self.is_local_domain(target_domain):
            try:
                mxs = self.dns.query_mx(target_domain)
            except DnsTemporaryError as exc:
                raise SmtpTemporaryError(f"temporary MX lookup failure for {target_domain}: {exc}") from exc
            except DnsPermanentError as exc:
                raise SmtpPermanentError(f"no usable MX for {target_domain}: {exc}") from exc
            if not mxs:
                raise SmtpPermanentError(f"no MX record for {target_domain}")
        return self.relay.deliver(from_addr=from_addr, rcpts=rcpts, raw_bytes=raw_bytes)

    def _deliver_via_smtp(self, *, from_addr: str, rcpts: list[str], target_domain: str, raw_bytes: bytes) -> str:
        # Production / configured relay: external destinations leave via 587/465, never TCP 25.
        if self.relay is not None and not self.is_local_domain(target_domain):
            return self._deliver_via_relay(
                from_addr=from_addr, rcpts=rcpts, target_domain=target_domain, raw_bytes=raw_bytes
            )

        try:
            mxs = self.dns.query_mx(target_domain)
        except DnsTemporaryError as exc:
            raise SmtpTemporaryError(f"temporary MX lookup failure for {target_domain}: {exc}") from exc
        except DnsPermanentError as exc:
            raise SmtpPermanentError(f"no usable MX for {target_domain}: {exc}") from exc
        if not mxs:
            raise SmtpPermanentError(f"no MX record for {target_domain}")
        last_exc: Exception | None = None
        for rec in mxs:
            rd = rec["rdata"] if isinstance(rec["rdata"], dict) else {"host": str(rec["rdata"]), "port": 25}
            host = str(rd.get("ip") or rd.get("host") or "127.0.0.1")
            sni_host = str(rd.get("host") or target_domain)
            default_port = 25 if self.dns_mode in ("public", "hybrid") else 2525
            port = int(rd.get("port") or default_port)
            tls_mode = str(rd.get("tls_mode") or "starttls")
            try:
                ctx = ssl.create_default_context()
                ca_list = list(self._extra_ca_files)
                if self.dns.shared_hub is not None:
                    ca_list.extend(self.dns.shared_hub.trusted_ca_files())
                if self.relay_config is not None:
                    ca_list.extend(self.relay_config.extra_ca_files)
                for ca in ca_list:
                    if Path(ca).exists():
                        ctx.load_verify_locations(cafile=ca)
                with smtplib.SMTP(timeout=8.0) as client:
                    client._host = sni_host  # noqa: SLF001
                    client.connect(host, port)
                    # Keep SNI/hostname check against the MX hostname, not the raw IP.
                    client._host = sni_host  # noqa: SLF001
                    client.ehlo(self.hostname)
                    if tls_mode != "clear" and client.has_extn("starttls"):
                        client.starttls(context=ctx)
                        client.ehlo(self.hostname)
                        used_tls = True
                    else:
                        if tls_mode == "require_tls":
                            raise RuntimeError("remote MX lacks required STARTTLS")
                        used_tls = False
                    client.sendmail(from_addr, rcpts, raw_bytes)
                    return SEC_STANDARD_TLS if used_tls else SEC_STANDARD_CLEAR
            except Exception as exc:
                last_exc = exc
        kind = classify_smtp_failure(last_exc) if last_exc is not None else "temporary"
        msg = f"SMTP delivery failed to {target_domain}: {last_exc}"
        if kind == "permanent":
            raise SmtpPermanentError(msg)
        raise SmtpTemporaryError(msg)

    def _emit_dsn_bounce(self, job: dict[str, Any], error_msg: str) -> None:
        try:
            acc = self.get_account(job["account_id"])
            raw, _, _ = build_rfc5322(
                from_addr=f"mailer-daemon@{acc['domain_name']}",
                from_name="V-Mail Delivery Subsystem",
                to_addrs=[acc["email_address"]],
                subject=f"Undelivered Mail Returned to Sender ({job['target_domain']})",
                text_body=(
                    f"Your message to {job['rcpt_addrs_json']} could not be delivered after "
                    f"{job['attempts']} attempts.\nLast error: {error_msg}\nJob ID: {job['job_id']}\n"
                ),
            )
            self._store_parsed_message(
                account_id=acc["account_id"],
                mailbox_name="INBOX",
                raw_bytes=raw,
                security_level=SEC_LOCAL,
                transport_protocol="internal_dsn",
                flags=[],
            )
        except Exception:
            pass

    def process_queue_once(
        self,
        *,
        now: float | None = None,
        backoff_base_s: float = 0.5,
        job_ids: list[str] | None = None,
    ) -> dict[str, int]:
        with self._queue_lock:
            ts = float(now if now is not None else time.time())
            if job_ids:
                placeholders = ",".join("?" for _ in job_ids)
                due = self.store.fetchall(
                    f"SELECT * FROM outbound_queue WHERE job_id IN ({placeholders}) "
                    "AND state IN ('direct','queued','retry_wait') ORDER BY created_at ASC",
                    tuple(job_ids),
                )
            else:
                due = self.store.fetchall(
                    "SELECT * FROM outbound_queue WHERE state IN ('queued','retry_wait') AND next_attempt_at <= ? ORDER BY created_at ASC",
                    (ts,),
                )
            sent = 0
            retried = 0
            failed = 0
            for job in due:
                rcpts = json.loads(job["rcpt_addrs_json"])
                blob = self.get_blob(job["account_id"], job["raw_blob_id"])
                attempts = int(job["attempts"]) + 1
                try:
                    sec_used = self._deliver_via_smtp(
                        from_addr=job["from_addr"],
                        rcpts=rcpts,
                        target_domain=job["target_domain"],
                        raw_bytes=blob["data"],
                    )
                    self.store.execute(
                        "UPDATE outbound_queue SET state='sent', attempts=?, last_error='', updated_at=? WHERE job_id=?",
                        (attempts, utc_now(), job["job_id"]),
                    )
                    self.store.execute(
                        "UPDATE messages SET security_level=? WHERE msg_id=?",
                        (sec_used, job["msg_id"]),
                    )
                    self.audit(job["from_addr"], "mail.smtp.delivered", job["target_domain"], tenant_id=job["tenant_id"], detail={"job_id": job["job_id"], "security_level": sec_used})
                    sent += 1
                except Exception as exc:
                    err_str = str(exc)[:300]
                    permanent = isinstance(exc, SmtpPermanentError) or classify_smtp_failure(exc) == "permanent"
                    if permanent or attempts >= int(job["max_attempts"]):
                        self.store.execute(
                            "UPDATE outbound_queue SET state='failed_permanent', attempts=?, last_error=?, updated_at=? WHERE job_id=?",
                            (attempts, err_str, utc_now(), job["job_id"]),
                        )
                        job["attempts"] = attempts
                        self._emit_dsn_bounce(job, err_str)
                        self.audit(job["from_addr"], "mail.smtp.bounce", job["target_domain"], tenant_id=job["tenant_id"], result="fail", detail={"job_id": job["job_id"]})
                        failed += 1
                    else:
                        delay = backoff_base_s * (2 ** (attempts - 1))
                        self.store.execute(
                            "UPDATE outbound_queue SET state='retry_wait', attempts=?, next_attempt_at=?, last_error=?, updated_at=? WHERE job_id=?",
                            (attempts, time.time() + delay, err_str, utc_now(), job["job_id"]),
                        )
                        retried += 1
            return {"processed": len(due), "sent": sent, "retried": retried, "failed": failed}

    def start_worker(self, *, interval_s: float = 0.25) -> None:
        if self._worker_thread and self._worker_thread.is_alive():
            return
        with self._queue_lock:
            self.store.execute("UPDATE outbound_queue SET state='queued' WHERE state='direct'")
        self._worker_stop.clear()

        def _loop() -> None:
            while not self._worker_stop.is_set():
                try:
                    self.process_queue_once()
                except Exception:
                    pass
                self._worker_stop.wait(interval_s)

        self._worker_thread = threading.Thread(target=_loop, daemon=True, name="vmail-queue-worker")
        self._worker_thread.start()

    def stop_worker(self) -> None:
        self._worker_stop.set()
        if self._worker_thread and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=3.0)
        self._worker_thread = None
        self.stop_tls_watcher()

    # ----- 7.0.3 Dual-System Fusion: Email <-> Veltrix Federation -----
    def _find_active_treaty_for_domain(self, target_domain_id: str) -> str | None:
        if self.treaty is None or not target_domain_id:
            return None
        try:
            local = self.treaty.local_node()
            if local["domain_id"] == target_domain_id:
                return None
            for t in self.treaty.negotiation.list_treaties():
                if t.get("status") == "active":
                    full_t = self.treaty.negotiation.get_treaty(t["treaty_id"])
                    if target_domain_id in (full_t.get("participant_domain_ids") or []):
                        return str(t["treaty_id"])
        except Exception:
            return None
        return None

    def resolve_route(
        self,
        recipient: str,
        *,
        sender_account_id: str | None = None,
        policy_override: str | None = None,
        requested_security: str | None = None,
    ) -> dict[str, Any]:
        """Resolve whether recipient routes via FEDERATION HPKE E2EE or STANDARD SMTP/JMAP."""
        if requested_security and requested_security.upper() in ("MLS", "FEDERATION MLS E2EE", "MLS E2EE"):
            return {
                "recipient": recipient,
                "channel": "unavailable",
                "security_level": SEC_FEDERATION_MLS_E2EE,
                "available": False,
                "errno": "E_NOSYS",
                "reason": "MLS E2EE requires OpenMLS group tree state unavailable on VOS EL0 / unconfigured endpoint",
            }

        sender_acc = self.get_account(sender_account_id) if sender_account_id else None
        policy = policy_override or (sender_acc["routing_policy"] if sender_acc else "auto")
        if policy not in ROUTING_POLICIES:
            raise ValidationError("invalid routing policy", policy=policy)

        norm_rcpt = normalize_email(recipient) if "@" in recipient else recipient.strip()
        pair_route = self._resolve_pair_route(norm_rcpt, sender_acc)
        if pair_route is not None:
            return pair_route
        peer_identity_id: str | None = None
        peer_domain_id: str | None = None
        peer_hpke_pk: str | None = None
        peer_domain_name: str | None = None

        # 1. Check local MailStore binding first
        acc_row = self.store.fetchone(
            "SELECT * FROM mail_accounts WHERE (email_address=? OR identity_id=?) AND status='active'",
            (norm_rcpt.lower(), norm_rcpt),
        )
        if acc_row:
            peer_identity_id = acc_row.get("identity_id")
            peer_hpke_pk = acc_row.get("vault_hpke_pk")
            peer_domain_name = acc_row.get("domain_name")
            drow = self.store.fetchone("SELECT domain_id FROM mail_domains WHERE domain_name=?", (peer_domain_name,))
            if drow:
                peer_domain_id = drow.get("domain_id")

        # 2. If not bound locally, check Identity + Vault + Treaty directory
        if not peer_identity_id and self.identity is not None:
            try:
                if norm_rcpt.startswith("id-"):
                    ident = self.identity.get_identity(norm_rcpt)
                    peer_identity_id = ident["identity_id"]
                else:
                    # Check identity metadata email match if present
                    rows = self.identity.store.execute_all(
                        "SELECT * FROM identities WHERE lifecycle_status='active'"
                    )
                    for r in rows:
                        meta = json.loads(r["metadata"] or "{}") if r["metadata"] else {}
                        if str(meta.get("email") or "").lower() == norm_rcpt.lower():
                            peer_identity_id = r["identity_id"]
                            break
            except Exception:
                pass

        if peer_identity_id and self._is_identity_revoked(peer_identity_id):
            peer_identity_id = None
            peer_hpke_pk = None

        if peer_identity_id and not peer_hpke_pk and self.vault is not None:
            try:
                for k in self.vault.list_public_keys(peer_identity_id):
                    if k.get("algorithm") == "X25519" and (k.get("key_status") or k.get("status")) == "active":
                        peer_hpke_pk = str(k["public_key"])
                        peer_domain_id = peer_domain_id or k.get("domain_id")
                        break
            except Exception:
                pass

        # 2b. Query active trusted Treaty peer nodes for remote Federation identity/HPKE key
        remote_treaty_id: str | None = None
        if not (peer_identity_id and peer_hpke_pk) and self.treaty is not None and policy != "standard_only":
            try:
                from urllib.parse import quote as _url_quote

                local_node_id = self.treaty.local_node()["domain_id"]
                for t in self.treaty.negotiation.list_treaties():
                    if t.get("status") != "active":
                        continue
                    full_t = self.treaty.negotiation.get_treaty(t["treaty_id"])
                    for part_dom in full_t.get("participant_domain_ids") or []:
                        if part_dom == local_node_id:
                            continue
                        peer = self.treaty.discovery.get_peer(part_dom)
                        if not peer:
                            continue
                        url = (
                            peer["gateway_endpoint"].rstrip("/")
                            + f"/federation/v1/mail-directory?q={_url_quote(norm_rcpt)}"
                        )
                        try:
                            info = self.treaty.transport.get(url)
                        except Exception:
                            continue
                        if info.get("revoked"):
                            peer_identity_id = None
                            peer_hpke_pk = None
                            break
                        if info.get("found") and info.get("vault_hpke_pk") and info.get("identity_id"):
                            if info.get("domain_id") and info["domain_id"] != part_dom:
                                continue
                            peer_identity_id = str(info["identity_id"])
                            peer_hpke_pk = str(info["vault_hpke_pk"])
                            peer_domain_id = str(info.get("domain_id") or part_dom)
                            peer_domain_name = info.get("domain_name")
                            remote_treaty_id = str(t["treaty_id"])
                            break
                    if peer_identity_id and peer_hpke_pk:
                        break
            except Exception:
                pass

        # 3. Check Treaty / local domain eligibility
        treaty_id = remote_treaty_id or self._find_active_treaty_for_domain(peer_domain_id or "")
        local_dom_id = None
        if self.treaty is not None:
            try:
                local_dom_id = self.treaty.local_node()["domain_id"]
            except Exception:
                pass
        same_node_fed = bool(peer_identity_id and peer_hpke_pk and (peer_domain_id == local_dom_id or self.pulse is not None))
        cross_treaty_fed = bool(peer_identity_id and peer_hpke_pk and treaty_id)

        fed_eligible = (
            policy != "standard_only"
            and bool(peer_identity_id and peer_hpke_pk)
            and (cross_treaty_fed or same_node_fed or acc_row is not None)
        )

        if fed_eligible:
            return {
                "recipient": norm_rcpt,
                "channel": "federation_hpke_e2ee",
                "security_level": SEC_FEDERATION_HPKE_E2EE,
                "available": True,
                "peer_identity_id": peer_identity_id,
                "peer_domain_id": peer_domain_id,
                "peer_hpke_pk": peer_hpke_pk,
                "treaty_id": treaty_id,
                "local_domain_id": local_dom_id,
            }

        if policy == "federation_required":
            return {
                "recipient": norm_rcpt,
                "channel": "unavailable",
                "security_level": SEC_FEDERATION_HPKE_E2EE,
                "available": False,
                "errno": "E_PERM",
                "reason": "recipient has no active verified Veltrix Federation HPKE route",
            }

        # Standard email fallback
        _, rdom = split_email(norm_rcpt) if "@" in norm_rcpt else ("", "")
        local_delivery = bool(rdom and self.is_local_domain(rdom))
        mx_list = self.dns.query_mx(rdom) if rdom else []
        tls_expected = local_delivery or any(
            (m.get("rdata") or {}).get("tls_mode", "starttls") != "clear" for m in mx_list
        )
        return {
            "recipient": norm_rcpt,
            "channel": "standard_local" if local_delivery else "standard_smtp",
            "security_level": SEC_STANDARD_TLS if tls_expected else SEC_STANDARD_CLEAR,
            "available": True,
            "local_delivery": local_delivery,
            "mx_records": mx_list,
        }

    def send_smart(
        self,
        *,
        sender_account_id: str,
        to_addrs: list[str],
        cc_addrs: list[str] | None = None,
        subject: str,
        text_body: str = "",
        html_body: str | None = None,
        attachments: list[dict[str, Any]] | None = None,
        in_reply_to: str | None = None,
        references: list[str] | None = None,
        policy_override: str | None = None,
        requested_security: str | None = None,
        hpke_envelope: dict[str, Any] | None = None,
        deliver_immediately: bool = False,
    ) -> dict[str, Any]:
        sender = self.assert_tenant_access(sender_account_id, None)
        self.check_rate_limit(f"send:{sender['account_id']}")

        if requested_security and requested_security.upper() in ("MLS", "FEDERATION MLS E2EE", "MLS E2EE"):
            raise UnavailableError(
                "FEDERATION MLS E2EE is unavailable on VOS EL0 / unconfigured MLS endpoint",
                errno="E_NOSYS",
                security_level=SEC_FEDERATION_MLS_E2EE,
            )

        norm_tos = [normalize_email(a) if "@" in a else a.strip() for a in to_addrs]
        norm_ccs = [normalize_email(a) for a in (cc_addrs or [])]
        if not norm_tos:
            raise ValidationError("at least one recipient required")

        pair_result = self._maybe_send_pair_letter(
            sender=sender,
            to_addrs=norm_tos,
            cc_addrs=norm_ccs,
            subject=subject,
            text_body=text_body,
            html_body=html_body,
            attachments=attachments,
            hpke_envelope=hpke_envelope,
        )
        if pair_result is not None:
            return pair_result

        # Single-recipient federation HPKE route check when applicable
        if len(norm_tos) == 1 and not norm_ccs:
            route = self.resolve_route(
                norm_tos[0],
                sender_account_id=sender["account_id"],
                policy_override=policy_override,
                requested_security=requested_security,
            )
            if not route["available"]:
                raise Forbidden(route.get("reason") or "route unavailable", route=route)

            if route["channel"] == "federation_hpke_e2ee":
                if hpke_envelope is not None:
                    return self._send_via_federation_hpke(
                        sender=sender,
                        route=route,
                        subject=subject,
                        text_body=text_body,
                        hpke_envelope=hpke_envelope,
                    )
                eff_policy = policy_override or sender["routing_policy"]
                if eff_policy == "federation_required" or (
                    requested_security and "HPKE" in requested_security.upper()
                ):
                    raise SecurityError(
                        "FEDERATION HPKE E2EE requires endpoint-sealed hpke_envelope (server never fabricates E2EE on plaintext)"
                    )
                # Plaintext caller under auto/federation_preferred falls through honestly to Standard Email (TLS/CLEAR)

        # Standard Email path (RFC 5322 + DKIM + Local / SMTP queue)
        if hpke_envelope is not None:
            raise ValidationError("hpke_envelope only valid for FEDERATION HPKE E2EE route")

        email_tos = [normalize_email(a) for a in norm_tos]
        raw_bytes, mid, att_infos = build_rfc5322(
            from_addr=sender["email_address"],
            from_name=sender["display_name"],
            to_addrs=email_tos,
            cc_addrs=norm_ccs,
            subject=subject,
            text_body=text_body,
            html_body=html_body,
            attachments=attachments,
            in_reply_to=in_reply_to,
            references=references,
        )
        _, sdom = split_email(sender["email_address"])
        signed_raw, dkim_meta = self.auth.sign_message(sdom, raw_bytes)

        all_rcpts = email_tos + norm_ccs
        local_rcpts = [r for r in all_rcpts if self.is_local_domain(split_email(r)[1])]
        ext_rcpts = [r for r in all_rcpts if not self.is_local_domain(split_email(r)[1])]

        sent_sec = SEC_STANDARD_TLS
        if ext_rcpts:
            # Determine if any external route is clear-only
            for er in ext_rcpts:
                rinfo = self.resolve_route(er, sender_account_id=sender["account_id"], policy_override="standard_only")
                if rinfo["security_level"] == SEC_STANDARD_CLEAR:
                    sent_sec = SEC_STANDARD_CLEAR
                    break

        sent_msg = self._store_parsed_message(
            account_id=sender["account_id"],
            mailbox_name="Sent",
            raw_bytes=signed_raw,
            security_level=sent_sec,
            transport_protocol="jmap_submit",
            flags=["\\Seen"],
            auth_results={"dkim_signed": dkim_meta},
        )

        local_delivered: list[str] = []
        for lr in local_rcpts:
            # Verify DKIM on self-originated local delivery
            dkim_v = self.auth.verify_dkim(signed_raw)
            r_acc = self.store.fetchone("SELECT account_id FROM mail_accounts WHERE email_address=? AND status='active'", (lr,))
            if not r_acc:
                raise NotFound(f"recipient account not found: {lr}")
            rec = self._store_parsed_message(
                account_id=r_acc["account_id"],
                mailbox_name="INBOX",
                raw_bytes=signed_raw,
                security_level=SEC_STANDARD_TLS,
                transport_protocol="local_mta",
                flags=[],
                auth_results={"dkim": dkim_v, "spf": {"result": "pass"}, "dmarc": {"result": "pass"}},
            )
            local_delivered.append(rec["msg_id"])

        queued_jobs: list[str] = []
        by_dom: dict[str, list[str]] = {}
        for er in ext_rcpts:
            by_dom.setdefault(split_email(er)[1], []).append(er)
        for tdom, rlist in by_dom.items():
            jid = self._enqueue_outbound(
                tenant_id=sender["tenant_id"],
                account_id=sender["account_id"],
                msg_id=sent_msg["msg_id"],
                from_addr=sender["email_address"],
                rcpts=rlist,
                target_domain=tdom,
                raw_bytes=signed_raw,
                initial_state="direct" if deliver_immediately else "queued",
            )
            queued_jobs.append(jid)

        delivery_summary = None
        if deliver_immediately and queued_jobs:
            delivery_summary = self.process_queue_once(job_ids=queued_jobs)

        self.audit(
            sender["email_address"],
            "mail.send.standard",
            ",".join(all_rcpts),
            tenant_id=sender["tenant_id"],
            detail={"msg_id": sent_msg["msg_id"], "security_level": sent_sec, "attachments": len(att_infos)},
        )
        return {
            "ok": True,
            "channel": "standard_smtp" if ext_rcpts else "standard_local",
            "security_level": sent_sec,
            "sent_message": sent_msg,
            "local_delivered": local_delivered,
            "queued_jobs": queued_jobs,
            "delivery_summary": delivery_summary,
        }

    def _send_via_federation_hpke(
        self,
        *,
        sender: dict[str, Any],
        route: dict[str, Any],
        subject: str,
        text_body: str,
        hpke_envelope: dict[str, Any] | None,
    ) -> dict[str, Any]:
        # Endpoint-owned HPKE invariant: server NEVER seals plaintext on behalf of endpoints.
        if hpke_envelope is None:
            raise SecurityError(
                "FEDERATION HPKE E2EE requires endpoint-sealed hpke_envelope (server never fabricates E2EE on plaintext)"
            )

        ct_b64 = str(hpke_envelope.get("ciphertext") or "")
        enc_b64 = str(hpke_envelope.get("encapsulated_key") or "")
        if not ct_b64 or not enc_b64:
            raise ValidationError("hpke_envelope missing encapsulated_key or ciphertext")

        fed_msg_id = new_id("fmail-")
        treaty_res = None
        if route.get("treaty_id") and self.treaty is not None and sender.get("identity_id"):
            treaty_res = self.treaty.send_message(
                sender["identity_id"],
                treaty_id=route["treaty_id"],
                recipient_identity_id=route["peer_identity_id"],
                encrypted_payload=ct_b64,
                message_type="vmail.hpke.v1",
                encryption_metadata={
                    "suite": hpke_envelope.get("suite") or "HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305",
                    "encapsulated_key": enc_b64,
                    "aad_b64": hpke_envelope.get("aad_b64") or "",
                    "sender_email": sender["email_address"],
                    "recipient_email": route["recipient"],
                },
                deliver=True,
            )
            fed_msg_id = treaty_res["queued"]["envelope"]["federation_message_id"]
        elif self.pulse is not None and sender.get("identity_id"):
            dom_id = route.get("peer_domain_id") or route.get("local_domain_id") or "dom-local"
            p_res = self.pulse.publish(
                sender["identity_id"],
                {
                    "message_id": fed_msg_id,
                    "sender_identity_id": sender["identity_id"],
                    "recipient_identity_id": route["peer_identity_id"],
                    "source_domain_id": dom_id,
                    "target_domain_id": dom_id,
                    "channel_type": "reliable",
                    "ciphertext": ct_b64,
                    "encryption_metadata": {
                        "suite": hpke_envelope.get("suite") or "HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305",
                        "encapsulated_key": enc_b64,
                        "aad_b64": hpke_envelope.get("aad_b64") or "",
                        "sender_email": sender["email_address"],
                        "recipient_email": route["recipient"],
                    },
                },
            )
            fed_msg_id = p_res["envelope"]["message_id"]

        # Store Sent record locally without leaking plaintext into server DB if endpoint-sealed
        stub_raw, _, _ = build_rfc5322(
            from_addr=sender["email_address"],
            to_addrs=[route["recipient"]] if "@" in route["recipient"] else [f"{route['peer_identity_id']}@federation.veltrix.test"],
            subject="[HPKE E2EE Sealed Envelope]",
            text_body="[Encrypted end-to-end with HPKE X25519/ChaCha20-Poly1305]",
            extra_headers={"X-Veltrix-Security": SEC_FEDERATION_HPKE_E2EE, "X-Veltrix-Fed-Msg-ID": fed_msg_id},
        )
        sent_msg = self._store_parsed_message(
            account_id=sender["account_id"],
            mailbox_name="Sent",
            raw_bytes=stub_raw,
            security_level=SEC_FEDERATION_HPKE_E2EE,
            transport_protocol="federation_treaty" if route.get("treaty_id") else "federation_pulse",
            flags=["\\Seen", "$VeltrixHPKE"],
            federation_msg_id=fed_msg_id,
            hpke_envelope=hpke_envelope,
        )

        # If recipient also has a local mailbox on this node, mirror sealed ciphertext envelope into INBOX
        local_delivered: list[str] = []
        r_acc = self.store.fetchone(
            "SELECT account_id FROM mail_accounts WHERE (email_address=? OR identity_id=?) AND status='active'",
            (route["recipient"].lower(), route["peer_identity_id"]),
        )
        if r_acc:
            rec_msg = self._store_parsed_message(
                account_id=r_acc["account_id"],
                mailbox_name="INBOX",
                raw_bytes=stub_raw,
                security_level=SEC_FEDERATION_HPKE_E2EE,
                transport_protocol="federation_pulse",
                flags=["$VeltrixHPKE"],
                federation_msg_id=fed_msg_id,
                hpke_envelope=hpke_envelope,
            )
            local_delivered.append(rec_msg["msg_id"])

        self.audit(
            sender["email_address"],
            "mail.send.federation_hpke",
            route["peer_identity_id"],
            tenant_id=sender["tenant_id"],
            detail={"fed_msg_id": fed_msg_id, "treaty_id": route.get("treaty_id")},
        )
        return {
            "ok": True,
            "channel": "federation_hpke_e2ee",
            "security_level": SEC_FEDERATION_HPKE_E2EE,
            "federation_message_id": fed_msg_id,
            "sent_message": sent_msg,
            "local_delivered": local_delivered,
            "treaty_delivery": treaty_res,
        }

    def ingest_federation_message(
        self,
        *,
        recipient: str,
        sender_addr_or_id: str,
        federation_msg_id: str,
        hpke_envelope: dict[str, Any],
        source_domain_id: str = "",
    ) -> dict[str, Any]:
        acc = self.get_account(recipient)
        if self._is_identity_revoked(acc.get("identity_id")):
            raise Forbidden("recipient identity revoked")
        if self.lookup_pair_by_domain(acc["domain_name"]) is not None:
            raise Forbidden("pair subdomain Letters cannot be ingested from federation relay")
        sender_norm = sender_addr_or_id if "@" in sender_addr_or_id else f"{sender_addr_or_id}@federation.veltrix.test"
        stub_raw, _, _ = build_rfc5322(
            from_addr=sender_norm,
            to_addrs=[acc["email_address"]],
            subject="[HPKE E2EE Sealed Message]",
            text_body="[Encrypted end-to-end with RFC 9180 HPKE; decrypt on endpoint]",
            extra_headers={
                "X-Veltrix-Security": SEC_FEDERATION_HPKE_E2EE,
                "X-Veltrix-Fed-Msg-ID": federation_msg_id,
                "X-Veltrix-Source-Domain": source_domain_id or "remote",
            },
        )
        return self._store_parsed_message(
            account_id=acc["account_id"],
            mailbox_name="INBOX",
            raw_bytes=stub_raw,
            security_level=SEC_FEDERATION_HPKE_E2EE,
            transport_protocol="federation_treaty",
            flags=["$VeltrixHPKE"],
            auth_results={"federation_treaty": {"result": "verified", "source_domain_id": source_domain_id}},
            federation_msg_id=federation_msg_id,
            hpke_envelope=hpke_envelope,
        )

    # ----- AURUM IV Letter pair subdomains -----
    def lookup_pair_by_domain(self, domain_name: str) -> dict[str, Any] | None:
        try:
            dom = normalize_domain(domain_name)
        except Exception:
            return None
        row = self.store.fetchone("SELECT * FROM mail_pairs WHERE pair_domain=?", (dom,))
        return dict(row) if row else None

    def lookup_pair_by_id(self, pair_id: str) -> dict[str, Any] | None:
        row = self.store.fetchone("SELECT * FROM mail_pairs WHERE pair_id=?", (pair_id,))
        return dict(row) if row else None

    def lookup_pair_for_email(self, email_address: str) -> dict[str, Any] | None:
        try:
            addr = normalize_email(email_address)
        except Exception:
            return None
        _, dom = split_email(addr)
        return self.lookup_pair_by_domain(dom)

    def list_pair_peers(self, pair_id: str) -> list[dict[str, Any]]:
        return self.store.fetchall(
            "SELECT pair_id, email_address, local_part, hpke_pk, identity_id, account_id "
            "FROM mail_pair_peers WHERE pair_id=? ORDER BY email_address ASC",
            (pair_id,),
        )

    def get_pair(self, pair_id_or_domain: str) -> dict[str, Any]:
        key = str(pair_id_or_domain or "").strip()
        row = self.lookup_pair_by_id(key)
        if row is None:
            row = self.lookup_pair_by_domain(key)
        if row is None:
            raise NotFound("pair subdomain not found", pair=key)
        row["peers"] = self.list_pair_peers(row["pair_id"])
        row["authorized_addresses"] = [p["email_address"] for p in row["peers"]]
        return row

    def get_receipt(self, receipt_id: str) -> dict[str, Any] | None:
        row = self.store.fetchone("SELECT * FROM mail_receipts WHERE receipt_id=?", (receipt_id,))
        return dict(row) if row else None

    def get_receipt_for_message(self, msg_id: str) -> dict[str, Any] | None:
        row = self.store.fetchone(
            "SELECT * FROM mail_receipts WHERE msg_id=? ORDER BY created_at DESC LIMIT 1",
            (msg_id,),
        )
        return dict(row) if row else None

    def list_receipts(self, *, pair_id: str | None = None, recipient: str | None = None) -> list[dict[str, Any]]:
        if pair_id:
            return self.store.fetchall(
                "SELECT * FROM mail_receipts WHERE pair_id=? ORDER BY created_at DESC LIMIT 200",
                (pair_id,),
            )
        if recipient:
            return self.store.fetchall(
                "SELECT * FROM mail_receipts WHERE recipient=? ORDER BY created_at DESC LIMIT 200",
                (normalize_email(recipient),),
            )
        return self.store.fetchall("SELECT * FROM mail_receipts ORDER BY created_at DESC LIMIT 200")

    def _pair_peer_addresses(self, pair: dict[str, Any]) -> set[str]:
        return {p["email_address"] for p in self.list_pair_peers(pair["pair_id"])}

    def _authorized_peer_for(self, pair: dict[str, Any], sender: str) -> str | None:
        peers = self._pair_peer_addresses(pair)
        if sender not in peers:
            return None
        others = [p for p in peers if p != sender]
        return others[0] if len(others) == 1 else None

    def enforce_pair_transport_policy(
        self,
        *,
        sender: str,
        recipients: list[str],
        channel: str,
        header_from: str | None = None,
    ) -> None:
        """Reject pair-subdomain traffic that is not strictly peer-to-peer.

        SMTP never stores pair Letters: even an authorized peer is rejected so
        plaintext cannot land in SQLite. REST/JMAP Letters are enforced separately.
        """
        sender_norm = ""
        if sender:
            try:
                sender_norm = normalize_email(sender)
            except Exception:
                sender_norm = ""
        if header_from:
            try:
                hdr = normalize_email(header_from)
            except Exception as exc:
                raise Forbidden("invalid header From for pair delivery", code="550 5.7.1") from exc
        else:
            hdr = sender_norm

        sender_pair = self.lookup_pair_for_email(sender_norm) if sender_norm else None
        if sender_pair is not None:
            if sender_pair["status"] != PAIR_STATUS_ACTIVE:
                self.audit(sender_norm or "unknown", "mail.pair.send_deny", sender_pair["pair_domain"], result="deny")
                raise Forbidden("pair subdomain is unbound; outbound delivery blocked", code="550 5.7.1")
            allowed = self._authorized_peer_for(sender_pair, sender_norm)
            for rcpt in recipients:
                rcpt_n = normalize_email(rcpt)
                if allowed is None or rcpt_n != allowed:
                    self.audit(sender_norm, "mail.pair.outbound_deny", rcpt_n, result="deny")
                    raise Forbidden(
                        "pair address may only send to its authorized peer",
                        code="550 5.7.1",
                    )
            if channel == "smtp":
                raise Forbidden(
                    "pair Letters require an endpoint-sealed HPKE envelope via JMAP/REST",
                    code="550 5.7.1",
                )

        for rcpt in recipients:
            rcpt_n = normalize_email(rcpt)
            pair = self.lookup_pair_for_email(rcpt_n)
            if pair is None:
                try:
                    _, rdom = split_email(rcpt_n)
                except Exception:
                    continue
                revoked = self.store.fetchone(
                    "SELECT * FROM mail_pairs WHERE pair_domain=? AND status=?",
                    (rdom, PAIR_STATUS_REVOKED),
                )
                if revoked:
                    raise Forbidden("pair subdomain is unbound; inbound delivery blocked", code="550 5.7.1")
                continue
            if pair["status"] != PAIR_STATUS_ACTIVE:
                self.audit(sender_norm or "unknown", "mail.pair.inbound_deny", rcpt_n, result="deny")
                raise Forbidden("pair subdomain is unbound; inbound delivery blocked", code="550 5.7.1")
            peers = self._pair_peer_addresses(pair)
            if rcpt_n not in peers:
                raise Forbidden("recipient is not an authorized pair peer", code="550 5.7.1")
            if sender_norm not in peers or hdr not in peers or sender_norm == rcpt_n or hdr != sender_norm:
                self.audit(sender_norm or "unknown", "mail.pair.inbound_deny", rcpt_n, result="deny")
                raise Forbidden(
                    "pair subdomain accepts mail only from the authorized peer",
                    code="550 5.7.1",
                )
            if channel == "smtp":
                raise Forbidden(
                    "pair Letters require an endpoint-sealed HPKE envelope via JMAP/REST",
                    code="550 5.7.1",
                )

    def pair_smtp_rcpt_denial(
        self,
        *,
        mail_from: str,
        rcpt: str,
        authenticated_account: dict[str, Any] | None,
    ) -> str | None:
        sender = ""
        if authenticated_account is not None:
            sender = authenticated_account["email_address"]
        elif mail_from:
            sender = mail_from
        try:
            self.enforce_pair_transport_policy(sender=sender, recipients=[rcpt], channel="smtp")
        except Forbidden as exc:
            return f"{exc.detail.get('code') or '550 5.7.1'} {exc.message}"
        except (ValidationError, SecurityError) as exc:
            return f"550 5.7.1 {exc.message}"
        return None

    def _resolve_pair_route(
        self,
        recipient: str,
        sender_acc: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        if "@" not in recipient:
            return None
        pair = self.lookup_pair_for_email(recipient)
        sender_pair = self.lookup_pair_by_domain(sender_acc["domain_name"]) if sender_acc else None
        if pair is None and sender_pair is None:
            try:
                _, rdom = split_email(recipient)
            except Exception:
                return None
            if not self.store.fetchone("SELECT 1 FROM mail_pairs WHERE pair_domain=?", (rdom,)):
                if sender_acc is None or not self.store.fetchone(
                    "SELECT 1 FROM mail_pairs WHERE pair_domain=?", (sender_acc["domain_name"],)
                ):
                    return None
        if sender_acc is None:
            return {
                "recipient": recipient,
                "channel": "unavailable",
                "security_level": SEC_FEDERATION_HPKE_E2EE,
                "available": False,
                "errno": "E_PERM",
                "reason": "pair Letter routing requires an authenticated pair sender",
            }
        try:
            self.enforce_pair_transport_policy(
                sender=sender_acc["email_address"],
                recipients=[recipient],
                channel="api",
            )
        except Forbidden as exc:
            return {
                "recipient": recipient,
                "channel": "unavailable",
                "security_level": SEC_FEDERATION_HPKE_E2EE,
                "available": False,
                "errno": "E_PERM",
                "reason": exc.message,
            }
        peer_row = self.store.fetchone(
            "SELECT hpke_pk, identity_id, email_address FROM mail_pair_peers WHERE email_address=?",
            (normalize_email(recipient),),
        )
        active_pair = pair or sender_pair or self.lookup_pair_for_email(sender_acc["email_address"])
        return {
            "recipient": normalize_email(recipient),
            "channel": "pair_letter_hpke",
            "security_level": SEC_FEDERATION_HPKE_E2EE,
            "available": True,
            "pair_id": active_pair["pair_id"] if active_pair else None,
            "pair_domain": active_pair["pair_domain"] if active_pair else None,
            "peer_hpke_pk": peer_row["hpke_pk"] if peer_row else None,
            "peer_identity_id": peer_row.get("identity_id") if peer_row else None,
            "hpke_suite": HPKE_SUITE,
        }

    def _maybe_send_pair_letter(
        self,
        *,
        sender: dict[str, Any],
        to_addrs: list[str],
        cc_addrs: list[str],
        subject: str,
        text_body: str,
        html_body: str | None,
        attachments: list[dict[str, Any]] | None,
        hpke_envelope: dict[str, Any] | None,
    ) -> dict[str, Any] | None:
        sender_pair = self.lookup_pair_by_domain(sender["domain_name"])
        involved = sender_pair is not None
        if not involved:
            for addr in [sender["email_address"], *to_addrs, *cc_addrs]:
                if "@" not in addr:
                    continue
                _, dom = split_email(addr)
                if self.store.fetchone("SELECT 1 FROM mail_pairs WHERE pair_domain=?", (dom,)):
                    involved = True
                    break
        if not involved:
            return None

        all_rcpts = list(to_addrs) + list(cc_addrs)
        self.enforce_pair_transport_policy(
            sender=sender["email_address"],
            recipients=all_rcpts,
            channel="api",
        )
        if cc_addrs or len(to_addrs) != 1:
            raise Forbidden("pair Letters support exactly one authorized peer recipient")
        if sender_pair is None or sender_pair["status"] != PAIR_STATUS_ACTIVE:
            raise Forbidden("pair subdomain is unbound; outbound delivery blocked")
        envelope = validate_hpke_envelope(hpke_envelope)
        assert_no_letter_plaintext(
            subject=subject,
            text_body=text_body,
            html_body=html_body,
            attachments=attachments,
        )
        return self._deliver_pair_letter(sender=sender, recipient=to_addrs[0], pair=sender_pair, hpke_envelope=envelope)

    def _sign_domain_or_parent(self, domain: str, raw_bytes: bytes) -> tuple[bytes, dict[str, str]]:
        signed, meta = self.auth.sign_message(domain, raw_bytes)
        if meta.get("signed") == "true":
            return signed, meta
        pair = self.lookup_pair_by_domain(domain)
        if pair:
            return self.auth.sign_message(pair["parent_domain"], raw_bytes)
        return signed, meta

    def _deliver_pair_letter(
        self,
        *,
        sender: dict[str, Any],
        recipient: str,
        pair: dict[str, Any],
        hpke_envelope: dict[str, Any],
    ) -> dict[str, Any]:
        rcpt_acc = self.store.fetchone(
            "SELECT account_id, status FROM mail_accounts WHERE email_address=?",
            (recipient,),
        )
        if not rcpt_acc or rcpt_acc["status"] != "active":
            raise NotFound("pair peer mailbox unavailable", recipient=recipient)

        letter_id = new_id("plet-")
        stub_raw, _, _ = build_rfc5322(
            from_addr=sender["email_address"],
            to_addrs=[recipient],
            subject=HPKE_STUB_SUBJECT,
            text_body=HPKE_STUB_BODY,
            extra_headers={
                "X-Veltrix-Security": SEC_FEDERATION_HPKE_E2EE,
                "X-Veltrix-Pair-ID": pair["pair_id"],
                "X-Veltrix-Letter-ID": letter_id,
                "X-Veltrix-HPKE-Suite": HPKE_SUITE,
            },
        )
        signed_raw, dkim_meta = self._sign_domain_or_parent(sender["domain_name"], stub_raw)
        digest = envelope_content_digest(hpke_envelope)

        sent_msg = self._store_parsed_message(
            account_id=sender["account_id"],
            mailbox_name="Sent",
            raw_bytes=signed_raw,
            security_level=SEC_FEDERATION_HPKE_E2EE,
            transport_protocol="pair_letter_hpke",
            flags=["\\Seen", "$VeltrixHPKE"],
            auth_results={"dkim_signed": dkim_meta, "pair_id": pair["pair_id"]},
            federation_msg_id=letter_id,
            hpke_envelope=hpke_envelope,
        )
        rec_msg = self._store_parsed_message(
            account_id=rcpt_acc["account_id"],
            mailbox_name="INBOX",
            raw_bytes=signed_raw,
            security_level=SEC_FEDERATION_HPKE_E2EE,
            transport_protocol="pair_letter_hpke",
            flags=["$VeltrixHPKE"],
            auth_results={"dkim": self.auth.verify_dkim(signed_raw), "pair_id": pair["pair_id"]},
            federation_msg_id=letter_id,
            hpke_envelope=hpke_envelope,
        )
        receipt = self._record_d3_receipt(
            msg_id=rec_msg["msg_id"],
            federation_msg_id=letter_id,
            pair_id=pair["pair_id"],
            sender=sender["email_address"],
            recipient=recipient,
            content_digest=digest,
        )
        self.store.execute(
            "UPDATE messages SET durability_level=?, receipt_id=? WHERE msg_id IN (?,?)",
            (DURABILITY_D3, receipt["receipt_id"], sent_msg["msg_id"], rec_msg["msg_id"]),
        )
        sent_msg = self.get_message(sender["account_id"], sent_msg["msg_id"])
        rec_msg = self.get_message(rcpt_acc["account_id"], rec_msg["msg_id"])

        self.audit(
            sender["email_address"],
            "mail.pair.letter.deliver",
            recipient,
            tenant_id=sender["tenant_id"],
            detail={
                "pair_id": pair["pair_id"],
                "letter_id": letter_id,
                "receipt_id": receipt["receipt_id"],
                "durability_level": DURABILITY_D3,
                "security_level": SEC_FEDERATION_HPKE_E2EE,
            },
        )
        return {
            "ok": True,
            "channel": "pair_letter_hpke",
            "security_level": SEC_FEDERATION_HPKE_E2EE,
            "pair_id": pair["pair_id"],
            "letter_id": letter_id,
            "sent_message": sent_msg,
            "local_delivered": [rec_msg["msg_id"]],
            "receipt": receipt,
            "durability_level": DURABILITY_D3,
        }

    def _record_d3_receipt(
        self,
        *,
        msg_id: str,
        federation_msg_id: str,
        pair_id: str,
        sender: str,
        recipient: str,
        content_digest: str,
    ) -> dict[str, Any]:
        receipt_id = new_id("rcpt-")
        now = utc_now()
        self.store.execute(
            "INSERT INTO mail_receipts(receipt_id, msg_id, federation_msg_id, pair_id, sender, recipient, "
            "durability_level, content_digest, status, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                receipt_id,
                msg_id,
                federation_msg_id,
                pair_id,
                sender,
                recipient,
                DURABILITY_D3,
                content_digest,
                "persisted",
                now,
            ),
        )
        row = self.get_receipt(receipt_id)
        assert row is not None
        return row

    def provision_pair(
        self,
        *,
        pair_id: str,
        peers: list[dict[str, Any]],
        pair_label: str | None = None,
        parent_domain: str = "cartaiv.com",
        actor: str = "system",
    ) -> dict[str, Any]:
        pid = normalize_pair_id(pair_id)
        parent = normalize_domain(parent_domain)
        if not self.store.fetchone("SELECT domain_name FROM mail_domains WHERE domain_name=? AND status='active'", (parent,)):
            raise NotFound("parent mail domain not found", parent_domain=parent)
        if not isinstance(peers, list) or len(peers) != 2:
            raise ValidationError("pair provisioning requires exactly two peers")

        label = normalize_pair_label(pair_label) if pair_label else derive_pair_label(pid)
        pair_dom = pair_domain_for(label, parent)

        existing = self.lookup_pair_by_id(pid)
        if existing:
            if existing["status"] != PAIR_STATUS_ACTIVE:
                raise Conflict("pair_id was revoked and cannot be reused", pair_id=pid)
            if existing["pair_domain"] != pair_dom and pair_label:
                raise Conflict(
                    "pair_id already bound to a different subdomain",
                    pair_id=pid,
                    pair_domain=existing["pair_domain"],
                )
            current_peers = {p["email_address"] for p in self.list_pair_peers(pid)}
            requested = set()
            for peer in peers:
                local = str(peer.get("local_part") or peer.get("user") or "").strip().lower()
                if not local and peer.get("email_address"):
                    local = split_email(str(peer["email_address"]))[0].lower()
                requested.add(f"{local}@{existing['pair_domain']}")
            if requested != current_peers:
                raise Conflict("pair_id already provisioned with different peers", pair_id=pid)
            return {"ok": True, "idempotent": True, "pair": self.get_pair(pid)}

        label_taken = self.lookup_pair_by_domain(pair_dom)
        if label_taken:
            raise Conflict("pair subdomain already exists", pair_domain=pair_dom)
        if self.store.fetchone("SELECT domain_name FROM mail_domains WHERE domain_name=?", (pair_dom,)):
            raise Conflict("mail domain already exists", domain_name=pair_dom)

        normalized_peers: list[dict[str, Any]] = []
        seen_locals: set[str] = set()
        for peer in peers:
            local = str(peer.get("local_part") or peer.get("user") or "").strip().lower()
            if not local and peer.get("email_address"):
                local = split_email(str(peer["email_address"]))[0].lower()
            if not local or not re.fullmatch(r"[a-z0-9](?:[a-z0-9._+-]{0,62}[a-z0-9])?", local):
                raise ValidationError("invalid pair peer local_part", local_part=local)
            if local in seen_locals:
                raise ValidationError("pair peers must be distinct")
            seen_locals.add(local)
            hpke_pk = validate_hpke_public_key(peer.get("hpke_pk") or peer.get("hpke_public_key"))
            password = str(peer.get("password") or "")
            if len(password) < 4:
                raise ValidationError("each pair peer requires a password of at least 4 characters")
            normalized_peers.append(
                {
                    "local_part": local,
                    "email_address": f"{local}@{pair_dom}",
                    "password": password,
                    "hpke_pk": hpke_pk,
                    "identity_id": peer.get("identity_id"),
                    "display_name": str(peer.get("display_name") or local),
                }
            )

        parent_row = self.get_domain(parent)
        mx_hosts = parent_row.get("mx_hosts") or []
        mx_host = None
        mx_port = 2525
        mx_tls = "starttls"
        if mx_hosts:
            mx_host = mx_hosts[0].get("host")
            mx_port = int(mx_hosts[0].get("port") or 2525)
            mx_tls = str(mx_hosts[0].get("tls_mode") or "starttls")

        self.create_domain(
            domain_name=pair_dom,
            display_name=f"AURUM IV Letter pair {label}",
            parent_domain=parent,
            mx_host=mx_host,
            mx_port=mx_port,
            mx_tls_mode=mx_tls,
            dkim_selector="pair1",
            dkim_algorithm="ed25519-sha256",
            actor=actor,
        )

        now = utc_now()
        tenant_id = parent_row["tenant_id"]
        self.store.execute(
            "INSERT INTO mail_pairs(pair_id, pair_label, pair_domain, parent_domain, tenant_id, status, created_at) "
            "VALUES (?,?,?,?,?,'active',?)",
            (pid, label, pair_dom, parent, tenant_id, now),
        )

        created_accounts: list[dict[str, Any]] = []
        self._pair_provisioning = True
        try:
            for peer in normalized_peers:
                acc = self.create_account(
                    email_address=peer["email_address"],
                    password=peer["password"],
                    display_name=peer["display_name"],
                    identity_id=peer.get("identity_id"),
                    vault_hpke_pk=peer["hpke_pk"],
                    routing_policy="federation_required",
                    actor=actor,
                )
                created_accounts.append(acc)
        finally:
            self._pair_provisioning = False

        with self.store.tx() as conn:
            for peer, acc in zip(normalized_peers, created_accounts, strict=True):
                conn.execute(
                    "INSERT INTO mail_pair_peers(pair_id, email_address, local_part, hpke_pk, identity_id, account_id) "
                    "VALUES (?,?,?,?,?,?)",
                    (
                        pid,
                        peer["email_address"],
                        peer["local_part"],
                        peer["hpke_pk"],
                        peer.get("identity_id"),
                        acc["account_id"],
                    ),
                )

        self.audit(
            actor,
            "mail.pair.provision",
            pair_dom,
            tenant_id=tenant_id,
            detail={"pair_id": pid, "peers": [p["email_address"] for p in normalized_peers]},
        )
        return {"ok": True, "idempotent": False, "pair": self.get_pair(pid)}

    def unbind_pair(
        self,
        pair_id_or_domain: str,
        *,
        purge: bool = False,
        actor: str = "system",
    ) -> dict[str, Any]:
        pair = self.get_pair(pair_id_or_domain)
        if pair["status"] == PAIR_STATUS_REVOKED:
            return {"ok": True, "idempotent": True, "pair": pair, "purged": False}

        now = utc_now()
        self.store.execute(
            "UPDATE mail_pairs SET status=?, revoked_at=?, purge_on_revoke=? WHERE pair_id=?",
            (PAIR_STATUS_REVOKED, now, 1 if purge else 0, pair["pair_id"]),
        )
        self.store.execute(
            "UPDATE mail_domains SET status='disabled' WHERE domain_name=?",
            (pair["pair_domain"],),
        )
        purged = False
        if purge:
            peers = self.list_pair_peers(pair["pair_id"])
            for peer in peers:
                acc_id = peer["account_id"]
                with self.store.tx() as conn:
                    conn.execute(
                        "DELETE FROM mailbox_messages WHERE msg_id IN (SELECT msg_id FROM messages WHERE account_id=?)",
                        (acc_id,),
                    )
                    conn.execute("DELETE FROM messages_fts WHERE account_id=?", (acc_id,))
                    conn.execute("DELETE FROM messages WHERE account_id=?", (acc_id,))
                    conn.execute("DELETE FROM blobs WHERE account_id=?", (acc_id,))
                    conn.execute("UPDATE mail_accounts SET used_bytes=0 WHERE account_id=?", (acc_id,))
            self.store.execute("DELETE FROM mail_receipts WHERE pair_id=?", (pair["pair_id"],))
            purged = True

        self.audit(
            actor,
            "mail.pair.unbind",
            pair["pair_domain"],
            tenant_id=pair["tenant_id"],
            detail={"pair_id": pair["pair_id"], "purge": bool(purge), "purged": purged},
        )
        return {"ok": True, "idempotent": False, "pair": self.get_pair(pair["pair_id"]), "purged": purged}

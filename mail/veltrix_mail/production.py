"""Production-mode detection and fail-closed startup validation."""
from __future__ import annotations

import os
import re
from typing import Any

from .tls_certs import ExternalCertificateStore, TlsCertificateError

_DEV_TOKEN_RE = re.compile(r"^dev-[a-z0-9._-]*token$", re.IGNORECASE)
_PLACEHOLDER_RE = re.compile(
    r"(changeme|change-me|placeholder|replace[_-]?me|your[_-]?token|example[_-]?secret|todo[_-]?secret)",
    re.IGNORECASE,
)
_RESERVED_HTTP_PORTS = frozenset({80, 443})


class ProductionConfigError(RuntimeError):
    """Raised when production startup validation fails closed."""


def is_production_mode(cfg: dict[str, Any] | None = None) -> bool:
    env = str(os.environ.get("VF_ENV") or "").strip().lower()
    if env in ("production", "prod"):
        return True
    if str(os.environ.get("VF_MAIL_PRODUCTION") or "").strip().lower() in ("1", "true", "yes"):
        return True
    data = cfg or {}
    project_env = str((data.get("project") or {}).get("env") or "").strip().lower()
    if project_env in ("production", "prod"):
        return True
    mail = data.get("mail") or {}
    return bool(mail.get("production"))


def _token_is_insecure(token: str) -> bool:
    t = str(token or "").strip()
    if not t:
        return True
    if _DEV_TOKEN_RE.match(t) or t.lower().startswith("dev-"):
        return True
    if _PLACEHOLDER_RE.search(t):
        return True
    if len(t) < 24:
        return True
    return False


def validate_production_startup(cfg: dict[str, Any]) -> None:
    """Reject insecure defaults before binding public mail ports."""
    if not is_production_mode(cfg):
        return

    server = cfg.get("server") or {}
    http_port = int(server.get("port") or 8787)
    if http_port in _RESERVED_HTTP_PORTS:
        raise ProductionConfigError(
            f"HTTP API must not bind port {http_port}; ports 80/443 are reserved for the existing edge proxy"
        )

    tokens = ((cfg.get("security") or {}).get("tokens") or {})
    if not tokens:
        raise ProductionConfigError("production mode requires at least one operator token")
    for tok in tokens:
        if _token_is_insecure(str(tok)):
            raise ProductionConfigError(
                "production mode rejects development or placeholder operator tokens"
            )

    mail = cfg.get("mail") or {}
    cert = mail.get("tls_cert") or os.environ.get("VF_MAIL_TLS_CERT") or server.get("tls_cert") or os.environ.get("VF_TLS_CERT")
    key = mail.get("tls_key") or os.environ.get("VF_MAIL_TLS_KEY") or server.get("tls_key") or os.environ.get("VF_TLS_KEY")
    try:
        ExternalCertificateStore(cert, key, production=True).assert_present()
    except TlsCertificateError as exc:
        raise ProductionConfigError(str(exc)) from exc

    relay = mail.get("relay") or {}
    if str(relay.get("password") or "").strip():
        raise ProductionConfigError(
            "production mode refuses a relay password in config; "
            "set VF_MAIL_RELAY_PASSWORD or VF_MAIL_RELAY_PASSWORD_FILE"
        )
    relay_host = (
        relay.get("host")
        or os.environ.get("VF_MAIL_RELAY_HOST")
        or ""
    )
    if not str(relay_host).strip():
        raise ProductionConfigError(
            "production mode requires an outbound SMTP relay host (VF_MAIL_RELAY_HOST); "
            "direct outbound TCP 25 is not used"
        )

    dns_mode = str(mail.get("dns_mode") or os.environ.get("VF_MAIL_DNS_MODE") or "public").strip().lower()
    if dns_mode == "local":
        raise ProductionConfigError("production mode requires public or hybrid DNS, not local-only MX lookup")

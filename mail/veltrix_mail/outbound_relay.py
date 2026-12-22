"""Production outbound SMTP relay adapter (submission 587 STARTTLS or 465 implicit TLS)."""
from __future__ import annotations

import os
import smtplib
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from . import SEC_STANDARD_TLS


class SmtpTemporaryError(RuntimeError):
    """Transient SMTP / network failure — queue should retry."""


class SmtpPermanentError(RuntimeError):
    """Permanent SMTP rejection — queue should bounce."""


def _smtp_code(exc: BaseException) -> int | None:
    code = getattr(exc, "smtp_code", None)
    if isinstance(code, int):
        return code
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        codes = []
        for _rcpt, info in (exc.recipients or {}).items():
            if isinstance(info, tuple) and info:
                try:
                    codes.append(int(info[0]))
                except (TypeError, ValueError):
                    pass
        if codes and all(c >= 500 for c in codes):
            return 550
        if codes and any(400 <= c < 500 for c in codes):
            return 450
        if codes:
            return codes[0]
    return None


def classify_smtp_failure(exc: BaseException) -> str:
    """Return 'permanent' for 5xx and 'temporary' for 4xx / network errors."""
    if isinstance(exc, SmtpPermanentError):
        return "permanent"
    if isinstance(exc, SmtpTemporaryError):
        return "temporary"
    code = _smtp_code(exc)
    if code is not None:
        if 500 <= code <= 599:
            return "permanent"
        if 400 <= code <= 499:
            return "temporary"
    if isinstance(exc, (smtplib.SMTPServerDisconnected, smtplib.SMTPConnectError, TimeoutError, OSError)):
        return "temporary"
    msg = str(exc).lower()
    if "timed out" in msg or "temporarily" in msg or "try again" in msg:
        return "temporary"
    return "temporary"


def _read_secret_file(path: str | Path) -> str:
    p = Path(path)
    data = p.read_text(encoding="utf-8").strip()
    if not data:
        raise SmtpPermanentError(f"relay password file is empty: {p}")
    return data


@dataclass
class RelayConfig:
    host: str
    port: int = 587
    username: str = ""
    password: str = ""
    tls_mode: str = "starttls"  # starttls | implicit
    timeout: float = 30.0
    require_tls: bool = True
    extra_ca_files: tuple[str, ...] = ()

    @property
    def enabled(self) -> bool:
        return bool(self.host)

    def tls_mode_normalized(self) -> str:
        mode = str(self.tls_mode or "").strip().lower()
        if mode in ("implicit", "smtps", "ssl", "tls"):
            return "implicit"
        return "starttls"

    @classmethod
    def from_mapping(cls, raw: dict[str, Any] | None, *, extra_ca_files: Iterable[str] | None = None) -> "RelayConfig | None":
        data = dict(raw or {})
        host = str(
            data.get("host")
            or os.environ.get("VF_MAIL_RELAY_HOST")
            or ""
        ).strip()
        if not host:
            return None
        port = int(data.get("port") or os.environ.get("VF_MAIL_RELAY_PORT") or 587)
        username = str(
            os.environ.get("VF_MAIL_RELAY_USERNAME") or data.get("username") or ""
        ).strip()
        # Relay passwords are never read from config JSON. Only env or a secret file.
        password = str(os.environ.get("VF_MAIL_RELAY_PASSWORD") or "")
        pw_file = str(data.get("password_file") or os.environ.get("VF_MAIL_RELAY_PASSWORD_FILE") or "").strip()
        if not password and pw_file:
            password = _read_secret_file(pw_file)
        tls_mode = str(data.get("tls_mode") or os.environ.get("VF_MAIL_RELAY_TLS_MODE") or "").strip().lower()
        if not tls_mode:
            tls_mode = "implicit" if port == 465 else "starttls"
        timeout = float(data.get("timeout") or os.environ.get("VF_MAIL_RELAY_TIMEOUT") or 30.0)
        cas = tuple(str(p) for p in (extra_ca_files or data.get("extra_ca_files") or ()) if p)
        return cls(
            host=host,
            port=port,
            username=username,
            password=password,
            tls_mode=tls_mode,
            timeout=timeout,
            require_tls=bool(data.get("require_tls", True)),
            extra_ca_files=cas,
        )


class OutboundRelayAdapter:
    """Deliver already-signed RFC 5322 bytes through an authenticated SMTP relay.

    The adapter never rewrites headers or body, so DKIM signatures remain intact.
    Credentials are held in memory only and never written to logs.
    """

    def __init__(self, config: RelayConfig, *, hostname: str = "mail.cartaiv.com"):
        if not config.enabled:
            raise ValueError("relay host is required")
        self.config = config
        self.hostname = hostname
        self.extra_ca_files: list[str] = [str(p) for p in config.extra_ca_files if p]

    def _ssl_context(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        for ca in self.extra_ca_files:
            if ca and Path(ca).exists():
                ctx.load_verify_locations(cafile=ca)
        return ctx

    def deliver(self, *, from_addr: str, rcpts: list[str], raw_bytes: bytes) -> str:
        if not rcpts:
            raise SmtpPermanentError("no recipients for relay delivery")
        cfg = self.config
        mode = cfg.tls_mode_normalized()
        ctx = self._ssl_context()
        client: smtplib.SMTP | smtplib.SMTP_SSL | None = None
        try:
            if mode == "implicit" or int(cfg.port) == 465:
                client = smtplib.SMTP_SSL(timeout=cfg.timeout, context=ctx)
                client._host = cfg.host  # noqa: SLF001 — required for TLS hostname verification
                client.connect(cfg.host, int(cfg.port))
                client.ehlo(self.hostname)
            else:
                client = smtplib.SMTP(timeout=cfg.timeout)
                client.connect(cfg.host, int(cfg.port))
                client._host = cfg.host  # noqa: SLF001 — required for STARTTLS hostname verification
                client.ehlo(self.hostname)
                if client.has_extn("starttls"):
                    client.starttls(context=ctx)
                    client.ehlo(self.hostname)
                elif cfg.require_tls:
                    raise SmtpTemporaryError("relay does not advertise STARTTLS")
            if cfg.username:
                client.login(cfg.username, cfg.password)
            refused = client.sendmail(from_addr, rcpts, raw_bytes)
            if refused:
                raise smtplib.SMTPRecipientsRefused(refused)
            return SEC_STANDARD_TLS
        except SmtpPermanentError:
            raise
        except SmtpTemporaryError:
            raise
        except smtplib.SMTPAuthenticationError as exc:
            raise SmtpPermanentError(f"relay authentication failed: {exc.smtp_code}") from exc
        except smtplib.SMTPResponseException as exc:
            kind = classify_smtp_failure(exc)
            msg = f"relay SMTP {exc.smtp_code}: {exc.smtp_error!r}"
            if kind == "permanent":
                raise SmtpPermanentError(msg) from exc
            raise SmtpTemporaryError(msg) from exc
        except smtplib.SMTPRecipientsRefused as exc:
            kind = classify_smtp_failure(exc)
            msg = f"relay refused recipients: {exc.recipients}"
            if kind == "permanent":
                raise SmtpPermanentError(msg) from exc
            raise SmtpTemporaryError(msg) from exc
        except (smtplib.SMTPException, OSError, TimeoutError, ssl.SSLError) as exc:
            raise SmtpTemporaryError(f"relay unreachable or TLS failure: {exc}") from exc
        finally:
            if client is not None:
                try:
                    client.quit()
                except Exception:
                    try:
                        client.close()
                    except Exception:
                        pass

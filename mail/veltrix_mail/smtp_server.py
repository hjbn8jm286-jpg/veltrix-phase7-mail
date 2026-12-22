"""Mature aiosmtpd-backed SMTP Submission + Inbound/Outbound MTA with STARTTLS, AUTH PLAIN/LOGIN & Anti-Relay."""
from __future__ import annotations

import socket
from typing import Any

from aiosmtpd.controller import Controller
from aiosmtpd.smtp import AuthResult, LoginPassword

from .engine import MailEngine
from .errors import Forbidden, MailError, NotFound, RateLimitError, SecurityError, Unauthorized, ValidationError
from .security import MAX_MESSAGE_BYTES, normalize_email, split_email


class VeltrixSmtpHandler:
    def __init__(
        self,
        engine: MailEngine,
        *,
        submission_mode: bool = False,
        inbound_only: bool = False,
    ):
        self.engine = engine
        self.submission_mode = submission_mode
        self.inbound_only = inbound_only

    def _peer_ip(self, session) -> str:
        return session.peer[0] if session.peer else "127.0.0.1"

    def _ensure_connection(self, session) -> str | None:
        if getattr(session, "_vf_conn_acquired", False):
            return None
        peer_ip = self._peer_ip(session)
        if not self.engine.connection_limiter.acquire(peer_ip):
            return "421 4.7.0 Too many connections from this IP"
        session._vf_conn_acquired = True
        session._vf_peer_ip = peer_ip
        return None

    def _release_connection(self, session) -> None:
        if getattr(session, "_vf_conn_acquired", False):
            self.engine.connection_limiter.release(getattr(session, "_vf_peer_ip", "127.0.0.1"))
            session._vf_conn_acquired = False

    async def handle_EHLO(self, server, session, envelope, hostname, responses):  # noqa: N802
        denied = self._ensure_connection(session)
        if denied:
            return [denied]
        session.host_name = hostname
        return responses

    async def handle_HELO(self, server, session, envelope, hostname):  # noqa: N802
        denied = self._ensure_connection(session)
        if denied:
            return denied
        session.host_name = hostname
        return f"250 {server.hostname}"

    async def handle_QUIT(self, server, session, envelope):  # noqa: N802
        self._release_connection(session)
        return "221 Bye"

    async def handle_MAIL(self, server, session, envelope, address, mail_options):  # noqa: N802
        denied = self._ensure_connection(session)
        if denied:
            return denied
        peer_ip = self._peer_ip(session)
        try:
            self.engine.check_rate_limit(f"smtp_ip:{peer_ip}", limit=self.engine.ip_rate_limit_per_min)
        except RateLimitError:
            return "451 4.7.1 Rate limit exceeded"
        if address:
            try:
                norm = normalize_email(address)
            except MailError:
                return "553 5.1.7 Invalid sender address"
        else:
            if self.submission_mode:
                return "553 5.1.7 Null sender not allowed on submission"
            norm = ""

        auth_acc = session.auth_data if isinstance(session.auth_data, dict) else None
        if self.submission_mode and not auth_acc:
            return "530 5.7.0 Authentication required"
        if self.submission_mode and not getattr(session, "ssl", None) and self.engine.production:
            return "530 5.7.0 Must issue STARTTLS first"
        if auth_acc and norm and norm != auth_acc["email_address"]:
            return "553 5.7.1 Sender address rejected: not owned by authenticated user"
        envelope.mail_from = norm
        envelope.mail_options.extend(mail_options)
        return "250 OK"

    async def handle_RCPT(self, server, session, envelope, address, rcpt_options):  # noqa: N802
        try:
            norm = normalize_email(address)
        except MailError:
            return "553 5.1.3 Invalid recipient address"
        _, rdom = split_email(norm)
        is_local = self.engine.is_local_domain(rdom)
        auth_acc = session.auth_data if isinstance(session.auth_data, dict) else None

        if self.inbound_only and not is_local:
            peer_ip = self._peer_ip(session)
            self.engine.audit(envelope.mail_from or peer_ip, "mail.smtp.relay_deny", norm, result="deny")
            return "550 5.7.1 Relaying denied"

        if not is_local and auth_acc is None:
            peer_ip = self._peer_ip(session)
            self.engine.audit(envelope.mail_from or peer_ip, "mail.smtp.relay_deny", norm, result="deny")
            return "550 5.7.1 Relaying denied"

        if is_local:
            row = self.engine.store.fetchone(
                "SELECT status FROM mail_accounts WHERE email_address=?", (norm,)
            )
            if not row or row["status"] != "active":
                return "550 5.1.1 User unknown"

        pair_deny = self.engine.pair_smtp_rcpt_denial(
            mail_from=envelope.mail_from or "",
            rcpt=norm,
            authenticated_account=auth_acc,
        )
        if pair_deny:
            self.engine.audit(envelope.mail_from or self._peer_ip(session), "mail.pair.smtp_deny", norm, result="deny")
            return pair_deny

        envelope.rcpt_tos.append(norm)
        envelope.rcpt_options.extend(rcpt_options)
        return "250 OK"

    async def handle_DATA(self, server, session, envelope):  # noqa: N802
        peer_ip = self._peer_ip(session)
        auth_acc = session.auth_data if isinstance(session.auth_data, dict) else None
        raw = bytes(envelope.original_content or b"")
        if len(raw) > MAX_MESSAGE_BYTES:
            return "552 5.3.4 Message size exceeds fixed maximum message size"
        try:
            self.engine.receive_smtp_message(
                mail_from=envelope.mail_from or "",
                rcpt_tos=list(envelope.rcpt_tos),
                raw_bytes=raw,
                peer_ip=peer_ip,
                helo_host=getattr(session, "host_name", None) or "localhost",
                tls_active=bool(getattr(session, "ssl", None)),
                authenticated_account=auth_acc,
            )
            return "250 2.0.0 OK queued/delivered"
        except RateLimitError as exc:
            return f"451 4.7.1 {exc.message}"
        except (SecurityError, Forbidden) as exc:
            code = exc.detail.get("code") or "550 5.7.1"
            return f"{code} {exc.message}"
        except NotFound as exc:
            return f"550 5.1.1 {exc.message}"
        except ValidationError as exc:
            return f"550 5.6.0 {exc.message}"
        except Exception as exc:
            return f"451 4.3.0 Temporary local error: {exc}"


class VeltrixSmtpAuthenticator:
    def __init__(self, engine: MailEngine, *, allow_auth: bool = True):
        self.engine = engine
        self.allow_auth = allow_auth

    def __call__(self, server, session, envelope, mechanism, auth_data) -> AuthResult:
        if not self.allow_auth:
            return AuthResult(success=False, handled=False)
        if not isinstance(auth_data, LoginPassword):
            return AuthResult(success=False, handled=False)
        username = auth_data.login.decode("utf-8", errors="replace").strip()
        password = auth_data.password.decode("utf-8", errors="replace")
        peer_ip = session.peer[0] if session.peer else "127.0.0.1"
        try:
            self.engine.check_rate_limit(f"smtp_auth_ip:{peer_ip}", limit=max(10, self.engine.ip_rate_limit_per_min // 4))
            if username:
                self.engine.check_rate_limit(
                    f"smtp_auth_user:{username.lower()}",
                    limit=max(8, self.engine.user_rate_limit_per_min // 3),
                )
        except RateLimitError:
            return AuthResult(success=False, handled=False)
        try:
            acc = self.engine.authenticate_account(username, password)
            return AuthResult(success=True, handled=False, auth_data=acc)
        except (Unauthorized, Forbidden, MailError):
            return AuthResult(success=False, handled=False)


class ManagedSmtpServer:
    """Wraps aiosmtpd.controller.Controller with STARTTLS + optional implicit TLS."""

    def __init__(
        self,
        engine: MailEngine,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        submission_mode: bool = False,
        inbound_only: bool = False,
        require_starttls: bool = False,
        auth_required: bool = False,
        auth_require_tls: bool = True,
        default_domain: str = "localhost.veltrix.test",
        allow_auth: bool = True,
    ):
        self.engine = engine
        self.host = host
        self.requested_port = int(port)
        if self.requested_port == 0:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind((host if host not in ("0.0.0.0", "::") else "127.0.0.1", 0))
                self.port = int(s.getsockname()[1])
        else:
            self.port = self.requested_port

        self.tls_ctx = engine.server_ssl_context(default_domain=default_domain)
        self.handler = VeltrixSmtpHandler(
            engine, submission_mode=submission_mode, inbound_only=inbound_only
        )
        self.controller = Controller(
            self.handler,
            hostname=self.host,
            port=self.port,
            ready_timeout=5.0,
            enable_SMTPUTF8=True,
            tls_context=self.tls_ctx,
            require_starttls=require_starttls,
            auth_required=auth_required,
            auth_require_tls=auth_require_tls,
            authenticator=VeltrixSmtpAuthenticator(engine, allow_auth=allow_auth),
            data_size_limit=MAX_MESSAGE_BYTES,
        )

    def start(self) -> int:
        self.controller.start()
        return self.port

    def stop(self) -> None:
        try:
            self.controller.stop()
        except Exception:
            pass

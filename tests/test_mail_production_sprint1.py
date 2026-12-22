"""Sprint 1 production mail: public MX, relay, TLS PEMs, port split, hardening."""
from __future__ import annotations

import imaplib
import json
import os
import smtplib
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from unittest.mock import MagicMock

ROOT = Path(__file__).resolve().parents[1]
for pkg in ("core", "genesis", "identity", "vault", "pulse", "sovereign", "treaty", "mail"):
    p = str(ROOT / pkg)
    if p not in sys.path:
        sys.path.insert(0, p)

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from veltrix_federation_core.config import load_config  # noqa: E402
from veltrix_federation_core.server import create_server  # noqa: E402
from veltrix_mail.dns_hybrid import HybridDnsResolver  # noqa: E402
from veltrix_mail.dns_public import PublicDnsResolver  # noqa: E402
from veltrix_mail.engine import MailEngine  # noqa: E402
from veltrix_mail.errors import RateLimitError, SecurityError  # noqa: E402
from veltrix_mail.imap_server import ManagedImapServer  # noqa: E402
from veltrix_mail.mime_codec import build_rfc5322  # noqa: E402
from veltrix_mail.outbound_relay import RelayConfig, SmtpPermanentError, SmtpTemporaryError  # noqa: E402
from veltrix_mail.production import ProductionConfigError, validate_production_startup  # noqa: E402
from veltrix_mail.smtp_server import ManagedSmtpServer  # noqa: E402
from veltrix_mail.store import MailStore  # noqa: E402
from veltrix_mail.tls_certs import ExternalCertificateStore, TlsCertificateError  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _write_self_signed(cert_path: Path, key_path: Path, *, cn: str = "mail.cartaiv.com") -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=2))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("cartaiv.com"),
                    x509.DNSName("*.cartaiv.com"),
                    x509.DNSName(cn),
                    x509.DNSName("localhost"),
                    x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


class _RelaySink:
    """Minimal SMTP relay with AUTH, optional STARTTLS or implicit TLS."""

    def __init__(
        self,
        *,
        tls_mode: str,
        cert_path: Path,
        key_path: Path,
        username: str,
        password: str,
        data_reply: str = "250 OK",
    ):
        self.tls_mode = tls_mode
        self.username = username
        self.password = password
        self.data_reply = data_reply
        self.messages: list[bytes] = []
        self.port = _free_port()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", self.port))
        self._sock.listen(8)
        self._sock.settimeout(0.3)
        self._stop = threading.Event()
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except Exception:
            pass
        self._thread.join(timeout=2.0)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except Exception:
                continue
            threading.Thread(target=self._session, args=(conn,), daemon=True).start()

    def _session(self, conn: socket.socket) -> None:
        tls = False
        authed = False
        try:
            if self.tls_mode == "implicit":
                conn = self._ctx.wrap_socket(conn, server_side=True)
                tls = True
            conn.sendall(b"220 relay.test ESMTP\r\n")
            buf = b""
            mail_from = ""
            rcpts: list[str] = []
            while True:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
                while b"\r\n" in buf:
                    line, buf = buf.split(b"\r\n", 1)
                    cmd = line.decode("utf-8", errors="replace")
                    upper = cmd.upper()
                    if upper.startswith("EHLO") or upper.startswith("HELO"):
                        caps = "250-relay.test\r\n250-AUTH PLAIN LOGIN\r\n"
                        if not tls and self.tls_mode == "starttls":
                            caps += "250-STARTTLS\r\n"
                        conn.sendall((caps + "250 OK\r\n").encode("ascii"))
                    elif upper == "STARTTLS":
                        conn.sendall(b"220 Ready to start TLS\r\n")
                        conn = self._ctx.wrap_socket(conn, server_side=True)
                        tls = True
                    elif upper.startswith("AUTH PLAIN"):
                        import base64

                        payload = cmd.split(" ", 2)[-1] if len(cmd.split(" ")) >= 3 else ""
                        if not payload:
                            conn.sendall(b"334 \r\n")
                            more = conn.recv(4096)
                            payload = more.decode("ascii", errors="replace").strip()
                        raw = base64.b64decode(payload)
                        parts = raw.split(b"\x00")
                        user = parts[1].decode() if len(parts) > 1 else ""
                        pw = parts[2].decode() if len(parts) > 2 else ""
                        if user == self.username and pw == self.password:
                            authed = True
                            conn.sendall(b"235 OK\r\n")
                        else:
                            conn.sendall(b"535 auth failed\r\n")
                    elif upper.startswith("AUTH LOGIN"):
                        import base64

                        conn.sendall(b"334 VXNlcm5hbWU6\r\n")
                        user_line = conn.recv(4096).decode("ascii", errors="replace").strip()
                        conn.sendall(b"334 UGFzc3dvcmQ6\r\n")
                        pw_line = conn.recv(4096).decode("ascii", errors="replace").strip()
                        user = base64.b64decode(user_line).decode()
                        pw = base64.b64decode(pw_line).decode()
                        if user == self.username and pw == self.password:
                            authed = True
                            conn.sendall(b"235 OK\r\n")
                        else:
                            conn.sendall(b"535 auth failed\r\n")
                    elif upper.startswith("MAIL FROM"):
                        mail_from = cmd
                        conn.sendall(b"250 OK\r\n")
                    elif upper.startswith("RCPT TO"):
                        rcpts.append(cmd)
                        conn.sendall(b"250 OK\r\n")
                    elif upper == "DATA":
                        conn.sendall(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                        data = buf
                        buf = b""
                        while b"\r\n.\r\n" not in data:
                            more = conn.recv(4096)
                            if not more:
                                break
                            data += more
                        body, _, rest = data.partition(b"\r\n.\r\n")
                        buf = rest
                        if self.data_reply.startswith("250"):
                            self.messages.append(body)
                        conn.sendall((self.data_reply + "\r\n").encode("ascii"))
                    elif upper == "QUIT":
                        conn.sendall(b"221 bye\r\n")
                        return
                    elif upper == "RSET":
                        conn.sendall(b"250 OK\r\n")
                    else:
                        conn.sendall(b"250 OK\r\n")
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass


class TestPublicMxAndRelay(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.cert = self.base / "relay.crt"
        self.key = self.base / "relay.key"
        _write_self_signed(self.cert, self.key, cn="127.0.0.1")
        self.store = MailStore(self.base / "mail.sqlite3")
        self.engine = MailEngine(
            self.store,
            secure_dir=self.base / "secure",
            hostname="mail.cartaiv.test",
            dns_mode="local",
        )
        self.engine.create_domain(domain_name="cartaiv.test", mx_port=_free_port())
        self.alice = self.engine.create_account(
            email_address="alice@cartaiv.test", password="alice-secret-pw!"
        )

    def tearDown(self) -> None:
        self.engine.stop_worker()
        self.tmp.cleanup()

    def test_public_mx_resolver_uses_dnspython_priority_and_addresses(self) -> None:
        resolver = MagicMock()

        class _MX:
            def __init__(self, pref: int, host: str):
                self.preference = pref
                self.exchange = host

        class _Ans(list):
            rrset = type("R", (), {"ttl": 120})()

        def _resolve(qname, rdtype, lifetime=5.0):
            if rdtype == "MX":
                return _Ans([_MX(20, "mx2.example."), _MX(10, "mx1.example.")])
            if rdtype == "A" and str(qname).startswith("mx1"):
                return _Ans(["192.0.2.10"])
            if rdtype == "A" and str(qname).startswith("mx2"):
                return _Ans(["192.0.2.20"])
            return _Ans([])

        resolver.resolve.side_effect = _resolve
        pub = PublicDnsResolver(resolver=resolver)
        rows = pub.query_mx("gmail.example")
        self.assertEqual(rows[0]["priority"], 10)
        self.assertEqual(rows[0]["rdata"]["host"], "mx1.example")
        self.assertEqual(rows[0]["rdata"]["ip"], "192.0.2.10")
        self.assertEqual(rows[1]["rdata"]["host"], "mx2.example")

    def test_hybrid_dns_keeps_local_registry_for_hosted_domains(self) -> None:
        public = MagicMock()
        public.query_mx.return_value = [
            {"rdata": {"host": "mx.public.test", "ip": "192.0.2.9", "port": 25}, "priority": 10, "ttl": 30}
        ]
        hybrid = HybridDnsResolver(self.engine.local_dns, mode="hybrid", public=public)
        local_rows = hybrid.query_mx("cartaiv.test")
        self.assertTrue(local_rows)
        public.query_mx.assert_not_called()
        remote = hybrid.query_mx("gmail.example")
        self.assertEqual(remote[0]["rdata"]["host"], "mx.public.test")

    def _configure_relay(self, sink: _RelaySink, *, port: int | None = None, tls_mode: str = "starttls") -> None:
        cfg = RelayConfig(
            host="127.0.0.1",
            port=int(port or sink.port),
            username="relay-user",
            password="relay-secret",
            tls_mode=tls_mode,
            extra_ca_files=(str(self.cert),),
        )
        self.engine.relay_config = cfg
        from veltrix_mail.outbound_relay import OutboundRelayAdapter

        self.engine.relay = OutboundRelayAdapter(cfg, hostname="mail.cartaiv.test")
        self.engine.relay.extra_ca_files.append(str(self.cert))
        self.engine.dns_mode = "local"

    def test_relay_starttls_587_delivery_preserves_dkim(self) -> None:
        sink = _RelaySink(
            tls_mode="starttls",
            cert_path=self.cert,
            key_path=self.key,
            username="relay-user",
            password="relay-secret",
        )
        try:
            self._configure_relay(sink, tls_mode="starttls")
            res = self.engine.send_smart(
                sender_account_id=self.alice["account_id"],
                to_addrs=["user@gmail.example"],
                subject="Relay StartTLS",
                text_body="hello relay",
                policy_override="standard_only",
                deliver_immediately=True,
            )
            self.assertEqual(res["delivery_summary"]["sent"], 1)
            self.assertEqual(len(sink.messages), 1)
            raw = sink.messages[0]
            self.assertIn(b"DKIM-Signature:", raw)
            self.assertIn(b"Relay StartTLS", raw)
            jobs = self.engine.list_queue(account_id=self.alice["account_id"])
            self.assertEqual(jobs[0]["state"], "sent")
        finally:
            sink.stop()

    def test_relay_implicit_tls_465_delivery(self) -> None:
        sink = _RelaySink(
            tls_mode="implicit",
            cert_path=self.cert,
            key_path=self.key,
            username="relay-user",
            password="relay-secret",
        )
        try:
            self._configure_relay(sink, tls_mode="implicit")
            res = self.engine.send_smart(
                sender_account_id=self.alice["account_id"],
                to_addrs=["user@outlook.example"],
                subject="Relay Implicit",
                text_body="hello 465",
                policy_override="standard_only",
                deliver_immediately=True,
            )
            self.assertEqual(res["delivery_summary"]["sent"], 1)
            self.assertEqual(len(sink.messages), 1)
        finally:
            sink.stop()

    def test_relay_unreachable_retries_then_recovers(self) -> None:
        closed = _free_port()
        cfg = RelayConfig(
            host="127.0.0.1",
            port=closed,
            username="relay-user",
            password="relay-secret",
            tls_mode="starttls",
            extra_ca_files=(str(self.cert),),
        )
        from veltrix_mail.outbound_relay import OutboundRelayAdapter

        self.engine.relay = OutboundRelayAdapter(cfg, hostname="mail.cartaiv.test")
        self.engine.send_smart(
            sender_account_id=self.alice["account_id"],
            to_addrs=["user@gmail.example"],
            subject="Queued Relay",
            text_body="retry me",
            policy_override="standard_only",
            deliver_immediately=False,
        )
        q1 = self.engine.process_queue_once(backoff_base_s=0.01)
        self.assertEqual(q1["retried"], 1)
        self.assertEqual(self.engine.list_queue()[0]["state"], "retry_wait")

        sink = _RelaySink(
            tls_mode="starttls",
            cert_path=self.cert,
            key_path=self.key,
            username="relay-user",
            password="relay-secret",
        )
        try:
            self._configure_relay(sink)
            q2 = self.engine.process_queue_once(now=time.time() + 30)
            self.assertEqual(q2["sent"], 1)
            self.assertEqual(len(sink.messages), 1)
        finally:
            sink.stop()

    def test_relay_5xx_bounces_immediately(self) -> None:
        sink = _RelaySink(
            tls_mode="starttls",
            cert_path=self.cert,
            key_path=self.key,
            username="relay-user",
            password="relay-secret",
            data_reply="550 5.1.1 rejected",
        )
        try:
            self._configure_relay(sink)
            self.engine.send_smart(
                sender_account_id=self.alice["account_id"],
                to_addrs=["nobody@gmail.example"],
                subject="Will Bounce Relay",
                text_body="nope",
                policy_override="standard_only",
                deliver_immediately=False,
            )
            q1 = self.engine.process_queue_once()
            self.assertEqual(q1["failed"], 1)
            self.assertEqual(self.engine.list_queue()[0]["state"], "failed_permanent")
            bounces = self.engine.search_messages(self.alice["account_id"], "Undelivered")
            self.assertEqual(len(bounces), 1)
        finally:
            sink.stop()

    def test_relay_4xx_is_temporary(self) -> None:
        sink = _RelaySink(
            tls_mode="starttls",
            cert_path=self.cert,
            key_path=self.key,
            username="relay-user",
            password="relay-secret",
            data_reply="451 4.3.0 try later",
        )
        try:
            self._configure_relay(sink)
            self.engine.send_smart(
                sender_account_id=self.alice["account_id"],
                to_addrs=["user@gmail.example"],
                subject="Temp Relay Fail",
                text_body="later",
                policy_override="standard_only",
                deliver_immediately=False,
            )
            q1 = self.engine.process_queue_once(backoff_base_s=0.01)
            self.assertEqual(q1["retried"], 1)
            self.assertEqual(self.engine.list_queue()[0]["state"], "retry_wait")
        finally:
            sink.stop()


class TestExternalTlsAndProduction(unittest.TestCase):
    def test_external_pem_load_and_mtime_reload(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            cert = base / "fullchain.pem"
            key = base / "privkey.pem"
            _write_self_signed(cert, key)
            store = ExternalCertificateStore(cert, key, production=True)
            ctx1 = store.context
            self.assertIsNotNone(ctx1)
            time.sleep(0.05)
            _write_self_signed(cert, key, cn="mail.cartaiv.com")
            os.utime(cert, None)
            os.utime(key, None)
            self.assertTrue(store.maybe_reload())
            self.assertIs(store.context, ctx1)

    def test_production_fail_closed_when_certs_missing(self) -> None:
        with self.assertRaises(TlsCertificateError):
            ExternalCertificateStore("/no/such/fullchain.pem", "/no/such/privkey.pem", production=True)

        cfg = {
            "project": {"env": "production"},
            "server": {"host": "127.0.0.1", "port": 8787},
            "security": {"tokens": {"a" * 32: {"principal_id": "op"}}},
            "mail": {
                "production": True,
                "dns_mode": "public",
                "tls_cert": "/no/such/fullchain.pem",
                "tls_key": "/no/such/privkey.pem",
                "relay": {"host": "smtp.relay.example"},
            },
        }
        with self.assertRaises(ProductionConfigError):
            validate_production_startup(cfg)

    def test_dev_token_rejected_in_production(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            cert = base / "fullchain.pem"
            key = base / "privkey.pem"
            _write_self_signed(cert, key)
            cfg = {
                "project": {"env": "production"},
                "server": {"host": "127.0.0.1", "port": 8787},
                "security": {"tokens": {"dev-operator-a-token": {"principal_id": "op"}}},
                "mail": {
                    "production": True,
                    "dns_mode": "public",
                    "tls_cert": str(cert),
                    "tls_key": str(key),
                    "relay": {"host": "smtp.relay.example"},
                },
            }
            with self.assertRaises(ProductionConfigError):
                validate_production_startup(cfg)

            cfg_ok = json.loads(json.dumps(load_config(ROOT / "config" / "default.json")))
            cfg_ok["project"]["env"] = "production"
            cfg_ok["server"]["port"] = _free_port()
            cfg_ok["genesis"]["data_dir"] = str(base / "data")
            cfg_ok["pulse"]["connect_broker"] = False
            cfg_ok["security"]["tokens"] = {"dev-operator-a-token": {"principal_id": "op", "roles": []}}
            cfg_ok["mail"] = {
                "production": True,
                "dns_mode": "public",
                "enable_servers": False,
                "tls_cert": str(cert),
                "tls_key": str(key),
                "relay": {"host": "smtp.relay.example"},
            }
            with self.assertRaises(Exception):
                create_server(cfg_ok)

    def test_relay_password_not_read_from_config_mapping(self) -> None:
        os.environ.pop("VF_MAIL_RELAY_PASSWORD", None)
        cfg = RelayConfig.from_mapping(
            {
                "host": "smtp.relay.example",
                "username": "relay-user",
                "password": "must-not-be-used",
            }
        )
        self.assertIsNotNone(cfg)
        self.assertEqual(cfg.password, "")

        with tempfile.TemporaryDirectory() as td:
            secret = Path(td) / "relay.password"
            secret.write_text("file-secret\n", encoding="utf-8")
            cfg_file = RelayConfig.from_mapping(
                {
                    "host": "smtp.relay.example",
                    "password": "must-not-be-used",
                    "password_file": str(secret),
                }
            )
            self.assertEqual(cfg_file.password, "file-secret")

    def test_production_rejects_relay_password_in_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            cert = base / "fullchain.pem"
            key = base / "privkey.pem"
            _write_self_signed(cert, key)
            cfg = {
                "project": {"env": "production"},
                "server": {"host": "127.0.0.1", "port": 8787},
                "security": {"tokens": {"a" * 32: {"principal_id": "op"}}},
                "mail": {
                    "production": True,
                    "dns_mode": "public",
                    "tls_cert": str(cert),
                    "tls_key": str(key),
                    "relay": {"host": "smtp.relay.example", "password": "inline-secret"},
                },
            }
            with self.assertRaises(ProductionConfigError):
                validate_production_startup(cfg)

    def test_https_loads_external_pems_and_reloads(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            cert = base / "fullchain.pem"
            key = base / "privkey.pem"
            _write_self_signed(cert, key)
            cfg = json.loads(json.dumps(load_config(ROOT / "config" / "default.json")))
            port = _free_port()
            cfg["server"]["port"] = port
            cfg["server"]["tls_cert"] = str(cert)
            cfg["server"]["tls_key"] = str(key)
            cfg["genesis"]["data_dir"] = str(base / "data")
            cfg["pulse"]["connect_broker"] = False
            cfg["mail"] = {"enable_servers": False, "dns_mode": "local"}
            httpd = create_server(cfg)
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                ctx = ssl.create_default_context(cafile=str(cert))
                ctx.check_hostname = False
                with urllib.request.urlopen(
                    f"https://127.0.0.1:{port}/v1/mail/health", context=ctx, timeout=5
                ) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(body["ok"])
                time.sleep(0.05)
                _write_self_signed(cert, key, cn="mail.cartaiv.com")
                os.utime(cert, None)
                os.utime(key, None)
                self.assertTrue(callable(getattr(httpd, "reload_tls", None)))
                httpd.reload_tls()
                ctx2 = ssl.create_default_context(cafile=str(cert))
                ctx2.check_hostname = False
                with urllib.request.urlopen(
                    f"https://127.0.0.1:{port}/v1/mail/health", context=ctx2, timeout=5
                ) as resp:
                    body2 = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(body2["ok"])
            finally:
                httpd.shutdown()
                httpd.server_close()


class TestPortSplitAndHardening(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.store = MailStore(self.base / "mail.sqlite3")
        self.engine = MailEngine(
            self.store,
            secure_dir=self.base / "secure",
            hostname="mail.cartaiv.test",
            ip_rate_limit_per_min=3,
            user_rate_limit_per_min=3,
            max_connections_per_ip=20,
            max_accepts_per_min_per_ip=50,
        )
        self.inbound = ManagedSmtpServer(
            self.engine,
            host="127.0.0.1",
            port=0,
            inbound_only=True,
            allow_auth=False,
            default_domain="cartaiv.test",
        )
        self.submission = ManagedSmtpServer(
            self.engine,
            host="127.0.0.1",
            port=0,
            submission_mode=True,
            require_starttls=True,
            auth_required=True,
            auth_require_tls=True,
            default_domain="cartaiv.test",
        )
        self.engine.create_domain(
            domain_name="cartaiv.test",
            mx_port=self.inbound.port,
            dmarc_policy="none",
        )
        self.alice = self.engine.create_account(
            email_address="alice@cartaiv.test", password="alice-secret-pw!"
        )
        self.inbound.start()
        self.submission.start()

    def tearDown(self) -> None:
        self.inbound.stop()
        self.submission.stop()
        self.tmp.cleanup()

    def test_port_25_accepts_local_recipient_and_rejects_open_relay(self) -> None:
        raw = (
            b"From: bob@external.test\r\n"
            b"To: alice@cartaiv.test\r\n"
            b"Subject: Inbound MX\r\n"
            b"Message-ID: <in-1@external.test>\r\n"
            b"Date: Tue, 22 Dec 2026 00:00:00 +0000\r\n"
            b"\r\n"
            b"hello inbox\r\n"
        )
        with smtplib.SMTP("127.0.0.1", self.inbound.port, timeout=5) as c:
            c.ehlo("mx.external.test")
            c.mail("bob@external.test")
            code, _ = c.rcpt("alice@cartaiv.test")
            self.assertEqual(code, 250)
            code, _ = c.data(raw)
            self.assertEqual(code, 250)
        inbox = self.engine.list_messages(self.alice["account_id"], mailbox_name="INBOX")
        self.assertEqual(len(inbox), 1)

        with smtplib.SMTP("127.0.0.1", self.inbound.port, timeout=5) as c:
            c.ehlo("rogue.test")
            c.mail("spammer@rogue.test")
            code, resp = c.rcpt("victim@gmail.example")
            self.assertEqual(code, 550)
            self.assertIn(b"Relaying denied", resp)

        with smtplib.SMTP("127.0.0.1", self.inbound.port, timeout=5) as c:
            c.ehlo("mx.external.test")
            c.mail("bob@external.test")
            code, _ = c.rcpt("missing@cartaiv.test")
            self.assertEqual(code, 550)

    def test_port_587_requires_starttls_and_auth(self) -> None:
        with smtplib.SMTP("127.0.0.1", self.submission.port, timeout=5) as c:
            c.ehlo("client.test")
            code, _ = c.mail("alice@cartaiv.test")
            self.assertIn(code, (530, 538))

        ctx = ssl.create_default_context(cafile=str(self.engine.tls.ca_crt_path))
        with smtplib.SMTP("127.0.0.1", self.submission.port, timeout=5) as c:
            c._host = "mail.cartaiv.test"  # noqa: SLF001
            c.starttls(context=ctx)
            c.ehlo("client.test")
            code, _ = c.mail("alice@cartaiv.test")
            self.assertEqual(code, 530)
            c.login("alice@cartaiv.test", "alice-secret-pw!")
            code, _ = c.mail("alice@cartaiv.test")
            self.assertEqual(code, 250)
            code, _ = c.rcpt("user@gmail.example")
            self.assertEqual(code, 250)

        with smtplib.SMTP("127.0.0.1", self.submission.port, timeout=5) as c:
            c._host = "mail.cartaiv.test"  # noqa: SLF001
            c.starttls(context=ctx)
            c.ehlo("client.test")
            c.login("alice@cartaiv.test", "alice-secret-pw!")
            code, _ = c.mail("boss@cartaiv.test")
            self.assertEqual(code, 553)

    def test_rate_limit_and_header_injection_and_size_cap(self) -> None:
        for _ in range(3):
            self.engine.check_rate_limit("smtp_ip:203.0.113.10", limit=3)
        with self.assertRaises(RateLimitError):
            self.engine.check_rate_limit("smtp_ip:203.0.113.10", limit=3)

        with self.assertRaises(SecurityError):
            self.engine.receive_smtp_message(
                mail_from="bob@external.test",
                rcpt_tos=["alice@cartaiv.test"],
                raw_bytes=b"From: bob@external.test\r\nSubject: x\nInjected: y\r\n\r\nbody\r\n",
                peer_ip="203.0.113.10",
            )

        huge = b"From: bob@external.test\r\nTo: alice@cartaiv.test\r\nSubject: big\r\n\r\n" + (
            b"A" * (self.engine.max_message_bytes + 10)
        )
        with self.assertRaises(SecurityError):
            self.engine.receive_smtp_message(
                mail_from="bob@external.test",
                rcpt_tos=["alice@cartaiv.test"],
                raw_bytes=huge,
                peer_ip="198.51.100.9",
            )

        from veltrix_mail.ratelimit import ConnectionLimiter

        limiter = ConnectionLimiter(max_concurrent_per_ip=2, max_accepts_per_min_per_ip=50)
        self.assertTrue(limiter.acquire("203.0.113.77"))
        self.assertTrue(limiter.acquire("203.0.113.77"))
        self.assertFalse(limiter.acquire("203.0.113.77"))
        limiter.release("203.0.113.77")
        limiter.release("203.0.113.77")

    def test_dmarc_reject_and_dangerous_attachment(self) -> None:
        self.engine.store.execute(
            "UPDATE mail_domains SET dmarc_policy=? WHERE domain_name=?",
            ("reject", "cartaiv.test"),
        )
        self.engine.dns.upsert_record(
            "_dmarc.external.test",
            "TXT",
            "v=DMARC1; p=reject; adkim=r; aspf=r",
            priority=10,
        )
        spoof_raw, _, _ = build_rfc5322(
            from_addr="ceo@external.test",
            to_addrs=["alice@cartaiv.test"],
            subject="Wire now",
            text_body="spoofed without DKIM",
        )
        with self.assertRaises(SecurityError) as raised:
            self.engine.receive_smtp_message(
                mail_from="ceo@external.test",
                rcpt_tos=["alice@cartaiv.test"],
                raw_bytes=spoof_raw,
                peer_ip="203.0.113.99",
                helo_host="evil.example",
                tls_active=False,
            )
        self.assertEqual(raised.exception.detail.get("code"), "550 5.7.1")

        with self.assertRaises(SecurityError):
            build_rfc5322(
                from_addr="bob@external.test",
                to_addrs=["alice@cartaiv.test"],
                subject="Invoice",
                text_body="see attached",
                attachments=[
                    {
                        "filename": "invoice.exe",
                        "content_type": "application/octet-stream",
                        "content": b"MZ fake",
                    }
                ],
            )

        exe_raw = (
            b"From: bob@external.test\r\n"
            b"To: alice@cartaiv.test\r\n"
            b"Subject: Invoice\r\n"
            b"MIME-Version: 1.0\r\n"
            b"Content-Type: multipart/mixed; boundary=b1\r\n"
            b"\r\n"
            b"--b1\r\n"
            b"Content-Type: text/plain\r\n\r\n"
            b"see attached\r\n"
            b"--b1\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Content-Disposition: attachment; filename=\"payload.exe\"\r\n"
            b"\r\n"
            b"MZ fake\r\n"
            b"--b1--\r\n"
        )
        with self.assertRaises(SecurityError):
            self.engine.receive_smtp_message(
                mail_from="bob@external.test",
                rcpt_tos=["alice@cartaiv.test"],
                raw_bytes=exe_raw,
                peer_ip="198.51.100.20",
                helo_host="mx.external.test",
                tls_active=True,
            )


class TestImapsExternalTls(unittest.TestCase):
    def test_imaps_implicit_tls_login_with_external_pem(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            cert = base / "fullchain.pem"
            key = base / "privkey.pem"
            _write_self_signed(cert, key)
            store = MailStore(base / "mail.sqlite3")
            engine = MailEngine(
                store,
                secure_dir=base / "secure",
                hostname="mail.cartaiv.test",
                dns_mode="local",
                tls_cert_path=cert,
                tls_key_path=key,
            )
            engine.create_domain(domain_name="cartaiv.test", dmarc_policy="none")
            engine.create_account(email_address="alice@cartaiv.test", password="alice-secret-pw!")
            imap = ManagedImapServer(
                engine,
                host="127.0.0.1",
                port=0,
                implicit_tls=True,
                require_tls_for_auth=True,
                default_domain="mail.cartaiv.test",
            )
            imap.start()
            try:
                ctx = ssl.create_default_context(cafile=str(cert))
                ctx.check_hostname = False
                client = imaplib.IMAP4_SSL("127.0.0.1", imap.port, ssl_context=ctx)
                typ, _ = client.login("alice@cartaiv.test", "alice-secret-pw!")
                self.assertEqual(typ, "OK")
                typ, _ = client.select("INBOX")
                self.assertEqual(typ, "OK")
                client.logout()

                time.sleep(0.05)
                _write_self_signed(cert, key, cn="mail.cartaiv.com")
                os.utime(cert, None)
                os.utime(key, None)
                self.assertTrue(engine.reload_tls())
                ctx2 = ssl.create_default_context(cafile=str(cert))
                ctx2.check_hostname = False
                client2 = imaplib.IMAP4_SSL("127.0.0.1", imap.port, ssl_context=ctx2)
                typ, _ = client2.login("alice@cartaiv.test", "alice-secret-pw!")
                self.assertEqual(typ, "OK")
                client2.logout()
            finally:
                imap.stop()
                engine.stop_worker()


if __name__ == "__main__":
    unittest.main()

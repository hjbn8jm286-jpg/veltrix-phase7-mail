"""Federation core HTTP — Phase 0 health + Phase 1 Genesis + Phase 2 Identity API."""
from __future__ import annotations

import json
import os
import ssl
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import __phase__, __version__
from .config import ROOT, config_digest, load_config
from .logging_setup import setup_logging

STARTED_AT = time.time()

# Ensure genesis package importable
_GENESIS_PARENT = str(ROOT / "genesis")
if _GENESIS_PARENT not in sys.path:
    sys.path.insert(0, _GENESIS_PARENT)
_IDENTITY_PARENT = str(ROOT / "identity")
if _IDENTITY_PARENT not in sys.path:
    sys.path.insert(0, _IDENTITY_PARENT)
_VAULT_PARENT = str(ROOT / "vault")
if _VAULT_PARENT not in sys.path:
    sys.path.insert(0, _VAULT_PARENT)
_PULSE_PARENT = str(ROOT / "pulse")
if _PULSE_PARENT not in sys.path:
    sys.path.insert(0, _PULSE_PARENT)
_SOVEREIGN_PARENT = str(ROOT / "sovereign")
if _SOVEREIGN_PARENT not in sys.path:
    sys.path.insert(0, _SOVEREIGN_PARENT)
_TREATY_PARENT = str(ROOT / "treaty")
if _TREATY_PARENT not in sys.path:
    sys.path.insert(0, _TREATY_PARENT)
_MAIL_PARENT = str(ROOT / "mail")
if _MAIL_PARENT not in sys.path:
    sys.path.insert(0, _MAIL_PARENT)


def build_health(cfg: dict[str, Any]) -> dict[str, Any]:
    health_cfg = cfg.get("health") or {}
    server_cfg = cfg.get("server") or {}
    tls_enabled = bool(
        (server_cfg.get("tls_cert") or os.environ.get("VF_TLS_CERT"))
        and (server_cfg.get("tls_key") or os.environ.get("VF_TLS_KEY"))
    )
    body: dict[str, Any] = {
        "ok": True,
        "service": "veltrix-federation-core",
        "phase": __phase__,
        "version": __version__,
        "motto": (cfg.get("project") or {}).get("motto"),
        "security": {
            "bind_public": bool(server_cfg.get("bind_public")),
            "require_auth": bool((cfg.get("security") or {}).get("require_auth")),
            "allow_remote_commands": bool(
                (cfg.get("security") or {}).get("allow_remote_commands")
            ),
            "tls_enabled": tls_enabled,
            "tls_min_version": (
                ("TLSv1.3" if getattr(ssl, "HAS_TLSv1_3", False) else "TLSv1.2")
                if tls_enabled
                else "none"
            ),
        },
        "genesis": {
            "enabled": True,
            "version": "0.1.0",
            "identity_crypto": "phase2-identity-0.1.0",
            "vault": "unimplemented",
            "public_dns": "unimplemented",
        },
        "identity": {
            "enabled": True,
            "version": "0.1.0",
            "algorithm": "Ed25519",
            "key_storage": "encrypted_pem_plus_platform_secret",
        },
        "vault": {
            "enabled": True,
            "version": "0.1.0",
            "e2e": True,
            "group_encryption": "openmls-sidecar",
            "hsm": "pkcs11-optional",
            "independent_audit": "not_performed",
            "production_clearance": False,
        },
        "pulse": {
            "enabled": True,
            "version": "0.1.1",
            "broker": "nats-jetstream",
            "websocket": "/v1/pulse/ws",
            "plaintext_transport": False,
            "holds_user_private_keys": False,
            "production_clearance": False,
        },
        "sovereign": {
            "enabled": True,
            "version": "0.1.0",
            "hardware_hsm": False,
            "audit_status": "not_performed",
            "production_clearance": False,
        },
        "treaty": {
            "enabled": True,
            "version": "0.1.0",
            "official_server_required": False,
            "holds_user_private_keys": False,
            "hardware_hsm": False,
            "audit_status": "not_performed",
            "production_clearance": False,
        },
        "mail": {
            "enabled": True,
            "version": "0.1.0",
            "protocols": ["smtp", "imap", "jmap"],
            "auth_protocols": ["spf", "dkim", "dmarc"],
            "mls_e2ee": "UNAVAILABLE (E_NOSYS)",
            "production_clearance": False,
        },
    }
    if health_cfg.get("include_uptime", True):
        body["uptime_s"] = round(time.time() - STARTED_AT, 3)
    if health_cfg.get("include_config_digest", True):
        body["config_digest"] = config_digest(cfg)
    return body


def _build_genesis(cfg: dict[str, Any]):
    from veltrix_genesis.api import GenesisAPI
    from veltrix_genesis.auth import AuthRegistry
    from veltrix_genesis.engine import GenesisEngine
    from veltrix_genesis.store import Store
    from veltrix_identity.api import IdentityAPI
    from veltrix_identity.engine import IdentityEngine
    from veltrix_identity.store import Store as IdentityStore
    from veltrix_vault.api import VaultAPI
    from veltrix_vault.engine import VaultEngine
    from veltrix_vault.store import Store as VaultStore
    from veltrix_pulse.api import PulseAPI
    from veltrix_pulse.engine import PulseEngine
    from veltrix_pulse.store import Store as PulseStore

    gcfg = cfg.get("genesis") or {}
    data_dir = Path(gcfg.get("data_dir") or "data")
    if not data_dir.is_absolute():
        data_dir = ROOT / data_dir
    db_path = data_dir / (gcfg.get("db_filename") or "genesis.sqlite3")
    identity_db_path = data_dir / (gcfg.get("identity_db_filename") or "identity.sqlite3")
    vault_db_path = data_dir / (gcfg.get("vault_db_filename") or "vault.sqlite3")
    pulse_db_path = data_dir / (gcfg.get("pulse_db_filename") or "pulse.sqlite3")
    key_dir = data_dir / (gcfg.get("identity_key_dir") or "identity-keys")
    vault_secure_dir = data_dir / (gcfg.get("vault_secure_dir") or "vault-secure")
    store = Store(db_path)
    engine = GenesisEngine(
        store,
        rate_limit_per_min=int((cfg.get("security") or {}).get("rate_limit_per_min") or 120),
    )
    identity_store = IdentityStore(identity_db_path)
    identity_engine = IdentityEngine(identity_store, key_dir=key_dir, genesis_engine=engine)
    vault_store = VaultStore(vault_db_path)
    vault_engine = VaultEngine(vault_store, secure_dir=vault_secure_dir)
    engine.vault_engine = vault_engine
    identity_engine.vault_engine = vault_engine
    # sovereign_engine attached below after construction
    sidecar_sock = os.environ.get("VF_VAULT_SIDECAR_SOCKET")
    sidecar_token = os.environ.get("VF_VAULT_SIDECAR_TOKEN")
    if sidecar_sock and sidecar_token:
        from veltrix_vault.sidecar_client import EndpointSidecar

        identity_engine.sidecar = EndpointSidecar(sidecar_sock, sidecar_token)
    sec = cfg.get("security") or {}
    auth = AuthRegistry(
        tokens=sec.get("tokens") or {},
        require_auth=bool(sec.get("require_auth", True)),
        identity_engine=identity_engine,
    )
    pcfg = cfg.get("pulse") or {}
    connect_broker = bool(pcfg.get("connect_broker", True))
    if os.environ.get("VF_PULSE_CONNECT_BROKER", "").lower() in ("0", "false", "no"):
        connect_broker = False
    from veltrix_sovereign.api import SovereignAPI
    from veltrix_sovereign.engine import SovereignEngine
    from veltrix_sovereign.store import Store as SovereignStore

    sovereign_db_path = data_dir / (gcfg.get("sovereign_db_filename") or "sovereign.sqlite3")
    sovereign_engine = SovereignEngine(
        SovereignStore(sovereign_db_path),
        genesis_engine=engine,
        identity_engine=identity_engine,
        vault_engine=vault_engine,
    )
    engine.sovereign_engine = sovereign_engine
    from veltrix_treaty.api import TreatyAPI
    from veltrix_treaty.engine import TreatyEngine
    from veltrix_treaty.store import Store as TreatyStore
    from veltrix_treaty.transport import FederationTransport
    treaty_db_path = data_dir / (gcfg.get("treaty_db_filename") or "treaty.sqlite3")
    treaty_ca = (cfg.get("server") or {}).get("tls_ca") or os.environ.get("VF_TLS_CA") or None
    treaty_engine = TreatyEngine(
        TreatyStore(treaty_db_path),
        sovereign_engine=sovereign_engine,
        vault_engine=vault_engine,
        transport=FederationTransport(ca_file=treaty_ca, verify_tls=bool(treaty_ca)),
        allow_private_endpoints=True,
    )
    pulse_engine = PulseEngine(
        PulseStore(pulse_db_path),
        broker_url=str(pcfg.get("broker_url") or os.environ.get("VF_NATS_URL") or "nats://127.0.0.1:4222"),
        connect_broker=connect_broker,
        identity_engine=identity_engine,
        genesis_engine=engine,
        vault_engine=vault_engine,
        sovereign_engine=sovereign_engine,
    )
    sovereign_engine.pulse = pulse_engine
    treaty_engine.pulse = pulse_engine

    def _resolve_pulse_actor(headers: dict[str, str]) -> str:
        prin = auth.authenticate(headers.get("Authorization") or headers.get("authorization"))
        return prin.principal_id

    def _authorize_mail_service(headers: dict[str, str]) -> bool:
        try:
            prin = auth.authenticate(headers.get("Authorization") or headers.get("authorization"))
        except Exception:
            return False
        return bool(prin.is_operator)

    def _resolve_vault_actor(headers: dict[str, str]) -> str | None:
        hdr = headers.get("Authorization") or headers.get("authorization")
        if not hdr:
            return None
        try:
            prin = auth.authenticate(hdr)
            return prin.principal_id
        except Exception:
            # Backwards-compat for Phase 3 dev tokens that pass raw actor IDs directly.
            return None

    pulse_api = PulseAPI(pulse_engine, resolve_actor=_resolve_pulse_actor)
    sovereign_api = SovereignAPI(sovereign_engine, resolve_actor=_resolve_pulse_actor)
    treaty_api = TreatyAPI(treaty_engine, resolve_actor=_resolve_pulse_actor)

    def _identity_revoked(identity_id: str) -> bool:
        try:
            row = identity_engine.get_identity(identity_id)
        except Exception:
            # Operator principals are not Identity rows.
            return False
        if not row:
            return False
        status = str(row.get("lifecycle_status") or row.get("status") or "").lower()
        return status in ("revoked", "suspended")

    from veltrix_pulse.ws_hub import PulseWsHub

    pulse_ws_hub = PulseWsHub(
        pulse_engine,
        resolve_actor=_resolve_pulse_actor,
        is_revoked=_identity_revoked,
    )
    pulse_engine.on_published = pulse_ws_hub.fanout_envelope

    mcfg = cfg.get("mail") or {}
    mail_db_path = data_dir / (gcfg.get("mail_db_filename") or "mail.sqlite3")
    mail_secure_dir = data_dir / (gcfg.get("mail_secure_dir") or "mail-secure")
    mail_api = None
    mail_engine = None
    try:
        from veltrix_mail.api import MailAPI
        from veltrix_mail.engine import MailEngine
        from veltrix_mail.store import MailStore
    except ImportError:
        if "mail" in cfg:
            raise
    else:
        from veltrix_mail.outbound_relay import RelayConfig
        from veltrix_mail.production import is_production_mode

        production = is_production_mode(cfg)
        dns_mode = str(mcfg.get("dns_mode") or ("public" if production else "local"))
        relay_cfg = RelayConfig.from_mapping(mcfg.get("relay") or {})
        mail_engine = MailEngine(
            MailStore(mail_db_path),
            secure_dir=mail_secure_dir,
            hostname=str(mcfg.get("hostname") or "mail.veltrix.test"),
            shared_dns_hub=mcfg.get("shared_dns_hub"),
            genesis_engine=engine,
            identity_engine=identity_engine,
            vault_engine=vault_engine,
            pulse_engine=pulse_engine,
            treaty_engine=treaty_engine,
            rate_limit_per_min=int((cfg.get("security") or {}).get("rate_limit_per_min") or 120),
            dns_mode=dns_mode,
            relay_config=relay_cfg,
            tls_cert_path=mcfg.get("tls_cert") or os.environ.get("VF_MAIL_TLS_CERT"),
            tls_key_path=mcfg.get("tls_key") or os.environ.get("VF_MAIL_TLS_KEY"),
            production=production,
            ip_rate_limit_per_min=int(mcfg.get("ip_rate_limit_per_min") or 0) or None,
            user_rate_limit_per_min=int(mcfg.get("user_rate_limit_per_min") or 0) or None,
            max_connections_per_ip=int(mcfg.get("max_connections_per_ip") or 20),
            max_accepts_per_min_per_ip=int(mcfg.get("max_accepts_per_min_per_ip") or 60),
        )
        mail_api = MailAPI(
            mail_engine,
            resolve_actor=_resolve_pulse_actor,
            service_authorizer=_authorize_mail_service,
        )

        def _on_treaty_mail_ingress(env: dict[str, Any]) -> None:
            meta = env.get("encryption_metadata") or {}
            mail_engine.ingest_federation_message(
                recipient=str(meta.get("recipient_email") or env.get("recipient_identity_id") or ""),
                sender_addr_or_id=str(meta.get("sender_email") or env.get("sender_identity_id") or ""),
                federation_msg_id=str(env.get("federation_message_id") or ""),
                hpke_envelope={
                    "suite": meta.get("suite") or "HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305",
                    "encapsulated_key": meta.get("encapsulated_key") or "",
                    "ciphertext": env.get("encrypted_payload") or "",
                    "aad_b64": meta.get("aad_b64") or "",
                    "treaty_id": env.get("treaty_id"),
                    "sender_identity_id": env.get("sender_identity_id"),
                    "recipient_identity_id": env.get("recipient_identity_id"),
                },
                source_domain_id=str(env.get("source_domain_id") or ""),
            )

        treaty_engine.mail_ingress_hook = _on_treaty_mail_ingress

    return (
        GenesisAPI(engine, auth),
        IdentityAPI(identity_engine),
        VaultAPI(vault_engine, resolve_actor=_resolve_vault_actor),
        pulse_api,
        pulse_ws_hub,
        sovereign_api,
        treaty_api,
        mail_api,
        mail_engine,
        str(db_path),
        str(identity_db_path),
        str(vault_db_path),
        str(pulse_db_path),
        str(sovereign_db_path),
        str(treaty_db_path),
        str(mail_db_path),
    )


class FederationHandler(BaseHTTPRequestHandler):
    cfg: dict[str, Any] = {}
    log = None
    genesis_api = None
    identity_api = None
    vault_api = None
    pulse_api = None
    pulse_ws_hub = None
    sovereign_api = None
    treaty_api = None
    mail_api = None

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        if self.log:
            self.log.info(fmt % args, extra={"event": "http", "path": self.path})

    def _send_raw(self, code: int, payload: bytes | dict[str, Any], content_type: str = "application/json; charset=utf-8") -> None:
        if isinstance(payload, (bytes, bytearray)):
            data = bytes(payload)
            ctype = content_type
        else:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            ctype = "application/json; charset=utf-8"
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Veltrix-Federation-Phase", str(__phase__))
        self.send_header("Access-Control-Allow-Origin", "http://127.0.0.1")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
        self.end_headers()
        self.wfile.write(data)

    def _send(self, code: int, payload: dict[str, Any]) -> None:
        self._send_raw(code, payload)

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return b""
        return self.rfile.read(length)

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        if path in ("/health", "/healthz", "/"):
            self._send(200, build_health(self.cfg))
            return
        if path == "/version":
            self._send(
                200,
                {
                    "ok": True,
                    "version": __version__,
                    "phase": __phase__,
                    "project": (self.cfg.get("project") or {}).get("name"),
                },
            )
            return
        if path.startswith("/v1/genesis") or path == "/v1/openapi.json":
            if self.genesis_api is None:
                raise RuntimeError("genesis_api not initialized")
            code, payload = self.genesis_api.handle(
                "GET", path, dict(self.headers), b"", parsed.query
            )
            self._send(code, payload)
            return
        if path.startswith("/v1/identity"):
            if self.identity_api is None:
                raise RuntimeError("identity_api not initialized")
            code, payload = self.identity_api.handle("GET", path, dict(self.headers), {})
            self._send(code, payload)
            return
        if path.startswith("/v1/vault"):
            if self.vault_api is None:
                raise RuntimeError("vault_api not initialized")
            code, payload = self.vault_api.handle("GET", path, dict(self.headers), {})
            self._send(code, payload)
            return
        if path == "/v1/pulse/ws":
            if self.pulse_ws_hub is None:
                raise RuntimeError("pulse_ws_hub not initialized")
            if self.pulse_ws_hub.handle_http_upgrade(self):
                return
        if path.startswith("/v1/pulse"):
            if self.pulse_api is None:
                raise RuntimeError("pulse_api not initialized")
            code, payload = self.pulse_api.handle(
                "GET", path, dict(self.headers), {}, parsed.query
            )
            self._send(code, payload)
            return
        if path.startswith("/v1/sovereign"):
            if self.sovereign_api is None:
                raise RuntimeError("sovereign_api not initialized")
            code, payload = self.sovereign_api.handle(
                "GET", path, dict(self.headers), b"", parsed.query
            )
            self._send(code, payload)
            return
        if path == "/federation/v1/mail-directory":
            if self.mail_api is None:
                raise RuntimeError("mail_api not initialized")
            from urllib.parse import parse_qs

            qs = {k: v[0] for k, v in parse_qs(parsed.query).items()}
            res = self.mail_api.engine.public_directory_lookup(qs.get("q") or qs.get("email") or "")
            self._send(200, res)
            return
        if path.startswith("/v1/treaty") or path.startswith("/federation/v1"):
            if self.treaty_api is None:
                raise RuntimeError("treaty_api not initialized")
            code, payload = self.treaty_api.handle(
                "GET", path, dict(self.headers), b"", parsed.query
            )
            self._send(code, payload)
            return
        if path.startswith("/v1/mail") or path == "/.well-known/jmap":
            if self.mail_api is None:
                raise RuntimeError("mail_api not initialized")
            code, payload, ctype = self.mail_api.handle(
                "GET", path, dict(self.headers), b"", parsed.query
            )
            self._send_raw(code, payload, ctype)
            return
        if path.startswith("/admin"):
            self._serve_admin(path)
            return
        self._send(404, {"ok": False, "error": "not_found", "path": path})

    def do_POST(self) -> None:  # noqa: N802
        self._mutate("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._mutate("PUT")

    def do_PATCH(self) -> None:  # noqa: N802
        self._mutate("PATCH")

    def do_DELETE(self) -> None:  # noqa: N802
        self._mutate("DELETE")

    def _mutate(self, method: str) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if not (
            path.startswith("/v1/genesis")
            or path == "/v1/openapi.json"
            or path.startswith("/v1/identity")
            or path.startswith("/v1/vault")
            or path.startswith("/v1/pulse")
            or path.startswith("/v1/sovereign")
            or path.startswith("/v1/treaty")
            or path.startswith("/federation/v1")
            or path.startswith("/v1/mail")
        ):
            self._send(404, {"ok": False, "error": "not_found", "path": path})
            return
        body = self._read_body()
        if path.startswith("/v1/mail"):
            if self.mail_api is None:
                raise RuntimeError("mail_api not initialized")
            code, payload, ctype = self.mail_api.handle(
                method, path, dict(self.headers), body, parsed.query
            )
            self._send_raw(code, payload, ctype)
            return
        if path.startswith("/v1/identity"):
            if self.identity_api is None:
                raise RuntimeError("identity_api not initialized")
            try:
                payload_in = json.loads(body.decode("utf-8")) if body else {}
            except json.JSONDecodeError as e:
                self._send(400, {"ok": False, "error": "invalid_json", "message": str(e)})
                return
            code, payload = self.identity_api.handle(method, path, dict(self.headers), payload_in)
        elif path.startswith("/v1/vault"):
            if self.vault_api is None:
                raise RuntimeError("vault_api not initialized")
            try:
                payload_in = json.loads(body.decode("utf-8")) if body else {}
            except json.JSONDecodeError as e:
                self._send(400, {"ok": False, "error": "invalid_json", "message": str(e)})
                return
            code, payload = self.vault_api.handle(method, path, dict(self.headers), payload_in)
        elif path.startswith("/v1/pulse"):
            if self.pulse_api is None:
                raise RuntimeError("pulse_api not initialized")
            if method == "DELETE":
                code, payload = self.pulse_api.handle(
                    "DELETE", path, dict(self.headers), {}, parsed.query
                )
            else:
                try:
                    payload_in = json.loads(body.decode("utf-8")) if body else {}
                except json.JSONDecodeError as e:
                    self._send(400, {"ok": False, "error": "invalid_json", "message": str(e)})
                    return
                code, payload = self.pulse_api.handle(
                    method, path, dict(self.headers), payload_in, parsed.query
                )
        elif path.startswith("/v1/sovereign"):
            if self.sovereign_api is None:
                raise RuntimeError("sovereign_api not initialized")
            code, payload = self.sovereign_api.handle(method, path, dict(self.headers), body, parsed.query)
        elif path.startswith("/v1/treaty") or path.startswith("/federation/v1"):
            if self.treaty_api is None:
                raise RuntimeError("treaty_api not initialized")
            code, payload = self.treaty_api.handle(method, path, dict(self.headers), body, parsed.query)
        else:
            if self.genesis_api is None:
                raise RuntimeError("genesis_api not initialized")
            code, payload = self.genesis_api.handle(
                method, path, dict(self.headers), body, parsed.query
            )
        self._send(code, payload)

    def _serve_admin(self, path: str) -> None:
        admin_root = ROOT / "clients" / "admin"
        rel = "index.html" if path in ("/admin", "/admin/") else path[len("/admin/") :]
        target = (admin_root / rel).resolve()
        if not str(target).startswith(str(admin_root.resolve())) or not target.is_file():
            self._send(404, {"ok": False, "error": "not_found"})
            return
        data = target.read_bytes()
        ctype = "text/html; charset=utf-8"
        if target.suffix == ".js":
            ctype = "application/javascript"
        elif target.suffix == ".css":
            ctype = "text/css"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def create_server(cfg: dict[str, Any] | None = None) -> ThreadingHTTPServer:
    cfg = cfg or load_config()
    server_cfg = cfg.get("server") or {}
    host = str(server_cfg.get("host") or "127.0.0.1")
    port = int(server_cfg.get("port") or 8787)
    if port in (80, 443):
        raise RuntimeError(
            "HTTP API refuses ports 80/443 so the existing edge proxy on this host is left untouched."
        )
    from veltrix_mail.production import is_production_mode, validate_production_startup

    production = is_production_mode(cfg)
    if production:
        validate_production_startup(cfg)
    if server_cfg.get("bind_public") and host in ("0.0.0.0", "::") and not production:
        raise RuntimeError(
            "Refuses public bind (bind_public + 0.0.0.0). "
            "Keep localhost until later phase approval."
        )
    if production and host in ("0.0.0.0", "::") and not (cfg.get("mail") or {}).get("allow_public_http"):
        # Mail ports may be public; the HTTP/JMAP API stays on localhost unless
        # an operator explicitly opts in after deciding reverse-proxy policy.
        host = "127.0.0.1"
    log = setup_logging(
        level=str((cfg.get("logging") or {}).get("level") or "INFO"),
        json_logs=bool((cfg.get("logging") or {}).get("json", True)),
    )
    (
        genesis_api,
        identity_api,
        vault_api,
        pulse_api,
        pulse_ws_hub,
        sovereign_api,
        treaty_api,
        mail_api,
        mail_engine,
        db_path,
        identity_db_path,
        vault_db_path,
        pulse_db_path,
        sovereign_db_path,
        treaty_db_path,
        mail_db_path,
    ) = _build_genesis(cfg)
    class _NodeHandler(FederationHandler):
        pass

    _NodeHandler.cfg = cfg
    _NodeHandler.log = log
    _NodeHandler.genesis_api = genesis_api
    _NodeHandler.identity_api = identity_api
    _NodeHandler.vault_api = vault_api
    _NodeHandler.pulse_api = pulse_api
    _NodeHandler.pulse_ws_hub = pulse_ws_hub
    _NodeHandler.sovereign_api = sovereign_api
    _NodeHandler.treaty_api = treaty_api
    _NodeHandler.mail_api = mail_api
    httpd = ThreadingHTTPServer((host, port), _NodeHandler)
    httpd.mail_engine = mail_engine  # type: ignore[attr-defined]
    httpd.smtp_server = None  # type: ignore[attr-defined]
    httpd.imap_server = None  # type: ignore[attr-defined]

    mcfg = cfg.get("mail") or {}
    cleanup_hooks: list[Any] = []
    httpd.smtp_submission_server = None  # type: ignore[attr-defined]
    if mcfg.get("enable_servers"):
        from veltrix_mail.imap_server import ManagedImapServer
        from veltrix_mail.smtp_server import ManagedSmtpServer

        mail_host = str(mcfg.get("bind_host") or host)
        default_domain = str(mcfg.get("hostname") or "localhost.veltrix.test")
        inbound_port = mcfg.get("smtp_inbound_port")
        submission_port = mcfg.get("smtp_submission_port")
        split_ports = inbound_port is not None or submission_port is not None

        if split_ports:
            smtp_srv = ManagedSmtpServer(
                mail_engine,
                host=mail_host,
                port=int(inbound_port or 0),
                submission_mode=False,
                inbound_only=True,
                require_starttls=False,
                auth_required=False,
                auth_require_tls=True,
                allow_auth=False,
                default_domain=default_domain,
            )
            smtp_sub = ManagedSmtpServer(
                mail_engine,
                host=mail_host,
                port=int(submission_port or 0),
                submission_mode=True,
                inbound_only=False,
                require_starttls=True,
                auth_required=True,
                auth_require_tls=True,
                allow_auth=True,
                default_domain=default_domain,
            )
            smtp_srv.start()
            smtp_sub.start()
            httpd.smtp_submission_server = smtp_sub  # type: ignore[attr-defined]
            cleanup_hooks.extend([smtp_srv.stop, smtp_sub.stop])
        else:
            smtp_srv = ManagedSmtpServer(
                mail_engine,
                host=mail_host,
                port=int(mcfg.get("smtp_port") or 0),
                submission_mode=bool(mcfg.get("smtp_submission_mode", False)),
                auth_require_tls=bool(mcfg.get("smtp_auth_require_tls", True)),
                default_domain=default_domain,
            )
            smtp_srv.start()
            cleanup_hooks.append(smtp_srv.stop)

        imap_srv = ManagedImapServer(
            mail_engine,
            host=mail_host,
            port=int(mcfg.get("imap_port") or 0),
            implicit_tls=bool(mcfg.get("imap_implicit_tls", False)),
            require_tls_for_auth=bool(mcfg.get("imap_require_tls_for_auth", True)),
            default_domain=default_domain,
        )
        imap_srv.start()
        mail_engine.start_worker()
        mail_engine.start_tls_watcher()
        httpd.smtp_server = smtp_srv  # type: ignore[attr-defined]
        httpd.imap_server = imap_srv  # type: ignore[attr-defined]
        cleanup_hooks.extend([mail_engine.stop_worker, imap_srv.stop])

        if production:
            import signal

            def _reload_tls(_signum=None, _frame=None) -> None:
                try:
                    if mail_engine.external_certs is not None:
                        mail_engine.external_certs.reload()
                    https_certs = getattr(httpd, "https_certs", None)
                    if https_certs is not None and https_certs is not mail_engine.external_certs:
                        https_certs.reload()
                except Exception:
                    log.exception("TLS certificate reload failed")

            try:
                signal.signal(signal.SIGHUP, _reload_tls)
            except Exception:
                pass
            httpd.reload_tls = _reload_tls  # type: ignore[attr-defined]

    edge_srv = None
    edge_port = server_cfg.get("edge_http_port") or os.environ.get("VF_EDGE_HTTP_PORT")
    if edge_port and host in ("127.0.0.1", "localhost"):
        import threading

        edge_srv = ThreadingHTTPServer(("127.0.0.1", int(edge_port)), _NodeHandler)
        threading.Thread(target=edge_srv.serve_forever, daemon=True).start()
        cleanup_hooks.append(edge_srv.shutdown)
        cleanup_hooks.append(edge_srv.server_close)

    # These stores belong to this server. Release them after the optional
    # mail workers and edge listener, including when both are disabled.
    cleanup_hooks.extend([
        pulse_api.engine.close,
        pulse_api.engine.store.close,
        treaty_api.engine.store.close,
        sovereign_api.engine.store.close,
    ])
    orig_close = httpd.server_close

    def _close_all() -> None:
        pending = cleanup_hooks[:]
        cleanup_hooks.clear()
        try:
            for fn in pending:
                try:
                    fn()
                except Exception:
                    log.exception("Federation shutdown hook failed")
        finally:
            orig_close()

    httpd.server_close = _close_all  # type: ignore[method-assign]
    httpd.https_certs = None  # type: ignore[attr-defined]
    httpd.tls_context = None  # type: ignore[attr-defined]
    tls_cert = server_cfg.get("tls_cert") or os.environ.get("VF_TLS_CERT")
    tls_key = server_cfg.get("tls_key") or os.environ.get("VF_TLS_KEY")
    tls_client_ca = server_cfg.get("tls_client_ca") or os.environ.get("VF_TLS_CLIENT_CA")
    scheme = "http"
    if tls_cert and tls_key:
        from veltrix_mail.tls_certs import ExternalCertificateStore

        mail_store = getattr(mail_engine, "external_certs", None) if mail_engine is not None else None
        same_mail_pem = (
            mail_store is not None
            and mail_store.available
            and Path(str(mail_store.cert_path)).resolve() == Path(str(tls_cert)).resolve()
            and Path(str(mail_store.key_path)).resolve() == Path(str(tls_key)).resolve()
        )
        https_store = mail_store if same_mail_pem else ExternalCertificateStore(
            tls_cert, tls_key, production=production
        )
        ctx = https_store.context
        if getattr(ssl, "HAS_TLSv1_3", False):
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        else:
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if tls_client_ca:
            ctx.load_verify_locations(cafile=str(tls_client_ca))
            ctx.verify_mode = ssl.CERT_REQUIRED
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        httpd.https_certs = https_store  # type: ignore[attr-defined]
        httpd.tls_context = ctx  # type: ignore[attr-defined]
        scheme = "https"
        if not hasattr(httpd, "reload_tls"):
            def _reload_https(_signum=None, _frame=None) -> None:
                try:
                    if mail_engine is not None and mail_engine.external_certs is not None:
                        mail_engine.external_certs.reload()
                    store = getattr(httpd, "https_certs", None)
                    if store is not None and (
                        mail_engine is None or store is not mail_engine.external_certs
                    ):
                        store.reload()
                except Exception:
                    log.exception("TLS certificate reload failed")

            httpd.reload_tls = _reload_https  # type: ignore[attr-defined]
    log.info(
        "federation core listening",
        extra={
            "event": "listen",
            "path": f"{scheme}://{host}:{port}",
            "msg_detail": f"tls={scheme == 'https'} genesis={db_path} identity={identity_db_path} vault={vault_db_path} pulse={pulse_db_path} sovereign={sovereign_db_path} treaty={treaty_db_path} mail={mail_db_path} ws=/v1/pulse/ws",
        },
    )
    return httpd


def main() -> None:
    cfg = load_config()
    httpd = create_server(cfg)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()

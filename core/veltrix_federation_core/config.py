"""Configuration loader — Phase 0.

Supports JSON always; YAML via stdlib-safe minimal subset parser
(no third-party crypto or networking). Prefer JSON in CI.
"""
from __future__ import annotations

import json
import os
import hashlib
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG = ROOT / "config" / "default.yaml"
DEFAULT_CONFIG_JSON = ROOT / "config" / "default.json"


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    """Minimal indentation-based YAML subset (maps + scalars only)."""
    root: dict[str, Any] = {}
    stack: list[tuple[int, dict[str, Any]]] = [(-1, root)]

    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        line = raw.strip()
        if ":" not in line:
            raise ValueError(f"unsupported yaml line: {raw!r}")
        key, _, rest = line.partition(":")
        key = key.strip()
        val = rest.strip()
        while stack and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]
        if val == "":
            child: dict[str, Any] = {}
            parent[key] = child
            stack.append((indent, child))
        else:
            if (val.startswith('"') and val.endswith('"')) or (
                val.startswith("'") and val.endswith("'")
            ):
                parent[key] = val[1:-1]
            elif val.lower() in ("true", "false"):
                parent[key] = val.lower() == "true"
            elif val.isdigit():
                parent[key] = int(val)
            else:
                parent[key] = val
    return root


def load_config(path: str | Path | None = None) -> dict[str, Any]:
    env_path = os.environ.get("VF_CONFIG")
    # Prefer JSON (supports nested tokens). If VF_CONFIG points at the legacy
    # default.yaml stub, redirect to default.json unless VF_CONFIG_FORCE=1.
    if path:
        cfg_path = Path(path)
    elif env_path:
        cfg_path = Path(env_path)
        if (
            os.environ.get("VF_CONFIG_FORCE", "").lower() not in ("1", "true", "yes")
            and cfg_path.resolve() == DEFAULT_CONFIG.resolve()
            and DEFAULT_CONFIG_JSON.is_file()
        ):
            cfg_path = DEFAULT_CONFIG_JSON
    elif DEFAULT_CONFIG_JSON.is_file():
        cfg_path = DEFAULT_CONFIG_JSON
    else:
        cfg_path = DEFAULT_CONFIG
    if not cfg_path.is_file():
        raise FileNotFoundError(f"config not found: {cfg_path}")

    text = cfg_path.read_text(encoding="utf-8")
    if cfg_path.suffix.lower() == ".json":
        data = json.loads(text)
    else:
        data = _parse_simple_yaml(text)

    # Env overrides
    server = data.setdefault("server", {})
    if os.environ.get("VF_HOST"):
        server["host"] = os.environ["VF_HOST"]
    if os.environ.get("VF_PORT"):
        server["port"] = int(os.environ["VF_PORT"])
    logging = data.setdefault("logging", {})
    if os.environ.get("VF_LOG_LEVEL"):
        logging["level"] = os.environ["VF_LOG_LEVEL"]
    project = data.setdefault("project", {})
    if os.environ.get("VF_ENV"):
        project["env"] = os.environ["VF_ENV"]
    genesis = data.setdefault("genesis", {})
    if os.environ.get("VF_DATA_DIR"):
        genesis["data_dir"] = os.environ["VF_DATA_DIR"]

    mail = data.setdefault("mail", {})
    if os.environ.get("VF_MAIL_HOSTNAME"):
        mail["hostname"] = os.environ["VF_MAIL_HOSTNAME"]
    if os.environ.get("VF_MAIL_DNS_MODE"):
        mail["dns_mode"] = os.environ["VF_MAIL_DNS_MODE"]
    if os.environ.get("VF_MAIL_BIND_HOST"):
        mail["bind_host"] = os.environ["VF_MAIL_BIND_HOST"]
    if os.environ.get("VF_MAIL_TLS_CERT"):
        mail["tls_cert"] = os.environ["VF_MAIL_TLS_CERT"]
    if os.environ.get("VF_MAIL_TLS_KEY"):
        mail["tls_key"] = os.environ["VF_MAIL_TLS_KEY"]
    if os.environ.get("VF_MAIL_PRODUCTION", "").lower() in ("1", "true", "yes"):
        mail["production"] = True
    if os.environ.get("VF_MAIL_ENABLE_SERVERS", "").lower() in ("1", "true", "yes"):
        mail["enable_servers"] = True
    if os.environ.get("VF_MAIL_SMTP_INBOUND_PORT"):
        mail["smtp_inbound_port"] = int(os.environ["VF_MAIL_SMTP_INBOUND_PORT"])
    if os.environ.get("VF_MAIL_SMTP_SUBMISSION_PORT"):
        mail["smtp_submission_port"] = int(os.environ["VF_MAIL_SMTP_SUBMISSION_PORT"])
    if os.environ.get("VF_MAIL_IMAP_PORT"):
        mail["imap_port"] = int(os.environ["VF_MAIL_IMAP_PORT"])
        mail["imap_implicit_tls"] = True
    relay = mail.setdefault("relay", {})
    if os.environ.get("VF_MAIL_RELAY_HOST"):
        relay["host"] = os.environ["VF_MAIL_RELAY_HOST"]
    if os.environ.get("VF_MAIL_RELAY_PORT"):
        relay["port"] = int(os.environ["VF_MAIL_RELAY_PORT"])
    if os.environ.get("VF_MAIL_RELAY_USERNAME"):
        relay["username"] = os.environ["VF_MAIL_RELAY_USERNAME"]
    if os.environ.get("VF_MAIL_RELAY_TLS_MODE"):
        relay["tls_mode"] = os.environ["VF_MAIL_RELAY_TLS_MODE"]
    if os.environ.get("VF_MAIL_RELAY_PASSWORD_FILE"):
        relay["password_file"] = os.environ["VF_MAIL_RELAY_PASSWORD_FILE"]
    # Password itself is read at engine start from env/file and never stored back into config dumps
    # unless already present in the process environment.
    # HTTP TLS is opt-in. Mail listeners use VF_MAIL_TLS_* so the localhost
    # health port is not forced onto HTTPS by the SMTP/IMAPS certificate paths.
    if os.environ.get("VF_TLS_CERT") and not server.get("tls_cert"):
        server["tls_cert"] = os.environ["VF_TLS_CERT"]
    if os.environ.get("VF_TLS_KEY") and not server.get("tls_key"):
        server["tls_key"] = os.environ["VF_TLS_KEY"]
    if os.environ.get("VF_OPERATOR_TOKEN"):
        tokens = data.setdefault("security", {}).setdefault("tokens", {})
        # Production operator token replaces development defaults when provided.
        if is_production_env():
            data["security"]["tokens"] = {
                os.environ["VF_OPERATOR_TOKEN"]: {
                    "principal_id": "prin-operator-prod",
                    "display_name": "Production Operator",
                    "roles": ["federation.operator"],
                }
            }
        elif os.environ["VF_OPERATOR_TOKEN"] not in tokens:
            tokens[os.environ["VF_OPERATOR_TOKEN"]] = {
                "principal_id": "prin-operator-env",
                "display_name": "Env Operator",
                "roles": ["federation.operator"],
            }
    return data


def is_production_env() -> bool:
    env = str(os.environ.get("VF_ENV") or "").strip().lower()
    return env in ("production", "prod") or str(os.environ.get("VF_MAIL_PRODUCTION") or "").strip().lower() in (
        "1",
        "true",
        "yes",
    )


def config_digest(data: dict[str, Any]) -> str:
    blob = json.dumps(
        data,
        sort_keys=True,
        ensure_ascii=False,
        default=lambda o: f"<{type(o).__name__}>",
    ).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:16]

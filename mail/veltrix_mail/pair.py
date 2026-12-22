"""AURUM IV Letter pair-subdomain helpers: DNS-safe labels, reserved names, HPKE envelope checks."""
from __future__ import annotations

import base64
import hashlib
import re
from typing import Any

from .errors import SecurityError, ValidationError
from .security import assert_no_crlf, normalize_domain, normalize_email

HPKE_SUITE = "HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305"
DURABILITY_D3 = "D3"
PAIR_STATUS_ACTIVE = "active"
PAIR_STATUS_REVOKED = "revoked"

# DNS label: 1-63 chars, LDH, no leading/trailing hyphen.
PAIR_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
PAIR_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")

RESERVED_PAIR_LABELS = frozenset(
    {
        "mail",
        "www",
        "api",
        "admin",
        "smtp",
        "imap",
        "jmap",
        "letter",
        "root",
        "postmaster",
        "mx",
        "ns",
        "ns1",
        "ns2",
        "pop",
        "pop3",
        "imap4",
        "submission",
        "autoconfig",
        "autodiscover",
        "dkim",
        "dmarc",
        "spf",
        "abuse",
        "noreply",
        "no-reply",
        "hostmaster",
        "webmaster",
        "ftp",
        "localhost",
        "cartaiv",
    }
)

HPKE_STUB_SUBJECT = "[HPKE E2EE Sealed Envelope]"
HPKE_STUB_BODY = "[Encrypted end-to-end with RFC 9180 HPKE X25519/ChaCha20-Poly1305]"


def normalize_pair_id(pair_id: str) -> str:
    raw = assert_no_crlf(str(pair_id or "").strip(), "pair_id")
    if not raw or not PAIR_ID_RE.fullmatch(raw):
        raise ValidationError("invalid pair_id", pair_id=pair_id)
    return raw


def normalize_pair_label(label: str) -> str:
    raw = assert_no_crlf(str(label or "").strip().lower().rstrip("."), "pair_label")
    if not raw or len(raw) > 63 or not PAIR_LABEL_RE.fullmatch(raw):
        raise ValidationError("pair label must be a DNS-safe hostname label", pair_label=label)
    if raw in RESERVED_PAIR_LABELS:
        raise ValidationError("pair label is reserved", pair_label=raw)
    if raw.startswith("xn--"):
        raise ValidationError("punycode pair labels are not allowed", pair_label=raw)
    return raw


def pair_domain_for(label: str, parent_domain: str) -> str:
    parent = normalize_domain(parent_domain)
    lab = normalize_pair_label(label)
    return normalize_domain(f"{lab}.{parent}")


def derive_pair_label(pair_id: str) -> str:
    """Derive a DNS-safe label from pair_id when the caller omits pair_label."""
    pid = normalize_pair_id(pair_id)
    cleaned = re.sub(r"[^a-z0-9-]", "-", pid.lower()).strip("-")
    cleaned = re.sub(r"-{2,}", "-", cleaned)
    if not cleaned:
        cleaned = "pair"
    if cleaned[0].isdigit() is False and not cleaned[0].isalnum():
        cleaned = "p" + cleaned
    if len(cleaned) > 63:
        digest = hashlib.sha256(pid.encode("utf-8")).hexdigest()[:10]
        cleaned = (cleaned[:52].rstrip("-") + "-" + digest)[:63]
    if cleaned in RESERVED_PAIR_LABELS or not PAIR_LABEL_RE.fullmatch(cleaned):
        digest = hashlib.sha256(pid.encode("utf-8")).hexdigest()[:12]
        cleaned = f"p{digest}"
    return normalize_pair_label(cleaned)


def validate_hpke_public_key(hpke_pk: Any) -> str:
    raw_b64 = str(hpke_pk or "").strip()
    if not raw_b64:
        raise ValidationError("each pair peer requires an HPKE public key")
    try:
        raw = base64.b64decode(raw_b64, validate=True)
    except Exception as exc:
        raise ValidationError("HPKE public key must be valid base64") from exc
    if len(raw) != 32:
        raise ValidationError("HPKE public key must be a 32-byte X25519 key")
    return raw_b64


def validate_hpke_envelope(envelope: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(envelope, dict):
        raise SecurityError(
            "FEDERATION HPKE E2EE requires endpoint-sealed hpke_envelope (server never fabricates E2EE on plaintext)"
        )
    suite = str(envelope.get("suite") or HPKE_SUITE)
    if suite != HPKE_SUITE:
        raise ValidationError("unsupported HPKE suite", suite=suite)
    enc_b64 = str(envelope.get("encapsulated_key") or "")
    ct_b64 = str(envelope.get("ciphertext") or "")
    if not enc_b64 or not ct_b64:
        raise ValidationError("hpke_envelope missing encapsulated_key or ciphertext")
    try:
        enc = base64.b64decode(enc_b64, validate=True)
        ct = base64.b64decode(ct_b64, validate=True)
    except Exception as exc:
        raise ValidationError("hpke_envelope fields must be valid base64") from exc
    if len(enc) < 32 or len(ct) < 16:
        raise ValidationError("hpke_envelope encapsulated_key or ciphertext is too short")
    aad_b64 = str(envelope.get("aad_b64") or "")
    if aad_b64:
        try:
            base64.b64decode(aad_b64, validate=True)
        except Exception as exc:
            raise ValidationError("hpke_envelope aad_b64 must be valid base64") from exc
    return {
        "suite": suite,
        "encapsulated_key": enc_b64,
        "ciphertext": ct_b64,
        "aad_b64": aad_b64,
    }


def envelope_content_digest(envelope: dict[str, Any]) -> str:
    material = (
        str(envelope.get("suite") or "")
        + "|"
        + str(envelope.get("encapsulated_key") or "")
        + "|"
        + str(envelope.get("ciphertext") or "")
        + "|"
        + str(envelope.get("aad_b64") or "")
    ).encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def assert_no_letter_plaintext(
    *,
    subject: str = "",
    text_body: str = "",
    html_body: str | None = None,
    attachments: list[dict[str, Any]] | None = None,
) -> None:
    if str(subject or "").strip() or str(text_body or "").strip() or str(html_body or "").strip() or attachments:
        raise SecurityError(
            "pair Letters must not include plaintext subject, body, or attachments; seal content in hpke_envelope"
        )


def normalize_peer_address(addr: str) -> str:
    return normalize_email(addr)

"""Security guards, password hashing, attachment inspection, spam/quarantine & audit sanitization."""
from __future__ import annotations

import hashlib
import hmac
import io
import os
import posixpath
import re
import secrets
import zipfile
from typing import Any

from .errors import SecurityError, ValidationError

MAX_MESSAGE_BYTES = 10 * 1024 * 1024  # 10 MiB
MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024  # 5 MiB per attachment
MAX_ARCHIVE_EXPAND_BYTES = 20 * 1024 * 1024  # 20 MiB ZIP bomb limit
MAX_ARCHIVE_RATIO = 100.0
MAX_MIME_DEPTH = 16
MAX_MIME_PARTS = 64

DANGEROUS_EXTENSIONS = frozenset(
    {
        ".exe", ".dll", ".bat", ".cmd", ".com", ".scr", ".pif", ".msi", ".msp",
        ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".ps1", ".psm1",
        ".sh", ".bash", ".zsh", ".csh", ".ksh",
        ".app", ".dmg", ".pkg", ".deb", ".rpm", ".so", ".dylib", ".hta", ".lnk",
    }
)

EXECUTABLE_MAGICS: tuple[tuple[bytes, str], ...] = (
    (b"MZ", "pe_executable"),
    (b"\x7fELF", "elf_executable"),
    (b"\xfe\xed\xfa\xce", "macho_32"),
    (b"\xfe\xed\xfa\xcf", "macho_64"),
    (b"\xcf\xfa\xed\xfe", "macho_64_le"),
    (b"\xca\xfe\xba\xbe", "macho_fat"),
    (b"#!", "script_shebang"),
)

EMAIL_ADDR_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
MAILBOX_NAME_RE = re.compile(r"^[A-Za-z0-9_./ -]{1,128}$")

# Sensitive keys scrubbed from all mail audit logs and diagnostic output
_SENSITIVE_KEYS = frozenset(
    {
        "password", "passwd", "secret", "token", "session_token",
        "private_key", "private_key_pem", "private_key_ref", "dkim_private_key",
        "authorization", "body", "text_body", "html_body", "raw_bytes",
        "plaintext", "ciphertext", "hpke_sk", "ed25519_sk",
    }
)


def assert_no_crlf(value: str, field: str = "header") -> str:
    if "\r" in value or "\n" in value or "\x00" in value:
        raise SecurityError(f"CRLF/NUL injection detected in {field}", field=field)
    return value


def assert_safe_rfc5322_headers(raw_bytes: bytes) -> None:
    """Reject NUL, bare CR/LF, and oversized header blocks before MIME parsing."""
    if b"\x00" in raw_bytes:
        raise SecurityError("NUL byte detected in message")
    header_blob = raw_bytes.split(b"\r\n\r\n", 1)[0]
    if len(header_blob) > 256 * 1024:
        raise SecurityError("message header block exceeds 256 KiB")
    stripped = header_blob.replace(b"\r\n", b"")
    if b"\n" in stripped or b"\r" in stripped:
        raise SecurityError("bare CR/LF detected in message headers")
    # Folded continuation lines must start with WSP; a new header after a lone fold is injection.
    for line in header_blob.split(b"\r\n"):
        if not line:
            continue
        if line[:1] in (b" ", b"\t"):
            continue
        if b":" not in line:
            raise SecurityError("malformed header line rejected")
        name = line.split(b":", 1)[0]
        if not name or b" " in name or b"\t" in name:
            raise SecurityError("invalid header name rejected")


def normalize_domain(domain: str) -> str:
    d = assert_no_crlf(str(domain or "").strip().lower().rstrip("."), "domain")
    if not d or len(d) > 253 or not DOMAIN_RE.fullmatch(d):
        raise ValidationError("invalid domain name", domain=domain)
    return d


def normalize_email(addr: str) -> str:
    s = assert_no_crlf(str(addr or "").strip(), "email")
    if not s or len(s) > 320 or "@" not in s:
        raise ValidationError("invalid email address", email=addr)
    local, dom = s.rsplit("@", 1)
    norm = f"{local}@{dom.lower()}"
    if not EMAIL_ADDR_RE.fullmatch(norm):
        raise ValidationError("invalid email address", email=addr)
    return norm


def split_email(addr: str) -> tuple[str, str]:
    norm = normalize_email(addr)
    local, dom = norm.rsplit("@", 1)
    return local, dom


def validate_mailbox_name(name: str) -> str:
    s = assert_no_crlf(str(name or "").strip(), "mailbox")
    if not s or ".." in s or s.startswith("/") or "\\" in s or not MAILBOX_NAME_RE.fullmatch(s):
        raise ValidationError("invalid mailbox name", mailbox=name)
    return s


def sanitize_filename(filename: str | None, fallback: str = "attachment.bin") -> str:
    raw = str(filename or "").strip()
    if not raw:
        return fallback
    if "\r" in raw or "\n" in raw or "\x00" in raw or ".." in raw.replace("\\", "/").split("/"):
        raise SecurityError("unsafe attachment filename (path traversal or control chars)")
    base = posixpath.basename(raw.replace("\\", "/")).strip()
    if not base or base in (".", ".."):
        return fallback
    clean = re.sub(r"[^A-Za-z0-9._ -]", "_", base)[:180]
    return clean or fallback


def inspect_attachment(filename: str | None, content_type: str, data: bytes) -> dict[str, Any]:
    """Validate attachment path safety, size, extension, magic bytes, and ZIP bombs."""
    clean_name = sanitize_filename(filename)
    if len(data) > MAX_ATTACHMENT_BYTES:
        raise SecurityError(
            "attachment exceeds maximum size",
            filename=clean_name,
            size=len(data),
            limit=MAX_ATTACHMENT_BYTES,
        )
    ext = os.path.splitext(clean_name)[1].lower()
    ctype = assert_no_crlf((content_type or "application/octet-stream").split(";")[0].strip().lower(), "content_type")
    flags: list[str] = []

    if ext in DANGEROUS_EXTENSIONS:
        raise SecurityError(
            "dangerous executable/script attachment blocked",
            filename=clean_name,
            extension=ext,
        )
    for magic, kind in EXECUTABLE_MAGICS:
        if data.startswith(magic):
            raise SecurityError(
                "executable binary magic bytes blocked",
                filename=clean_name,
                detected_magic=kind,
                claimed_type=ctype,
            )

    # MIME vs magic-bytes sanity checks
    if ctype == "application/pdf" and data and not data.startswith(b"%PDF-"):
        flags.append("mime_magic_mismatch:pdf")
    if ctype == "image/png" and data and not data.startswith(b"\x89PNG\r\n\x1a\n"):
        flags.append("mime_magic_mismatch:png")

    # ZIP / archive inspection (ZIP bomb + nested executable check)
    is_zip = ext in (".zip", ".docx", ".xlsx", ".pptx") or ctype in ("application/zip", "application/x-zip-compressed")
    if data.startswith(b"PK\x03\x04") or is_zip:
        if data.startswith(b"PK\x03\x04"):
            try:
                with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                    total_uncomp = 0
                    for info in zf.infolist():
                        if ".." in info.filename.replace("\\", "/").split("/") or info.filename.startswith("/"):
                            raise SecurityError("zip entry path traversal blocked", entry=info.filename)
                        total_uncomp += int(info.file_size)
                        if total_uncomp > MAX_ARCHIVE_EXPAND_BYTES:
                            raise SecurityError(
                                "zip bomb / excessive uncompressed size blocked",
                                uncompressed_bytes=total_uncomp,
                                limit=MAX_ARCHIVE_EXPAND_BYTES,
                            )
                        comp = max(1, int(info.compress_size))
                        if info.file_size > 1024 * 1024 and (info.file_size / comp) > MAX_ARCHIVE_RATIO:
                            raise SecurityError(
                                "zip bomb compression ratio exceeded",
                                ratio=round(info.file_size / comp, 1),
                            )
                        entry_ext = os.path.splitext(info.filename)[1].lower()
                        if ext == ".zip" and entry_ext in DANGEROUS_EXTENSIONS:
                            raise SecurityError(
                                "executable entry inside zip archive blocked",
                                entry=info.filename,
                            )
            except zipfile.BadZipFile as exc:
                if ext == ".zip":
                    raise SecurityError("corrupt zip attachment rejected") from exc

    return {
        "filename": clean_name,
        "content_type": ctype,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "flags": flags,
        "safe": True,
    }


def hash_password(password: str) -> str:
    if not password or len(password) < 4:
        raise ValidationError("password must be at least 4 characters")
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt$16384$8$1${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        alg, n_s, r_s, p_s, salt_hex, dk_hex = stored_hash.split("$")
        if alg != "scrypt":
            return False
        dk = hashlib.scrypt(
            password.encode("utf-8"),
            salt=bytes.fromhex(salt_hex),
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=32,
        )
        return hmac.compare_digest(dk.hex(), dk_hex)
    except Exception:
        return False


def score_inbound_spam_and_quarantine(
    *,
    spf_result: str,
    dkim_result: str,
    dmarc_result: str,
    dmarc_policy: str,
    subject: str,
    text_body: str,
    attachment_flags: list[str],
    header_from_domain: str,
    envelope_from_domain: str,
) -> dict[str, Any]:
    """Deterministic inbound spam/auth scoring; fail-safe to quarantine or reject."""
    score = 0
    reasons: list[str] = []

    if spf_result == "fail":
        score += 45
        reasons.append("spf_fail")
    elif spf_result == "softfail":
        score += 20
        reasons.append("spf_softfail")

    if dkim_result == "fail":
        score += 45
        reasons.append("dkim_fail")
    elif dkim_result == "none":
        score += 10
        reasons.append("dkim_none")

    if dmarc_result == "fail":
        score += 55
        reasons.append("dmarc_fail")

    if envelope_from_domain and header_from_domain and envelope_from_domain != header_from_domain:
        # Non-aligned envelope sender adds risk unless DKIM passed for header domain
        if dkim_result != "pass":
            score += 25
            reasons.append("envelope_header_mismatch")

    if attachment_flags:
        score += 30
        reasons.extend(attachment_flags)

    lowered = f"{subject}\n{text_body}".lower()
    spam_markers = (
        "urgent wire transfer",
        "verify your password immediately",
        "xjs*c4jdbqadn1.nsbn3*2idnen*gtube-standard-anti-ube-test-email*c.34x",
    )
    for marker in spam_markers:
        if marker in lowered:
            score += 80
            reasons.append("spam_signature")
            break

    action = "deliver"
    if dmarc_result == "fail" and dmarc_policy == "reject":
        action = "reject"
    elif (dmarc_result == "fail" and dmarc_policy == "quarantine") or score >= 60:
        action = "quarantine"

    return {"score": score, "action": action, "reasons": reasons}


def sanitize_audit_detail(detail: dict[str, Any] | None) -> dict[str, Any]:
    if not detail:
        return {}
    out: dict[str, Any] = {}
    for k, v in detail.items():
        kl = str(k).lower()
        if kl in _SENSITIVE_KEYS or "secret" in kl or "password" in kl or "private" in kl:
            out[k] = "[REDACTED]"
        elif isinstance(v, dict):
            out[k] = sanitize_audit_detail(v)
        elif isinstance(v, str) and len(v) > 512:
            out[k] = v[:512] + "..."
        else:
            out[k] = v
    return out

"""RFC 5322 / 2045-2049 MIME parser & builder with depth, part-count & attachment safety enforcement."""
from __future__ import annotations

import email
import email.policy
import email.utils
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid, parseaddr
from typing import Any

from .errors import SecurityError, ValidationError
from .security import (
    MAX_MESSAGE_BYTES,
    MAX_MIME_DEPTH,
    MAX_MIME_PARTS,
    assert_no_crlf,
    assert_safe_rfc5322_headers,
    inspect_attachment,
    normalize_email,
)


@dataclass
class ParsedAttachment:
    filename: str
    content_type: str
    content: bytes
    size_bytes: int
    sha256: str
    flags: list[str] = field(default_factory=list)


@dataclass
class ParsedMessage:
    message_id: str
    in_reply_to: str
    references: list[str]
    from_addr: str
    to_addrs: list[str]
    cc_addrs: list[str]
    subject: str
    date_header: str
    text_body: str
    html_body: str
    attachments: list[ParsedAttachment]
    headers: dict[str, str]
    raw_bytes: bytes


def _extract_addrs(raw_headers: list[str] | None) -> list[str]:
    if not raw_headers:
        return []
    out: list[str] = []
    for _display, addr in email.utils.getaddresses([str(x) for x in raw_headers]):
        if addr:
            out.append(normalize_email(addr))
    return out


def parse_rfc5322(raw_bytes: bytes) -> ParsedMessage:
    if len(raw_bytes) > MAX_MESSAGE_BYTES:
        raise SecurityError(
            "message exceeds MAX_MESSAGE_BYTES",
            size=len(raw_bytes),
            limit=MAX_MESSAGE_BYTES,
        )
    assert_safe_rfc5322_headers(raw_bytes)
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.SMTPUTF8)

    # Enforce MIME recursion depth & total part count before decoding payloads
    part_count = 0

    def _walk(node: email.message.Message, depth: int) -> None:
        nonlocal part_count
        if depth > MAX_MIME_DEPTH:
            raise SecurityError("MIME recursion depth exceeded", max_depth=MAX_MIME_DEPTH)
        part_count += 1
        if part_count > MAX_MIME_PARTS:
            raise SecurityError("MIME part count exceeded", max_parts=MAX_MIME_PARTS)
        if node.is_multipart():
            payload = node.get_payload()
            if isinstance(payload, list):
                for child in payload:
                    _walk(child, depth + 1)

    _walk(msg, 1)

    _, from_raw = parseaddr(str(msg.get("From") or ""))
    if not from_raw:
        raise ValidationError("missing From header")
    from_addr = normalize_email(from_raw)

    to_addrs = _extract_addrs(msg.get_all("To"))
    cc_addrs = _extract_addrs(msg.get_all("Cc"))
    subject = assert_no_crlf(str(msg.get("Subject") or ""), "Subject")
    message_id = assert_no_crlf(str(msg.get("Message-ID") or make_msgid()), "Message-ID")
    in_reply_to = assert_no_crlf(str(msg.get("In-Reply-To") or "").strip(), "In-Reply-To")
    refs_raw = assert_no_crlf(str(msg.get("References") or "").strip(), "References")
    references = [r for r in refs_raw.split() if r]
    date_header = assert_no_crlf(str(msg.get("Date") or formatdate(usegmt=True)), "Date")

    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[ParsedAttachment] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disp = str(part.get_content_disposition() or "").lower()
            ctype = str(part.get_content_type() or "application/octet-stream").lower()
            fname = part.get_filename()
            payload = part.get_payload(decode=True)
            if payload is None:
                raw_p = part.get_payload()
                payload = raw_p.encode("utf-8", errors="replace") if isinstance(raw_p, str) else b""

            if disp == "attachment" or fname:
                info = inspect_attachment(fname or "attachment.bin", ctype, payload)
                attachments.append(
                    ParsedAttachment(
                        filename=info["filename"],
                        content_type=info["content_type"],
                        content=payload,
                        size_bytes=info["size_bytes"],
                        sha256=info["sha256"],
                        flags=info["flags"],
                    )
                )
            elif ctype == "text/plain":
                charset = part.get_content_charset() or "utf-8"
                text_parts.append(payload.decode(charset, errors="replace"))
            elif ctype == "text/html":
                charset = part.get_content_charset() or "utf-8"
                html_parts.append(payload.decode(charset, errors="replace"))
            else:
                info = inspect_attachment("part.bin", ctype, payload)
                attachments.append(
                    ParsedAttachment(
                        filename=info["filename"],
                        content_type=info["content_type"],
                        content=payload,
                        size_bytes=info["size_bytes"],
                        sha256=info["sha256"],
                        flags=info["flags"],
                    )
                )
    else:
        ctype = str(msg.get_content_type() or "text/plain").lower()
        payload = msg.get_payload(decode=True)
        if payload is None:
            raw_p = msg.get_payload()
            payload = raw_p.encode("utf-8", errors="replace") if isinstance(raw_p, str) else b""
        charset = msg.get_content_charset() or "utf-8"
        if ctype == "text/html":
            html_parts.append(payload.decode(charset, errors="replace"))
        else:
            text_parts.append(payload.decode(charset, errors="replace"))

    hdrs: dict[str, str] = {}
    for k, v in msg.items():
        lk = k.lower()
        if lk not in hdrs:
            hdrs[lk] = str(v)

    return ParsedMessage(
        message_id=message_id,
        in_reply_to=in_reply_to,
        references=references,
        from_addr=from_addr,
        to_addrs=to_addrs,
        cc_addrs=cc_addrs,
        subject=subject,
        date_header=date_header,
        text_body="\n".join(text_parts),
        html_body="\n".join(html_parts),
        attachments=attachments,
        headers=hdrs,
        raw_bytes=raw_bytes,
    )


def build_rfc5322(
    *,
    from_addr: str,
    from_name: str = "",
    to_addrs: list[str],
    cc_addrs: list[str] | None = None,
    subject: str,
    text_body: str,
    html_body: str | None = None,
    attachments: list[dict[str, Any]] | None = None,
    message_id: str | None = None,
    in_reply_to: str | None = None,
    references: list[str] | None = None,
    extra_headers: dict[str, str] | None = None,
) -> tuple[bytes, str, list[dict[str, Any]]]:
    """Construct CRLF-canonical RFC 5322/MIME message bytes and validate all headers & attachments."""
    norm_from = normalize_email(from_addr)
    norm_to = [normalize_email(a) for a in to_addrs]
    norm_cc = [normalize_email(a) for a in (cc_addrs or [])]
    if not norm_to and not norm_cc:
        raise ValidationError("at least one To or Cc recipient required")

    msg = EmailMessage(policy=email.policy.SMTPUTF8)
    clean_name = assert_no_crlf(from_name, "from_name") if from_name else ""
    msg["From"] = formataddr((clean_name, norm_from)) if clean_name else norm_from
    msg["To"] = ", ".join(norm_to)
    if norm_cc:
        msg["Cc"] = ", ".join(norm_cc)
    msg["Subject"] = assert_no_crlf(subject, "subject")
    domain = norm_from.rsplit("@", 1)[1]
    mid = assert_no_crlf(message_id or make_msgid(domain=domain), "message_id")
    msg["Message-ID"] = mid
    msg["Date"] = formatdate(usegmt=True)
    if in_reply_to:
        msg["In-Reply-To"] = assert_no_crlf(in_reply_to, "in_reply_to")
    if references:
        msg["References"] = " ".join(assert_no_crlf(r, "references") for r in references)
    if extra_headers:
        for k, v in extra_headers.items():
            msg[assert_no_crlf(k, "header_name")] = assert_no_crlf(str(v), f"header:{k}")

    msg.set_content(text_body or "", subtype="plain", charset="utf-8")
    if html_body:
        msg.add_alternative(html_body, subtype="html", charset="utf-8")

    validated_atts: list[dict[str, Any]] = []
    for att in attachments or []:
        raw_content = att.get("content")
        if isinstance(raw_content, str):
            import base64
            data = base64.b64decode(raw_content)
        elif isinstance(raw_content, (bytes, bytearray)):
            data = bytes(raw_content)
        else:
            raise ValidationError("attachment content must be bytes or base64 string")
        info = inspect_attachment(
            att.get("filename"),
            str(att.get("content_type") or "application/octet-stream"),
            data,
        )
        maintype, subtype = (
            info["content_type"].split("/", 1)
            if "/" in info["content_type"]
            else ("application", "octet-stream")
        )
        msg.add_attachment(
            data,
            maintype=maintype,
            subtype=subtype,
            filename=info["filename"],
        )
        validated_atts.append(info)

    raw_bytes = msg.as_bytes(policy=email.policy.SMTPUTF8.clone(linesep="\r\n"))
    if len(raw_bytes) > MAX_MESSAGE_BYTES:
        raise SecurityError(
            "constructed message exceeds MAX_MESSAGE_BYTES",
            size=len(raw_bytes),
            limit=MAX_MESSAGE_BYTES,
        )
    return raw_bytes, mid, validated_atts

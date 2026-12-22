"""HTTP REST + JMAP router (/v1/mail/* and /.well-known/jmap) for V-Mail Global Mail."""
from __future__ import annotations

import base64
import json
import re
from typing import Any, Callable
from urllib.parse import parse_qs

from . import SEC_FEDERATION_MLS_E2EE, __protocol_imap__, __protocol_jmap__, __protocol_smtp__, __version__
from .engine import MailEngine
from .errors import Forbidden, MailError, NotFound, Unauthorized, ValidationError
from .jmap_api import JmapDispatcher


def _as_mail_unauthorized(exc: BaseException) -> Unauthorized | None:
    """Map Genesis/auth Unauthorized failures onto the mail HTTP 401 error."""
    if isinstance(exc, Unauthorized):
        return exc
    status = getattr(exc, "http_status", None)
    if status == 401 or exc.__class__.__name__ == "Unauthorized":
        message = getattr(exc, "message", None) or str(exc) or "authentication required"
        return Unauthorized(str(message))
    return None


class MailAPI:
    def __init__(
        self,
        engine: MailEngine,
        *,
        resolve_actor: Callable[[dict[str, str]], str] | None = None,
        service_authorizer: Callable[[dict[str, str]], bool] | None = None,
    ):
        self.engine = engine
        self.resolve_actor = resolve_actor
        self.service_authorizer = service_authorizer
        self.jmap = JmapDispatcher(engine)

    def _authenticate_http(self, headers: dict[str, str], qs: dict[str, str]) -> tuple[str, dict[str, Any] | None]:
        """Accept EITHER Basic <email:password> (standard IMAP/SMTP/JMAP account auth)
        OR Federation Bearer token (Identity session or operator principal).
        """
        auth_hdr = headers.get("Authorization") or headers.get("authorization") or ""
        if auth_hdr.startswith("Basic "):
            try:
                raw = base64.b64decode(auth_hdr[6:].strip()).decode("utf-8")
                email_addr, pw = raw.split(":", 1)
            except Exception as exc:
                raise Unauthorized("invalid Basic auth header") from exc
            try:
                acc = self.engine.authenticate_account(email_addr, pw)
            except ValidationError as exc:
                raise Unauthorized("invalid credentials") from exc
            return acc["email_address"], acc

        if self.resolve_actor is not None:
            try:
                actor = self.resolve_actor(headers)
            except Exception as exc:
                mapped = _as_mail_unauthorized(exc)
                if mapped is not None:
                    raise mapped from exc
                raise
            if self.engine._is_identity_revoked(actor):
                raise Forbidden("identity revoked")
            # If actor is an Identity ID bound to a mail account, attach that account
            acc_row = self.engine.store.fetchone(
                "SELECT account_id FROM mail_accounts WHERE identity_id=? AND status='active' LIMIT 1",
                (actor,),
            )
            acc = self.engine.get_account(acc_row["account_id"]) if acc_row else None
            return actor, acc

        raise Unauthorized("authentication required")

    def handle(
        self,
        method: str,
        path: str,
        headers: dict[str, str],
        body: bytes | dict[str, Any],
        query: str = "",
    ) -> tuple[int, bytes | dict[str, Any], str]:
        """Returns (status_code, payload_dict_or_raw_bytes, content_type)."""
        try:
            qs = {k: v[0] for k, v in parse_qs(query).items()}
            m = method.upper()

            if m == "GET" and path == "/v1/mail/health":
                return (
                    200,
                    {
                        "ok": True,
                        "service": "veltrix-mail",
                        "version": __version__,
                        "protocols": {
                            "smtp": __protocol_smtp__,
                            "imap": __protocol_imap__,
                            "jmap": __protocol_jmap__,
                        },
                        "mls_e2ee": "UNAVAILABLE (E_NOSYS)",
                    },
                    "application/json",
                )

            actor, bound_acc = self._authenticate_http(headers, qs)

            # Binary upload/download endpoints (JMAP RFC 8620)
            up_m = re.fullmatch(r"/v1/mail/jmap/upload/([^/]+)", path)
            if m == "POST" and up_m:
                acc_id = up_m.group(1)
                acc = self._authorize_account(acc_id, bound_acc)
                raw = body if isinstance(body, (bytes, bytearray)) else b""
                ctype = headers.get("Content-Type") or headers.get("content-type") or "application/octet-stream"
                fname = qs.get("name") or "upload.bin"
                bid = self.engine.store_blob(
                    account_id=acc["account_id"],
                    tenant_id=acc["tenant_id"],
                    content_type=ctype.split(";")[0].strip(),
                    filename=fname,
                    data=bytes(raw),
                )
                return (
                    201,
                    {
                        "accountId": acc["account_id"],
                        "blobId": bid,
                        "type": ctype.split(";")[0].strip(),
                        "size": len(raw),
                    },
                    "application/json",
                )

            dl_m = re.fullmatch(r"/v1/mail/jmap/download/([^/]+)/([^/]+)/([^/]+)", path)
            if m == "GET" and dl_m:
                acc_id, blob_id = dl_m.group(1), dl_m.group(2)
                acc = self._authorize_account(acc_id, bound_acc)
                blob = self.engine.get_blob(acc["account_id"], blob_id)
                return 200, bytes(blob["data"]), blob["content_type"]

            data: dict[str, Any]
            if isinstance(body, dict):
                data = body
            elif body:
                try:
                    data = json.loads(body.decode("utf-8"))
                except json.JSONDecodeError as exc:
                    raise ValidationError("invalid JSON body", detail=str(exc)) from exc
            else:
                data = {}

            # JMAP Session & Method Calls
            if m == "GET" and path in ("/.well-known/jmap", "/v1/mail/jmap/session"):
                acc = self._resolve_target_account(qs.get("account"), bound_acc)
                return 200, self.jmap.session_object(acc), "application/json"

            if m == "POST" and path == "/v1/mail/jmap":
                acc = self._resolve_target_account(qs.get("account") or data.get("accountId"), bound_acc)
                return 200, self.jmap.execute_request(acc, data), "application/json"

            # Domains & Multi-Tenancy
            if m == "POST" and path == "/v1/mail/domains":
                dom = self.engine.create_domain(
                    domain_name=str(data.get("domain_name") or ""),
                    display_name=str(data.get("display_name") or ""),
                    domain_id=data.get("domain_id"),
                    parent_domain=data.get("parent_domain"),
                    mx_host=data.get("mx_host"),
                    mx_port=int(data.get("mx_port") or 2525),
                    mx_tls_mode=str(data.get("mx_tls_mode") or "starttls"),
                    spf_policy=str(data.get("spf_policy") or "v=spf1 ip4:127.0.0.1 a mx -all"),
                    dmarc_policy=str(data.get("dmarc_policy") or "quarantine"),
                    dkim_selector=str(data.get("dkim_selector") or "v1"),
                    dkim_algorithm=str(data.get("dkim_algorithm") or "rsa-sha256"),
                    actor=actor,
                )
                return 200, {"ok": True, "domain": dom}, "application/json"

            if m == "GET" and path == "/v1/mail/domains":
                tid = bound_acc["tenant_id"] if bound_acc else qs.get("tenant_id")
                return 200, {"ok": True, "domains": self.engine.list_domains(tenant_id=tid)}, "application/json"

            if m == "POST" and path == "/v1/mail/domains/pair":
                self._require_service_actor(bound_acc, headers)
                peers = data.get("peers") or data.get("accounts") or []
                if not peers and data.get("peer_a") and data.get("peer_b"):
                    peers = [data.get("peer_a"), data.get("peer_b")]
                res = self.engine.provision_pair(
                    pair_id=str(data.get("pair_id") or ""),
                    pair_label=data.get("pair_label") or data.get("label"),
                    parent_domain=str(data.get("parent_domain") or "cartaiv.com"),
                    peers=list(peers),
                    actor=actor,
                )
                return 200, res, "application/json"

            if m == "GET" and path == "/v1/mail/domains/pair":
                self._require_service_actor(bound_acc, headers)
                key = qs.get("pair_id") or qs.get("pair_domain") or ""
                if not key:
                    raise ValidationError("pair_id or pair_domain query parameter required")
                return 200, {"ok": True, "pair": self.engine.get_pair(key)}, "application/json"

            pair_m = re.fullmatch(r"/v1/mail/domains/pair/([^/]+)", path)
            if pair_m:
                self._require_service_actor(bound_acc, headers)
                pair_key = pair_m.group(1)
                if m == "GET":
                    return 200, {"ok": True, "pair": self.engine.get_pair(pair_key)}, "application/json"
                if m == "DELETE":
                    purge = str(qs.get("purge") or data.get("purge") or "").lower() in ("1", "true", "yes")
                    return 200, self.engine.unbind_pair(pair_key, purge=purge, actor=actor), "application/json"

            rot_m = re.fullmatch(r"/v1/mail/domains/([^/]+)/dkim/rotate", path)
            if m == "POST" and rot_m:
                res = self.engine.rotate_dkim(
                    rot_m.group(1),
                    new_selector=str(data.get("selector") or "v2"),
                    algorithm=str(data.get("algorithm") or "ed25519-sha256"),
                    revoke_old=bool(data.get("revoke_old")),
                    actor=actor,
                )
                return 200, {"ok": True, "dkim": res}, "application/json"

            # Accounts & Identity Bindings
            if m == "POST" and path == "/v1/mail/accounts":
                acc = self.engine.create_account(
                    email_address=str(data.get("email_address") or ""),
                    password=str(data.get("password") or ""),
                    display_name=str(data.get("display_name") or ""),
                    identity_id=data.get("identity_id"),
                    vault_hpke_pk=data.get("vault_hpke_pk"),
                    routing_policy=str(data.get("routing_policy") or "auto"),
                    actor=actor,
                )
                return 200, {"ok": True, "account": acc}, "application/json"

            if m == "GET" and path == "/v1/mail/accounts":
                if bound_acc:
                    return 200, {"ok": True, "accounts": [bound_acc]}, "application/json"
                return (
                    200,
                    {"ok": True, "accounts": self.engine.list_accounts(domain_name=qs.get("domain"))},
                    "application/json",
                )

            if m == "POST" and path == "/v1/mail/bindings":
                target = str(data.get("account") or (bound_acc["account_id"] if bound_acc else ""))
                if bound_acc and target not in (bound_acc["account_id"], bound_acc["email_address"]):
                    raise Forbidden("cannot modify another account's identity binding")
                if not bound_acc and actor.startswith("id-"):
                    pw_check = data.get("account_password")
                    if not pw_check:
                        raise Unauthorized("account_password required to bind new email account")
                    self.engine.authenticate_account(target, str(pw_check))
                elif data.get("account_password") is not None:
                    self.engine.authenticate_account(target, str(data["account_password"]))
                acc = self.engine.bind_identity(
                    target,
                    identity_id=str(data.get("identity_id") or actor),
                    vault_hpke_pk=data.get("vault_hpke_pk"),
                    routing_policy=data.get("routing_policy"),
                    actor=actor,
                )
                return 200, {"ok": True, "account": acc}, "application/json"

            # Dual-System Route Resolution & Smart Send
            if m == "GET" and path == "/v1/mail/resolve-route":
                rcpt = qs.get("to") or ""
                if not rcpt:
                    raise ValidationError("query param 'to' required")
                sender_id = qs.get("from") or (bound_acc["account_id"] if bound_acc else None)
                route = self.engine.resolve_route(
                    rcpt,
                    sender_account_id=sender_id,
                    policy_override=qs.get("policy"),
                    requested_security=qs.get("security"),
                )
                return 200, {"ok": True, "route": route}, "application/json"

            if m == "POST" and path == "/v1/mail/send":
                sender_key = str(data.get("from") or (bound_acc["account_id"] if bound_acc else ""))
                sender = self._resolve_target_account(sender_key, bound_acc)
                to_raw = data.get("to") or []
                if isinstance(to_raw, str):
                    to_raw = [to_raw]
                cc_raw = data.get("cc") or []
                if isinstance(cc_raw, str):
                    cc_raw = [cc_raw]
                res = self.engine.send_smart(
                    sender_account_id=sender["account_id"],
                    to_addrs=list(to_raw),
                    cc_addrs=list(cc_raw),
                    subject=str(data.get("subject") or ""),
                    text_body=str(data.get("text_body") or data.get("body") or ""),
                    html_body=data.get("html_body"),
                    attachments=data.get("attachments"),
                    in_reply_to=data.get("in_reply_to"),
                    references=data.get("references"),
                    policy_override=data.get("policy"),
                    requested_security=data.get("security_level") or data.get("security"),
                    hpke_envelope=data.get("hpke_envelope"),
                    deliver_immediately=bool(data.get("deliver_immediately", True)),
                )
                return 200, res, "application/json"

            # Messages, Mailboxes & Search
            if m == "GET" and path == "/v1/mail/mailboxes":
                acc = self._resolve_target_account(qs.get("account"), bound_acc)
                return 200, {"ok": True, "mailboxes": self.engine.list_mailboxes(acc["account_id"])}, "application/json"

            if m == "GET" and path == "/v1/mail/messages":
                acc = self._resolve_target_account(qs.get("account"), bound_acc)
                msgs = self.engine.list_messages(
                    acc["account_id"],
                    mailbox_name=qs.get("mailbox"),
                    limit=int(qs.get("limit") or 50),
                )
                return 200, {"ok": True, "messages": msgs, "count": len(msgs)}, "application/json"

            if m == "GET" and path == "/v1/mail/search":
                acc = self._resolve_target_account(qs.get("account"), bound_acc)
                msgs = self.engine.search_messages(acc["account_id"], qs.get("q") or "", limit=int(qs.get("limit") or 50))
                return 200, {"ok": True, "messages": msgs, "count": len(msgs)}, "application/json"

            msg_m = re.fullmatch(r"/v1/mail/messages/([^/]+)", path)
            if m == "GET" and msg_m:
                acc = self._resolve_target_account(qs.get("account"), bound_acc)
                return 200, {"ok": True, "message": self.engine.get_message(acc["account_id"], msg_m.group(1))}, "application/json"

            if m == "GET" and path == "/v1/mail/receipts":
                acc = self._resolve_target_account(qs.get("account"), bound_acc)
                recs = self.engine.list_receipts(recipient=acc["email_address"])
                if qs.get("msg_id"):
                    rec = self.engine.get_receipt_for_message(qs["msg_id"])
                    recs = [rec] if rec else []
                return 200, {"ok": True, "receipts": recs, "count": len(recs)}, "application/json"

            rcpt_m = re.fullmatch(r"/v1/mail/receipts/([^/]+)", path)
            if m == "GET" and rcpt_m:
                acc = self._resolve_target_account(qs.get("account"), bound_acc)
                rec = self.engine.get_receipt(rcpt_m.group(1))
                if rec is None:
                    rec = self.engine.get_receipt_for_message(rcpt_m.group(1))
                if rec is None:
                    raise NotFound("receipt not found")
                if rec.get("recipient") != acc["email_address"] and rec.get("sender") != acc["email_address"]:
                    raise Forbidden("receipt not visible to this account")
                return 200, {"ok": True, "receipt": rec}, "application/json"

            if m == "GET" and path == "/v1/mail/queue":
                acc_id = bound_acc["account_id"] if bound_acc else qs.get("account")
                return 200, {"ok": True, "queue": self.engine.list_queue(account_id=acc_id)}, "application/json"

            if m == "POST" and path == "/v1/mail/queue/flush":
                return 200, {"ok": True, **self.engine.process_queue_once()}, "application/json"

            if m == "POST" and path == "/v1/mail/federation/ingest":
                msg = self.engine.ingest_federation_message(
                    recipient=str(data.get("recipient") or ""),
                    sender_addr_or_id=str(data.get("sender") or ""),
                    federation_msg_id=str(data.get("federation_message_id") or ""),
                    hpke_envelope=dict(data.get("hpke_envelope") or {}),
                    source_domain_id=str(data.get("source_domain_id") or ""),
                )
                return 200, {"ok": True, "message": msg}, "application/json"

            if m == "GET" and path == "/v1/mail/audit":
                tid = bound_acc["tenant_id"] if bound_acc else qs.get("tenant_id")
                if tid:
                    rows = self.engine.store.fetchall(
                        "SELECT * FROM mail_audit WHERE tenant_id=? ORDER BY ts DESC LIMIT 100", (tid,)
                    )
                else:
                    rows = self.engine.store.fetchall("SELECT * FROM mail_audit ORDER BY ts DESC LIMIT 100")
                return 200, {"ok": True, "events": rows}, "application/json"

            return 404, {"ok": False, "error": "not_found", "path": path}, "application/json"
        except MailError as exc:
            return exc.http_status, exc.to_dict(), "application/json"
        except Exception as exc:
            mapped = _as_mail_unauthorized(exc)
            if mapped is not None:
                return mapped.http_status, mapped.to_dict(), "application/json"
            return 500, {"ok": False, "error": "internal", "message": str(exc)}, "application/json"

    def _require_service_actor(self, bound_acc: dict[str, Any] | None, headers: dict[str, str]) -> None:
        if bound_acc is not None:
            raise Forbidden("pair provisioning requires a service/operator token")
        if self.service_authorizer is not None and not self.service_authorizer(headers):
            raise Forbidden("pair provisioning requires a service/operator token")

    def _authorize_account(self, account_id_or_email: str, bound_acc: dict[str, Any] | None) -> dict[str, Any]:
        acc = self.engine.get_account(account_id_or_email)
        if bound_acc is not None and acc["account_id"] != bound_acc["account_id"]:
            raise Forbidden("cross-account / cross-tenant access denied")
        return acc

    def _resolve_target_account(self, account_hint: str | None, bound_acc: dict[str, Any] | None) -> dict[str, Any]:
        if bound_acc is not None:
            if account_hint and account_hint not in (bound_acc["account_id"], bound_acc["email_address"]):
                raise Forbidden("cross-account / cross-tenant access denied")
            return bound_acc
        if not account_hint:
            raise ValidationError("account parameter required")
        return self.engine.get_account(account_hint)

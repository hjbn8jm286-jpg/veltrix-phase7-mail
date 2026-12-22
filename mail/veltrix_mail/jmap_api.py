"""RFC 8620 (JMAP Core) + RFC 8621 (JMAP Mail) Server Implementation."""
from __future__ import annotations

import base64
import json
from typing import Any

from . import SEC_FEDERATION_HPKE_E2EE, SEC_FEDERATION_MLS_E2EE, SEC_STANDARD_TLS
from .engine import MailEngine
from .errors import MailError, ValidationError


CORE_CAP = "urn:ietf:params:jmap:core"
MAIL_CAP = "urn:ietf:params:jmap:mail"
SUB_CAP = "urn:ietf:params:jmap:submission"
VELTRIX_CAP = "urn:veltrix:params:jmap:federation"


class JmapDispatcher:
    def __init__(self, engine: MailEngine):
        self.engine = engine

    def session_object(self, account: dict[str, Any], *, base_url: str = "/v1/mail/jmap") -> dict[str, Any]:
        acc_id = account["account_id"]
        return {
            "capabilities": {
                CORE_CAP: {
                    "maxSizeUpload": 10 * 1024 * 1024,
                    "maxConcurrentUpload": 4,
                    "maxSizeRequest": 10 * 1024 * 1024,
                    "maxConcurrentRequests": 8,
                    "maxCallsInRequest": 16,
                    "maxObjectsInGet": 500,
                    "maxObjectsInSet": 500,
                    "collationAlgorithms": ["i;ascii-casemap", "i;unicode-casemap"],
                },
                MAIL_CAP: {
                    "maxMailboxesPerEmail": 1,
                    "maxMailboxDepth": 10,
                    "maxSizeMailboxName": 128,
                    "maxSizeAttachmentsPerEmail": 10 * 1024 * 1024,
                    "emailQuerySortOptions": ["receivedAt", "from", "subject", "size"],
                    "mayCreateTopLevelMailbox": True,
                },
                SUB_CAP: {
                    "maxDelayedSend": 0,
                    "submissionExtensions": {},
                },
                VELTRIX_CAP: {
                    "identityId": account.get("identity_id"),
                    "routingPolicy": account.get("routing_policy"),
                    "supportedSecurityLevels": [
                        SEC_STANDARD_TLS,
                        SEC_FEDERATION_HPKE_E2EE,
                    ],
                    "mlsStatus": "UNAVAILABLE (E_NOSYS)",
                },
            },
            "accounts": {
                acc_id: {
                    "name": account["email_address"],
                    "isPersonal": True,
                    "isReadOnly": False,
                    "accountCapabilities": {
                        CORE_CAP: {},
                        MAIL_CAP: {},
                        SUB_CAP: {},
                        VELTRIX_CAP: {},
                    },
                }
            },
            "primaryAccounts": {
                CORE_CAP: acc_id,
                MAIL_CAP: acc_id,
                SUB_CAP: acc_id,
                VELTRIX_CAP: acc_id,
            },
            "username": account["email_address"],
            "apiUrl": base_url,
            "downloadUrl": f"{base_url}/download/{{accountId}}/{{blobId}}/{{name}}",
            "uploadUrl": f"{base_url}/upload/{{accountId}}",
            "eventSourceUrl": f"{base_url}/eventsource",
            "state": self._current_state(),
        }

    def _current_state(self) -> str:
        row = self.engine.store.fetchone("SELECT val FROM state_seq WHERE name='modseq'")
        return f"m{row['val'] if row else 1}"

    def execute_request(self, actor_account: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
        calls = payload.get("methodCalls")
        if not isinstance(calls, list):
            raise ValidationError("methodCalls must be a list")
        responses: list[Any] = []
        created_ids: dict[str, str] = {}

        for entry in calls:
            if not isinstance(entry, list) or len(entry) != 3:
                raise ValidationError("each methodCall must be [name, args, callId]")
            name, args, call_id = str(entry[0]), dict(entry[1] or {}), str(entry[2])
            if "accountId" in args and args["accountId"] != actor_account["account_id"]:
                # Enforce strict single-account / tenant isolation
                self.engine.assert_tenant_access(args["accountId"], actor_account["tenant_id"])
            acc_id = str(args.get("accountId") or actor_account["account_id"])
            try:
                out = self._dispatch_call(name, acc_id, args, created_ids)
                responses.append([name, out, call_id])
            except MailError as exc:
                responses.append(["error", {"type": exc.error, "description": exc.message, **exc.detail}, call_id])
        return {
            "methodResponses": responses,
            "sessionState": self._current_state(),
            "createdIds": created_ids,
        }

    def _dispatch_call(
        self,
        name: str,
        acc_id: str,
        args: dict[str, Any],
        created_ids: dict[str, str],
    ) -> dict[str, Any]:
        if name == "Core/echo":
            return args

        if name == "Mailbox/get":
            mboxes = self.engine.list_mailboxes(acc_id)
            ids = args.get("ids")
            if ids is not None:
                id_set = set(ids)
                mboxes = [m for m in mboxes if m["mailbox_id"] in id_set]
            lst = [
                {
                    "id": m["mailbox_id"],
                    "name": m["name"],
                    "role": m["role"] if m["role"] != "custom" else None,
                    "totalEmails": m["total_emails"],
                    "unreadEmails": m["unread_emails"],
                    "totalThreads": m["total_emails"],
                    "unreadThreads": m["unread_emails"],
                    "isSubscribed": bool(m["subscribed"]),
                }
                for m in mboxes
            ]
            return {"accountId": acc_id, "state": self._current_state(), "list": lst, "notFound": []}

        if name == "Mailbox/set":
            created: dict[str, Any] = {}
            updated: dict[str, Any] = {}
            destroyed: list[str] = []
            for cid, spec in (args.get("create") or {}).items():
                mb = self.engine.create_mailbox(acc_id, str(spec["name"]))
                created_ids[cid] = mb["mailbox_id"]
                created[cid] = {"id": mb["mailbox_id"], "name": mb["name"]}
            for mid, patch in (args.get("update") or {}).items():
                if "name" in patch:
                    self.engine.rename_mailbox(acc_id, mid, str(patch["name"]))
                updated[mid] = None
            for did in args.get("destroy") or []:
                self.engine.delete_mailbox(acc_id, str(did))
                destroyed.append(str(did))
            return {
                "accountId": acc_id,
                "oldState": self._current_state(),
                "newState": self._current_state(),
                "created": created,
                "updated": updated,
                "destroyed": destroyed,
            }

        if name == "Email/query":
            filt = args.get("filter") or {}
            limit = int(args.get("limit") or 50)
            if filt.get("text"):
                msgs = self.engine.search_messages(acc_id, str(filt["text"]), limit=limit)
            elif filt.get("inMailbox"):
                mb = self.engine.get_mailbox(acc_id, str(filt["inMailbox"]))
                msgs = self.engine.list_messages(acc_id, mailbox_name=mb["name"], limit=limit)
            else:
                msgs = self.engine.list_messages(acc_id, limit=limit)
            if filt.get("securityLevel"):
                msgs = [m for m in msgs if m["security_level"] == filt["securityLevel"]]
            return {
                "accountId": acc_id,
                "queryState": self._current_state(),
                "canCalculateChanges": False,
                "position": 0,
                "ids": [m["msg_id"] for m in msgs],
                "total": len(msgs),
            }

        if name == "Email/get":
            ids = args.get("ids")
            not_found: list[str] = []
            if ids is None:
                msgs = self.engine.list_messages(acc_id, limit=100)
            else:
                msgs = []
                for mid in ids:
                    try:
                        msgs.append(self.engine.get_message(acc_id, str(mid)))
                    except MailError:
                        not_found.append(str(mid))
            lst = [self._to_jmap_email(m) for m in msgs]
            return {"accountId": acc_id, "state": self._current_state(), "list": lst, "notFound": not_found}

        if name == "Email/set":
            created: dict[str, Any] = {}
            updated: dict[str, Any] = {}
            destroyed: list[str] = []
            for cid, spec in (args.get("create") or {}).items():
                # Store Draft or create message via blob/text
                mboxes = spec.get("mailboxIds") or {}
                mb_key = next(iter(mboxes.keys()), "Drafts")
                from .mime_codec import build_rfc5322

                acc = self.engine.get_account(acc_id)
                from_addrs = [x.get("email") for x in (spec.get("from") or []) if x.get("email")]
                to_addrs = [x.get("email") for x in (spec.get("to") or []) if x.get("email")]
                text_body = ""
                if spec.get("bodyValues") and spec.get("textBody"):
                    pid = spec["textBody"][0].get("partId")
                    text_body = (spec["bodyValues"].get(pid) or {}).get("value") or ""
                elif spec.get("text"):
                    text_body = str(spec["text"])

                atts: list[dict[str, Any]] = []
                for a in spec.get("attachments") or []:
                    blob = self.engine.get_blob(acc_id, str(a["blobId"]))
                    atts.append(
                        {
                            "filename": a.get("name") or blob.get("filename") or "att.bin",
                            "content_type": a.get("type") or blob.get("content_type"),
                            "content": blob["data"],
                        }
                    )

                raw, _, _ = build_rfc5322(
                    from_addr=from_addrs[0] if from_addrs else acc["email_address"],
                    to_addrs=to_addrs or [acc["email_address"]],
                    subject=str(spec.get("subject") or ""),
                    text_body=text_body,
                    attachments=atts,
                )
                stored = self.engine.append_message(
                    acc_id,
                    mailbox_name=mb_key,
                    raw_bytes=raw,
                    flags=["\\Draft"] if mb_key == "Drafts" else [],
                )
                created_ids[cid] = stored["msg_id"]
                created[cid] = {"id": stored["msg_id"], "blobId": stored["raw_blob_id"], "size": stored["size_bytes"]}

            for mid, patch in (args.get("update") or {}).items():
                if "keywords" in patch:
                    kws = patch["keywords"]
                    flags = []
                    if kws.get("$seen"):
                        flags.append("\\Seen")
                    if kws.get("$flagged"):
                        flags.append("\\Flagged")
                    if kws.get("$answered"):
                        flags.append("\\Answered")
                    if kws.get("$draft"):
                        flags.append("\\Draft")
                    self.engine.update_flags(acc_id, mid, replace=flags)
                if "mailboxIds" in patch:
                    dst = next(iter((patch["mailboxIds"] or {}).keys()), None)
                    if dst:
                        self.engine.move_message(acc_id, mid, dst)
                updated[mid] = None

            for did in args.get("destroy") or []:
                self.engine.update_flags(acc_id, str(did), add=["\\Deleted"])
                msg = self.engine.get_message(acc_id, str(did))
                if msg.get("mailbox_name"):
                    self.engine.expunge_mailbox(acc_id, msg["mailbox_name"])
                destroyed.append(str(did))

            return {
                "accountId": acc_id,
                "oldState": self._current_state(),
                "newState": self._current_state(),
                "created": created,
                "updated": updated,
                "destroyed": destroyed,
            }

        if name == "Thread/get":
            ids = args.get("ids") or []
            lst = []
            for tid in ids:
                rows = self.engine.store.fetchall(
                    "SELECT msg_id FROM messages WHERE account_id=? AND thread_id=? ORDER BY received_at ASC",
                    (acc_id, str(tid)),
                )
                if rows:
                    lst.append({"id": str(tid), "emailIds": [r["msg_id"] for r in rows]})
            return {"accountId": acc_id, "state": self._current_state(), "list": lst, "notFound": []}

        if name == "EmailSubmission/set":
            created = {}
            for cid, spec in (args.get("create") or {}).items():
                email_ref = str(spec["emailId"])
                if email_ref.startswith("#") and email_ref[1:] in created_ids:
                    email_ref = created_ids[email_ref[1:]]
                msg = self.engine.get_message(acc_id, email_ref)
                rcpts = msg["to_addrs"] + msg["cc_addrs"]
                env = spec.get("envelope") or {}
                if env.get("rcptTo"):
                    rcpts = [r["email"] for r in env["rcptTo"]]
                sub_atts: list[dict[str, Any]] = []
                for a in msg.get("attachments") or []:
                    if a.get("blob_id"):
                        blob = self.engine.get_blob(acc_id, str(a["blob_id"]))
                        sub_atts.append(
                            {
                                "filename": a.get("filename") or blob.get("filename") or "att.bin",
                                "content_type": a.get("content_type") or blob.get("content_type"),
                                "content": blob["data"],
                            }
                        )
                res = self.engine.send_smart(
                    sender_account_id=acc_id,
                    to_addrs=rcpts,
                    subject=msg["subject"],
                    text_body=msg["text_body"],
                    html_body=msg["html_body"] or None,
                    attachments=sub_atts or None,
                    policy_override=spec.get("veltrixPolicy"),
                    requested_security=spec.get("veltrixSecurity"),
                    hpke_envelope=spec.get("hpkeEnvelope"),
                    deliver_immediately=bool(spec.get("deliverImmediately", True)),
                )
                sub_id = f"sub-{cid}"
                created[cid] = {
                    "id": sub_id,
                    "sendAt": msg["created_at"],
                    "channel": res["channel"],
                    "securityLevel": res["security_level"],
                }
            return {
                "accountId": acc_id,
                "oldState": self._current_state(),
                "newState": self._current_state(),
                "created": created,
            }

        raise ValidationError(f"unsupported JMAP method: {name}")

    @staticmethod
    def _to_jmap_email(m: dict[str, Any]) -> dict[str, Any]:
        flags = set(m.get("flags") or [])
        kws: dict[str, bool] = {}
        if "\\Seen" in flags:
            kws["$seen"] = True
        if "\\Flagged" in flags:
            kws["$flagged"] = True
        if "\\Answered" in flags:
            kws["$answered"] = True
        if "\\Draft" in flags:
            kws["$draft"] = True
        if "$Quarantined" in flags:
            kws["$quarantined"] = True
        if "$VeltrixHPKE" in flags:
            kws["$veltrixHpke"] = True
        return {
            "id": m["msg_id"],
            "blobId": m["raw_blob_id"],
            "threadId": m["thread_id"],
            "mailboxIds": {m["mailbox_id"]: True} if m.get("mailbox_id") else {},
            "keywords": kws,
            "size": m["size_bytes"],
            "receivedAt": m["received_at"],
            "messageId": [m["message_id_hdr"]],
            "from": [{"email": m["from_addr"]}],
            "to": [{"email": x} for x in (m.get("to_addrs") or [])],
            "cc": [{"email": x} for x in (m.get("cc_addrs") or [])],
            "subject": m["subject"],
            "preview": m["preview"],
            "hasAttachment": bool(m.get("attachments")),
            "attachments": m.get("attachments") or [],
            "bodyValues": {"text": {"value": m["text_body"]}},
            "textBody": [{"partId": "text", "type": "text/plain"}],
            "security_level": m["security_level"],
            "veltrixSecurityLevel": m["security_level"],
            "veltrixTransport": m["transport_protocol"],
            "veltrixAuthResults": m.get("auth_results") or {},
            "veltrixHpkeEnvelope": m.get("hpke_envelope"),
            "veltrixDurabilityLevel": m.get("durability_level"),
            "veltrixReceipt": m.get("receipt"),
        }

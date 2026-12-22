"""RFC 3501 / 2177 / 4315 IMAP4rev1 Server (STARTTLS + IMAPS + IDLE + UID + SEARCH + FETCH + APPEND + STORE + EXPUNGE)."""
from __future__ import annotations

import asyncio
import base64
import re
import socket
import ssl
import threading
from typing import Any

from . import SEC_STANDARD_CLEAR, SEC_STANDARD_TLS
from .engine import MailEngine
from .errors import MailError, RateLimitError
from .security import validate_mailbox_name


def _tokenize_imap_args(s: str) -> list[Any]:
    """Tokenize IMAP command arguments supporting quoted strings and nested parenthesized lists."""
    tokens: list[Any] = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch in (" ", "\t"):
            i += 1
            continue
        if ch == "(":
            depth = 1
            j = i + 1
            in_q = False
            while j < n and depth > 0:
                c = s[j]
                if c == '"' and (j == 0 or s[j - 1] != "\\"):
                    in_q = not in_q
                elif not in_q:
                    if c == "(":
                        depth += 1
                    elif c == ")":
                        depth -= 1
                j += 1
            tokens.append(_tokenize_imap_args(s[i + 1 : j - 1]))
            i = j
            continue
        if ch == '"':
            j = i + 1
            buf: list[str] = []
            while j < n:
                c = s[j]
                if c == "\\" and j + 1 < n:
                    buf.append(s[j + 1])
                    j += 2
                    continue
                if c == '"':
                    j += 1
                    break
                buf.append(c)
                j += 1
            tokens.append("".join(buf))
            i = j
            continue
        j = i
        bracket_depth = 0
        while j < n:
            c = s[j]
            if c == "[":
                bracket_depth += 1
            elif c == "]" and bracket_depth > 0:
                bracket_depth -= 1
            elif c in (" ", "\t", "(", ")") and bracket_depth == 0:
                break
            j += 1
        tokens.append(s[i:j])
        i = j
    return tokens


def _parse_seq_set(spec: str, max_val: int) -> set[int]:
    out: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if ":" in part:
            a_s, b_s = part.split(":", 1)
            a = max_val if a_s == "*" else int(a_s)
            b = max_val if b_s == "*" else int(b_s)
            lo, hi = min(a, b), max(a, b)
            for k in range(lo, hi + 1):
                if k >= 1:
                    out.add(k)
        else:
            v = max_val if part == "*" else int(part)
            if v >= 1:
                out.add(v)
    return out


def _flatten_str_list(item: Any) -> list[str]:
    if isinstance(item, list):
        out: list[str] = []
        for x in item:
            out.extend(_flatten_str_list(x))
        return out
    return [str(item)]


class ImapSession:
    def __init__(
        self,
        engine: MailEngine,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        tls_ctx: ssl.SSLContext,
        *,
        is_tls: bool = False,
        require_tls_for_auth: bool = True,
    ):
        self.engine = engine
        self.reader = reader
        self.writer = writer
        self.tls_ctx = tls_ctx
        self.is_tls = is_tls
        self.require_tls_for_auth = require_tls_for_auth
        self.account: dict[str, Any] | None = None
        self.selected_mailbox: str | None = None
        self.read_only: bool = False
        self.closed = False

    def _caps(self) -> str:
        caps = ["IMAP4rev1", "IDLE", "UIDPLUS", "MOVE", "LITERAL+"]
        if not self.is_tls:
            caps.append("STARTTLS")
        if self.is_tls or not self.require_tls_for_auth:
            caps.append("AUTH=PLAIN")
        else:
            caps.append("LOGINDISABLED")
        return " ".join(caps)

    async def send_bytes(self, data: bytes) -> None:
        self.writer.write(data)
        await self.writer.drain()

    async def send_line(self, line: str) -> None:
        await self.send_bytes((line + "\r\n").encode("utf-8"))

    async def _read_line_with_literals(self) -> tuple[str, list[bytes]] | None:
        raw_line = await self.reader.readline()
        if not raw_line:
            return None
        line = raw_line.rstrip(b"\r\n").decode("utf-8", errors="replace")
        literals: list[bytes] = []
        while True:
            m = re.search(r"\{(\d+)(\+)?\}$", line)
            if not m:
                break
            lit_len = int(m.group(1))
            plus = bool(m.group(2))
            if lit_len > 15 * 1024 * 1024:
                raise ValueError("IMAP literal too large")
            if not plus:
                await self.send_line("+ Ready for literal data")
            lit = await self.reader.readexactly(lit_len)
            literals.append(lit)
            cont = await self.reader.readline()
            cont_s = cont.rstrip(b"\r\n").decode("utf-8", errors="replace")
            line = line[: m.start()] + f"__LIT_{len(literals) - 1}__" + cont_s
        return line, literals

    def _mbox_snapshot(self, mailbox_name: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        assert self.account is not None
        mb = self.engine.get_mailbox(self.account["account_id"], mailbox_name)
        msgs = self.engine.list_messages(
            self.account["account_id"], mailbox_name=mb["name"], limit=5000, offset=0
        )
        return mb, msgs

    async def run(self) -> None:
        try:
            await self.send_line(f"* OK [CAPABILITY {self._caps()}] Veltrix Mail IMAP4rev1 ready")
            while not self.closed:
                item = await self._read_line_with_literals()
                if item is None:
                    break
                line, literals = item
                if not line.strip():
                    continue
                parts = line.split(" ", 2)
                tag = parts[0]
                cmd = parts[1].upper() if len(parts) > 1 else ""
                rest = parts[2] if len(parts) > 2 else ""
                try:
                    await self._dispatch(tag, cmd, rest, literals)
                except MailError as exc:
                    await self.send_line(f"{tag} NO {exc.message}")
                except Exception as exc:
                    await self.send_line(f"{tag} BAD {exc}")
        except (EOFError, asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError):
            pass
        finally:
            try:
                self.writer.close()
                await self.writer.wait_closed()
            except Exception:
                pass

    async def _dispatch(self, tag: str, cmd: str, rest: str, literals: list[bytes]) -> None:
        if cmd == "CAPABILITY":
            await self.send_line(f"* CAPABILITY {self._caps()}")
            await self.send_line(f"{tag} OK CAPABILITY completed")
            return
        if cmd == "NOOP":
            if self.account and self.selected_mailbox:
                _, msgs = self._mbox_snapshot(self.selected_mailbox)
                await self.send_line(f"* {len(msgs)} EXISTS")
            await self.send_line(f"{tag} OK NOOP completed")
            return
        if cmd == "LOGOUT":
            await self.send_line("* BYE Veltrix Mail IMAP4rev1 logging out")
            await self.send_line(f"{tag} OK LOGOUT completed")
            self.closed = True
            return
        if cmd == "STARTTLS":
            if self.is_tls:
                await self.send_line(f"{tag} BAD TLS already active")
                return
            await self.send_line(f"{tag} OK Begin TLS negotiation now")
            await self.writer.start_tls(self.tls_ctx)
            self.is_tls = True
            return

        if cmd == "LOGIN":
            if not self.is_tls and self.require_tls_for_auth:
                await self.send_line(f"{tag} NO [PRIVACYREQUIRED] STARTTLS required before LOGIN")
                return
            args = _tokenize_imap_args(rest)
            if len(args) < 2:
                await self.send_line(f"{tag} BAD usage: LOGIN user pass")
                return
            user = self._sub_lit(str(args[0]), literals).decode("utf-8", errors="replace")
            pw = self._sub_lit(str(args[1]), literals).decode("utf-8", errors="replace")
            try:
                self.engine.check_rate_limit(
                    f"imap_auth_user:{user.strip().lower()}",
                    limit=max(8, self.engine.user_rate_limit_per_min // 3),
                )
            except RateLimitError:
                await self.send_line(f"{tag} NO [UNAVAILABLE] Too many authentication attempts")
                return
            self.account = self.engine.authenticate_account(user, pw)
            await self.send_line(f"{tag} OK [CAPABILITY {self._caps()}] LOGIN completed")
            return

        if cmd == "AUTHENTICATE":
            if not self.is_tls and self.require_tls_for_auth:
                await self.send_line(f"{tag} NO [PRIVACYREQUIRED] STARTTLS required")
                return
            args = _tokenize_imap_args(rest)
            mech = str(args[0]).upper() if args else ""
            if mech != "PLAIN":
                await self.send_line(f"{tag} NO unsupported mechanism")
                return
            if len(args) > 1:
                b64_payload = str(args[1])
            else:
                await self.send_line("+ ")
                raw_auth = await self.reader.readline()
                b64_payload = raw_auth.rstrip(b"\r\n").decode("ascii", errors="replace")
            decoded = base64.b64decode(b64_payload)
            parts = decoded.split(b"\x00")
            if len(parts) < 3:
                await self.send_line(f"{tag} NO malformed SASL PLAIN")
                return
            user = parts[1].decode("utf-8", errors="replace")
            pw = parts[2].decode("utf-8", errors="replace")
            try:
                self.engine.check_rate_limit(
                    f"imap_auth_user:{user.strip().lower()}",
                    limit=max(8, self.engine.user_rate_limit_per_min // 3),
                )
            except RateLimitError:
                await self.send_line(f"{tag} NO [UNAVAILABLE] Too many authentication attempts")
                return
            self.account = self.engine.authenticate_account(user, pw)
            await self.send_line(f"{tag} OK AUTHENTICATE completed")
            return

        if self.account is None:
            await self.send_line(f"{tag} NO Authenticate first")
            return

        # Authenticated commands
        if cmd in ("LIST", "LSUB"):
            mboxes = self.engine.list_mailboxes(self.account["account_id"])
            args = _tokenize_imap_args(rest)
            pat = str(args[1]) if len(args) >= 2 else "*"
            rx = "^" + re.escape(pat).replace(r"\*", ".*").replace(r"\%", "[^/]*") + "$"
            for mb in mboxes:
                if pat in ("", "*", "%") or re.match(rx, mb["name"], re.IGNORECASE):
                    attrs = "\\HasNoChildren"
                    if mb["role"] == "sent":
                        attrs += " \\Sent"
                    elif mb["role"] == "drafts":
                        attrs += " \\Drafts"
                    elif mb["role"] == "trash":
                        attrs += " \\Trash"
                    elif mb["role"] == "junk":
                        attrs += " \\Junk"
                    await self.send_line(f'* {cmd} ({attrs}) "/" "{mb["name"]}"')
            await self.send_line(f"{tag} OK {cmd} completed")
            return

        if cmd == "STATUS":
            args = _tokenize_imap_args(rest)
            mb_name = str(args[0])
            items = _flatten_str_list(args[1]) if len(args) > 1 else ["MESSAGES"]
            mb, msgs = self._mbox_snapshot(mb_name)
            unseen = sum(1 for m in msgs if "\\Seen" not in (m.get("flags") or []))
            vals: list[str] = []
            for it in items:
                u = it.upper()
                if u == "MESSAGES":
                    vals.append(f"MESSAGES {len(msgs)}")
                elif u == "UNSEEN":
                    vals.append(f"UNSEEN {unseen}")
                elif u == "UIDNEXT":
                    vals.append(f"UIDNEXT {mb['uidnext']}")
                elif u == "UIDVALIDITY":
                    vals.append(f"UIDVALIDITY {mb['uidvalidity']}")
                elif u == "RECENT":
                    vals.append("RECENT 0")
            await self.send_line(f'* STATUS "{mb["name"]}" ({" ".join(vals)})')
            await self.send_line(f"{tag} OK STATUS completed")
            return

        if cmd in ("SELECT", "EXAMINE"):
            args = _tokenize_imap_args(rest)
            mb_name = str(args[0]) if args else "INBOX"
            mb, msgs = self._mbox_snapshot(mb_name)
            self.selected_mailbox = mb["name"]
            self.read_only = cmd == "EXAMINE"
            unseen_idx = next(
                (idx + 1 for idx, m in enumerate(msgs) if "\\Seen" not in (m.get("flags") or [])),
                None,
            )
            await self.send_line("* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)")
            await self.send_line("* OK [PERMANENTFLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft \\*)] Limited")
            await self.send_line(f"* {len(msgs)} EXISTS")
            await self.send_line("* 0 RECENT")
            if unseen_idx:
                await self.send_line(f"* OK [UNSEEN {unseen_idx}]")
            await self.send_line(f"* OK [UIDVALIDITY {mb['uidvalidity']}] UIDs valid")
            await self.send_line(f"* OK [UIDNEXT {mb['uidnext']}] Predicted next UID")
            ro = "READ-ONLY" if self.read_only else "READ-WRITE"
            await self.send_line(f"{tag} OK [{ro}] {cmd} completed")
            return

        if cmd == "CREATE":
            args = _tokenize_imap_args(rest)
            self.engine.create_mailbox(self.account["account_id"], str(args[0]))
            await self.send_line(f"{tag} OK CREATE completed")
            return

        if cmd == "RENAME":
            args = _tokenize_imap_args(rest)
            self.engine.rename_mailbox(self.account["account_id"], str(args[0]), str(args[1]))
            await self.send_line(f"{tag} OK RENAME completed")
            return

        if cmd == "DELETE":
            args = _tokenize_imap_args(rest)
            self.engine.delete_mailbox(self.account["account_id"], str(args[0]))
            await self.send_line(f"{tag} OK DELETE completed")
            return

        if cmd in ("SUBSCRIBE", "UNSUBSCRIBE", "CHECK"):
            await self.send_line(f"{tag} OK {cmd} completed")
            return

        if cmd == "CLOSE":
            if self.selected_mailbox and not self.read_only:
                self.engine.expunge_mailbox(self.account["account_id"], self.selected_mailbox)
            self.selected_mailbox = None
            await self.send_line(f"{tag} OK CLOSE completed")
            return

        if cmd == "APPEND":
            args = _tokenize_imap_args(rest)
            mb_name = validate_mailbox_name(str(args[0]))
            flags: list[str] = []
            lit_idx = -1
            for a in args[1:]:
                if isinstance(a, list):
                    flags = [str(f) for f in a]
                elif isinstance(a, str) and a.startswith("__LIT_"):
                    lit_idx = int(a.split("_")[3])
            raw_msg = literals[lit_idx] if 0 <= lit_idx < len(literals) else b""
            stored = self.engine.append_message(
                self.account["account_id"],
                mailbox_name=mb_name,
                raw_bytes=raw_msg,
                flags=flags,
                security_level=SEC_STANDARD_TLS if self.is_tls else SEC_STANDARD_CLEAR,
            )
            mb = self.engine.get_mailbox(self.account["account_id"], mb_name)
            await self.send_line(f"{tag} OK [APPENDUID {mb['uidvalidity']} {stored['uid']}] APPEND completed")
            return

        if cmd == "IDLE":
            ev = self.engine.subscribe_idle(self.account["account_id"])
            done_task = asyncio.create_task(self.reader.readline())
            try:
                await self.send_line("+ idling")
                while not self.closed:
                    finished, _ = await asyncio.wait({done_task}, timeout=0.05)
                    if ev.is_set():
                        ev.clear()
                        if self.selected_mailbox:
                            _, msgs = self._mbox_snapshot(self.selected_mailbox)
                            await self.send_line(f"* {len(msgs)} EXISTS")
                    if done_task in finished:
                        raw_done = done_task.result()
                        if not raw_done:
                            self.closed = True
                        break
                if not self.closed:
                    await self.send_line(f"{tag} OK IDLE terminated")
            finally:
                if not done_task.done():
                    done_task.cancel()
                    await asyncio.gather(done_task, return_exceptions=True)
                self.engine.unsubscribe_idle(self.account["account_id"], ev)
            return

        # Commands requiring selected mailbox
        if not self.selected_mailbox:
            await self.send_line(f"{tag} NO No mailbox selected")
            return

        if cmd == "EXPUNGE":
            if self.read_only:
                await self.send_line(f"{tag} NO Mailbox is read-only")
                return
            _, before = self._mbox_snapshot(self.selected_mailbox)
            removed = set(self.engine.expunge_mailbox(self.account["account_id"], self.selected_mailbox))
            shift = 0
            for idx, m in enumerate(before, 1):
                if m["uid"] in removed:
                    await self.send_line(f"* {idx - shift} EXPUNGE")
                    shift += 1
            await self.send_line(f"{tag} OK EXPUNGE completed")
            return

        is_uid = False
        sub_cmd = cmd
        sub_rest = rest
        if cmd == "UID":
            is_uid = True
            sp = rest.split(" ", 1)
            sub_cmd = sp[0].upper()
            sub_rest = sp[1] if len(sp) > 1 else ""

        if sub_cmd == "SEARCH":
            await self._handle_search(tag, sub_rest, is_uid)
            return
        if sub_cmd == "FETCH":
            await self._handle_fetch(tag, sub_rest, is_uid)
            return
        if sub_cmd == "STORE":
            await self._handle_store(tag, sub_rest, is_uid)
            return
        if sub_cmd in ("COPY", "MOVE"):
            await self._handle_copy_move(tag, sub_rest, is_uid, move=(sub_cmd == "MOVE"))
            return
        if sub_cmd == "EXPUNGE":
            if self.read_only:
                await self.send_line(f"{tag} NO Mailbox is read-only")
                return
            self.engine.expunge_mailbox(self.account["account_id"], self.selected_mailbox)
            await self.send_line(f"{tag} OK UID EXPUNGE completed")
            return

        await self.send_line(f"{tag} BAD Unknown command {cmd}")

    @staticmethod
    def _sub_lit(val: str, literals: list[bytes]) -> bytes:
        m = re.fullmatch(r"__LIT_(\d+)__", val)
        if m:
            idx = int(m.group(1))
            return literals[idx] if 0 <= idx < len(literals) else b""
        return val.encode("utf-8")

    def _select_msgs(self, seq_spec: str, is_uid: bool) -> list[tuple[int, dict[str, Any]]]:
        assert self.selected_mailbox is not None
        _, msgs = self._mbox_snapshot(self.selected_mailbox)
        if not msgs:
            return []
        max_v = max(int(m["uid"]) for m in msgs) if is_uid else len(msgs)
        wanted = _parse_seq_set(seq_spec, max_v)
        out: list[tuple[int, dict[str, Any]]] = []
        for idx, m in enumerate(msgs, 1):
            key = int(m["uid"]) if is_uid else idx
            if key in wanted:
                out.append((idx, m))
        return out

    async def _handle_search(self, tag: str, rest: str, is_uid: bool) -> None:
        assert self.selected_mailbox is not None
        _, msgs = self._mbox_snapshot(self.selected_mailbox)
        tokens = [str(x) for x in _tokenize_imap_args(rest)]
        # Skip optional CHARSET UTF-8
        if len(tokens) >= 2 and tokens[0].upper() == "CHARSET":
            tokens = tokens[2:]

        matched: list[int] = []
        for idx, m in enumerate(msgs, 1):
            if self._match_search(m, idx, len(msgs), tokens):
                matched.append(int(m["uid"]) if is_uid else idx)
        nums = " ".join(str(x) for x in matched)
        await self.send_line(f"* SEARCH{' ' + nums if nums else ''}")
        await self.send_line(f"{tag} OK SEARCH completed")

    @staticmethod
    def _match_search(m: dict[str, Any], seq: int, total: int, tokens: list[str]) -> bool:
        if not tokens:
            return True
        flags = set(m.get("flags") or [])
        i = 0
        while i < len(tokens):
            t = tokens[i].upper()
            if t == "ALL":
                i += 1
            elif t == "SEEN":
                if "\\Seen" not in flags:
                    return False
                i += 1
            elif t == "UNSEEN":
                if "\\Seen" in flags:
                    return False
                i += 1
            elif t == "FLAGGED":
                if "\\Flagged" not in flags:
                    return False
                i += 1
            elif t == "UNFLAGGED":
                if "\\Flagged" in flags:
                    return False
                i += 1
            elif t == "DELETED":
                if "\\Deleted" not in flags:
                    return False
                i += 1
            elif t == "UNDELETED":
                if "\\Deleted" in flags:
                    return False
                i += 1
            elif t == "FROM" and i + 1 < len(tokens):
                if tokens[i + 1].lower() not in (m.get("from_addr") or "").lower():
                    return False
                i += 2
            elif t == "TO" and i + 1 < len(tokens):
                if tokens[i + 1].lower() not in " ".join(m.get("to_addrs") or []).lower():
                    return False
                i += 2
            elif t == "SUBJECT" and i + 1 < len(tokens):
                if tokens[i + 1].lower() not in (m.get("subject") or "").lower():
                    return False
                i += 2
            elif t == "BODY" and i + 1 < len(tokens):
                if tokens[i + 1].lower() not in (m.get("text_body") or "").lower():
                    return False
                i += 2
            elif t == "TEXT" and i + 1 < len(tokens):
                needle = tokens[i + 1].lower()
                hay = f"{m.get('subject','')} {m.get('from_addr','')} {m.get('text_body','')}".lower()
                if needle not in hay:
                    return False
                i += 2
            elif t == "UID" and i + 1 < len(tokens):
                if int(m["uid"]) not in _parse_seq_set(tokens[i + 1], max(int(m["uid"]), 1)):
                    return False
                i += 2
            else:
                i += 1
        return True

    async def _handle_fetch(self, tag: str, rest: str, is_uid: bool) -> None:
        assert self.account is not None
        args = _tokenize_imap_args(rest)
        if len(args) < 2:
            await self.send_line(f"{tag} BAD usage: FETCH seq items")
            return
        seq_spec = str(args[0])
        raw_items = _flatten_str_list(args[1])
        # Expand macro items (FAST, ALL, FULL)
        items: list[str] = []
        for it in raw_items:
            u = it.upper()
            if u == "FAST":
                items.extend(["FLAGS", "INTERNALDATE", "RFC822.SIZE"])
            elif u == "ALL":
                items.extend(["FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE"])
            elif u == "FULL":
                items.extend(["FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE", "BODY"])
            else:
                items.append(it)
        if is_uid and not any(x.upper() == "UID" for x in items):
            items.insert(0, "UID")

        selected = self._select_msgs(seq_spec, is_uid)
        for seq, m in selected:
            raw_bytes = self.engine.get_blob(self.account["account_id"], m["raw_blob_id"])["data"]
            mark_seen = False
            parts_out: list[bytes] = []
            for it in items:
                u = it.upper()
                if u == "UID":
                    parts_out.append(f"UID {m['uid']}".encode("ascii"))
                elif u == "FLAGS":
                    fl = " ".join(m.get("flags") or [])
                    parts_out.append(f"FLAGS ({fl})".encode("utf-8"))
                elif u == "RFC822.SIZE":
                    parts_out.append(f"RFC822.SIZE {len(raw_bytes)}".encode("ascii"))
                elif u == "INTERNALDATE":
                    parts_out.append(b'INTERNALDATE "04-Dec-2026 00:00:00 +0000"')
                elif u == "ENVELOPE":
                    subj = (m.get("subject") or "").replace('"', '\\"')
                    frm = m.get("from_addr") or ""
                    local, dom = frm.split("@", 1) if "@" in frm else (frm, "localhost")
                    parts_out.append(
                        f'ENVELOPE ("{m["received_at"]}" "{subj}" ((NIL NIL "{local}" "{dom}")) NIL NIL NIL NIL NIL NIL "{m["message_id_hdr"]}")'.encode("utf-8")
                    )
                elif u in ("RFC822", "BODY[]"):
                    mark_seen = True
                    lbl = "RFC822" if u == "RFC822" else "BODY[]"
                    parts_out.append(f"{lbl} {{{len(raw_bytes)}}}\r\n".encode("ascii") + raw_bytes)
                elif u == "BODY.PEEK[]":
                    parts_out.append(f"BODY[] {{{len(raw_bytes)}}}\r\n".encode("ascii") + raw_bytes)
                elif u in ("RFC822.HEADER", "BODY[HEADER]", "BODY.PEEK[HEADER]"):
                    if "PEEK" not in u:
                        mark_seen = True
                    hdr = raw_bytes.split(b"\r\n\r\n", 1)[0] + b"\r\n\r\n"
                    lbl = "RFC822.HEADER" if u == "RFC822.HEADER" else "BODY[HEADER]"
                    parts_out.append(f"{lbl} {{{len(hdr)}}}\r\n".encode("ascii") + hdr)
                elif u in ("RFC822.TEXT", "BODY[TEXT]", "BODY.PEEK[TEXT]"):
                    if "PEEK" not in u:
                        mark_seen = True
                    body = raw_bytes.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in raw_bytes else raw_bytes
                    lbl = "RFC822.TEXT" if u == "RFC822.TEXT" else "BODY[TEXT]"
                    parts_out.append(f"{lbl} {{{len(body)}}}\r\n".encode("ascii") + body)
            if mark_seen and not self.read_only and "\\Seen" not in (m.get("flags") or []):
                self.engine.update_flags(self.account["account_id"], m["msg_id"], add=["\\Seen"])
            frame = f"* {seq} FETCH (".encode("ascii") + b" ".join(parts_out) + b")\r\n"
            await self.send_bytes(frame)
        await self.send_line(f"{tag} OK FETCH completed")

    async def _handle_store(self, tag: str, rest: str, is_uid: bool) -> None:
        assert self.account is not None
        if self.read_only:
            await self.send_line(f"{tag} NO Mailbox is read-only")
            return
        args = _tokenize_imap_args(rest)
        if len(args) < 3:
            await self.send_line(f"{tag} BAD usage: STORE seq mode flags")
            return
        seq_spec = str(args[0])
        mode = str(args[1]).upper()
        silent = ".SILENT" in mode
        flags = [str(x) for x in (args[2] if isinstance(args[2], list) else [args[2]])]
        for seq, m in self._select_msgs(seq_spec, is_uid):
            if mode.startswith("+FLAGS"):
                upd = self.engine.update_flags(self.account["account_id"], m["msg_id"], add=flags)
            elif mode.startswith("-FLAGS"):
                upd = self.engine.update_flags(self.account["account_id"], m["msg_id"], remove=flags)
            else:
                upd = self.engine.update_flags(self.account["account_id"], m["msg_id"], replace=flags)
            if not silent:
                fl = " ".join(upd.get("flags") or [])
                uid_part = f"UID {m['uid']} " if is_uid else ""
                await self.send_line(f"* {seq} FETCH ({uid_part}FLAGS ({fl}))")
        await self.send_line(f"{tag} OK STORE completed")

    async def _handle_copy_move(self, tag: str, rest: str, is_uid: bool, *, move: bool) -> None:
        assert self.account is not None
        if self.read_only and move:
            await self.send_line(f"{tag} NO Mailbox is read-only")
            return
        args = _tokenize_imap_args(rest)
        if len(args) < 2:
            await self.send_line(f"{tag} BAD usage: COPY/MOVE seq mailbox")
            return
        seq_spec = str(args[0])
        dst_name = str(args[1])
        for _seq, m in self._select_msgs(seq_spec, is_uid):
            if move:
                self.engine.move_message(self.account["account_id"], m["msg_id"], dst_name)
            else:
                raw_bytes = self.engine.get_blob(self.account["account_id"], m["raw_blob_id"])["data"]
                self.engine.append_message(
                    self.account["account_id"],
                    mailbox_name=dst_name,
                    raw_bytes=raw_bytes,
                    flags=list(m.get("flags") or []),
                    security_level=m["security_level"],
                )
        await self.send_line(f"{tag} OK {'MOVE' if move else 'COPY'} completed")


class ManagedImapServer:
    """Asyncio IMAP4rev1 server (supports both plain+STARTTLS and implicit IMAPS)."""

    def __init__(
        self,
        engine: MailEngine,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        implicit_tls: bool = False,
        require_tls_for_auth: bool = True,
        default_domain: str = "localhost.veltrix.test",
    ):
        self.engine = engine
        self.host = host
        self.requested_port = int(port)
        self.port = self.requested_port
        self.implicit_tls = implicit_tls
        self.require_tls_for_auth = require_tls_for_auth
        self.tls_ctx = engine.server_ssl_context(default_domain=default_domain)
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._server: asyncio.AbstractServer | None = None
        self._ready = threading.Event()
        self._start_err: BaseException | None = None

    def start(self) -> int:
        self._ready.clear()
        self._start_err = None

        def _runner() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            self._loop = loop

            async def _boot() -> None:
                async def _client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                    peer = writer.get_extra_info("peername")
                    peer_ip = peer[0] if peer else "127.0.0.1"
                    if not self.engine.connection_limiter.acquire(peer_ip):
                        try:
                            writer.write(b"* BYE Too many connections\r\n")
                            await writer.drain()
                        except Exception:
                            pass
                        try:
                            writer.close()
                            await writer.wait_closed()
                        except Exception:
                            pass
                        return
                    try:
                        self.engine.check_rate_limit(
                            f"imap_ip:{peer_ip}", limit=self.engine.ip_rate_limit_per_min
                        )
                    except RateLimitError:
                        self.engine.connection_limiter.release(peer_ip)
                        try:
                            writer.write(b"* BYE Rate limit exceeded\r\n")
                            await writer.drain()
                            writer.close()
                            await writer.wait_closed()
                        except Exception:
                            pass
                        return
                    sess = ImapSession(
                        self.engine,
                        reader,
                        writer,
                        self.tls_ctx,
                        is_tls=self.implicit_tls,
                        require_tls_for_auth=self.require_tls_for_auth,
                    )
                    try:
                        await sess.run()
                    finally:
                        self.engine.connection_limiter.release(peer_ip)

                srv = await asyncio.start_server(
                    _client,
                    self.host,
                    self.requested_port,
                    ssl=(self.tls_ctx if self.implicit_tls else None),
                )
                self._server = srv
                self.port = int(srv.sockets[0].getsockname()[1])

            try:
                loop.run_until_complete(_boot())
            except BaseException as exc:
                self._start_err = exc
                self._ready.set()
                return
            self._ready.set()
            try:
                loop.run_forever()
            finally:
                try:
                    if self._server:
                        self._server.close()
                        loop.run_until_complete(self._server.wait_closed())
                    pending = [t for t in asyncio.all_tasks(loop) if not t.done()]
                    for t in pending:
                        t.cancel()
                    if pending:
                        loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                except Exception:
                    pass
                loop.close()

        self._thread = threading.Thread(target=_runner, daemon=True, name="vmail-imap-srv")
        self._thread.start()
        self._ready.wait(timeout=5.0)
        if self._start_err:
            raise self._start_err
        return self.port

    def stop(self) -> None:
        if self._loop and self._loop.is_running():
            self._loop.call_soon_threadsafe(self._loop.stop)
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)

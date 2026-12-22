"""SQLite WAL + FTS5 persistence layer for Veltrix Mail."""
from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id(prefix: str) -> str:
    return f"{prefix}{uuid.uuid4()}"


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS mail_tenants (
    tenant_id TEXT PRIMARY KEY,
    domain_id TEXT,
    domain_name TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mail_domains (
    domain_name TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    domain_id TEXT,
    is_subdomain INTEGER NOT NULL DEFAULT 0,
    parent_domain TEXT,
    spf_policy TEXT NOT NULL,
    dmarc_policy TEXT NOT NULL DEFAULT 'quarantine',
    dmarc_pct INTEGER NOT NULL DEFAULT 100,
    tls_cert_pem TEXT,
    tls_key_path TEXT,
    mx_hosts_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dkim_keys (
    key_id TEXT PRIMARY KEY,
    domain_name TEXT NOT NULL,
    selector TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    public_key_b64 TEXT NOT NULL,
    private_key_ref TEXT NOT NULL,
    dns_txt_value TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    rotated_at TEXT,
    UNIQUE(domain_name, selector)
);

CREATE TABLE IF NOT EXISTS mail_accounts (
    account_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    domain_name TEXT NOT NULL,
    email_address TEXT NOT NULL UNIQUE,
    local_part TEXT NOT NULL,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    identity_id TEXT,
    vault_hpke_pk TEXT,
    routing_policy TEXT NOT NULL DEFAULT 'auto',
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until REAL NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    quota_bytes INTEGER NOT NULL DEFAULT 104857600,
    used_bytes INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mailboxes (
    mailbox_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'custom',
    uidvalidity INTEGER NOT NULL,
    uidnext INTEGER NOT NULL DEFAULT 1,
    subscribed INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    UNIQUE(account_id, name)
);

CREATE TABLE IF NOT EXISTS blobs (
    blob_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    content_type TEXT NOT NULL,
    filename TEXT,
    data BLOB NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
    msg_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    thread_id TEXT NOT NULL,
    message_id_hdr TEXT NOT NULL,
    in_reply_to TEXT NOT NULL DEFAULT '',
    references_json TEXT NOT NULL DEFAULT '[]',
    from_addr TEXT NOT NULL,
    to_addrs_json TEXT NOT NULL DEFAULT '[]',
    cc_addrs_json TEXT NOT NULL DEFAULT '[]',
    bcc_addrs_json TEXT NOT NULL DEFAULT '[]',
    subject TEXT NOT NULL DEFAULT '',
    preview TEXT NOT NULL DEFAULT '',
    text_body TEXT NOT NULL DEFAULT '',
    html_body TEXT NOT NULL DEFAULT '',
    raw_blob_id TEXT,
    attachments_json TEXT NOT NULL DEFAULT '[]',
    size_bytes INTEGER NOT NULL DEFAULT 0,
    security_level TEXT NOT NULL,
    transport_protocol TEXT NOT NULL,
    auth_results_json TEXT NOT NULL DEFAULT '{}',
    spam_score INTEGER NOT NULL DEFAULT 0,
    quarantined INTEGER NOT NULL DEFAULT 0,
    federation_msg_id TEXT,
    hpke_envelope_json TEXT,
    created_at TEXT NOT NULL,
    received_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mailbox_messages (
    mailbox_id TEXT NOT NULL,
    uid INTEGER NOT NULL,
    msg_id TEXT NOT NULL,
    flags_json TEXT NOT NULL DEFAULT '[]',
    modseq INTEGER NOT NULL,
    deleted_flag INTEGER NOT NULL DEFAULT 0,
    added_at TEXT NOT NULL,
    PRIMARY KEY(mailbox_id, uid)
);

CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
    msg_id UNINDEXED,
    account_id UNINDEXED,
    subject,
    text_body,
    from_addr,
    to_addrs,
    attachment_names,
    tokenize='unicode61'
);

CREATE TABLE IF NOT EXISTS outbound_queue (
    job_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    msg_id TEXT NOT NULL,
    from_addr TEXT NOT NULL,
    rcpt_addrs_json TEXT NOT NULL,
    target_domain TEXT NOT NULL,
    raw_blob_id TEXT NOT NULL,
    route_mode TEXT NOT NULL DEFAULT 'smtp',
    state TEXT NOT NULL DEFAULT 'queued',
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    next_attempt_at REAL NOT NULL,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dns_records (
    record_id TEXT PRIMARY KEY,
    qname TEXT NOT NULL,
    rtype TEXT NOT NULL,
    rdata_json TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 10,
    ttl INTEGER NOT NULL DEFAULT 300,
    isolated_zone INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mail_rate_limits (
    bucket TEXT PRIMARY KEY,
    window_start REAL NOT NULL,
    count INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS mail_audit (
    event_id TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    tenant_id TEXT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    result TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS state_seq (
    name TEXT PRIMARY KEY,
    val INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS mail_pairs (
    pair_id TEXT PRIMARY KEY,
    pair_label TEXT NOT NULL,
    pair_domain TEXT NOT NULL UNIQUE,
    parent_domain TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    purge_on_revoke INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS mail_pair_peers (
    pair_id TEXT NOT NULL,
    email_address TEXT NOT NULL,
    local_part TEXT NOT NULL,
    hpke_pk TEXT NOT NULL,
    identity_id TEXT,
    account_id TEXT NOT NULL,
    PRIMARY KEY (pair_id, email_address)
);

CREATE TABLE IF NOT EXISTS mail_receipts (
    receipt_id TEXT PRIMARY KEY,
    msg_id TEXT NOT NULL,
    federation_msg_id TEXT,
    pair_id TEXT,
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    durability_level TEXT NOT NULL,
    content_digest TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_messages_acc ON messages(account_id, received_at DESC);
CREATE INDEX IF NOT EXISTS idx_messages_thread ON messages(account_id, thread_id);
CREATE INDEX IF NOT EXISTS idx_messages_mid ON messages(account_id, message_id_hdr);
CREATE INDEX IF NOT EXISTS idx_mbmsg_msg ON mailbox_messages(msg_id);
CREATE INDEX IF NOT EXISTS idx_queue_state ON outbound_queue(state, next_attempt_at);
CREATE INDEX IF NOT EXISTS idx_dns_qname ON dns_records(qname, rtype);
CREATE INDEX IF NOT EXISTS idx_pair_peers_email ON mail_pair_peers(email_address);
CREATE INDEX IF NOT EXISTS idx_receipts_msg ON mail_receipts(msg_id);
CREATE INDEX IF NOT EXISTS idx_receipts_pair ON mail_receipts(pair_id, created_at DESC);
"""


class MailStore:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(SCHEMA_SQL)
                self._migrate(conn)
                conn.execute(
                    "INSERT OR IGNORE INTO state_seq(name, val) VALUES ('modseq', 1)"
                )
            finally:
                conn.close()

    def _migrate(self, conn: sqlite3.Connection) -> None:
        """Idempotent additive migrations for existing Sprint 1 databases."""
        msg_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(messages)").fetchall()}
        if "durability_level" not in msg_cols:
            conn.execute("ALTER TABLE messages ADD COLUMN durability_level TEXT")
        if "receipt_id" not in msg_cols:
            conn.execute("ALTER TABLE messages ADD COLUMN receipt_id TEXT")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS mail_pairs (
                pair_id TEXT PRIMARY KEY,
                pair_label TEXT NOT NULL,
                pair_domain TEXT NOT NULL UNIQUE,
                parent_domain TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                created_at TEXT NOT NULL,
                revoked_at TEXT,
                purge_on_revoke INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS mail_pair_peers (
                pair_id TEXT NOT NULL,
                email_address TEXT NOT NULL,
                local_part TEXT NOT NULL,
                hpke_pk TEXT NOT NULL,
                identity_id TEXT,
                account_id TEXT NOT NULL,
                PRIMARY KEY (pair_id, email_address)
            );
            CREATE TABLE IF NOT EXISTS mail_receipts (
                receipt_id TEXT PRIMARY KEY,
                msg_id TEXT NOT NULL,
                federation_msg_id TEXT,
                pair_id TEXT,
                sender TEXT NOT NULL,
                recipient TEXT NOT NULL,
                durability_level TEXT NOT NULL,
                content_digest TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_pair_peers_email ON mail_pair_peers(email_address);
            CREATE INDEX IF NOT EXISTS idx_receipts_msg ON mail_receipts(msg_id);
            CREATE INDEX IF NOT EXISTS idx_receipts_pair ON mail_receipts(pair_id, created_at DESC);
            """
        )

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                yield conn
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
                raise
            finally:
                conn.close()

    def fetchone(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(sql, params).fetchone()
                return dict(row) if row is not None else None
            finally:
                conn.close()

    def fetchall(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(sql, params).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        with self._lock:
            with self.tx() as conn:
                conn.execute(sql, params)

    def next_modseq(self, conn: sqlite3.Connection) -> int:
        conn.execute("UPDATE state_seq SET val = val + 1 WHERE name = 'modseq'")
        row = conn.execute("SELECT val FROM state_seq WHERE name = 'modseq'").fetchone()
        return int(row["val"])

    @staticmethod
    def dumps(val: Any) -> str:
        return json.dumps(val, ensure_ascii=False, separators=(",", ":"))

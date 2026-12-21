from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from . import SCHEMA_VERSION

_SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS pulse_messages (
  message_id TEXT PRIMARY KEY,
  correlation_id TEXT,
  causation_id TEXT,
  sender_identity_id TEXT NOT NULL,
  recipient_identity_id TEXT,
  source_domain_id TEXT NOT NULL,
  target_domain_id TEXT NOT NULL,
  group_id TEXT,
  channel_type TEXT NOT NULL,
  message_type TEXT NOT NULL,
  priority INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT,
  delivery_policy TEXT NOT NULL,
  sequence_number INTEGER,
  trace_id TEXT,
  subject TEXT NOT NULL,
  encryption_metadata TEXT NOT NULL,
  ciphertext BLOB NOT NULL,
  signature TEXT NOT NULL,
  delivery_state TEXT NOT NULL,
  broker_seq INTEGER,
  plaintext_forbidden INTEGER NOT NULL DEFAULT 1,
  size_bytes INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pulse_inbox ON pulse_messages(recipient_identity_id, created_at);
CREATE INDEX IF NOT EXISTS idx_pulse_domain ON pulse_messages(target_domain_id, created_at);
CREATE INDEX IF NOT EXISTS idx_pulse_state ON pulse_messages(delivery_state, created_at);

CREATE TABLE IF NOT EXISTS pulse_dedupe (
  dedupe_key TEXT PRIMARY KEY,
  message_id TEXT NOT NULL,
  seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pulse_sessions (
  session_id TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL,
  domain_id TEXT NOT NULL,
  node_id TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  capabilities TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pulse_subscriptions (
  subscription_id TEXT PRIMARY KEY,
  identity_id TEXT NOT NULL,
  domain_id TEXT NOT NULL,
  subject_pattern TEXT NOT NULL,
  channel_type TEXT NOT NULL,
  created_at TEXT NOT NULL,
  status TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pulse_presence (
  identity_id TEXT PRIMARY KEY,
  domain_id TEXT NOT NULL,
  state TEXT NOT NULL,
  node_id TEXT,
  last_heartbeat_at TEXT NOT NULL,
  load REAL,
  latency_ms REAL,
  capabilities TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pulse_acks (
  message_id TEXT NOT NULL,
  identity_id TEXT NOT NULL,
  ack_type TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY(message_id, identity_id, ack_type)
);

CREATE TABLE IF NOT EXISTS pulse_delivery_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  message_id TEXT NOT NULL,
  status TEXT NOT NULL,
  detail TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pulse_delivery_events ON pulse_delivery_events(message_id, id);

CREATE TABLE IF NOT EXISTS pulse_rate (
  bucket TEXT PRIMARY KEY,
  window_start REAL NOT NULL,
  count INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS pulse_audit (
  event_id TEXT PRIMARY KEY,
  ts TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  action TEXT NOT NULL,
  object_type TEXT NOT NULL,
  object_id TEXT NOT NULL,
  domain_id TEXT,
  detail TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pulse_metrics (
  metric TEXT NOT NULL,
  ts TEXT NOT NULL,
  value REAL NOT NULL,
  labels TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
"""


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def new_id(prefix: str = "") -> str:
    return f"{prefix}{uuid.uuid4()}"


class Store:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._conn.execute(
                "INSERT OR REPLACE INTO meta(key,value) VALUES('schema_version',?)",
                (SCHEMA_VERSION,),
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def dumps(obj: Any) -> str:
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True)

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def execute(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            cur = self._conn.execute(sql, params)
            rows = cur.fetchall()
            self._conn.commit()
            return rows

    def execute_one(self, sql: str, params: tuple = ()) -> sqlite3.Row | None:
        rows = self.execute(sql, params)
        return rows[0] if rows else None

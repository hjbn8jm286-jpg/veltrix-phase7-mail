"""Pulse 0.1 unit + integration tests. Requires nats-server for broker-backed cases."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pulse"))
sys.path.insert(0, str(ROOT / "core"))

from veltrix_pulse.authorization import AuthzError, PulseAuthorizer  # noqa: E402
from veltrix_pulse.broker import BrokerConfig, PulseBroker  # noqa: E402
from veltrix_pulse.engine import PulseEngine, PulseError  # noqa: E402
from veltrix_pulse.envelope import EnvelopeError, build_envelope, subject_for  # noqa: E402
from veltrix_pulse.store import Store  # noqa: E402


def _ct(n: int = 32) -> str:
    return ("ab" * ((n + 1) // 2))[:n]


class TestEnvelope(unittest.TestCase):
    def test_ciphertext_required(self):
        with self.assertRaises(EnvelopeError):
            build_envelope(
                {
                    "sender_identity_id": "id-a",
                    "recipient_identity_id": "id-b",
                    "source_domain_id": "dom-1",
                    "target_domain_id": "dom-1",
                    "channel_type": "reliable",
                }
            )

    def test_plaintext_rejected(self):
        with self.assertRaises(EnvelopeError):
            build_envelope(
                {
                    "sender_identity_id": "id-a",
                    "recipient_identity_id": "id-b",
                    "source_domain_id": "dom-1",
                    "target_domain_id": "dom-1",
                    "ciphertext": _ct(),
                    "plaintext": "secret",
                }
            )

    def test_subjects(self):
        env = build_envelope(
            {
                "sender_identity_id": "id-a",
                "recipient_identity_id": "id-b",
                "source_domain_id": "dom-1",
                "target_domain_id": "dom-1",
                "channel_type": "fast",
                "ciphertext": _ct(),
            }
        )
        self.assertEqual(env["subject"], "vf.v1.dom-1.direct.id-b")
        g = build_envelope(
            {
                "sender_identity_id": "id-a",
                "source_domain_id": "dom-1",
                "target_domain_id": "dom-1",
                "channel_type": "group",
                "group_id": "grp-1",
                "ciphertext": _ct(),
            }
        )
        self.assertEqual(subject_for(g), "vf.v1.dom-1.group.grp-1")


class TestAuthz(unittest.TestCase):
    def test_wildcard_subscribe_denied(self):
        a = PulseAuthorizer()
        with self.assertRaises(AuthzError):
            a.assert_subscribe("id-a", "dom-1", ">")
        with self.assertRaises(AuthzError):
            a.assert_subscribe("id-a", "dom-1", "vf.v1.dom-1.>")
        with self.assertRaises(AuthzError):
            a.assert_subscribe("id-a", "dom-1", "vf.v1.other.direct.id-a")

    def test_cross_domain_denied(self):
        a = PulseAuthorizer()
        with self.assertRaises(AuthzError):
            a.assert_publish(
                "id-a",
                {
                    "sender_identity_id": "id-a",
                    "source_domain_id": "dom-1",
                    "target_domain_id": "dom-2",
                    "subject": "vf.v1.dom-2.direct.id-b",
                },
            )


class TestPulseEngineOffline(unittest.TestCase):
    """Engine without live broker — validates control-plane rules."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "pulse.sqlite3")
        self.engine = PulseEngine(self.store, connect_broker=False)

    def tearDown(self):
        self.engine.close()
        self.store.close()
        self.tmp.cleanup()

    def test_publish_without_broker_fails_503(self):
        with self.assertRaises(PulseError) as cm:
            self.engine.publish(
                "id-a",
                {
                    "sender_identity_id": "id-a",
                    "recipient_identity_id": "id-b",
                    "source_domain_id": "dom-1",
                    "target_domain_id": "dom-1",
                    "channel_type": "reliable",
                    "ciphertext": _ct(),
                    "encryption_metadata": {"alg": "test"},
                },
            )
        self.assertEqual(cm.exception.http, 503)

    def test_session_presence(self):
        sess = self.engine.open_session("id-a", {"domain_id": "dom-1"})
        self.assertEqual(sess["status"], "open")
        presence = self.engine.presence_list("id-a", "dom-1")
        self.assertTrue(any(p["identity_id"] == "id-a" for p in presence))
        self.engine.close_session("id-a", sess["session_id"])

    def test_rate_limit(self):
        self.engine.guard.per_identity_per_min = 3
        # Force broker stub by attaching a fake
        class FakeBroker:
            def publish_js(self, *a, **k):
                return {"stream": "PULSE_RELIABLE", "seq": 1}

            def publish_core(self, *a, **k):
                return None

            def health(self):
                return {"ok": True, "holds_user_private_keys": False}

        self.engine.broker = FakeBroker()
        for i in range(3):
            self.engine.publish(
                "id-a",
                {
                    "sender_identity_id": "id-a",
                    "recipient_identity_id": "id-b",
                    "source_domain_id": "dom-1",
                    "target_domain_id": "dom-1",
                    "ciphertext": _ct() + str(i),
                    "message_id": f"pmsg-rate-{i}",
                },
            )
        with self.assertRaises(PulseError):
            self.engine.publish(
                "id-a",
                {
                    "sender_identity_id": "id-a",
                    "recipient_identity_id": "id-b",
                    "source_domain_id": "dom-1",
                    "target_domain_id": "dom-1",
                    "ciphertext": _ct() + "x",
                    "message_id": "pmsg-rate-overflow",
                },
            )

    def test_dedupe(self):
        class FakeBroker:
            def publish_js(self, *a, **k):
                return {"stream": "PULSE_RELIABLE", "seq": 9}

            def health(self):
                return {"ok": True, "holds_user_private_keys": False}

        self.engine.broker = FakeBroker()
        body = {
            "message_id": "pmsg-dedupe-1",
            "sender_identity_id": "id-a",
            "recipient_identity_id": "id-b",
            "source_domain_id": "dom-1",
            "target_domain_id": "dom-1",
            "ciphertext": _ct(),
        }
        r1 = self.engine.publish("id-a", body)
        r2 = self.engine.publish("id-a", body)
        self.assertFalse(r1["duplicate"])
        self.assertTrue(r2["duplicate"])

    def test_ack_and_inbox(self):
        class FakeBroker:
            def publish_js(self, *a, **k):
                return {"stream": "PULSE_RELIABLE", "seq": 2}

            def health(self):
                return {"ok": True, "holds_user_private_keys": False}

        self.engine.broker = FakeBroker()
        r = self.engine.publish(
            "id-a",
            {
                "sender_identity_id": "id-a",
                "recipient_identity_id": "id-b",
                "source_domain_id": "dom-1",
                "target_domain_id": "dom-1",
                "ciphertext": _ct(48),
            },
        )
        mid = r["message"]["message_id"]
        inbox = self.engine.inbox("id-b")
        self.assertTrue(any(m["message_id"] == mid for m in inbox))
        # no plaintext in store dump
        for m in inbox:
            self.assertIn("ciphertext", m)
            self.assertNotIn("plaintext", m)
        st = self.engine.ack("id-b", mid, level="acknowledged")
        self.assertEqual(st["delivery_state"], "acknowledged")


@unittest.skipUnless(
    os.environ.get("VF_PULSE_NATS_TEST", "1") == "1",
    "set VF_PULSE_NATS_TEST=0 to skip live NATS",
)
class TestPulseBrokerLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.broker = PulseBroker(BrokerConfig(url=os.environ.get("VF_NATS_URL", "nats://127.0.0.1:4222")))
        try:
            cls.broker.start()
            cls.nats_ok = True
        except Exception as e:
            cls.nats_ok = False
            cls.nats_err = str(e)

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "nats_ok", False):
            cls.broker.close()

    def setUp(self):
        if not getattr(self, "nats_ok", False) and not getattr(type(self), "nats_ok", False):
            self.skipTest(f"nats unavailable: {getattr(type(self), 'nats_err', '?')}")
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "pulse.sqlite3")
        self.engine = PulseEngine(self.store, broker=self.broker, connect_broker=False)

    def tearDown(self):
        self.engine.close()
        self.store.close()
        self.tmp.cleanup()

    def test_reliable_publish_js(self):
        received = []

        def cb(subject, data):
            received.append((subject, data))

        # Core subscribe won't see JetStream unless also subscribed; use health + status
        r = self.engine.publish(
            "id-a",
            {
                "sender_identity_id": "id-a",
                "recipient_identity_id": "id-b",
                "source_domain_id": "dom-live",
                "target_domain_id": "dom-live",
                "channel_type": "reliable",
                "ciphertext": _ct(64),
                "encryption_metadata": {"alg": "hpke-test-opaque"},
            },
        )
        self.assertTrue(r["ok"])
        self.assertEqual(r["message"]["delivery_state"], "persisted")
        self.assertIsNotNone(r.get("broker_seq"))
        # ciphertext in DB, not plaintext
        row = self.store.execute_one("SELECT ciphertext FROM pulse_messages WHERE message_id=?", (r["message"]["message_id"],))
        self.assertTrue(row["ciphertext"])
        self.assertNotIn(b"SECRET_PLAIN", row["ciphertext"] if isinstance(row["ciphertext"], (bytes, bytearray)) else row["ciphertext"].encode())

    def test_fast_core_pubsub(self):
        got = []

        def cb(subject, data):
            got.append(json.loads(data.decode("utf-8")))

        sub_subject = "vf.v1.dom-live.direct.id-fast-recv"
        self.broker.subscribe_core(sub_subject, cb)
        time.sleep(0.2)
        r = self.engine.publish(
            "id-a",
            {
                "sender_identity_id": "id-a",
                "recipient_identity_id": "id-fast-recv",
                "source_domain_id": "dom-live",
                "target_domain_id": "dom-live",
                "channel_type": "fast",
                "ciphertext": _ct(32),
            },
        )
        self.assertEqual(r["message"]["delivery_state"], "delivered")
        deadline = time.time() + 3
        while time.time() < deadline and not got:
            time.sleep(0.05)
        self.assertTrue(got)
        self.assertIn("ciphertext", got[0])
        self.assertNotIn("plaintext", got[0])
        self.assertFalse(self.broker.health().get("holds_user_private_keys"))


if __name__ == "__main__":
    unittest.main()

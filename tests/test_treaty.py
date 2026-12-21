"""Treaty 0.1.0 — trust, negotiation, messaging, exit, non-transitive trust."""
from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / p) for p in ("treaty", "sovereign")]

from veltrix_treaty.engine import TreatyEngine  # noqa: E402
from veltrix_treaty.errors import Forbidden, NotFound, ValidationError  # noqa: E402
from veltrix_treaty.store import Store  # noqa: E402
from veltrix_treaty.api import TreatyAPI  # noqa: E402


def _serve(engine: TreatyEngine) -> ThreadingHTTPServer:
    api = TreatyAPI(engine, resolve_actor=lambda h: "tester")

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # noqa: A003
            return

        def _handle(self, method):
            parsed = urlparse(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            code, payload = api.handle(method, parsed.path, dict(self.headers), body, parsed.query)
            data = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):  # noqa: N802
            self._handle("GET")

        def do_POST(self):  # noqa: N802
            self._handle("POST")

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


class _TreatyFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.a = TreatyEngine(Store(base / "a.sqlite3"))
        self.b = TreatyEngine(Store(base / "b.sqlite3"))
        self.c = TreatyEngine(Store(base / "c.sqlite3"))
        self.ha = _serve(self.a)
        self.hb = _serve(self.b)
        self.hc = _serve(self.c)
        pa, pb, pc = self.ha.server_address[1], self.hb.server_address[1], self.hc.server_address[1]
        self.a.bootstrap_node(domain_id="dom-a", domain_name="A", identity_id="id-a", gateway_endpoint=f"http://127.0.0.1:{pa}")
        self.b.bootstrap_node(domain_id="dom-b", domain_name="B", identity_id="id-b", gateway_endpoint=f"http://127.0.0.1:{pb}")
        self.c.bootstrap_node(domain_id="dom-c", domain_name="C", identity_id="id-c", gateway_endpoint=f"http://127.0.0.1:{pc}")

    def tearDown(self):
        for h in (self.ha, self.hb, self.hc):
            h.shutdown()
            h.server_close()
        for e in (self.a, self.b, self.c):
            e.store.close()
        self.tmp.cleanup()

    def _pair_ab(self):
        da, db = self.a.descriptor(), self.b.descriptor()
        self.a.import_peer(db, actor="id-a", auto_trust=True)
        self.b.import_peer(da, actor="id-b", auto_trust=True)
        prop = self.a.propose("id-a", "dom-b")
        self.a.push_proposal_to_peer(prop["proposal_id"])
        # B finds proposal
        props_b = self.b.store.fetchall("SELECT proposal_id FROM proposals WHERE from_domain_id='dom-a'")
        self.assertTrue(props_b)
        pid_b = props_b[0]["proposal_id"]
        self.b.accept_proposal("id-b", pid_b)
        self.a.sign_proposal("id-a", prop["proposal_id"])
        self.b.sign_proposal("id-b", pid_b)
        ta = self.a.negotiation.get_treaty(prop["treaty_id"])
        tb = self.b.negotiation.get_treaty(prop["treaty_id"])
        self.assertEqual(ta["status"], "active")
        self.assertEqual(tb["status"], "active")
        self.assertEqual(ta["canonical_digest"], tb["canonical_digest"])
        return prop["treaty_id"]

class TreatySecurityTests(_TreatyFixture):
    def test_unknown_peer_cannot_session(self):
        with self.assertRaises(Forbidden):
            self.a.trust.assert_trusted("dom-unknown")

    def test_non_transitive_trust(self):
        da, db, dc = self.a.descriptor(), self.b.descriptor(), self.c.descriptor()
        self.a.import_peer(db, actor="id-a", auto_trust=True)
        self.b.import_peer(da, actor="id-b", auto_trust=True)
        self.b.import_peer(dc, actor="id-b", auto_trust=True)
        self.c.import_peer(db, actor="id-c", auto_trust=True)
        self.assertTrue(self.a.trust.is_trusted("dom-b"))
        self.assertFalse(self.a.trust.is_trusted("dom-c"))

    def test_bilateral_treaty_and_message(self):
        tid = self._pair_ab()
        # untrusted C cannot send into A (no local treaty copy / not participant)
        with self.assertRaises((Forbidden, NotFound)):
            self.c.send_message("id-c", treaty_id=tid, recipient_identity_id="id-a", encrypted_payload="deadbeef")
        r = self.a.send_message("id-a", treaty_id=tid, recipient_identity_id="id-b", encrypted_payload="cafebabe" * 4)
        self.assertTrue(r["queued"]["ok"])
        self.assertTrue(r["delivery"]["ok"])
        mid = r["queued"]["envelope"]["federation_message_id"]
        st = self.b.outbox.message_status(mid)
        self.assertIsNotNone(st["inbox"])
        # duplicate receive idempotent
        again = self.b.receive_federation_message(r["queued"]["envelope"])
        self.assertTrue(again.get("duplicate"))

    def test_forged_digest_rejected(self):
        tid = self._pair_ab()
        r = self.a.send_message("id-a", treaty_id=tid, recipient_identity_id="id-b", encrypted_payload="aabbccdd" * 4, deliver=False)
        env = r["queued"]["envelope"]
        env["payload_digest"] = "0" * 64
        with self.assertRaises(Forbidden):
            self.b.receive_federation_message(env)

    def test_terminate_blocks_new_messages(self):
        tid = self._pair_ab()
        self.a.terminate_treaty("id-a", tid)
        with self.assertRaises(Forbidden):
            self.a.send_message("id-a", treaty_id=tid, recipient_identity_id="id-b", encrypted_payload="11223344" * 4)

    def test_key_change_denied(self):
        db = self.b.descriptor()
        self.a.import_peer(db, actor="id-a", auto_trust=True)
        # fabricate anomalous key
        from veltrix_treaty.crypto_util import generate_keypair
        _, new_pub = generate_keypair()
        self.assertTrue(self.a.trust.detect_key_change("dom-b", new_pub))

    def test_gateway_no_user_keys_in_health(self):
        h = self.a.health()
        self.assertFalse(h["holds_user_private_keys"])
        self.assertFalse(h["official_server_required"])
        self.assertFalse(h["production_clearance"])

    def test_replay_receipt_rejected(self):
        tid = self._pair_ab()
        r = self.a.send_message("id-a", treaty_id=tid, recipient_identity_id="id-b", encrypted_payload="99887766" * 4)
        mid = r["queued"]["envelope"]["federation_message_id"]
        dig = r["queued"]["envelope"]["payload_digest"]
        self.b.outbox.add_receipt(federation_message_id=mid, stage="recipient_acknowledged", payload_digest=dig, actor_domain_id="dom-b", signature="x")
        with self.assertRaises(Exception):
            self.b.outbox.add_receipt(federation_message_id=mid, stage="recipient_acknowledged", payload_digest=dig, actor_domain_id="dom-b", signature="x")


class TreatyAdversarialTests(_TreatyFixture):
    """Relay, unsigned treaty, revoked trust, version mismatch, expiry."""

    def test_relay_hop_rejected_without_allow_relay(self):
        tid = self._pair_ab()
        r = self.a.send_message("id-a", treaty_id=tid, recipient_identity_id="id-b", encrypted_payload="a1a1a1a1" * 4, deliver=False)
        env = dict(r["queued"]["envelope"])
        env["hop_count"] = 1  # forwarded by a third party
        with self.assertRaises(Forbidden) as cm:
            self.b.receive_federation_message(env)
        self.assertIn("relay_not_authorized", str(cm.exception))

    def test_unsigned_treaty_not_active_and_cannot_send(self):
        da, db = self.a.descriptor(), self.b.descriptor()
        self.a.import_peer(db, actor="id-a", auto_trust=True)
        self.b.import_peer(da, actor="id-b", auto_trust=True)
        prop = self.a.propose("id-a", "dom-b")
        self.a.push_proposal_to_peer(prop["proposal_id"])
        self.a.sign_proposal("id-a", prop["proposal_id"])  # only one side signs
        ta = self.a.negotiation.get_treaty(prop["treaty_id"])
        self.assertNotEqual(ta["status"], "active")
        with self.assertRaises(Forbidden):
            self.a.send_message("id-a", treaty_id=prop["treaty_id"], recipient_identity_id="id-b", encrypted_payload="b2b2b2b2" * 4)

    def test_revoked_trust_blocks_inbound(self):
        tid = self._pair_ab()
        r = self.a.send_message("id-a", treaty_id=tid, recipient_identity_id="id-b", encrypted_payload="c3c3c3c3" * 4, deliver=False)
        env = r["queued"]["envelope"]
        self.b.revoke_trust("id-b", "dom-a")
        with self.assertRaises(Forbidden):
            self.b.receive_federation_message(env)

    def test_protocol_version_mismatch_rejected(self):
        tid = self._pair_ab()
        r = self.a.send_message("id-a", treaty_id=tid, recipient_identity_id="id-b", encrypted_payload="d4d4d4d4" * 4, deliver=False)
        env = dict(r["queued"]["envelope"])
        env["protocol_version"] = "vf-federation/9.9"
        with self.assertRaises(Exception):
            self.b.receive_federation_message(env)

    def test_relay_allowed_only_within_hop_budget(self):
        tid = self._pair_ab()
        r = self.a.send_message("id-a", treaty_id=tid, recipient_identity_id="id-b", encrypted_payload="f6f6f6f6" * 4, deliver=False)
        env = dict(r["queued"]["envelope"])
        env["hop_count"] = 3
        env["hop_limit"] = 1
        with self.assertRaises(Forbidden):
            self.b.receive_federation_message(env)

    def test_loop_reflected_to_origin_rejected(self):
        tid = self._pair_ab()
        r = self.a.send_message("id-a", treaty_id=tid, recipient_identity_id="id-b", encrypted_payload="a7a7a7a7" * 4, deliver=False)
        env = dict(r["queued"]["envelope"])
        env["source_domain_id"] = "dom-a"  # A's own message reflected back into A
        with self.assertRaises(Forbidden) as cm:
            self.a.receive_federation_message(env)
        self.assertIn("loop_detected", str(cm.exception))

    def test_handshake_replay_rejected(self):
        self.a.import_peer(self.b.descriptor(), actor="id-a", auto_trust=True)
        self.b.import_peer(self.a.descriptor(), actor="id-b", auto_trust=True)
        ch = self.a.handshake_challenge("dom-b")
        resp = self.b.handshake_respond(ch)
        self.assertTrue(self.a.handshake_verify(ch, resp)["ok"])
        with self.assertRaises(Forbidden) as cm:
            self.a.handshake_verify(ch, resp)
        self.assertIn("handshake_replay", str(cm.exception))

    def test_stale_handshake_challenge_rejected(self):
        self.a.import_peer(self.b.descriptor(), actor="id-a", auto_trust=True)
        self.b.import_peer(self.a.descriptor(), actor="id-b", auto_trust=True)
        ch = self.a.handshake_challenge("dom-b")
        ch["timestamp"] = "2001-01-01T00:00:00+00:00"
        resp = self.b.handshake_respond(ch)
        with self.assertRaises(Forbidden) as cm:
            self.a.handshake_verify(ch, resp)
        self.assertIn("handshake_challenge_stale", str(cm.exception))

    def test_ssrf_metadata_endpoint_rejected(self):
        for host in ("169.254.169.254", "metadata.google.internal"):
            d = dict(self.b.descriptor())
            d["gateway_endpoint"] = f"http://{host}/latest/meta-data"
            with self.assertRaises(Forbidden) as cm:
                self.a.import_peer(d, actor="id-a", auto_trust=True)
            self.assertIn("ssrf_blocked_host", str(cm.exception))

    def test_non_http_endpoint_rejected(self):
        d = dict(self.b.descriptor())
        d["gateway_endpoint"] = "file:///etc/passwd"
        with self.assertRaises(ValidationError):
            self.a.import_peer(d, actor="id-a", auto_trust=True)

    def test_message_rate_quota_is_windowed_not_lifetime(self):
        import time as _t
        tid = self._pair_ab()
        self.a.rate_window_s = 0.5
        self.a.store.execute(
            "UPDATE quotas SET hard_limit=3, used=0, window_started=? WHERE treaty_id=? AND resource_type='max_message_rate'",
            (_t.time(), tid),
        )
        for _ in range(3):
            self.a.send_message("id-a", treaty_id=tid, recipient_identity_id="id-b", encrypted_payload="ab" * 8, deliver=False)
        with self.assertRaises(Forbidden) as cm:
            self.a.send_message("id-a", treaty_id=tid, recipient_identity_id="id-b", encrypted_payload="ab" * 8, deliver=False)
        self.assertIn("federation_quota_exceeded", str(cm.exception))
        _t.sleep(0.6)  # window elapses; quota must recover (not a lifetime cap)
        r = self.a.send_message("id-a", treaty_id=tid, recipient_identity_id="id-b", encrypted_payload="ab" * 8, deliver=False)
        self.assertTrue(r["queued"]["ok"])

    def test_expired_message_rejected(self):
        tid = self._pair_ab()
        r = self.a.send_message("id-a", treaty_id=tid, recipient_identity_id="id-b", encrypted_payload="e5e5e5e5" * 4, deliver=False)
        env = dict(r["queued"]["envelope"])
        env["expires_at"] = "2001-01-01T00:00:00+00:00"
        with self.assertRaises(Exception):
            self.b.receive_federation_message(env)


class TreatyPerfSmoke(unittest.TestCase):
    def test_local_policy_smoke(self):
        tmp = tempfile.TemporaryDirectory()
        eng = TreatyEngine(Store(Path(tmp.name) / "t.sqlite3"))
        eng.bootstrap_node(domain_id="dom-p", domain_name="P", identity_id="id-p", gateway_endpoint="http://127.0.0.1:9")
        import time
        samples = []
        for _ in range(100):
            t0 = time.perf_counter()
            eng.caps.allows(treaty_id="missing", holder_domain_id="dom-p", target_domain_id="x", action="federation.message.send")
            samples.append((time.perf_counter() - t0) * 1000)
        samples.sort()
        self.assertLess(samples[int(0.95 * len(samples)) - 1], 20.0)
        eng.store.close()
        tmp.cleanup()


if __name__ == "__main__":
    unittest.main()

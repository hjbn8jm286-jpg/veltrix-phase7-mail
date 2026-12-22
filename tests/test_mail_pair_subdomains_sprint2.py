"""Sprint 2: AURUM IV Letter pair-isolated encrypted subdomains."""
from __future__ import annotations

import base64
import json
import smtplib
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for pkg in ("core", "genesis", "identity", "vault", "pulse", "sovereign", "treaty", "mail"):
    p = str(ROOT / pkg)
    if p not in sys.path:
        sys.path.insert(0, p)

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey  # noqa: E402
from cryptography.hazmat.primitives.hpke import AEAD, KDF, KEM, Suite  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402

from veltrix_federation_core.config import load_config  # noqa: E402
from veltrix_federation_core.server import create_server  # noqa: E402
from veltrix_mail.engine import MailEngine  # noqa: E402
from veltrix_mail.errors import Conflict, Forbidden, SecurityError, ValidationError  # noqa: E402
from veltrix_mail.smtp_server import ManagedSmtpServer  # noqa: E402
from veltrix_mail.store import MailStore  # noqa: E402

HPKE_SUITE = Suite(KEM.X25519, KDF.HKDF_SHA256, AEAD.CHACHA20_POLY1305)
OP_AUTH = "Bearer dev-operator-a-token"
SECRET_AB = b"AURUM-LETTER-PLAINTEXT-ALICE-TO-BOB-4419"
SECRET_BA = b"AURUM-LETTER-PLAINTEXT-BOB-TO-ALICE-8821"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _http_json(url: str, *, method: str = "GET", body: dict | None = None, headers: dict[str, str] | None = None):
    hdrs = dict(headers or {})
    raw = None
    if body is not None:
        raw = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=raw, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        payload = e.read()
        try:
            return e.code, json.loads(payload.decode("utf-8"))
        except Exception:
            return e.code, {"raw": payload.decode("utf-8", errors="replace")}


def _basic(email_addr: str, password: str) -> str:
    tok = base64.b64encode(f"{email_addr}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {tok}"


def _hpke_keypair() -> tuple[X25519PrivateKey, str]:
    sk = X25519PrivateKey.generate()
    pk = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return sk, base64.b64encode(pk).decode("ascii")


def _seal(recipient_pk_b64: str, plaintext: bytes, aad: bytes) -> dict[str, str]:
    pk = X25519PublicKey.from_public_bytes(base64.b64decode(recipient_pk_b64))
    sealed = HPKE_SUITE.encrypt(plaintext, pk, info=aad)
    enc, ct = sealed[:32], sealed[32:]
    return {
        "suite": "HPKE_X25519_HKDF_SHA256_CHACHA20POLY1305",
        "encapsulated_key": base64.b64encode(enc).decode("ascii"),
        "ciphertext": base64.b64encode(ct).decode("ascii"),
        "aad_b64": base64.b64encode(aad).decode("ascii"),
    }


def _open(sk: X25519PrivateKey, envelope: dict[str, str]) -> bytes:
    enc = base64.b64decode(envelope["encapsulated_key"])
    ct = base64.b64decode(envelope["ciphertext"])
    aad = base64.b64decode(envelope.get("aad_b64") or "")
    return HPKE_SUITE.decrypt(enc + ct, sk, info=aad)


class TestPairProvisioningAndAllowlist(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.store = MailStore(self.base / "mail.sqlite3")
        self.engine = MailEngine(self.store, secure_dir=self.base / "secure", hostname="mail.cartaiv.test")
        self.inbound = ManagedSmtpServer(
            self.engine, host="127.0.0.1", port=0, inbound_only=True, allow_auth=False, default_domain="cartaiv.test"
        )
        self.submission = ManagedSmtpServer(
            self.engine,
            host="127.0.0.1",
            port=0,
            submission_mode=True,
            require_starttls=False,
            auth_required=True,
            auth_require_tls=False,
            default_domain="cartaiv.test",
        )
        self.engine.create_domain(
            domain_name="cartaiv.test",
            mx_host="mail.cartaiv.test",
            mx_port=self.inbound.port,
            dmarc_policy="none",
        )
        self.engine.create_account(email_address="alice@cartaiv.test", password="alice-std-pw")
        self.engine.create_account(email_address="carol@cartaiv.test", password="carol-std-pw")
        self.alice_sk, self.alice_pk = _hpke_keypair()
        self.bob_sk, self.bob_pk = _hpke_keypair()
        self.inbound.start()
        self.submission.start()

    def tearDown(self) -> None:
        self.inbound.stop()
        self.submission.stop()
        self.tmp.cleanup()

    def _provision(self, **overrides):
        payload = {
            "pair_id": "pair-alice-bob-1",
            "pair_label": "alicebob",
            "parent_domain": "cartaiv.test",
            "peers": [
                {"local_part": "alice", "password": "alice-pair-pw", "hpke_pk": self.alice_pk},
                {"local_part": "bob", "password": "bob-pair-pw", "hpke_pk": self.bob_pk},
            ],
        }
        payload.update(overrides)
        return self.engine.provision_pair(
            pair_id=payload["pair_id"],
            pair_label=payload.get("pair_label"),
            parent_domain=payload["parent_domain"],
            peers=payload["peers"],
        )

    def test_provision_pair_idempotent_and_reserved_labels_rejected(self) -> None:
        first = self._provision()
        self.assertFalse(first["idempotent"])
        pair = first["pair"]
        self.assertEqual(pair["pair_domain"], "alicebob.cartaiv.test")
        self.assertEqual(sorted(pair["authorized_addresses"]), ["alice@alicebob.cartaiv.test", "bob@alicebob.cartaiv.test"])
        self.assertEqual(len(pair["peers"]), 2)
        dkim = self.engine.get_domain("alicebob.cartaiv.test")["dkim_keys"]
        self.assertTrue(dkim)
        self.assertEqual(dkim[0]["status"], "active")

        again = self._provision()
        self.assertTrue(again["idempotent"])
        self.assertEqual(again["pair"]["pair_domain"], pair["pair_domain"])

        with self.assertRaises(Conflict):
            self._provision(
                peers=[
                    {"local_part": "alice", "password": "alice-pair-pw", "hpke_pk": self.alice_pk},
                    {"local_part": "eve", "password": "eve-pair-pw", "hpke_pk": self.bob_pk},
                ]
            )

        for reserved in ("mail", "www", "api", "admin", "smtp", "imap", "jmap", "letter", "root", "postmaster"):
            with self.assertRaises(ValidationError):
                self.engine.provision_pair(
                    pair_id=f"pair-reserved-{reserved}",
                    pair_label=reserved,
                    parent_domain="cartaiv.test",
                    peers=[
                        {"local_part": "alice", "password": "alice-pair-pw", "hpke_pk": self.alice_pk},
                        {"local_part": "bob", "password": "bob-pair-pw", "hpke_pk": self.bob_pk},
                    ],
                )

        with self.assertRaises(ValidationError):
            self.engine.provision_pair(
                pair_id="pair-bad-label",
                pair_label="-bad",
                parent_domain="cartaiv.test",
                peers=[
                    {"local_part": "alice", "password": "alice-pair-pw", "hpke_pk": self.alice_pk},
                    {"local_part": "bob", "password": "bob-pair-pw", "hpke_pk": self.bob_pk},
                ],
            )

        with self.assertRaises(Forbidden):
            self.engine.create_account(
                email_address="eve@alicebob.cartaiv.test",
                password="eve-pair-pw",
            )

    def test_smtp_external_and_standard_senders_rejected_550(self) -> None:
        self._provision()
        raw = (
            b"From: bob@external.test\r\n"
            b"To: alice@alicebob.cartaiv.test\r\n"
            b"Subject: spam\r\n"
            b"Message-ID: <spam-1@external.test>\r\n"
            b"Date: Tue, 22 Dec 2026 00:00:00 +0000\r\n"
            b"\r\n"
            b"external spam\r\n"
        )
        with smtplib.SMTP("127.0.0.1", self.inbound.port, timeout=5) as c:
            c.ehlo("mx.external.test")
            c.mail("bob@external.test")
            code, resp = c.rcpt("alice@alicebob.cartaiv.test")
            self.assertEqual(code, 550, resp)
        alice_pair = self.engine.get_account("alice@alicebob.cartaiv.test")
        self.assertEqual(self.engine.list_messages(alice_pair["account_id"], mailbox_name="INBOX"), [])

        with smtplib.SMTP("127.0.0.1", self.submission.port, timeout=5) as c:
            c.ehlo("client.test")
            c.login("carol@cartaiv.test", "carol-std-pw")
            c.mail("carol@cartaiv.test")
            code, resp = c.rcpt("alice@alicebob.cartaiv.test")
            self.assertEqual(code, 550, resp)

        with self.assertRaises(Forbidden):
            self.engine.receive_smtp_message(
                mail_from="carol@cartaiv.test",
                rcpt_tos=["bob@alicebob.cartaiv.test"],
                raw_bytes=(
                    b"From: carol@cartaiv.test\r\nTo: bob@alicebob.cartaiv.test\r\n"
                    b"Subject: no\r\nMessage-ID: <n1@cartaiv.test>\r\n\r\nnope\r\n"
                ),
            )

    def test_outbound_non_peer_rejected_before_queue(self) -> None:
        self._provision()
        alice_pair = self.engine.get_account("alice@alicebob.cartaiv.test")
        envelope = _seal(self.bob_pk, SECRET_AB, b"aad-ab")
        with self.assertRaises(Forbidden):
            self.engine.send_smart(
                sender_account_id=alice_pair["account_id"],
                to_addrs=["carol@cartaiv.test"],
                subject="",
                text_body="",
                hpke_envelope=envelope,
            )
        with self.assertRaises(Forbidden):
            self.engine.send_smart(
                sender_account_id=alice_pair["account_id"],
                to_addrs=["bob@external.test"],
                subject="",
                hpke_envelope=envelope,
            )
        self.assertEqual(self.engine.list_queue(account_id=alice_pair["account_id"]), [])

        with smtplib.SMTP("127.0.0.1", self.submission.port, timeout=5) as c:
            c.ehlo("client.test")
            c.login("alice@alicebob.cartaiv.test", "alice-pair-pw")
            c.mail("alice@alicebob.cartaiv.test")
            code, resp = c.rcpt("carol@cartaiv.test")
            self.assertEqual(code, 550, resp)
            code, resp = c.rcpt("user@gmail.example")
            self.assertEqual(code, 550, resp)

    def test_bidirectional_hpke_letters_zero_plaintext_honest_labels_and_d3(self) -> None:
        self._provision()
        alice = self.engine.get_account("alice@alicebob.cartaiv.test")
        bob = self.engine.get_account("bob@alicebob.cartaiv.test")

        with self.assertRaises((SecurityError, ValidationError, Forbidden)):
            self.engine.send_smart(
                sender_account_id=alice["account_id"],
                to_addrs=["bob@alicebob.cartaiv.test"],
                subject="Plain",
                text_body="server must not accept this",
            )

        aad_ab = b"vf-mail/v1|alice|bob"
        env_ab = _seal(self.bob_pk, SECRET_AB, aad_ab)
        sent = self.engine.send_smart(
            sender_account_id=alice["account_id"],
            to_addrs=["bob@alicebob.cartaiv.test"],
            subject="",
            text_body="",
            hpke_envelope=env_ab,
        )
        self.assertEqual(sent["security_level"], "FEDERATION HPKE E2EE")
        self.assertEqual(sent["channel"], "pair_letter_hpke")
        self.assertEqual(sent["durability_level"], "D3")
        self.assertEqual(sent["receipt"]["durability_level"], "D3")
        self.assertEqual(sent["receipt"]["status"], "persisted")
        self.assertEqual(sent["receipt"]["recipient"], "bob@alicebob.cartaiv.test")

        inbox = self.engine.list_messages(bob["account_id"], mailbox_name="INBOX")
        self.assertEqual(len(inbox), 1)
        letter = inbox[0]
        self.assertEqual(letter["security_level"], "FEDERATION HPKE E2EE")
        self.assertEqual(letter["durability_level"], "D3")
        self.assertIsNotNone(letter.get("receipt"))
        self.assertEqual(letter["receipt"]["durability_level"], "D3")
        self.assertNotEqual(letter["text_body"], SECRET_AB.decode("utf-8"))
        self.assertEqual(_open(self.bob_sk, letter["hpke_envelope"]), SECRET_AB)

        aad_ba = b"vf-mail/v1|bob|alice"
        env_ba = _seal(self.alice_pk, SECRET_BA, aad_ba)
        reply = self.engine.send_smart(
            sender_account_id=bob["account_id"],
            to_addrs=["alice@alicebob.cartaiv.test"],
            hpke_envelope=env_ba,
            subject="",
            text_body="",
        )
        self.assertEqual(reply["security_level"], "FEDERATION HPKE E2EE")
        alice_inbox = self.engine.list_messages(alice["account_id"], mailbox_name="INBOX")
        self.assertEqual(len(alice_inbox), 1)
        self.assertEqual(_open(self.alice_sk, alice_inbox[0]["hpke_envelope"]), SECRET_BA)
        self.assertEqual(alice_inbox[0]["receipt"]["durability_level"], "D3")

        db_bytes = Path(self.store.db_path).read_bytes()
        self.assertNotIn(SECRET_AB, db_bytes)
        self.assertNotIn(SECRET_BA, db_bytes)

        std = self.engine.send_smart(
            sender_account_id=self.engine.get_account("alice@cartaiv.test")["account_id"],
            to_addrs=["carol@cartaiv.test"],
            subject="Standard memo",
            text_body="hello standard mailbox",
        )
        self.assertEqual(std["security_level"], "STANDARD TLS")
        carol_inbox = self.engine.list_messages(
            self.engine.get_account("carol@cartaiv.test")["account_id"], mailbox_name="INBOX"
        )
        self.assertEqual(carol_inbox[0]["security_level"], "STANDARD TLS")
        self.assertNotEqual(carol_inbox[0]["security_level"], "FEDERATION HPKE E2EE")

    def test_unbind_blocks_delivery_and_preserves_messages(self) -> None:
        self._provision()
        alice = self.engine.get_account("alice@alicebob.cartaiv.test")
        bob = self.engine.get_account("bob@alicebob.cartaiv.test")
        env_ab = _seal(self.bob_pk, SECRET_AB, b"aad-ab")
        self.engine.send_smart(
            sender_account_id=alice["account_id"],
            to_addrs=["bob@alicebob.cartaiv.test"],
            hpke_envelope=env_ab,
            subject="",
            text_body="",
        )
        self.assertEqual(len(self.engine.list_messages(bob["account_id"], mailbox_name="INBOX")), 1)

        unbound = self.engine.unbind_pair("alicebob.cartaiv.test")
        self.assertEqual(unbound["pair"]["status"], "revoked")
        self.assertFalse(unbound["purged"])
        self.assertEqual(len(self.engine.list_messages(bob["account_id"], mailbox_name="INBOX")), 1)

        with self.assertRaises(Forbidden):
            self.engine.send_smart(
                sender_account_id=alice["account_id"],
                to_addrs=["bob@alicebob.cartaiv.test"],
                hpke_envelope=env_ab,
                subject="",
                text_body="",
            )
        with smtplib.SMTP("127.0.0.1", self.inbound.port, timeout=5) as c:
            c.ehlo("mx.external.test")
            c.mail("bob@external.test")
            code, _ = c.rcpt("alice@alicebob.cartaiv.test")
            self.assertEqual(code, 550)
        self.assertEqual(len(self.engine.list_messages(bob["account_id"], mailbox_name="INBOX")), 1)

        audit = self.store.fetchall("SELECT action FROM mail_audit WHERE action='mail.pair.unbind'")
        self.assertTrue(audit)

        again = self.engine.unbind_pair("pair-alice-bob-1")
        self.assertTrue(again["idempotent"])

    def test_provision_inherits_tenant_and_stores_hpke_keys(self) -> None:
        created = self._provision()
        pair = created["pair"]
        parent = self.engine.get_domain("cartaiv.test")
        child = self.engine.get_domain("alicebob.cartaiv.test")
        self.assertEqual(child["tenant_id"], parent["tenant_id"])
        self.assertEqual(child["parent_domain"], "cartaiv.test")
        self.assertEqual(int(child["is_subdomain"]), 1)
        peers = {p["email_address"]: p for p in pair["peers"]}
        self.assertEqual(peers["alice@alicebob.cartaiv.test"]["hpke_pk"], self.alice_pk)
        self.assertEqual(peers["bob@alicebob.cartaiv.test"]["hpke_pk"], self.bob_pk)

        with self.assertRaises(ValidationError):
            self.engine.provision_pair(
                pair_id="pair-bad-hpke",
                pair_label="badhpke",
                parent_domain="cartaiv.test",
                peers=[
                    {"local_part": "alice", "password": "alice-pair-pw", "hpke_pk": "not-a-key"},
                    {"local_part": "bob", "password": "bob-pair-pw", "hpke_pk": self.bob_pk},
                ],
            )

    def test_header_from_spoof_and_cross_pair_are_rejected(self) -> None:
        self._provision()
        carol_sk, carol_pk = _hpke_keypair()
        dave_sk, dave_pk = _hpke_keypair()
        _ = (carol_sk, dave_sk)
        self.engine.provision_pair(
            pair_id="pair-carol-dave-1",
            pair_label="caroldave",
            parent_domain="cartaiv.test",
            peers=[
                {"local_part": "carol", "password": "carol-pair-pw", "hpke_pk": carol_pk},
                {"local_part": "dave", "password": "dave-pair-pw", "hpke_pk": dave_pk},
            ],
        )
        alice = self.engine.get_account("alice@alicebob.cartaiv.test")
        bob = self.engine.get_account("bob@alicebob.cartaiv.test")
        envelope = _seal(self.bob_pk, SECRET_AB, b"aad-ab")

        with self.assertRaises(Forbidden):
            self.engine.send_smart(
                sender_account_id=alice["account_id"],
                to_addrs=["dave@caroldave.cartaiv.test"],
                hpke_envelope=envelope,
                subject="",
                text_body="",
            )

        with self.assertRaises((SecurityError, Forbidden)):
            self.engine.receive_smtp_message(
                mail_from="bob@alicebob.cartaiv.test",
                rcpt_tos=["alice@alicebob.cartaiv.test"],
                raw_bytes=(
                    b"From: attacker@external.test\r\n"
                    b"To: alice@alicebob.cartaiv.test\r\n"
                    b"Subject: spoof\r\n"
                    b"Message-ID: <spoof-1@external.test>\r\n"
                    b"\r\n"
                    b"spoofed header From\r\n"
                ),
                authenticated_account=bob,
            )
        self.assertEqual(self.engine.list_messages(alice["account_id"], mailbox_name="INBOX"), [])

        with smtplib.SMTP("127.0.0.1", self.inbound.port, timeout=5) as c:
            c.ehlo("mx.gmail.example")
            c.mail("user@gmail.example")
            code, resp = c.rcpt("alice@alicebob.cartaiv.test")
            self.assertEqual(code, 550, resp)
            self.assertIn(b"5.7.1", resp)

        std = self.engine.send_smart(
            sender_account_id=self.engine.get_account("alice@cartaiv.test")["account_id"],
            to_addrs=["carol@cartaiv.test"],
            subject="still open",
            text_body="standard accounts stay unrestricted",
        )
        self.assertEqual(std["security_level"], "STANDARD TLS")

    def test_plaintext_letter_fields_rejected_even_with_envelope(self) -> None:
        self._provision()
        alice = self.engine.get_account("alice@alicebob.cartaiv.test")
        envelope = _seal(self.bob_pk, SECRET_AB, b"aad-ab")
        with self.assertRaises(SecurityError):
            self.engine.send_smart(
                sender_account_id=alice["account_id"],
                to_addrs=["bob@alicebob.cartaiv.test"],
                hpke_envelope=envelope,
                subject="leaked subject",
                text_body="",
            )
        bob = self.engine.get_account("bob@alicebob.cartaiv.test")
        self.assertEqual(self.engine.list_messages(bob["account_id"], mailbox_name="INBOX"), [])


class TestPairHttpApiAndJmap(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        cfg = json.loads(json.dumps(load_config(ROOT / "config" / "default.json")))
        self.port = _free_port()
        cfg["server"]["port"] = self.port
        cfg["genesis"]["data_dir"] = str(self.base / "data")
        cfg["pulse"]["connect_broker"] = False
        cfg["mail"] = {
            "enable_servers": True,
            "hostname": "mail.cartaiv.test",
            "smtp_port": 0,
            "imap_port": 0,
            "smtp_auth_require_tls": False,
            "imap_require_tls_for_auth": False,
        }
        self.srv = create_server(cfg)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        time.sleep(0.15)
        self.engine: MailEngine = self.srv.mail_engine  # type: ignore[attr-defined]
        self.url = f"http://127.0.0.1:{self.port}"
        self.engine.create_domain(domain_name="cartaiv.test", mx_port=self.srv.smtp_server.port, dmarc_policy="none")  # type: ignore[attr-defined]
        self.engine.create_account(email_address="alice@cartaiv.test", password="alice-std-pw")
        self.alice_sk, self.alice_pk = _hpke_keypair()
        self.bob_sk, self.bob_pk = _hpke_keypair()

    def tearDown(self) -> None:
        try:
            self.srv.shutdown()
            self.srv.server_close()
        except Exception:
            pass
        self.tmp.cleanup()

    def test_http_auth_status_codes_for_pair_and_mail_endpoints(self) -> None:
        pair_body = {
            "pair_id": "pair-http-auth",
            "pair_label": "authpair",
            "parent_domain": "cartaiv.test",
            "peers": [
                {"local_part": "alice", "password": "alice-pair-pw", "hpke_pk": self.alice_pk},
                {"local_part": "bob", "password": "bob-pair-pw", "hpke_pk": self.bob_pk},
            ],
        }
        st, missing = _http_json(
            self.url + "/v1/mail/domains/pair",
            method="POST",
            body=pair_body,
        )
        self.assertEqual(st, 401, missing)
        self.assertEqual(missing.get("error"), "unauthorized")

        st, invalid = _http_json(
            self.url + "/v1/mail/domains/pair",
            method="POST",
            body=pair_body,
            headers={"Authorization": "Bearer not-a-real-token"},
        )
        self.assertEqual(st, 401, invalid)
        self.assertEqual(invalid.get("error"), "unauthorized")

        st, mailbox = _http_json(
            self.url + "/v1/mail/domains/pair",
            method="POST",
            body=pair_body,
            headers={"Authorization": _basic("alice@cartaiv.test", "alice-std-pw")},
        )
        self.assertEqual(st, 403, mailbox)

        st, delegate = _http_json(
            self.url + "/v1/mail/domains/pair",
            method="POST",
            body=pair_body,
            headers={"Authorization": "Bearer dev-delegate-a1-token"},
        )
        self.assertEqual(st, 403, delegate)

        st, messages_missing = _http_json(self.url + "/v1/mail/messages?mailbox=INBOX")
        self.assertEqual(st, 401, messages_missing)
        st, messages_invalid = _http_json(
            self.url + "/v1/mail/messages?mailbox=INBOX",
            headers={"Authorization": "Bearer not-a-real-token"},
        )
        self.assertEqual(st, 401, messages_invalid)

    def test_http_pair_lifecycle_allowlist_jmap_and_receipts(self) -> None:
        st, denied = _http_json(
            self.url + "/v1/mail/domains/pair",
            method="POST",
            body={
                "pair_id": "pair-http-1",
                "pair_label": "httpab",
                "parent_domain": "cartaiv.test",
                "peers": [
                    {"local_part": "alice", "password": "alice-pair-pw", "hpke_pk": self.alice_pk},
                    {"local_part": "bob", "password": "bob-pair-pw", "hpke_pk": self.bob_pk},
                ],
            },
            headers={"Authorization": _basic("alice@cartaiv.test", "alice-std-pw")},
        )
        self.assertEqual(st, 403, denied)

        st, delegate_denied = _http_json(
            self.url + "/v1/mail/domains/pair",
            method="POST",
            body={
                "pair_id": "pair-http-delegate",
                "pair_label": "delegab",
                "parent_domain": "cartaiv.test",
                "peers": [
                    {"local_part": "alice", "password": "alice-pair-pw", "hpke_pk": self.alice_pk},
                    {"local_part": "bob", "password": "bob-pair-pw", "hpke_pk": self.bob_pk},
                ],
            },
            headers={"Authorization": "Bearer dev-delegate-a1-token"},
        )
        self.assertEqual(st, 403, delegate_denied)

        st, created = _http_json(
            self.url + "/v1/mail/domains/pair",
            method="POST",
            body={
                "pair_id": "pair-http-1",
                "pair_label": "httpab",
                "parent_domain": "cartaiv.test",
                "peers": [
                    {"local_part": "alice", "password": "alice-pair-pw", "hpke_pk": self.alice_pk},
                    {"local_part": "bob", "password": "bob-pair-pw", "hpke_pk": self.bob_pk},
                ],
            },
            headers={"Authorization": OP_AUTH},
        )
        self.assertEqual(st, 200, created)
        self.assertEqual(created["pair"]["pair_domain"], "httpab.cartaiv.test")
        self.assertFalse(created["idempotent"])
        parent = self.engine.get_domain("cartaiv.test")
        child = self.engine.get_domain("httpab.cartaiv.test")
        self.assertEqual(child["tenant_id"], parent["tenant_id"])
        peers = {p["email_address"]: p["hpke_pk"] for p in created["pair"]["peers"]}
        self.assertEqual(peers["alice@httpab.cartaiv.test"], self.alice_pk)
        self.assertEqual(peers["bob@httpab.cartaiv.test"], self.bob_pk)

        st, again = _http_json(
            self.url + "/v1/mail/domains/pair",
            method="POST",
            body={
                "pair_id": "pair-http-1",
                "pair_label": "httpab",
                "parent_domain": "cartaiv.test",
                "peers": [
                    {"local_part": "alice", "password": "alice-pair-pw", "hpke_pk": self.alice_pk},
                    {"local_part": "bob", "password": "bob-pair-pw", "hpke_pk": self.bob_pk},
                ],
            },
            headers={"Authorization": OP_AUTH},
        )
        self.assertEqual(st, 200, again)
        self.assertTrue(again["idempotent"])
        self.assertEqual(again["pair"]["pair_domain"], "httpab.cartaiv.test")

        st, reserved = _http_json(
            self.url + "/v1/mail/domains/pair",
            method="POST",
            body={
                "pair_id": "pair-http-mail",
                "pair_label": "mail",
                "parent_domain": "cartaiv.test",
                "peers": [
                    {"local_part": "alice", "password": "alice-pair-pw", "hpke_pk": self.alice_pk},
                    {"local_part": "bob", "password": "bob-pair-pw", "hpke_pk": self.bob_pk},
                ],
            },
            headers={"Authorization": OP_AUTH},
        )
        self.assertGreaterEqual(st, 400, reserved)

        st, ext = _http_json(
            self.url + "/v1/mail/send",
            method="POST",
            body={"to": ["alice@httpab.cartaiv.test"], "subject": "hi", "text_body": "nope"},
            headers={"Authorization": _basic("alice@cartaiv.test", "alice-std-pw")},
        )
        self.assertIn(st, (403, 422), ext)

        env_ab = _seal(self.bob_pk, SECRET_AB, b"http-aad")
        st, sent = _http_json(
            self.url + "/v1/mail/send",
            method="POST",
            body={"to": ["bob@httpab.cartaiv.test"], "hpke_envelope": env_ab, "subject": "", "text_body": ""},
            headers={"Authorization": _basic("alice@httpab.cartaiv.test", "alice-pair-pw")},
        )
        self.assertEqual(st, 200, sent)
        self.assertEqual(sent["security_level"], "FEDERATION HPKE E2EE")
        self.assertEqual(sent["receipt"]["durability_level"], "D3")

        st, inbox = _http_json(
            self.url + "/v1/mail/messages?mailbox=INBOX",
            headers={"Authorization": _basic("bob@httpab.cartaiv.test", "bob-pair-pw")},
        )
        self.assertEqual(st, 200, inbox)
        self.assertEqual(inbox["count"], 1)
        msg = inbox["messages"][0]
        self.assertEqual(msg["security_level"], "FEDERATION HPKE E2EE")
        self.assertEqual(msg["receipt"]["durability_level"], "D3")
        self.assertEqual(_open(self.bob_sk, msg["hpke_envelope"]), SECRET_AB)

        st, recs = _http_json(
            self.url + "/v1/mail/receipts",
            headers={"Authorization": _basic("bob@httpab.cartaiv.test", "bob-pair-pw")},
        )
        self.assertEqual(st, 200, recs)
        self.assertGreaterEqual(recs["count"], 1)
        self.assertEqual(recs["receipts"][0]["durability_level"], "D3")

        st, jmap = _http_json(
            self.url + "/v1/mail/jmap",
            method="POST",
            body={
                "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
                "methodCalls": [["Email/get", {"ids": [msg["msg_id"]]}, "c1"]],
            },
            headers={"Authorization": _basic("bob@httpab.cartaiv.test", "bob-pair-pw")},
        )
        self.assertEqual(st, 200, jmap)
        email_obj = jmap["methodResponses"][0][1]["list"][0]
        self.assertEqual(email_obj["security_level"], "FEDERATION HPKE E2EE")
        self.assertEqual(email_obj["veltrixSecurityLevel"], "FEDERATION HPKE E2EE")
        self.assertEqual(email_obj["veltrixDurabilityLevel"], "D3")
        self.assertEqual(email_obj["veltrixReceipt"]["status"], "persisted")

        st, jmap_deny = _http_json(
            self.url + "/v1/mail/jmap",
            method="POST",
            body={
                "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"],
                "methodCalls": [
                    [
                        "Email/set",
                        {
                            "create": {
                                "d1": {
                                    "mailboxIds": {"Drafts": True},
                                    "from": [{"email": "alice@httpab.cartaiv.test"}],
                                    "to": [{"email": "carol@cartaiv.test"}],
                                    "subject": "leak",
                                    "text": "no",
                                }
                            }
                        },
                        "c2",
                    ]
                ],
            },
            headers={"Authorization": _basic("alice@httpab.cartaiv.test", "alice-pair-pw")},
        )
        self.assertEqual(st, 200, jmap_deny)
        draft_id = jmap_deny["methodResponses"][0][1]["created"]["d1"]["id"]
        st, submit = _http_json(
            self.url + "/v1/mail/jmap",
            method="POST",
            body={
                "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"],
                "methodCalls": [
                    [
                        "EmailSubmission/set",
                        {"create": {"s1": {"emailId": draft_id}}},
                        "c3",
                    ]
                ],
            },
            headers={"Authorization": _basic("alice@httpab.cartaiv.test", "alice-pair-pw")},
        )
        self.assertEqual(st, 200, submit)
        self.assertEqual(submit["methodResponses"][0][0], "error")

        db_bytes = Path(self.engine.store.db_path).read_bytes()
        self.assertNotIn(SECRET_AB, db_bytes)

        st, unbound = _http_json(
            self.url + "/v1/mail/domains/pair/httpab.cartaiv.test",
            method="DELETE",
            headers={"Authorization": OP_AUTH},
        )
        self.assertEqual(st, 200, unbound)
        self.assertEqual(unbound["pair"]["status"], "revoked")
        audit = self.engine.store.fetchall("SELECT action FROM mail_audit WHERE action='mail.pair.unbind'")
        self.assertTrue(audit)

        st, after = _http_json(
            self.url + "/v1/mail/send",
            method="POST",
            body={"to": ["bob@httpab.cartaiv.test"], "hpke_envelope": env_ab},
            headers={"Authorization": _basic("alice@httpab.cartaiv.test", "alice-pair-pw")},
        )
        self.assertEqual(st, 403, after)

        st, still = _http_json(
            self.url + "/v1/mail/messages?mailbox=INBOX",
            headers={"Authorization": _basic("bob@httpab.cartaiv.test", "bob-pair-pw")},
        )
        self.assertEqual(st, 200, still)
        self.assertEqual(still["count"], 1)

        st, std = _http_json(
            self.url + "/v1/mail/send",
            method="POST",
            body={"to": ["alice@cartaiv.test"], "subject": "std", "text_body": "still works"},
            headers={"Authorization": _basic("alice@cartaiv.test", "alice-std-pw")},
        )
        self.assertEqual(st, 200, std)
        self.assertEqual(std["security_level"], "STANDARD TLS")


if __name__ == "__main__":
    unittest.main()

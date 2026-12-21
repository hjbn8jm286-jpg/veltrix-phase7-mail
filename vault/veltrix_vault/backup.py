from __future__ import annotations

import json
import os
import tarfile
from io import BytesIO
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

INFO = b"vf-vault-backup/0.1"


def _key(passphrase: bytes, salt: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=INFO).derive(passphrase)


def export_encrypted_dir(state_dir: str | Path, dest_file: str | Path, passphrase: bytes) -> dict:
    state_dir = Path(state_dir)
    buf = BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for path in sorted(state_dir.glob("*.json")):
            tar.add(path, arcname=path.name)
    plaintext = buf.getvalue()
    salt = os.urandom(16)
    nonce = os.urandom(12)
    ct = ChaCha20Poly1305(_key(passphrase, salt)).encrypt(nonce, plaintext, INFO)
    dest_file = Path(dest_file)
    dest_file.write_text(
        json.dumps(
            {
                "kind": "vf-vault-sidecar-backup",
                "aead": "ChaCha20-Poly1305",
                "kdf": "HKDF-SHA256",
                "salt": salt.hex(),
                "nonce": nonce.hex(),
                "ciphertext": ct.hex(),
                "private_keys_in_plaintext": False,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    dest_file.chmod(0o600)
    return {"ok": True, "path": str(dest_file), "bytes": len(ct)}


def import_encrypted_dir(src_file: str | Path, dest_dir: str | Path, passphrase: bytes) -> dict:
    blob = json.loads(Path(src_file).read_text(encoding="utf-8"))
    if blob.get("private_keys_in_plaintext"):
        raise ValueError("refusing plaintext backup import")
    pt = ChaCha20Poly1305(_key(passphrase, bytes.fromhex(blob["salt"]))).decrypt(
        bytes.fromhex(blob["nonce"]),
        bytes.fromhex(blob["ciphertext"]),
        INFO,
    )
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=BytesIO(pt), mode="r:gz") as tar:
        # Keep restores consistent across Python versions with extraction filters.
        tar.extractall(dest_dir, filter="data")
    return {"ok": True, "dest": str(dest_dir)}

"""External PEM TLS certificate loading with fail-closed production checks and hot reload."""
from __future__ import annotations

import os
import ssl
import threading
from pathlib import Path
from typing import Any


class TlsCertificateError(RuntimeError):
    """Raised when production certificates are missing, unreadable, or invalid."""


def _mtime(path: Path) -> float:
    try:
        return path.stat().st_mtime
    except OSError:
        return -1.0


class ExternalCertificateStore:
    """Load operator-managed fullchain + privkey PEMs into a reloadable SSLContext."""

    def __init__(
        self,
        cert_path: str | Path | None,
        key_path: str | Path | None,
        *,
        production: bool = False,
    ):
        self.cert_path = Path(cert_path) if cert_path else None
        self.key_path = Path(key_path) if key_path else None
        self.production = bool(production)
        self._lock = threading.RLock()
        self._ctx: ssl.SSLContext | None = None
        self._cert_mtime = -1.0
        self._key_mtime = -1.0
        if self.production:
            self.assert_present()
        if self.available:
            self.reload()

    @property
    def available(self) -> bool:
        return bool(self.cert_path and self.key_path)

    def assert_present(self) -> None:
        if not self.cert_path or not self.key_path:
            raise TlsCertificateError(
                "production mode requires mail TLS certificate and key paths "
                "(VF_MAIL_TLS_CERT / VF_MAIL_TLS_KEY)"
            )
        for label, path in (("certificate", self.cert_path), ("private key", self.key_path)):
            if not path.is_file():
                raise TlsCertificateError(f"production TLS {label} file missing: {path}")
            if not os.access(path, os.R_OK):
                raise TlsCertificateError(f"production TLS {label} file unreadable: {path}")
            try:
                data = path.read_bytes()
            except OSError as exc:
                raise TlsCertificateError(f"production TLS {label} file unreadable: {path}") from exc
            if b"-----BEGIN " not in data:
                raise TlsCertificateError(f"production TLS {label} is not a PEM file: {path}")

    def _build_context(self) -> ssl.SSLContext:
        if not self.cert_path or not self.key_path:
            raise TlsCertificateError("TLS certificate paths are not configured")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if getattr(ssl, "HAS_TLSv1_3", False):
            ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=str(self.cert_path), keyfile=str(self.key_path))
        return ctx

    def reload(self) -> ssl.SSLContext:
        self.assert_present() if self.production else None
        if not self.available:
            raise TlsCertificateError("TLS certificate paths are not configured")
        if self.cert_path is None or self.key_path is None:
            raise TlsCertificateError("TLS certificate paths are not configured")
        if not self.cert_path.is_file() or not self.key_path.is_file():
            raise TlsCertificateError("TLS certificate or key file missing")
        with self._lock:
            if self._ctx is None:
                self._ctx = self._build_context()
            else:
                # Reload in place so listeners that already hold this context
                # pick up renewed certificates on the next handshake.
                self._ctx.load_cert_chain(certfile=str(self.cert_path), keyfile=str(self.key_path))
            self._cert_mtime = _mtime(self.cert_path)
            self._key_mtime = _mtime(self.key_path)
            return self._ctx

    def maybe_reload(self) -> bool:
        if not self.available or self.cert_path is None or self.key_path is None:
            return False
        cert_m = _mtime(self.cert_path)
        key_m = _mtime(self.key_path)
        if cert_m < 0 or key_m < 0:
            if self.production:
                raise TlsCertificateError("TLS certificate files disappeared during runtime")
            return False
        if cert_m != self._cert_mtime or key_m != self._key_mtime:
            self.reload()
            return True
        return False

    @property
    def context(self) -> ssl.SSLContext:
        with self._lock:
            if self._ctx is None:
                return self.reload()
            return self._ctx

    def status(self) -> dict[str, Any]:
        return {
            "source": "external_pem",
            "cert_path": str(self.cert_path) if self.cert_path else "",
            "loaded": self._ctx is not None,
            "cert_mtime": self._cert_mtime,
            "key_mtime": self._key_mtime,
        }

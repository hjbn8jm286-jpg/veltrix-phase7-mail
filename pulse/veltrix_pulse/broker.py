from __future__ import annotations

import asyncio
import threading
from dataclasses import dataclass
from typing import Any, Callable

import nats
from nats.js.api import RetentionPolicy, StorageType, StreamConfig


@dataclass
class BrokerConfig:
    url: str = "nats://127.0.0.1:4222"
    user: str = "pulse-control"
    password: str = "pulse-control-dev"
    stream_name: str = "PULSE_RELIABLE"
    stream_subjects: tuple[str, ...] = ("vf.v1.>",)


class PulseBroker:
    """NATS Core + JetStream client. Holds no user decryption keys."""

    def __init__(self, cfg: BrokerConfig):
        self.cfg = cfg
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._nc = None
        self._js = None
        self._ready = threading.Event()
        self._error: Exception | None = None

    def _run_loop(self) -> None:
        asyncio.set_event_loop(self._loop)
        try:
            self._loop.run_forever()
        finally:
            # The thread owns the selector and must close it after the loop stops.
            self._loop.close()

    def start(self) -> None:
        if self._thread.is_alive():
            return
        self._thread.start()
        fut = asyncio.run_coroutine_threadsafe(self._connect(), self._loop)
        fut.result(timeout=15)
        if self._error:
            raise self._error
        self._ready.set()

    async def _connect(self) -> None:
        try:
            self._nc = await nats.connect(
                self.cfg.url,
                user=self.cfg.user,
                password=self.cfg.password,
                allow_reconnect=True,
                max_reconnect_attempts=60,
                connect_timeout=2,
                reconnect_time_wait=0.5,
                ping_interval=10,
                max_outstanding_pings=5,
            )
            self._js = self._nc.jetstream()
            try:
                await self._js.add_stream(
                    StreamConfig(
                        name=self.cfg.stream_name,
                        subjects=list(self.cfg.stream_subjects),
                        retention=RetentionPolicy.LIMITS,
                        storage=StorageType.FILE,
                        max_msgs=1_000_000,
                        max_bytes=512 * 1024 * 1024,
                        max_age=7 * 24 * 3600,
                        duplicate_window=120,
                    )
                )
            except Exception:
                # Stream may already exist.
                pass
        except Exception as e:
            self._error = e
            raise

    def close(self) -> None:
        if self._nc and self._loop.is_running():
            fut = asyncio.run_coroutine_threadsafe(self._nc.close(), self._loop)
            try:
                fut.result(timeout=5)
            except Exception:
                pass
        if self._loop.is_running():
            self._loop.call_soon_threadsafe(self._loop.stop)

    def _ensure_connected(self, timeout: float = 10.0) -> None:
        self._ready.wait(timeout=15)
        if self._nc and self._nc.is_connected:
            return
        # Wait briefly for nats-py reconnect
        deadline = __import__("time").time() + timeout
        while __import__("time").time() < deadline:
            if self._nc and self._nc.is_connected:
                return
            __import__("time").sleep(0.1)
        raise ConnectionError("broker_unavailable: nats not connected")

    def publish_core(self, subject: str, payload: bytes) -> None:
        last: Exception | None = None
        for attempt in range(3):
            try:
                self._ensure_connected()
                fut = asyncio.run_coroutine_threadsafe(self._nc.publish(subject, payload), self._loop)
                fut.result(timeout=10)
                return
            except Exception as e:
                last = e
                __import__("time").sleep(0.05 * (attempt + 1))
        raise last  # type: ignore[misc]

    def publish_js(self, subject: str, payload: bytes, msg_id: str | None = None) -> dict[str, Any]:
        last: Exception | None = None
        for attempt in range(3):
            try:
                self._ensure_connected()

                async def _pub():
                    headers = {"Nats-Msg-Id": msg_id} if msg_id else None
                    ack = await self._js.publish(subject, payload, headers=headers)
                    return {"stream": ack.stream, "seq": ack.seq}

                fut = asyncio.run_coroutine_threadsafe(_pub(), self._loop)
                return fut.result(timeout=15)
            except Exception as e:
                last = e
                __import__("time").sleep(0.05 * (attempt + 1))
        raise last  # type: ignore[misc]

    def subscribe_core(self, subject: str, cb: Callable[[str, bytes], None]) -> Any:
        self._ready.wait(timeout=15)

        async def _handler(msg):
            cb(msg.subject, msg.data)

        async def _sub():
            return await self._nc.subscribe(subject, cb=_handler)

        fut = asyncio.run_coroutine_threadsafe(_sub(), self._loop)
        return fut.result(timeout=10)

    def health(self) -> dict[str, Any]:
        ok = bool(self._nc and self._nc.is_connected)
        return {
            "ok": ok,
            "url": self.cfg.url,
            "connected": ok,
            "stream": self.cfg.stream_name,
            "holds_user_private_keys": False,
        }

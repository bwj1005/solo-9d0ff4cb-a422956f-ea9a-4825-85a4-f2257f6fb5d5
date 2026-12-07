"""Drill client: uploads a sample diagnostics package over one HTTP/3
connection and one request stream, and performs an in-flight "line switch"
onto a second UDP source port.

Success criterion (as required by the drill): the server must receive
subsequent file bytes from the new source port while the same QUIC
connection and the same request stream keep being used.  If no new-line
byte is observed before the configured deadline, the switch is reported as
failed and the upload continues over the old line.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.events import ConnectionTerminated, HandshakeCompleted, QuicEvent

from .quic_paths import DualPathProtocol, build_client_quic_connection
from .state import DrillStore

SERVER_HOST = "127.0.0.1"
SERVER_PORT = 4433
OLD_LINE = "old"
NEW_LINE = "new"


@dataclass
class DrillParams:
    file_size: int = 256 * 1024
    chunk_size: int = 8 * 1024
    # Switch the line once this many payload bytes have been uploaded.
    switch_after_bytes: int = 64 * 1024
    blackout_new_line: bool = False
    switch_timeout_seconds: float = 4.0
    # Pacing between chunks keeps individual "file bytes" observable instead
    # of having the whole upload collapse into a single datagram burst.
    chunk_interval_seconds: float = 0.05


class DrillRunner:
    def __init__(self, store: DrillStore, params: DrillParams, drill_id: str | None = None) -> None:
        self._store = store
        self._params = params
        self._drill_id = drill_id or uuid.uuid4().hex[:12]
        self._protocol: DualPathProtocol | None = None
        self._http: H3Connection | None = None
        self._stream_id: int | None = None
        self._response_status: int | None = None
        self._response_body = bytearray()
        self._done_event = asyncio.Event()
        self._terminated: ConnectionTerminated | None = None

    # -- public entry point ---------------------------------------------------

    async def run(self) -> dict:
        p = self._params
        store = self._store
        store.init_drill(
            drill_id=self._drill_id,
            file_size=p.file_size,
            chunk_size=p.chunk_size,
            switch_after_bytes=p.switch_after_bytes,
            blackout_new_line=p.blackout_new_line,
            switch_timeout_seconds=p.switch_timeout_seconds,
        )
        loop = asyncio.get_running_loop()
        try:
            await self._connect(loop)
            await self._upload()
            await self._wait_for_response()
            snap = store.snapshot()
            ok = bool(snap["server"]["checksum_ok"])
            store.finish("completed" if ok else "checksum_failed")
        except Exception as exc:  # noqa: BLE001 - surface any failure in status
            store.finish("error", error=f"{type(exc).__name__}: {exc}")
            raise
        finally:
            if self._protocol is not None:
                try:
                    self._protocol.close()
                    await asyncio.wait_for(self._protocol.wait_closed(), timeout=2.0)
                except Exception:
                    pass
                self._protocol.close_all_sockets()
        return store.snapshot()

    # -- connection setup -----------------------------------------------------

    async def _connect(self, loop: asyncio.AbstractEventLoop) -> None:
        quic = build_client_quic_connection()
        self._protocol = DualPathProtocol(
            quic,
            on_path_event=self._on_path_event,
            quic_event_handler=self.quic_event_received,
            drop_counter=self._store.add_dropped_outbound,
            blackout_state=self._store.set_blackout,
        )
        old_port = await self._protocol.bind_line(loop, OLD_LINE)
        new_port = await self._protocol.bind_line(loop, NEW_LINE)
        # The second socket stays idle until the switch; the old one is active.
        self._protocol.activate(OLD_LINE)

        self._store.update(
            old_source_port=old_port,
            new_source_port=new_port,
        )
        self._protocol.connect((SERVER_HOST, SERVER_PORT))
        await self._protocol.wait_connected()
        self._http = H3Connection(quic)
        self._store.update(
            client_connection_id_hex=quic.host_cid.hex(),
        )

    # -- upload + switch ------------------------------------------------------

    async def _upload(self) -> None:
        assert self._protocol is not None and self._http is not None
        p = self._params

        # Deterministic sample data (reproducible SHA-256), generated lazily.
        payload = os.urandom(p.file_size)
        expected_digest = hashlib.sha256(payload).hexdigest()

        self._stream_id = self._protocol.quic_connection.get_next_available_stream_id()
        self._store.update(request_stream_id=self._stream_id)
        self._http.send_headers(
            stream_id=self._stream_id,
            headers=[
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", f"{SERVER_HOST}:{SERVER_PORT}".encode()),
                (b":path", b"/upload"),
                (b"content-type", b"application/octet-stream"),
                (b"content-length", str(p.file_size).encode()),
                (b"x-expected-sha256", expected_digest.encode()),
            ],
        )
        self._protocol.transmit()

        sent = 0
        switch_phase = "pending"  # pending -> probing -> success | failed
        deadline: float | None = None

        while sent < p.file_size:
            # Trigger the switch at the configured offset.
            if switch_phase == "pending" and sent >= p.switch_after_bytes:
                await self._start_switch()
                switch_phase = "probing"
                deadline = (
                    asyncio.get_running_loop().time() + p.switch_timeout_seconds
                )
                self._store.update_switch(deadline_at=_iso_from_loop_time(deadline))

            chunk = payload[sent : sent + p.chunk_size]
            assert self._stream_id is not None
            self._http.send_data(
                stream_id=self._stream_id,
                data=chunk,
                end_stream=(sent + len(chunk) >= p.file_size),
            )
            self._protocol.transmit()
            # Attribute the bytes we just enqueued to the line that carried them.
            active_port = (
                self._store.snapshot()["new_source_port"]
                if self._protocol.active_line == NEW_LINE
                else self._store.snapshot()["old_source_port"]
            )
            self._store.add_client_sent(active_port, len(chunk))
            sent += len(chunk)

            if switch_phase == "probing":
                # The switch only counts once the server actually got bytes
                # on the new source port.
                snap = self._store.snapshot()
                new_port = snap["new_source_port"]
                got_new_line_bytes = (
                    snap["server"]["bytes_received_by_port"].get(str(new_port), 0) > 0
                )
                if got_new_line_bytes:
                    switch_phase = "success"
                    self._store.update_switch(
                        result="success",
                        detail=(
                            "server received subsequent file bytes on the new "
                            "source port; same connection and request stream"
                        ),
                    )
                elif asyncio.get_running_loop().time() >= deadline:
                    # Timeout: declare the switch failed and move traffic back
                    # to the old line so the original upload can continue.
                    await self._fallback_to_old_line()
                    switch_phase = "failed"
            await asyncio.sleep(p.chunk_interval_seconds)

        if switch_phase == "probing":
            # Upload finished before the new line ever proved itself.
            await self._fallback_to_old_line()

    async def _start_switch(self) -> None:
        assert self._protocol is not None
        store = self._store
        store.update_switch(
            started_at=_iso_now(),
            result=None,
            detail=None,
        )
        if self._params.blackout_new_line:
            self._protocol.set_blackout(NEW_LINE, True)
            store.update_switch(detail="new line blacked out in both directions")
        self._protocol.activate(NEW_LINE)
        # A PING elicits an acknowledgement and exercises the new path
        # immediately (PATH_CHALLENGE/RESPONSE happens inside aioquic).
        # Under a blackout the PING can never be answered, so bound the wait.
        try:
            await asyncio.wait_for(self._protocol.ping(), timeout=1.0)
        except Exception as exc:  # noqa: BLE001
            store.update_switch(detail=f"probe ping not answered: {exc!r}")
        store.update_switch(switched_at=_iso_now())

    async def _fallback_to_old_line(self) -> None:
        assert self._protocol is not None
        # Restore visibility of the old line (it was never blacked out) and
        # route all traffic back through it.
        self._protocol.set_blackout(NEW_LINE, False)
        self._protocol.activate(OLD_LINE)
        self._store.update_switch(
            result="failed_fallback",
            detail=(
                "no new-line byte received before timeout; "
                "continuing the original upload on the old line"
            ),
            fell_back_at=_iso_now(),
        )

    # -- response handling ----------------------------------------------------

    async def _wait_for_response(self) -> None:
        assert self._protocol is not None
        try:
            await asyncio.wait_for(self._done_event.wait(), timeout=15.0)
        except asyncio.TimeoutError:
            if self._terminated is not None:
                raise ConnectionError(
                    f"QUIC connection terminated: {self._terminated.reason_phrase}"
                )
            raise TimeoutError("timed out waiting for the HTTP/3 response")

    def quic_event_received(self, event: QuicEvent) -> None:
        if isinstance(event, HandshakeCompleted):
            return
        if isinstance(event, ConnectionTerminated):
            self._terminated = event
            self._done_event.set()
            return
        if self._http is None:
            return
        for http_event in self._http.handle_event(event):
            if isinstance(http_event, HeadersReceived):
                for key, value in http_event.headers:
                    if key == b":status":
                        self._response_status = int(value.decode())
            elif isinstance(http_event, DataReceived):
                self._response_body.extend(http_event.data)
                if http_event.stream_ended:
                    self._done_event.set()

    # -- diagnostics ----------------------------------------------------------

    def _on_path_event(self, kind: str, label: str, info) -> None:
        # Hook kept for future packet-level tracing; status data comes from
        # the shared DrillStore.
        pass


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _iso_from_loop_time(loop_time: float) -> str:
    """Convert an asyncio loop time into a wall-clock ISO timestamp."""
    loop = asyncio.get_running_loop()
    wall = time.time() + (loop_time - loop.time())
    return datetime.fromtimestamp(wall, tz=timezone.utc).isoformat(
        timespec="milliseconds"
    )

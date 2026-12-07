"""HTTP/3 upload server built on aioquic.

Beyond a normal H3 request handler it records, for every received datagram,
the UDP source port ("line") it arrived on, so the control plane can prove
whether post-switch bytes really reached the server on the new line.
"""

from __future__ import annotations

import hashlib
import json
from typing import Optional

from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.events import HandshakeCompleted, QuicEvent

from .resumption import ResumptionStore
from .state import DrillStore

UPLOAD_PATH = "/upload"


class UploadH3Protocol(QuicConnectionProtocol):
    def __init__(
        self,
        *args,
        store: DrillStore,
        resumption: Optional[ResumptionStore] = None,
        **kwargs,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._store = store
        self._resumption = resumption
        self._http = H3Connection(self._quic)
        # Source port of the datagram currently being processed.
        self._current_src_port: Optional[int] = None
        # Per request-stream state.
        self._streams: dict[int, dict] = {}

    # -- datagram bookkeeping -------------------------------------------------

    def datagram_received(self, data, addr) -> None:
        self._current_src_port = addr[1]
        try:
            super().datagram_received(data, addr)
        finally:
            self._current_src_port = None

    # -- QUIC events ----------------------------------------------------------

    def quic_event_received(self, event: QuicEvent) -> None:
        if isinstance(event, HandshakeCompleted) and self._resumption is not None:
            # The control plane reports resumption from the actual handshake
            # outcome, on both ends.
            self._resumption.note_server_handshake(
                session_resumed=event.session_resumed,
                alpn_protocol=event.alpn_protocol,
                cipher_suite=int(event.cipher_suite),
                connection_id_hex=self._quic.host_cid.hex(),
            )
        for http_event in self._http.handle_event(event):
            if isinstance(http_event, HeadersReceived):
                self._handle_headers(http_event)
            elif isinstance(http_event, DataReceived):
                self._handle_data(http_event)

    # -- H3 request handling --------------------------------------------------

    def _handle_headers(self, event: HeadersReceived) -> None:
        headers = {k.decode(): v.decode() for k, v in event.headers}
        stream_id = event.stream_id
        expected = headers.get("x-expected-sha256")
        self._streams[stream_id] = {
            "hasher": hashlib.sha256(),
            "expected": expected,
            "payload_bytes": 0,
        }
        self._store.update_server(
            connection_id_hex=self._quic.host_cid.hex(),
            expected_sha256=expected,
        )
        self._store.update(request_stream_id=stream_id)

    def _handle_data(self, event: DataReceived) -> None:
        stream_id = event.stream_id
        ctx = self._streams.get(stream_id)
        if ctx is None:
            # Data without headers on a stream we do not know: ignore.
            return
        data = event.data
        if data:
            ctx["hasher"].update(data)
            ctx["payload_bytes"] += len(data)
            if self._current_src_port is not None:
                self._store.add_server_received(self._current_src_port, len(data))

        if event.stream_ended:
            digest = ctx["hasher"].hexdigest()
            ok = ctx["expected"] is not None and digest == ctx["expected"]
            self._store.update_server(
                upload_complete=True,
                actual_sha256=digest,
                checksum_ok=ok,
            )
            self._send_response(stream_id, ok, digest, ctx["payload_bytes"])

    def _send_response(
        self, stream_id: int, ok: bool, digest: str, payload_bytes: int
    ) -> None:
        status = b"200" if ok else b"400"
        body = json.dumps(
            {
                "received_bytes": payload_bytes,
                "sha256": digest,
                "checksum_ok": ok,
            }
        ).encode()
        self._http.send_headers(
            stream_id=stream_id,
            headers=[
                (b":status", status),
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
            ],
        )
        self._http.send_data(stream_id=stream_id, data=body, end_stream=True)
        self._store.update_server(response_status=int(status.decode()))
        self.transmit()

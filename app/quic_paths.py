"""Dual-line QUIC transport helpers.

The tablet keeps its original QUIC connection alive while switching the
underlying network "line".  In this drill each line is a real UDP socket with
its own ephemeral source port, both sending to the same server address.

`DualPathProtocol` drives one aioquic ``QuicConnection`` from two asyncio
datagram endpoints.  Outgoing datagrams are routed to whichever line is
currently active; either line can be put into a "blackout" state where its
traffic is silently dropped in both directions.
"""

from __future__ import annotations

import asyncio
import socket
from typing import Optional

from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import NetworkAddress, QuicConnection


class _LineProtocol(asyncio.DatagramProtocol):
    """Per-socket protocol that feeds datagrams into the shared connection."""

    def __init__(self, owner: "DualPathProtocol", label: str) -> None:
        self._owner = owner
        self._label = label
        self.transport: Optional[asyncio.DatagramTransport] = None
        self.local_port: Optional[int] = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]
        sock = transport.get_extra_info("socket")
        self.local_port = sock.getsockname()[1]

    def datagram_received(self, data: bytes, addr: NetworkAddress) -> None:
        self._owner._line_datagram(self._label, data, addr)

    def error_received(self, exc: Exception) -> None:  # pragma: no cover
        self._owner._line_error(self._label, exc)


class DualPathProtocol(QuicConnectionProtocol):
    """One QUIC connection reachable over two local UDP sockets."""

    def __init__(
        self,
        *args,
        on_path_event=None,
        quic_event_handler=None,
        drop_counter=None,
        blackout_state=None,
        **kwargs,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._lines: dict[str, _LineProtocol] = {}
        self._transports: dict[str, asyncio.DatagramTransport] = {}
        self._active_line: Optional[str] = None
        self._blackout: set[str] = set()
        self._on_path_event = on_path_event
        self._quic_event_handler = quic_event_handler
        # Optional callables for observability:
        #   drop_counter(port: int, n_bytes: int)
        #   blackout_state(on: bool)
        self._drop_counter = drop_counter
        self._blackout_state = blackout_state

    # -- socket plumbing ------------------------------------------------------

    async def bind_line(self, loop: asyncio.AbstractEventLoop, label: str) -> int:
        """Create a fresh UDP socket (ephemeral source port) for a line."""
        transport, protocol = await loop.create_datagram_endpoint(
            lambda: _LineProtocol(self, label),
            family=socket.AF_INET,
            local_addr=("127.0.0.1", 0),
        )
        self._lines[label] = protocol
        self._transports[label] = transport
        if self._active_line is None:
            self._active_line = label
            # Keep the base class attribute in sync for any internal use.
            self._transport = transport
        assert protocol.local_port is not None
        return protocol.local_port

    def port_of(self, label: str) -> int:
        return self._lines[label].local_port  # type: ignore[return-value]

    @property
    def active_line(self) -> Optional[str]:
        return self._active_line

    # -- line control ---------------------------------------------------------

    def activate(self, label: str) -> None:
        """Route all subsequent outgoing datagrams via ``label``."""
        self._active_line = label
        self._transport = self._transports[label]
        if self._blackout_state is not None:
            self._blackout_state(label in self._blackout)
        if self._on_path_event is not None:
            self._on_path_event("activate", label, self.port_of(label))

    def set_blackout(self, label: str, on: bool) -> None:
        if on:
            self._blackout.add(label)
        else:
            self._blackout.discard(label)
        if self._blackout_state is not None:
            self._blackout_state(on and label == self._active_line)
        if self._on_path_event is not None:
            self._on_path_event("blackout", label, on)

    def is_blacked_out(self, label: str) -> bool:
        return label in self._blackout

    # -- QuicConnectionProtocol overrides ------------------------------------

    def datagram_received(self, data, addr) -> None:  # noqa: D401 - base API
        # Called directly only by the base class; our sockets go through
        # ``_line_datagram`` instead.
        super().datagram_received(data, addr)

    def _line_datagram(self, label: str, data: bytes, addr: NetworkAddress) -> None:
        if label in self._blackout:
            # Simulate the new line being dead: inbound packets are dropped
            # before the QUIC layer ever sees them.
            if self._on_path_event is not None:
                self._on_path_event("drop_inbound", label, len(data))
            return
        self._quic.receive_datagram(data, addr, now=self._loop.time())
        self._process_events()
        self.transmit()

    def _line_error(self, label: str, exc: Exception) -> None:  # pragma: no cover
        if self._on_path_event is not None:
            self._on_path_event("error", label, repr(exc))

    def transmit(self) -> None:
        """Send pending datagrams via the currently active line only."""
        self._transmit_task = None
        if self._active_line is None:
            return
        transport = self._transports[self._active_line]
        blacked_out = self._active_line in self._blackout
        for data, addr in self._quic.datagrams_to_send(now=self._loop.time()):
            if blacked_out:
                if self._on_path_event is not None:
                    self._on_path_event("drop_outbound", self._active_line, len(data))
                if self._drop_counter is not None:
                    port = self._lines[self._active_line].local_port
                    self._drop_counter(port, len(data))
                continue
            transport.sendto(data, addr)

        timer_at = self._quic.get_timer()
        if self._timer is not None and self._timer_at != timer_at:
            self._timer.cancel()
            self._timer = None
        if self._timer is None and timer_at is not None:
            self._timer = self._loop.call_at(timer_at, self._handle_timer)
        self._timer_at = timer_at

    def close_all_sockets(self) -> None:
        for transport in self._transports.values():
            transport.close()
        self._transports.clear()

    def quic_event_received(self, event) -> None:
        if self._quic_event_handler is not None:
            self._quic_event_handler(event)


def build_client_quic_connection() -> QuicConnection:
    configuration = QuicConfiguration(
        is_client=True,
        alpn_protocols=["h3"],
        max_datagram_frame_size=65536,
    )
    # Local drill with a self-signed certificate.
    configuration.verify_mode = False
    return QuicConnection(configuration=configuration)

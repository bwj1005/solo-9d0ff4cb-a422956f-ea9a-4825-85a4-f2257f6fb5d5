"""QUIC session resumption drill (RFC 9001 section 4.6).

The inspection tablet opens a new connection for every diagnostics upload, so
this module adds a ticket-based session-resumption drill on top of the
existing HTTP/3 upload server:

* ``POST /resumption/handshake`` performs a real full handshake.  The server
  issues a TLS session ticket; the client (tablet) receives it and both ends
  persist everything they need to survive a service restart before the API
  returns a receipt to the operator.
* ``POST /resumption/upload`` takes a receipt id, loads the persisted client
  ticket and runs a real HTTP/3 sample upload.  If the ticket is still valid
  (counted from issuance, wall clock, expiry keeps running while the service
  is stopped) the session is resumed; an expired or unknown ticket falls back
  to a full handshake.  Both paths finish the upload and verify SHA-256, and
  the response reports what the handshake actually did.

How it maps to aioquic 1.9.3:

* server: ``serve(..., session_ticket_handler=..., session_ticket_fetcher=...)``
  — the handler is called when a ticket is issued (we persist it), the fetcher
  is called when a client presents a ticket label (we return the stored
  ticket or ``None``).  The TLS layer itself enforces ``ticket.is_valid``
  against the wall clock, so an expired ticket is rejected and the handshake
  falls back to a full one.
* client: ``QuicConfiguration.session_ticket`` is offered only while
  ``ticket.is_valid`` holds; ``HandshakeCompleted.session_resumed`` reports
  the actual outcome.
* aioquic puts a fixed 24 h ``ticket_lifetime`` on the wire; the operator's
  retention setting is enforced by clamping ``not_valid_after`` to
  ``issued_at + ttl`` when the ticket is persisted on both ends.
* 0-RTT is deliberately not used: tickets are stored with
  ``max_early_data_size=None`` so only 1-RTT resumption is exercised.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from aioquic import tls
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import ConnectionTerminated, HandshakeCompleted, QuicEvent

from .drill import SERVER_HOST, SERVER_PORT
from .quic_paths import DualPathProtocol

# SNI the tablet uses for resumption sessions; matches the drill certificate.
RESUMPTION_SERVER_NAME = "h3-drill.local"
# aioquic 1.9.3 hardcodes ticket_lifetime=86400 on the wire.
WIRE_TICKET_LIFETIME = 86400

STATE_DIR = Path(os.environ.get("H3_DRILL_STATE_DIR", "data")).resolve()
SERVER_TICKETS_FILE = "server_tickets.json"
CLIENT_TICKETS_FILE = "client_tickets.json"
RECEIPTS_FILE = "receipts.json"


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds")


def _parse_iso(text: str) -> datetime:
    return datetime.fromisoformat(text).astimezone(timezone.utc)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def ticket_id_of(label: bytes) -> str:
    """Stable fingerprint of a ticket label (never logs the label itself)."""
    return hashlib.sha256(label).hexdigest()[:16]


def ticket_to_record(ticket: tls.SessionTicket, ttl_seconds: int) -> dict[str, Any]:
    """Serialize a session ticket, clamping its lifetime to the operator TTL.

    The wire ``ticket_lifetime`` is 24 h; the retention the duty operator
    configures is applied here by clamping ``not_valid_after``.  Validity is
    counted from issuance (``not_valid_before``) on the wall clock, so a
    ticket keeps expiring while the service is stopped.
    """
    issued = ticket.not_valid_before
    expires = min(
        ticket.not_valid_after,
        issued + timedelta(seconds=min(ttl_seconds, WIRE_TICKET_LIFETIME)),
    )
    return {
        "ticket_id": ticket_id_of(ticket.ticket),
        "ticket_label": ticket.ticket.hex(),
        "age_add": ticket.age_add,
        "cipher_suite": int(ticket.cipher_suite),
        "issued_at": _iso(issued),
        "not_valid_before": _iso(ticket.not_valid_before),
        "not_valid_after": _iso(expires),
        "wire_not_valid_after": _iso(ticket.not_valid_after),
        "ttl_seconds": ttl_seconds,
        "resumption_secret": ticket.resumption_secret.hex(),
        "server_name": ticket.server_name,
    }


def record_to_ticket(record: dict[str, Any]) -> tls.SessionTicket:
    """Rebuild an aioquic session ticket from a persisted record."""
    return tls.SessionTicket(
        age_add=int(record["age_add"]),
        cipher_suite=tls.CipherSuite(int(record["cipher_suite"])),
        not_valid_after=_parse_iso(record["not_valid_after"]),
        not_valid_before=_parse_iso(record["not_valid_before"]),
        resumption_secret=bytes.fromhex(record["resumption_secret"]),
        server_name=record["server_name"],
        ticket=bytes.fromhex(record["ticket_label"]),
        # 1-RTT resumption only: no 0-RTT state is restored.
        max_early_data_size=None,
        other_extensions=[],
    )


def public_record(record: dict[str, Any]) -> dict[str, Any]:
    """Redacted view of a ticket record: no label, no resumption secret."""
    expires = _parse_iso(record["not_valid_after"])
    remaining = (expires - _now()).total_seconds()
    return {
        "ticket_id": record["ticket_id"],
        "issued_at": record["issued_at"],
        "not_valid_after": record["not_valid_after"],
        "ttl_seconds": record["ttl_seconds"],
        "cipher_suite": record["cipher_suite"],
        "server_name": record["server_name"],
        "expired": remaining <= 0,
        "remaining_seconds": round(max(remaining, 0.0), 3),
    }


class UnknownReceiptError(KeyError):
    pass


class ResumptionStore:
    """Persistent ticket registries (server + tablet) and receipts.

    Everything restart-critical lives in JSON files under ``state_dir`` so
    that a service restart (process or container) keeps recognizing tickets
    that are still valid.  Writes are atomic (tmp file + os.replace + fsync).
    """

    def __init__(self, state_dir: Path = STATE_DIR) -> None:
        self.state_dir = state_dir
        self._server_tickets: dict[str, dict] = {}
        self._client_tickets: dict[str, dict] = {}
        self._receipts: dict[str, dict] = {}
        # TTL of the handshake currently being driven by the control plane;
        # the server-side ticket handler clamps issued tickets with it.
        self.pending_ttl_seconds: Optional[int] = None
        # Runtime observability (not restart-critical, kept in memory only).
        self.last_server_handshake: Optional[dict] = None
        self.last_ticket_lookup: Optional[dict] = None
        self.recent_ticket_lookups: list[dict] = []
        self.last_handshake: Optional[dict] = None
        self.last_upload: Optional[dict] = None

    # -- persistence ----------------------------------------------------------

    def _path(self, name: str) -> Path:
        return self.state_dir / name

    def _load_file(self, name: str) -> dict:
        try:
            return json.loads(self._path(name).read_text())
        except FileNotFoundError:
            return {}
        except Exception:
            # A corrupt state file must not take the service down; start
            # empty for that registry (affected tickets simply full-handshake).
            return {}

    def load(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self._server_tickets = self._load_file(SERVER_TICKETS_FILE)
        self._client_tickets = self._load_file(CLIENT_TICKETS_FILE)
        self._receipts = self._load_file(RECEIPTS_FILE)

    def _atomic_write(self, name: str, data: dict) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        tmp = self._path(f".{name}.tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self._path(name))
        # fsync the directory so the rename itself is durable.
        dir_fd = os.open(self.state_dir, os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    def _persist_server_tickets(self) -> None:
        self._atomic_write(SERVER_TICKETS_FILE, self._server_tickets)

    def _persist_client_tickets(self) -> None:
        self._atomic_write(CLIENT_TICKETS_FILE, self._client_tickets)

    def _persist_receipts(self) -> None:
        self._atomic_write(RECEIPTS_FILE, self._receipts)

    def verify_persisted(self, ticket_id: str) -> dict[str, bool]:
        """Re-read both ticket files from disk and confirm the ticket is there.

        This is the "both ends saved their restart data" proof the control
        plane waits for before returning a receipt.
        """
        server_disk = self._load_file(SERVER_TICKETS_FILE)
        client_disk = self._load_file(CLIENT_TICKETS_FILE)
        return {
            "server_persisted": ticket_id in server_disk,
            "client_persisted": ticket_id in client_disk,
        }

    # -- aioquic server callbacks ----------------------------------------------

    def session_ticket_handler(self, ticket: tls.SessionTicket) -> None:
        """Server side: a new ticket was issued — persist it for restart."""
        ttl = self.pending_ttl_seconds
        record = ticket_to_record(
            ticket, ttl if ttl is not None else WIRE_TICKET_LIFETIME
        )
        self._server_tickets[record["ticket_id"]] = record
        self._persist_server_tickets()

    def session_ticket_fetcher(self, label: bytes) -> Optional[tls.SessionTicket]:
        """Server side: a client presented a ticket label — look it up.

        The stored ticket is returned as-is; aioquic's TLS layer itself
        checks ``is_valid`` (wall clock) and the cipher suite, and falls back
        to a full handshake when the ticket is expired or unknown.
        """
        ticket_id = ticket_id_of(label)
        record = self._server_tickets.get(ticket_id)
        ticket = record_to_ticket(record) if record is not None else None
        if ticket is None:
            outcome = "unknown"
        elif ticket.is_valid:
            outcome = "found_valid"
        else:
            outcome = "found_expired"
        lookup = {
            "at": _iso(_now()),
            "ticket_id": ticket_id,
            "outcome": outcome,
        }
        self.last_ticket_lookup = lookup
        self.recent_ticket_lookups.append(lookup)
        del self.recent_ticket_lookups[:-10]
        return ticket

    # -- observability hooks ----------------------------------------------------

    def note_server_handshake(self, **fields: Any) -> None:
        self.last_server_handshake = {"at": _iso(_now()), **fields}

    # -- receipts / registries ---------------------------------------------------

    def save_client_ticket(self, record: dict) -> None:
        self._client_tickets[record["ticket_id"]] = record
        self._persist_client_tickets()

    def save_receipt(self, receipt: dict) -> None:
        self._receipts[receipt["receipt_id"]] = receipt
        self._persist_receipts()

    def get_receipt(self, receipt_id: str) -> dict:
        receipt = self._receipts.get(receipt_id)
        if receipt is None:
            raise UnknownReceiptError(receipt_id)
        return receipt

    def client_ticket_record(self, ticket_id: str) -> Optional[dict]:
        return self._client_tickets.get(ticket_id)

    def reset(self) -> dict[str, int]:
        counts = {
            "server_tickets": len(self._server_tickets),
            "client_tickets": len(self._client_tickets),
            "receipts": len(self._receipts),
        }
        self._server_tickets.clear()
        self._client_tickets.clear()
        self._receipts.clear()
        for name in (SERVER_TICKETS_FILE, CLIENT_TICKETS_FILE, RECEIPTS_FILE):
            try:
                self._path(name).unlink()
            except FileNotFoundError:
                pass
        self.last_server_handshake = None
        self.last_ticket_lookup = None
        self.recent_ticket_lookups.clear()
        self.last_handshake = None
        self.last_upload = None
        return counts

    def status(self) -> dict[str, Any]:
        now = _now()
        receipts = []
        for receipt in self._receipts.values():
            expires = _parse_iso(receipt["expires_at"])
            remaining = (expires - now).total_seconds()
            receipts.append(
                {
                    **receipt,
                    "expired": remaining <= 0,
                    "remaining_seconds": round(max(remaining, 0.0), 3),
                }
            )
        return {
            "state_dir": str(self.state_dir),
            "server_time": _iso(now),
            "files": {
                name: self._path(name).exists()
                for name in (SERVER_TICKETS_FILE, CLIENT_TICKETS_FILE, RECEIPTS_FILE)
            },
            "receipts": receipts,
            "server_tickets": [
                public_record(r) for r in self._server_tickets.values()
            ],
            "client_tickets": [
                public_record(r) for r in self._client_tickets.values()
            ],
            "last_handshake": self.last_handshake,
            "last_upload": self.last_upload,
            "last_server_handshake": self.last_server_handshake,
            "last_ticket_lookup": self.last_ticket_lookup,
            "recent_ticket_lookups": list(self.recent_ticket_lookups),
        }


# The process-wide store, wired into the aioquic server and the control plane.
resumption_store = ResumptionStore()


class ResumptionClient:
    """Minimal HTTP/3 client used by the resumption drill endpoints.

    One QUIC connection over one UDP socket (no line switching here — that is
    what the other drill is for).  Captures the real handshake outcome and,
    on the ticket-issuing handshake, the session ticket itself.
    """

    def __init__(self, session_ticket: Optional[tls.SessionTicket] = None) -> None:
        self._session_ticket = session_ticket
        self._protocol: Optional[DualPathProtocol] = None
        self._http: Optional[H3Connection] = None
        self._ticket_event = asyncio.Event()
        self._received_ticket: Optional[tls.SessionTicket] = None
        self._done_event = asyncio.Event()
        self._terminated: Optional[ConnectionTerminated] = None
        self._response_status: Optional[int] = None
        self._response_body = bytearray()
        self.handshake_info: Optional[dict] = None
        self.source_port: Optional[int] = None

    async def connect(self) -> None:
        configuration = QuicConfiguration(
            is_client=True,
            alpn_protocols=["h3"],
            max_datagram_frame_size=65536,
            server_name=RESUMPTION_SERVER_NAME,
        )
        # Local drill with a self-signed certificate.
        configuration.verify_mode = False
        if self._session_ticket is not None:
            configuration.session_ticket = self._session_ticket
        quic = QuicConnection(
            configuration=configuration,
            session_ticket_handler=self._on_ticket,
        )
        self._quic = quic
        self._protocol = DualPathProtocol(
            quic, quic_event_handler=self._on_quic_event
        )
        loop = asyncio.get_running_loop()
        self.source_port = await self._protocol.bind_line(loop, "line")
        self._protocol.activate("line")
        self._protocol.connect((SERVER_HOST, SERVER_PORT))
        await asyncio.wait_for(self._protocol.wait_connected(), timeout=10.0)
        self._http = H3Connection(quic)

    @property
    def ticket_offered(self) -> bool:
        """Whether the client actually offered its ticket (aioquic decides)."""
        return self._quic.tls.session_ticket is not None

    async def wait_ticket(self, timeout: float = 5.0) -> tls.SessionTicket:
        await asyncio.wait_for(self._ticket_event.wait(), timeout=timeout)
        assert self._received_ticket is not None
        return self._received_ticket

    async def upload(
        self,
        file_size: int,
        chunk_size: int,
        chunk_interval_seconds: float = 0.01,
    ) -> dict[str, Any]:
        assert self._protocol is not None and self._http is not None
        payload = os.urandom(file_size)
        expected_digest = hashlib.sha256(payload).hexdigest()

        stream_id = self._protocol.quic_connection.get_next_available_stream_id()
        self._http.send_headers(
            stream_id=stream_id,
            headers=[
                (b":method", b"POST"),
                (b":scheme", b"https"),
                (b":authority", f"{SERVER_HOST}:{SERVER_PORT}".encode()),
                (b":path", b"/upload"),
                (b"content-type", b"application/octet-stream"),
                (b"content-length", str(file_size).encode()),
                (b"x-expected-sha256", expected_digest.encode()),
            ],
        )
        self._protocol.transmit()

        sent = 0
        while sent < file_size:
            chunk = payload[sent : sent + chunk_size]
            self._http.send_data(
                stream_id=stream_id,
                data=chunk,
                end_stream=(sent + len(chunk) >= file_size),
            )
            self._protocol.transmit()
            sent += len(chunk)
            await asyncio.sleep(chunk_interval_seconds)

        try:
            await asyncio.wait_for(self._done_event.wait(), timeout=15.0)
        except asyncio.TimeoutError:
            if self._terminated is not None:
                raise ConnectionError(
                    f"QUIC connection terminated: {self._terminated.reason_phrase}"
                )
            raise TimeoutError("timed out waiting for the HTTP/3 response")

        body = bytes(self._response_body)
        try:
            body_json = json.loads(body)
        except ValueError:
            body_json = None
        return {
            "file_size": file_size,
            "request_stream_id": stream_id,
            "expected_sha256": expected_digest,
            "response_status": self._response_status,
            "response_body": body_json,
            "actual_sha256": (body_json or {}).get("sha256"),
            "checksum_ok": bool((body_json or {}).get("checksum_ok")),
        }

    async def close(self) -> None:
        if self._protocol is None:
            return
        try:
            self._protocol.close()
            await asyncio.wait_for(self._protocol.wait_closed(), timeout=2.0)
        except Exception:
            pass
        self._protocol.close_all_sockets()

    # -- event callbacks ---------------------------------------------------------

    def _on_ticket(self, ticket: tls.SessionTicket) -> None:
        self._received_ticket = ticket
        self._ticket_event.set()

    def _on_quic_event(self, event: QuicEvent) -> None:
        if isinstance(event, HandshakeCompleted):
            self.handshake_info = {
                "session_resumed": event.session_resumed,
                "alpn_protocol": event.alpn_protocol,
                "cipher_suite": int(event.cipher_suite),
                "early_data_accepted": event.early_data_accepted,
                # On a resumed handshake the server sends no certificate.
                "server_certificate_presented": len(event.peer_certificates) > 0,
                "at": _iso(_now()),
            }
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


async def perform_handshake(
    store: ResumptionStore, ttl_seconds: int
) -> dict[str, Any]:
    """Run a real full handshake and persist the issued ticket on both ends.

    Returns the operator receipt only after the client holds the ticket and
    both registries are verifiably written to disk.
    """
    client = ResumptionClient(session_ticket=None)
    store.pending_ttl_seconds = ttl_seconds
    try:
        await client.connect()
        ticket = await client.wait_ticket(timeout=5.0)
    except Exception:
        await client.close()
        raise
    finally:
        store.pending_ttl_seconds = None

    # Tablet side: persist the ticket it just received.
    record = ticket_to_record(ticket, ttl_seconds)
    store.save_client_ticket(record)

    # The server persisted its copy inside its own ticket handler before the
    # ticket ever reached the client; prove both files are on disk now.
    persisted = store.verify_persisted(record["ticket_id"])

    receipt_id = uuid.uuid4().hex[:12]
    receipt = {
        "receipt_id": receipt_id,
        "ticket_id": record["ticket_id"],
        "issued_at": record["issued_at"],
        "expires_at": record["not_valid_after"],
        "ticket_ttl_seconds": ttl_seconds,
        "persistence": {
            **persisted,
            "state_dir": str(store.state_dir),
            "server_ticket_file": SERVER_TICKETS_FILE,
            "client_ticket_file": CLIENT_TICKETS_FILE,
        },
        "handshake": {
            **(client.handshake_info or {}),
            "client_source_port": client.source_port,
        },
        "usage": (
            "重启服务后调用 POST /resumption/upload ，body 为 "
            f'{{"receipt_id": "{receipt_id}"}}'
        ),
    }
    store.save_receipt(receipt)
    store.last_handshake = receipt
    await client.close()
    return receipt


async def perform_upload(
    store: ResumptionStore,
    receipt_id: str,
    file_size: int,
    chunk_size: int,
) -> dict[str, Any]:
    """Run a real HTTP/3 sample upload against a previously issued receipt.

    The stored ticket is offered if (and only if) it is still valid; the
    response reports what the handshake actually did.
    """
    receipt = store.get_receipt(receipt_id)  # raises UnknownReceiptError
    record = store.client_ticket_record(receipt["ticket_id"])
    ticket = record_to_ticket(record) if record is not None else None

    client_view_valid = bool(ticket is not None and ticket.is_valid)
    remaining = (
        (_parse_iso(record["not_valid_after"]) - _now()).total_seconds()
        if record is not None
        else None
    )

    client = ResumptionClient(session_ticket=ticket)
    # Clear the lookup slot so the result only reflects THIS connection:
    # an expired ticket is dropped client-side and never reaches the fetcher.
    store.last_ticket_lookup = None
    try:
        await client.connect()
        upload = await client.upload(file_size=file_size, chunk_size=chunk_size)
    finally:
        await client.close()

    hs = client.handshake_info or {}
    server_hs = store.last_server_handshake or {}
    client_resumed = bool(hs.get("session_resumed"))
    server_resumed = bool(server_hs.get("session_resumed"))
    resumed = client_resumed and server_resumed

    result = {
        "receipt_id": receipt_id,
        "verdict": "resumed" if resumed else "full_handshake",
        "session_resumed": resumed,
        "ticket": {
            "receipt_found": True,
            "client_ticket_found": record is not None,
            "client_view_valid_at_connect": client_view_valid,
            "remaining_seconds_at_connect": (
                round(remaining, 3) if remaining is not None else None
            ),
            "offered_by_client": client.ticket_offered,
            "expires_at": receipt["expires_at"],
        },
        "handshake": {
            **hs,
            "client_source_port": client.source_port,
            "server_view": server_hs or None,
            "server_ticket_lookup": store.last_ticket_lookup,
        },
        "upload": upload,
        "receipt": receipt,
        "completed_at": _iso(_now()),
    }
    store.last_upload = result
    return result

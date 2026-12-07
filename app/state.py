"""In-memory drill state shared by the HTTP/3 server, the drill client and
the FastAPI control plane.

Everything runs in a single process / a single asyncio event loop, so plain
attribute updates are sufficient for synchronization.
"""

from __future__ import annotations

import copy
import threading
from datetime import datetime, timezone
from typing import Any, Optional


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class DrillStore:
    """Holds the state of the most recent (or running) migration drill."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self._state: dict[str, Any] = {
                "drill_id": None,
                "phase": "idle",
                "started_at": None,
                "finished_at": None,
                # request parameters
                "file_size": 0,
                "chunk_size": 0,
                "switch_after_bytes": 0,
                "blackout_new_line": False,
                "switch_timeout_seconds": 0.0,
                # client side
                "client_connection_id_hex": None,
                "old_source_port": None,
                "new_source_port": None,
                "request_stream_id": None,
                "client_bytes_sent": 0,
                "client_sent_by_port": {},
                "blackout_active": False,
                "dropped_outbound_by_port": {},
                "switch": {
                    "started_at": None,
                    "deadline_at": None,
                    "result": None,  # "success" | "failed_fallback"
                    "detail": None,
                    "switched_at": None,
                    "fell_back_at": None,
                },
                # server side
                "server": {
                    "connection_id_hex": None,
                    "bytes_received_total": 0,
                    "bytes_received_by_port": {},
                    "first_new_line_byte_at": None,
                    "upload_complete": False,
                    "expected_sha256": None,
                    "actual_sha256": None,
                    "checksum_ok": None,
                    "response_status": None,
                },
                "error": None,
            }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._state)

    # -- convenience mutators -------------------------------------------------

    def init_drill(
        self,
        drill_id: str,
        file_size: int,
        chunk_size: int,
        switch_after_bytes: int,
        blackout_new_line: bool,
        switch_timeout_seconds: float,
    ) -> None:
        self.reset()
        with self._lock:
            s = self._state
            s["drill_id"] = drill_id
            s["phase"] = "running"
            s["started_at"] = _now_iso()
            s["file_size"] = file_size
            s["chunk_size"] = chunk_size
            s["switch_after_bytes"] = switch_after_bytes
            s["blackout_new_line"] = blackout_new_line
            s["switch_timeout_seconds"] = switch_timeout_seconds
            s["switch"]["deadline_at"] = None

    def update(self, **kwargs: Any) -> None:
        with self._lock:
            for key, value in kwargs.items():
                self._state[key] = value

    def update_switch(self, **kwargs: Any) -> None:
        with self._lock:
            self._state["switch"].update(kwargs)

    def update_server(self, **kwargs: Any) -> None:
        with self._lock:
            self._state["server"].update(kwargs)

    def add_client_sent(self, port: int, n: int) -> None:
        with self._lock:
            s = self._state
            s["client_bytes_sent"] += n
            by_port = s["client_sent_by_port"]
            by_port[str(port)] = by_port.get(str(port), 0) + n

    def add_dropped_outbound(self, port: int, n: int) -> None:
        with self._lock:
            s = self._state
            by_port = s["dropped_outbound_by_port"]
            by_port[str(port)] = by_port.get(str(port), 0) + n

    def set_blackout(self, on: bool) -> None:
        with self._lock:
            self._state["blackout_active"] = on

    def add_server_received(self, port: int, n: int) -> None:
        with self._lock:
            srv = self._state["server"]
            srv["bytes_received_total"] += n
            by_port = srv["bytes_received_by_port"]
            by_port[str(port)] = by_port.get(str(port), 0) + n
            if (
                port == self._state["new_source_port"]
                and srv["first_new_line_byte_at"] is None
            ):
                srv["first_new_line_byte_at"] = _now_iso()

    def finish(self, phase: str, error: Optional[str] = None) -> None:
        with self._lock:
            self._state["phase"] = phase
            self._state["finished_at"] = _now_iso()
            if error is not None:
                self._state["error"] = error


# A single process-wide store.
store = DrillStore()

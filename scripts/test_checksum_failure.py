"""Exercise the server's checksum-failure branch.

Runs a drill with a tampered ``x-expected-sha256`` header; the server must
answer HTTP 400 and record ``checksum_ok=false`` while still receiving the
whole upload intact.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aioquic.h3.connection import H3Connection

from app.drill import DrillParams, DrillRunner
from app.state import DrillStore


async def main() -> None:
    store = DrillStore()
    params = DrillParams(
        file_size=16384,
        chunk_size=4096,
        switch_after_bytes=8192,
        blackout_new_line=False,
        switch_timeout_seconds=2.0,
        chunk_interval_seconds=0.02,
    )
    runner = DrillRunner(store, params, drill_id="badhash0001")
    await runner._connect(asyncio.get_running_loop())

    orig_send_headers = H3Connection.send_headers

    def tampered(self, stream_id, headers, end_stream=False):
        headers = [
            (k, b"deadbeef" * 8) if k == b"x-expected-sha256" else (k, v)
            for k, v in headers
        ]
        return orig_send_headers(self, stream_id, headers, end_stream)

    H3Connection.send_headers = tampered
    try:
        await runner._upload()
        await runner._wait_for_response()
    finally:
        H3Connection.send_headers = orig_send_headers
        if runner._protocol is not None:
            runner._protocol.close_all_sockets()

    # The drill runs against the server process; judge by the actual HTTP/3
    # response the client received.
    print("response status :", runner._response_status)
    print("response body   :", bytes(runner._response_body).decode())
    assert runner._response_status == 400
    assert b'"checksum_ok": false' in bytes(runner._response_body)
    print("checksum-failure branch OK")


if __name__ == "__main__":
    asyncio.run(main())

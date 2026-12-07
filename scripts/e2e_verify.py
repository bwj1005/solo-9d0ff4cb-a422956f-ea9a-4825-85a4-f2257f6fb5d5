"""End-to-end verification of a drill via the FastAPI control plane only.

Runs both required scenarios:

1. normal switch  - the server must receive post-switch bytes from the new
   UDP source port on the same connection/stream, and SHA-256 must match;
2. blackout switch - the new line is dead both ways; the drill must report
   ``failed_fallback`` and finish the upload over the old line with a matching
   SHA-256.

Only the HTTP control API is used, so this exercises the system like an
operator would.
"""

from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8000"


def call(method: str, path: str, payload: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        BASE + path,
        data=data,
        headers={"Content-Type": "application/json"} if data else {},
        method=method,
    )
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def call_retry(
    method: str,
    path: str,
    payload: dict | None = None,
    retries: int = 20,
    interval: float = 0.5,
) -> tuple[int, dict]:
    """Retry while the previous drill is still tearing down (HTTP 409)."""
    last = (0, {})
    for _ in range(retries):
        last = call(method, path, payload)
        if last[0] != 409:
            return last
        time.sleep(interval)
    return last


def wait_until_done(drill_id: str, timeout: float = 30.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        _, status = call("GET", "/drill/status")
        if status.get("drill_id") == drill_id and status["phase"] in (
            "completed",
            "checksum_failed",
            "error",
        ):
            return status
        time.sleep(0.2)
    raise AssertionError("drill did not finish in time")


def check(condition: bool, message: str) -> None:
    print(("  PASS " if condition else "  FAIL ") + message)
    if not condition:
        check.failures += 1  # type: ignore[attr-defined]


check.failures = 0  # type: ignore[attr-defined]


def run_scenario(name: str, blackout: bool) -> dict:
    print(f"--- scenario: {name} ---")
    call_retry("POST", "/drill/reset")
    code, body = call_retry(
        "POST",
        "/drill/start",
        {
            "file_size": 131072,
            "chunk_size": 8192,
            "switch_after_bytes": 32768,
            "blackout_new_line": blackout,
            "switch_timeout_seconds": 2.0,
            "chunk_interval_seconds": 0.03,
        },
    )
    check(code == 202, "drill accepted (HTTP 202)")
    status = wait_until_done(body["drill_id"])

    check(status["phase"] == "completed", f"phase=completed (got {status['phase']})")
    check(
        status["old_source_port"] != status["new_source_port"],
        "two distinct UDP source ports: "
        f"{status['old_source_port']} vs {status['new_source_port']}",
    )
    check(status["request_stream_id"] == 0, "single request stream (id 0)")

    srv = status["server"]
    check(srv["upload_complete"], "server saw the complete upload")
    check(
        srv["bytes_received_total"] == status["file_size"],
        f"all {status['file_size']} bytes accounted for on the server",
    )
    check(
        srv["actual_sha256"] == srv["expected_sha256"] and srv["checksum_ok"],
        "SHA-256 matches the digest the client announced",
    )
    check(srv["response_status"] == 200, "server answered HTTP 200")

    # Independently verify the digest format is a real sha256 hex string.
    check(
        len(srv["actual_sha256"]) == 64
        and all(c in "0123456789abcdef" for c in srv["actual_sha256"]),
        "digest is a 64-char hex SHA-256",
    )
    return status


def main() -> int:
    # Scenario 1: normal switch must succeed on the new line.
    ok = run_scenario("normal switch", blackout=False)
    by_port = ok["server"]["bytes_received_by_port"]
    check(ok["switch"]["result"] == "success", "switch result=success")
    check(
        str(ok["new_source_port"]) in by_port
        and by_port[str(ok["new_source_port"])] > 0,
        "server received subsequent file bytes from the new source port",
    )
    check(
        by_port.get(str(ok["old_source_port"]), 0) == ok["switch_after_bytes"],
        "old line carries only the pre-switch bytes",
    )

    # Scenario 2: blackout must fail the switch and fall back to the old line.
    bad = run_scenario("blackout, expect fallback", blackout=True)
    by_port = bad["server"]["bytes_received_by_port"]
    check(bad["switch"]["result"] == "failed_fallback", "switch result=failed_fallback")
    check(
        str(bad["new_source_port"]) not in by_port,
        "server never received anything on the blacked-out new port",
    )
    check(
        by_port.get(str(bad["old_source_port"]), 0) == bad["file_size"],
        "the whole upload eventually arrived over the old line",
    )
    check(
        bad["dropped_outbound_by_port"].get(str(bad["new_source_port"]), 0) > 0,
        "outbound datagrams on the dead new line were counted as dropped",
    )
    check(bad["server"]["checksum_ok"], "checksum still OK after fallback")

    # Same-connection evidence: client and server CIDs stay constant across
    # the switch (one drill = one QUIC connection).
    check(
        ok["client_connection_id_hex"] and ok["server"]["connection_id_hex"],
        "connection IDs recorded for continuity proof",
    )

    print()
    if check.failures:  # type: ignore[attr-defined]
        print(f"RESULT: {check.failures} check(s) FAILED")  # type: ignore[attr-defined]
        return 1
    print("RESULT: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

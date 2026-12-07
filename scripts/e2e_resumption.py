"""Staged end-to-end verification of QUIC session resumption.

Only the FastAPI control plane is used, exactly like an operator at /docs.
The service must be restarted between stages, e.g.::

    docker compose restart h3-drill        # or: kill and re-run uvicorn

Typical full run (receipt files pass state between stages):

    # stage 1: issue a ticket that outlives the restart
    python -I scripts/e2e_resumption.py handshake --ttl 300 --save /tmp/r1.json
    # stage 2: restart the service, then resume with the original receipt
    python -I scripts/e2e_resumption.py upload --receipt-file /tmp/r1.json --expect resumed
    # stage 3: issue a short-lived ticket
    python -I scripts/e2e_resumption.py handshake --ttl 8 --save /tmp/r2.json
    # stage 4: stop the service, wait > 8 s (expiry runs while down), start it
    python -I scripts/e2e_resumption.py upload --receipt-file /tmp/r2.json --expect full

`smoke` runs stages 1+2 back to back without a restart (registry still
validates the in-process path).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime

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


def check(condition: bool, message: str) -> None:
    print(("  PASS " if condition else "  FAIL ") + message)
    if not condition:
        check.failures += 1  # type: ignore[attr-defined]


check.failures = 0  # type: ignore[attr-defined]


def wait_for_service(timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            code, _ = call("GET", "/")
            if code == 200:
                return
        except Exception:
            pass
        time.sleep(0.3)
    raise AssertionError("control plane did not come up in time")


def stage_handshake(ttl: int, save: str | None) -> None:
    print(f"--- stage: handshake (ttl={ttl}s) ---")
    wait_for_service()
    code, receipt = call("POST", "/resumption/handshake", {"ticket_ttl_seconds": ttl})
    check(code == 201, f"handshake accepted (HTTP 201, got {code}: {receipt})")
    if code != 201:
        return

    pers = receipt["persistence"]
    check(pers["client_persisted"], "client ticket persisted before receipt returned")
    check(pers["server_persisted"], "server registry persisted before receipt returned")
    check(
        receipt["handshake"].get("session_resumed") is False,
        "issuing handshake is a full handshake (session_resumed=false)",
    )
    check(
        receipt["handshake"].get("server_certificate_presented") is True,
        "server presented its certificate on the full handshake",
    )
    check(receipt["ticket_ttl_seconds"] == ttl, f"receipt records ttl={ttl}")

    issued = receipt["issued_at"]
    expires = receipt["expires_at"]
    delta = (
        datetime.fromisoformat(expires) - datetime.fromisoformat(issued)
    ).total_seconds()
    check(abs(delta - ttl) < 1.0, f"expires_at - issued_at == ttl (got {delta:.3f}s)")

    if save:
        with open(save, "w", encoding="utf-8") as fh:
            json.dump(receipt, fh, indent=2)
        print(f"  receipt saved to {save}: receipt_id={receipt['receipt_id']}")
    else:
        print(f"  receipt_id={receipt['receipt_id']}")


def stage_upload(receipt_id: str, expect: str, file_size: int) -> None:
    print(f"--- stage: upload (receipt={receipt_id}, expect={expect}) ---")
    wait_for_service()
    code, result = call(
        "POST",
        "/resumption/upload",
        {"receipt_id": receipt_id, "file_size": file_size, "chunk_size": 8192},
    )
    check(code == 200, f"upload accepted (HTTP 200, got {code}: {result})")
    if code != 200:
        return

    up = result["upload"]
    hs = result["handshake"]
    check(up["checksum_ok"] is True, "SHA-256 verified by the server")
    check(up["response_status"] == 200, "server answered HTTP 200")
    check(
        up["actual_sha256"] == up["expected_sha256"],
        "digests match end to end",
    )

    want_resumed = expect == "resumed"
    check(
        result["session_resumed"] is want_resumed,
        f"session_resumed={want_resumed} (verdict={result['verdict']})",
    )
    check(
        hs.get("session_resumed") is want_resumed
        and (hs.get("server_view") or {}).get("session_resumed") is want_resumed,
        "client and server agree on the handshake outcome",
    )
    check(
        hs.get("server_certificate_presented") is not want_resumed,
        "server certificate "
        + ("skipped (resumed)" if want_resumed else "presented (full handshake)"),
    )
    lookup = hs.get("server_ticket_lookup") or {}
    if want_resumed:
        check(
            lookup.get("outcome") == "found_valid",
            f"server recognized the persisted ticket after restart ({lookup})",
        )
        check(
            result["ticket"]["offered_by_client"] is True,
            "client offered its persisted ticket",
        )
    else:
        check(
            lookup.get("outcome") in (None, "found_expired", "unknown")
            or result["ticket"]["offered_by_client"] is False,
            f"no valid ticket was used ({lookup})",
        )
    print(f"  verdict={result['verdict']}  upload={up['file_size']} bytes")


def stage_status() -> None:
    print("--- stage: status ---")
    wait_for_service()
    code, status = call("GET", "/resumption/status")
    check(code == 200, "status endpoint reachable")
    print(json.dumps(status, indent=2, ensure_ascii=False))
    check(
        all("resumption_secret" not in t and "ticket_label" not in t
            for t in status["server_tickets"] + status["client_tickets"]),
        "status never exposes ticket labels or resumption secrets",
    )


def stage_reset() -> None:
    print("--- stage: reset ---")
    wait_for_service()
    code, body = call("POST", "/resumption/reset")
    check(code == 200 and body.get("reset"), f"reset ok ({body})")
    code, status = call("GET", "/resumption/status")
    check(
        code == 200
        and status["receipts"] == []
        and status["server_tickets"] == []
        and status["client_tickets"] == [],
        "registries empty after reset",
    )


def stage_smoke(ttl: int) -> None:
    """Handshake + immediate resumed upload, no restart (in-process path)."""
    print("--- stage: smoke (handshake then immediate resumed upload) ---")
    stage_handshake(ttl, save="/tmp/.resumption-smoke.json")
    with open("/tmp/.resumption-smoke.json", encoding="utf-8") as fh:
        receipt = json.load(fh)
    stage_upload(receipt["receipt_id"], expect="resumed", file_size=65536)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("handshake", help="issue a ticket, print/save the receipt")
    p.add_argument("--ttl", type=int, default=300)
    p.add_argument("--save", default=None, help="write the receipt JSON here")

    p = sub.add_parser("upload", help="upload with a receipt, check the outcome")
    p.add_argument("--receipt-id", default=None)
    p.add_argument("--receipt-file", default=None)
    p.add_argument("--expect", choices=["resumed", "full"], required=True)
    p.add_argument("--file-size", type=int, default=65536)

    sub.add_parser("status", help="dump /resumption/status")
    sub.add_parser("reset", help="clear registries and receipts")

    p = sub.add_parser("smoke", help="handshake + immediate resumed upload")
    p.add_argument("--ttl", type=int, default=300)

    args = parser.parse_args()

    if args.cmd == "handshake":
        stage_handshake(args.ttl, args.save)
    elif args.cmd == "upload":
        receipt_id = args.receipt_id
        if args.receipt_file:
            with open(args.receipt_file, encoding="utf-8") as fh:
                receipt_id = json.load(fh)["receipt_id"]
        if not receipt_id:
            parser.error("upload needs --receipt-id or --receipt-file")
        stage_upload(receipt_id, args.expect, args.file_size)
    elif args.cmd == "status":
        stage_status()
    elif args.cmd == "reset":
        stage_reset()
    elif args.cmd == "smoke":
        stage_smoke(args.ttl)

    print()
    if check.failures:  # type: ignore[attr-defined]
        print(f"RESULT: {check.failures} check(s) FAILED")  # type: ignore[attr-defined]
        return 1
    print("RESULT: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

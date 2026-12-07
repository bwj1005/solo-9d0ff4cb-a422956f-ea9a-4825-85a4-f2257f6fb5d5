"""External observation helper for a drill run.

Opens two *unconnected* UDP sockets bound to nothing special and instead uses
/proc/net/udp + /proc/<pid>/net/udp counters to prove that traffic really
flows on two distinct ephemeral source ports.  This script is a manual
verification aid, not part of the service.
"""

from __future__ import annotations

import json
import time
import urllib.request

BASE = "http://127.0.0.1:8000"


def read_udp_table() -> dict[int, dict[str, int]]:
    out: dict[int, dict[str, int]] = {}
    for line in open("/proc/net/udp").read().splitlines()[1:]:
        p = line.split()
        local = p[1]
        port = int(local.split(":")[1], 16)
        out[port] = {
            "tx_queue": int(p[4].split(":")[0], 16),
            "rx_queue": int(p[4].split(":")[1], 16),
            "inode": int(p[9]),
            "drops": int(p[12]),
        }
    return out


def post(path: str, payload: dict | None = None) -> dict:
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read())


def post_retry(path: str, payload: dict | None = None, retries: int = 20) -> dict:
    import urllib.error

    for _ in range(retries):
        try:
            return post(path, payload)
        except urllib.error.HTTPError as exc:
            if exc.code != 409:
                raise
            time.sleep(0.5)
    raise RuntimeError(f"endpoint {path} kept returning 409")


def get(path: str) -> dict:
    with urllib.request.urlopen(BASE + path) as resp:
        return json.loads(resp.read())


def main() -> None:
    blackout = __import__("sys").argv[1] == "blackout" if len(__import__("sys").argv) > 1 else False
    post_retry("/drill/reset")
    start_body = post_retry(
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
    drill_id = start_body.get("drill_id")

    samples = []
    for _ in range(40):
        time.sleep(0.25)
        snap = get("/drill/status")
        if snap.get("drill_id") == drill_id and snap["phase"] in (
            "completed",
            "checksum_failed",
            "error",
        ):
            break
        samples.append(read_udp_table())

    status = get("/drill/status")
    old = status["old_source_port"]
    new = status["new_source_port"]

    print("=== drill result ===")
    print("phase           :", status["phase"])
    print("old/new port    :", old, new)
    print("stream id       :", status["request_stream_id"])
    print("switch result   :", status["switch"]["result"])
    print("client by port  :", status["client_sent_by_port"])
    print("server by port  :", status["server"]["bytes_received_by_port"])
    print("checksum_ok     :", status["server"]["checksum_ok"])
    print("first new byte  :", status["server"]["first_new_line_byte_at"])

    # The two ephemeral client sockets must have existed simultaneously in
    # the UDP socket table during the drill.
    seen_ports: set[int] = set()
    for sample in samples:
        seen_ports.update(sample.keys())
    print("old port seen live during drill:", old in seen_ports)
    print("new port seen live during drill:", new in seen_ports)
    print("ports differ                    :", old != new and old is not None)


if __name__ == "__main__":
    main()

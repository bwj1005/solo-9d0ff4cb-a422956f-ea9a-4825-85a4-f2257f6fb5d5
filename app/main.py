"""FastAPI control plane for the HTTP/3 line-switch drill.

The same process hosts:

* a FastAPI app (TCP 8000) with the drill control + status endpoints and the
  interactive Swagger UI at ``/docs``;
* an aioquic HTTP/3 upload server (UDP 4433) that receives the diagnostics
  package and records per-source-port byte counters.
"""

from __future__ import annotations

import asyncio
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from aioquic.asyncio import serve
from aioquic.quic.configuration import QuicConfiguration
from fastapi import BackgroundTasks, FastAPI, HTTPException
from pydantic import BaseModel, Field

from .drill import SERVER_PORT, DrillParams, DrillRunner
from .h3_server import UploadH3Protocol
from .state import store

CERT_DIR = Path(__file__).parent / "certs"
CERT_FILE = CERT_DIR / "cert.pem"
KEY_FILE = CERT_DIR / "key.pem"


def ensure_self_signed_cert() -> None:
    """Generate a self-signed certificate for the local drill if missing."""
    if CERT_FILE.exists() and KEY_FILE.exists():
        return
    CERT_DIR.mkdir(parents=True, exist_ok=True)
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    import datetime

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "h3-drill.local")])
    now = datetime.datetime.utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("h3-drill.local")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    KEY_FILE.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    CERT_FILE.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


class DrillRequest(BaseModel):
    file_size: int = Field(
        default=256 * 1024, ge=4096, le=4 * 1024 * 1024,
        description="Sample diagnostics package size in bytes",
    )
    chunk_size: int = Field(
        default=8 * 1024, ge=1024, le=64 * 1024,
        description="Bytes per upload chunk",
    )
    switch_after_bytes: int = Field(
        default=64 * 1024, ge=1024,
        description="Switch lines after this many bytes are in flight",
    )
    blackout_new_line: bool = Field(
        default=False,
        description="Simulate the new line being dead in both directions",
    )
    switch_timeout_seconds: float = Field(
        default=4.0, ge=0.5, le=30.0,
        description="Deadline for proving the switch before falling back",
    )
    chunk_interval_seconds: float = Field(
        default=0.05, ge=0.0, le=1.0,
        description="Pacing delay between chunks",
    )


class ResetResponse(BaseModel):
    reset: bool
    phase: str


async def _run_drill(req: DrillRequest, drill_id: str) -> None:
    params = DrillParams(
        file_size=req.file_size,
        chunk_size=req.chunk_size,
        switch_after_bytes=min(req.switch_after_bytes, req.file_size // 2),
        blackout_new_line=req.blackout_new_line,
        switch_timeout_seconds=req.switch_timeout_seconds,
        chunk_interval_seconds=req.chunk_interval_seconds,
    )
    runner = DrillRunner(store, params, drill_id=drill_id)
    try:
        await runner.run()
    except Exception:
        # The runner already records the failure into the store; nothing else
        # to do, the background task must not raise.
        pass


@asynccontextmanager
async def lifespan(app: FastAPI):
    ensure_self_signed_cert()
    configuration = QuicConfiguration(
        is_client=False,
        alpn_protocols=["h3"],
        max_datagram_frame_size=65536,
    )
    configuration.load_cert_chain(str(CERT_FILE), str(KEY_FILE))
    quic_server = await serve(
        "127.0.0.1",
        SERVER_PORT,
        configuration=configuration,
        create_protocol=lambda *args, **kwargs: UploadH3Protocol(
            *args, store=store, **kwargs
        ),
    )
    app.state.quic_server = quic_server
    try:
        yield
    finally:
        quic_server.close()


app = FastAPI(
    title="HTTP/3 巡检平板换线演练",
    description=(
        "本地演练：诊断包经 HTTP/3 上传途中切换到第二条 UDP 源端口线路，"
        "服务端按源端口统计后续字节并核对 SHA-256；可模拟新线双向断流、"
        "超时判定失败并回退旧线继续原上传。"
    ),
    version="1.0.0",
    lifespan=lifespan,
)

# Only one drill at a time.
_drill_lock = asyncio.Lock()


@app.get("/", tags=["meta"])
async def root() -> dict:
    return {
        "service": "h3-line-switch-drill",
        "docs": "/docs",
        "h3_endpoint": f"127.0.0.1:{SERVER_PORT}/upload",
    }


@app.post("/drill/start", tags=["drill"], status_code=202)
async def start_drill(req: DrillRequest, background_tasks: BackgroundTasks) -> dict:
    if _drill_lock.locked():
        raise HTTPException(status_code=409, detail="a drill is already running")
    await _drill_lock.acquire()
    drill_id = uuid.uuid4().hex[:12]

    async def _job() -> None:
        try:
            await _run_drill(req, drill_id)
        finally:
            _drill_lock.release()

    background_tasks.add_task(_job)
    return {"started": True, "drill_id": drill_id, "config": req.model_dump()}


@app.get("/drill/status", tags=["drill"])
async def drill_status() -> dict:
    return store.snapshot()


@app.post("/drill/reset", tags=["drill"], response_model=ResetResponse)
async def reset_drill() -> ResetResponse:
    if _drill_lock.locked():
        raise HTTPException(status_code=409, detail="a drill is currently running")
    store.reset()
    return ResetResponse(reset=True, phase=store.snapshot()["phase"])

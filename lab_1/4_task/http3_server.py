
import asyncio
import hashlib

from pathlib import Path

from hypercorn.asyncio import serve
from hypercorn.config import Config
from quart import Quart, Response, request


HOST = "0.0.0.0"
PORT = 4433

BASE_DIR = Path(__file__).resolve().parent

app = Quart(__name__)


@app.get("/")
async def root() -> str:
    """Return HTTP 200 for the root endpoint."""
    return ""


@app.get("/proto")
async def protocol() -> Response:
    """Return the HTTP version used by the current request."""
    http_version: str = request.scope["http_version"]

    return Response(
        f"HTTP/{http_version}",
        content_type="text/plain"
    )


@app.post("/hash")
async def hash_body() -> Response:
    """Return the SHA-256 hash of the request body in hexadecimal."""
    body: bytes = await request.get_data()

    digest: str = hashlib.sha256(body).hexdigest()

    return Response(
        digest,
        content_type="text/plain"
    )


async def main() -> None:
    """Start HTTPS over TCP and HTTP/3 over QUIC on port 4433."""
    config = Config()

    config.bind = [f"{HOST}:{PORT}"]
    config.quic_bind = [f"{HOST}:{PORT}"]

    config.certfile = str(BASE_DIR / "server.crt")
    config.keyfile = str(BASE_DIR / "server.key")

    config.alt_svc_headers = [f'h3=":{PORT}"']

    await serve(app, config)


if __name__ == "__main__":
    asyncio.run(main())

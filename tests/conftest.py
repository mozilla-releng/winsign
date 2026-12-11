"""pytest fixtures and settings."""

import asyncio
from pathlib import Path

import pytest
import pytest_asyncio
from aiohttp import web
from common import make_response, make_tsa_identity
from pyasn1.codec.der.decoder import decode as der_decode
from pyasn1.codec.der.encoder import encode as der_encode
from pyasn1_modules.rfc3161 import TimeStampReq

DATA_DIR = Path(__file__).resolve().parent / "data"


@pytest.fixture(scope="session")
def signing_keys():
    """Fixture to provide paths to test signing keys."""
    return (DATA_DIR / "privkey.pem", DATA_DIR / "cert.pem")


@pytest.fixture(scope="session")
def tsa_identity():
    """Fixture providing a (private key, certificate) pair for a fake TSA."""
    return make_tsa_identity()


@pytest_asyncio.fixture
async def tsa(tsa_identity):
    """Run a fake TSA. Set tsa.handler(req) -> web.Response to customise."""

    class Tsa:
        requests = []
        handler = None
        delay = 0
        identity = None

        def default_handler(self, req):
            return web.Response(
                body=der_encode(make_response(req, identity=self.identity))
            )

    t = Tsa()
    t.identity = tsa_identity
    t.handler = t.default_handler

    async def handle(request):
        t.requests.append(request)
        await asyncio.sleep(t.delay)
        req, _ = der_decode(await request.read(), TimeStampReq())
        result = t.handler(req)
        if isinstance(result, web.Response):
            return result
        return web.Response(body=der_encode(result))

    app = web.Application()
    app.router.add_post("/", handle)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    t.url = f"http://127.0.0.1:{port}/"
    yield t
    await runner.cleanup()

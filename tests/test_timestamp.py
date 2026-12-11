"""Tests for RFC3161 timestamp retrieval."""

import hashlib

import pytest
from aiohttp import web
from common import make_response
from pyasn1.codec.der.decoder import decode as der_decode
from pyasn1_modules.rfc3852 import ContentInfo, id_signedData

from winsign.asn1 import ASN_DIGEST_ALGO_MAP
from winsign.timestamp import TimestampError, get_rfc3161_timestamp

MESSAGE = b"signature bytes"


@pytest.mark.asyncio
@pytest.mark.parametrize("digest_algo", ["sha1", "sha256"])
async def test_get_rfc3161_timestamp(tsa, digest_algo):
    """A valid response is returned as a DER encoded token."""
    token = await get_rfc3161_timestamp(digest_algo, MESSAGE, tsa.url)
    ci, _ = der_decode(token, ContentInfo())
    assert ci["contentType"] == id_signedData
    assert len(tsa.requests) == 1


@pytest.mark.asyncio
async def test_granted_with_mods(tsa):
    """Status 1 (grantedWithMods) still carries a token and is accepted."""
    tsa.handler = lambda req: make_response(req, status=1)
    assert await get_rfc3161_timestamp("sha256", MESSAGE, tsa.url)


@pytest.mark.asyncio
async def test_rejected(tsa):
    """A rejection status is an error."""
    tsa.handler = lambda req: make_response(req, status=2)
    with pytest.raises(TimestampError, match="Failed to get timestamp"):
        await get_rfc3161_timestamp("sha256", MESSAGE, tsa.url)


@pytest.mark.asyncio
async def test_http_error(tsa):
    """A non-200 HTTP response is an error."""
    tsa.handler = lambda req: web.Response(status=503, body=b"busy")
    with pytest.raises(TimestampError, match="HTTP status 503"):
        await get_rfc3161_timestamp("sha256", MESSAGE, tsa.url)


@pytest.mark.asyncio
async def test_garbage_response(tsa):
    """An undecodable response is an error, not a pyasn1 exception."""
    tsa.handler = lambda req: web.Response(body=b"<html>nope</html>")
    with pytest.raises(TimestampError, match="Invalid timestamp response"):
        await get_rfc3161_timestamp("sha256", MESSAGE, tsa.url)


@pytest.mark.asyncio
async def test_wrong_digest(tsa):
    """A token for different data than we asked about is rejected."""
    other = hashlib.sha256(b"something else").digest()
    tsa.handler = lambda req: make_response(req, imprint_digest=other)
    with pytest.raises(TimestampError, match="wrong data"):
        await get_rfc3161_timestamp("sha256", MESSAGE, tsa.url)


@pytest.mark.asyncio
async def test_wrong_algorithm(tsa):
    """A token using a different hash algorithm than requested is rejected."""
    tsa.handler = lambda req: make_response(
        req,
        imprint_algo=ASN_DIGEST_ALGO_MAP["sha1"],
        imprint_digest=hashlib.sha1(MESSAGE).digest(),
    )
    with pytest.raises(TimestampError, match="wrong data"):
        await get_rfc3161_timestamp("sha256", MESSAGE, tsa.url)


@pytest.mark.asyncio
async def test_connection_refused():
    """Connection failures are reported as TimestampError."""
    with pytest.raises(TimestampError, match="Failed to contact"):
        await get_rfc3161_timestamp("sha256", MESSAGE, "http://127.0.0.1:1/")


@pytest.mark.asyncio
async def test_timeout(tsa):
    """A TSA that doesn't answer in time is an error."""
    tsa.delay = 1
    with pytest.raises(TimestampError, match="Failed to contact"):
        await get_rfc3161_timestamp("sha256", MESSAGE, tsa.url, timeout=0.1)


@pytest.mark.asyncio
async def test_failover(tsa):
    """The next server is tried when one fails."""
    token = await get_rfc3161_timestamp(
        "sha256", MESSAGE, ["http://127.0.0.1:1/", tsa.url]
    )
    assert token
    assert len(tsa.requests) == 1


@pytest.mark.asyncio
async def test_failover_not_needed(tsa):
    """Later servers aren't contacted if the first succeeds."""
    await get_rfc3161_timestamp("sha256", MESSAGE, [tsa.url, "http://127.0.0.1:1/"])
    assert len(tsa.requests) == 1


@pytest.mark.asyncio
async def test_failover_bad_response(tsa):
    """An invalid response from one server also triggers failover."""
    responses = [web.Response(status=500), None]
    tsa.handler = lambda req: responses.pop(0) or make_response(req)
    assert await get_rfc3161_timestamp("sha256", MESSAGE, [tsa.url, tsa.url])
    assert len(tsa.requests) == 2


@pytest.mark.asyncio
async def test_all_servers_fail(tsa):
    """If every server fails, the error mentions all of them."""
    tsa.handler = lambda req: web.Response(status=503)
    with pytest.raises(TimestampError, match="All timestamp servers failed") as exc:
        await get_rfc3161_timestamp("sha256", MESSAGE, [tsa.url, "http://127.0.0.1:1/"])
    assert "503" in str(exc.value)
    assert "127.0.0.1:1" in str(exc.value)

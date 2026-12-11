"""Tests for RFC3161 timestamp retrieval."""

import pytest
from aiohttp import web
from pyasn1.codec.der.decoder import decode as der_decode
from pyasn1_modules.rfc3852 import ContentInfo, id_signedData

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
async def test_http_error(tsa):
    """A non-200 HTTP response is an error."""
    tsa.handler = lambda req: web.Response(status=503, body=b"busy")
    with pytest.raises(TimestampError, match="HTTP status 503"):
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

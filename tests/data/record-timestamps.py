#!/usr/bin/env python
"""Record RFC 3161 timestamp server responses for the unit tests.

test_osslsigncode.test_sign_rfc3161_timestamp serves these responses from a
local server instead of contacting a real timestamp server, and checks that
the timestamps match the signatures.

The signatures need to be reproducible for that, so the test fixes the
signing time, and uses a recorded dummy signature instead of generating one
with osslsigncode, whose output varies between versions. This records the
dummy signatures too, using the installed osslsigncode.

Signatures also depend on the test certificate, so re-run this after
regenerating the certificates with regen-certs.sh.

Usage: uv run python tests/data/record-timestamps.py [digest...]
"""

import asyncio
import hashlib
import sys
import tempfile
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from common import (  # noqa: E402
    DATA_DIR,
    use_dummy_signature,
    use_fixed_signing_time,
)
from pyasn1.codec.der.decoder import decode as der_decode  # noqa: E402
from pyasn1.codec.der.encoder import encode as der_encode  # noqa: E402
from pyasn1_modules.rfc2315 import ContentInfo, SignedData  # noqa: E402
from pyasn1_modules.rfc3161 import TimeStampReq, TimeStampResp  # noqa: E402

from winsign.asn1 import ASN_DIGEST_ALGO_MAP  # noqa: E402
from winsign.crypto import load_pem_certs, load_private_key  # noqa: E402
from winsign.osslsigncode import get_dummy_signature  # noqa: E402
from winsign.pefile import get_certificates  # noqa: E402
from winsign.sign import key_signer, sign_file  # noqa: E402

TIMESTAMP_URL = "http://timestamp.digicert.com"


@use_fixed_signing_time
async def get_signature(digest_algo, dummy_sig):
    """Sign unsigned.exe like the test does, and return the signature value."""
    key = load_private_key((DATA_DIR / "privkey.pem").read_bytes())
    certs = load_pem_certs((DATA_DIR / "cert.pem").read_bytes())
    with tempfile.TemporaryDirectory() as d, use_dummy_signature(dummy_sig):
        signed = Path(d) / "signed.exe"
        assert await sign_file(
            DATA_DIR / "unsigned.exe",
            signed,
            digest_algo,
            certs,
            key_signer(key),
            DATA_DIR / "cert.pem",
        )
        with signed.open("rb") as f:
            cert = get_certificates(f)[0]
    signed_data = der_decode(
        der_decode(cert.data, ContentInfo())[0]["content"], SignedData()
    )[0]
    return signed_data["signerInfos"][0]["encryptedDigest"].asOctets()


def record(digest_algo):
    """Record a timestamp response for digest_algo."""
    dummy_sig, _ = get_dummy_signature(DATA_DIR / "unsigned.exe", digest_algo)
    dummy_sig_file = DATA_DIR / f"unsigned-{digest_algo}-dummy-sig.der"
    dummy_sig_file.write_bytes(dummy_sig)
    print(f"wrote {dummy_sig_file}")

    signature = asyncio.run(get_signature(digest_algo, dummy_sig))

    # This needs to match winsign.timestamp.get_rfc3161_timestamp
    req = TimeStampReq()
    req["version"] = 1
    req["messageImprint"]["hashAlgorithm"] = ASN_DIGEST_ALGO_MAP[digest_algo]
    req["messageImprint"]["hashedMessage"] = hashlib.new(
        digest_algo, signature
    ).digest()
    req["certReq"] = True

    request = urllib.request.Request(
        TIMESTAMP_URL,
        data=der_encode(req),
        headers={"Content-Type": "application/timestamp-query"},
    )
    with urllib.request.urlopen(request) as resp:
        data = resp.read()
    ts = der_decode(data, TimeStampResp())[0]
    if ts["status"]["status"] != 0:
        raise IOError(f"Failed to get timestamp: {ts['status']}")

    out = DATA_DIR / f"unsigned-{digest_algo}-ts-rfc3161.dat"
    out.write_bytes(data)
    print(f"wrote {out}")


if __name__ == "__main__":
    for digest_algo in sys.argv[1:] or ["sha384", "sha512"]:
        record(digest_algo)

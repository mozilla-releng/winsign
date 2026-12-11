"""common paths used by tests."""

import inspect
from functools import wraps
from pathlib import Path
from unittest import mock

from pyasn1.codec.der.decoder import decode as der_decode
from pyasn1.codec.der.encoder import encode as der_encode
from pyasn1_modules.rfc3161 import TimeStampResp, TSTInfo, id_ct_TSTInfo
from pyasn1_modules.rfc3852 import ContentInfo, SignedData, id_signedData

import winsign.asn1
from winsign.asn1 import ASN_DIGEST_ALGO_MAP, id_signingTime

DATA_DIR = Path(__file__).resolve().parent / "data"
TEST_PE_FILES = list(DATA_DIR.glob("**/*.exe")) + list(DATA_DIR.glob("**/*.dll"))

TEST_MSI_FILES = list(DATA_DIR.glob("**/*.msi"))


def use_fixed_signing_time(f):
    """Decorator that injects a hardcoded signing time into signatures.

    Args:
        f (func): function to wrap

    """
    orig_resign = winsign.asn1.resign

    def wrapped_resign(old_sig, certs, signer):
        # Inject a fixed signing time into old_sig
        for info in old_sig["signerInfos"]:
            for attr in info["authenticatedAttributes"]:
                if attr["type"] == id_signingTime:
                    attr["values"][0] = b"\x17\r190912061110Z"
        return orig_resign(old_sig, certs, signer)

    if inspect.iscoroutinefunction(f):

        @wraps(f)
        async def wrapper(*args, **kwargs):
            with mock.patch("winsign.sign.resign", wrapped_resign):
                return await f(*args, **kwargs)

    else:

        @wraps(f)
        def wrapper(*args, **kwargs):
            with mock.patch("winsign.sign.resign", wrapped_resign):
                return f(*args, **kwargs)

    return wrapper


def make_response(req, status=0, imprint_algo=None, imprint_digest=None):
    """Build a (not cryptographically signed) TimeStampResp for req."""
    resp = TimeStampResp()
    resp["status"]["status"] = status
    if status in (0, 1):
        tst = TSTInfo()
        tst["version"] = 1
        tst["policy"] = "1.2.3.4"
        tst["messageImprint"]["hashAlgorithm"] = (
            imprint_algo or req["messageImprint"]["hashAlgorithm"]
        )
        tst["messageImprint"]["hashedMessage"] = (
            imprint_digest or req["messageImprint"]["hashedMessage"].asOctets()
        )
        tst["serialNumber"] = 1
        tst["genTime"] = "20260101000000Z"

        sd = SignedData()
        sd["version"] = 3
        sd["digestAlgorithms"].append(ASN_DIGEST_ALGO_MAP["sha256"])
        sd["encapContentInfo"]["eContentType"] = id_ct_TSTInfo
        sd["encapContentInfo"]["eContent"] = der_encode(tst)
        ci = ContentInfo()
        ci["contentType"] = id_signedData
        ci["content"] = der_encode(sd)
        resp["timeStampToken"] = ci
    return resp


def retarget_response(canned, req):
    """Make a canned TimeStampResp claim to be for the data in req.

    The token's signature is no longer valid afterwards, which is fine for
    tests that only care about the plumbing.
    """
    resp, _ = der_decode(canned, TimeStampResp())
    token = resp["timeStampToken"]
    sd, _ = der_decode(token["content"], SignedData())
    tst, _ = der_decode(sd["encapContentInfo"]["eContent"], TSTInfo())
    tst["messageImprint"] = req["messageImprint"]
    sd["encapContentInfo"]["eContent"] = der_encode(tst)
    token["content"] = der_encode(sd)
    return resp

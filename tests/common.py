"""common paths used by tests."""

import hashlib
import inspect
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pyasn1.codec.der.decoder import decode as der_decode
from pyasn1.codec.der.encoder import encode as der_encode
from pyasn1.type import univ
from pyasn1_modules import rfc5280
from pyasn1_modules.rfc3161 import TimeStampResp, TSTInfo, id_ct_TSTInfo
from pyasn1_modules.rfc3852 import (
    Attribute,
    ContentInfo,
    SignedData,
    SignerInfo,
    id_contentType,
    id_messageDigest,
    id_signedData,
)
from pyasn1_modules.rfc4055 import rsaEncryption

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


def make_tsa_identity():
    """Create a throwaway key and self-signed certificate for a fake TSA."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test TSA")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True
        )
        .sign(key, hashes.SHA256())
    )
    return key, cert


def sign_tst_info(tst, identity, digest_algo="sha256"):
    """Wrap a TSTInfo in a CMS SignedData signed by a fake TSA.

    Args:
        tst (TSTInfo): the timestamp info to sign
        identity (tuple): (private key, certificate) from make_tsa_identity()
        digest_algo (str): digest the TSA signs with

    Returns:
        ContentInfo with a valid signature, like a real timeStampToken

    """
    key, cert = identity
    econtent = der_encode(tst)

    si = SignerInfo()
    si["version"] = 1
    issuer, _ = der_decode(cert.issuer.public_bytes(), rfc5280.Name())
    si["sid"]["issuerAndSerialNumber"]["issuer"] = issuer
    si["sid"]["issuerAndSerialNumber"]["serialNumber"] = cert.serial_number
    si["digestAlgorithm"] = ASN_DIGEST_ALGO_MAP[digest_algo]
    attrs = [
        (id_contentType, univ.ObjectIdentifier(id_ct_TSTInfo)),
        (
            id_messageDigest,
            univ.OctetString(hashlib.new(digest_algo, econtent).digest()),
        ),
    ]
    for i, (attr_type, value) in enumerate(attrs):
        si["signedAttrs"][i]["attrType"] = attr_type
        si["signedAttrs"][i]["attrValues"][0] = der_encode(value)
    # The signature is over the DER encoding of the attributes as a SET OF
    to_sign = univ.SetOf(componentType=Attribute())
    for i, a in enumerate(si["signedAttrs"]):
        to_sign[i] = a
    si["signatureAlgorithm"]["algorithm"] = rsaEncryption
    si["signatureAlgorithm"]["parameters"] = univ.Null("")
    si["signature"] = key.sign(
        der_encode(to_sign), padding.PKCS1v15(), getattr(hashes, digest_algo.upper())()
    )

    sd = SignedData()
    sd["version"] = 3
    sd["digestAlgorithms"].append(ASN_DIGEST_ALGO_MAP[digest_algo])
    sd["encapContentInfo"]["eContentType"] = id_ct_TSTInfo
    sd["encapContentInfo"]["eContent"] = econtent
    sd["certificates"][0]["certificate"] = der_decode(
        cert.public_bytes(serialization.Encoding.DER), rfc5280.Certificate()
    )[0]
    sd["signerInfos"].append(si)
    ci = ContentInfo()
    ci["contentType"] = id_signedData
    ci["content"] = der_encode(sd)
    return ci


def make_tst_info(imprint_algo, imprint_digest):
    """Build a TSTInfo for the given messageImprint."""
    tst = TSTInfo()
    tst["version"] = 1
    tst["policy"] = "1.2.3.4"
    tst["messageImprint"]["hashAlgorithm"] = imprint_algo
    tst["messageImprint"]["hashedMessage"] = imprint_digest
    tst["serialNumber"] = 1
    tst["genTime"] = "20260101000000Z"
    return tst


def make_response(req, status=0, imprint_algo=None, imprint_digest=None, identity=None):
    """Build a TimeStampResp for req.

    The token is only cryptographically signed if identity (from
    make_tsa_identity()) is given.
    """
    resp = TimeStampResp()
    resp["status"]["status"] = status
    if status in (0, 1):
        tst = make_tst_info(
            imprint_algo or req["messageImprint"]["hashAlgorithm"],
            imprint_digest or req["messageImprint"]["hashedMessage"].asOctets(),
        )
        if identity:
            resp["timeStampToken"] = sign_tst_info(tst, identity)
        else:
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

"""Tests for verifying RFC3161 timestamps in PE files."""

import hashlib

import pytest
from common import (
    DATA_DIR,
    make_tst_info,
    sign_tst_info,
    sign_with_timestamp,
    timestamp_result,
)
from pyasn1.codec.der.decoder import decode as der_decode
from pyasn1.codec.der.encoder import encode as der_encode
from pyasn1.type import univ
from pyasn1_modules.rfc2315 import DigestAlgorithmIdentifier
from pyasn1_modules.rfc3852 import SignedData as CMSSignedData
from pyasn1_modules.rfc3852 import id_messageDigest

from winsign.asn1 import (
    ASN_DIGEST_ALGO_MAP,
    make_authenticode_signeddata,
)
from winsign.crypto import load_pem_certs, load_private_key, sign_signer_digest
from winsign.pefile import add_signature, calc_authenticode_digest


@pytest.mark.asyncio
@pytest.mark.parametrize("digest_algo", ["sha1", "sha256"])
async def test_verify_timestamp(digest_algo, tmp_path, signing_keys, tsa):
    """A file timestamped by a TSA verifies, including the TSA's signature."""
    outfile = tmp_path / "signed.exe"
    await sign_with_timestamp(outfile, digest_algo, signing_keys, tsa)

    status, (_, passed, message) = timestamp_result(outfile)
    assert status, status
    assert passed
    assert "CN=Test TSA" in message and message.endswith(": OK")


@pytest.mark.asyncio
async def test_verify_timestamp_other_hash_algorithm(
    tmp_path, signing_keys, tsa, tsa_identity
):
    """The imprint is checked with the token's hash, not the signer's.

    This signs with sha256 but has the TSA timestamp with sha1.
    """

    def token(signature):
        tst = make_tst_info(
            ASN_DIGEST_ALGO_MAP["sha1"], hashlib.sha1(signature).digest()
        )
        return sign_tst_info(tst, tsa_identity)

    outfile = tmp_path / "signed.exe"
    await sign_with_timestamp(outfile, "sha256", signing_keys, tsa, token)

    status, (_, passed, message) = timestamp_result(outfile)
    assert status, status
    assert passed, message


@pytest.mark.asyncio
async def test_verify_timestamp_unsupported_hash_algorithm(
    tmp_path, signing_keys, tsa, tsa_identity
):
    """A timestamp hashed with an algorithm we don't support is rejected.

    md5 is used because it won't ever be supported.
    """
    md5 = (
        DigestAlgorithmIdentifier()
        .setComponentByName("algorithm", univ.ObjectIdentifier("1.2.840.113549.2.5"))
        .setComponentByName("parameters", univ.Null(""))
    )

    def token(signature):
        tst = make_tst_info(md5, hashlib.md5(signature).digest())
        return sign_tst_info(tst, tsa_identity)

    outfile = tmp_path / "signed.exe"
    await sign_with_timestamp(outfile, "sha256", signing_keys, tsa, token)

    status, (_, passed, message) = timestamp_result(outfile)
    assert not status
    assert not passed
    assert "unsupported timestamp hash algorithm" in message


@pytest.mark.asyncio
async def test_verify_timestamp_wrong_data(tmp_path, signing_keys, tsa, tsa_identity):
    """A validly signed timestamp for some other data is rejected."""

    def token(signature):
        tst = make_tst_info(
            ASN_DIGEST_ALGO_MAP["sha256"], hashlib.sha256(b"other data").digest()
        )
        return sign_tst_info(tst, tsa_identity)

    outfile = tmp_path / "signed.exe"
    await sign_with_timestamp(outfile, "sha256", signing_keys, tsa, token)

    status, (_, passed, message) = timestamp_result(outfile)
    assert not status
    assert not passed
    assert "over the wrong data" in message


@pytest.mark.asyncio
async def test_verify_timestamp_modified_after_signing(
    tmp_path, signing_keys, tsa, tsa_identity
):
    """A timestamp changed after the TSA signed it is rejected."""

    def token(signature):
        tst = make_tst_info(
            ASN_DIGEST_ALGO_MAP["sha256"], hashlib.sha256(signature).digest()
        )
        ci = sign_tst_info(tst, tsa_identity)
        # Change a signed attribute after the TSA signed it
        sd = der_decode(ci["content"], CMSSignedData())[0]
        for attr in sd["signerInfos"][0]["signedAttrs"]:
            if attr["attrType"] == id_messageDigest:
                attr["attrValues"][0] = der_encode(univ.OctetString(b"\x00" * 32))
        ci["content"] = der_encode(sd)
        return ci

    outfile = tmp_path / "signed.exe"
    await sign_with_timestamp(outfile, "sha256", signing_keys, tsa, token)

    status, (_, passed, message) = timestamp_result(outfile)
    assert not status
    assert not passed
    assert "BAD" in message


@pytest.mark.asyncio
async def test_verify_no_timestamp(tmp_path, signing_keys):
    """A file with no timestamp passes the rfc3161 check."""
    priv_key = load_private_key(signing_keys[0].read_bytes())
    cert = load_pem_certs(signing_keys[1].read_bytes())[0]

    async def signer(digest, digest_algo):
        return sign_signer_digest(priv_key, digest_algo, digest)

    infile = DATA_DIR / "unsigned.exe"
    with infile.open("rb") as f:
        digest = calc_authenticode_digest(f, "sha256")
    ci = await make_authenticode_signeddata(cert, signer, digest, "sha256")
    outfile = tmp_path / "signed.exe"
    with infile.open("rb") as i, outfile.open("wb+") as o:
        add_signature(i, o, der_encode(ci))

    status, (_, passed, _) = timestamp_result(outfile)
    assert status
    assert passed

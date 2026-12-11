"""Tests for verifying old style timestamps in PE files."""

import hashlib
from datetime import datetime, timedelta, timezone

import pytest
from common import DATA_DIR
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pyasn1.codec.der.encoder import encode as der_encode
from pyasn1.type import univ, useful
from pyasn1_modules.rfc2315 import DigestAlgorithmIdentifier, SignerInfo

from winsign.asn1 import (
    ASN_DIGEST_ALGO_MAP,
    calc_signerinfo_digest,
    id_contentType,
    id_counterSignature,
    id_messageDigest,
    id_rsaEncryption,
    id_signingTime,
    make_authenticode_signeddata,
    x509_to_pkcs7,
)
from winsign.crypto import load_pem_certs, load_private_key, sign_signer_digest
from winsign.pefile import add_signature, calc_authenticode_digest, pefile
from winsign.verify import verify_pefile, verify_pefile_old_timestamp

id_data = univ.ObjectIdentifier("1.2.840.113549.1.7.1")
id_md5 = univ.ObjectIdentifier("1.2.840.113549.2.5")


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


@pytest.fixture(scope="module")
def tsa_identity():
    """A (private key, certificate) pair for a fake TSA."""
    return make_tsa_identity()


def make_counter_signature(signature, identity, digest_algo):
    """Make an old style timestamp: a counter signature over signature.

    Like a real TSA, this signs a digest of the signature bytes with the
    TSA's key, using whichever digest algorithm the TSA chooses.
    """
    key, cert = identity
    pkcs7_cert = x509_to_pkcs7(cert)
    si = SignerInfo()
    si["version"] = 1
    si["issuerAndSerialNumber"]["issuer"] = pkcs7_cert["tbsCertificate"]["issuer"]
    si["issuerAndSerialNumber"]["serialNumber"] = pkcs7_cert["tbsCertificate"][
        "serialNumber"
    ]
    si["digestAlgorithm"] = ASN_DIGEST_ALGO_MAP[digest_algo]
    si["digestEncryptionAlgorithm"]["algorithm"] = id_rsaEncryption
    si["digestEncryptionAlgorithm"]["parameters"] = univ.Null("")
    si["authenticatedAttributes"][0]["type"] = id_contentType
    si["authenticatedAttributes"][0]["values"][0] = id_data
    si["authenticatedAttributes"][1]["type"] = id_signingTime
    si["authenticatedAttributes"][1]["values"][0] = useful.UTCTime.fromDateTime(
        datetime.now()
    )
    si["authenticatedAttributes"][2]["type"] = id_messageDigest
    si["authenticatedAttributes"][2]["values"][0] = univ.OctetString(
        hashlib.new(digest_algo, signature).digest()
    )
    si["encryptedDigest"] = sign_signer_digest(
        key, digest_algo, calc_signerinfo_digest(si, digest_algo)
    )
    return si, pkcs7_cert


async def sign_with_old_timestamp(
    outfile,
    digest_algo,
    signing_keys,
    identity,
    ts_digest_algo,
    timestamped=None,
    ts_algorithm=None,
):
    """Sign unsigned.exe into outfile with an old style timestamp.

    Args:
        outfile (Path): where to write the signed file
        digest_algo (str): digest to sign the file with
        signing_keys: the signing_keys fixture
        identity: the tsa_identity fixture
        ts_digest_algo (str): digest the fake TSA uses
        timestamped (bytes): if set, what the TSA counter signs, instead of
            the file's signature
        ts_algorithm: if set, the counter signature's digestAlgorithm is
            changed to this after it has been made

    """
    priv_key = load_private_key(signing_keys[0].read_bytes())
    cert = load_pem_certs(signing_keys[1].read_bytes())[0]

    async def signer(digest, digest_algo):
        return sign_signer_digest(priv_key, digest_algo, digest)

    infile = DATA_DIR / "unsigned.exe"
    with infile.open("rb") as f:
        digest = calc_authenticode_digest(f, digest_algo)
    ci = await make_authenticode_signeddata(cert, signer, digest, digest_algo)
    sig = ci["content"]

    info = sig["signerInfos"][0]
    counter_sig, tsa_cert = make_counter_signature(
        timestamped or info["encryptedDigest"].asOctets(), identity, ts_digest_algo
    )
    if ts_algorithm is not None:
        # Use a new object: modifying the one from ASN_DIGEST_ALGO_MAP in
        # place would change it for everything else too.
        algo = DigestAlgorithmIdentifier()
        algo["algorithm"] = ts_algorithm
        algo["parameters"] = univ.Null("")
        counter_sig["digestAlgorithm"] = algo
    info["unauthenticatedAttributes"][0]["type"] = id_counterSignature
    info["unauthenticatedAttributes"][0]["values"][0] = counter_sig
    sig["certificates"][len(sig["certificates"])]["certificate"] = tsa_cert

    with infile.open("rb") as i, outfile.open("wb+") as o:
        add_signature(i, o, der_encode(ci))


def verify_old_timestamp(outfile):
    """Check outfile's old style timestamp; returns (passed, message)."""
    with outfile.open("rb") as f:
        return verify_pefile_old_timestamp(f, pefile.parse_stream(f))


@pytest.mark.asyncio
@pytest.mark.parametrize("digest_algo", ["sha1", "sha256"])
@pytest.mark.parametrize("ts_digest_algo", ["sha1", "sha256"])
async def test_verify_old_timestamp(
    digest_algo, ts_digest_algo, tmp_path, signing_keys, tsa_identity
):
    """A timestamp verifies whichever digest the TSA used for its counter signature."""
    outfile = tmp_path / "signed.exe"
    await sign_with_old_timestamp(
        outfile, digest_algo, signing_keys, tsa_identity, ts_digest_algo
    )

    passed, message = verify_old_timestamp(outfile)
    assert passed, message
    assert "CN=Test TSA" in message and message.endswith(": OK")
    with outfile.open("rb") as f:
        assert verify_pefile(f)


@pytest.mark.asyncio
async def test_verify_old_timestamp_wrong_data(tmp_path, signing_keys, tsa_identity):
    """A valid counter signature over some other data is rejected."""
    outfile = tmp_path / "signed.exe"
    await sign_with_old_timestamp(
        outfile,
        "sha256",
        signing_keys,
        tsa_identity,
        "sha256",
        timestamped=b"some other signature",
    )

    passed, message = verify_old_timestamp(outfile)
    assert not passed
    assert "over the wrong data" in message


@pytest.mark.asyncio
async def test_verify_old_timestamp_unsupported_hash_algorithm(
    tmp_path, signing_keys, tsa_identity
):
    """A counter signature using a digest we don't support is rejected.

    md5 is used because it won't ever be supported.
    """
    outfile = tmp_path / "signed.exe"
    await sign_with_old_timestamp(
        outfile,
        "sha256",
        signing_keys,
        tsa_identity,
        "sha256",
        ts_algorithm=id_md5,
    )

    passed, message = verify_old_timestamp(outfile)
    assert not passed
    assert "unsupported timestamp hash algorithm" in message

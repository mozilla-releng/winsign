"""Tests specific to signing functionality."""

import datetime

import pytest
from common import DATA_DIR
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from pyasn1.codec.der.decoder import decode as der_decode
from pyasn1_modules.rfc2315 import ContentInfo, SignedData

from winsign.pefile import get_certificates, sign_file
from winsign.sign import key_signer
from winsign.verify import verify_pefile


def test_verify_signed_file():
    """Test that our internal verification code works."""
    with (DATA_DIR / "signed.exe").open("rb") as f:
        assert verify_pefile(f)


def test_verify_bad_signature(tmp_path):
    """Test that our internal verification code rejects bad signatures."""
    data = bytearray((DATA_DIR / "signed.exe").read_bytes())
    with (DATA_DIR / "signed.exe").open("rb") as f:
        cert = get_certificates(f)[0]
    content_info = der_decode(cert.data, ContentInfo())[0]
    signed_data = der_decode(content_info["content"], SignedData())[0]
    signature = signed_data["signerInfos"][0]["encryptedDigest"].asOctets()

    offset = data.find(signature)
    assert offset != -1 and data.find(signature, offset + 1) == -1
    data[offset + len(signature) // 2] ^= 0xFF
    bad = tmp_path / "bad.exe"
    bad.write_bytes(data)

    with bad.open("rb") as f:
        status = verify_pefile(f)
    assert not status
    assert ("signature", False) in [r[:2] for r in status.results]


@pytest.mark.asyncio
async def test_verify_multivalued_rdn(tmp_path):
    """Test verifying signatures whose issuer has a multi-valued RDN."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name(
        [
            x509.RelativeDistinguishedName(
                [
                    x509.NameAttribute(NameOID.COMMON_NAME, "test"),
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "test org"),
                ]
            )
        ]
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )

    signed = tmp_path / "signed.exe"
    with (DATA_DIR / "unsigned.exe").open("rb") as infile, signed.open("wb+") as f:
        assert await sign_file(infile, f, "sha256", cert, key_signer(key))
        assert verify_pefile(f)

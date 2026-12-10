"""Tests specific to signing functionality."""

from common import DATA_DIR
from pyasn1.codec.der.decoder import decode as der_decode
from pyasn1_modules.rfc2315 import ContentInfo, SignedData

from winsign.pefile import get_certificates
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

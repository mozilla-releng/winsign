"""Tests for winsign.asn1."""

import datetime

import pytest
from common import DATA_DIR
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from pyasn1.codec.der.encoder import encode as der_encode
from pyasn1.type import tag, univ

from winsign.asn1 import (
    DIGEST_OID_BY_NAME,
    SUPPORTED_DIGEST_ALGOS,
    der_header_length,
    digest_name_from_oid,
    x509_to_pkcs7,
)
from winsign.crypto import load_pem_cert


@pytest.mark.parametrize(
    "value",
    [
        univ.OctetString(b""),
        univ.OctetString(b"x" * 127),
        univ.OctetString(b"x" * 128),
        univ.OctetString(b"x" * 255),
        univ.OctetString(b"x" * 256),
        univ.OctetString(b"x" * 70000),
        # high tag number form (tag 31 needs a second tag byte)
        univ.OctetString(b"x" * 200).subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 31)
        ),
        univ.OctetString(b"x" * 10).subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 200)
        ),
    ],
)
def test_der_header_length(value):
    """der_header_length returns the length of the tag and length octets."""
    encoded = der_encode(value)
    content_length = len(value.asOctets())
    assert der_header_length(encoded) == len(encoded) - content_length


@pytest.mark.parametrize("name", SUPPORTED_DIGEST_ALGOS)
def test_digest_name_from_oid(name):
    """Digest OIDs map back to their names."""
    assert digest_name_from_oid(DIGEST_OID_BY_NAME[name]) == name


def test_digest_name_from_oid_unsupported():
    """Unsupported digest OIDs raise ValueError."""
    with pytest.raises(ValueError):
        # md5
        digest_name_from_oid(univ.ObjectIdentifier("1.2.840.113549.2.5"))


def _make_ec_cert():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )


@pytest.mark.parametrize(
    "cert",
    [
        pytest.param(load_pem_cert((DATA_DIR / "cert.pem").read_bytes()), id="rsa"),
        pytest.param(_make_ec_cert(), id="ecdsa"),
    ],
)
def test_x509_to_pkcs7(cert):
    """x509_to_pkcs7 preserves the certificate's encoding."""
    pkcs7_cert = x509_to_pkcs7(cert)
    assert der_encode(pkcs7_cert) == cert.public_bytes(Encoding.DER)

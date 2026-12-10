"""Tests for winsign.asn1."""

import pytest
from pyasn1.codec.der.encoder import encode as der_encode
from pyasn1.type import tag, univ

from winsign.asn1 import (
    DIGEST_OID_BY_NAME,
    SUPPORTED_DIGEST_ALGOS,
    der_header_length,
    digest_name_from_oid,
)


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

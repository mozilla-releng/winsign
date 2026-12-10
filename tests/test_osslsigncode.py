"""Test osslsigncode integration."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest
from common import (
    DATA_DIR,
    TEST_MSI_FILES,
    TEST_PE_FILES,
    use_dummy_signature,
    use_fixed_signing_time,
)
from pyasn1.codec.der.decoder import decode as der_decode
from pyasn1_modules.rfc2315 import ContentInfo
from pyasn1_modules.rfc3161 import TSTInfo
from pyasn1_modules.rfc3852 import SignedData as CMSSignedData

import winsign.osslsigncode
from winsign.asn1 import (
    DIGEST_OID_BY_NAME,
    get_signatures_from_certificates,
    id_timestampSignature,
)
from winsign.crypto import load_pem_certs, load_private_key, sign_signer_digest
from winsign.osslsigncode import is_signed
from winsign.pefile import get_certificates, is_pefile
from winsign.sign import sign_file
from winsign.verify import verify_pefile


def have_osslsigncode():
    """Check if osslsigncode is executable."""
    try:
        subprocess.run(["osslsigncode", "--version"])
        return True
    except OSError:
        return False


# Skip testing this module if we don't have osslsigncode.
# None of the signing functions will work
if not have_osslsigncode():
    pytest.skip(
        "skipping tests that require osslsigncode to run", allow_module_level=True
    )


def osslsigncode_verify(filename, substr=b""):
    """Run osslsigncode verify on the file.

    Args:
        filename (str): path on disk to verify
        substr (bytes): substring to look for in the output

    Returns:
        False is MISMATCH!!! is found in the output, or if substr is specified
        and not found in the output.
        True otherwise

    """
    proc = subprocess.run(
        ["osslsigncode", "verify", filename],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    if b"MISMATCH!!!" in proc.stdout:
        return False
    if substr and substr not in proc.stdout:
        return False
    return proc.returncode == 0


@pytest.mark.parametrize("test_file", TEST_PE_FILES + TEST_MSI_FILES)
@pytest.mark.parametrize("digest_algo", ["sha1", "sha256", "sha384", "sha512"])
@pytest.mark.asyncio
async def test_sign_file(test_file, digest_algo, tmp_path, signing_keys):
    """Check that we can sign with the osslsign wrapper."""
    signed_exe = tmp_path / "signed.exe"

    priv_key = load_private_key(open(signing_keys[0], "rb").read())
    certs = load_pem_certs(signing_keys[1].read_bytes())
    cafile = signing_keys[1]
    tsfile = "/etc/ssl/certs/ca-certificates.crt"

    async def signer(digest, digest_algo):
        return sign_signer_digest(priv_key, digest_algo, digest)

    assert await sign_file(
        test_file, signed_exe, digest_algo, certs, signer, cafile, tsfile
    )

    # Check that we have 1 certificate in the signature
    if test_file in TEST_PE_FILES:
        assert is_pefile(test_file)
        with signed_exe.open("rb") as f:
            certificates = get_certificates(f)
            sigs = get_signatures_from_certificates(certificates)
            assert len(certificates) == 1
            assert len(sigs) == 1
            assert len(sigs[0]["certificates"]) == 1

            assert verify_pefile(f)


@pytest.mark.asyncio
async def test_sign_file_dummy(tmp_path, signing_keys):
    """Check that we can sign with an additional dummy certificate.

    The extra dummy certs are used by the stub installer.
    """
    test_file = DATA_DIR / "unsigned.exe"
    signed_exe = tmp_path / "signed.exe"

    priv_key = load_private_key(open(signing_keys[0], "rb").read())
    certs = load_pem_certs(signing_keys[1].read_bytes())
    cafile = signing_keys[1]
    tsfile = "/etc/ssl/certs/ca-certificates.crt"

    async def signer(digest, digest_algo):
        return sign_signer_digest(priv_key, digest_algo, digest)

    assert await sign_file(
        test_file,
        signed_exe,
        "sha1",
        certs,
        signer,
        cafile,
        tsfile,
        crosscert=signing_keys[1],
    )

    # Check that we have 2 certificates in the signature
    with signed_exe.open("rb") as f:
        certificates = get_certificates(f)
        sigs = get_signatures_from_certificates(certificates)
        assert len(certificates) == 1
        assert len(sigs) == 1
        assert len(sigs[0]["certificates"]) == 2


@pytest.mark.asyncio
async def test_sign_file_twocerts(tmp_path, signing_keys):
    """Check that we can include multiple certificates."""
    test_file = DATA_DIR / "unsigned.exe"
    signed_exe = tmp_path / "signed.exe"

    priv_key = load_private_key(open(signing_keys[0], "rb").read())
    certs = load_pem_certs(open(DATA_DIR / "twocerts.pem", "rb").read())
    cafile = DATA_DIR / "twocerts.pem"
    tsfile = "/etc/ssl/certs/ca-certificates.crt"

    async def signer(digest, digest_algo):
        return sign_signer_digest(priv_key, digest_algo, digest)

    assert await sign_file(test_file, signed_exe, "sha1", certs, signer, cafile, tsfile)

    # Check that we have 2 certificates in the signature
    with signed_exe.open("rb") as f:
        certificates = get_certificates(f)
        sigs = get_signatures_from_certificates(certificates)
        assert len(certificates) == 1
        assert len(sigs) == 1
        assert len(sigs[0]["certificates"]) == 2


@pytest.mark.asyncio
async def test_sign_file_badfile(tmp_path, signing_keys):
    """Verify that we can't sign non-exe files."""
    test_file = Path(__file__)
    signed_file = tmp_path / "signed.py"

    priv_key = load_private_key(open(signing_keys[0], "rb").read())
    certs = load_pem_certs(signing_keys[1].read_bytes())
    cafile = signing_keys[1]
    tsfile = "/etc/ssl/certs/ca-certificates.crt"

    async def signer(digest, digest_algo):
        return sign_signer_digest(priv_key, digest_algo, digest)

    assert not await sign_file(
        test_file, signed_file, "sha1", certs, signer, cafile, tsfile
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("test_file", [DATA_DIR / "unsigned.exe"])
@pytest.mark.parametrize("digest_algo", ["sha1", "sha256"])
@pytest.mark.parametrize("ts_style", ["old", "rfc3161"])
@pytest.mark.parametrize("comment", ["this is a test comment", 'asdf;<&1:jkl"', ""])
@pytest.mark.parametrize(
    "test_url",
    [
        "https://www.mozilla.org",
        "https://treeherder.mozilla.org/jobs?repo=mozilla-central&selectedTaskRun=WIDWDV_-QMO2U_K_euZFGw.0",
    ],
)
@use_fixed_signing_time
async def test_sign_optional_params(
    test_file,
    digest_algo,
    ts_style,
    comment,
    test_url,
    tmp_path,
    signing_keys,
    httpserver,
):
    """Verify that we can sign with old style timestamps."""
    signed_exe = tmp_path / "signed.exe"

    priv_key = load_private_key(open(signing_keys[0], "rb").read())
    certs = load_pem_certs(signing_keys[1].read_bytes())
    cafile = signing_keys[1]
    tsfile = "/etc/ssl/certs/ca-certificates.crt"

    async def signer(digest, digest_algo):
        return sign_signer_digest(priv_key, digest_algo, digest)

    httpserver.serve_content(
        (DATA_DIR / f"unsigned-{digest_algo}-ts-{ts_style}.dat").read_bytes()
    )
    assert await sign_file(
        test_file,
        signed_exe,
        digest_algo,
        certs,
        signer,
        cafile,
        tsfile,
        comment=comment,
        url=test_url,
        timestamp_style=ts_style,
        # Comment this out to use a real timestamp server so that we can
        # capture a response
        timestamp_url=httpserver.url,
    )

    if is_pefile(test_file):
        with signed_exe.open("rb") as f:
            certificates = get_certificates(f)
            sigs = get_signatures_from_certificates(certificates)
            assert len(certificates) == 1
            assert len(sigs) == 1
            if ts_style == "old":
                # Check that we have 3 certificates in the signature
                assert len(sigs[0]["certificates"]) == 3
            else:
                # Check that we have 1 certificate in the signature,
                # and have a counterSignature section
                assert len(sigs[0]["certificates"]) == 1
                assert any(
                    (
                        sigs[0]["signerInfos"][0]["unauthenticatedAttributes"][i][
                            "type"
                        ]
                        == id_timestampSignature
                    )
                    for i in range(
                        len(sigs[0]["signerInfos"][0]["unauthenticatedAttributes"])
                    )
                )

            # verify_pefile isn't working with comments or test_url
            if not test_url and not comment:
                assert verify_pefile(f)


@pytest.mark.asyncio
@pytest.mark.parametrize("digest_algo", ["sha384", "sha512"])
@use_fixed_signing_time
async def test_sign_rfc3161_timestamp(digest_algo, tmp_path, signing_keys, httpserver):
    """Verify that RFC 3161 timestamps match the signature.

    The dummy signatures and timestamp server responses are recorded with
    tests/data/record-timestamps.py.
    """
    signed_exe = tmp_path / "signed.exe"

    priv_key = load_private_key(signing_keys[0].read_bytes())
    certs = load_pem_certs(signing_keys[1].read_bytes())

    async def signer(digest, digest_algo):
        return sign_signer_digest(priv_key, digest_algo, digest)

    httpserver.serve_content(
        (DATA_DIR / f"unsigned-{digest_algo}-ts-rfc3161.dat").read_bytes()
    )
    dummy_sig = (DATA_DIR / f"unsigned-{digest_algo}-dummy-sig.der").read_bytes()
    with use_dummy_signature(dummy_sig):
        assert await sign_file(
            DATA_DIR / "unsigned.exe",
            signed_exe,
            digest_algo,
            certs,
            signer,
            signing_keys[1],
            timestamp_style="rfc3161",
            timestamp_url=httpserver.url,
        )

    with signed_exe.open("rb") as f:
        status = verify_pefile(f)
        assert status, status.results
        f.seek(0)
        sigs = get_signatures_from_certificates(get_certificates(f))
    attrs = sigs[0]["signerInfos"][0]["unauthenticatedAttributes"]
    assert [a["type"] for a in attrs] == [id_timestampSignature]

    tst_info = _get_tst_info(attrs[0]["values"][0])
    assert (
        tst_info["messageImprint"]["hashAlgorithm"]["algorithm"]
        == (DIGEST_OID_BY_NAME[digest_algo])
    )


def _get_tst_info(timestamp_token):
    content_info = der_decode(timestamp_token, ContentInfo())[0]
    signed_data = der_decode(content_info["content"], CMSSignedData())[0]
    return der_decode(signed_data["encapContentInfo"]["eContent"], TSTInfo())[0]


@pytest.mark.parametrize(
    "test_file, file_is_signed",
    (
        ("unsigned.exe", False),
        ("signed.exe", True),
        ("unsigned.msi", False),
        ("cert.pem", False),
    ),
)
def test_is_signed(test_file, file_is_signed, caplog):
    """Test that we can properly determine if files are signed or not."""
    assert is_signed(DATA_DIR / test_file) == file_is_signed

    if not file_is_signed:
        assert "osslsigncode failed" not in caplog.text


FAKE_OSSLSIGNCODE = """\
#!/bin/sh
echo "$*" >> "$FAKE_OSSLSIGNCODE_LOG"
if [ "$1" != attach-signature ]; then
    exec {real} "$@"
fi
case " $* " in
    *" -CAfile "*)
        if [ -n "$FAKE_OSSLSIGNCODE_REJECT_CAFILE" ]; then
            echo "Unknown option: -CAfile" >&2
            exit 1
        fi
        ;;
esac
if [ -n "$FAKE_OSSLSIGNCODE_FAIL_ATTACH" ]; then
    echo "Failed" >&2
    exit 1
fi
# Pretend to attach the signature
prev=
for arg; do
    if [ "$prev" = -out ]; then
        touch "$arg"
    fi
    prev=$arg
done
"""


@pytest.fixture
def fake_osslsigncode(tmp_path, monkeypatch):
    """Put a wrapper around osslsigncode first in PATH.

    The wrapper logs its arguments. It runs the real osslsigncode for
    everything except attach-signature, which it only pretends to do, so that
    the tests don't depend on which version of osslsigncode is installed. It
    can be told via environment variables to reject -CAfile in
    attach-signature (like osslsigncode 2.14+), or to fail attach-signature
    altogether.

    Returns a function returning the logged attach-signature invocations.
    """
    bindir = tmp_path / "fakebin"
    bindir.mkdir()
    fake = bindir / "osslsigncode"
    fake.write_text(FAKE_OSSLSIGNCODE.format(real=shutil.which("osslsigncode")))
    fake.chmod(0o755)
    logfile = tmp_path / "osslsigncode.log"
    logfile.touch()

    monkeypatch.setenv("PATH", f"{bindir}:{os.environ['PATH']}")
    monkeypatch.setenv("FAKE_OSSLSIGNCODE_LOG", str(logfile))
    monkeypatch.setattr(winsign.osslsigncode, "_attach_accepts_ca_args", None)

    def attach_calls():
        return [
            line.split()
            for line in logfile.read_text().splitlines()
            if line.startswith("attach-signature")
        ]

    return attach_calls


async def _sign_unsigned_exe(tmp_path, signing_keys, name="signed.exe"):
    signed_exe = tmp_path / name
    priv_key = load_private_key(signing_keys[0].read_bytes())
    certs = load_pem_certs(signing_keys[1].read_bytes())

    async def signer(digest, digest_algo):
        return sign_signer_digest(priv_key, digest_algo, digest)

    result = await sign_file(
        DATA_DIR / "unsigned.exe",
        signed_exe,
        "sha256",
        certs,
        signer,
        signing_keys[1],
        "/etc/ssl/certs/ca-certificates.crt",
    )
    return result, signed_exe


@pytest.mark.asyncio
async def test_attach_signature_with_ca_args(tmp_path, signing_keys, fake_osslsigncode):
    """attach-signature gets -CAfile/-untrusted when osslsigncode accepts them."""
    for name in ("signed1.exe", "signed2.exe"):
        result, _ = await _sign_unsigned_exe(tmp_path, signing_keys, name)
        assert result

    calls = fake_osslsigncode()
    assert len(calls) == 2
    assert all("-CAfile" in c and "-untrusted" in c for c in calls)


@pytest.mark.asyncio
async def test_attach_signature_without_ca_args(
    tmp_path, signing_keys, fake_osslsigncode, monkeypatch
):
    """attach-signature is retried without -CAfile/-untrusted if they're rejected.

    And subsequent calls don't pass them at all.
    """
    monkeypatch.setenv("FAKE_OSSLSIGNCODE_REJECT_CAFILE", "1")

    result, _ = await _sign_unsigned_exe(tmp_path, signing_keys, "s1.exe")
    assert result
    calls = fake_osslsigncode()
    assert len(calls) == 2
    assert "-CAfile" in calls[0]
    assert "-CAfile" not in calls[1] and "-untrusted" not in calls[1]

    result, _ = await _sign_unsigned_exe(tmp_path, signing_keys, "s2.exe")
    assert result
    calls = fake_osslsigncode()
    assert len(calls) == 3
    assert "-CAfile" not in calls[2] and "-untrusted" not in calls[2]


@pytest.mark.asyncio
async def test_attach_signature_other_failure(
    tmp_path, signing_keys, fake_osslsigncode, monkeypatch, caplog
):
    """Other attach-signature failures aren't retried, and are logged."""
    monkeypatch.setenv("FAKE_OSSLSIGNCODE_FAIL_ATTACH", "1")

    result, _ = await _sign_unsigned_exe(tmp_path, signing_keys)
    assert not result
    assert len(fake_osslsigncode()) == 1
    assert "osslsigncode failed when running attach-signature" in caplog.text

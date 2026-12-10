"""Tests for the winsign CLI."""

import shutil
import subprocess
import sys

import pytest
from common import DATA_DIR

from winsign.cli import main
from winsign.verify import verify_pefile

if not shutil.which("osslsigncode"):
    pytest.skip(
        "skipping tests that require osslsigncode to run", allow_module_level=True
    )


def _verify(path):
    if path.suffix == ".msi":
        proc = subprocess.run(
            ["osslsigncode", "verify", "-CAfile", DATA_DIR / "cert.pem", "-in", path],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        return proc.returncode == 0 and b"MISMATCH" not in proc.stdout
    with path.open("rb") as f:
        return bool(verify_pefile(f))


@pytest.mark.parametrize("filename", ["unsigned.exe", "unsigned.msi"])
@pytest.mark.parametrize("cafile", [None, DATA_DIR / "cert.pem"])
def test_sign(filename, cafile, tmp_path, signing_keys):
    """The CLI signs files, with or without an explicit --cafile."""
    signed = tmp_path / f"signed-{filename}"
    argv = ["--key", str(signing_keys[0]), "--certs", str(signing_keys[1])]
    argv += ["-d", "sha256", str(DATA_DIR / filename), str(signed)]
    if cafile:
        argv += ["--cafile", str(cafile)]

    assert main(argv) == 0
    assert _verify(signed)


def test_sign_in_place(tmp_path, signing_keys):
    """The CLI signs files in place if no output file is given."""
    target = tmp_path / "file.exe"
    shutil.copyfile(DATA_DIR / "unsigned.exe", target)
    argv = ["--key", str(signing_keys[0]), "--certs", str(signing_keys[1])]
    argv += ["-d", "sha256", str(target)]

    assert main(argv) == 0
    assert _verify(target)


def test_sign_stdin_stdout(tmp_path, signing_keys):
    """The CLI reads from stdin and writes to stdout given "-"."""
    signed = tmp_path / "signed.exe"
    with (DATA_DIR / "unsigned.exe").open("rb") as stdin, signed.open("wb") as stdout:
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys; from winsign.cli import main; sys.exit(main())",
            ]
            + ["--key", str(signing_keys[0]), "--certs", str(signing_keys[1])]
            + ["-d", "sha256", "-", "-"],
            stdin=stdin,
            stdout=stdout,
        )
    assert proc.returncode == 0
    assert _verify(signed)

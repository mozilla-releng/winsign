"""key and signing functions for winsign."""

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

from winsign._types import StrPath


def sign_signer_digest(
    priv_key: rsa.RSAPrivateKey, digest_algo: str, signer_digest: bytes
) -> bytes:
    """Sign a digest with a private key.

    Args:
        priv_key (private key): private key to sign with
        digest_algo (str): one of 'sha1', or 'sha256'
        signer_digest (bytes): digest to sign

    Returns:
        The signature as a byte string

    """
    crypto_digest: hashes.HashAlgorithm = {
        "sha1": hashes.SHA1(),  # nosec
        "sha256": hashes.SHA256(),
    }[digest_algo]
    signature = priv_key.sign(
        signer_digest, padding.PKCS1v15(), utils.Prehashed(crypto_digest)
    )
    return signature


def write_pem_cert(cert: x509.Certificate, filename: StrPath) -> None:
    """Write an x509 Certificate object out to given filename.

    Args:
        cert (x509 certificate): input cert object
        filename (str): path that we will output the cert.public_bytes() to

    """
    with open(filename, "wb") as f:
        f.write(cert.public_bytes(encoding=serialization.Encoding.PEM))


def load_private_key(data: bytes) -> rsa.RSAPrivateKey:
    """Load an RSA private key from a PEM encoded string.

    Raises:
        TypeError: the key is not an RSA key

    """
    key = serialization.load_pem_private_key(data, password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise TypeError(f"Unsupported private key type: {type(key).__name__}")
    return key


def load_pem_cert(pem_data: bytes) -> x509.Certificate:
    """Load x509 cerficiate from a PEM encoded string."""
    return x509.load_pem_x509_certificate(pem_data)


def load_pem_certs(pem_data: bytes) -> list[x509.Certificate]:
    """Load multiple x509 certificates from a PEM encoded string."""
    return x509.load_pem_x509_certificates(pem_data)

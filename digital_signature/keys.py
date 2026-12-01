"""Signing key pairs: generation, certificate, and passphrase protection.

The signing key is separate from the Assignment 2 sharing (encryption) key.
The private key is encrypted with a passphrase only the owner knows, using the
Assignment 1 envelope (PBKDF2 + AES-256-GCM).
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from vault_crypto import Envelope, decrypt_bytes, encrypt_bytes

KEY_BITS = 2048
VALID_DAYS = 730
ORGANIZATION = "Health Vault (educational)"


def _make_certificate(private_key, username: str) -> x509.Certificate:
    """Self-signed X.509 certificate so PDF readers can identify the public key."""
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, username),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORGANIZATION)])
    now = datetime.now(timezone.utc)
    public_key = private_key.public_key()
    return (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name).public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=VALID_DAYS))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=True, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
            .sign(private_key, hashes.SHA256()))


def fingerprint(certificate: x509.Certificate) -> str:
    return hashlib.sha256(certificate.public_bytes(serialization.Encoding.DER)).hexdigest()


def generate_identity(username: str, passphrase: str, iterations: int) -> tuple[str, str, Envelope]:
    """Return (certificate PEM, fingerprint, encrypted private key)."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)
    certificate = _make_certificate(private_key, username)
    der = private_key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
    envelope = encrypt_bytes(der, passphrase, "AES-GCM", iterations)
    pem = certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")
    return pem, fingerprint(certificate), envelope


def unlock_private_key(envelope: Envelope, passphrase: str):
    """Raises vault_crypto.DecryptionError when the passphrase is wrong."""
    return serialization.load_der_private_key(decrypt_bytes(envelope, passphrase), password=None)


def load_certificate(pem: str) -> x509.Certificate:
    return x509.load_pem_x509_certificate(pem.encode("ascii"))

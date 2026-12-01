"""Key management: key separation, password-wrapped RSA keys, sharing AAD.

Key hierarchy (v2)
------------------
PII_ENCRYPTION_KEY (env, server secret)
  +-- HKDF info="vault/pii-enc/v2"    -> AES-256-GCM key for full name, email, DOB
  +-- HKDF info="vault/pii-index/v2"  -> HMAC-SHA256 key for the email blind index

User login password (never stored)
  +-- PBKDF2-HMAC-SHA256(per-user salt) -> key-encrypting key (KEK)
        +-- AES-256-GCM wraps that user's RSA-2048 private key

Per-share random AES-256 key (one per shared file)
  +-- encrypts the shared file (AES-GCM, AAD = owner|recipient|file|request)
  +-- is itself encrypted with the recipient's RSA public key (OAEP-SHA256)

Each key protects one kind of data only, so compromising one does not unlock
the others. In particular, the server-side PII key can no longer decrypt any
RSA private key, so the server alone cannot decrypt shared files.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

PII_PREFIX = "v2:"            # key ID for PII tokens encrypted with the HKDF subkey
PRIVKEY_PREFIX = "pwkek-v1"   # key ID for RSA private keys wrapped with a password KEK
SHARE_FORMAT_V2 = 2           # shared_files.format_version: blob bound to AAD


class KeyError_(Exception):
    """Raised when a key cannot be unwrapped (wrong password or tampered data)."""


# ------------------------------------------------------------------ PII ---
def _hkdf(raw: str, info: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, salt=b"vault-pii-salt-v2", info=info).derive(raw.encode("utf-8"))


def pii_enc_key(raw: str) -> bytes:
    return _hkdf(raw, b"vault/pii-enc/v2")


def pii_index_key(raw: str) -> bytes:
    return _hkdf(raw, b"vault/pii-index/v2")


def legacy_pii_key(raw: str) -> bytes:
    """v1 derivation (SHA-256 of the env string). Only used to read old rows."""
    return hashlib.sha256(raw.encode("utf-8")).digest()


def encrypt_pii(raw_key: str, plaintext: str, field: str) -> str:
    """AES-256-GCM with the PII subkey. The field name is bound as AAD so a
    ciphertext cannot be moved from one column to another (e.g. email -> name)."""
    if not plaintext:
        return ""
    nonce = os.urandom(12)
    ct = AESGCM(pii_enc_key(raw_key)).encrypt(nonce, plaintext.encode("utf-8"), b"pii-v2|" + field.encode())
    return PII_PREFIX + base64.b64encode(nonce + ct).decode("ascii")


def decrypt_pii(raw_key: str, token: str, field: str) -> str:
    """Decrypt v2 tokens; fall back to the v1 format for not-yet-migrated rows."""
    if not token:
        return ""
    if token.startswith(PII_PREFIX):
        blob = base64.b64decode(token[len(PII_PREFIX):])
        return AESGCM(pii_enc_key(raw_key)).decrypt(blob[:12], blob[12:], b"pii-v2|" + field.encode()).decode("utf-8")
    blob = base64.b64decode(token)
    return AESGCM(legacy_pii_key(raw_key)).decrypt(blob[:12], blob[12:], None).decode("utf-8")


def email_index(raw_key: str, email: str) -> str:
    if not email:
        return ""
    return hmac.new(pii_index_key(raw_key), email.strip().lower().encode("utf-8"), hashlib.sha256).hexdigest()


# --------------------------------------------------------- RSA key pair ---
def public_key_fingerprint(pub_pem: str) -> str:
    """SHA-256 over the DER SubjectPublicKeyInfo, shown as colon-separated hex
    groups so users can compare it out-of-band (phone, in person)."""
    if not pub_pem:
        return ""
    pub = serialization.load_pem_public_key(pub_pem.encode("ascii"))
    der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    h = hashlib.sha256(der).hexdigest().upper()
    return ":".join(h[i:i + 4] for i in range(0, 32, 4))  # first 128 bits, 8 groups


def _kek(password: str, salt: bytes, iterations: int) -> bytes:
    return PBKDF2HMAC(hashes.SHA256(), 32, salt, iterations).derive(password.encode("utf-8"))


def wrap_private_key(priv_pem: str, password: str, pub_pem: str, iterations: int) -> str:
    """Encrypt the PKCS#8 PEM with a KEK derived from the user's login password.
    AAD = the public key's fingerprint, binding the wrapped key to its own pair.
    Format: pwkek-v1$<iterations>$<b64 salt>$<b64 nonce||ciphertext||tag>"""
    salt = os.urandom(16)
    nonce = os.urandom(12)
    aad = b"rsa-priv-v1|" + public_key_fingerprint(pub_pem).encode()
    ct = AESGCM(_kek(password, salt, iterations)).encrypt(nonce, priv_pem.encode("ascii"), aad)
    return "$".join([PRIVKEY_PREFIX, str(iterations), base64.b64encode(salt).decode(),
                     base64.b64encode(nonce + ct).decode()])


def is_password_wrapped(stored: str) -> bool:
    return stored.startswith(PRIVKEY_PREFIX + "$")


def unwrap_private_key(stored: str, password: str, pub_pem: str, max_iterations: int = 5_000_000):
    """Return the RSA private key object, or raise KeyError_."""
    try:
        prefix, iters, salt_b64, blob_b64 = stored.split("$")
        iterations = int(iters)
        if prefix != PRIVKEY_PREFIX or not (1 <= iterations <= max_iterations):
            raise ValueError("bad header")
        salt, blob = base64.b64decode(salt_b64), base64.b64decode(blob_b64)
        aad = b"rsa-priv-v1|" + public_key_fingerprint(pub_pem).encode()
        pem = AESGCM(_kek(password, salt, iterations)).decrypt(blob[:12], blob[12:], aad)
        return serialization.load_pem_private_key(pem, password=None)
    except Exception as exc:
        raise KeyError_("cannot unwrap private key") from exc


# -------------------------------------------------------------- sharing ---
def sharing_aad(owner_id: int, recipient_id: int, file_id: int, request_id: int) -> bytes:
    """Associated data for the AES-GCM sharing blob. A blob copied into another
    share row (different owner/recipient/file) fails authentication."""
    return f"share-v2|owner={owner_id}|recipient={recipient_id}|file={file_id}|request={request_id}".encode()


def sharing_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def sharing_decrypt(key: bytes, blob: bytes, aad: bytes | None) -> bytes:
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)


# ------------------------------------------------------------ migration ---
def migrate_pii(conn, raw_key: str) -> int:
    """Re-encrypt v1 PII rows under the v2 subkey and rebuild the email index.
    Idempotent: rows already carrying the v2 key ID are skipped. Returns rows changed."""
    changed = 0
    rows = conn.execute("SELECT id, full_name, email, date_of_birth FROM users").fetchall()
    for r in rows:
        vals = {"full_name": r["full_name"], "email": r["email"], "date_of_birth": r["date_of_birth"]}
        if all((not v) or v.startswith(PII_PREFIX) for v in vals.values()):
            continue
        plain = {k: decrypt_pii(raw_key, v, k) for k, v in vals.items()}
        conn.execute(
            "UPDATE users SET full_name = ?, email = ?, date_of_birth = ?, email_hash = ? WHERE id = ?",
            (encrypt_pii(raw_key, plain["full_name"], "full_name"),
             encrypt_pii(raw_key, plain["email"], "email"),
             encrypt_pii(raw_key, plain["date_of_birth"], "date_of_birth"),
             email_index(raw_key, plain["email"]), r["id"]))
        changed += 1
    return changed

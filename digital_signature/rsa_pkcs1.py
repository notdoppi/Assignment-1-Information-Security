"""RSASSA-PKCS1-v1_5 (RFC 8017) signing and verification, written by hand.

A signature is the message digest, wrapped in a fixed padding, "encrypted"
with the private key. Only hashing (hashlib) and key generation / parsing
(cryptography) come from libraries.
"""
from __future__ import annotations

import hashlib
import hmac
import math
import secrets

# DER prefix of DigestInfo for each hash (RFC 8017, section 9.2 note 1)
DIGEST_INFO = {
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}


def emsa_encode(message: bytes, key_len: int, hash_name: str = "sha256") -> bytes:
    """00 01 FF..FF 00 || DigestInfo || H(message)"""
    t = DIGEST_INFO[hash_name] + hashlib.new(hash_name, message).digest()
    if key_len < len(t) + 11:
        raise ValueError("RSA key too short for this hash")
    return b"\x00\x01" + b"\xff" * (key_len - len(t) - 3) + b"\x00" + t


def sign(private_key, message: bytes) -> bytes:
    numbers = private_key.private_numbers()
    n, e = numbers.public_numbers.n, numbers.public_numbers.e
    k = (n.bit_length() + 7) // 8
    m = int.from_bytes(emsa_encode(message, k), "big")

    # Blinding: the private exponentiation never sees the real message, which
    # hides timing information about the key.
    while True:
        r = secrets.randbelow(n - 2) + 2
        if math.gcd(r, n) == 1:
            break
    blinded = (m * pow(r, e, n)) % n

    # Chinese Remainder Theorem (about 3-4x faster than pow(x, d, n))
    p, q = numbers.p, numbers.q
    s1 = pow(blinded, numbers.dmp1, p)
    s2 = pow(blinded, numbers.dmq1, q)
    h = (numbers.iqmp * (s1 - s2)) % p
    s = ((s2 + h * q) * pow(r, -1, n)) % n

    # Never release a faulty CRT result (it would leak a prime factor).
    if pow(s, e, n) != m:
        raise RuntimeError("RSA self-check failed")
    return s.to_bytes(k, "big")


def verify(public_key, message: bytes, signature: bytes, hash_name: str = "sha256") -> bool:
    numbers = public_key.public_numbers()
    n, e = numbers.n, numbers.e
    k = (n.bit_length() + 7) // 8
    s = int.from_bytes(signature, "big")
    if len(signature) != k or s >= n:
        return False
    recovered = pow(s, e, n).to_bytes(k, "big")
    # Compare the WHOLE encoded block instead of parsing it, which rules out
    # Bleichenbacher-style forgeries that hide garbage after the digest.
    return hmac.compare_digest(recovered, emsa_encode(message, k, hash_name))

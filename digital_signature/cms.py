"""CMS / PKCS#7 detached SignedData (RFC 5652): build and verify.

This is the container that PDF readers expect inside the signature
dictionary's /Contents entry.
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding

from . import asn1, rsa_pkcs1

OID_DATA = "1.2.840.113549.1.7.1"
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_SIGNING_TIME = "1.2.840.113549.1.9.5"
OID_SIGNING_CERT_V2 = "1.2.840.113549.1.9.16.2.47"
OID_RSA = "1.2.840.113549.1.1.1"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
HASH_OIDS = {OID_SHA256: "sha256", "2.16.840.1.101.3.4.2.2": "sha384",
             "2.16.840.1.101.3.4.2.3": "sha512"}
RSA_SIGNATURE_OIDS = {OID_RSA, "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12",
                      "1.2.840.113549.1.1.13"}


class CMSError(ValueError):
    pass


def _algorithm(dotted: str) -> bytes:
    return asn1.sequence(asn1.oid(dotted), asn1.null())


def _attribute(dotted: str, value: bytes) -> bytes:
    return asn1.sequence(asn1.oid(dotted), asn1.set_of(value))


def _time(moment: datetime) -> bytes:
    moment = moment.astimezone(timezone.utc)
    if moment.year < 2050:
        return asn1.tlv(asn1.UTC_TIME, moment.strftime("%y%m%d%H%M%SZ").encode())
    return asn1.tlv(asn1.GENERALIZED_TIME, moment.strftime("%Y%m%d%H%M%SZ").encode())


def build_signed_data(content: bytes, private_key, certificate: x509.Certificate,
                      signing_time: datetime) -> bytes:
    """Return a DER ContentInfo holding a detached signature over ``content``."""
    cert_der = certificate.public_bytes(Encoding.DER)
    attributes = asn1.set_of(
        _attribute(OID_CONTENT_TYPE, asn1.oid(OID_DATA)),
        _attribute(OID_MESSAGE_DIGEST, asn1.octet_string(hashlib.sha256(content).digest())),
        _attribute(OID_SIGNING_TIME, _time(signing_time)),
        # binds the signature to exactly this certificate
        _attribute(OID_SIGNING_CERT_V2, asn1.sequence(asn1.sequence(asn1.sequence(
            asn1.octet_string(hashlib.sha256(cert_der).digest()))))),
    )
    # The signature covers the attributes encoded as a SET (tag 0x31); inside
    # SignerInfo the same bytes are stored with the IMPLICIT [0] tag.
    signature = rsa_pkcs1.sign(private_key, attributes)

    signer_info = asn1.sequence(
        asn1.integer(1),
        asn1.sequence(certificate.issuer.public_bytes(), asn1.integer(certificate.serial_number)),
        _algorithm(OID_SHA256),
        bytes([asn1.CONTEXT_0]) + attributes[1:],
        _algorithm(OID_RSA),
        asn1.octet_string(signature),
    )
    signed_data = asn1.sequence(
        asn1.integer(1),
        asn1.set_of(_algorithm(OID_SHA256)),
        asn1.sequence(asn1.oid(OID_DATA)),          # detached: no eContent
        asn1.tlv(asn1.CONTEXT_0, cert_der),
        asn1.set_of(signer_info),
    )
    return asn1.sequence(asn1.oid(OID_SIGNED_DATA), asn1.tlv(asn1.CONTEXT_0, signed_data))


@dataclass
class CMSResult:
    certificate: x509.Certificate
    signing_time: datetime | None
    digest_ok: bool       # document bytes match the signed messageDigest
    signature_ok: bool    # RSA signature over the attributes is genuine


def verify_signed_data(der: bytes, content: bytes) -> CMSResult:
    try:
        return _verify(der, content)
    except CMSError:
        raise
    except Exception as exc:  # any malformed structure is simply "invalid"
        raise CMSError("Struktur CMS/PKCS#7 rusak atau tidak didukung.") from exc


def _verify(der: bytes, content: bytes) -> CMSResult:
    content_type, wrapper = asn1.parse(der).children()[:2]
    if content_type.as_oid() != OID_SIGNED_DATA:
        raise CMSError("Bukan CMS SignedData.")
    fields = wrapper.children()[0].children()
    certificates = []
    for node in fields[3:-1]:
        if node.tag == asn1.CONTEXT_0:
            certificates = node.children()
    signers = fields[-1].children()
    if len(signers) != 1:
        raise CMSError("Hanya satu penanda tangan per tanda tangan yang didukung.")

    info = signers[0].children()
    issuer, serial = info[1].children()
    hash_name = HASH_OIDS.get(info[2].children()[0].as_oid())
    if hash_name is None:
        raise CMSError("Algoritma hash tidak didukung (hanya SHA-2).")
    if info[3].tag != asn1.CONTEXT_0:
        raise CMSError("Tanda tangan tanpa signed attributes tidak didukung.")
    if info[4].children()[0].as_oid() not in RSA_SIGNATURE_OIDS:
        raise CMSError("Hanya tanda tangan RSA PKCS#1 v1.5 yang didukung.")
    signature = info[5].value

    certificate = cert_der = None
    for node in certificates:
        candidate = x509.load_der_x509_certificate(node.raw)
        if candidate.serial_number == serial.as_int() and candidate.issuer.public_bytes() == issuer.raw:
            certificate, cert_der = candidate, node.raw
    if certificate is None:
        raise CMSError("Sertifikat penanda tangan tidak ada di dalam tanda tangan.")
    public_key = certificate.public_key()
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise CMSError("Kunci publik bukan RSA.")

    attributes = {}
    for attr in info[3].children():
        name, values = attr.children()
        if name.as_oid() in attributes:
            raise CMSError("Atribut bertanda tangan ganda.")
        attributes[name.as_oid()] = values.children()[0]

    if attributes[OID_CONTENT_TYPE].as_oid() != OID_DATA:
        raise CMSError("contentType tidak sesuai.")
    digest_ok = hmac.compare_digest(attributes[OID_MESSAGE_DIGEST].value,
                                    hashlib.new(hash_name, content).digest())
    if OID_SIGNING_CERT_V2 in attributes:
        ess = attributes[OID_SIGNING_CERT_V2].children()[0].children()[0].children()
        # first element is the optional hash algorithm; default is SHA-256
        if ess[0].tag == asn1.OCTET_STRING and ess[0].value != hashlib.sha256(cert_der).digest():
            raise CMSError("Sertifikat tidak cocok dengan signingCertificateV2.")

    signing_time = None
    if OID_SIGNING_TIME in attributes:
        node = attributes[OID_SIGNING_TIME]
        fmt = "%y%m%d%H%M%SZ" if node.tag == asn1.UTC_TIME else "%Y%m%d%H%M%SZ"
        signing_time = datetime.strptime(node.value.decode("ascii"), fmt).replace(tzinfo=timezone.utc)

    signed_bytes = bytes([asn1.SET]) + info[3].raw[1:]
    signature_ok = rsa_pkcs1.verify(public_key, signed_bytes, signature, hash_name)
    return CMSResult(certificate, signing_time, digest_ok, signature_ok)

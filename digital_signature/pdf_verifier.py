"""Verify every signature embedded in a PDF.

Four independent questions are answered for each signature:
  1. integrity - do the signed bytes still hash to the signed digest?
  2. authenticity - is the RSA signature genuine for the embedded certificate?
  3. coverage - does the signature cover the whole file (nothing added later)?
  4. identity - is the certificate registered to a user of this application?
"""
from __future__ import annotations

import io
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Callable

from cryptography.x509.oid import NameOID
from pypdf import PdfReader

from . import cms
from .keys import fingerprint
from .pdf_signer import find_signature_dictionaries

# overall status values
UNSIGNED, INVALID, MODIFIED, VALID_UNKNOWN, VALID, ERROR = (
    "unsigned", "invalid", "modified", "valid_unknown", "valid", "error")


@dataclass
class SignatureReport:
    field_name: str
    error: str = ""
    digest_ok: bool = False
    signature_ok: bool = False
    covers_whole_file: bool = False
    certificate_in_period: bool = False
    signer_cn: str = ""
    registered_user: str | None = None
    fingerprint: str = ""
    signing_time: datetime | None = None
    reason: str = ""

    @property
    def crypto_ok(self) -> bool:
        return not self.error and self.digest_ok and self.signature_ok and self.certificate_in_period


@dataclass
class DocumentReport:
    status: str
    signatures: list[SignatureReport]
    message: str = ""


def _signed_content(data: bytes, signature) -> tuple[bytes, bytes, bool]:
    """Validate /ByteRange and return (signed bytes, DER signature, covers all)."""
    byte_range = [int(v) for v in signature["/ByteRange"]]
    if len(byte_range) != 4:
        raise cms.CMSError("ByteRange tidak valid.")
    first, first_len, second, second_len = byte_range
    if first != 0 or not (0 < first_len < second <= len(data)) or second_len < 0 \
            or second + second_len > len(data):
        raise cms.CMSError("ByteRange di luar batas berkas.")
    # The only unsigned bytes allowed are the /Contents hex string itself.
    gap = data[first_len:second]
    if not re.fullmatch(rb"<(?:[0-9A-Fa-f]{2})+>", gap):
        raise cms.CMSError("Celah ByteRange berisi data selain tanda tangan.")
    der = bytes.fromhex(gap[1:-1].decode("ascii"))
    contents = signature["/Contents"]
    declared = getattr(contents, "original_bytes", contents)
    if bytes(declared) != der:
        raise cms.CMSError("ByteRange tidak menunjuk ke /Contents milik tanda tangan ini.")
    content = data[:first_len] + data[second:second + second_len]
    return content, der, second + second_len == len(data)


def _check(data: bytes, name: str, signature, lookup) -> SignatureReport:
    report = SignatureReport(field_name=name)
    try:
        if signature.get("/SubFilter") not in ("/adbe.pkcs7.detached", "/ETSI.CAdES.detached"):
            raise cms.CMSError("Format tanda tangan (SubFilter) tidak didukung.")
        content, der, report.covers_whole_file = _signed_content(data, signature)
        result = cms.verify_signed_data(der, content)
        certificate = result.certificate
        report.digest_ok, report.signature_ok = result.digest_ok, result.signature_ok
        names = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        report.signer_cn = str(names[0].value) if names else "(tanpa nama)"
        report.fingerprint = fingerprint(certificate)
        report.signing_time = result.signing_time
        report.certificate_in_period = result.signing_time is None or (
            certificate.not_valid_before_utc <= result.signing_time <= certificate.not_valid_after_utc)
        report.reason = str(signature.get("/Reason", ""))
        # identity comes from the application's database, never from the PDF
        report.registered_user = lookup(report.fingerprint) if lookup else None
    except cms.CMSError as exc:
        report.error = str(exc)
    except Exception:
        report.error = "Tanda tangan rusak dan tidak dapat dibaca."
    return report


def verify_pdf(data: bytes, lookup: Callable[[str], str | None] | None = None) -> DocumentReport:
    try:
        reader = PdfReader(io.BytesIO(data), strict=False)
        if reader.is_encrypted:
            return DocumentReport(ERROR, [], "PDF yang diproteksi password internal belum didukung.")
        found = find_signature_dictionaries(reader)
    except Exception:
        return DocumentReport(ERROR, [], "PDF rusak dan tidak dapat dibaca.")
    if not found:
        return DocumentReport(UNSIGNED, [], "Tidak ada tanda tangan digital di dalam PDF ini.")

    reports = [_check(data, name, signature, lookup) for name, signature in found]
    if not all(r.crypto_ok for r in reports):
        return DocumentReport(INVALID, reports, "Tanda tangan TIDAK valid: isi atau tanda tangan telah diubah/rusak.")
    # Conservative rule: every signature must cover the file as it is now.
    if not all(r.covers_whole_file for r in reports):
        return DocumentReport(MODIFIED, reports, "Ada perubahan yang ditambahkan SETELAH dokumen ditandatangani.")
    if not all(r.registered_user for r in reports):
        return DocumentReport(VALID_UNKNOWN, reports,
                              "Tanda tangan cocok dengan isi dokumen, tetapi identitas penanda tangan tidak terdaftar di aplikasi ini.")
    return DocumentReport(VALID, reports, "Tanda tangan valid dan dokumen tidak berubah sejak ditandatangani.")

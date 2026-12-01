"""Embed a signature into a PDF with an incremental update.

pypdf is used to read the document and to serialise PDF objects. Appending the
update, reserving the signature space, computing /ByteRange and filling in
/Contents is done here.

The original bytes are never changed: new objects and a new cross-reference
section are appended after them.
"""
from __future__ import annotations

import io
import re
from datetime import datetime, timezone

from pypdf import PdfReader
from pypdf.generic import (ArrayObject, DictionaryObject, IndirectObject, NameObject,
                           NumberObject, TextStringObject)

from . import cms

RESERVED_BYTES = 8192                 # room for the DER signature
BYTE_RANGE_WIDTH = 48                 # fixed width so offsets never move


class SigningError(ValueError):
    """Message is safe to show to the user."""


def _serialize(obj) -> bytes:
    buffer = io.BytesIO()
    obj.write_to_stream(buffer)
    return buffer.getvalue()


def _pdf_date(moment: datetime) -> str:
    return moment.strftime("D:%Y%m%d%H%M%S+00'00'")


def _first_page(catalog) -> IndirectObject:
    node_ref = catalog.raw_get("/Pages")
    for _ in range(64):               # depth limit against cyclic page trees
        node = node_ref.get_object()
        if node.get("/Type") == "/Page" or "/Kids" not in node:
            return node_ref
        node_ref = node["/Kids"].get_object()[0]
    raise SigningError("Struktur halaman PDF tidak valid.")


def has_signature(reader: PdfReader) -> bool:
    return bool(find_signature_dictionaries(reader))


def find_signature_dictionaries(reader: PdfReader) -> list[tuple[str, DictionaryObject]]:
    """Walk the AcroForm field tree and return (field name, signature dict)."""
    catalog = reader.trailer["/Root"]
    if "/AcroForm" not in catalog:
        return []
    found, seen = [], set()
    stack = [(f, None) for f in catalog["/AcroForm"].get_object().get("/Fields", ArrayObject()).get_object()]
    while stack and len(seen) < 10_000:
        ref, inherited_type = stack.pop(0)
        field = ref.get_object()
        if id(field) in seen:
            continue
        seen.add(id(field))
        field_type = field.get("/FT", inherited_type)
        if "/Kids" in field:
            stack.extend((k, field_type) for k in field["/Kids"].get_object())
        if field_type == "/Sig" and "/V" in field:
            value = field["/V"].get_object()
            if "/Contents" in value:
                found.append((str(field.get("/T", "Signature")), value))
    return found


def sign_pdf(data: bytes, private_key, certificate, signer_name: str,
             reason: str = "", signing_time: datetime | None = None) -> bytes:
    try:
        return _sign(data, private_key, certificate, signer_name, reason,
                     signing_time or datetime.now(timezone.utc))
    except SigningError:
        raise
    except Exception as exc:
        raise SigningError("PDF tidak dapat diproses (rusak atau format tidak didukung).") from exc


def _sign(data, private_key, certificate, signer_name, reason, moment) -> bytes:
    if not data.startswith(b"%PDF-"):
        raise SigningError("Berkas bukan PDF yang valid.")
    reader = PdfReader(io.BytesIO(data), strict=False)
    if reader.is_encrypted:
        raise SigningError("PDF yang diproteksi password internal belum didukung.")
    if has_signature(reader):
        raise SigningError("PDF ini sudah memiliki tanda tangan digital.")

    matches = list(re.finditer(rb"startxref\s+(\d+)\s+%%EOF", data))
    if not matches:
        raise SigningError("PDF rusak: startxref tidak ditemukan.")
    previous_xref = int(matches[-1].group(1))
    classic = data[previous_xref:previous_xref + 4] == b"xref"
    if not classic and not re.match(rb"\d+\s+\d+\s+obj", data[previous_xref:previous_xref + 32]):
        raise SigningError("PDF rusak: tabel xref tidak berada di posisi yang tercatat.")

    trailer = reader.trailer
    root_ref = trailer.raw_get("/Root")
    catalog = root_ref.get_object()
    used = [n for table in reader.xref.values() for n in table] + list(reader.xref_objStm)
    next_id = max([int(trailer.get("/Size", 0))] + [n + 1 for n in used])
    sig_id, widget_id = next_id, next_id + 1
    next_id += 2
    sig_ref = IndirectObject(sig_id, 0, reader)
    widget_ref = IndirectObject(widget_id, 0, reader)

    # ---- objects that change -------------------------------------------------
    page_ref = _first_page(catalog)
    page = DictionaryObject(page_ref.get_object())
    annots = ArrayObject(page["/Annots"].get_object() if "/Annots" in page else [])
    annots.append(widget_ref)
    page[NameObject("/Annots")] = annots

    acroform_raw = catalog.raw_get("/AcroForm") if "/AcroForm" in catalog else None
    acroform = DictionaryObject(acroform_raw.get_object() if acroform_raw is not None else {})
    fields = ArrayObject(acroform["/Fields"].get_object() if "/Fields" in acroform else [])
    fields.append(widget_ref)
    acroform[NameObject("/Fields")] = fields
    acroform[NameObject("/SigFlags")] = NumberObject(3)  # SignaturesExist | AppendOnly

    # invisible widget: the page content stays exactly as the owner uploaded it
    widget = DictionaryObject({
        NameObject("/Type"): NameObject("/Annot"),
        NameObject("/Subtype"): NameObject("/Widget"),
        NameObject("/FT"): NameObject("/Sig"),
        NameObject("/T"): TextStringObject(f"HealthVaultSignature{sig_id}"),
        NameObject("/V"): sig_ref,
        NameObject("/P"): page_ref,
        NameObject("/Rect"): ArrayObject([NumberObject(0)] * 4),
        NameObject("/F"): NumberObject(132),             # Print | Locked
    })

    changed = [(widget_id, 0, _serialize(widget)),
               (page_ref.idnum, page_ref.generation, _serialize(page))]
    if isinstance(acroform_raw, IndirectObject):
        changed.append((acroform_raw.idnum, acroform_raw.generation, _serialize(acroform)))
    else:
        new_catalog = DictionaryObject(catalog)
        new_catalog[NameObject("/AcroForm")] = acroform
        changed.append((root_ref.idnum, root_ref.generation, _serialize(new_catalog)))

    # ---- write the increment -------------------------------------------------
    out = bytearray(data)
    if not out.endswith(b"\n"):
        out += b"\n"
    offsets: dict[int, tuple[int, int]] = {}

    offsets[sig_id] = (len(out), 0)
    out += b"%d 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached\n" % sig_id
    out += b"/ByteRange "
    byte_range_at = len(out)
    out += b" " * BYTE_RANGE_WIDTH + b"\n/Contents "
    contents_start = len(out)
    out += b"<" + b"0" * (RESERVED_BYTES * 2) + b">"
    contents_end = len(out)
    out += b"\n/M " + _serialize(TextStringObject(_pdf_date(moment)))
    out += b"\n/Name " + _serialize(TextStringObject(signer_name))
    if reason:
        out += b"\n/Reason " + _serialize(TextStringObject(reason))
    out += b"\n>>\nendobj\n"

    for number, generation, body in changed:
        offsets[number] = (len(out), generation)
        out += b"%d %d obj\n" % (number, generation) + body + b"\nendobj\n"

    _write_xref(out, offsets, trailer, root_ref, previous_xref, classic, next_id)

    # ---- fill in ByteRange, then sign everything except the hex string -------
    byte_range = b"[0 %d %d %d]" % (contents_start, contents_end, len(out) - contents_end)
    if len(byte_range) > BYTE_RANGE_WIDTH:
        raise SigningError("PDF terlalu besar.")
    out[byte_range_at:byte_range_at + BYTE_RANGE_WIDTH] = byte_range.ljust(BYTE_RANGE_WIDTH)

    signed_content = bytes(out[:contents_start]) + bytes(out[contents_end:])
    signature = cms.build_signed_data(signed_content, private_key, certificate, moment)
    if len(signature) > RESERVED_BYTES:
        raise SigningError("Tanda tangan melebihi ruang yang disediakan.")
    hex_signature = signature.hex().encode().ljust(RESERVED_BYTES * 2, b"0")
    out[contents_start + 1:contents_end - 1] = hex_signature
    return bytes(out)


def _trailer_entries(trailer, root_ref, previous_xref: int, size: int) -> DictionaryObject:
    entries = DictionaryObject({
        NameObject("/Size"): NumberObject(size),
        NameObject("/Root"): root_ref,
        NameObject("/Prev"): NumberObject(previous_xref),
    })
    for key in ("/Info", "/ID"):
        if key in trailer:
            entries[NameObject(key)] = trailer.raw_get(key)
    return entries


def _runs(numbers: list[int]):
    """Group sorted object numbers into consecutive runs."""
    runs: list[list[int]] = []
    for n in numbers:
        if runs and n == runs[-1][-1] + 1:
            runs[-1].append(n)
        else:
            runs.append([n])
    return runs


def _write_xref(out, offsets, trailer, root_ref, previous_xref, classic, next_id) -> None:
    """Use the same cross-reference style as the original file."""
    start = len(out)
    if classic:
        out += b"xref\n0 1\n0000000000 65535 f \n"
        for run in _runs(sorted(offsets)):
            out += b"%d %d\n" % (run[0], len(run))
            for n in run:
                out += b"%010d %05d n \n" % offsets[n]
        entries = _trailer_entries(trailer, root_ref, previous_xref, next_id)
        out += b"trailer\n" + _serialize(entries) + b"\n"
    else:
        offsets = {**offsets, next_id: (start, 0)}       # the xref stream itself
        runs = _runs(sorted(offsets))
        rows = b"".join(b"\x01" + offsets[n][0].to_bytes(4, "big") + offsets[n][1].to_bytes(2, "big")
                        for run in runs for n in run)
        entries = _trailer_entries(trailer, root_ref, previous_xref, next_id + 1)
        entries[NameObject("/Type")] = NameObject("/XRef")
        entries[NameObject("/W")] = ArrayObject([NumberObject(1), NumberObject(4), NumberObject(2)])
        entries[NameObject("/Index")] = ArrayObject(
            [NumberObject(v) for run in runs for v in (run[0], len(run))])
        entries[NameObject("/Length")] = NumberObject(len(rows))
        out += b"%d 0 obj\n" % next_id + _serialize(entries) + b"\nstream\n" + rows + b"\nendstream\nendobj\n"
    out += b"startxref\n%d\n%%%%EOF\n" % start

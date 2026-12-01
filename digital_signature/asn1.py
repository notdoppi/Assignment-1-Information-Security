"""Minimal DER (ASN.1) encoder/decoder - only what CMS SignedData needs."""
from __future__ import annotations

from dataclasses import dataclass

INTEGER, OCTET_STRING, NULL, OID = 0x02, 0x04, 0x05, 0x06
UTC_TIME, GENERALIZED_TIME = 0x17, 0x18
SEQUENCE, SET = 0x30, 0x31
CONTEXT_0 = 0xA0


class DERError(ValueError):
    pass


# ------------------------------------------------------------------ encoding
def tlv(tag: int, value: bytes) -> bytes:
    n = len(value)
    if n < 0x80:
        length = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + value


def sequence(*items: bytes) -> bytes:
    return tlv(SEQUENCE, b"".join(items))


def set_of(*items: bytes) -> bytes:
    return tlv(SET, b"".join(sorted(items)))  # DER: SET OF is sorted


def integer(value: int) -> bytes:
    if value < 0:
        raise DERError("negative integers are not needed here")
    # one extra bit keeps the sign bit clear
    return tlv(INTEGER, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def octet_string(value: bytes) -> bytes:
    return tlv(OCTET_STRING, value)


def null() -> bytes:
    return tlv(NULL, b"")


def oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    body = bytearray([40 * parts[0] + parts[1]])
    for part in parts[2:]:
        chunk = [part & 0x7F]
        part >>= 7
        while part:
            chunk.append(0x80 | (part & 0x7F))
            part >>= 7
        body.extend(reversed(chunk))
    return tlv(OID, bytes(body))


# ------------------------------------------------------------------ decoding
@dataclass
class Node:
    tag: int
    value: bytes
    raw: bytes  # complete encoding (tag + length + value)

    def children(self) -> list["Node"]:
        if not self.tag & 0x20:
            raise DERError("not a constructed value")
        out, pos = [], 0
        while pos < len(self.value):
            node, pos = _read(self.value, pos)
            out.append(node)
        return out

    def as_int(self) -> int:
        if self.tag != INTEGER:
            raise DERError("expected INTEGER")
        return int.from_bytes(self.value, "big", signed=True)

    def as_oid(self) -> str:
        if self.tag != OID or not self.value:
            raise DERError("expected OBJECT IDENTIFIER")
        parts = [min(self.value[0] // 40, 2)]
        parts.append(self.value[0] - 40 * parts[0])
        acc = 0
        for byte in self.value[1:]:
            acc = (acc << 7) | (byte & 0x7F)
            if not byte & 0x80:
                parts.append(acc)
                acc = 0
        return ".".join(map(str, parts))


def _read(data: bytes, pos: int) -> tuple[Node, int]:
    start = pos
    if pos + 2 > len(data):
        raise DERError("truncated DER")
    tag, first = data[pos], data[pos + 1]
    pos += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            raise DERError("unsupported DER length")  # includes BER indefinite
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    end = pos + length
    if end > len(data):
        raise DERError("truncated DER")
    return Node(tag, data[pos:end], data[start:end]), end


def parse(data: bytes) -> Node:
    """Parse the first DER value; trailing bytes (PDF zero padding) are ignored."""
    return _read(data, 0)[0]

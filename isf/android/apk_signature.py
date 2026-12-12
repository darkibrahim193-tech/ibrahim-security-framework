"""APK cryptographic signature verification (defensive, static only).

Verifies Android APK signatures without executing any APK content,
using only the Python standard library:

* **v1 (JAR signing)** — ``META-INF/MANIFEST.MF`` per-entry digests
  against the actual entry bytes, the ``.SF`` digest-of-manifest and
  per-section digests, and the PKCS#7 ``SignedData`` signature over
  the ``.SF`` file (RSA PKCS#1 v1.5, ECDSA and DSA signers).
* **v2 / v3 / v3.1 (APK Signing Block)** — the block before the ZIP
  Central Directory is located and parsed, the chunked content
  digest is recomputed over the three protected sections, and each
  signer signature over the signed-data blob is checked
  (RSA PKCS#1 v1.5, RSA-PSS, ECDSA and DSA).

X.509 certificates are parsed with a small strict ASN.1/DER reader;
RSA verification uses ``pow()``, ECDSA uses pure-Python elliptic
curve arithmetic for NIST P-256, P-384 and P-521.  A scheme is only
ever reported ``VERIFIED`` when every digest and signature check for
that scheme actually passed; a tampered APK reports ``FAILED`` with
the reason, and an APK with no signature scheme reports plainly as
unsigned.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import mmap
import struct
import zipfile
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

MAX_SIGNING_BLOCK_BYTES = 64 * 1024 * 1024
MAX_CERT_BYTES = 1024 * 1024
MAX_SIGNERS = 32
MAX_MANIFEST_BYTES = 20 * 1024 * 1024
MAX_PKCS7_BYTES = 10 * 1024 * 1024
MAX_APK_ENTRIES = 100_000
MAX_TOTAL_UNCOMPRESSED_BYTES = 1024 * 1024 * 1024
_WEAK_DIGESTS = {"md5", "sha1"}
_CHUNK = 1024 * 1024

_V2_ID = 0x7109871A
_V3_ID = 0xF05368C0
_V31_ID = 0x1B93AD61
# v3 signed-data additional attribute: proof of rotation / signing
# certificate lineage (apksig PROOF_OF_ROTATION_ATTR_ID).
_PROOF_OF_ROTATION_ATTR_ID = 0x3BA06D8C
_MAGIC = b"APK Sig Block 42"

# X.509 signature algorithm OID -> display name (Phase 3 detail).
_SIGNATURE_ALGORITHM_OIDS = {
    "1.2.840.113549.1.1.4": "MD5withRSA",
    "1.2.840.113549.1.1.5": "SHA1withRSA",
    "1.2.840.113549.1.1.11": "SHA256withRSA",
    "1.2.840.113549.1.1.12": "SHA384withRSA",
    "1.2.840.113549.1.1.13": "SHA512withRSA",
    "1.2.840.113549.1.1.14": "SHA224withRSA",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.1": "SHA1withECDSA",
    "1.2.840.10045.4.3.1": "SHA224withECDSA",
    "1.2.840.10045.4.3.2": "SHA256withECDSA",
    "1.2.840.10045.4.3.3": "SHA384withECDSA",
    "1.2.840.10045.4.3.4": "SHA512withECDSA",
    "1.2.840.10040.4.3": "SHA1withDSA",
    "2.16.840.1.101.3.4.3.2": "SHA256withDSA",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}
_WEAK_SIGNATURE_ALGORITHMS = {
    "MD5withRSA", "SHA1withRSA", "SHA1withECDSA", "SHA1withDSA",
}
# Well-known Android debug certificate identity (AOSP debug keystore).
_DEBUG_CERT_MARKERS = ("CN=Android Debug", "O=Android", "C=US")

# APK signature algorithm IDs (v2/v3) -> (kind, hash name)
_SIG_ALGORITHMS = {
    0x0101: ("RSA-PSS", "sha256"),
    0x0102: ("RSA-PSS", "sha512"),
    0x0103: ("RSA", "sha256"),
    0x0104: ("RSA", "sha512"),
    0x0201: ("ECDSA", "sha256"),
    0x0202: ("ECDSA", "sha512"),
    0x0301: ("DSA", "sha256"),
}

_HASH_OIDS = {
    "1.3.14.3.2.26": "sha1",
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
    "1.2.840.113549.2.5": "md5",
}
_RSA_OIDS = {"1.2.840.113549.1.1.1", "1.2.840.113549.1.1.5",
             "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12",
             "1.2.840.113549.1.1.13", "1.2.840.113549.1.1.14"}
_EC_OIDS = {"1.2.840.10045.2.1", "1.2.840.10045.4.1",
            "1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3",
            "1.2.840.10045.4.3.4"}
_DSA_OIDS = {"1.2.840.10040.4.1", "1.2.840.10040.4.3",
             "2.16.840.1.101.3.4.3.2"}
_DIGEST_INFO_PREFIX = {
    "md5": bytes.fromhex("3020300c06082a864886f70d020505000410"),
    "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}
_MANIFEST_DIGEST_ATTRS = {
    "sha-256-digest": "sha256",
    "sha-384-digest": "sha384",
    "sha-512-digest": "sha512",
    "sha1-digest": "sha1",
    "sha-1-digest": "sha1",
    "md5-digest": "md5",
}


class SignatureError(ValueError):
    """Raised when signature structures are malformed."""


# ---------------------------------------------------------------------------
# ASN.1 / DER
# ---------------------------------------------------------------------------

class _Node:
    __slots__ = ("tag", "cls", "constructed", "content", "raw")

    def __init__(self, tag: int, cls: int, constructed: bool,
                 content: bytes, raw: bytes) -> None:
        self.tag = tag
        self.cls = cls
        self.constructed = constructed
        self.content = content
        self.raw = raw

    def children(self) -> list["_Node"]:
        out = []
        data = self.content
        pos = 0
        while pos < len(data):
            node, pos = _parse_der(data, pos)
            out.append(node)
        if len(out) > 4096:
            raise SignatureError("too many ASN.1 elements")
        return out

    def is_seq(self) -> bool:
        return self.cls == 0 and self.tag == 16

    def is_set(self) -> bool:
        return self.cls == 0 and self.tag == 17


def _parse_der(data: bytes, pos: int = 0) -> tuple[_Node, int]:
    start = pos
    if pos + 2 > len(data):
        raise SignatureError("truncated ASN.1")
    first = data[pos]
    cls = first >> 6
    constructed = bool(first & 0x20)
    tag = first & 0x1F
    pos += 1
    if tag == 0x1F:
        tag = 0
        while True:
            if pos >= len(data):
                raise SignatureError("truncated ASN.1 tag")
            byte = data[pos]
            pos += 1
            tag = (tag << 7) | (byte & 0x7F)
            if tag > 0xFFFF:
                raise SignatureError("ASN.1 tag too large")
            if not byte & 0x80:
                break
    if pos >= len(data):
        raise SignatureError("truncated ASN.1 length")
    length_byte = data[pos]
    pos += 1
    if length_byte == 0x80:
        raise SignatureError("indefinite ASN.1 length not accepted")
    if length_byte & 0x80:
        count = length_byte & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            raise SignatureError("bad ASN.1 length")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    else:
        length = length_byte
    if length > len(data) - pos:
        raise SignatureError("ASN.1 length exceeds data")
    content = data[pos:pos + length]
    return _Node(tag, cls, constructed, content,
                 data[start:pos + length]), pos + length


def _oid_text(node: _Node) -> str:
    data = node.content
    if not data:
        raise SignatureError("empty OID")
    parts = [data[0] // 40, data[0] % 40]
    value = 0
    for byte in data[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def _int_value(node: _Node) -> int:
    if not node.content or len(node.content) > 1024:
        raise SignatureError("bad INTEGER")
    return int.from_bytes(node.content, "big", signed=False)


def _bit_string_bytes(node: _Node) -> bytes:
    if not node.content or node.content[0] != 0:
        raise SignatureError("unsupported BIT STRING padding")
    return node.content[1:]


def _string_value(node: _Node) -> str:
    data = node.content
    try:
        if node.tag == 12:      # UTF8String
            return data.decode("utf-8")
        if node.tag == 30:      # BMPString
            return data.decode("utf-16-be")
        if node.tag == 28:      # UniversalString
            return data.decode("utf-32-be")
        return data.decode("latin-1")  # Printable/IA5/Teletex/Visible
    except (UnicodeDecodeError, ValueError):
        return data.decode("latin-1", "replace")


_NAME_OIDS = {
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L",
    "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU",
    "2.5.4.5": "serialNumber", "1.2.840.113549.1.9.1": "emailAddress",
}


def _name_text(node: _Node) -> str:
    parts = []
    for rdn in node.children():
        for atv in rdn.children():
            items = atv.children()
            if len(items) != 2:
                continue
            oid = _oid_text(items[0])
            parts.append("{}={}".format(
                _NAME_OIDS.get(oid, oid), _string_value(items[1])))
    return ", ".join(parts)


def _time_value(node: _Node) -> Optional[datetime]:
    text = node.content.decode("ascii", "replace").strip()
    try:
        if node.tag == 23:  # UTCTime YYMMDDHHMMSSZ
            year = int(text[0:2])
            year += 2000 if year < 50 else 1900
            rest = text[2:]
        else:               # GeneralizedTime YYYYMMDDHHMMSSZ
            year = int(text[0:4])
            rest = text[4:]
        month, day = int(rest[0:2]), int(rest[2:4])
        hour, minute = int(rest[4:6]), int(rest[6:8])
        second = int(rest[8:10]) if rest[8:10].isdigit() else 0
        return datetime(year, month, day, hour, minute, second,
                        tzinfo=timezone.utc)
    except (ValueError, IndexError):
        return None


# ---------------------------------------------------------------------------
# Public keys and signature primitives
# ---------------------------------------------------------------------------

_CURVES = {
    "1.2.840.10045.3.1.7": (  # P-256
        "P-256",
        0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
        0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
        0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551),
    "1.3.132.0.34": (  # P-384
        "P-384",
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC,
        0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
        0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
        0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973),
    "1.3.132.0.35": (  # P-521
        "P-521",
        (1 << 521) - 1,
        (1 << 521) - 4,
        0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00,
        0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66,
        0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650,
        0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409),
}


class _PublicKey:
    def __init__(self, kind: str, spki_der: bytes, **kw: Any) -> None:
        self.kind = kind
        self.spki_der = spki_der
        self.__dict__.update(kw)

    def describe(self) -> tuple[str, str]:
        if self.kind == "RSA":
            return "RSA", "{}-bit".format(self.n.bit_length())
        if self.kind == "ECDSA":
            return "ECDSA", self.curve_name
        if self.kind == "DSA":
            return "DSA", "{}-bit".format(self.p.bit_length())
        return self.kind, ""

    def key_size_bits(self) -> Optional[int]:
        """Public-key size in bits (EC: curve order size)."""
        if self.kind == "RSA":
            return self.n.bit_length()
        if self.kind == "ECDSA":
            return self.order.bit_length()
        if self.kind == "DSA":
            return self.p.bit_length()
        return None


def _parse_spki(der: bytes) -> _PublicKey:
    node, end = _parse_der(der, 0)
    if end != len(der) or not node.is_seq():
        raise SignatureError("bad SubjectPublicKeyInfo")
    items = node.children()
    if len(items) != 2 or not items[0].is_seq():
        raise SignatureError("bad SubjectPublicKeyInfo")
    alg_items = items[0].children()
    oid = _oid_text(alg_items[0])
    key_bytes = _bit_string_bytes(items[1])
    if oid in _RSA_OIDS:
        key_node, kend = _parse_der(key_bytes, 0)
        if kend != len(key_bytes) or not key_node.is_seq():
            raise SignatureError("bad RSA public key")
        nums = key_node.children()
        if len(nums) != 2:
            raise SignatureError("bad RSA public key")
        n, e = _int_value(nums[0]), _int_value(nums[1])
        if n.bit_length() < 512 or e < 3 or e % 2 == 0:
            raise SignatureError("weak RSA public key")
        return _PublicKey("RSA", der, n=n, e=e)
    if oid in _EC_OIDS:
        if len(alg_items) < 2:
            raise SignatureError("EC key without curve")
        curve_oid = _oid_text(alg_items[1])
        if curve_oid not in _CURVES:
            raise SignatureError("unsupported EC curve {}".format(curve_oid))
        name, p, a, b, gx, gy, order = _CURVES[curve_oid]
        if not key_bytes or key_bytes[0] != 0x04:
            raise SignatureError("unsupported EC point form")
        size = (p.bit_length() + 7) // 8
        if len(key_bytes) != 1 + 2 * size:
            raise SignatureError("bad EC point length")
        x = int.from_bytes(key_bytes[1:1 + size], "big")
        y = int.from_bytes(key_bytes[1 + size:], "big")
        if (y * y - (x * x * x + a * x + b)) % p != 0:
            raise SignatureError("EC point not on curve")
        return _PublicKey("ECDSA", der, curve_name=name, p=p, a=a, b=b,
                          gx=gx, gy=gy, order=order, x=x, y=y)
    if oid in _DSA_OIDS:
        if len(alg_items) < 2 or not alg_items[1].is_seq():
            raise SignatureError("DSA key without parameters")
        params = alg_items[1].children()
        if len(params) != 3:
            raise SignatureError("bad DSA parameters")
        p, q, g = (_int_value(params[0]), _int_value(params[1]),
                   _int_value(params[2]))
        y_node, yend = _parse_der(key_bytes, 0)
        if yend != len(key_bytes):
            raise SignatureError("bad DSA public key")
        return _PublicKey("DSA", der, p=p, q=q, g=g, y=_int_value(y_node))
    raise SignatureError("unsupported public key algorithm {}".format(oid))


def _rsa_pkcs1_verify(key: _PublicKey, hash_name: str,
                      message: bytes, signature: bytes) -> bool:
    size = (key.n.bit_length() + 7) // 8
    if len(signature) != size:
        return False
    sig_int = int.from_bytes(signature, "big")
    if sig_int >= key.n:
        return False
    em = pow(sig_int, key.e, key.n).to_bytes(size, "big")
    prefix = _DIGEST_INFO_PREFIX.get(hash_name)
    if prefix is None:
        return False
    digest = hashlib.new(hash_name, message).digest()
    tail = b"\x00" + prefix + digest
    if size < len(tail) + 11:
        return False
    expected = b"\x00\x01" + b"\xff" * (size - len(tail) - 2) + tail
    return hmac.compare_digest(em, expected)


def _mgf1(hash_name: str, seed: bytes, length: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.new(hash_name, seed + struct.pack(">I", counter)).digest()
        counter += 1
    return out[:length]


def _rsa_pss_verify(key: _PublicKey, hash_name: str,
                    message: bytes, signature: bytes) -> bool:
    size = (key.n.bit_length() + 7) // 8
    if len(signature) != size:
        return False
    sig_int = int.from_bytes(signature, "big")
    if sig_int >= key.n:
        return False
    em_bits = key.n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    em = pow(sig_int, key.e, key.n).to_bytes(em_len, "big")
    h_len = hashlib.new(hash_name).digest_size
    salt_len = h_len  # Android: salt length equals digest length
    if em_len < h_len + salt_len + 2 or em[-1] != 0xBC:
        return False
    masked_db, h = em[:em_len - h_len - 1], em[em_len - h_len - 1:-1]
    top_bits = 8 * em_len - em_bits
    if masked_db[0] & (0xFF << (8 - top_bits)):
        return False
    db = bytes(x ^ y for x, y in zip(masked_db, _mgf1(hash_name, h, len(masked_db))))
    db = bytes([db[0] & (0xFF >> top_bits)]) + db[1:]
    if db[:em_len - h_len - salt_len - 2] != b"\x00" * (em_len - h_len - salt_len - 2):
        return False
    if db[em_len - h_len - salt_len - 2] != 0x01:
        return False
    salt = db[-salt_len:]
    m_hash = hashlib.new(hash_name, message).digest()
    expected_h = hashlib.new(hash_name, b"\x00" * 8 + m_hash + salt).digest()
    return hmac.compare_digest(h, expected_h)


def _ec_add(p: int, a: int, p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % p == 0:
        return None
    if p1 == p2:
        slope = (3 * x1 * x1 + a) * pow(2 * y1, -1, p) % p
    else:
        slope = (y2 - y1) * pow((x2 - x1) % p, -1, p) % p
    x3 = (slope * slope - x1 - x2) % p
    return x3, (slope * (x1 - x3) - y1) % p


def _ec_mul(p: int, a: int, scalar: int, point):
    result = None
    addend = point
    while scalar:
        if scalar & 1:
            result = _ec_add(p, a, result, addend)
        addend = _ec_add(p, a, addend, addend)
        scalar >>= 1
    return result


def _ecdsa_verify(key: _PublicKey, hash_name: str,
                  message: bytes, signature: bytes) -> bool:
    try:
        node, end = _parse_der(signature, 0)
        if end != len(signature) or not node.is_seq():
            return False
        nums = node.children()
        if len(nums) != 2:
            return False
        r, s = _int_value(nums[0]), _int_value(nums[1])
    except SignatureError:
        return False
    order = key.order
    if not (1 <= r < order and 1 <= s < order):
        return False
    digest = hashlib.new(hash_name, message).digest()
    z = int.from_bytes(digest, "big")
    excess = len(digest) * 8 - order.bit_length()
    if excess > 0:
        z >>= excess
    w = pow(s, -1, order)
    point = _ec_add(key.p, key.a,
                    _ec_mul(key.p, key.a, z * w % order, (key.gx, key.gy)),
                    _ec_mul(key.p, key.a, r * w % order, (key.x, key.y)))
    return point is not None and point[0] % order == r


def _dsa_verify(key: _PublicKey, hash_name: str,
                message: bytes, signature: bytes) -> bool:
    try:
        node, end = _parse_der(signature, 0)
        if end != len(signature) or not node.is_seq():
            return False
        nums = node.children()
        if len(nums) != 2:
            return False
        r, s = _int_value(nums[0]), _int_value(nums[1])
    except SignatureError:
        return False
    if not (0 < r < key.q and 0 < s < key.q):
        return False
    z = int.from_bytes(hashlib.new(hash_name, message).digest(), "big")
    w = pow(s, -1, key.q)
    u1 = z * w % key.q
    u2 = r * w % key.q
    v = (pow(key.g, u1, key.p) * pow(key.y, u2, key.p) % key.p) % key.q
    return v == r


def _verify_signature(kind: str, key: _PublicKey, hash_name: str,
                      message: bytes, signature: bytes) -> bool:
    if kind == "RSA" and key.kind == "RSA":
        return _rsa_pkcs1_verify(key, hash_name, message, signature)
    if kind == "RSA-PSS" and key.kind == "RSA":
        return _rsa_pss_verify(key, hash_name, message, signature)
    if kind == "ECDSA" and key.kind == "ECDSA":
        return _ecdsa_verify(key, hash_name, message, signature)
    if kind == "DSA" and key.kind == "DSA":
        return _dsa_verify(key, hash_name, message, signature)
    return False


# ---------------------------------------------------------------------------
# X.509 certificate
# ---------------------------------------------------------------------------

def parse_certificate(der: bytes) -> dict[str, Any]:
    """Parse an X.509 certificate DER blob into a report dict.

    Includes the SHA-256 fingerprint, subject, issuer, serial,
    validity window with expired / not-yet-valid flags, and the
    public-key algorithm.  Raises :class:`SignatureError` on
    malformed input.
    """
    if not der or len(der) > MAX_CERT_BYTES:
        raise SignatureError("certificate size out of bounds")
    node, end = _parse_der(der, 0)
    if end != len(der) or not node.is_seq():
        raise SignatureError("bad certificate structure")
    items = node.children()
    if len(items) != 3 or not items[0].is_seq():
        raise SignatureError("bad certificate structure")
    tbs = items[0].children()
    idx = 0
    if tbs and tbs[0].cls == 2 and tbs[0].tag == 0:
        idx = 1  # [0] version
    if len(tbs) < idx + 6:
        raise SignatureError("certificate body too short")
    serial = _int_value(tbs[idx])
    issuer = _name_text(tbs[idx + 2])
    validity = tbs[idx + 3].children()
    if len(validity) != 2:
        raise SignatureError("bad certificate validity")
    not_before = _time_value(validity[0])
    not_after = _time_value(validity[1])
    subject = _name_text(tbs[idx + 4])
    spki_der = tbs[idx + 5].raw
    key = _parse_spki(spki_der)
    alg, detail = key.describe()
    now = datetime.now(timezone.utc)
    # Certificate signature algorithm: outer AlgorithmIdentifier,
    # falling back to the TBS signature field when needed.
    sig_oid = ""
    try:
        outer_alg = items[1].children()
        if outer_alg:
            sig_oid = _oid_text(outer_alg[0])
    except SignatureError:
        sig_oid = ""
    if not sig_oid:
        try:
            tbs_alg = tbs[idx + 1].children()
            if tbs_alg:
                sig_oid = _oid_text(tbs_alg[0])
        except SignatureError:
            sig_oid = ""
    signature_algorithm = _SIGNATURE_ALGORITHM_OIDS.get(
        sig_oid, "OID {}".format(sig_oid) if sig_oid else "unknown")
    is_debug = all(marker in subject for marker in _DEBUG_CERT_MARKERS)
    return {
        "fingerprint_sha256": hashlib.sha256(der).hexdigest(),
        "subject": subject,
        "issuer": issuer,
        "serial": format(serial, "x"),
        "not_before": not_before.isoformat() if not_before else "",
        "not_after": not_after.isoformat() if not_after else "",
        "expired": bool(not_after and now > not_after),
        "not_yet_valid": bool(not_before and now < not_before),
        "validity_days": ((not_after - not_before).days
                          if not_before and not_after else None),
        "public_key_algorithm": alg,
        "public_key_detail": detail,
        "key_size_bits": key.key_size_bits(),
        "signature_algorithm": signature_algorithm,
        "signature_algorithm_oid": sig_oid,
        "weak_signature_algorithm": signature_algorithm
        in _WEAK_SIGNATURE_ALGORITHMS,
        "self_signed": bool(subject and subject == issuer),
        "is_debug_certificate": is_debug,
        "_key": key,
        "_spki_der": spki_der,
        "_der": der,
    }


def _public_cert(cert: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in cert.items() if not k.startswith("_")}


# ---------------------------------------------------------------------------
# v1 (JAR) signing
# ---------------------------------------------------------------------------

def _manifest_sections(data: bytes) -> list[tuple[bytes, dict[str, str]]]:
    """Split a MANIFEST.MF/.SF into (raw section bytes, attributes).

    Raw bytes include the trailing blank line, which is exactly
    what the .SF per-section digest covers.  Continuation lines
    (leading single space) are unfolded for attribute values.
    """
    sections: list[tuple[bytes, dict[str, str]]] = []
    pos = 0
    while pos < len(data):
        end = data.find(b"\r\n\r\n", pos)
        sep = 4
        alt = data.find(b"\n\n", pos)
        if alt != -1 and (end == -1 or alt < end):
            end, sep = alt, 2
        if end == -1:
            raw = data[pos:]
            pos = len(data)
        else:
            raw = data[pos:end + sep]
            pos = end + sep
        if not raw.strip():
            continue
        attrs: dict[str, str] = {}
        last_key: Optional[str] = None
        for line in raw.replace(b"\r\n", b"\n").split(b"\n"):
            if not line:
                continue
            if line.startswith(b" ") and last_key:
                attrs[last_key] += line[1:].decode("utf-8", "replace")
                continue
            if b":" not in line:
                continue
            key, _, value = line.partition(b":")
            last_key = key.decode("ascii", "replace").strip().lower()
            attrs[last_key] = value.decode("utf-8", "replace").strip()
        sections.append((raw, attrs))
    return sections


def _digest_attr(attrs: dict[str, str], suffix: str = "") -> Optional[tuple[str, bytes]]:
    for attr, hash_name in _MANIFEST_DIGEST_ATTRS.items():
        value = attrs.get(attr + suffix)
        if value:
            try:
                return hash_name, base64.b64decode(value, validate=False)
            except (ValueError, base64.binascii.Error):
                return hash_name, b""
    return None


def _parse_pkcs7(der: bytes) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (certificates, signer infos) from a PKCS#7 SignedData."""
    node, end = _parse_der(der, 0)
    if end != len(der) or not node.is_seq():
        raise SignatureError("bad PKCS#7 structure")
    items = node.children()
    if len(items) != 2 or _oid_text(items[0]) != "1.2.840.113549.1.7.2":
        raise SignatureError("not a PKCS#7 SignedData")
    if items[1].cls != 2 or items[1].tag != 0:
        raise SignatureError("bad PKCS#7 content wrapper")
    signed_data = items[1].children()
    if len(signed_data) != 1 or not signed_data[0].is_seq():
        raise SignatureError("bad SignedData")
    fields = signed_data[0].children()
    certs: list[dict[str, Any]] = []
    signers: list[dict[str, Any]] = []
    for field in fields:
        if field.cls == 2 and field.tag == 0:
            # [0] certificates, implicit set of raw cert sequences
            pos = 0
            data = field.content
            while pos < len(data):
                cert_node, pos = _parse_der(data, pos)
                if cert_node.cls == 0 and cert_node.tag == 16:
                    certs.append(parse_certificate(cert_node.raw))
                if len(certs) > MAX_SIGNERS:
                    raise SignatureError("too many certificates")
        elif field.is_set() and field.content:
            # digestAlgorithms set comes before contentInfo; the
            # signerInfos set is the one whose members are sequences
            # ending in an OCTET STRING signature.  Distinguish by
            # position: signerInfos is the last field.
            if field is fields[-1]:
                for info in field.children():
                    signers.append(_parse_signer_info(info))
    if not signers:
        raise SignatureError("PKCS#7 carries no signer")
    return certs, signers


def _parse_signer_info(node: _Node) -> dict[str, Any]:
    items = node.children()
    if len(items) < 5:
        raise SignatureError("bad SignerInfo")
    idx = 1  # skip version
    issuer_serial = None
    if items[idx].is_seq():
        pair = items[idx].children()
        if len(pair) == 2:
            issuer_serial = (_name_text(pair[0]), _int_value(pair[1]))
        idx += 1
    elif items[idx].cls == 2:
        idx += 1  # subject key identifier form
    digest_alg = _oid_text(items[idx].children()[0])
    idx += 1
    auth_attrs = None
    if idx < len(items) and items[idx].cls == 2 and items[idx].tag == 0:
        auth_attrs = items[idx]
        idx += 1
    sig_alg = _oid_text(items[idx].children()[0])
    idx += 1
    signature = items[idx].content  # OCTET STRING
    return {
        "issuer_serial": issuer_serial,
        "digest_oid": digest_alg,
        "sig_oid": sig_alg,
        "auth_attrs": auth_attrs,
        "signature": signature,
    }


def _read_entry_capped(zf: zipfile.ZipFile, info: zipfile.ZipInfo,
                       cap: int, label: str) -> bytes:
    """Stream one entry into memory under a hard cap.

    The declared uncompressed size is checked before any read, and
    the cap is enforced again while streaming, so a lying header
    or a highly compressible entry never allocates past ``cap``.
    """
    if info.file_size > cap:
        raise SignatureError("{} exceeds the size cap".format(label))
    chunks: list[bytes] = []
    total = 0
    with zf.open(info) as handle:
        while True:
            chunk = handle.read(min(_CHUNK, cap + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > cap:
                raise SignatureError("{} exceeds the size cap".format(label))
            chunks.append(chunk)
    return b"".join(chunks)


def _verify_v1(zf: zipfile.ZipFile, names: list[str],
               infos: Optional[list[zipfile.ZipInfo]] = None) -> dict[str, Any]:
    result: dict[str, Any] = {"present": False, "status": "ABSENT",
                              "reason": "", "signers": []}
    sf_names = [n for n in names
                if n.upper().startswith("META-INF/") and n.upper().endswith(".SF")]
    if "META-INF/MANIFEST.MF" not in names or not sf_names:
        return result
    result["present"] = True
    infos = infos if infos is not None else zf.infolist()
    by_name: dict[str, zipfile.ZipInfo] = {}
    duplicate = None
    for info in infos:
        if info.filename in by_name:
            duplicate = info.filename
            break
        by_name[info.filename] = info

    def fail(reason: str) -> dict[str, Any]:
        result["status"] = "FAILED"
        result["reason"] = reason
        return result

    try:
        if duplicate is not None:
            return fail("duplicate ZIP entry: {}".format(duplicate))
        if len(infos) > MAX_APK_ENTRIES:
            return fail("APK entry count exceeds the cap")
        if sum(info.file_size for info in infos) > MAX_TOTAL_UNCOMPRESSED_BYTES:
            return fail("APK uncompressed size exceeds the cap")
        weak_digests: set[str] = set()
        total_hashed = 0
        manifest_data = _read_entry_capped(
            zf, by_name["META-INF/MANIFEST.MF"],
            MAX_MANIFEST_BYTES, "MANIFEST.MF")
        sections = _manifest_sections(manifest_data)
        if not sections:
            return fail("MANIFEST.MF has no sections")
        entry_sections = {}
        for raw, attrs in sections[1:]:
            if "name" in attrs:
                if attrs["name"] in entry_sections:
                    return fail("duplicate MANIFEST.MF section: {}".format(
                        attrs["name"]))
                entry_sections[attrs["name"]] = (raw, attrs)
        # 1. Every manifest-listed entry must exist and digest-match.
        for entry_name, (_raw, attrs) in entry_sections.items():
            found = _digest_attr(attrs)
            if found is None:
                return fail("no digest for entry {}".format(entry_name))
            hash_name, expected = found
            if hash_name in _WEAK_DIGESTS:
                weak_digests.add(hash_name)
            info = by_name.get(entry_name)
            if info is None:
                return fail("manifest entry missing from APK: {}".format(entry_name))
            if info.file_size > MAX_TOTAL_UNCOMPRESSED_BYTES:
                return fail("entry exceeds the size cap: {}".format(entry_name))
            digest = hashlib.new(hash_name)
            entry_total = 0
            with zf.open(info) as handle:
                for chunk in iter(lambda: handle.read(_CHUNK), b""):
                    entry_total += len(chunk)
                    total_hashed += len(chunk)
                    if (entry_total > MAX_TOTAL_UNCOMPRESSED_BYTES
                            or total_hashed > MAX_TOTAL_UNCOMPRESSED_BYTES):
                        return fail("APK uncompressed size exceeds the cap")
                    digest.update(chunk)
            if not hmac.compare_digest(digest.digest(), expected):
                return fail("entry digest mismatch: {}".format(entry_name))
        # 2. Every real entry must be covered by the manifest.
        signature_files = {
            n for n in names
            if n.upper().startswith("META-INF/")
            and n.rsplit(".", 1)[-1].upper() in ("SF", "RSA", "DSA", "EC")
            and n.count("/") == 1}
        for name in names:
            if name.endswith("/") or name == "META-INF/MANIFEST.MF":
                continue
            if name in signature_files:
                continue
            if name not in entry_sections:
                return fail("entry not covered by signature: {}".format(name))

        # 3. Each .SF + PKCS#7 pair must verify.
        all_signers: list[dict[str, Any]] = []
        for sf_name in sf_names:
            base = sf_name[:-3]
            pkcs7_name = next(
                (base + ext for ext in (".RSA", ".DSA", ".EC")
                 if base + ext in names), None)
            if pkcs7_name is None:
                return fail("signature block missing for {}".format(sf_name))
            sf_data = _read_entry_capped(
                zf, by_name[sf_name], MAX_MANIFEST_BYTES, sf_name)
            sf_sections = _manifest_sections(sf_data)
            if not sf_sections:
                return fail("{} has no sections".format(sf_name))
            main_attrs = sf_sections[0][1]
            whole = _digest_attr(main_attrs, "-manifest")
            if whole is not None:
                hash_name, expected = whole
                if hash_name in _WEAK_DIGESTS:
                    weak_digests.add(hash_name)
                if not hmac.compare_digest(
                        hashlib.new(hash_name, manifest_data).digest(), expected):
                    return fail("digest-of-manifest mismatch in {}".format(sf_name))
            main_only = _digest_attr(main_attrs, "-manifest-main-attributes")
            if main_only is not None:
                hash_name, expected = main_only
                if hash_name in _WEAK_DIGESTS:
                    weak_digests.add(hash_name)
                if not hmac.compare_digest(
                        hashlib.new(hash_name, sections[0][0]).digest(), expected):
                    return fail("manifest main-attributes digest mismatch")
            seen_sf_sections: set[str] = set()
            for _raw, attrs in sf_sections[1:]:
                entry_name = attrs.get("name")
                if entry_name in seen_sf_sections:
                    return fail("duplicate .SF section: {}".format(entry_name))
                seen_sf_sections.add(entry_name)
                if not entry_name or entry_name not in entry_sections:
                    return fail(".SF section for unknown entry: {}".format(entry_name))
                found = _digest_attr(attrs)
                if found is None:
                    return fail("no section digest for {}".format(entry_name))
                hash_name, expected = found
                if hash_name in _WEAK_DIGESTS:
                    weak_digests.add(hash_name)
                section_raw = entry_sections[entry_name][0]
                if not hmac.compare_digest(
                        hashlib.new(hash_name, section_raw).digest(), expected):
                    return fail("manifest section digest mismatch: {}".format(entry_name))
            certs, signer_infos = _parse_pkcs7(_read_entry_capped(
                zf, by_name[pkcs7_name], MAX_PKCS7_BYTES, pkcs7_name))
            if not certs:
                return fail("no signer certificate in {}".format(pkcs7_name))
            for info in signer_infos:
                hash_name = _HASH_OIDS.get(info["digest_oid"])
                if hash_name in _WEAK_DIGESTS:
                    weak_digests.add(hash_name)
                if hash_name is None:
                    return fail("unsupported digest algorithm {}".format(info["digest_oid"]))
                cert = certs[0]
                if info["issuer_serial"] is not None:
                    for candidate in certs:
                        if (candidate["issuer"] == info["issuer_serial"][0]
                                and int(candidate["serial"], 16) == info["issuer_serial"][1]):
                            cert = candidate
                            break
                if info["sig_oid"] in _RSA_OIDS:
                    kind = "RSA"
                elif info["sig_oid"] in _EC_OIDS:
                    kind = "ECDSA"
                elif info["sig_oid"] in _DSA_OIDS:
                    kind = "DSA"
                else:
                    return fail("unsupported signature algorithm {}".format(info["sig_oid"]))
                if info["auth_attrs"] is not None:
                    # messageDigest attribute must match the .SF digest,
                    # and the signature covers the DER SET OF attributes.
                    message_digest = None
                    for attr in info["auth_attrs"].children():
                        pair = attr.children()
                        if len(pair) == 2 and _oid_text(pair[0]) == "1.2.840.113549.1.9.4":
                            values = pair[1].children()
                            if values:
                                message_digest = values[0].content
                    if message_digest is None or not hmac.compare_digest(
                            hashlib.new(hash_name, sf_data).digest(), message_digest):
                        return fail("messageDigest attribute mismatch")
                    signed = b"\x31" + info["auth_attrs"].raw[1:]
                else:
                    signed = sf_data
                if not _verify_signature(kind, cert["_key"], hash_name,
                                         signed, info["signature"]):
                    return fail("PKCS#7 signature check failed for {}".format(sf_name))
                all_signers.append(cert)
        result["signers"] = [_public_cert(c) for c in all_signers]
        if weak_digests:
            # Every check passed, but a digest this verdict relies
            # on is MD5/SHA-1 only: report a distinct WEAK verdict,
            # never VERIFIED.
            result["status"] = "WEAK"
            result["reason"] = (
                "signature checks passed relying on weak digest(s) "
                "({}); not reported as verified".format(
                    ", ".join(sorted(weak_digests)).upper()))
            return result
        result["status"] = "VERIFIED"
        result["reason"] = ("{} entries digest-checked, PKCS#7 signature "
                            "verified".format(len(entry_sections)))
        return result
    except SignatureError as exc:
        return fail(str(exc))
    except (KeyError, RuntimeError, zipfile.BadZipFile, zlib.error,
            EOFError, OSError, NotImplementedError) as exc:
        return fail("unreadable signature data: {}".format(exc))


# ---------------------------------------------------------------------------
# v2 / v3 / v3.1 (APK Signing Block)
# ---------------------------------------------------------------------------

def _find_eocd(data: bytes) -> tuple[int, int]:
    """Return (eocd_offset, central_directory_offset)."""
    if len(data) < 22:
        raise SignatureError("file too small for a ZIP archive")
    search_from = max(0, len(data) - (22 + 65536))
    pos = data.rfind(b"PK\x05\x06", search_from)
    while pos != -1:
        if pos + 22 <= len(data):
            comment_len = struct.unpack_from("<H", data, pos + 20)[0]
            if pos + 22 + comment_len == len(data):
                cd_offset = struct.unpack_from("<I", data, pos + 16)[0]
                cd_size = struct.unpack_from("<I", data, pos + 12)[0]
                if cd_offset + cd_size == pos and cd_offset < len(data):
                    return pos, cd_offset
        pos = data.rfind(b"PK\x05\x06", search_from, pos)
    raise SignatureError("ZIP end-of-central-directory not found")


def _signing_block(data: bytes, cd_offset: int) -> Optional[tuple[int, dict[int, bytes]]]:
    """Return (block_start, {id: value}) or None when no block exists."""
    if cd_offset < 32 or data[cd_offset - 16:cd_offset] != _MAGIC:
        return None
    size = struct.unpack_from("<Q", data, cd_offset - 24)[0]
    if size < 24 or size > MAX_SIGNING_BLOCK_BYTES:
        raise SignatureError("APK signing block size out of bounds")
    block_start = cd_offset - (size + 8)
    if block_start < 0:
        raise SignatureError("APK signing block starts before the file")
    leading = struct.unpack_from("<Q", data, block_start)[0]
    if leading != size:
        raise SignatureError("APK signing block size fields disagree")
    pairs: dict[int, bytes] = {}
    pos = block_start + 8
    end = cd_offset - 24
    while pos < end:
        if pos + 12 > end:
            raise SignatureError("truncated signing block pair")
        pair_len = struct.unpack_from("<Q", data, pos)[0]
        if pair_len < 4 or pos + 8 + pair_len > end:
            raise SignatureError("signing block pair length out of bounds")
        pair_id = struct.unpack_from("<I", data, pos + 8)[0]
        pairs[pair_id] = bytes(data[pos + 12:pos + 8 + pair_len])
        pos += 8 + pair_len
    if pos != end:
        raise SignatureError("signing block pairs do not fill the block")
    return block_start, pairs


def _lp_sequence(data: bytes) -> list[bytes]:
    """Split a sequence of uint32-length-prefixed blobs."""
    out = []
    pos = 0
    while pos < len(data):
        if pos + 4 > len(data):
            raise SignatureError("truncated length-prefixed sequence")
        length = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        if length > len(data) - pos:
            raise SignatureError("length-prefixed blob exceeds data")
        out.append(data[pos:pos + length])
        pos += length
        if len(out) > 4096:
            raise SignatureError("too many length-prefixed blobs")
    return out


def _parse_proof_of_rotation(value: bytes) -> list[dict[str, Any]]:
    """Parse a v3 proof-of-rotation (signing certificate lineage).

    The attribute value is a length-prefixed sequence of lineage
    levels, oldest signer first.  Each level carries length-prefixed
    signed data (length-prefixed certificate, then optional uint32
    capability flags), signatures and the level public key.  The
    attribute sits inside the signer signed-data, so it is covered
    by the verified signer signature; the per-level lineage
    signatures themselves are reported, not separately re-verified.
    Raises SignatureError on malformed data (callers treat lineage
    as best-effort detail and never let it change the verdict).
    """
    history: list[dict[str, Any]] = []
    for level_index, level in enumerate(_lp_sequence(value)):
        fields = _lp_sequence(level)
        if not fields:
            raise SignatureError("lineage level is empty")
        signed_data = fields[0]
        if len(signed_data) < 4:
            raise SignatureError("lineage signed data is malformed")
        cert_len = struct.unpack_from("<I", signed_data, 0)[0]
        if 4 + cert_len > len(signed_data):
            raise SignatureError("lineage certificate exceeds signed data")
        cert = parse_certificate(signed_data[4:4 + cert_len])
        rest = signed_data[4 + cert_len:]
        flags = (struct.unpack_from("<I", rest, 0)[0]
                 if len(rest) >= 4 else None)
        entry = _public_cert(cert)
        entry["lineage_level"] = level_index
        entry["lineage_flags"] = flags
        history.append(entry)
        if len(history) > MAX_SIGNERS:
            raise SignatureError("lineage has too many levels")
    return history


def _parse_additional_attributes(blob: bytes) -> dict[int, bytes]:
    """Parse v3 additional attributes: LP entries of uint32 id + value."""
    attributes: dict[int, bytes] = {}
    for entry in _lp_sequence(blob):
        if len(entry) < 4:
            raise SignatureError("additional attribute entry is malformed")
        attr_id = struct.unpack_from("<I", entry, 0)[0]
        attributes[attr_id] = entry[4:]
    return attributes


def _content_digest(data: bytes, block_start: int, cd_offset: int,
                    eocd_offset: int, hash_name: str) -> bytes:
    """Chunked content digest exactly as the v2/v3 spec defines."""
    eocd = bytearray(data[eocd_offset:])
    struct.pack_into("<I", eocd, 16, block_start)
    view = memoryview(data)
    sections = (view[:block_start], view[cd_offset:eocd_offset],
                memoryview(bytes(eocd)))
    chunk_digests = []
    for section in sections:
        for offset in range(0, len(section), _CHUNK) or [0]:
            chunk = section[offset:offset + _CHUNK]
            if not chunk and section:
                continue
            digest = hashlib.new(hash_name)
            digest.update(b"\xa5")
            digest.update(struct.pack("<I", len(chunk)))
            digest.update(chunk)
            chunk_digests.append(digest.digest())
            if not section:
                break
    top = hashlib.new(hash_name)
    top.update(b"\x5a")
    top.update(struct.pack("<I", len(chunk_digests)))
    for digest in chunk_digests:
        top.update(digest)
    return top.digest()


def _verify_block_scheme(data: bytes, block_start: int, cd_offset: int,
                         eocd_offset: int, value: bytes,
                         scheme: str) -> dict[str, Any]:
    result: dict[str, Any] = {"present": True, "status": "FAILED",
                              "reason": "", "signers": []}

    def fail(reason: str) -> dict[str, Any]:
        result["reason"] = reason
        return result

    try:
        # The block value is a length-prefixed sequence of
        # length-prefixed signers.
        outer = _lp_sequence(value)
        signer_blobs = _lp_sequence(outer[0]) if len(outer) == 1 else outer
        if not signer_blobs or len(signer_blobs) > MAX_SIGNERS:
            return fail("signer count out of bounds")
        signers: list[dict[str, Any]] = []
        for blob in signer_blobs:
            fields = _lp_sequence(blob) if scheme == "v2" else None
            if scheme == "v2":
                if len(fields) != 3:
                    return fail("v2 signer structure is malformed")
                signed_data, signatures_blob, public_key = fields
                min_sdk = max_sdk = None
            else:
                # v3/v3.1 signer: LP signed-data, uint32 min SDK,
                # uint32 max SDK, LP signatures, LP public key.
                if len(blob) < 4:
                    return fail("v3 signer structure is malformed")
                sd_len = struct.unpack_from("<I", blob, 0)[0]
                if 4 + sd_len + 8 > len(blob):
                    return fail("v3 signer structure is malformed")
                signed_data = blob[4:4 + sd_len]
                rest = blob[4 + sd_len:]
                min_sdk, max_sdk = struct.unpack_from("<II", rest, 0)
                tail = _lp_sequence(rest[8:])
                if len(tail) != 2:
                    return fail("v3 signer structure is malformed")
                signatures_blob, public_key = tail
            # Signed data: LP digests, LP certificates, [v3: SDK
            # range], LP additional attributes.
            if len(signed_data) < 8:
                return fail("signed data is malformed")
            pos = 0
            parts: list[bytes] = []
            for _ in range(2):
                length = struct.unpack_from("<I", signed_data, pos)[0]
                pos += 4
                if length > len(signed_data) - pos:
                    return fail("signed data is malformed")
                parts.append(signed_data[pos:pos + length])
                pos += length
            digests_blob, certs_blob = parts
            sd_min = sd_max = None
            if scheme != "v2":
                if pos + 8 > len(signed_data):
                    return fail("v3 signed data is malformed")
                sd_min, sd_max = struct.unpack_from("<II", signed_data, pos)
                pos += 8
                if (sd_min, sd_max) != (min_sdk, max_sdk):
                    return fail("v3 SDK range mismatch inside signer")
            cert_blobs = _lp_sequence(certs_blob)
            if not cert_blobs:
                return fail("signer carries no certificate")
            cert = parse_certificate(cert_blobs[0])
            if cert["_spki_der"] != public_key:
                return fail("signer public key does not match certificate")
            # Digests recorded in signed data, by algorithm ID.
            recorded: dict[int, bytes] = {}
            for entry in _lp_sequence(digests_blob):
                if len(entry) < 8:
                    return fail("digest entry is malformed")
                alg_id = struct.unpack_from("<I", entry, 0)[0]
                digest_parts = _lp_sequence(entry[4:])
                if len(digest_parts) != 1:
                    return fail("digest entry is malformed")
                recorded[alg_id] = digest_parts[0]
            # At least one signature must verify, and every
            # signature algorithm used must have a matching
            # content digest that recomputes correctly.
            signature_entries = _lp_sequence(signatures_blob)
            if not signature_entries:
                return fail("signer carries no signature")
            verified_any = False
            for entry in signature_entries:
                if len(entry) < 8:
                    return fail("signature entry is malformed")
                alg_id = struct.unpack_from("<I", entry, 0)[0]
                sig_parts = _lp_sequence(entry[4:])
                if len(sig_parts) != 1:
                    return fail("signature entry is malformed")
                if alg_id not in _SIG_ALGORITHMS:
                    return fail("unsupported signature algorithm 0x{:04x}".format(alg_id))
                kind, hash_name = _SIG_ALGORITHMS[alg_id]
                if alg_id not in recorded:
                    return fail("no content digest for algorithm 0x{:04x}".format(alg_id))
                computed = _content_digest(data, block_start, cd_offset,
                                           eocd_offset, hash_name)
                if not hmac.compare_digest(computed, recorded[alg_id]):
                    return fail("content digest mismatch (APK content was modified)")
                if not _verify_signature(kind, cert["_key"], hash_name,
                                         signed_data, sig_parts[0]):
                    return fail("signer signature check failed")
                verified_any = True
            if not verified_any:
                return fail("no signer signature verified")
            public = _public_cert(cert)
            if scheme != "v2":
                public["min_sdk"] = min_sdk
                public["max_sdk"] = max_sdk
            # Phase 3 detail (best-effort, never changes the verdict):
            # extra certificates form the signer chain, and the v3
            # proof-of-rotation attribute carries signer history.
            chain = []
            for extra_blob in cert_blobs[1:]:
                try:
                    chain.append(_public_cert(parse_certificate(extra_blob)))
                except SignatureError:
                    chain.append({"subject": "(unparsable certificate)",
                                  "fingerprint_sha256":
                                  hashlib.sha256(extra_blob).hexdigest()})
            public["certificate_chain"] = chain
            public["signer_history"] = []
            if scheme != "v2" and pos < len(signed_data):
                try:
                    attr_len = struct.unpack_from("<I", signed_data, pos)[0]
                    if pos + 4 + attr_len <= len(signed_data):
                        attributes = _parse_additional_attributes(
                            signed_data[pos + 4:pos + 4 + attr_len])
                        lineage = attributes.get(_PROOF_OF_ROTATION_ATTR_ID)
                        if lineage is not None:
                            public["signer_history"] = \
                                _parse_proof_of_rotation(lineage)
                except (SignatureError, struct.error):
                    public["signer_history"] = []
            signers.append(public)
        result["signers"] = signers
        result["status"] = "VERIFIED"
        result["reason"] = ("content digest and {} signer signature(s) "
                            "verified".format(len(signers)))
        return result
    except SignatureError as exc:
        return fail(str(exc))


# ---------------------------------------------------------------------------
# Top level
# ---------------------------------------------------------------------------

def verify_apk_signature(apk_path: str | Path) -> dict[str, Any]:
    """Verify every APK signature scheme present in ``apk_path``.

    Returns a dict with per-scheme results (``v1``, ``v2``, ``v3``,
    ``v3_1``), the deduplicated signer certificates, and an overall
    ``status`` of ``VERIFIED`` (signed, and every scheme present
    passed with strong digests), ``WEAK`` (checks passed relying
    on MD5/SHA-1 digests), ``FAILED`` (a present scheme failed a
    check) or ``UNSIGNED``.  Malformed signature data yields ``FAILED`` with a
    reason rather than an exception; a missing file raises
    ``FileNotFoundError``.
    """
    path = Path(apk_path)
    if not path.is_file():
        raise FileNotFoundError("APK not found: {}".format(path))
    # Same 500 MB sanity cap as analyze_apk, checked before the
    # whole file is read into memory (Phase 6 audit).
    if path.stat().st_size > 500 * 1024 * 1024:
        raise ValueError("APK file exceeds the 500 MB limit: {}".format(path))
    schemes: dict[str, dict[str, Any]] = {
        name: {"present": False, "status": "ABSENT", "reason": "",
               "signers": []}
        for name in ("v1", "v2", "v3", "v3_1")
    }
    try:
        with zipfile.ZipFile(path, "r") as zf:
            infos = zf.infolist()
            schemes["v1"] = _verify_v1(zf, zf.namelist(), infos)
    except (zipfile.BadZipFile, zlib.error, EOFError, OSError,
            RuntimeError, NotImplementedError):
        for scheme in schemes.values():
            scheme.update(present=False, status="FAILED",
                          reason="not a valid ZIP/APK file")
        return {"signed": False, "status": "FAILED", "schemes": schemes,
                "signers": [], "signer_count": 0, "signer_history": []}
    # Memory-map instead of reading the whole APK (up to the
    # 500 MB cap) into RAM for the signing-block checks.
    try:
        with open(path, "rb") as handle:
            with mmap.mmap(handle.fileno(), 0,
                           access=mmap.ACCESS_READ) as data:
                try:
                    eocd_offset, cd_offset = _find_eocd(data)
                    block = _signing_block(data, cd_offset)
                except SignatureError as exc:
                    for name in ("v2", "v3", "v3_1"):
                        schemes[name].update(present=True, status="FAILED",
                                             reason=str(exc))
                    block = None
                if block is not None:
                    block_start, pairs = block
                    for name, pair_id in (("v2", _V2_ID), ("v3", _V3_ID),
                                          ("v3_1", _V31_ID)):
                        if pair_id in pairs:
                            schemes[name] = _verify_block_scheme(
                                data, block_start, cd_offset, eocd_offset,
                                pairs[pair_id],
                                "v2" if name == "v2" else "v3")
    except (OSError, ValueError) as exc:
        for name in ("v2", "v3", "v3_1"):
            if schemes[name]["status"] == "ABSENT":
                schemes[name].update(present=True, status="FAILED",
                                     reason="unreadable APK data: {}".format(exc))
    present = [s for s in schemes.values() if s["present"]]
    signers: list[dict[str, Any]] = []
    seen = set()
    for scheme in present:
        for cert in scheme["signers"]:
            if cert["fingerprint_sha256"] not in seen:
                seen.add(cert["fingerprint_sha256"])
                signers.append(cert)
    if not present:
        status = "UNSIGNED"
    elif all(s["status"] == "VERIFIED" for s in present):
        status = "VERIFIED"
    elif any(s["status"] == "FAILED" for s in present):
        status = "FAILED"
    else:
        # Present schemes passed only with weak digests (WEAK).
        status = "WEAK"
    # Signer history (proof of rotation) aggregated across schemes.
    history: list[dict[str, Any]] = []
    history_seen = set()
    for cert in signers:
        for entry in cert.get("signer_history") or []:
            fingerprint = entry.get("fingerprint_sha256", "")
            if fingerprint not in history_seen:
                history_seen.add(fingerprint)
                history.append(entry)
    return {"signed": bool(present), "status": status,
            "schemes": schemes, "signers": signers,
            "signer_count": len(signers), "signer_history": history}

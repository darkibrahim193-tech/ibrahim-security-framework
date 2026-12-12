"""Full binary Android XML (AXML) parser, standard library only.

Parses the compiled ``AndroidManifest.xml`` format produced by aapt:
the file header, string pools (UTF-8 and UTF-16, with styles),
the resource map, namespace start/end chunks, start/end element
chunks with typed attribute values, and CDATA chunks.

Every offset, length and count read from the file is bounds-checked
against the containing chunk and the whole input, and hard caps on
input size, string count, element count, attribute count and tree
depth keep hostile files from exhausting memory or looping forever.
Malformed or truncated input raises :class:`AXMLError` with a clear
message; the parser never guesses at missing data.

The result is a plain JSON-friendly dict::

    {
      "strings": [...],
      "resource_map": [...],
      "namespaces": [{"prefix": ..., "uri": ...}, ...],
      "root": {
        "name": "manifest",
        "namespace": None,
        "prefix": None,
        "line": 2,
        "attributes": [
          {"namespace": ..., "prefix": ..., "name": "package",
           "raw_value": "com.example.app", "value": "com.example.app",
           "type": "string", "resource_id": None},
          ...
        ],
        "children": [...],
        "text": "",
      },
    }
"""

from __future__ import annotations

import struct
from typing import Any, Optional

# Chunk types (ResChunk_header.type).
CHUNK_STRING_POOL = 0x0001
CHUNK_RESOURCE_MAP = 0x0180
CHUNK_NAMESPACE_START = 0x0100
CHUNK_NAMESPACE_END = 0x0101
CHUNK_ELEMENT_START = 0x0102
CHUNK_ELEMENT_END = 0x0103
CHUNK_CDATA = 0x0104
CHUNK_XML = 0x0003

STRING_POOL_UTF8_FLAG = 0x00000100
NO_STRING = 0xFFFFFFFF

# Safety caps. Real manifests are far below every one of these.
MAX_AXML_SIZE = 32 * 1024 * 1024
MAX_STRINGS = 200000
MAX_STRING_CHARS = 1024 * 1024
# Cumulative decoded characters across the whole pool.  Per-string
# caps alone let many offsets alias one long string and amplify a
# small input into tens of millions of decoded characters.
MAX_TOTAL_STRING_CHARS = 8 * 1024 * 1024
MAX_CHUNKS = 200000
MAX_ELEMENTS = 100000
MAX_ATTRIBUTES_PER_ELEMENT = 4096
MAX_DEPTH = 128

# Res_value data types.
TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DIMENSION = 0x05
TYPE_FRACTION = 0x06
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_BOOLEAN = 0x12
TYPE_COLOR_ARGB8 = 0x1C
TYPE_COLOR_RGB8 = 0x1D
TYPE_COLOR_ARGB4 = 0x1E
TYPE_COLOR_RGB4 = 0x1F

_TYPE_NAMES = {
    TYPE_NULL: "null",
    TYPE_REFERENCE: "reference",
    TYPE_ATTRIBUTE: "attribute",
    TYPE_STRING: "string",
    TYPE_FLOAT: "float",
    TYPE_DIMENSION: "dimension",
    TYPE_FRACTION: "fraction",
    TYPE_INT_DEC: "int",
    TYPE_INT_HEX: "hex",
    TYPE_BOOLEAN: "boolean",
    TYPE_COLOR_ARGB8: "color",
    TYPE_COLOR_RGB8: "color",
    TYPE_COLOR_ARGB4: "color",
    TYPE_COLOR_RGB4: "color",
}

_DIMENSION_UNITS = ("px", "dp", "sp", "pt", "in", "mm")
_FRACTION_UNITS = ("%", "%p")
# Android Res_value complex-number radix multipliers.
_RADIX_MULTS = (1.0 / (1 << 8), 1.0 / (1 << 15),
                1.0 / (1 << 23), 1.0 / (1 << 31))


class AXMLError(ValueError):
    """Raised when binary Android XML data is malformed."""


def _u16(data: bytes, pos: int) -> int:
    return struct.unpack_from("<H", data, pos)[0]


def _u32(data: bytes, pos: int) -> int:
    return struct.unpack_from("<I", data, pos)[0]


def _i32(data: bytes, pos: int) -> int:
    return struct.unpack_from("<i", data, pos)[0]


class _StringPool:
    """Decoded string pool plus its resource-id map."""

    def __init__(self, strings: list[str]):
        self.strings = strings
        self.resource_map: list[int] = []

    def get(self, index: int, what: str = "string") -> Optional[str]:
        if index == NO_STRING:
            return None
        if index >= len(self.strings):
            raise AXMLError(
                "{} index {} out of range (pool holds {})".format(
                    what, index, len(self.strings)))
        return self.strings[index]

    def resource_id(self, index: int) -> Optional[int]:
        if index < len(self.resource_map) and self.resource_map[index]:
            return self.resource_map[index]
        return None


def _read_utf8_length(data: bytes, pos: int, end: int) -> tuple[int, int]:
    if pos >= end:
        raise AXMLError("Truncated UTF-8 string length")
    first = data[pos]
    pos += 1
    if first & 0x80:
        if pos >= end:
            raise AXMLError("Truncated UTF-8 string length")
        return ((first & 0x7F) << 8) | data[pos], pos + 1
    return first, pos


def _read_utf16_length(data: bytes, pos: int, end: int) -> tuple[int, int]:
    if pos + 2 > end:
        raise AXMLError("Truncated UTF-16 string length")
    first = _u16(data, pos)
    pos += 2
    if first & 0x8000:
        if pos + 2 > end:
            raise AXMLError("Truncated UTF-16 string length")
        return ((first & 0x7FFF) << 16) | _u16(data, pos), pos + 2
    return first, pos


def _parse_string_pool(data: bytes, start: int, header_size: int,
                       chunk_size: int) -> _StringPool:
    end = start + chunk_size
    if header_size < 28:
        raise AXMLError("String-pool header too small ({} bytes)".format(header_size))
    if start + 28 > end:
        raise AXMLError("Truncated string-pool header")
    string_count = _u32(data, start + 8)
    style_count = _u32(data, start + 12)
    flags = _u32(data, start + 16)
    strings_start = _u32(data, start + 20)
    styles_start = _u32(data, start + 24)
    if string_count > MAX_STRINGS:
        raise AXMLError("String count {} exceeds the {} cap".format(
            string_count, MAX_STRINGS))
    if style_count > MAX_STRINGS:
        raise AXMLError("Style count {} exceeds the {} cap".format(
            style_count, MAX_STRINGS))
    offsets_start = start + header_size
    offsets_end = offsets_start + 4 * (string_count + style_count)
    if offsets_end > end:
        raise AXMLError("String-pool offset table runs past the chunk")
    utf8 = bool(flags & STRING_POOL_UTF8_FLAG)

    strings: list[str] = []
    if string_count:
        if strings_start == 0 or start + strings_start >= end:
            raise AXMLError("String-pool data offset out of range")
    # Cache by pool offset so aliased offsets share one decoded
    # string object instead of decoding a fresh copy each time.
    # The cumulative cap still counts every entry, so a pool that
    # logically expands past the cap is refused cleanly.
    cache: dict[int, str] = {}
    total_chars = 0
    for index in range(string_count):
        rel = _u32(data, offsets_start + 4 * index)
        cached = cache.get(rel)
        if cached is not None:
            total_chars += len(cached)
            if total_chars > MAX_TOTAL_STRING_CHARS:
                raise AXMLError(
                    "String pool decoded size exceeds the {}-character "
                    "cap".format(MAX_TOTAL_STRING_CHARS))
            strings.append(cached)
            continue
        pos = start + strings_start + rel
        if pos >= end:
            raise AXMLError("String {} offset out of range".format(index))
        if utf8:
            char_len, pos = _read_utf8_length(data, pos, end)
            byte_len, pos = _read_utf8_length(data, pos, end)
            if char_len > MAX_STRING_CHARS or byte_len > 4 * MAX_STRING_CHARS:
                raise AXMLError("String {} exceeds the size cap".format(index))
            if pos + byte_len > end:
                raise AXMLError("String {} runs past the chunk".format(index))
            raw = data[pos:pos + byte_len]
            try:
                decoded = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise AXMLError("String {} is not valid UTF-8".format(index)) from exc
        else:
            char_len, pos = _read_utf16_length(data, pos, end)
            if char_len > MAX_STRING_CHARS:
                raise AXMLError("String {} exceeds the size cap".format(index))
            if pos + 2 * char_len > end:
                raise AXMLError("String {} runs past the chunk".format(index))
            raw = data[pos:pos + 2 * char_len]
            try:
                decoded = raw.decode("utf-16-le")
            except UnicodeDecodeError as exc:
                raise AXMLError("String {} is not valid UTF-16".format(index)) from exc
        if len(decoded) > MAX_STRING_CHARS:
            raise AXMLError("String {} exceeds the size cap".format(index))
        total_chars += len(decoded)
        if total_chars > MAX_TOTAL_STRING_CHARS:
            raise AXMLError(
                "String pool decoded size exceeds the {}-character "
                "cap".format(MAX_TOTAL_STRING_CHARS))
        cache[rel] = decoded
        strings.append(decoded)
    if style_count and styles_start:
        # Styles are tolerated, not decoded; their offsets must still
        # land inside the chunk.
        style_offsets = offsets_start + 4 * string_count
        for index in range(style_count):
            rel = _u32(data, style_offsets + 4 * index)
            if start + styles_start + rel >= end:
                raise AXMLError("Style {} offset out of range".format(index))
    return _StringPool(strings)


def _complex_value(data_value: int) -> float:
    signed = struct.unpack("<i", struct.pack("<I", data_value))[0]
    mantissa = signed & ~0xFF
    radix = (data_value >> 4) & 0x3
    return mantissa * _RADIX_MULTS[radix]


def _format_number(value: float) -> str:
    if value == int(value) and abs(value) < 1e15:
        return str(int(value))
    return repr(round(value, 6))


def decode_typed_value(data_type: int, data_value: int,
                       pool: Optional[_StringPool]) -> Any:
    """Decode one Res_value into a JSON-friendly Python value."""
    if data_type == TYPE_NULL:
        return None
    if data_type == TYPE_STRING:
        if pool is None:
            raise AXMLError("String value without a string pool")
        return pool.get(data_value, "string value")
    if data_type == TYPE_REFERENCE:
        return "@0x{:08x}".format(data_value)
    if data_type == TYPE_ATTRIBUTE:
        return "?0x{:08x}".format(data_value)
    if data_type == TYPE_FLOAT:
        return struct.unpack("<f", struct.pack("<I", data_value))[0]
    if data_type == TYPE_DIMENSION:
        unit = data_value & 0xF
        unit_name = _DIMENSION_UNITS[unit] if unit < len(_DIMENSION_UNITS) else "unit{}".format(unit)
        return "{}{}".format(_format_number(_complex_value(data_value)), unit_name)
    if data_type == TYPE_FRACTION:
        unit = data_value & 0xF
        unit_name = _FRACTION_UNITS[unit] if unit < len(_FRACTION_UNITS) else "unit{}".format(unit)
        return "{}{}".format(_format_number(_complex_value(data_value) * 100.0), unit_name)
    if data_type == TYPE_INT_DEC:
        return struct.unpack("<i", struct.pack("<I", data_value))[0]
    if data_type == TYPE_INT_HEX:
        return "0x{:x}".format(data_value)
    if data_type == TYPE_BOOLEAN:
        return data_value != 0
    if data_type == TYPE_COLOR_ARGB8:
        return "#{:08X}".format(data_value)
    if data_type == TYPE_COLOR_RGB8:
        return "#{:06X}".format(data_value & 0xFFFFFF)
    if data_type in (TYPE_COLOR_ARGB4, TYPE_COLOR_RGB4):
        nibbles = [(data_value >> shift) & 0xF for shift in (12, 8, 4, 0)]
        expanded = "".join("{:02X}".format(n * 0x11) for n in nibbles)
        return "#" + (expanded if data_type == TYPE_COLOR_ARGB4 else expanded[2:])
    # Unknown/future types keep their raw payload, clearly labelled
    # by the "type" field the caller records alongside.
    return data_value


def _parse_attribute(data: bytes, pos: int, pool: _StringPool,
                     prefix_by_uri: dict[str, str]) -> dict[str, Any]:
    ns_index = _u32(data, pos)
    name_index = _u32(data, pos + 4)
    raw_index = _u32(data, pos + 8)
    value_size = _u16(data, pos + 12)
    data_type = data[pos + 15]
    data_value = _u32(data, pos + 16)
    if value_size < 8:
        raise AXMLError("Attribute typed-value size {} is invalid".format(value_size))
    namespace = pool.get(ns_index, "attribute namespace")
    name = pool.get(name_index, "attribute name")
    if name is None:
        raise AXMLError("Attribute without a name")
    return {
        "namespace": namespace,
        "prefix": prefix_by_uri.get(namespace) if namespace else None,
        "name": name,
        "raw_value": pool.get(raw_index, "attribute raw value"),
        "value": decode_typed_value(data_type, data_value, pool),
        "type": _TYPE_NAMES.get(data_type, "type-0x{:02x}".format(data_type)),
        "resource_id": pool.resource_id(name_index),
    }


def parse_axml(data: bytes) -> dict[str, Any]:
    """Parse binary Android XML into a structured document dict.

    Raises :class:`AXMLError` (a ValueError) on any malformed,
    truncated or oversized input.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise AXMLError("AXML input must be bytes")
    data = bytes(data)
    if len(data) > MAX_AXML_SIZE:
        raise AXMLError("AXML input exceeds the {} MB cap".format(
            MAX_AXML_SIZE // (1024 * 1024)))
    if len(data) < 8:
        raise AXMLError("Truncated AXML file header")
    file_type, file_header_size, file_size = struct.unpack_from("<HHI", data, 0)
    if file_type != CHUNK_XML:
        raise AXMLError("Not binary Android XML (bad file chunk type 0x{:04x})".format(file_type))
    if file_header_size < 8:
        raise AXMLError("AXML file header size {} is invalid".format(file_header_size))
    if file_size > len(data):
        raise AXMLError("AXML file size {} exceeds the {} bytes available".format(
            file_size, len(data)))
    if file_size < file_header_size:
        raise AXMLError("AXML file size {} is invalid".format(file_size))
    limit = file_size

    pool: Optional[_StringPool] = None
    namespaces: list[dict[str, Any]] = []
    prefix_by_uri: dict[str, str] = {}
    ns_stack: list[tuple[Optional[str], Optional[str]]] = []
    root: Optional[dict[str, Any]] = None
    stack: list[dict[str, Any]] = []
    element_count = 0

    pos = file_header_size
    chunk_count = 0
    while pos < limit:
        chunk_count += 1
        if chunk_count > MAX_CHUNKS:
            raise AXMLError("Chunk count exceeds the {} cap".format(MAX_CHUNKS))
        if pos + 8 > limit:
            raise AXMLError("Truncated chunk header at offset {}".format(pos))
        chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", data, pos)
        if header_size < 8:
            raise AXMLError("Chunk at offset {} has invalid header size {}".format(pos, header_size))
        if chunk_size < header_size:
            raise AXMLError("Chunk at offset {} has invalid size {}".format(pos, chunk_size))
        if pos + chunk_size > limit:
            raise AXMLError("Chunk at offset {} runs past the end of the file".format(pos))
        end = pos + chunk_size

        if chunk_type == CHUNK_STRING_POOL:
            if pool is not None:
                raise AXMLError("Multiple string-pool chunks")
            pool = _parse_string_pool(data, pos, header_size, chunk_size)
        elif chunk_type == CHUNK_RESOURCE_MAP:
            if pool is None:
                raise AXMLError("Resource map before the string pool")
            if (chunk_size - header_size) % 4:
                raise AXMLError("Resource map size is not a multiple of 4")
            count = (chunk_size - header_size) // 4
            if count > MAX_STRINGS:
                raise AXMLError("Resource map exceeds the size cap")
            pool.resource_map = [
                _u32(data, pos + header_size + 4 * i) for i in range(count)]
        elif chunk_type in (CHUNK_NAMESPACE_START, CHUNK_NAMESPACE_END,
                            CHUNK_ELEMENT_START, CHUNK_ELEMENT_END,
                            CHUNK_CDATA):
            if pool is None:
                raise AXMLError("XML node chunk before the string pool")
            if header_size < 16 or pos + 16 > end:
                raise AXMLError("Truncated XML node header at offset {}".format(pos))
            line = _u32(data, pos + 8)
            # comment string index at pos+12 is validated if present.
            pool.get(_u32(data, pos + 12), "comment")
            ext = pos + header_size

            if chunk_type in (CHUNK_NAMESPACE_START, CHUNK_NAMESPACE_END):
                if ext + 8 > end:
                    raise AXMLError("Truncated namespace chunk at offset {}".format(pos))
                prefix = pool.get(_u32(data, ext), "namespace prefix")
                uri = pool.get(_u32(data, ext + 4), "namespace URI")
                if chunk_type == CHUNK_NAMESPACE_START:
                    ns_stack.append((prefix, uri))
                    if uri and prefix:
                        prefix_by_uri[uri] = prefix
                    namespaces.append({"prefix": prefix, "uri": uri})
                else:
                    if not ns_stack:
                        raise AXMLError("Namespace end without a matching start")
                    open_prefix, open_uri = ns_stack.pop()
                    if (open_prefix, open_uri) != (prefix, uri):
                        raise AXMLError("Namespace end does not match its start")
                    if uri and prefix_by_uri.get(uri) == prefix:
                        # Keep the mapping if an outer scope re-declares it.
                        if not any(u == uri for _p, u in ns_stack):
                            del prefix_by_uri[uri]
            elif chunk_type == CHUNK_ELEMENT_START:
                element_count += 1
                if element_count > MAX_ELEMENTS:
                    raise AXMLError("Element count exceeds the {} cap".format(MAX_ELEMENTS))
                if len(stack) >= MAX_DEPTH:
                    raise AXMLError("Element nesting exceeds the {} cap".format(MAX_DEPTH))
                if ext + 20 > end:
                    raise AXMLError("Truncated start-element chunk at offset {}".format(pos))
                ns_index = _u32(data, ext)
                name_index = _u32(data, ext + 4)
                attr_start = _u16(data, ext + 8)
                attr_size = _u16(data, ext + 10)
                attr_count = _u16(data, ext + 12)
                if attr_count > MAX_ATTRIBUTES_PER_ELEMENT:
                    raise AXMLError("Attribute count {} exceeds the cap".format(attr_count))
                if attr_count and attr_size < 20:
                    raise AXMLError("Attribute size {} is invalid".format(attr_size))
                attrs_pos = ext + attr_start
                if attrs_pos < ext or attrs_pos + attr_count * attr_size > end:
                    raise AXMLError("Attributes run past the start-element chunk")
                namespace = pool.get(ns_index, "element namespace")
                name = pool.get(name_index, "element name")
                if name is None:
                    raise AXMLError("Element without a name")
                attributes = [
                    _parse_attribute(data, attrs_pos + i * attr_size,
                                     pool, prefix_by_uri)
                    for i in range(attr_count)
                ]
                element = {
                    "name": name,
                    "namespace": namespace,
                    "prefix": prefix_by_uri.get(namespace) if namespace else None,
                    "line": line,
                    "attributes": attributes,
                    "children": [],
                    "text": "",
                }
                if stack:
                    stack[-1]["children"].append(element)
                elif root is None:
                    root = element
                else:
                    raise AXMLError("Multiple root elements")
                stack.append(element)
            elif chunk_type == CHUNK_ELEMENT_END:
                if ext + 8 > end:
                    raise AXMLError("Truncated end-element chunk at offset {}".format(pos))
                namespace = pool.get(_u32(data, ext), "element namespace")
                name = pool.get(_u32(data, ext + 4), "element name")
                if not stack:
                    raise AXMLError("End element </{}> without a matching start".format(name))
                open_element = stack.pop()
                if open_element["name"] != name or open_element["namespace"] != namespace:
                    raise AXMLError(
                        "End element </{}> does not match <{}>".format(
                            name, open_element["name"]))
            else:  # CDATA
                if ext + 12 > end:
                    raise AXMLError("Truncated CDATA chunk at offset {}".format(pos))
                text = pool.get(_u32(data, ext), "CDATA")
                value_size = _u16(data, ext + 4)
                if value_size < 8:
                    raise AXMLError("CDATA typed-value size {} is invalid".format(value_size))
                # Validate the typed value decodes cleanly too.
                decode_typed_value(data[ext + 7], _u32(data, ext + 8), pool)
                if not stack:
                    raise AXMLError("CDATA outside any element")
                if text:
                    stack[-1]["text"] += text
        else:
            # Unknown chunk types are skipped; their bounds were
            # already validated above.
            pass
        pos = end

    if pool is None:
        raise AXMLError("No string-pool chunk found")
    if stack:
        raise AXMLError("Unclosed element <{}>".format(stack[-1]["name"]))
    if ns_stack:
        raise AXMLError("Unclosed namespace declaration")
    if root is None:
        raise AXMLError("No root element found")
    return {
        "strings": pool.strings,
        "resource_map": pool.resource_map,
        "namespaces": namespaces,
        "root": root,
    }


def extract_strings(data: bytes) -> list[str]:
    """Return just the string-pool strings of a binary XML file."""
    if not isinstance(data, (bytes, bytearray)):
        raise AXMLError("AXML input must be bytes")
    data = bytes(data)
    if len(data) > MAX_AXML_SIZE:
        raise AXMLError("AXML input exceeds the {} MB cap".format(
            MAX_AXML_SIZE // (1024 * 1024)))
    if len(data) < 8:
        raise AXMLError("Truncated AXML file header")
    file_type, file_header_size, file_size = struct.unpack_from("<HHI", data, 0)
    if file_type != CHUNK_XML:
        raise AXMLError("Not binary Android XML (bad file chunk type 0x{:04x})".format(file_type))
    if file_size > len(data) or file_header_size < 8 or file_size < file_header_size:
        raise AXMLError("Invalid AXML file header")
    pos = file_header_size
    while pos + 8 <= file_size:
        chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", data, pos)
        if header_size < 8 or chunk_size < header_size or pos + chunk_size > file_size:
            raise AXMLError("Invalid chunk at offset {}".format(pos))
        if chunk_type == CHUNK_STRING_POOL:
            return _parse_string_pool(data, pos, header_size, chunk_size).strings
        pos += chunk_size
    raise AXMLError("No string-pool chunk found")


def attribute_value(element: dict[str, Any], name: str,
                    namespace: Optional[str] = None) -> Any:
    """Return an attribute's decoded value, or None when absent.

    With ``namespace`` given, an attribute in that namespace wins;
    a same-named attribute with no namespace is the fallback.
    """
    fallback = None
    found_fallback = False
    for attr in element.get("attributes", []):
        if attr["name"] != name:
            continue
        if namespace is not None and attr["namespace"] == namespace:
            return attr["value"]
        if attr["namespace"] is None and not found_fallback:
            fallback = attr["value"]
            found_fallback = True
        elif namespace is None:
            return attr["value"]
    return fallback if found_fallback else None

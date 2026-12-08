"""Tests for the full binary Android XML (AXML) parser.

A synthetic AXML builder constructs real compiled-manifest bytes
(string pools, resource map, namespaces, typed attributes, nested
components with intent filters) so the parser is exercised exactly
the way aapt output exercises it. Malformed inputs must fail with
a clean AXMLError, never a traceback or a hang.
"""

import struct
import zipfile

import pytest

from isf.android import apk_analyze
from isf.android.axml import (
    AXMLError,
    attribute_value,
    decode_typed_value,
    extract_strings,
    parse_axml,
)

ANDROID_NS = "http://schemas.android.com/apk/res/android"
NO_STRING = 0xFFFFFFFF

# Res_value types.
T_NULL, T_REF, T_ATTR, T_STRING, T_FLOAT = 0x00, 0x01, 0x02, 0x03, 0x04
T_DIMEN, T_FRACTION, T_INT, T_HEX, T_BOOL = 0x05, 0x06, 0x10, 0x11, 0x12
T_ARGB8, T_RGB8, T_ARGB4, T_RGB4 = 0x1C, 0x1D, 0x1E, 0x1F


def _pad4(blob: bytes) -> bytes:
    return blob + b"\x00" * ((4 - len(blob) % 4) % 4)


def _encode_utf8_length(value: int) -> bytes:
    if value < 0x80:
        return bytes([value])
    return bytes([0x80 | (value >> 8), value & 0xFF])


def _encode_utf16_length(value: int) -> bytes:
    if value < 0x8000:
        return struct.pack("<H", value)
    return struct.pack("<HH", 0x8000 | (value >> 16), value & 0xFFFF)


class AxmlBuilder:
    """Builds compiled binary XML bytes chunk by chunk."""

    def __init__(self, utf8=False, with_styles=False):
        self.utf8 = utf8
        self.with_styles = with_styles
        self.strings = []
        self._index = {}
        self.resource_ids = {}
        self.chunks = []

    def s(self, value):
        if value is None:
            return NO_STRING
        if value not in self._index:
            self._index[value] = len(self.strings)
            self.strings.append(value)
        return self._index[value]

    def set_resource_id(self, name, resource_id):
        self.resource_ids[self.s(name)] = resource_id

    # -- chunk emitters -------------------------------------------------
    def namespace_start(self, prefix="android", uri=ANDROID_NS):
        body = struct.pack("<II", self.s(prefix), self.s(uri))
        self.chunks.append(self._node(0x0100, body))

    def namespace_end(self, prefix="android", uri=ANDROID_NS):
        body = struct.pack("<II", self.s(prefix), self.s(uri))
        self.chunks.append(self._node(0x0101, body))

    def start(self, name, attrs=(), namespace=None):
        encoded = b""
        for ns, attr_name, raw, data_type, data in attrs:
            if data_type == T_STRING and isinstance(data, str):
                data = self.s(data)
            encoded += struct.pack(
                "<IIIHBBI", self.s(ns), self.s(attr_name), self.s(raw),
                8, 0, data_type, data & 0xFFFFFFFF)
        ext = struct.pack(
            "<IIHHHHHH", self.s(namespace), self.s(name),
            20, 20, len(attrs), 0, 0, 0)
        self.chunks.append(self._node(0x0102, ext + encoded))

    def end(self, name, namespace=None):
        body = struct.pack("<II", self.s(namespace), self.s(name))
        self.chunks.append(self._node(0x0103, body))

    def cdata(self, text):
        body = struct.pack("<I HBBI", self.s(text), 8, 0, T_STRING, self.s(text))
        self.chunks.append(self._node(0x0104, body))

    def element(self, name, attrs=(), children=(), namespace=None, text=None):
        self.start(name, attrs, namespace)
        if text is not None:
            self.cdata(text)
        for child in children:
            child()
        self.end(name, namespace)

    def _node(self, chunk_type, body):
        header_size = 16
        chunk_size = header_size + len(body)
        return (struct.pack("<HHI", chunk_type, header_size, chunk_size)
                + struct.pack("<II", 0, NO_STRING) + body)

    # -- assembly ---------------------------------------------------------
    def _string_pool(self):
        encoded = []
        for value in self.strings:
            if self.utf8:
                raw = value.encode("utf-8")
                blob = (_encode_utf8_length(len(value))
                        + _encode_utf8_length(len(raw)) + raw + b"\x00")
            else:
                blob = (_encode_utf16_length(len(value))
                        + value.encode("utf-16-le") + b"\x00\x00")
            encoded.append(blob)
        header_size = 28
        style_count = 1 if self.with_styles else 0
        strings_start = header_size + 4 * (len(self.strings) + style_count)
        offsets = []
        pos = 0
        body = b""
        for blob in encoded:
            offsets.append(pos)
            padded = _pad4(blob)
            body += padded
            pos += len(padded)
        styles_start = 0
        style_offsets = []
        if self.with_styles:
            styles_start = strings_start + len(body)
            style_offsets = [0]
            # One span record + terminator, as aapt writes.
            body += struct.pack("<III", 0, 0, 1) + struct.pack("<I", NO_STRING)
        flags = 0x100 if self.utf8 else 0
        chunk_size = strings_start + len(body)
        header = struct.pack("<HHI", 0x0001, header_size, chunk_size)
        header += struct.pack("<IIIII", len(self.strings), style_count,
                              flags, strings_start, styles_start)
        header += b"".join(struct.pack("<I", o) for o in offsets)
        header += b"".join(struct.pack("<I", o) for o in style_offsets)
        return header + body

    def _resource_map(self):
        if not self.resource_ids:
            return b""
        count = max(self.resource_ids) + 1
        ids = [self.resource_ids.get(i, 0) for i in range(count)]
        body = b"".join(struct.pack("<I", i) for i in ids)
        return struct.pack("<HHI", 0x0180, 8, 8 + len(body)) + body

    def build(self):
        pool = self._string_pool()
        resource_map = self._resource_map()
        rest = b"".join(self.chunks)
        total = 8 + len(pool) + len(resource_map) + len(rest)
        return struct.pack("<HHI", 0x0003, 8, total) + pool + resource_map + rest


def android_attr(name, raw, data_type, data):
    return (ANDROID_NS, name, raw, data_type, data)


def build_manifest_axml(utf8=False, with_styles=False):
    """A realistic compiled manifest with components and filters."""
    b = AxmlBuilder(utf8=utf8, with_styles=with_styles)
    b.set_resource_id("name", 0x01010003)
    b.set_resource_id("exported", 0x01010010)
    b.namespace_start()

    def intent_filter(actions, categories):
        def emit():
            b.start("intent-filter")
            for action in actions:
                b.element("action", [android_attr("name", action, T_STRING, action)])
            for category in categories:
                b.element("category", [android_attr("name", category, T_STRING, category)])
            b.end("intent-filter")
        return emit

    b.start("manifest", [
        (None, "package", "com.example.axmlapp", T_STRING, "com.example.axmlapp"),
        android_attr("versionCode", None, T_INT, 42),
        android_attr("versionName", "2.5.1", T_STRING, "2.5.1"),
        android_attr("compileSdkVersion", None, T_INT, 34),
    ])
    b.element("uses-sdk", [
        android_attr("minSdkVersion", None, T_INT, 26),
        android_attr("targetSdkVersion", None, T_INT, 34),
    ])
    for perm in ("android.permission.INTERNET",
                 "android.permission.CAMERA",
                 "android.permission.CAMERA"):
        b.element("uses-permission",
                  [android_attr("name", perm, T_STRING, perm)])
    b.element("uses-feature",
              [android_attr("name", "android.hardware.camera", T_STRING,
                            "android.hardware.camera")])
    b.start("application", [
        android_attr("label", None, T_REF, 0x7F010000),
        android_attr("debuggable", None, T_BOOL, 0),
        android_attr("allowBackup", None, T_BOOL, 0xFFFFFFFF),
        android_attr("usesCleartextTraffic", None, T_BOOL, 0),
    ])
    b.element("activity", [
        android_attr("name", ".MainActivity", T_STRING, ".MainActivity"),
        android_attr("exported", None, T_BOOL, 0xFFFFFFFF),
    ], children=[intent_filter(
        ["android.intent.action.MAIN"],
        ["android.intent.category.LAUNCHER"])])
    b.element("service", [
        android_attr("name", ".SyncService", T_STRING, ".SyncService"),
        android_attr("exported", None, T_BOOL, 0),
    ])
    b.element("receiver", [
        android_attr("name", ".BootReceiver", T_STRING, ".BootReceiver"),
    ], children=[intent_filter(
        ["android.intent.action.BOOT_COMPLETED"], [])])
    b.element("provider", [
        android_attr("name", ".DataProvider", T_STRING, ".DataProvider"),
        android_attr("authorities", "com.example.axmlapp.data", T_STRING,
                     "com.example.axmlapp.data"),
    ])
    b.end("application")
    b.end("manifest")
    b.namespace_end()
    return b.build()


# ---------------------------------------------------------------------------
# Happy paths
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("utf8", [False, True])
def test_parse_binary_manifest_full(utf8):
    manifest = apk_analyze.parse_binary_manifest(build_manifest_axml(utf8=utf8))
    assert manifest["package"] == "com.example.axmlapp"
    assert manifest["version_code"] == 42
    assert manifest["version_name"] == "2.5.1"
    assert manifest["compile_sdk"] == "34"
    assert manifest["min_sdk"] == "26"
    assert manifest["target_sdk"] == "34"
    # Duplicate permission de-duplicated, order preserved.
    assert manifest["permissions"] == [
        "android.permission.INTERNET", "android.permission.CAMERA"]
    assert manifest["uses_features"] == ["android.hardware.camera"]
    assert manifest["application_label"] == "@0x7f010000"
    assert manifest["debuggable"] is False
    assert manifest["allow_backup"] is True
    assert manifest["binary_manifest"] is True
    assert manifest["attributes_parsed"] is True
    assert manifest["activities"] == [".MainActivity"]
    assert manifest["services"] == [".SyncService"]
    assert manifest["receivers"] == [".BootReceiver"]
    assert manifest["providers"] == [".DataProvider"]

    by_name = {c["name"]: c for c in manifest["components"]}
    main = by_name[".MainActivity"]
    assert main["exported"] is True
    assert main["exported_effective"] is True
    assert main["intent_filters"][0]["actions"] == ["android.intent.action.MAIN"]
    assert main["intent_filters"][0]["categories"] == [
        "android.intent.category.LAUNCHER"]
    assert by_name[".SyncService"]["exported"] is False
    assert by_name[".SyncService"]["exported_effective"] is False
    boot = by_name[".BootReceiver"]
    assert boot["exported"] is None
    assert boot["exported_effective"] is True  # intent-filter default
    assert by_name[".DataProvider"]["authorities"] == "com.example.axmlapp.data"


def test_parse_axml_document_tree_and_resource_map():
    doc = parse_axml(build_manifest_axml(with_styles=True))
    root = doc["root"]
    assert root["name"] == "manifest"
    assert doc["namespaces"] == [{"prefix": "android", "uri": ANDROID_NS}]
    version = [a for a in root["attributes"] if a["name"] == "versionCode"][0]
    assert version["namespace"] == ANDROID_NS
    assert version["prefix"] == "android"
    assert version["value"] == 42
    assert version["type"] == "int"
    assert attribute_value(root, "package") == "com.example.axmlapp"
    # Resource IDs ride along on the attributes they belong to.
    app = [c for c in root["children"] if c["name"] == "application"][0]
    activity = app["children"][0]
    name_attr = [a for a in activity["attributes"] if a["name"] == "name"][0]
    assert name_attr["resource_id"] == 0x01010003


def test_typed_attribute_values():
    b = AxmlBuilder(utf8=True)
    b.namespace_start()
    float_bits = struct.unpack("<I", struct.pack("<f", 1.5))[0]
    b.element("manifest", [
        (None, "package", "com.example.types", T_STRING, "com.example.types"),
        android_attr("aString", "hello", T_STRING, "hello"),
        android_attr("aInt", None, T_INT, (-7) & 0xFFFFFFFF),
        android_attr("aHex", None, T_HEX, 0xDEAD),
        android_attr("aBool", None, T_BOOL, 0xFFFFFFFF),
        android_attr("aFloat", None, T_FLOAT, float_bits),
        # 16dp: mantissa field 16<<8, radix 0, unit 1 (dp).
        android_attr("aDimen", None, T_DIMEN, (16 << 8) | 1),
        # 50%: complex value 0.5 (mantissa 16384, radix 1), unit 0 (%).
        android_attr("aFraction", None, T_FRACTION, (16384) | (1 << 4)),
        android_attr("aRef", None, T_REF, 0x7F020001),
        android_attr("aAttrRef", None, T_ATTR, 0x01010000),
        android_attr("aArgb8", None, T_ARGB8, 0xFF112233),
        android_attr("aRgb8", None, T_RGB8, 0x00112233),
        android_attr("aArgb4", None, T_ARGB4, 0xF123),
        android_attr("aRgb4", None, T_RGB4, 0xF123),
        android_attr("aNull", None, T_NULL, 0),
    ], text="cdata text")
    b.namespace_end()
    root = parse_axml(b.build())["root"]
    values = {a["name"]: a["value"] for a in root["attributes"]}
    assert values["aString"] == "hello"
    assert values["aInt"] == -7
    assert values["aHex"] == "0xdead"
    assert values["aBool"] is True
    assert values["aFloat"] == 1.5
    assert values["aDimen"] == "16dp"
    assert values["aFraction"] == "50%"
    assert values["aRef"] == "@0x7f020001"
    assert values["aAttrRef"] == "?0x01010000"
    assert values["aArgb8"] == "#FF112233"
    assert values["aRgb8"] == "#112233"
    assert values["aArgb4"] == "#FF112233"
    assert values["aRgb4"] == "#112233"
    assert values["aNull"] is None
    assert root["text"] == "cdata text"


def test_string_pool_encodings_and_long_strings():
    long_text = "x" * 40000  # forces two-unit UTF-16 length
    accented = "caf\u00e9 " * 40  # multi-byte UTF-8, two-byte lengths
    for utf8 in (False, True):
        # UTF-8 pool lengths are 15-bit; UTF-16 carries the long one.
        long_text = "x" * (20000 if utf8 else 40000)
        b = AxmlBuilder(utf8=utf8)
        b.element("manifest", [
            (None, "package", "com.example.pool", T_STRING, "com.example.pool"),
            (None, "long", long_text, T_STRING, long_text),
            (None, "accented", accented, T_STRING, accented),
        ])
        blob = b.build()
        strings = extract_strings(blob)
        assert long_text in strings
        assert accented in strings
        root = parse_axml(blob)["root"]
        assert attribute_value(root, "long") == long_text
        assert attribute_value(root, "accented") == accented


def test_analyze_apk_binary_manifest_integration(tmp_path):
    apk_path = tmp_path / "axml.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", build_manifest_axml(utf8=True))
        zf.writestr("classes.dex", b"\x64\x65\x78\x0a" + b"\x00" * 16)
        zf.writestr("META-INF/CERT.RSA", b"cert-bytes")
    result = apk_analyze.analyze_apk(apk_path)
    assert result["manifest_source"] == "binary-axml"
    assert result["manifest"]["package"] == "com.example.axmlapp"
    assert result["manifest"]["version_code"] == 42
    assert "android.permission.CAMERA" in result["manifest"]["permissions"]
    assert result["permission_classification"]["dangerous_count"] == 1
    details = " ".join(f["detail"] for f in result["findings"])
    assert "parsed in full" in details
    assert "exported component" in details
    assert "presence only" not in details


def test_plain_xml_manifest_enriched():
    text = """<?xml version="1.0" encoding="utf-8"?>
    <manifest xmlns:android="http://schemas.android.com/apk/res/android"
        package="com.example.plain" android:versionCode="7"
        android:versionName="1.0">
      <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="33" />
      <uses-permission android:name="android.permission.INTERNET" />
      <application android:label="Plain" android:allowBackup="false">
        <activity android:name=".MainActivity" android:exported="true">
          <intent-filter>
            <action android:name="android.intent.action.MAIN" />
            <category android:name="android.intent.category.LAUNCHER" />
          </intent-filter>
        </activity>
        <provider android:name=".P" android:authorities="com.example.plain.p" />
      </application>
    </manifest>"""
    manifest = apk_analyze.parse_manifest_xml_text(text)
    assert manifest["version_code"] == 7
    assert manifest["version_name"] == "1.0"
    main = manifest["components"][0]
    assert main["exported"] is True
    assert main["intent_filters"][0]["actions"] == ["android.intent.action.MAIN"]
    assert manifest["components"][1]["authorities"] == "com.example.plain.p"


# ---------------------------------------------------------------------------
# Malformed input fails cleanly
# ---------------------------------------------------------------------------

def test_axml_rejects_bad_magic_and_truncation():
    with pytest.raises(AXMLError):
        parse_axml(b"not-axml-data-at-all")
    with pytest.raises(AXMLError):
        parse_axml(b"")
    blob = build_manifest_axml()
    for cut in (4, 12, 40, len(blob) // 2, len(blob) - 4):
        with pytest.raises(AXMLError):
            parse_axml(blob[:cut])


def test_axml_rejects_oversized_input():
    with pytest.raises(AXMLError):
        parse_axml(b"\x03\x00\x08\x00" + b"\x00" * (33 * 1024 * 1024))


def test_axml_rejects_chunk_overrun():
    blob = bytearray(build_manifest_axml())
    # Inflate the string-pool chunk size past the end of the file.
    struct.pack_into("<I", blob, 8 + 4, len(blob) + 4096)
    with pytest.raises(AXMLError):
        parse_axml(bytes(blob))


def test_axml_rejects_string_index_out_of_range():
    b = AxmlBuilder()
    b.start("manifest", [(None, "package", "com.example.x", T_STRING, "com.example.x")])
    b.end("manifest")
    blob = bytearray(b.build())
    # Point the element name index far outside the pool. The start
    # element chunk is the last-but-one chunk; search for the name
    # index field by rebuilding with a patched attribute instead:
    b2 = AxmlBuilder()
    b2.chunks.append(b2._node(0x0102, struct.pack(
        "<IIHHHHHH", NO_STRING, 9999, 20, 20, 0, 0, 0, 0)))
    b2.chunks.append(b2._node(0x0103, struct.pack("<II", NO_STRING, 9999)))
    with pytest.raises(AXMLError):
        parse_axml(b2.build())
    assert parse_axml(bytes(blob))["root"]["name"] == "manifest"


def test_axml_rejects_mismatched_and_unclosed_elements():
    b = AxmlBuilder()
    b.start("manifest")
    b.end("application")
    with pytest.raises(AXMLError):
        parse_axml(b.build())

    b = AxmlBuilder()
    b.start("manifest")
    with pytest.raises(AXMLError):
        parse_axml(b.build())

    b = AxmlBuilder()
    b.element("manifest")
    b.element("manifest")
    with pytest.raises(AXMLError):
        parse_axml(b.build())


def test_axml_rejects_namespace_mismatch():
    b = AxmlBuilder()
    b.namespace_start()
    b.element("manifest")
    b.namespace_end(prefix="other", uri="http://example.com/other")
    with pytest.raises(AXMLError):
        parse_axml(b.build())


def test_axml_rejects_attribute_overrun():
    b = AxmlBuilder()
    name_index = b.s("manifest")
    # Claim 500 attributes in a chunk that holds none.
    ext = struct.pack("<IIHHHHHH", NO_STRING, name_index, 20, 20, 500, 0, 0, 0)
    b.chunks.append(b._node(0x0102, ext))
    with pytest.raises(AXMLError):
        parse_axml(b.build())


def test_axml_rejects_excessive_depth():
    b = AxmlBuilder()
    for _ in range(200):
        b.start("manifest")
    with pytest.raises(AXMLError):
        parse_axml(b.build())


def test_axml_rejects_bad_string_count():
    blob = bytearray(build_manifest_axml())
    struct.pack_into("<I", blob, 8 + 8, 999999999)  # stringCount
    with pytest.raises(AXMLError):
        parse_axml(bytes(blob))


def test_decode_typed_value_unknown_type_keeps_raw():
    assert decode_typed_value(0x07, 1234, None) == 1234


def test_analyze_apk_malformed_binary_manifest_is_clean(tmp_path):
    apk_path = tmp_path / "broken.apk"
    blob = bytearray(build_manifest_axml())
    struct.pack_into("<I", blob, 8 + 4, len(blob) + 4096)
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", bytes(blob))
        zf.writestr("classes.dex", b"\x64\x65\x78\x0a")
        zf.writestr("META-INF/CERT.RSA", b"cert")
    result = apk_analyze.analyze_apk(apk_path)
    assert result["manifest"] is None
    assert result["manifest_source"] == "unreadable"
    assert any("could not be parsed" in f["detail"] for f in result["findings"])

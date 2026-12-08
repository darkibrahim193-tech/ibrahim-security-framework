"""APK cryptographic signature verification tests.

Fixtures are synthetic signed APKs built in-test with throwaway
test keys (certificates generated with OpenSSL for this suite;
the private numbers below belong to those test certificates only
and sign nothing outside these tests).  v1 JAR signing, v2/v3 APK
Signing Block, RSA PKCS#1 v1.5, RSA-PSS and ECDSA P-256 are all
exercised, plus tamper cases that must FAIL.
"""

import base64
import hashlib
import io
import struct
import zipfile

import pytest

from isf.android import apk_analyze, apk_signature as sig

RSA_CERT = base64.b64decode("MIIDXTCCAkWgAwIBAgIUQCTca+/vZ72g9PhlTOxaFcwipngwDQYJKoZIhvcNAQELBQAwPjEYMBYGA1UEAwwPSVNGIFRlc3QgU2lnbmVyMRUwEwYDVQQKDAxEQVJLIElCUkFISU0xCzAJBgNVBAYTAkJEMB4XDTI2MTIwODEzMjA0NVoXDTM2MTIwNTEzMjA0NVowPjEYMBYGA1UEAwwPSVNGIFRlc3QgU2lnbmVyMRUwEwYDVQQKDAxEQVJLIElCUkFISU0xCzAJBgNVBAYTAkJEMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuZ8yM1MT2am2ufLdxaTkzxls5o40ik4f4rb2rYfxBiWmxBeIs+bFJM6MxKKEJtNboaBo6mmFsClYLhMf5csawgpdCqRIDxvmRS5D+W1ZvjW+fs8ihMvDJUHl+X5wuwZRbUF8go1TwB0eoazrcY2XCRUTILWMK8/bk3zm45XeL76yRIo9i4rarY84+A7EUWpad358lhPsbJ2uZGJJ4nkGZskQHENAuYeztcsK5KBbx7QyWPkmo0INIiyz9YPz+7nQx0ricBsIU0hYBZtqHeeJfF87WeZh1kxpuGEONC+s1uFwuhWcVAmlt0TE570LMWzoZLAiNOsEtVY3GD5WIZTSiwIDAQABo1MwUTAdBgNVHQ4EFgQUNaXRGVV4zwjShEQs5Hrkopc/omwwHwYDVR0jBBgwFoAUNaXRGVV4zwjShEQs5Hrkopc/omwwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEABQeVfK4szD40R2edLrzJyei2qeY6v/kAwbRRIPdyEb8ZvUF+A9d1W0P3CvXq0NgkiidOb5auAzFINiQ+crrtuXsdIEL7j4DU7QNc8SBqSCgsKA81CN9tQEvOb/M49skHI3Hy91A6QuXXAVlg3X0RhhozdxDOBjGy+qyf09HkwVNjoooVShqIaGwrBawYMnDkoiQli4k/zN1yOalSYt6ghMisA4XnXDEGn+EM4B5iao6FEnZcLgWg8MZbJyyNhJf4xabrrsm0xUDHxCrEDdOkwDhDyzBfj9wHRjODt98ojec7Wv+HXWso7nlhL2Wywf7x3i6uHjZn0n+gkhst+G/1Aw==")
EC_CERT = base64.b64decode("MIIBzTCCAXOgAwIBAgIUXssYb5BpmnNDySGvU8k2S2XFb1owCgYIKoZIzj0EAwIwPDEWMBQGA1UEAwwNSVNGIEVDIFNpZ25lcjEVMBMGA1UECgwMREFSSyBJQlJBSElNMQswCQYDVQQGEwJCRDAeFw0yNjEyMDgxMzIwNDVaFw0zNjEyMDUxMzIwNDVaMDwxFjAUBgNVBAMMDUlTRiBFQyBTaWduZXIxFTATBgNVBAoMDERBUksgSUJSQUhJTTELMAkGA1UEBhMCQkQwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQnH4DyIrZ9MrFhMzUmbCtRVAZ2IUJ/0GJ2LWbatqPrLmk7jhpYO+JCgtk10nGO+uIWehpUatkJdw/b2qzJ3+m8o1MwUTAdBgNVHQ4EFgQUM41kHji7Wzn7riZixOr1fSSuosUwHwYDVR0jBBgwFoAUM41kHji7Wzn7riZixOr1fSSuosUwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiA4RAnHpf62pw+RCjLrredRT7fiGB1zvjZ9TfA6CAk8tAIhANqzq6f0VdpZsfrIqLaNogMgQKMRQswoaJAALiHAK55M")
RSA_N = 0xb99f32335313d9a9b6b9f2ddc5a4e4cf196ce68e348a4e1fe2b6f6ad87f10625a6c41788b3e6c524ce8cc4a28426d35ba1a068ea6985b029582e131fe5cb1ac20a5d0aa4480f1be6452e43f96d59be35be7ecf2284cbc32541e5f97e70bb06516d417c828d53c01d1ea1aceb718d9709151320b58c2bcfdb937ce6e395de2fbeb2448a3d8b8adaad8f38f80ec4516a5a777e7c9613ec6c9dae646249e2790666c9101c4340b987b3b5cb0ae4a05bc7b43258f926a3420d222cb3f583f3fbb9d0c74ae2701b08534858059b6a1de7897c5f3b59e661d64c69b8610e342facd6e170ba159c5409a5b744c4e7bd0b316ce864b02234eb04b55637183e562194d28b
RSA_E = 65537
RSA_D = 0x438e790accf5b08660069529b9c125b56a1f8459c52d80f981dded31830469a4526993d72102a045a1170289d366fe0d9f696e45c259f19f5a848a59559cf20425196fc212a7cd13a5a20d033e9526f1107fbe8b65a17348a00f3f1a9194bfdbead3a6a92d1e8a110f10f08a502da4069e30f3fa9f2562e51b6c9debbea3bae420f72be96e798e7c6a01113e82228e278875cd7fb3ac7bda8f7f32a0f29a7f42847b20643830b424a775413e877a30bff1d9acb709941db3724c0cecda710a8753655198f2da8e3d07dbecbae1a413389c07a24ced00eacf91540e0ad0fe9d5b4602d24503a16008f66e452a7cf01460e490fd6821f5c7a42c18de3e560635a1
EC_D = 0x8472120c319b68b65a07acb49ef767c599606af885607b084a0d47e8a3314970

ENTRIES = {
    "AndroidManifest.xml": b"<manifest package='com.example.sig'/>",
    "classes.dex": b"dex\n035\x00" + b"\x00" * 64,
    "res/data.bin": bytes(range(256)) * 4,
}


# -- DER encoding helpers ----------------------------------------------------

def der_len(n):
    if n < 128:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def tlv(tag, content):
    return bytes([tag]) + der_len(len(content)) + content


def seq(*items):
    return tlv(0x30, b"".join(items))


def der_set(*items):
    return tlv(0x31, b"".join(sorted(items)))


def oid(*parts):
    body = bytes([parts[0] * 40 + parts[1]])
    for part in parts[2:]:
        chunk = [part & 0x7F]
        part >>= 7
        while part:
            chunk.append(0x80 | (part & 0x7F))
            part >>= 7
        body += bytes(reversed(chunk))
    return tlv(0x06, body)


def der_int(value):
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return tlv(0x02, raw)


def octet(data):
    return tlv(0x04, data)


def lp(data):
    return struct.pack("<I", len(data)) + data


# -- signing helpers ----------------------------------------------------------

def rsa_sign(hash_name, message):
    prefix = sig._DIGEST_INFO_PREFIX[hash_name]
    tail = b"\x00" + prefix + hashlib.new(hash_name, message).digest()
    size = (RSA_N.bit_length() + 7) // 8
    em = b"\x00\x01" + b"\xff" * (size - len(tail) - 2) + tail
    return pow(int.from_bytes(em, "big"), RSA_D, RSA_N).to_bytes(size, "big")


def rsa_pss_sign(hash_name, message, salt=b"\x42" * 32):
    h_len = hashlib.new(hash_name).digest_size
    salt = salt[:h_len].ljust(h_len, b"\x42")
    size = (RSA_N.bit_length() + 7) // 8
    em_bits = RSA_N.bit_length() - 1
    em_len = (em_bits + 7) // 8
    m_hash = hashlib.new(hash_name, message).digest()
    h = hashlib.new(hash_name, b"\x00" * 8 + m_hash + salt).digest()
    db = b"\x00" * (em_len - h_len - len(salt) - 2) + b"\x01" + salt
    masked = bytes(x ^ y for x, y in zip(db, sig._mgf1(hash_name, h, len(db))))
    top_bits = 8 * em_len - em_bits
    masked = bytes([masked[0] & (0xFF >> top_bits)]) + masked[1:]
    em = masked + h + b"\xbc"
    return pow(int.from_bytes(em, "big"), RSA_D, RSA_N).to_bytes(size, "big")


def ecdsa_sign(hash_name, message, k=0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCD):
    cert = sig.parse_certificate(EC_CERT)
    key = cert["_key"]
    z = int.from_bytes(hashlib.new(hash_name, message).digest(), "big")
    point = sig._ec_mul(key.p, key.a, k, (key.gx, key.gy))
    r = point[0] % key.order
    s = pow(k, -1, key.order) * (z + r * EC_D) % key.order
    return seq(der_int(r), der_int(s))


def zip_bytes(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buffer.getvalue()


# -- v1 fixture ---------------------------------------------------------------

def build_v1_apk(entries=None, tamper_entry=None):
    entries = dict(entries or ENTRIES)
    sections = [b"Manifest-Version: 1.0\r\n\r\n"]
    for name, data in entries.items():
        digest = base64.b64encode(hashlib.sha256(data).digest()).decode()
        sections.append("Name: {}\r\nSHA-256-Digest: {}\r\n\r\n".format(
            name, digest).encode())
    manifest = b"".join(sections)
    sf_sections = [("Signature-Version: 1.0\r\nSHA-256-Digest-Manifest: {}\r\n\r\n"
                    .format(base64.b64encode(
                        hashlib.sha256(manifest).digest()).decode())).encode()]
    for raw, name in zip(sections[1:], entries):
        digest = base64.b64encode(hashlib.sha256(raw).digest()).decode()
        sf_sections.append("Name: {}\r\nSHA-256-Digest: {}\r\n\r\n".format(
            name, digest).encode())
    sf = b"".join(sf_sections)
    cert = sig.parse_certificate(RSA_CERT)
    issuer_node, _ = sig._parse_der(RSA_CERT)
    tbs = issuer_node.children()[0].children()
    issuer_der = tbs[3].raw  # [0]ver, serial, alg, issuer
    signer_info = seq(
        der_int(1),
        seq(issuer_der, der_int(int(cert["serial"], 16))),
        seq(oid(2, 16, 840, 1, 101, 3, 4, 2, 1), tlv(0x05, b"")),
        seq(oid(1, 2, 840, 113549, 1, 1, 1), tlv(0x05, b"")),
        octet(rsa_sign("sha256", sf)),
    )
    pkcs7 = seq(
        oid(1, 2, 840, 113549, 1, 7, 2),
        tlv(0xA0, seq(
            der_int(1),
            der_set(seq(oid(2, 16, 840, 1, 101, 3, 4, 2, 1), tlv(0x05, b""))),
            seq(oid(1, 2, 840, 113549, 1, 7, 1)),
            tlv(0xA0, RSA_CERT),
            der_set(signer_info),
        )),
    )
    final = dict(entries)
    if tamper_entry:
        final[tamper_entry] = b"TAMPERED" + final[tamper_entry][8:]
    final["META-INF/MANIFEST.MF"] = manifest
    final["META-INF/CERT.SF"] = sf
    final["META-INF/CERT.RSA"] = pkcs7
    return zip_bytes(final)


# -- v2/v3 fixture --------------------------------------------------------------

def build_block_apk(scheme="v2", alg_id=0x0103, cert_der=RSA_CERT,
                    sign=None, hash_name="sha256"):
    base = zip_bytes(ENTRIES)
    eocd_offset, cd_offset = sig._find_eocd(base)
    # Signing block placeholder size is fixed first so the content
    # digest can be computed over the final layout.
    def assemble(signed_data, signature, public_key):
        if scheme == "v2":
            signer = lp(signed_data) + lp(lp(struct.pack("<I", alg_id) + lp(signature))) + lp(public_key)
            pair_id = 0x7109871A
        else:
            signer = (lp(signed_data) + struct.pack("<II", 24, 0x7FFFFFFF)
                      + lp(lp(struct.pack("<I", alg_id) + lp(signature)))
                      + lp(public_key))
            pair_id = 0xF05368C0 if scheme == "v3" else 0x1B93AD61
        value = lp(lp(signer))
        pair = struct.pack("<Q", 4 + len(value)) + struct.pack("<I", pair_id) + value
        block_size = len(pair) + 24
        block = (struct.pack("<Q", block_size) + pair
                 + struct.pack("<Q", block_size) + b"APK Sig Block 42")
        eocd = bytearray(base[eocd_offset:])
        struct.pack_into("<I", eocd, 16, cd_offset + len(block))
        return base[:cd_offset] + block + base[cd_offset:eocd_offset] + bytes(eocd), cd_offset

    cert = sig.parse_certificate(cert_der)
    public_key = cert["_spki_der"]
    # Two passes: first with a dummy digest to learn the block size,
    # then with the real content digest (sizes do not change).
    dummy_digest = b"\x00" * hashlib.new(hash_name).digest_size
    def make_signed_data(digest):
        digests = lp(struct.pack("<I", alg_id) + lp(digest))
        certs = lp(cert_der)
        if scheme == "v2":
            return lp(digests) + lp(certs) + lp(b"")
        return (lp(digests) + lp(certs)
                + struct.pack("<II", 24, 0x7FFFFFFF) + lp(b""))
    # ECDSA signature length varies by a byte or two with content,
    # so iterate until the layout size is stable.
    sig_len = 256
    for _ in range(10):
        probe, block_start = assemble(make_signed_data(dummy_digest),
                                      b"\x00" * sig_len, public_key)
        probe_eocd, probe_cd = sig._find_eocd(probe)
        digest = sig._content_digest(probe, block_start, probe_cd,
                                     probe_eocd, hash_name)
        signed_data = make_signed_data(digest)
        signature = sign(signed_data)
        if len(signature) == sig_len:
            final, _ = assemble(signed_data, signature, public_key)
            assert len(final) == len(probe)
            return final
        sig_len = len(signature)
    raise AssertionError("signature length did not stabilise")


# -- tests ----------------------------------------------------------------------

def test_parse_rsa_certificate():
    cert = sig.parse_certificate(RSA_CERT)
    assert "CN=ISF Test Signer" in cert["subject"]
    assert cert["public_key_algorithm"] == "RSA"
    assert cert["public_key_detail"] == "2048-bit"
    assert cert["expired"] is False
    assert len(cert["fingerprint_sha256"]) == 64


def test_parse_ec_certificate():
    cert = sig.parse_certificate(EC_CERT)
    assert cert["public_key_algorithm"] == "ECDSA"
    assert cert["public_key_detail"] == "P-256"


def test_rsa_and_pss_primitives():
    key = sig.parse_certificate(RSA_CERT)["_key"]
    message = b"ISF signature primitive check"
    assert sig._rsa_pkcs1_verify(key, "sha256", message,
                                 rsa_sign("sha256", message))
    assert not sig._rsa_pkcs1_verify(key, "sha256", message + b"!",
                                     rsa_sign("sha256", message))
    assert sig._rsa_pss_verify(key, "sha256", message,
                               rsa_pss_sign("sha256", message))
    assert not sig._rsa_pss_verify(key, "sha256", message + b"!",
                                   rsa_pss_sign("sha256", message))


def test_ecdsa_primitive():
    key = sig.parse_certificate(EC_CERT)["_key"]
    message = b"ISF ECDSA check"
    assert sig._ecdsa_verify(key, "sha256", message,
                             ecdsa_sign("sha256", message))
    assert not sig._ecdsa_verify(key, "sha256", message + b"!",
                                 ecdsa_sign("sha256", message))


def test_v1_signed_apk_verifies(tmp_path):
    path = tmp_path / "v1.apk"
    path.write_bytes(build_v1_apk())
    result = sig.verify_apk_signature(path)
    assert result["status"] == "VERIFIED"
    assert result["schemes"]["v1"]["status"] == "VERIFIED"
    assert result["signers"][0]["subject"].find("ISF Test Signer") >= 0


def test_v1_tampered_entry_fails(tmp_path):
    path = tmp_path / "v1-tampered.apk"
    path.write_bytes(build_v1_apk(tamper_entry="classes.dex"))
    result = sig.verify_apk_signature(path)
    assert result["status"] == "FAILED"
    assert "digest mismatch" in result["schemes"]["v1"]["reason"]


def test_v1_unsigned_entry_fails(tmp_path):
    entries = dict(ENTRIES)
    data = build_v1_apk()
    buffer = io.BytesIO(data)
    out = io.BytesIO()
    with zipfile.ZipFile(buffer) as zin, zipfile.ZipFile(out, "w") as zout:
        for item in zin.infolist():
            zout.writestr(item.filename, zin.read(item.filename))
        zout.writestr("evil.dex", b"payload")
    path = tmp_path / "v1-extra.apk"
    path.write_bytes(out.getvalue())
    result = sig.verify_apk_signature(path)
    assert result["status"] == "FAILED"
    assert "not covered" in result["schemes"]["v1"]["reason"]


@pytest.mark.parametrize("scheme,alg_id,sign,hash_name,cert", [
    ("v2", 0x0103, lambda sd: rsa_sign("sha256", sd), "sha256", RSA_CERT),
    ("v2", 0x0101, lambda sd: rsa_pss_sign("sha256", sd), "sha256", RSA_CERT),
    ("v3", 0x0103, lambda sd: rsa_sign("sha256", sd), "sha256", RSA_CERT),
    ("v3", 0x0201, lambda sd: ecdsa_sign("sha256", sd), "sha256", EC_CERT),
    ("v3_1", 0x0103, lambda sd: rsa_sign("sha256", sd), "sha256", RSA_CERT),
])
def test_block_signed_apk_verifies(tmp_path, scheme, alg_id, sign,
                                   hash_name, cert):
    path = tmp_path / "block.apk"
    path.write_bytes(build_block_apk(scheme, alg_id, cert, sign, hash_name))
    result = sig.verify_apk_signature(path)
    assert result["status"] == "VERIFIED", result
    assert result["schemes"][scheme]["status"] == "VERIFIED"


def test_block_tampered_content_fails(tmp_path):
    data = bytearray(build_block_apk(
        "v2", 0x0103, RSA_CERT, lambda sd: rsa_sign("sha256", sd)))
    data[40] ^= 0xFF  # inside the first ZIP entry area
    path = tmp_path / "tampered.apk"
    path.write_bytes(bytes(data))
    result = sig.verify_apk_signature(path)
    assert result["status"] == "FAILED"
    assert result["schemes"]["v2"]["status"] == "FAILED"


def test_block_tampered_signature_fails(tmp_path):
    data = bytearray(build_block_apk(
        "v3", 0x0103, RSA_CERT, lambda sd: rsa_sign("sha256", sd)))
    magic = data.find(b"APK Sig Block 42")
    data[magic - 40] ^= 0xFF  # inside the signing block
    path = tmp_path / "tampered-sig.apk"
    path.write_bytes(bytes(data))
    result = sig.verify_apk_signature(path)
    assert result["status"] == "FAILED"


def test_unsigned_apk_reported_plainly(tmp_path):
    path = tmp_path / "unsigned.apk"
    path.write_bytes(zip_bytes(ENTRIES))
    result = sig.verify_apk_signature(path)
    assert result["status"] == "UNSIGNED"
    assert result["signed"] is False
    assert result["signers"] == []


def test_malformed_apk_fails_cleanly(tmp_path):
    path = tmp_path / "bad.apk"
    path.write_bytes(b"this is not a zip at all")
    result = sig.verify_apk_signature(path)
    assert result["status"] == "FAILED"


def test_analyze_apk_includes_signature(tmp_path):
    path = tmp_path / "signed.apk"
    path.write_bytes(build_v1_apk())
    result = apk_analyze.analyze_apk(path)
    assert result["signature"]["status"] == "VERIFIED"
    assert any("VERIFIED" in f["detail"] for f in result["findings"])


def test_analyze_apk_unsigned_flagged(tmp_path):
    path = tmp_path / "unsigned.apk"
    path.write_bytes(zip_bytes(ENTRIES))
    result = apk_analyze.analyze_apk(path)
    assert result["signature"]["status"] == "UNSIGNED"
    assert any("unsigned" in f["detail"] for f in result["findings"])

#!/usr/bin/env python3
"""Unit tests for the sealed protector-config envelope (ALVSIA-CFG-11).

Covers tools/protector_config_crypto.py: key derivation, seal/open
round-trip, authentication failures, plaintext passthrough, and the
APK signing-block certificate parser (synthetic v2 / v3 / unsigned APKs).

Needs ``cryptography`` for the seal/open tests (CI installs it before this
test runs in both release workflows).
"""
import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import protector_config_crypto as pcc

# Release signing-certificate fingerprint (public value; same constant as
# tools/seal_assets.py CERT_HEX and cek_build.py EXPECTED_SIGNER).
TEST_CERT = "99b33815c88a17abbcfe22be15250363f6dfc79c11ffc980e71b62b74b1f295c"
TEST_PKG = "com.alvsia.pro"
TEST_CONFIG = (
    b'{"application_name":"com.alvsia.pro.AlvisiaApp","risk_flags":48,'
    b'"rasp_action":2,"app_sign_sha256":"' + TEST_CERT.encode() + b'",'
    b'"package":"com.alvsia.pro","vmp_lru":256,"dex_hmac":"' + b"a" * 64 + b'",'
    b'"code_hmac":"' + b"b" * 64 + b'","_hmac":"' + b"c" * 64 + b'"}'
)


def _lp(data: bytes) -> bytes:
    return struct.pack("<I", len(data)) + data


def _signed_data(cert: bytes) -> bytes:
    digests = _lp(b"")
    certs = _lp(_lp(cert))
    return digests + certs + struct.pack("<II", 21, 34) + _lp(b"")


def _signing_block(entry_id: int, cert: bytes) -> bytes:
    signer = _lp(_signed_data(cert)) + _lp(b"") + _lp(b"") + _lp(b"")
    value = _lp(_lp(signer))
    entry = struct.pack("<Q", 4 + len(value)) + struct.pack("<I", entry_id) + value
    size = len(entry) + 24
    return struct.pack("<Q", size) + entry + struct.pack("<Q", size) + b"APK Sig Block 42"


def _apk_with_block(block: bytes | None) -> bytes:
    cd = b"PK\x01\x02" + b"\x00" * 42
    body = (block or b"") + cd
    cd_offset = len(block or b"")
    eocd = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 1, 1, len(cd), cd_offset, 0)
    return body + eocd


def test_key_matches_reference_derivation():
    expected = hashlib.sha256(
        b"ALV-CFG-v1" + bytes.fromhex(TEST_CERT) + TEST_PKG.encode("utf-8")
    ).digest()[:16]
    assert pcc.config_key(TEST_CERT, TEST_PKG) == expected


def test_key_rejects_bad_inputs():
    for bad_cert in ("", "zz" * 32, "00" * 31, TEST_CERT.upper()[:63]):
        try:
            pcc.config_key(bad_cert, TEST_PKG)
        except ValueError:
            pass
        else:
            raise AssertionError("config_key accepted bad cert: %r" % bad_cert)
    try:
        pcc.config_key(TEST_CERT, "")
    except ValueError:
        pass
    else:
        raise AssertionError("config_key accepted empty package")


def test_seal_open_round_trip():
    sealed = pcc.seal_config(TEST_CONFIG, TEST_CERT, TEST_PKG)
    assert sealed[: len(pcc.CONFIG_MAGIC)] == pcc.CONFIG_MAGIC
    assert len(sealed) == len(TEST_CONFIG) + len(pcc.CONFIG_MAGIC) + 12 + 16
    assert pcc.open_config(sealed, TEST_CERT, TEST_PKG) == TEST_CONFIG
    # Random nonce: two seals differ, both open.
    sealed2 = pcc.seal_config(TEST_CONFIG, TEST_CERT, TEST_PKG)
    assert sealed != sealed2
    assert pcc.open_config(sealed2, TEST_CERT, TEST_PKG) == TEST_CONFIG


def test_sealed_bytes_are_not_json():
    import json

    sealed = pcc.seal_config(TEST_CONFIG, TEST_CERT, TEST_PKG)
    try:
        json.loads(sealed)
    except ValueError:
        pass
    else:
        raise AssertionError("sealed envelope parses as JSON (P1 not closed)")


def _expect_failure(fn, label):
    try:
        fn()
    except Exception:
        return
    raise AssertionError("expected failure did not happen: " + label)


def test_open_rejects_wrong_key_material():
    sealed = pcc.seal_config(TEST_CONFIG, TEST_CERT, TEST_PKG)
    _expect_failure(lambda: pcc.open_config(sealed, "00" * 32, TEST_PKG), "wrong cert")
    _expect_failure(lambda: pcc.open_config(sealed, TEST_CERT, "com.evil.app"), "wrong package")


def test_open_rejects_tampering_and_truncation():
    sealed = pcc.seal_config(TEST_CONFIG, TEST_CERT, TEST_PKG)
    tampered = sealed[:-20] + bytes([sealed[-20] ^ 1]) + sealed[-19:]
    _expect_failure(lambda: pcc.open_config(tampered, TEST_CERT, TEST_PKG), "ciphertext bit-flip")
    bad_tag = sealed[:-1] + bytes([sealed[-1] ^ 1])
    _expect_failure(lambda: pcc.open_config(bad_tag, TEST_CERT, TEST_PKG), "tag bit-flip")
    _expect_failure(lambda: pcc.open_config(sealed[:20], TEST_CERT, TEST_PKG), "truncated envelope")
    _expect_failure(lambda: pcc.open_config(b"", TEST_CERT, TEST_PKG), "empty input")


def test_plaintext_passthrough():
    assert pcc.open_config(TEST_CONFIG, TEST_CERT, TEST_PKG) == TEST_CONFIG


def test_cert_parser_synthetic_v2_and_v3():
    cert = b"\x30\x82\x05\x8d" + bytes(1417)
    want = hashlib.sha256(cert).hexdigest()
    for entry_id in (0x7109871A, 0xF05368C0, 0x1B93AD61):
        apk = _apk_with_block(_signing_block(entry_id, cert))
        assert pcc.cert_sha256_hex_from_apk(_write_tmp(apk)) == want, hex(entry_id)


def test_cert_parser_rejects_unsigned_and_unknown_blocks():
    _expect_failure(
        lambda: pcc.cert_sha256_hex_from_apk(_write_tmp(b"PK\x05\x06" + b"\x00" * 18)),
        "unsigned APK",
    )
    cert = b"\x30\x82\x05\x8d" + bytes(1417)
    apk = _apk_with_block(_signing_block(0x42726577, cert))
    _expect_failure(lambda: pcc.cert_sha256_hex_from_apk(_write_tmp(apk)), "no v2/v3 block")


def _write_tmp(data: bytes) -> str:
    import tempfile

    fd, path = tempfile.mkstemp(suffix=".apk")
    with open(fd, "wb") as fh:
        fh.write(data)
    return path


if __name__ == "__main__":
    test_key_matches_reference_derivation()
    test_key_rejects_bad_inputs()
    test_seal_open_round_trip()
    test_sealed_bytes_are_not_json()
    test_open_rejects_wrong_key_material()
    test_open_rejects_tampering_and_truncation()
    test_plaintext_passthrough()
    test_cert_parser_synthetic_v2_and_v3()
    test_cert_parser_rejects_unsigned_and_unknown_blocks()
    print("PROTECTOR CONFIG CRYPTO: PASS")

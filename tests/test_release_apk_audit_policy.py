#!/usr/bin/env python3
"""Regression tests for baseline-vs-final Xop APK audit policy."""
import importlib.util
import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("audit_release_apk", ROOT / "tools/audit_release_apk.py")
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


def valid_code_bin(method_count=3):
    # XOP v4: u16 version, u16 dex-record count, u32 offset, then
    # u32 dex ordinal + u16 protected method count + opaque method records.
    blob = struct.pack("<IH", 0, method_count)
    for index in range(method_count):
        blob += struct.pack("<III", index, 4, 2) + b"\x00\x00"
    return struct.pack("<HHI", 4, 1, 8) + blob


def valid_config(vmp_lru=32):
    return {
        "protect_so": True,
        "detect_proxy": True,
        "net_guard": True,
        "so_decrypt_mode": "lazy",
        "rasp_action": 2,
        "dex_hmac": "a" * 64,
        "code_hmac": "b" * 64,
        "code_methods_hmac": "c" * 64,
        "app_sign_sha256": "d" * 64,
        "encrypt_assets": True,
        "vmp_lru": vmp_lru,
        "_hmac": "e" * 64,
    }


def run_audit(config_bytes, required, code_bin_bytes=None):
    checks, report = [], []
    MODULE._audit_xop_config(
        config_bytes, required,
        lambda ok, message: checks.append((bool(ok), message)),
        report, code_bin_bytes=code_bin_bytes,
    )
    return checks, report


def test_baseline_missing_config_is_deferred_not_failed():
    checks, report = run_audit(None, required=False)
    assert checks == []
    assert any("deferred to final XOP packaging" in item for item in report)


def test_final_missing_config_fails_closed():
    checks, report = run_audit(None, required=True)
    assert checks == [(False, "Xop protector config packaged")]
    assert report == []


def test_runtime_default_lru_32_and_three_real_vmp_methods_pass():
    checks, report = run_audit(json.dumps(valid_config(32)).encode(), True, valid_code_bin())
    assert checks and all(ok for ok, _ in checks), checks
    assert any("protected_methods=3" in item for item in report)


def test_single_anchor_method_is_not_enough_for_release():
    checks, _ = run_audit(json.dumps(valid_config()).encode(), True, valid_code_bin(1))
    assert any(not ok and "not anchor-only" in msg for ok, msg in checks)


def test_lru_outside_native_runtime_bounds_fails():
    checks, _ = run_audit(json.dumps(valid_config(0)).encode(), True, valid_code_bin())
    assert any(not ok and "cache capacity" in msg for ok, msg in checks)


def test_empty_code_bin_fails_even_when_hmac_fields_are_populated():
    checks, _ = run_audit(json.dumps(valid_config()).encode(), True, struct.pack("<HH", 4, 0))
    assert any(not ok and "protected method records" in msg for ok, msg in checks)


def test_malformed_code_bin_fails_closed():
    checks, _ = run_audit(json.dumps(valid_config()).encode(), True, b"tiny")
    assert any(not ok and "protected method records" in msg for ok, msg in checks)


def test_truncated_method_record_fails_closed():
    truncated = struct.pack("<HHIIHIII", 4, 1, 8, 0, 3, 0, 4, 8) + b"xx"
    checks, _ = run_audit(json.dumps(valid_config()).encode(), True, truncated)
    assert any(not ok and "protected method records" in msg for ok, msg in checks)


def test_malformed_final_config_fails_closed():
    checks, _ = run_audit(b"{not-json", required=True)
    assert checks and checks[0] == (False, "Xop protector config is valid JSON")


if __name__ == "__main__":
    test_baseline_missing_config_is_deferred_not_failed()
    test_final_missing_config_fails_closed()
    test_runtime_default_lru_32_and_three_real_vmp_methods_pass()
    test_single_anchor_method_is_not_enough_for_release()
    test_lru_outside_native_runtime_bounds_fails()
    test_empty_code_bin_fails_even_when_hmac_fields_are_populated()
    test_malformed_code_bin_fails_closed()
    test_truncated_method_record_fails_closed()
    test_malformed_final_config_fails_closed()
    print("RELEASE APK AUDIT POLICY: PASS")

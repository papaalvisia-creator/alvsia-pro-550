#!/usr/bin/env python3
"""Regression tests for baseline-vs-final Xop APK audit policy."""
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import protector_config_crypto as pcc

SPEC = importlib.util.spec_from_file_location("audit_release_apk", ROOT / "tools/audit_release_apk.py")
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)

# Test signing-certificate fingerprint (64 hex chars; the audit opens the
# sealed config with this key, exactly like the CI gate does with the
# release signer).
TEST_CERT = "d" * 64


def run_audit(config_bytes, required, cert_hex=TEST_CERT):
    checks = []
    report = []
    MODULE._audit_xop_config(
        config_bytes,
        required,
        lambda ok, message: checks.append((bool(ok), message)),
        report,
        cert_hex,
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


def test_valid_final_config_passes_required_controls():
    config = {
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
    }
    import json
    # ALVSIA-CFG-11: the final config ships sealed; the audit opens the
    # envelope with the signing-cert key before checking the flags.
    sealed = pcc.seal_config(json.dumps(config).encode(), TEST_CERT)
    checks, report = run_audit(sealed, required=True)
    assert checks and all(ok for ok, _ in checks)
    assert any("legacy field" in item for item in report)


def test_plaintext_valid_config_fails_closed():
    import json
    config = {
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
    }
    checks, _ = run_audit(json.dumps(config).encode(), required=True)
    assert checks and checks[0] == (
        False, "Xop protector config is still plaintext JSON (must be sealed)")


def test_sealed_tampered_config_fails_closed():
    import json
    config = {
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
    }
    sealed = bytearray(pcc.seal_config(json.dumps(config).encode(), TEST_CERT))
    sealed[-20] ^= 1
    checks, _ = run_audit(bytes(sealed), required=True)
    assert checks and checks[0] == (
        False, "Xop protector config sealed envelope failed authentication")


def test_malformed_final_config_fails_closed():
    checks, _ = run_audit(b"{not-json", required=True)
    assert checks and checks[0] == (
        False, "Xop protector config is still plaintext JSON (must be sealed)")


def test_sealed_garbage_fails_json_check():
    checks, _ = run_audit(pcc.seal_config(b"{not-json", TEST_CERT), required=True)
    assert checks and checks[0] == (False, "Xop protector config is valid JSON")


if __name__ == "__main__":
    test_baseline_missing_config_is_deferred_not_failed()
    test_final_missing_config_fails_closed()
    test_valid_final_config_passes_required_controls()
    test_plaintext_valid_config_fails_closed()
    test_sealed_tampered_config_fails_closed()
    test_malformed_final_config_fails_closed()
    test_sealed_garbage_fails_json_check()
    print("RELEASE APK AUDIT POLICY: PASS")

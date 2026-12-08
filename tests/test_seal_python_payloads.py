import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from tools.seal_python import BUILD_ID, BOOTSTRAP_MODULES, CERT_HEX, EXTRA_MODULES, MAGIC, MODULES, SEALED_PACKAGE_INIT, _seed, seal_payload


class ProductionSealPayloadTests(unittest.TestCase):
    def setUp(self):
        self.seed = bytes(range(32))
        self.cert = bytes.fromhex(CERT_HEX)
        self.build_id = BUILD_ID

    def test_production_envelope_matches_native_layout(self):
        plain = b"print('ALVISIA')"
        payload = seal_payload(plain, self.seed, self.cert, self.build_id)
        self.assertEqual(payload[:8], MAGIC)
        self.assertEqual(len(payload), 8 + 12 + len(plain) + 16)
        nonce = payload[8:20]
        self.assertEqual(AESGCM(__import__("hashlib").sha256(
            self.seed + self.cert + self.build_id.encode("utf-8")
        ).digest()).decrypt(nonce, payload[20:], MAGIC), plain)

    def test_tampering_is_detected(self):
        payload = bytearray(seal_payload(b"source", self.seed, self.cert, self.build_id))
        payload[-1] ^= 1
        key = __import__("hashlib").sha256(
            self.seed + self.cert + self.build_id.encode("utf-8")
        ).digest()
        with self.assertRaises(InvalidTag):
            AESGCM(key).decrypt(bytes(payload[8:20]), bytes(payload[20:]), MAGIC)

    def test_nonce_is_random(self):
        first = seal_payload(b"same source", self.seed, self.cert, self.build_id)
        second = seal_payload(b"same source", self.seed, self.cert, self.build_id)
        self.assertNotEqual(first, second)

    def test_invalid_seed_fails_closed(self):
        with patch.dict(os.environ, {"ALVSIA_SEAL_SEED_HEX": "invalid"}):
            with self.assertRaises(SystemExit):
                _seed()

    def test_module_manifest_is_nonempty_and_unique(self):
        self.assertEqual(len(MODULES), 28, "release sealing inventory must include all 28 reviewed modules")
        self.assertIn("alvsia_metadata.py", MODULES)
        self.assertIn("sm4_secret_registry.py", MODULES)
        self.assertEqual(len(MODULES), len(set(MODULES)))
        self.assertTrue(all((ROOT / "app/src/main/python" / rel).is_file() for rel in MODULES))
        loader = (ROOT / "app/src/main/python" / "sealed_loader.py").read_text(encoding="utf-8")
        audit = (ROOT / "tools/audit_release_apk.py").read_text(encoding="utf-8")
        for rel in MODULES:
            module = rel[:-3].replace("/", ".")
            blob = rel[:-3].replace("/", "_") + ".alv"
            self.assertIn(f'"{module}": "{blob}"', loader, f"loader missing {module}")
            self.assertIn(f'"{blob}"', audit, f"APK audit missing {blob}")

    def test_t24_lua_module_is_sealed_and_mapped(self):
        rel = "lua_engine/t24.py"
        self.assertIn(rel, MODULES)
        loader = (ROOT / "app/src/main/python" / "sealed_loader.py").read_text(encoding="utf-8")
        self.assertIn('"lua_engine.t24": "lua_engine_t24.alv"', loader)

    def test_lua_orchestrator_module_is_sealed_and_mapped(self):
        rel = "lua_engine/orchestrator.py"
        self.assertIn(rel, MODULES)
        loader = (ROOT / "app/src/main/python" / "sealed_loader.py").read_text(encoding="utf-8")
        audit = (ROOT / "tools/audit_release_apk.py").read_text(encoding="utf-8")
        self.assertIn('"lua_engine.orchestrator": "lua_engine_orchestrator.alv"', loader)
        self.assertIn('"lua_engine_orchestrator.alv"', audit)

    def test_smart_lua_protection_modules_are_sealed_and_mapped(self):
        loader = (ROOT / "app/src/main/python/sealed_loader.py").read_text(encoding="utf-8")
        for rel, module, blob in (
            ("lua_engine/protection.py", "lua_engine.protection", "lua_engine_protection.alv"),
            ("lua_engine/protection_pipeline.py", "lua_engine.protection_pipeline", "lua_engine_protection_pipeline.alv"),
        ):
            self.assertIn(rel, MODULES)
            self.assertIn(f'"{module}": "{blob}"', loader)

    def test_bootstrap_modules_are_sealed_separately_from_protected_modules(self):
        # Phase 9: the bridge and the loader ship as sealed .alv blobs too,
        # but they must NOT join MODULES (security_release_check requires
        # MODULES to equal exactly the 28 reviewed modules) and must NOT join
        # the sealed_loader meta-path map (Kotlin loads them, not the finder).
        self.assertEqual(tuple(BOOTSTRAP_MODULES), ("alvsia_bridge.py", "sealed_loader.py"))
        self.assertFalse(set(BOOTSTRAP_MODULES) & set(MODULES))
        self.assertEqual(len(MODULES), 28)
        self.assertTrue(all((ROOT / "app/src/main/python" / rel).is_file() for rel in BOOTSTRAP_MODULES))
        audit = (ROOT / "tools/audit_release_apk.py").read_text(encoding="utf-8")
        for rel in BOOTSTRAP_MODULES:
            blob = rel[:-3].replace("/", "_") + ".alv"
            self.assertIn(f'"{blob}"', audit, f"APK audit missing bootstrap {blob}")
        loader = (ROOT / "app/src/main/python" / "sealed_loader.py").read_text(encoding="utf-8")
        for rel in BOOTSTRAP_MODULES:
            module = rel[:-3].replace("/", ".")
            self.assertNotIn(f'"{module}":', loader, f"bootstrap {module} must not be in the finder map")
        # The loader fetches blobs through the Kotlin store now, so the
        # pkgutil.get_data("sealed", ...) anchor is gone with the package.
        self.assertNotIn("pkgutil", loader)
        self.assertIn("SealedPayloadStore", loader)

    def test_large_lua_streaming_module_is_sealed_and_mapped(self):
        rel = "lua_engine/streaming_decompiler.py"
        self.assertIn(rel, MODULES)
        loader = (ROOT / "app/src/main/python" / "sealed_loader.py").read_text(encoding="utf-8")
        self.assertIn('"lua_engine.streaming_decompiler": "lua_engine_streaming_decompiler.alv"', loader)

    def test_extra_modules_are_sealed_and_mapped(self):
        # Phase 11: the 23 modules that shipped as plaintext .pyc in 6.0.4
        # are sealed with the same envelope and served by the same finder.
        # They must NOT join MODULES (security_release_check requires
        # MODULES to equal exactly the 28 reviewed modules).
        self.assertEqual(len(EXTRA_MODULES), 23, "extra sealing inventory must include all 23 remaining plain modules")
        self.assertEqual(len(EXTRA_MODULES), len(set(EXTRA_MODULES)))
        self.assertFalse(set(EXTRA_MODULES) & set(MODULES))
        self.assertFalse(set(EXTRA_MODULES) & set(BOOTSTRAP_MODULES))
        self.assertTrue(all((ROOT / "app/src/main/python" / rel).is_file() for rel in EXTRA_MODULES))
        loader = (ROOT / "app/src/main/python" / "sealed_loader.py").read_text(encoding="utf-8")
        audit = (ROOT / "tools/audit_release_apk.py").read_text(encoding="utf-8")
        for rel in EXTRA_MODULES:
            if rel.endswith("/__init__.py"):
                module = rel[: -len("/__init__.py")].replace("/", ".")
            else:
                module = rel[:-3].replace("/", ".")
            blob = rel[:-3].replace("/", "_") + ".alv"
            self.assertIn(f'"{module}": "{blob}"', loader, f"loader missing {module}")
            self.assertIn(f'"{blob}"', audit, f"APK audit missing {blob}")

    def test_sealed_package_anchors_are_packages(self):
        # Phase 11: lua_engine/__init__.py and lua_intelligence/__init__.py
        # leave the tree too, so the finder must return package specs for
        # them -- otherwise submodule imports and their top-level relative
        # imports (``from .core import ...``) both fail.
        loader = (ROOT / "app/src/main/python" / "sealed_loader.py").read_text(encoding="utf-8")
        self.assertIn('"lua_engine": "lua_engine___init__.alv"', loader)
        self.assertIn('"lua_intelligence": "lua_intelligence___init__.alv"', loader)
        self.assertIn("_PACKAGES", loader)
        self.assertIn("is_package", loader)
        self.assertIn("self.fullname if self.fullname in _PACKAGES", loader)
        self.assertIn("module.__path__ = []", loader)

    def test_sealed_blob_is_opaque_bytecode(self):
        # A sealed blob must not be loadable as bytecode and must not carry
        # the source in the clear: marshal.loads fails, no .pyc magic, and
        # no 48-byte run of the plaintext source survives.
        import marshal
        source = (ROOT / "app/src/main/python" / "archive_engine.py").read_bytes()
        payload = seal_payload(source, self.seed, self.cert, self.build_id)
        self.assertTrue(payload.startswith(MAGIC))
        with self.assertRaises(Exception):
            marshal.loads(payload)
        self.assertNotIn(source[:48], payload)

    def test_every_python_source_is_sealed(self):
        # Completeness guard: after Phase 11 there must be no Python source
        # left in the tree that no seal inventory covers. A future .py added
        # without sealing fails here instead of shipping as plaintext .pyc.
        py_root = ROOT / "app/src/main/python"
        on_disk = {str(p.relative_to(py_root)) for p in py_root.rglob("*.py")}
        covered = set(MODULES) | set(BOOTSTRAP_MODULES) | {SEALED_PACKAGE_INIT} | set(EXTRA_MODULES)
        self.assertEqual(on_disk, covered,
                         f"unsealed Python sources: {sorted(on_disk - covered)}; "
                         f"inventoried but missing: {sorted(covered - on_disk)}")


if __name__ == "__main__":
    unittest.main()

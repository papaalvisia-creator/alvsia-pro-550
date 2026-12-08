"""Dispatch tests: menu converter must route T24 chunks to the T24
normalizer and keep BGMI/PUBG chunks on the existing fallback converter.
"""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "app" / "src" / "main" / "python"))
sys.path.insert(0, str(ROOT / "tests"))

from lua_engine.t24 import convert_t24_or_fallback, looks_like_t24  # noqa: E402
from test_t24_lua import _t24_fixture  # noqa: E402
from test_bgmi_transform import _make_bgmi_chunk  # noqa: E402


class T24DispatchTests(unittest.TestCase):
    def _run(self, data, key):
        calls = []

        def fallback(src, dst):
            calls.append((src, dst))
            Path(dst).write_bytes(b"FALLBACK")

        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "in.luac"
            dst = Path(td) / "in_std.luac"
            src.write_bytes(data)
            dialect, report = convert_t24_or_fallback(src, dst, key, fallback)
            return dialect, report, calls, dst.read_bytes(), src.read_bytes()

    def test_t24_chunk_uses_t24_normalizer_not_fallback(self):
        key = b"ALVSIA-t24-test-key"
        data = _t24_fixture(key)
        self.assertTrue(looks_like_t24(data))
        dialect, report, calls, out, original = self._run(data, key)
        self.assertEqual(dialect, "T24")
        self.assertTrue(report["ok"])
        self.assertEqual(calls, [])
        self.assertIn(b"ALVSIA_T24_FIXTURE_2026", out)
        self.assertEqual(original, data)

    def test_bgmi_chunk_keeps_existing_fallback(self):
        key = b"ALVISIA-test-key"
        data = _make_bgmi_chunk(key, b"BGMI_LITERAL")
        self.assertFalse(looks_like_t24(data))  # 4-byte size_t ABI
        dialect, report, calls, out, _ = self._run(data, key)
        self.assertEqual(dialect, "PUBG/BGMI")
        self.assertIsNone(report)
        self.assertEqual(len(calls), 1)
        self.assertEqual(out, b"FALLBACK")

    def test_t24_shaped_but_malformed_falls_back_and_says_so(self):
        key = b"ALVSIA-t24-test-key"
        data = _t24_fixture(key)[:-3]  # truncated: strict parse must fail
        self.assertTrue(looks_like_t24(data))
        dialect, report, calls, out, _ = self._run(data, key)
        self.assertTrue(dialect.startswith("PUBG/BGMI fallback (T24 strict parse failed:"))
        self.assertIsNone(report)
        self.assertEqual(len(calls), 1)
        self.assertEqual(out, b"FALLBACK")

    def test_bridge_wires_dispatch_into_pubg_lua_convert(self):
        bridge = (ROOT / "app/src/main/python/alvsia_bridge_impl.py").read_text()
        self.assertIn("convert_t24_or_fallback", bridge)
        self.assertIn('elif sid == "pubg_lua_convert":', bridge)


if __name__ == "__main__":
    unittest.main(verbosity=2)

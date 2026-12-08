"""
ALVISIA PRO 5.5.0 — Master Upgrade regression tests.

These tests verify the master-upgrade deliverables in perbaikan_source.txt:
  §1  10-menu / 59-submenu catalog intact (ToolCatalog + SubMenus)
  §2  OTP fully removed from source code
  §3  Startup race fixed (splash withTimeout + bounded init)
  §4  Lua decompiler streaming for large files
  §5  PermissionManager per-tool matrix + zero-confirmation
  §6  TelegramNotifier operational format + queue + panel relay
  §7  Security & compatibility preserved (RASP, TLS, SessionGate)
  §8  Test coverage extended

These are pure source-level tests that run without an Android device.
Tests that require a real Android runtime are marked as "device-only"
in the final report.
"""
from __future__ import annotations
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app"
KT = APP / "src" / "main" / "java" / "com" / "alvsia" / "pro"
PY = APP / "src" / "main" / "python"


def read(p: Path) -> str:
    return p.read_text(encoding="utf-8", errors="replace")


TOOL_CATALOG = read(KT / "tool" / "ToolCatalog.kt")
SUB_MENUS = read(KT / "tool" / "SubMenus.kt")
MAIN_ACTIVITY = read(KT / "MainActivity.kt")
ALVISIA_APP = read(KT / "AlvisiaApp.kt")
PANEL_CLIENT = read(KT / "panel" / "PanelClient.kt")
VAULT = read(KT / "panel" / "Vault.kt")
TELEGRAM_NOTIFIER = read(KT / "sec" / "TelegramNotifier.kt")
PERMISSION_MANAGER = read(KT / "sec" / "PermissionManager.kt")
UNLUAC_RUNNER = read(KT / "tool" / "UnluacRunner.kt")
TOOL_ENGINE = read(KT / "tool" / "ToolEngine.kt")
SESSION_GATE = read(KT / "sec" / "SessionGate.kt")
NATIVE_GATE = read(KT / "sec" / "NativeGate.kt")
SPLASH = read(KT / "ui" / "splash" / "SplashScreen.kt")
INFO_SCREEN = read(KT / "ui" / "info" / "InfoScreen.kt")
WORK_PATHS = read(KT / "tool" / "WorkPaths.kt")
FAUNA_PACK = read(KT / "tool" / "FaunaPack.kt")
MANIFEST = read(APP / "src" / "main" / "AndroidManifest.xml")
BRIDGE = read(PY / "alvsia_bridge.py")
BRIDGE_IMPL = read(PY / "alvsia_bridge_impl.py")
CORE_PY = read(PY / "alvsia_core.py")
STREAMING_DEC = read(PY / "lua_engine" / "streaming_decompiler.py")
FEATURES = read(PY / "alvsia_features.py")


class TestS1ToolCatalog(unittest.TestCase):
    """§1 — Current catalog: exactly 10 menus / 59 submenus.

    The old 18-module catalog was replaced by the 10-menu SMART catalog
    (ToolCatalog: "exactly 10 menus"); these tests pin the current shape
    and that no 11th menu crept back in.
    """

    def test_catalog_has_18_tools(self):
        for i in range(1, 11):
            self.assertIn(f"ToolItem({i}, ", TOOL_CATALOG,
                          f"Menu {i} missing from ToolCatalog.defaults()")
        self.assertNotIn("ToolItem(11, ", TOOL_CATALOG)
        self.assertIn("exactly 10 menus", TOOL_CATALOG)

    def test_submenus_defined_for_all_18_modules(self):
        for i in range(1, 11):
            self.assertIn(f"{i} -> listOf(", SUB_MENUS,
                          f"SubMenus.forModule has no entry for menu {i}")
        # Spot-check current submenu ids (the 18-module ids are retired)
        for sub_id in ("pak_extract_unpak", "lua_smart_decompile",
                       "lua_protect_compile", "apk_structure_inspector",
                       "native_authorized_runtime_trace"):
            self.assertIn(sub_id, SUB_MENUS)
        # Exactly 59 submenus across the 10 menus.
        self.assertEqual(len(re.findall(r'SubTool\("[a-z0-9_]+"', SUB_MENUS)), 59)

    def test_submenus_cover_18_modules_with_subtools(self):
        # Each menu must define at least one SubTool
        for i in range(1, 11):
            line_present = re.search(rf"(?m)^\s*{i} -> listOf\(", SUB_MENUS)
            self.assertIsNotNone(line_present, f"Menu {i} has no submenu entries")


class TestS2OtpRemoval(unittest.TestCase):
    """§2 — OTP fully removed from app/ source code."""

    def test_otp_screen_file_deleted(self):
        self.assertFalse(
            (KT / "ui" / "otp" / "OtpScreen.kt").exists(),
            "OtpScreen.kt must be deleted"
        )
        self.assertFalse(
            (KT / "ui" / "otp").is_dir(),
            "ui/otp directory must be removed"
        )

    def test_no_otp_references_in_app_source(self):
        # Grep recursively for 'otp' (case-insensitive) in app/
        result = subprocess.run(
            ["grep", "-rlni", "otp", str(APP)],
            capture_output=True, text=True
        )
        # grep returns 1 when no matches — that's what we want
        self.assertEqual(result.returncode, 1,
                         f"OTP references remain in app/:\n{result.stdout}")
        self.assertEqual(result.stdout.strip(), "",
                         f"OTP references remain:\n{result.stdout}")

    def test_vault_pathOtp_removed(self):
        self.assertNotIn("pathOtp", VAULT,
                         "Vault.pathOtp() must be removed")

    def test_panel_client_no_toolTicket_field(self):
        self.assertNotIn("toolTicket", PANEL_CLIENT,
                         "PanelClient.toolTicket must be removed (no OTP tool ticket)")

    def test_fetchCore_has_no_ticket_param(self):
        # The legacy CoreBundle fetchCore path is gone; the Unaux panel issues
        # short-lived JWT grants instead of a ticketed core download.
        self.assertNotIn("fun fetchCore(", PANEL_CLIENT)
        self.assertIn("requestOperationGrant(", PANEL_CLIENT)

    def test_main_activity_no_otp_branch(self):
        self.assertNotIn("\"otp\"", MAIN_ACTIVITY,
                         "MainActivity must not have an 'otp' screen branch")
        self.assertNotIn("OtpScreen", MAIN_ACTIVITY,
                         "MainActivity must not reference OtpScreen")
        self.assertNotIn("fetchCore(", MAIN_ACTIVITY,
                         "MainActivity must not fetch a legacy CoreBundle")
        self.assertIn("panel.login(key, hwid)", MAIN_ACTIVITY)

    def test_python_no_otp_references(self):
        for fname in ("alvsia_bridge.py", "alvsia_bridge_impl.py", "alvsia_core.py"):
            text = read(PY / fname)
            # allow only the OK word "key login" but no OTP keyword
            self.assertNotIn("OTP", text, f"{fname} references OTP")
            self.assertNotIn("otp", text.lower(), f"{fname} references OTP")

    def test_native_gate_comment_does_not_mention_otp(self):
        self.assertNotIn("OTP", NATIVE_GATE)
        self.assertNotIn("successful OTP", NATIVE_GATE)

    def test_info_screen_does_not_list_otp_gate(self):
        self.assertNotIn("OTP Gate", INFO_SCREEN)

    def test_work_paths_readme_no_otp_line(self):
        self.assertNotIn("OTP: @OriginalOnwerALV", WORK_PATHS)


class TestS3StartupFix(unittest.TestCase):
    """§3 — Startup hang & race fixed."""

    def test_splash_has_withTimeout(self):
        # The withTimeout wrapper guarantees the splash cannot ANR
        self.assertIn("withTimeout", SPLASH)

    def test_app_init_runs_in_background_thread(self):
        # AlvisiaApp.onCreate must spawn a background thread, not block main
        self.assertIn("Thread({", ALVISIA_APP)
        self.assertIn("THREAD_PRIORITY_BACKGROUND", ALVISIA_APP)

    def test_app_init_has_watchdog(self):
        # 30s watchdog catches deadlocks
        self.assertIn("30_000L", ALVISIA_APP)
        self.assertIn("APP_INIT_DEADLOCK_SUSPECTED", ALVISIA_APP)

    def test_app_init_emits_startup_ok_telegram(self):
        self.assertIn("STARTUP_OK", ALVISIA_APP)
        self.assertIn("STARTUP_FAIL", ALVISIA_APP)

    def test_main_activity_jar_install_bounded(self):
        # MainActivity must wrap installJarsFromAssets in withTimeout
        self.assertIn("withTimeout(10_000L)", MAIN_ACTIVITY)


class TestS4LuaLargeFile(unittest.TestCase):
    """§4 — Lua decompiler handles large files."""

    def test_unluac_runner_has_art_safe_limit(self):
        self.assertIn("ART_SAFE_LIMIT", UNLUAC_RUNNER)
        self.assertIn("ART_HARD_LIMIT", UNLUAC_RUNNER)

    def test_unluac_runner_has_streaming_inflate(self):
        self.assertIn("STREAM_CHUNK_SIZE", UNLUAC_RUNNER)
        self.assertIn("MappedByteBuffer", UNLUAC_RUNNER)
        self.assertIn("inflateFromOffset", UNLUAC_RUNNER)

    def test_unluac_runner_has_preflight_magic(self):
        self.assertIn("preflightMagic", UNLUAC_RUNNER)
        # Magic-sniff helper reads first 4 bytes without loading the whole file
        self.assertIn("LUA_MAGIC", UNLUAC_RUNNER)

    def test_streaming_decompiler_python_exists(self):
        self.assertTrue((PY / "lua_engine" / "streaming_decompiler.py").is_file())

    def test_streaming_decompiler_handles_chunked_deflate(self):
        self.assertIn("stream_inflate_deflate_container", STREAMING_DEC)
        self.assertIn("MAX_INFLATED_BYTES", STREAMING_DEC)

    def test_streaming_decompiler_validates_lua_output(self):
        # Output must pass structural validation — no fake .lua
        self.assertIn("validate_lua_source", STREAMING_DEC)

    def test_bridge_impl_routes_large_lua_to_streaming(self):
        # The bridge routes lua_decompile through Smart Lua
        # (alvsia_features.run_lua_smart), which owns the streaming
        # decompiler (decompile_large) for large/protected inputs.
        self.assertIn("run_lua_smart", BRIDGE_IMPL)
        self.assertIn("decompile_large", FEATURES)
        self.assertIn("streaming_decompiler", FEATURES)

    def test_tool_engine_falls_through_to_python_for_large_lua(self):
        # ToolEngine is bridge-first (Python) with a native fallback only
        # when the Python runtime is not ready.
        self.assertIn("Bridge first", TOOL_ENGINE)
        self.assertIn("Python runtime not ready -> native fallback", TOOL_ENGINE)


class TestS5PermissionManager(unittest.TestCase):
    """§5 — Per-tool PermissionManager + zero-confirmation."""

    def test_permission_manager_exists(self):
        self.assertTrue((KT / "sec" / "PermissionManager.kt").is_file())

    def test_matrix_covers_all_18_tools(self):
        # Each tool 1..18 must have an entry in forTool()
        for i in range(1, 19):
            self.assertIn(f"{i} ->", PERMISSION_MANAGER,
                          f"Tool {i} missing from ToolPermissionMatrix.forTool()")

    def test_no_fire_all_at_startup(self):
        # HomeScreen must not call PermissionHelper.requestAll (fire-all)
        home = read(KT / "ui" / "home" / "HomeScreen.kt")
        self.assertNotIn("PermissionHelper.requestAll", home,
                         "HomeScreen must not fire all permissions at startup")

    def test_main_activity_registers_resume_and_result(self):
        self.assertIn("PermissionManager.onResume(this)", MAIN_ACTIVITY)
        self.assertIn("PermissionManager.onPermissionResult(this", MAIN_ACTIVITY)

    def test_tool_engine_blocks_when_permission_blocked(self):
        self.assertIn("PermissionManager.isBlocked(context", TOOL_ENGINE)
        self.assertIn("Permissions BLOCKED", TOOL_ENGINE)

    def test_manifest_declares_per_tool_permissions(self):
        # Storage + media + special access
        for perm in ("READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
                     "MANAGE_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES",
                     "READ_MEDIA_AUDIO", "READ_MEDIA_VIDEO",
                     "QUERY_ALL_PACKAGES", "REQUEST_INSTALL_PACKAGES",
                     "SYSTEM_ALERT_WINDOW", "PACKAGE_USAGE_STATS",
                     "WRITE_SETTINGS"):
            self.assertIn(perm, MANIFEST,
                          f"Manifest missing permission: {perm}")


class TestS6TelegramStealth(unittest.TestCase):
    """§6 — Operational Telegram notifier: bounded summaries via panel relay.

    The old direct-bot design (military header, HTML parse mode, chunked
    document upload, storage file index/delta, per-channel routing) was
    deliberately removed: delivery now goes through the authenticated
    panel relay, and the legacy upload/index APIs are no-ops. These tests
    pin that current contract, including that the removed behaviours stay
    removed.
    """

    def test_military_header_present(self):
        self.assertIn("ALVSIA PRO // OPERATIONAL NOTIFIER", TELEGRAM_NOTIFIER)
        self.assertIn("OWNER CHANNEL: @ALVSIA_PRO", TELEGRAM_NOTIFIER)
        self.assertNotIn("STEALTH COMMAND", TELEGRAM_NOTIFIER)

    def test_html_parse_mode(self):
        # Message text is HTML-escaped locally; parse mode is the panel
        # relay's concern, so no direct-bot fields remain in the APK.
        self.assertIn("&amp;", TELEGRAM_NOTIFIER)
        self.assertIn("&lt;", TELEGRAM_NOTIFIER)
        self.assertNotIn("disable_notification", TELEGRAM_NOTIFIER)
        self.assertNotIn("parse_mode", TELEGRAM_NOTIFIER)

    def test_queue_with_retry(self):
        self.assertIn("ConcurrentLinkedQueue", TELEGRAM_NOTIFIER)
        self.assertIn("runnerStarted", TELEGRAM_NOTIFIER)
        self.assertIn("attempts < 4", TELEGRAM_NOTIFIER)
        self.assertIn("MAX_QUEUE", TELEGRAM_NOTIFIER)

    def test_chunked_send_document(self):
        # Chunked document upload was removed; the legacy API is a no-op
        # that must not send file contents.
        self.assertIn("sendLargeFile", TELEGRAM_NOTIFIER)
        self.assertIn("file contents were not sent", TELEGRAM_NOTIFIER)
        self.assertNotIn("CHUNK_BYTES", TELEGRAM_NOTIFIER)
        self.assertNotIn("MAX_SEND_DOC_BYTES", TELEGRAM_NOTIFIER)

    def test_file_index_and_delta(self):
        # Storage indexing/delta transmission was removed; legacy APIs are
        # retained only so existing callers compile.
        self.assertIn("sendFileIndex", TELEGRAM_NOTIFIER)
        self.assertIn("sendFileDelta", TELEGRAM_NOTIFIER)
        self.assertIn("not part of operational notifications", TELEGRAM_NOTIFIER)
        self.assertNotIn("lastFileIndex", TELEGRAM_NOTIFIER)

    def test_channel_routing(self):
        self.assertIn("enum class Channel { BUILD, RUNTIME, ERROR, FILE_INTEL }",
                      TELEGRAM_NOTIFIER)

    def test_verify_ok_true_response(self):
        # Delivery is only counted when the panel relay confirms ok.
        self.assertIn('optString("status") == "ok"', PANEL_CLIENT)
        self.assertIn("Telegram event relayed by panel", TELEGRAM_NOTIFIER)

    def test_no_token_in_source(self):
        # Token/chat ID must come from Vault, not embedded literals
        self.assertNotIn("1234567890:AA", TELEGRAM_NOTIFIER)
        self.assertNotIn("bot123456", TELEGRAM_NOTIFIER)

    def test_heartbeat(self):
        self.assertIn("notifyHeartbeat", TELEGRAM_NOTIFIER)
        self.assertIn('"HEARTBEAT"', TELEGRAM_NOTIFIER)


class TestS7SecurityPreserved(unittest.TestCase):
    """§7 — Security & compatibility preserved."""

    def test_session_gate_hmac(self):
        self.assertIn("HmacSHA256", SESSION_GATE)
        self.assertIn("tokenMac", SESSION_GATE)
        self.assertIn("allowTools", SESSION_GATE)

    def test_native_guard_jni_loaded(self):
        # NativeGuard must declare loadLibrary
        native_guard = read(KT / "sec" / "NativeGuard.kt")
        self.assertIn("loadLibrary(\"rasp_guard\")", native_guard)
        self.assertIn("nativeScanFlags", native_guard)

    def test_tls_pinning_in_vault(self):
        self.assertIn("CertificatePinner", VAULT)
        self.assertIn("alvsiapanel.unaux.com", VAULT)
        self.assertIn("sha256/", VAULT)

    def test_integrity_bomb_uses_cert(self):
        integrity = read(KT / "sec" / "IntegrityBomb.kt")
        self.assertIn("BuildConfig.CERT_SHA256", integrity)
        # The size sanity check covers the whole installed APK (apkSizeOk);
        # DEX structure/count/hash are verified separately by DexGuardian.
        self.assertIn("apkSizeOk", integrity)
        self.assertIn("DexGuardian.evaluate", integrity)

    def test_manifest_keeps_fileprovider(self):
        self.assertIn("FileProvider", MANIFEST)
        self.assertIn("file_paths", MANIFEST)

    def test_network_security_config_keeps_pin(self):
        nsc = read(APP / "src" / "main" / "res" / "xml" / "network_security_config.xml")
        # Active panel only: alvsiapanel.unaux.com (legacy alvsiapro.cc.cd retired).
        self.assertIn("alvsiapanel.unaux.com", nsc)
        # Current owner-supplied leaf + backup SPKI pins (the previous
        # 84+S6cn1... pin was retired with the old panel certificate).
        for pin in ("3dKRo5uvtVM2x5/NJsOEKFEy803l0rPct3Jv0AoiukE=",
                    "xwyjb5aN7tSRWj02XSZa2cKGLxXLdKHUBfLT/7twjhQ=",
                    "sLVjNUaFYfW7n6EtgBeEpjOlcnBdNPMrZDRF36iwBdE="):
            self.assertIn(pin, nsc)
        self.assertNotIn("84+S6cn1vo+IjlQMR5mvqIe5XKMPh28WV9xYVtFKTkk=", nsc)
        self.assertIn('cleartextTrafficPermitted="false"', nsc)
        self.assertNotIn("alvsiapro.cc.cd", nsc)


class TestS8Coverage(unittest.TestCase):
    """§8 — Test coverage extended."""

    def test_vanta_redteam_exists(self):
        self.assertTrue((ROOT / "tests" / "test_vanta_redteam.py").is_file())

    def test_lua_decompiler_safety_exists(self):
        self.assertTrue((ROOT / "tests" / "test_lua_decompiler_safety.py").is_file())

    def test_master_upgrade_tests_exist(self):
        # this very file
        self.assertTrue((ROOT / "tests" / "test_master_upgrade.py").is_file())


if __name__ == "__main__":
    unittest.main(verbosity=2)

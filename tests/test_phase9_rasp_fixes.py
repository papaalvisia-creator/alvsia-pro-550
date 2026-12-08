"""Phase 9 contract tests: DEX attestation false positives, own-protector
allowlist, and Telegram notification dedup/throttle.

Static source tests (same style as the other contract tests): they read the
Kotlin/Python sources as text and assert the Phase 9 invariants, so they run
without a Gradle build.
"""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SEC = ROOT / "app/src/main/java/com/alvsia/pro/sec"


def read(name):
    return (SEC / name).read_text(encoding="utf-8")


class DexAttestationPhase9Tests(unittest.TestCase):
    def test_xop_markers_never_run_legacy_dex_hash(self):
        src = read("DexGuardian.kt")
        self.assertIn("markersPresent", src)
        self.assertIn("xop_probe_error", src)
        self.assertNotIn("xop.detected", src)
        # Legacy comparison stays only for genuinely non-XOP APKs.
        self.assertIn("dex_hash_mismatch:expected=", src)
        # Post-pack attestation (no self-reference: hashes live in an asset).
        self.assertIn("dex_attestation.json", src)
        self.assertIn("dex_attestation_mismatch", src)
        self.assertIn("verifyPostPackAttestation", src)

    def test_expected_dex_count_is_two_for_xop_layout(self):
        gradle = (ROOT / "app/build.gradle.kts").read_text(encoding="utf-8")
        self.assertIn('buildConfigField("int", "EXPECTED_DEX_COUNT", "2")', gradle)
        self.assertNotIn('buildConfigField("int", "EXPECTED_DEX_COUNT", "1")', gradle)

    def test_workflow_writes_postpack_attestation_before_signing(self):
        yaml = (ROOT / ".github/workflows/alvsia-final-release.yml").read_text(encoding="utf-8")
        self.assertIn("Write post-pack DEX attestation", yaml)
        self.assertIn("dex_attestation.json", yaml)
        self.assertLess(yaml.index("Write post-pack DEX attestation"),
                        yaml.index("Sign final XOP APK and verify"))

    def test_p0_gate_verifies_attestation(self):
        gate = (ROOT / "tools/p0_release_gate.py").read_text(encoding="utf-8")
        self.assertIn("dex_attestation.json", gate)
        self.assertIn("hashlib.sha256", gate)
        self.assertIn("dex_attestation.json missing from XOP build", gate)


class OwnProtectorAllowlistTests(unittest.TestCase):
    def test_guard_allowlists_own_protector_libraries(self):
        guard = read("Guard.kt")
        self.assertIn("OWN_PROTECTOR_LIBRARIES", guard)
        self.assertIn("isOwnProtectorLibrary", guard)
        for lib in ("libshadowhook.so", "libprotector.so", "librasp_guard.so"):
            self.assertIn('"%s"' % lib, guard)
        # Allowlist is scoped to our own install dir, not any same-named lib.
        self.assertIn("/com.alvsia.pro", guard)
        self.assertIn("if (isOwnProtectorLibrary(mappedName)) continue", guard)

    def test_hook_probes_skip_own_protector_libraries(self):
        for name in ("FridaProbe.kt", "AntiHook.kt"):
            src = read(name)
            self.assertIn("if (Guard.isOwnProtectorLibrary(mappedName)) continue", src)
            # Soft hooklib reporting itself is unchanged for foreign libs.
            self.assertIn('out += "hooklib:$it"', src)

    def test_hard_markers_still_exclude_protector_self_block(self):
        # Mirrors test_security_wiring: shadowhook must stay out of the
        # native hard-marker arrays.
        native = (ROOT / "app/src/main/cpp/rasp_guard.cpp").read_text(encoding="utf-8")
        maps_block = native.split("static const char* MAP_NEEDLES[] = {", 1)[1].split("};", 1)[0]
        late_block = native.split("static const char* LATE_LIB_NEEDLES[] = {", 1)[1].split("};", 1)[0]
        for soft_marker in ("shadowhook", "bytehook", "libdobby", "xposed"):
            self.assertNotIn(soft_marker, maps_block)
            self.assertNotIn(soft_marker, late_block)


class TelegramDedupTests(unittest.TestCase):
    def test_hard_threat_reports_are_deduplicated(self):
        rasp = read("RaspEngine.kt")
        self.assertIn("shouldReportHard", rasp)
        self.assertIn("HARD_REPORT_COOLDOWN_MS", rasp)
        self.assertIn("suppressedHardCount", rasp)
        self.assertIn("repeated x", rasp)
        # Enforcement still runs on every tick; only the send is gated.
        self.assertIn("SessionGate.onThreat()", rasp)
        self.assertIn("RamToolVault.wipeAll()", rasp)
        # Soft DEX diagnostics ride the soft channel, never hard-block.
        self.assertIn("integrity.softReasons.forEach { soft += it }", rasp)

    def test_threat_funnel_dedups_and_keeps_real_kinds(self):
        report = read("ThreatReport.kt")
        self.assertIn("DEDUP_COOLDOWN_MS", report)
        self.assertIn("suppressedCounts", report)
        self.assertIn("repeated x", report)
        for kind in ("GUARD_SOFT_HOOK", "GUARD_HOSTILE", "GATE_BLOCK",
                     "ANTI_DUMP", "NET_THREAT", "ENV_HINT"):
            self.assertIn('"%s"' % kind, report)
        # Unknown kinds still fall back to THREAT (existing contract).
        self.assertIn('?: "THREAT"', report)

    def test_notifier_accepts_the_new_kinds(self):
        notifier = read("TelegramNotifier.kt")
        for kind in ("GUARD_SOFT_HOOK", "GUARD_HOSTILE", "GATE_BLOCK",
                     "ANTI_DUMP", "NET_THREAT", "ENV_HINT", "CRASH_FORENSICS"):
            self.assertIn('"%s"' % kind, notifier)


if __name__ == "__main__":
    unittest.main(verbosity=2)

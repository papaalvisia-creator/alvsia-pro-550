"""Slice 1 (Phase 9): the 21 sub-tools with no dedicated backend in this
build must be flagged PENDING in the catalog and must never be dispatchable
from the UI. (Phase 8's 9x33 pending set was replaced by the 10x59 catalog;
the gating pattern is unchanged: flag pending + gate in router + locked UI.)"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MENUS = ROOT / "app/src/main/java/com/alvsia/pro/tool/SubMenus.kt"
ROUTER = ROOT / "app/src/main/java/com/alvsia/pro/tool/SmartModuleRouter.kt"
SCREEN = ROOT / "app/src/main/java/com/alvsia/pro/ui/tool/SubMenuScreen.kt"

PENDING = {
    "apk_resource_table_inspector", "apk_compare_resource_diff",
    "pak_selective_extract",
    "mini_obb_zsdic_adapter", "gamepatch_obb_repacker",
    "lua_protect_compile", "lua_round_trip_validator",
    "crypto_output_validator",
    "modding_uasset_uexp_inspector", "modding_ue4_string_id_extractor",
    "modding_skin_pair_finder", "modding_zsdic_analyzer",
    "modding_offset_size_fixer", "modding_resource_mapping_recovery",
    "native_xref_reference_analyzer", "native_authorized_runtime_trace",
    "workspace_file_manager", "workspace_resume_cancel_progress",
    "lab_engine_registry", "lab_regression_diff_compare",
    "lab_large_file_benchmark",
}
IMPLEMENTED = {
    "apk_structure_inspector", "pak_extract_unpak", "lua_smart_decompile",
    "forensics_entropy_region", "native_elf_so_inspector",
    "lab_engine_self_test",
}  # dedicated provider routes or native screens; must stay enabled


def test_pending_submenus_are_flagged_in_catalog():
    text = MENUS.read_text(encoding="utf-8")
    assert len(PENDING) == 21
    for sub_id in PENDING:
        assert f'SubTool("{sub_id}"' in text
        line = next(l for l in text.splitlines() if f'SubTool("{sub_id}"' in l)
        assert "pending = true" in line, sub_id


def test_implemented_submenus_are_not_flagged_pending():
    text = MENUS.read_text(encoding="utf-8")
    for sub_id in IMPLEMENTED:
        line = next(l for l in text.splitlines() if f'SubTool("{sub_id}"' in l)
        assert "pending = true" not in line, sub_id


def test_router_lists_pending_ids_and_screen_disables_them():
    router = ROUTER.read_text(encoding="utf-8")
    assert "fun isPending(subId: String): Boolean" in router
    for sub_id in PENDING:
        assert f'"{sub_id}"' in router
    screen = SCREEN.read_text(encoding="utf-8")
    assert "enabled = !item.pending" in screen
    assert "PENDING" in screen

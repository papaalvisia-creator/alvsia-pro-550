"""Slice 1: the six sub-tools with no dedicated backend must be flagged
PENDING in the catalog and must never be dispatchable from the UI."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MENUS = ROOT / "app/src/main/java/com/alvsia/pro/tool/SubMenus.kt"
ROUTER = ROOT / "app/src/main/java/com/alvsia/pro/tool/SmartModuleRouter.kt"
SCREEN = ROOT / "app/src/main/java/com/alvsia/pro/ui/tool/SubMenuScreen.kt"

PENDING = {
    "asset_uasset_classify", "asset_uexp_classify",
    "asset_locres_umap_classify", "hex_preview",
    "batch_audit", "regression_compare",
}
IMPLEMENTED = {"aes_scan", "entropy"}  # dedicated priv_* handlers; must stay enabled


def test_pending_submenus_are_flagged_in_catalog():
    text = MENUS.read_text(encoding="utf-8")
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

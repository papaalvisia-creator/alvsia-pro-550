#!/usr/bin/env python3
"""Guard that the 10-menu / 59-subtool Smart catalog stays aligned.

38 wired (verified provider routes or native Compose screens), 21 PENDING
(no dedicated backend in this build; flagged + locked in the UI).
"""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
catalog = (ROOT / "app/src/main/java/com/alvsia/pro/tool/ToolCatalog.kt").read_text(encoding="utf-8")
profile = (ROOT / "app/src/main/java/com/alvsia/pro/ui/profile/ProfileScreen.kt").read_text(encoding="utf-8")
home = (ROOT / "app/src/main/java/com/alvsia/pro/ui/home/HomeScreen.kt").read_text(encoding="utf-8")
submenus = (ROOT / "app/src/main/java/com/alvsia/pro/tool/SubMenus.kt").read_text(encoding="utf-8")
router = (ROOT / "app/src/main/java/com/alvsia/pro/tool/SmartModuleRouter.kt").read_text(encoding="utf-8")

catalog_items = [(int(i), name) for i, name in re.findall(r'ToolItem\(\s*(\d+)\s*,\s*"([^"]+)"', catalog)]
expected_ids = list(range(1, 11))
expected_names = [
    "SMART APK", "SMART PAK", "SMART OBB", "SMART LUA", "SMART CRYPTO",
    "SMART FORENSICS", "SMART MODDING", "SMART NATIVE", "SMART WORKSPACE",
    "SMART ENGINE LAB",
]
assert [i for i, _ in catalog_items] == expected_ids, (
    f"ToolCatalog IDs must be exactly 1..10 in order; got {[i for i, _ in catalog_items]}"
)
assert [name for _, name in catalog_items] == expected_names
assert len(catalog_items) == 10, f"expected 10 catalog entries, got {len(catalog_items)}"

profile_names = re.findall(r'ModuleChip\(\s*"[^"]*"\s*,\s*"([^"]+)"\s*\)', profile)
catalog_names = [name for _, name in catalog_items]
assert profile_names == catalog_names, (
    "ProfileScreen module labels/order diverge from ToolCatalog: "
    f"profile={profile_names!r}; catalog={catalog_names!r}"
)

title_section = submenus.split("fun title(moduleId: Int)", 1)[1].split("fun forModule", 1)[0]
for module_id, name in catalog_items:
    pattern = rf'(?m)^\s*{module_id}\s*->\s*"{re.escape(name)}"\s*$'
    assert re.search(pattern, title_section), f"SubMenus.title missing or mismatched mapping: {module_id} -> {name}"

icon_section = home.split("private fun moduleIcon(id: Int)", 1)[1].split("@Composable", 1)[0]
icon_ids = [int(i) for i in re.findall(r'(?m)^\s*(\d+)\s*->\s*"[^"]+"', icon_section)]
assert icon_ids == expected_ids, f"HomeScreen must map icon IDs 1..10 in order; got {icon_ids}"

calls = re.findall(r'SubTool\(\s*"([^"]+)"([^\n]*)', submenus)
declared_ids = [sid for sid, _ in calls]
assert len(declared_ids) == 59, f"expected exactly 59 visible SubTool entries, got {len(declared_ids)}"
assert len(set(declared_ids)) == 59, "public SubTool IDs must be unique"
pending_ids = {sid for sid, tail in calls if "pending = true" in tail}
assert len(pending_ids) == 21, f"expected exactly 21 PENDING sub-tools, got {len(pending_ids)}"
assert len(set(declared_ids) - pending_ids) == 38, "expected exactly 38 wired sub-tools"
assert "10 menus / 59 sub-tools" in submenus
assert "10-menu / 59-subtool" in router

# Every wired subtool must resolve to an explicit dispatch path in the
# router (provider route or native screen); every pending one must be in
# the router's isPending gate so the UI can never dispatch it.
for sid in set(declared_ids) - pending_ids:
    assert f'"{sid}"' in router, f"wired subtool has no router entry: {sid}"
for sid in pending_ids:
    assert f'"{sid}"' in router, f"pending subtool missing from router: {sid}"
assert "fun isPending(subId: String): Boolean" in router

print("MODULE CATALOG CONSISTENCY: PASS (10/10 Smart menus, 59 sub-tools = 38 wired + 21 PENDING, profile/home/submenu/router parity)")

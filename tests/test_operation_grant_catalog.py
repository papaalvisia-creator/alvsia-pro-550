#!/usr/bin/env python3
"""Ensure every visible 10x59 submenu has a matching least-privilege server grant."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SUBMENUS = (ROOT / "app/src/main/java/com/alvsia/pro/tool/SubMenus.kt").read_text()
GRANTS = (ROOT / "app/src/main/java/com/alvsia/pro/tool/OperationGrants.kt").read_text()
PHP = (ROOT / "panel-migration/api/operation_grant.php").read_text()
CORE = (ROOT / "app/src/main/python/alvsia_core.py").read_text()
ULTIMATE = (ROOT / "app/src/main/python/alvsia_ultimate.py").read_text()


def test_all_59_submenus_have_exact_menu_scoped_grant_routes():
    blocks = re.findall(
        r"(?ms)^\s*(\d+) -> listOf\((.*?)(?=^\s*\d+ -> listOf\(|^\s*else -> emptyList\(\))",
        SUBMENUS,
    )
    expected = {}
    for menu_id, block in blocks:
        for sub_id in re.findall(r'SubTool\("([^"]+)"', block):
            assert sub_id not in expected
            expected[sub_id] = int(menu_id)

    actual = {
        sub_id: (int(menu_id), operation)
        for sub_id, menu_id, operation in re.findall(
            r'"([a-z0-9_]+)" to GrantRoute\((\d+), "([a-z0-9_]+)"\)', GRANTS
        )
    }
    assert len(expected) == 59, f"expected 59 catalog submenus, found {len(expected)}"
    assert set(actual) == set(expected), (
        f"missing={sorted(set(expected)-set(actual))}; "
        f"extra={sorted(set(actual)-set(expected))}"
    )
    assert all(actual[sub_id][0] == menu_id for sub_id, menu_id in expected.items())


def test_every_grant_route_is_accepted_by_unaux_endpoint():
    allowed_match = re.search(
        r"return in_array\(\$op,\[(.*?)\],true\)", PHP, re.S
    )
    assert allowed_match, "server operation allowlist not found"
    server_allowed = set(re.findall(r"'([a-z0-9_]+)'", allowed_match.group(1)))
    client_operations = {
        operation for _, operation in re.findall(
            r'"([a-z0-9_]+)" to GrantRoute\(\d+, "([a-z0-9_]+)"\)', GRANTS
        )
    }
    assert client_operations <= server_allowed, (
        f"client grants not accepted by Unaux: {sorted(client_operations-server_allowed)}"
    )

def test_python_grant_proofs_are_cleared_after_each_dispatch():
    runner = (ROOT / "app/src/main/java/com/alvsia/pro/tool/PythonBridgeRunner.kt").read_text()
    assert '"_alvsia_clear_operation_proof"' in runner
    assert '"_alv_clear_operation_proof"' in runner
    assert "Remove both" in runner

def test_private_signing_key_directory_is_denied_by_apache():
    api_rules = (ROOT / "panel-migration/api/.htaccess").read_text()
    private_rules = (ROOT / "panel-migration/api/.private/.htaccess").read_text()
    php = (ROOT / "panel-migration/api/operation_grant.php").read_text()
    assert "Options -Indexes" in api_rules
    assert "Require all denied" in private_rules
    assert "Deny from all" in private_rules
    assert "ALVSIA_GRANT_PRIVATE_KEY_PATH" in php
    assert "OPERATION_GRANT_PRIVATE_KEY_FILE" in php

def test_python_bridge_and_kotlin_use_identical_grant_routes():
    bridge = (ROOT / "app/src/main/python/alvsia_bridge_impl.py").read_text()
    kotlin_routes = {
        sub_id: (int(menu_id), operation)
        for sub_id, menu_id, operation in re.findall(
            r'"([a-z0-9_]+)" to GrantRoute\((\d+), "([a-z0-9_]+)"\)', GRANTS
        )
    }
    python_routes = {
        sub_id: (int(menu_id), operation)
        for sub_id, menu_id, operation in re.findall(
            r'"([a-z0-9_]+)": \((\d+), "([a-z0-9_]+)"\)', bridge
        )
    }
    assert python_routes == kotlin_routes
    assert "grant_operation = {" not in bridge

def test_unaux_rsa_contract_is_identical_across_php_and_both_python_runtimes():
    def value(pattern, source):
        match = re.search(pattern, source, re.M)
        assert match, f"contract field missing: {pattern}"
        return match.group(1)

    php_n = value(r"ALVSIA_GRANT_PUBLIC_N_B64URL='([^']+)'", PHP)
    core_n = value(r"_ALVSIA_CORE_RSA_N_B64U = '([^']+)'", CORE)
    ultimate_n = value(r"_ALVSIA_CORE_RSA_N_B64U = '([^']+)'", ULTIMATE)
    assert php_n == core_n == ultimate_n

    php_kid = value(r"ALVSIA_GRANT_KID='([^']+)'", PHP)
    assert php_kid == "alvsia-unaux-rsa1"
    assert value(r"ALVSIA_GRANT_BUILD_ID='([^']+)'", PHP) == "ALVSIA-UNaux-20261028-RSA1"
    assert value(r"_ALVSIA_CORE_BUILD_ID = '([^']+)'", CORE) == "ALVSIA-UNaux-20261028-RSA1"

package com.alvsia.pro.tool

import com.alvsia.pro.panel.PanelHolder

/** One least-privilege JWT grant per concrete 10-menu/59-submenu operation. */
object OperationGrants {
    const val CORE_BUILD_ID = "ALVSIA-UNaux-20261028-RSA1"

    private data class GrantRoute(val menuId: Int, val operation: String)

    // Explicit routes prevent old 19-module numeric IDs from silently authorizing
    // the wrong operation after the catalog was consolidated to 10 main menus.
    private val routes = mapOf(
        "apk_structure_inspector" to GrantRoute(1, "apk_audit"),
        "apk_manifest_permission_audit" to GrantRoute(1, "apk_audit"),
        "apk_dex_bytecode_inspector" to GrantRoute(1, "apk_audit"),
        "apk_resource_table_inspector" to GrantRoute(1, "apk_audit"),
        "apk_compare_resource_diff" to GrantRoute(1, "apk_audit"),
        "apk_signature_integrity_verify" to GrantRoute(1, "apk_audit"),

        "pak_profile_fingerprint" to GrantRoute(2, "pak_tools"),
        "pak_explorer_info" to GrantRoute(2, "pak_tools"),
        "pak_extract_unpak" to GrantRoute(2, "pak_tools"),
        "pak_selective_extract" to GrantRoute(2, "pak_tools"),
        "pak_entry_compare_replace" to GrantRoute(2, "pak_tools"),
        "pak_rebuild_repack" to GrantRoute(2, "pak_tools"),
        "pak_compact_rebuild_verify" to GrantRoute(2, "pak_tools"),

        "obb_format_inspector" to GrantRoute(3, "obb_tools"),
        "obb_extractor" to GrantRoute(3, "obb_tools"),
        "mini_obb_zsdic_adapter" to GrantRoute(3, "obb_tools"),
        "gamepatch_obb_repacker" to GrantRoute(3, "game_patch"),
        "obb_integrity_pair_validator" to GrantRoute(3, "obb_tools"),

        "lua_smart_analyze" to GrantRoute(4, "lua_tools"),
        "lua_vm_version_detector" to GrantRoute(4, "lua_tools"),
        "lua_bytecode_inspector" to GrantRoute(4, "lua_tools"),
        "lua_smart_decompile" to GrantRoute(4, "lua_tools"),
        "lua_recovery_normalize" to GrantRoute(4, "lua_tools"),
        "lua_t24_bgmi_pubg_converter" to GrantRoute(4, "lua_tools"),
        "lua_protect_compile" to GrantRoute(4, "lua_protector"),
        "lua_custom_inject" to GrantRoute(4, "lua_inject"),
        "lua_round_trip_validator" to GrantRoute(4, "lua_tools"),

        "crypto_xor_multi_xor" to GrantRoute(5, "xor_suite"),
        "crypto_aes_candidate_transform" to GrantRoute(5, "decrypt_engine"),
        "crypto_sm4_engine" to GrantRoute(5, "decrypt_engine"),
        "crypto_zuc_engine" to GrantRoute(5, "decrypt_engine"),
        "crypto_key_pattern_scanner" to GrantRoute(5, "alvsia_private_tool"),
        "crypto_output_validator" to GrantRoute(5, "decrypt_engine"),

        "forensics_universal_file_detection" to GrantRoute(6, "file_scan"),
        "forensics_file_signature_hash" to GrantRoute(6, "file_scan"),
        "forensics_string_url_recovery" to GrantRoute(6, "string_recover"),
        "forensics_entropy_region" to GrantRoute(6, "file_scan"),
        "forensics_hex_structure_viewer" to GrantRoute(6, "file_scan"),
        "forensics_evidence_report" to GrantRoute(6, "export_report"),

        "modding_uasset_uexp_inspector" to GrantRoute(7, "file_scan"),
        "modding_ue4_string_id_extractor" to GrantRoute(7, "string_recover"),
        "modding_skin_pair_finder" to GrantRoute(7, "skin_obb"),
        "modding_zsdic_analyzer" to GrantRoute(7, "obb_tools"),
        "modding_offset_size_fixer" to GrantRoute(7, "game_patch"),
        "modding_resource_mapping_recovery" to GrantRoute(7, "game_patch"),

        "native_elf_so_inspector" to GrantRoute(8, "so_analyzer"),
        "native_strings_symbols" to GrantRoute(8, "string_recover"),
        "native_abi_dependency_report" to GrantRoute(8, "so_analyzer"),
        "native_xref_reference_analyzer" to GrantRoute(8, "so_analyzer"),
        "native_authorized_runtime_trace" to GrantRoute(8, "frida_tracer"),

        "workspace_file_manager" to GrantRoute(9, "workspace"),
        "workspace_recent_files_favorites" to GrantRoute(9, "workspace"),
        "workspace_batch_job_queue" to GrantRoute(9, "workspace"),
        "workspace_resume_cancel_progress" to GrantRoute(9, "workspace"),
        "workspace_output_browser_history" to GrantRoute(9, "export_report"),

        "lab_engine_registry" to GrantRoute(10, "workspace"),
        "lab_engine_self_test" to GrantRoute(10, "workspace"),
        "lab_regression_diff_compare" to GrantRoute(10, "anti_re_audit"),
        "lab_large_file_benchmark" to GrantRoute(10, "workspace")
    )

    fun operationFor(moduleId: Int, subId: String): String? {
        val route = routes[subId.trim().lowercase()] ?: return null
        return route.operation.takeIf { route.menuId == moduleId }
    }

    fun obtainAndInstall(operation: String): Pair<Boolean, String> {
        if (operation !in setOf(
            "pak_tools", "obb_tools", "skin_obb", "lua_tools", "file_scan",
            "workspace", "export_report", "rebrand", "so_analyzer", "frida_tracer",
            "xor_suite", "decrypt_engine", "string_recover", "lua_inject",
            "anti_re_audit", "lua_protector", "alvsia_private_tool", "game_patch", "apk_audit"
        )) return false to "operation is not allowlisted"
        val panel = PanelHolder.client ?: return false to "panel client unavailable"
        val result = panel.requestOperationGrant(operation, CORE_BUILD_ID)
        if (!result.ok || result.proofJson.isBlank()) return false to "panel grant rejected: ${result.message}"
        val installed = PythonBridgeRunner.installOperationProof(result.proofJson, operation)
        return if (installed) true to "Unaux RS256 JWT installed"
        else false to "engine rejected Unaux JWT grant"
    }
}

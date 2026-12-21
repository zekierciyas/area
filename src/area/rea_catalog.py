"""Which of REA's MCP tools area uses, and why it leaves the others alone.

REA 6.10.1 has 263 tools. area is a static auditor for apps and libraries, so most are not its job.
Every tool is put in one class, and `tests/test_rea_catalog.py` fails when the pinned version has a tool
that is not classified. That is how a REA update gets reviewed: a new tool must be read and classified
before the pin moves.

  used            area calls it (it is a step of `standard` or `deep`)
  planned         static, fits Android, iOS, Electron, .NET or native targets, not wired yet
  other-targets   static, but for targets area does not audit (firmware, WASM, EVM, packet captures, ...)
  dynamic         runs, drives or debugs a target, a device or a browser. Out of scope: area never
                  executes what it audits
  session         helpers around a native analysis session or evidence handling; area's steps use them
                  indirectly or do not need them
"""
from __future__ import annotations

import re
from typing import Dict, List, Set

USED: Set[str] = {
    "audit_release_exposure", "inspect_apk_signature", "inspect_android_package",
    "inspect_android_jni_bindings", "inspect_binary_hardening", "inspect_il2cpp_metadata",
    "identify_flutter_build", "inspect_electron_fuses", "analyze_javascript_application",
    "open_binary", "decompile_all", "close_binary",
}

PLANNED: Set[str] = {
    # Android
    "decode_android_resources", "inspect_android_class", "inspect_android_method", "search_android_classes",
    "trace_android_references", "project_android_application_graph", "inspect_artifact",
    "inspect_apktool_client", "inspect_maven_gradle_metadata", "inspect_dart_aot",
    # native code
    "binary_overview", "list_procedures", "list_strings", "list_segments", "list_names", "search_strings",
    "search_bytes", "search_procedures", "get_call_graph", "analyze_function", "batch_decompile",
    "procedure_pseudo_code", "procedure_callers", "procedure_callees", "procedure_references",
    "trace_native_values", "resolve_native_call_targets", "inspect_native_exports", "inspect_binary_layout",
    "inspect_elf_dependencies", "inspect_elf_notes", "inspect_byte_entropy", "inspect_native_initializers",
    "inspect_native_api", "trace_feature", "find_xrefs_to_name", "xrefs", "match_native_functions",
    "inspect_pe_imports", "inspect_pe_certificates", "inspect_pe_resources", "inspect_pe_load_config",
    # iOS and macOS
    "inspect_macho", "inspect_signature", "inspect_plist", "get_objc_classes", "get_objc_protocols",
    "analyze_swift_types", "demangle_swift", "inspect_native_dispatch_metadata",
    "project_apple_application_graph", "inspect_asset_catalog", "inspect_keyed_archive",
    "trace_dylib_resolution", "list_architectures",
    # .NET
    "inspect_managed_artifact", "inspect_managed_members", "inspect_managed_native_boundaries",
    "project_managed_application_graph", "verify_managed_native_boundaries", "inspect_nuget_nupkg",
    # JavaScript and Electron
    "recover_javascript_sources", "trace_javascript_semantics", "inspect_v8_code_cache",
    "compare_application_versions", "inspect_desktop_application", "trace_call_path",
}

# Static tools for targets area does not audit.
OTHER_TARGETS = re.compile(
    r"firmware|uefi|devicetree|kernel_module|wasm|evm|gpu|pcap|packet|ntfs|windows_shortcut|erlang|"
    r"python_pyc|go_binary|rust_binary|model_artifact|sqlite|api_contract|signal|apple_ips|"
    r"recorded_crash|harmony|elf_debug_link|elf_unwind|dwarf|gguf|extract_artifact|objdump|"
    r"compare_(web|wasm|process|static_and_observed|bundles|javascript_export|source_to_bundle|managed|"
    r"artifacts|functions)|find_changed_behavior|web_(network|script|module|source)|export_web|"
    r"import_managed|build_reconstruction|evaluate_reconstruction|verify_reconstruction|verify_unknown|"
    r"decode_interface_builder|webmcp|trace_application_feature|trace_web")

# Runs, drives or debugs something: out of scope, area never executes what it audits.
DYNAMIC = re.compile(
    r"adb|frida|gdb|rizin|cutter|build_|_build|observe_|capture_|instrument|^start_|^stop_|"
    r"install_|push_|pull_|collect_|correlate_static_and_runtime|reconcile_javascript_runtime|browser|"
    r"web_session|web_page|web_event|electron_page|electron_target|native_ui|process_capture|"
    r"measure_|act_on|check_build|mark_build|record_build|jeb|javascript_runtime|execute_|"
    r"inspect_playwright|trace_native_ui|resume_|load_frida|unload_frida|discover_webmcp|"
    r"inspect_pcap_client|inspect_packet|analyze_web_bundle")

SESSION = re.compile(
    r"^(set_|unset_|goto|next_|prev_|current_|comment|inline_comment|annotate|address_name|reset_|update_|"
    r"record_unknown|list_bookmarks|list_documents|list_unknowns|get_navigation|close_|open_|binary_session|"
    r"guided|read_guidance|search_guidance|inspect_analysis|inspect_address|inspect_native_|inspect_with_|"
    r"export_|import_evidence|get_evidence|read_bytes|read_function|procedure_|resolve_containing|"
    r"address_to_file|build_call_path|inspect_analysis_settings|analyze_function|list_architectures)")


def classify(name: str) -> str:
    if name in USED:
        return "used"
    if name in PLANNED:
        return "planned"
    if DYNAMIC.search(name):
        return "dynamic"
    if OTHER_TARGETS.search(name):
        return "other-targets"
    if SESSION.search(name):
        return "session"
    return "unclassified"


def summary(names: List[str]) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for n in sorted(names):
        out.setdefault(classify(n), []).append(n)
    return out

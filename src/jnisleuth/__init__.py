"""JNISleuth-MCP: Automated RegisterNatives Recovery, Stripped ARM64 .so Type Reconstruction, and Unified Jadx + Ghidra MCP Server."""

from .dex_parser import DexParser, parse_dex_Or_apk, parse_dex_or_apk
from .elf_scanner import ElfBinary
from .emulator import (
    EmulatedRegistration,
    EmulatedString,
    EmulationResult,
    PureArm64Emulator,
    emulate_jni_onload,
    is_unicorn_available,
)
from .ida_bridge import (
    detect_ida9_environment,
    generate_ida_jni_c_header,
    sync_ida_jni_types,
)
from .models import (
    CrossBoundarySlice,
    DexNativeMethod,
    ExtractedNativeString,
    JNITripletCandidate,
    JNIUpcallSite,
    NativeSyscallSite,
    ResolvedJNIBinding,
    build_c_jni_signature,
    jni_type_to_c_type,
    jni_type_to_java_type,
    mangle_jni_symbol,
    parse_jni_method_descriptor,
)
from .ollvm_resolver import (
    OLLVMStateTransition,
    ResolvedIndirectBranch,
    discover_ollvm_candidate_offsets,
    patch_ollvm_indirect_branches,
    resolve_ollvm_indirect_branches,
)
from .report_html import build_full_studio_payload, generate_html_report, render_studio_html
from .static_heuristic import (
    analyze_apk_bundle,
    correlate_jni_bindings,
    extract_jni_onload_strings,
    scan_elf_jni_triplets,
)
from .ui_server import create_ui_server, run_ui_server
from .vtable_analyzer import (
    lookup_jni_vtable_offset,
    reconstruct_decompiled_c,
    scan_inline_syscalls,
    trace_jni_upcalls,
)

__version__ = "0.4.0"

__all__ = [
    "__version__",
    "CrossBoundarySlice",
    "DexNativeMethod",
    "DexParser",
    "ElfBinary",
    "EmulatedRegistration",
    "EmulatedString",
    "EmulationResult",
    "ExtractedNativeString",
    "JNITripletCandidate",
    "JNIUpcallSite",
    "NativeSyscallSite",
    "OLLVMStateTransition",
    "PureArm64Emulator",
    "ResolvedIndirectBranch",
    "ResolvedJNIBinding",
    "analyze_apk_bundle",
    "build_c_jni_signature",
    "build_full_studio_payload",
    "correlate_jni_bindings",
    "create_ui_server",
    "detect_ida9_environment",
    "discover_ollvm_candidate_offsets",
    "emulate_jni_onload",
    "extract_jni_onload_strings",
    "generate_html_report",
    "generate_ida_jni_c_header",
    "is_unicorn_available",
    "jni_type_to_c_type",
    "jni_type_to_java_type",
    "lookup_jni_vtable_offset",
    "mangle_jni_symbol",
    "parse_dex_Or_apk",
    "parse_dex_or_apk",
    "parse_jni_method_descriptor",
    "patch_ollvm_indirect_branches",
    "reconstruct_decompiled_c",
    "render_studio_html",
    "resolve_ollvm_indirect_branches",
    "run_ui_server",
    "scan_elf_jni_triplets",
    "scan_inline_syscalls",
    "sync_ida_jni_types",
    "trace_jni_upcalls",
]


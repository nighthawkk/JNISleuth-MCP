"""Comprehensive unit and integration test suite for JNISleuth-MCP."""

from __future__ import annotations

import ctypes
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from jnisleuth.cli import main as cli_main
from jnisleuth.dex_parser import DexParser, parse_dex_Or_apk, parse_dex_or_apk
from jnisleuth.elf_scanner import (
    ELF_MAGIC,
    ELFCLASS32,
    EM_ARM,
    PF_R,
    PF_X,
    PT_LOAD,
    R_ARM_RELATIVE,
    SHF_ALLOC,
    SHF_EXECINSTR,
    SHT_PROGBITS,
    SHT_RELA,
    SHT_STRTAB,
    ElfBinary,
)
from jnisleuth.ghidra_bridge import sync_ghidra_jni_types
from jnisleuth.mcp_server import (
    deobfuscate_jni_strings,
    extract_jni_onload_strings,
    get_cross_boundary_callgraph,
    get_cross_boundary_slice,
    import_dynamic_trace,
    list_jni_methods,
    mcp,
    resolve_apk_jni_map,
    trace_jni_callbacks,
    trace_jni_upcalls,
)
from jnisleuth.models import (
    build_c_jni_signature,
    is_valid_jni_method_descriptor,
    jni_type_to_c_type,
    mangle_jni_symbol,
    parse_jni_method_descriptor,
)
from jnisleuth.sample_generator import (
    ARM64_RET,
    _arm64_add_imm,
    _arm64_bl,
    _arm64_blr,
    _arm64_ldr_uimm64,
    _arm64_movk,
    _arm64_movz,
    _arm64_str_uimm64,
    build_dex_bytes,
    generate_all_samples,
)
from jnisleuth.static_heuristic import (
    analyze_apk_bundle,
    correlate_jni_bindings,
    extract_jni_onload_strings as raw_extract_onload_strings,
    scan_elf_jni_triplets,
)
from jnisleuth.vtable_analyzer import (
    JNI_NATIVE_INTERFACE_ENTRIES,
    lookup_jni_vtable_offset,
    trace_jni_upcalls as raw_trace_jni_upcalls,
)
import struct


class TestJNISleuthMCP(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sample_paths = generate_all_samples(REPO_ROOT)
        cls.apk_path = Path(cls.sample_paths["banker_dropper_apk"])
        cls.so_path = Path(cls.sample_paths["libcore_crypto_so"])
        cls.trace_path = Path(cls.sample_paths["register_natives_trace_json"])

    def test_jni_descriptor_and_mangling(self) -> None:
        params, ret = parse_jni_method_descriptor("([BLjava/lang/String;)[B")
        self.assertEqual(params, ["[B", "Ljava/lang/String;"])
        self.assertEqual(ret, "[B")
        self.assertEqual(jni_type_to_c_type("[B"), "jbyteArray")
        self.assertEqual(jni_type_to_c_type("Ljava/lang/String;"), "jstring")
        self.assertTrue(is_valid_jni_method_descriptor("(Landroid/content/Context;I)Z"))
        self.assertFalse(is_valid_jni_method_descriptor("not_a_signature"))
        self.assertFalse(is_valid_jni_method_descriptor("(V)V"))
        self.assertFalse(is_valid_jni_method_descriptor("()"))

        short_sym, long_sym = mangle_jni_symbol(
            "com.dropper.Core", "decrypt_payload", "([BLjava/lang/String;)[B"
        )
        self.assertEqual(short_sym, "Java_com_dropper_Core_decrypt_1payload")
        self.assertEqual(
            long_sym,
            "Java_com_dropper_Core_decrypt_1payload___3BLjava_lang_String_2",
        )

        c_name, c_proto, _ = build_c_jni_signature(
            "com.dropper.Core",
            "decryptPayload",
            "([BLjava/lang/String;)[B",
            is_static=False,
            param_names=["encryptedData", "rc4KeyStr"],
        )
        self.assertEqual(c_name, "Java_com_dropper_Core_decryptPayload")
        self.assertEqual(
            c_proto,
            "jbyteArray Java_com_dropper_Core_decryptPayload(JNIEnv *env, jobject thiz, jbyteArray encryptedData, jstring rc4KeyStr)",
        )

    def test_multi_dex_parsing_and_callers(self) -> None:
        methods, dex_count = parse_dex_or_apk(self.apk_path)
        methods_alias, dex_count_alias = parse_dex_Or_apk(self.apk_path)
        self.assertEqual(dex_count, 3)
        self.assertEqual(dex_count_alias, 3)
        self.assertEqual(len(methods), 14)
        self.assertEqual(len(methods_alias), 14)
        classes = {m.class_name for m in methods}
        self.assertEqual(
            classes,
            {
                "com.dropper.Core",
                "com.dropper.net.SocketBridge",
                "com.dropper.crypto.KeyVault",
                "com.dropper.env.AntiAnalysis",
            },
        )
        decrypt_m = next(m for m in methods if m.method_name == "decryptPayload")
        self.assertEqual(decrypt_m.jni_signature, "([BLjava/lang/String;)[B")
        self.assertTrue(
            any("invoke_decryptPayload" in caller for caller in decrypt_m.callers)
        )

    def test_elf_triplet_scanner_and_bundle_correlation(self) -> None:
        elf = ElfBinary.from_file(self.so_path)
        self.assertEqual(elf.arch_abi, "arm64-v8a")
        self.assertEqual(len(elf.get_exported_jni_symbols()), 0)

        triplets = scan_elf_jni_triplets(elf)
        self.assertEqual(len(triplets), 11)
        self.assertEqual(triplets[0].table_file_offset, 0x0004D210)

        bundle = analyze_apk_bundle(self.apk_path)
        self.assertEqual(bundle["static_resolved_count"], 11)
        self.assertEqual(bundle["dynamic_resolved_count"], 3)
        self.assertEqual(len(bundle["bindings"]), 14)

    def test_sectionless_and_32bit_arm_elf_scanning(self) -> None:
        # 1. Test section-header-stripped 64-bit ELF (e_shnum = 0, PT_LOAD fallback)
        raw_so = bytearray(self.so_path.read_bytes())
        # Zero out e_shoff and e_shnum in ELF64 header (offset 40 is e_shoff, offset 60 is e_shnum)
        struct.pack_into("<Q", raw_so, 40, 0)
        struct.pack_into("<H", raw_so, 60, 0)
        sectionless_elf = ElfBinary(bytes(raw_so), name="libsectionless.so")
        self.assertEqual(len(sectionless_elf.sections), 0)
        triplets_fallback = scan_elf_jni_triplets(sectionless_elf)
        self.assertEqual(len(triplets_fallback), 11)

        # 2. Test 32-bit armeabi-v7a ELF with Thumb bit (fnPtr | 1) and SHT_RELA relocation
        img32 = bytearray(0x4000)
        img32[0:4] = ELF_MAGIC
        img32[4] = ELFCLASS32
        img32[5] = 1  # little-endian
        img32[6] = 1
        # ELF32 header: e_type=3, e_machine=EM_ARM(40), e_version=1, e_entry=0x1000,
        # e_phoff=52, e_shoff=0x3000, e_flags=0, e_ehsize=52, e_phentsize=32, e_phnum=2,
        # e_shentsize=40, e_shnum=4, e_shstrndx=3
        struct.pack_into(
            "<HHIIIIIHHHHHH",
            img32,
            16,
            3,
            EM_ARM,
            1,
            0x1000,
            52,
            0x3000,
            0,
            52,
            32,
            2,
            40,
            4,
            3,
        )
        # Program headers: PT_LOAD .text (0x1000..0x1800, R|X) and .rodata (0x2000..0x2800, R)
        struct.pack_into("<8I", img32, 52, PT_LOAD, 0x1000, 0x1000, 0x1000, 0x800, 0x800, PF_R | PF_X, 0x1000)
        struct.pack_into("<8I", img32, 84, PT_LOAD, 0x2000, 0x2000, 0x2000, 0x800, 0x800, PF_R, 0x1000)
        # Strings in .rodata at 0x2100 and 0x2120
        img32[0x2100 : 0x2100 + 15] = b"decryptPayload\x00"
        img32[0x2120 : 0x2120 + 23] = b"([BLjava/lang/String;)[B\x00"
        # 32-bit JNINativeMethod triplet at 0x2200 with Thumb fnPtr (0x1234 | 1 = 0x1235)
        struct.pack_into("<III", img32, 0x2200, 0x2100, 0x2120, 0x1235)
        # Section headers + .shstrtab
        shstr = b"\x00.text\x00.rodata\x00.shstrtab\x00"
        img32[0x2700 : 0x2700 + len(shstr)] = shstr
        struct.pack_into("<10I", img32, 0x3000 + 40, 1, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 0x1000, 0x1000, 0x800, 0, 0, 4, 0)
        struct.pack_into("<10I", img32, 0x3000 + 80, 7, SHT_PROGBITS, SHF_ALLOC, 0x2000, 0x2000, 0x800, 0, 0, 4, 0)
        struct.pack_into("<10I", img32, 0x3000 + 120, 15, SHT_STRTAB, 0, 0, 0x2700, len(shstr), 0, 0, 1, 0)

        elf32 = ElfBinary(bytes(img32), name="libarm32.so")
        self.assertEqual(elf32.arch_abi, "armeabi-v7a")
        triplets32 = scan_elf_jni_triplets(elf32)
        self.assertEqual(len(triplets32), 1)
        self.assertEqual(triplets32[0].method_name, "decryptPayload")
        # Thumb bit must be stripped for fn_va / fn_file_offset
        self.assertEqual(triplets32[0].fn_va, 0x1234)
        self.assertEqual(triplets32[0].fn_file_offset, 0x1234)

    def test_vtable_offsets_and_upcall_tracer(self) -> None:
        self.assertEqual(len(JNI_NATIVE_INTERFACE_ENTRIES), 233)
        expected_offsets = {
            0x030: "FindClass",
            0x108: "GetMethodID",
            0x110: "CallObjectMethod",
            0x388: "GetStaticMethodID",
            0x538: "NewStringUTF",
            0x548: "GetStringUTFChars",
            0x550: "ReleaseStringUTFChars",
            0x5C0: "GetByteArrayElements",
            0x680: "SetByteArrayRegion",
            0x6B8: "RegisterNatives",
        }
        for byte_off, expected_name in expected_offsets.items():
            info = lookup_jni_vtable_offset(byte_off, is_64=True)
            self.assertIsNotNone(info)
            assert info is not None
            self.assertEqual(info[1], expected_name)
            info32 = lookup_jni_vtable_offset(byte_off // 2, is_64=False)
            self.assertIsNotNone(info32)
            assert info32 is not None
            self.assertEqual(info32[1], expected_name)

        # Verify both string and int offsets work on raw_trace_jni_upcalls
        raw_sites = raw_trace_jni_upcalls(self.so_path, "0x23c8")
        self.assertEqual(len(raw_sites), 3)

        upcall_res = trace_jni_upcalls(str(self.so_path), "0x23c8")
        api_names = [u["jni_api_name"] for u in upcall_res["upcalls"]]
        self.assertEqual(
            api_names,
            ["GetStringUTFChars", "GetByteArrayElements", "ReleaseStringUTFChars"],
        )

        init_upcalls = trace_jni_upcalls(str(self.so_path), "0x1a40")
        self.assertEqual(
            [u["jni_api_name"] for u in init_upcalls["upcalls"]],
            ["FindClass", "GetStaticMethodID", "CallStaticObjectMethod"],
        )
        self.assertEqual(
            init_upcalls["upcalls"][0]["resolved_args"].get("arg1"),
            "android/app/ActivityThread",
        )
        self.assertEqual(
            init_upcalls["upcalls"][1]["resolved_args"].get("member_name"),
            "currentApplication",
        )

    def test_vtable_tracer_stack_spill_and_callee_following(self) -> None:
        # Build a modified ELF with a wrapper at 0x001500 that spills X0 to [SP, #16],
        # reloads it into X20, calls GetVersion (+0x020), and then BLs to 0x004B20 (which calls ExceptionCheck +0x720)
        raw_so = bytearray(self.so_path.read_bytes())
        insns = [
            _arm64_str_uimm64(0, 31, 16),       # str x0, [sp, #16]
            _arm64_ldr_uimm64(20, 31, 16),      # ldr x20, [sp, #16]
            _arm64_add_imm(21, 20, 0),          # mov x21, x20 (via add #0)
            _arm64_ldr_uimm64(8, 21, 0),        # ldr x8, [x21]
            _arm64_ldr_uimm64(9, 8, 0x020),     # ldr x9, [x8, #0x20] (GetVersion)
            _arm64_blr(9),                      # blr x9
            _arm64_bl(0x001500 + 24, 0x004B20), # bl 0x4b20 (callee invokes ExceptionCheck)
            ARM64_RET,
        ]
        for i, word in enumerate(insns):
            struct.pack_into("<I", raw_so, 0x001500 + i * 4, word)

        elf = ElfBinary(bytes(raw_so), name="libcallee.so")
        sites = raw_trace_jni_upcalls(elf, 0x001500)
        self.assertEqual([s.jni_api_name for s in sites], ["GetVersion", "ExceptionCheck"])

    def test_cross_boundary_slice_before_and_after(self) -> None:
        slice_data = get_cross_boundary_slice(
            "com.dropper.Core#decryptPayload", apk_path=str(self.apk_path)
        )
        self.assertIn("System.loadLibrary(\"core-crypto\")", slice_data["java_caller_source"])
        self.assertIn("(**(code **)(*param_1 + 0x548))", slice_data["decompiled_c_before"])
        self.assertIn("(*env)->GetStringUTFChars(env, rc4KeyStr, NULL)", slice_data["decompiled_c_after"])
        self.assertIn("(*env)->GetByteArrayElements(env, encryptedData, NULL)", slice_data["decompiled_c_after"])

    def test_extract_jni_onload_strings_and_stp(self) -> None:
        res = extract_jni_onload_strings(str(self.so_path))
        extracted_vals = {s["value"] for s in res["strings"]}
        self.assertIn("signC2Beacon", extracted_vals)
        self.assertIn("connectRaw", extracted_vals)
        self.assertIn("https://c2.dropper-gate.net/api/v2/checkin", extracted_vals)
        self.assertIn("dalvik.system.InMemoryDexClassLoader", extracted_vals)
        self.assertIn("com/dropper/Core", extracted_vals)

        # Also test STP Xt1, Xt2, [SP, #offset] 16-byte stack string reconstruction
        raw_so = bytearray(self.so_path.read_bytes())
        q1 = int.from_bytes(b"stpStack", "little")
        q2 = int.from_bytes(b"Secret!\x00", "little")
        # STP X11, X12, [SP, #0x60] -> 0xA90003E0 | (imm7 << 15) | (rt2 << 10) | rt1, imm7 = 0x60 // 8 = 12
        stp_insn = 0xA90003E0 | (12 << 15) | (12 << 10) | 11
        stp_seq = [
            _arm64_movz(11, q1 & 0xFFFF, 0),
            _arm64_movk(11, (q1 >> 16) & 0xFFFF, 16),
            _arm64_movk(11, (q1 >> 32) & 0xFFFF, 32),
            _arm64_movk(11, (q1 >> 48) & 0xFFFF, 48),
            _arm64_movz(12, q2 & 0xFFFF, 0),
            _arm64_movk(12, (q2 >> 16) & 0xFFFF, 16),
            _arm64_movk(12, (q2 >> 32) & 0xFFFF, 32),
            _arm64_movk(12, (q2 >> 48) & 0xFFFF, 48),
            stp_insn,
            ARM64_RET,
        ]
        for i, word in enumerate(stp_seq):
            struct.pack_into("<I", raw_so, 0x005400 + i * 4, word)
        stp_elf = ElfBinary(bytes(raw_so), name="libstp.so")
        stp_strings = {s.value for s in raw_extract_onload_strings(stp_elf)}
        self.assertIn("stpStackSecret!", stp_strings)

    def test_ghidra_sync_and_mcp_jsonrpc(self) -> None:
        sync_res = sync_ghidra_jni_types(str(self.trace_path), project_name="test_proj.gpr")
        self.assertEqual(sync_res["status"], "synced")
        self.assertEqual(sync_res["jni_vtable_slots_applied"], 233)
        self.assertEqual(sync_res["synced_function_count"], 3)

        # Verify blueprint alias tools work identically
        self.assertEqual(list_jni_methods(str(self.apk_path))["declared_native_count"], 14)
        self.assertEqual(
            get_cross_boundary_callgraph("decryptPayload", str(self.apk_path))["qualified_method"],
            "com.dropper.Core#decryptPayload",
        )
        self.assertEqual(trace_jni_callbacks(str(self.so_path), "0x23c8")["upcall_count"], 3)
        self.assertEqual(import_dynamic_trace(str(self.trace_path))["synced_function_count"], 3)
        self.assertGreaterEqual(deobfuscate_jni_strings(str(self.so_path))["string_count"], 5)

        # Verify MCP JSON-RPC 2.0 protocol handler
        if hasattr(mcp, "handle_jsonrpc_request"):
            init_resp = mcp.handle_jsonrpc_request(
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
            )
            self.assertEqual(init_resp["result"]["serverInfo"]["name"], "jnisleuth-mcp")

            list_resp = mcp.handle_jsonrpc_request(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
            )
            tool_names = {t["name"] for t in list_resp["result"]["tools"]}
            self.assertTrue(
                {
                    "resolve_apk_jni_map",
                    "get_cross_boundary_slice",
                    "trace_jni_upcalls",
                    "sync_ghidra_jni_types",
                    "extract_jni_onload_strings",
                }.issubset(tool_names)
            )

            call_resp = mcp.handle_jsonrpc_request(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "resolve_apk_jni_map",
                        "arguments": {"apk_path": str(self.apk_path)},
                    },
                }
            )
            self.assertFalse(call_resp["result"]["isError"])
            payload = json.loads(call_resp["result"]["content"][0]["text"])
            self.assertEqual(payload["declared_native_count"], 14)

    def test_cli_commands(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["scan", "--apk", str(self.apk_path)])
        self.assertEqual(rc, 0)
        output = buf.getvalue()
        self.assertIn("Found 14 declared `native` methods across 4 classes.", output)
        self.assertIn("Resolved 11/14 methods via static struct table @ 0x0004d210", output)
        self.assertIn("com.dropper.Core#decryptPayload", output)
        self.assertIn("libcore.so+0x0023c8", output)

        # Test slice CLI
        buf_slice = io.StringIO()
        with redirect_stdout(buf_slice):
            rc_s = cli_main(["slice", "--method", "com.dropper.Core#decryptPayload", "--apk", str(self.apk_path)])
        self.assertEqual(rc_s, 0)
        self.assertIn("Java_com_dropper_Core_decryptPayload", buf_slice.getvalue())

    def test_native_dobby_agent_compilation_and_execution(self) -> None:
        gcc = shutil.which("gcc")
        if not gcc:
            self.skipTest("gcc not available on host")

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            so_out = tmp_path / "libjnisleuth_agent_test.so"
            trace_out1 = tmp_path / "dobby_captured_1.json"
            trace_out2 = tmp_path / "dobby_captured_2.json"
            unpacked_dex_out = tmp_path / "unpacked_dump.dex"

            cmd = [
                gcc,
                "-x",
                "c",
                "-std=c11",
                "-O2",
                "-shared",
                "-fPIC",
                "-I",
                str(REPO_ROOT / "agent-native" / "include"),
                str(REPO_ROOT / "agent-native" / "src" / "elf_utils.cpp"),
                str(REPO_ROOT / "agent-native" / "src" / "jni_hook.cpp"),
                "-ldl",
                "-lpthread",
                "-o",
                str(so_out),
            ]
            subprocess.run(cmd, check=True)
            self.assertTrue(so_out.exists())

            lib = ctypes.CDLL(str(so_out))
            lib.jnisleuth_set_trace_output_path.argtypes = [ctypes.c_char_p]
            lib.jnisleuth_set_trace_output_path(str(trace_out1).encode("utf-8"))

            class JNINativeMethodC(ctypes.Structure):
                _fields_ = [
                    ("name", ctypes.c_char_p),
                    ("signature", ctypes.c_char_p),
                    ("fnPtr", ctypes.c_void_p),
                ]

            fn_addr = ctypes.cast(lib.jnisleuth_hooked_RegisterNatives, ctypes.c_void_p).value
            methods_arr = (JNINativeMethodC * 1)(
                JNINativeMethodC(
                    b"signC2Beacon",
                    b"(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
                    ctypes.c_void_p(fn_addr),
                )
            )
            lib.jnisleuth_hooked_RegisterNatives.argtypes = [
                ctypes.c_void_p,
                ctypes.c_char_p,
                ctypes.POINTER(JNINativeMethodC),
                ctypes.c_int,
            ]
            lib.jnisleuth_hooked_RegisterNatives.restype = ctypes.c_int

            # Test slash-formatted JNI class descriptor normalization (`Lcom/dropper/Core;` -> `com.dropper.Core`)
            rc = lib.jnisleuth_hooked_RegisterNatives(
                None,
                b"Lcom/dropper/Core;",
                methods_arr,
                1,
            )
            self.assertEqual(rc, 0)
            self.assertTrue(trace_out1.exists())

            captured = json.loads(trace_out1.read_text(encoding="utf-8"))
            self.assertEqual(captured["agent"], "jnisleuth-dobby")
            self.assertEqual(len(captured["registrations"]), 1)
            reg = captured["registrations"][0]
            self.assertEqual(reg["class_name"], "com.dropper.Core")
            self.assertEqual(reg["method_name"], "signC2Beacon")
            self.assertEqual(reg["so_name"], "libjnisleuth_agent_test.so")
            self.assertTrue(int(reg["fn_offset"], 16) > 0)

            # Switch trace output path and verify fresh JSON trace is written cleanly
            lib.jnisleuth_set_trace_output_path(str(trace_out2).encode("utf-8"))
            rc2 = lib.jnisleuth_hooked_RegisterNatives(
                None,
                b"com/dropper/net/SocketBridge",
                methods_arr,
                1,
            )
            self.assertEqual(rc2, 0)
            captured2 = json.loads(trace_out2.read_text(encoding="utf-8"))
            self.assertEqual(len(captured2["registrations"]), 1)
            self.assertEqual(captured2["registrations"][0]["class_name"], "com.dropper.net.SocketBridge")

            # Test DexFile::OpenCommon unpacker hook
            lib.jnisleuth_hooked_DexFile_OpenCommon.argtypes = [
                ctypes.c_char_p,
                ctypes.c_size_t,
                ctypes.c_char_p,
                ctypes.c_char_p,
            ]
            lib.jnisleuth_hooked_DexFile_OpenCommon.restype = ctypes.c_int
            dex_sample = build_dex_bytes([("Lcom/dropper/Unpacked;", [("hiddenNative", "()V", 0x0101)])])
            rc_dex = lib.jnisleuth_hooked_DexFile_OpenCommon(
                dex_sample,
                len(dex_sample),
                b"memory://classes.dex",
                str(unpacked_dex_out).encode("utf-8"),
            )
            self.assertEqual(rc_dex, 0)
            unpacked_methods, _ = parse_dex_or_apk(unpacked_dex_out)
            self.assertEqual(len(unpacked_methods), 1)
            self.assertEqual(unpacked_methods[0].qualified_name, "com.dropper.Unpacked#hiddenNative")

    def test_ollvm_indirect_branch_resolver_and_patcher(self) -> None:
        from jnisleuth.mcp_server import resolve_ollvm_indirect_branches

        with tempfile.TemporaryDirectory() as tmpdir:
            patched_so = Path(tmpdir) / "libcore-crypto.deobf.so"
            res = resolve_ollvm_indirect_branches(
                str(self.so_path),
                fn_offset="0x5200",
                patch_output_path=str(patched_so),
            )
            self.assertEqual(res["indirect_branch_count"], 2)
            b0 = res["indirect_branches"][0]
            self.assertEqual(b0["pattern_type"], "OLLVM CSEL Flattened Dispatcher")
            self.assertEqual(b0["condition"], "EQ")
            self.assertEqual(b0["state_register"], "W20")
            self.assertEqual(b0["compared_state_id"], "0x13370001")
            self.assertEqual(len(b0["target_vas"]), 2)

            b1 = res["indirect_branches"][1]
            self.assertEqual(b1["pattern_type"], "OLLVM Indirect Jump-Table Dispatch")
            self.assertEqual(b1["target_vas"], ["0x005300", "0x005310", "0x005320"])

            self.assertEqual(len(res["state_transitions"]), 1)
            st0 = res["state_transitions"][0]
            self.assertEqual(st0["state_id"], "0x13370001")
            self.assertTrue(st0["calls_register_natives"])

            # Verify binary ELF patching replaced CSEL + BR X8 with B.EQ + B
            self.assertTrue(patched_so.exists())
            self.assertEqual(res["patched_branch_count"], 2)
            patched_elf = ElfBinary.from_file(patched_so)
            csel_off = int(b0["csel_va"], 16)
            br_off = int(b0["site_offset"], 16)
            word_bcond = struct.unpack_from("<I", patched_elf.data, csel_off)[0]
            word_b = struct.unpack_from("<I", patched_elf.data, br_off)[0]
            self.assertEqual(word_bcond & 0xFF000000, 0x54000000)
            self.assertEqual(word_b & 0xFC000000, 0x14000000)

            # Re-running OLLVM scanner on the patched ELF should find 0 indirect branches
            res_after = resolve_ollvm_indirect_branches(str(patched_so), fn_offset="0x5200")
            self.assertEqual(res_after["indirect_branch_count"], 0)

    def test_ida_pro_9_backend_and_header_generation(self) -> None:
        import types
        from unittest import mock
        from jnisleuth.ida_bridge import (
            detect_ida9_environment,
            generate_ida_jni_c_header,
            sync_ida_jni_types,
        )
        from jnisleuth.mcp_server import resolve_ollvm_indirect_branches

        c_hdr = generate_ida_jni_c_header()
        self.assertIn("struct JNINativeInterface_ {", c_hdr)
        self.assertIn("(*GetStringUTFChars)", c_hdr)
        self.assertIn("(*RegisterNatives)", c_hdr)
        self.assertIn("typedef const struct JNINativeInterface_ *JNIEnv;", c_hdr)

        env_info = detect_ida9_environment()
        self.assertIn("preferred_backend", env_info)

        ollvm_res = resolve_ollvm_indirect_branches(str(self.so_path), fn_offset="0x5200")
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_p = Path(tmpdir)
            manifest_out = tmp_p / "ida_manifest.json"
            hdr_out = tmp_p / "jnisleuth_jni.h"

            ida_res = sync_ida_jni_types(
                str(self.trace_path),
                database_name="test_dropper.i64",
                output_manifest_path=manifest_out,
                output_header_path=hdr_out,
                ollvm_branches=ollvm_res["indirect_branches"],
            )
            self.assertEqual(ida_res["status"], "synced")
            self.assertEqual(ida_res["jni_vtable_slots_applied"], 233)
            self.assertEqual(ida_res["synced_function_count"], 3)
            self.assertEqual(ida_res["ollvm_indirect_branch_count"], 2)
            self.assertTrue(manifest_out.exists())
            self.assertTrue(hdr_out.exists())

            # Test IDAPython 9.0 script `apply_manifest_in_ida` using mocked IDA 9.0 modules
            ida_scripts_dir = REPO_ROOT / "ida_scripts"
            if str(ida_scripts_dir) not in sys.path:
                sys.path.insert(0, str(ida_scripts_dir))
            import ResolveJNIBridge_IDA  # type: ignore

            mock_xrefs: list[tuple[int, int, int]] = []
            mock_names: dict[int, str] = {}
            mock_types: dict[int, str] = {}

            fake_ida_auto = types.SimpleNamespace(auto_wait=lambda: None)
            fake_ida_bytes = types.SimpleNamespace(set_cmt=lambda ea, cmt, rpt: True)
            fake_ida_funcs = types.SimpleNamespace(
                get_func=lambda ea: None, add_func=lambda ea: True
            )
            fake_ida_hexrays = types.SimpleNamespace(
                init_hexrays_plugin=lambda: True,
                decompile=lambda ea: f"/* Hex-Rays decompiled @ 0x{ea:x} */",
            )
            fake_ida_nalt = types.SimpleNamespace(get_imagebase=lambda: 0x0)
            fake_ida_name = types.SimpleNamespace(
                SN_NOWARN=1,
                SN_FORCE=2,
                set_name=lambda ea, name, flags: (mock_names.update({ea: name}) or True),
            )
            fake_ida_typeinf = types.SimpleNamespace(idc_parse_types=lambda hdr, flags: 0)
            fake_ida_xref = types.SimpleNamespace(
                fl_JN=19,
                XREF_USER=32,
                add_cref=lambda frm, to, flags: mock_xrefs.append((frm, to, flags)),
            )
            fake_idc = types.SimpleNamespace(
                SetType=lambda ea, decl: (mock_types.update({ea: decl}) or True)
            )

            manifest_data = json.loads(manifest_out.read_text(encoding="utf-8"))
            with mock.patch.dict(
                sys.modules,
                {
                    "ida_auto": fake_ida_auto,
                    "ida_bytes": fake_ida_bytes,
                    "ida_funcs": fake_ida_funcs,
                    "ida_hexrays": fake_ida_hexrays,
                    "ida_nalt": fake_ida_nalt,
                    "ida_name": fake_ida_name,
                    "ida_typeinf": fake_ida_typeinf,
                    "ida_xref": fake_ida_xref,
                    "idc": fake_idc,
                },
            ):
                applied = ResolveJNIBridge_IDA.apply_manifest_in_ida(manifest_data)
                self.assertEqual(applied["parsed_type_errors"], 0)
                self.assertEqual(applied["renamed_count"], 3)
                self.assertEqual(applied["typed_count"], 3)
                self.assertEqual(applied["ollvm_xrefs_added"], 5)
                self.assertEqual(len(mock_xrefs), 5)

    def test_ida_c_header_compiles_cleanly_with_gcc(self) -> None:
        from jnisleuth.ida_bridge import generate_ida_jni_c_header

        c_hdr = generate_ida_jni_c_header(is_64=True)
        # Ensure double-declarator regression never recurs
        self.assertNotIn("(*GetVersion)(*GetVersion)", c_hdr)
        self.assertIn("jint (*GetVersion)(JNIEnv *env);", c_hdr)
        self.assertIn("typedef void *va_list;", c_hdr)
        self.assertIn("typedef union jvalue {", c_hdr)

        gcc = shutil.which("gcc")
        if gcc:
            proc = subprocess.run(
                [gcc, "-x", "c", "-std=c11", "-fsyntax-only", "-Wall", "-Wextra", "-"],
                input=c_hdr,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)

    def test_ghidra_resolve_script_populates_233_vtable_slots(self) -> None:
        import types
        from unittest import mock
        from jnisleuth.ghidra_bridge import build_ghidra_type_spec

        ghidra_scripts_dir = REPO_ROOT / "ghidra_scripts"
        if str(ghidra_scripts_dir) not in sys.path:
            sys.path.insert(0, str(ghidra_scripts_dir))
        import ResolveJNIBridge  # type: ignore

        added_fields: dict[str, list[str]] = {}

        class FakeStruct:
            def __init__(self, cat, name, size):
                self.name = name
                self.fields: list[str] = []
                added_fields[name] = self.fields

            def add(self, dt, size, field_name, comment):
                self.fields.append(field_name)

        class FakeFnDef:
            def __init__(self, cat, name):
                self.name = name

            def setReturnType(self, dt):
                self.ret = dt

        class FakeDTM:
            def getDataOrganization(self):
                return types.SimpleNamespace(getPointerSize=lambda: 8)

            def resolve(self, dt, handler):
                return dt

        fake_dt_ctor = lambda *args, **kwargs: types.SimpleNamespace(args=args)
        with mock.patch.multiple(
            ResolveJNIBridge,
            CategoryPath=fake_dt_ctor,
            PointerDataType=fake_dt_ctor,
            TypedefDataType=fake_dt_ctor,
            StructureDataType=FakeStruct,
            FunctionDefinitionDataType=FakeFnDef,
            VoidDataType=types.SimpleNamespace(dataType="void"),
            CharDataType=types.SimpleNamespace(dataType="char"),
            UnsignedCharDataType=types.SimpleNamespace(dataType="uchar"),
            UnsignedShortDataType=types.SimpleNamespace(dataType="ushort"),
            ShortDataType=types.SimpleNamespace(dataType="short"),
            IntegerDataType=types.SimpleNamespace(dataType="int"),
            LongLongDataType=types.SimpleNamespace(dataType="longlong"),
            FloatDataType=types.SimpleNamespace(dataType="float"),
            DoubleDataType=types.SimpleNamespace(dataType="double"),
            create=True,
        ):
            resolved = ResolveJNIBridge.build_jni_datatypes(
                FakeDTM(), type_spec=build_ghidra_type_spec()
            )
            self.assertIn("JNIEnv *", resolved)
            self.assertIn("JavaVM *", resolved)
            self.assertEqual(len(added_fields["JNINativeInterface_"]), 233)
            self.assertEqual(len(added_fields["JNIInvokeInterface_"]), 8)
            self.assertIn("GetStringUTFChars", added_fields["JNINativeInterface_"])
            self.assertIn("RegisterNatives", added_fields["JNINativeInterface_"])

    def test_elf_pt_dynamic_and_relr_decoding_when_sectionless(self) -> None:
        from jnisleuth.elf_scanner import (
            DT_HASH,
            DT_INIT_ARRAY,
            DT_INIT_ARRAYSZ,
            DT_NULL,
            DT_RELR,
            DT_RELRSZ,
            DT_STRSZ,
            DT_STRTAB,
            DT_SYMENT,
            DT_SYMTAB,
            ELFCLASS64,
            EM_AARCH64,
            PF_W,
            PT_DYNAMIC,
        )

        # Construct a sectionless ELF64 (e_shnum=0) with PT_LOAD + PT_DYNAMIC containing
        # DT_SYMTAB (JNI_OnLoad), DT_STRTAB, DT_HASH, DT_INIT_ARRAY, and DT_RELR!
        img = bytearray(0x5000)
        img[0:4] = ELF_MAGIC
        img[4] = ELFCLASS64
        img[5] = 1
        img[6] = 1
        # ELF64 header: e_phoff=64, e_shoff=0, e_phentsize=56, e_phnum=3, e_shnum=0
        struct.pack_into(
            "<HHIQQQIHHHHHH",
            img,
            16,
            3,
            EM_AARCH64,
            1,
            0x1000,
            64,
            0,
            0,
            64,
            56,
            3,
            64,
            0,
            0,
        )
        # PHDR 0: PT_LOAD R|X 0x1000..0x2000
        struct.pack_into("<IIQQQQQQ", img, 64, PT_LOAD, PF_R | PF_X, 0x1000, 0x1000, 0x1000, 0x1000, 0x1000, 0x1000)
        # PHDR 1: PT_LOAD R|W 0x2000..0x4800
        struct.pack_into("<IIQQQQQQ", img, 120, PT_LOAD, PF_R | PF_W, 0x2000, 0x2000, 0x2000, 0x2800, 0x2800, 0x1000)
        # PHDR 2: PT_DYNAMIC @ 0x3000 (size 0x200)
        struct.pack_into("<IIQQQQQQ", img, 176, PT_DYNAMIC, PF_R | PF_W, 0x3000, 0x3000, 0x3000, 0x200, 0x200, 8)

        # Strings in .rodata-like region at 0x2100
        img[0x2100 : 0x2100 + 11] = b"secretExec\x00"
        img[0x2120 : 0x2120 + 21] = b"(Ljava/lang/String;)I\x00"
        # JNINativeMethod triplet at 0x2400 (3 consecutive 8-byte pointers -> RELR base + 2-bit bitmap)
        struct.pack_into("<QQQ", img, 0x2400, 0x2100, 0x2120, 0x1200)
        # RELR table at 0x2500: entry0 = 0x2400 (even base), entry1 = (0b11 << 1) | 1 = 0x7 (covers +8 and +16)
        struct.pack_into("<QQ", img, 0x2500, 0x2400, 0x7)

        # .init_array at 0x2600 containing constructor 0x1300
        struct.pack_into("<Q", img, 0x2600, 0x1300)

        # DT_STRTAB at 0x2800, DT_SYMTAB at 0x2700 (2 symbols: null + JNI_OnLoad @ 0x1400), DT_HASH at 0x2900
        dynstr = b"\x00JNI_OnLoad\x00"
        img[0x2800 : 0x2800 + len(dynstr)] = dynstr
        # Symbol 1 (offset 0x2700 + 24): st_name=1, st_info=0x12, st_other=0, st_shndx=1, st_value=0x1400, st_size=0x40
        struct.pack_into("<IBBHQQ", img, 0x2700 + 24, 1, 0x12, 0, 1, 0x1400, 0x40)
        # DT_HASH: nbucket=1, nchain=2
        struct.pack_into("<II", img, 0x2900, 1, 2)

        dyn_entries = [
            (DT_SYMTAB, 0x2700),
            (DT_STRTAB, 0x2800),
            (DT_STRSZ, len(dynstr)),
            (DT_SYMENT, 24),
            (DT_HASH, 0x2900),
            (DT_RELR, 0x2500),
            (DT_RELRSZ, 16),
            (DT_INIT_ARRAY, 0x2600),
            (DT_INIT_ARRAYSZ, 8),
            (DT_NULL, 0),
        ]
        for idx, (tag, val) in enumerate(dyn_entries):
            struct.pack_into("<qQ", img, 0x3000 + idx * 16, tag, val)

        elf = ElfBinary(bytes(img), name="librelr_sectionless.so")
        self.assertEqual(len(elf.sections), 0)
        self.assertIn("RELR", elf.relocation_formats)
        self.assertEqual(elf.relr_offsets, {0x2400, 0x2408, 0x2410})
        self.assertEqual(elf.find_jni_onload_offset(), 0x1400)
        self.assertEqual(elf.init_array_addrs, [0x1300])

        triplets = scan_elf_jni_triplets(elf)
        self.assertEqual(len(triplets), 1)
        self.assertEqual(triplets[0].method_name, "secretExec")
        self.assertEqual(triplets[0].fn_file_offset, 0x1200)

    def test_split_apk_auto_ollvm_and_inline_svc_syscalls(self) -> None:
        import zipfile
        from jnisleuth.ollvm_resolver import discover_ollvm_candidate_offsets
        from jnisleuth.vtable_analyzer import scan_inline_syscalls

        # 1. Verify auto OLLVM discovery finds 0x5200 without hardcoding
        elf = ElfBinary.from_file(self.so_path)
        discovered = discover_ollvm_candidate_offsets(elf)
        self.assertTrue(len(discovered) >= 1)
        from jnisleuth.mcp_server import resolve_ollvm_indirect_branches

        auto_ollvm = resolve_ollvm_indirect_branches(str(self.so_path), fn_offset="auto")
        self.assertEqual(auto_ollvm["indirect_branch_count"], 2)

        # 2. Verify inline ARM64 SVC #0 syscall detector (MOVZ X8, #117 ; SVC #0 -> ptrace)
        raw_so = bytearray(self.so_path.read_bytes())
        svc_seq = [
            _arm64_movz(8, 117, 0),  # movz x8, #117 (ptrace)
            0xD4000001,              # svc #0
            _arm64_movz(8, 279, 0),  # movz x8, #279 (memfd_create)
            0xD4000001,              # svc #0
            ARM64_RET,
        ]
        for i, w in enumerate(svc_seq):
            struct.pack_into("<I", raw_so, 0x001600 + i * 4, w)
        svc_elf = ElfBinary(bytes(raw_so), name="libsvc.so")
        syscalls = scan_inline_syscalls(svc_elf, 0x001600)
        self.assertEqual([s.syscall_name for s in syscalls], ["ptrace", "memfd_create"])

        # 3. Verify Split-APK (.apks bundle containing base.apk + split_config.arm64_v8a.apk)
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_p = Path(tmpdir)
            base_apk = tmp_p / "base.apk"
            abi_apk = tmp_p / "split_config.arm64_v8a.apk"
            bundle_apks = tmp_p / "sample_bundle.apks"

            with zipfile.ZipFile(self.apk_path, "r") as src_zf:
                with zipfile.ZipFile(base_apk, "w") as b_zf:
                    for name in src_zf.namelist():
                        if name.endswith(".dex"):
                            b_zf.writestr(name, src_zf.read(name))
                with zipfile.ZipFile(abi_apk, "w") as a_zf:
                    for name in src_zf.namelist():
                        if name.startswith("lib/arm64-v8a/") or name.endswith("register_natives.json"):
                            a_zf.writestr(name, src_zf.read(name))

            with zipfile.ZipFile(bundle_apks, "w") as out_zf:
                out_zf.write(base_apk, "base.apk")
                out_zf.write(abi_apk, "split_config.arm64_v8a.apk")

            split_report = analyze_apk_bundle(bundle_apks, arch="arm64-v8a")
            self.assertEqual(split_report["dex_count"], 3)
            self.assertEqual(len(split_report["bindings"]), 14)

    def test_html_report_and_local_ui_server_endpoints(self) -> None:
        import threading
        import urllib.request
        from jnisleuth.ui_server import create_ui_server

        # 1. Test CLI --html-report export
        with tempfile.TemporaryDirectory() as tmpdir:
            html_out = Path(tmpdir) / "studio_report.html"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    ["scan", "--apk", str(self.apk_path), "--html-report", str(html_out)]
                )
            self.assertEqual(rc, 0)
            self.assertTrue(html_out.exists())
            html_text = html_out.read_text(encoding="utf-8")
            self.assertIn("JNISleuth Studio", html_text)
            self.assertIn("com.dropper.Core", html_text)
            # Must be zero-CDN offline HTML
            self.assertNotIn("https://cdn.", html_text)
            self.assertNotIn("gstatic.com", html_text)

        # 2. Test local `jnisleuth ui` HTTP server endpoints end-to-end
        server, state = create_ui_server(
            host="127.0.0.1",
            port=0,
            initial_apk=self.apk_path,
            arch="arm64-v8a",
        )
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            port = server.server_address[1]
            base_url = f"http://127.0.0.1:{port}"

            with urllib.request.urlopen(f"{base_url}/", timeout=5) as r:
                self.assertEqual(r.status, 200)
                page = r.read().decode("utf-8")
                self.assertIn("JNISleuth Studio", page)
                self.assertIn("const INTERACTIVE_API = true;", page)

            with urllib.request.urlopen(f"{base_url}/api/health", timeout=5) as r:
                health = json.loads(r.read().decode("utf-8"))
                self.assertEqual(health["version"], "0.4.0")
                self.assertIn(health["emulation_engine"], ("unicorn", "pure-arm64"))

            with urllib.request.urlopen(f"{base_url}/api/report", timeout=5) as r:
                rep = json.loads(r.read().decode("utf-8"))
                self.assertEqual(len(rep["bindings"]), 14)
                self.assertEqual(rep["stats"]["ollvm_branch_count"], 2)

            with urllib.request.urlopen(f"{base_url}/api/export/ida-header", timeout=5) as r:
                ida_h = r.read().decode("utf-8")
                self.assertIn("jint (*GetVersion)(JNIEnv *env);", ida_h)

            with urllib.request.urlopen(f"{base_url}/api/export/yara", timeout=5) as r:
                yar = r.read().decode("utf-8")
                self.assertIn("rule Android_JNI_", yar)

            with urllib.request.urlopen(f"{base_url}/api/export/patched-so", timeout=5) as r:
                patched_bytes = r.read()
                self.assertEqual(patched_bytes[:4], b"\x7fELF")

            # Test multipart POST /api/upload with real APK bytes
            boundary = "----JNISleuthTestBoundary98765"
            apk_bytes = self.apk_path.read_bytes()
            body = (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="arch"\r\n\r\n'
                f"arm64-v8a\r\n"
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="file"; filename="uploaded.apk"\r\n'
                f"Content-Type: application/vnd.android.package-archive\r\n\r\n"
            ).encode("utf-8") + apk_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")
            req = urllib.request.Request(
                f"{base_url}/api/upload",
                data=body,
                headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as r:
                self.assertEqual(r.status, 200)
                up_res = json.loads(r.read().decode("utf-8"))
                self.assertEqual(up_res["target_name"], "uploaded.apk")
                self.assertEqual(len(up_res["bindings"]), 14)
        finally:
            server.shutdown()
            server.server_close()
            state.close()

    def test_mcp_clean_tool_count_resources_and_prompt_safety(self) -> None:
        if hasattr(mcp, "handle_jsonrpc_request"):
            list_resp = mcp.handle_jsonrpc_request(
                {"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}}
            )
            tools = list_resp["result"]["tools"]
            # Exactly 9 crisp tools (no duplicate alias bloat)
            self.assertEqual(len(tools), 9)
            tool_names = {t["name"] for t in tools}
            self.assertIn("generate_html_report", tool_names)
            self.assertIn("emulate_jni_onload", tool_names)
            self.assertNotIn("list_jni_methods", tool_names)

            # Populate session cache and query MCP resources/list + resources/read
            resolve_apk_jni_map(str(self.apk_path))
            res_list = mcp.handle_jsonrpc_request(
                {"jsonrpc": "2.0", "id": 11, "method": "resources/list", "params": {}}
            )
            uris = [r["uri"] for r in res_list["result"]["resources"]]
            target_uri = f"jnisleuth://session/{self.apk_path.name}/bindings"
            self.assertIn(target_uri, uris)

            res_read = mcp.handle_jsonrpc_request(
                {
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "resources/read",
                    "params": {"uri": target_uri},
                }
            )
            res_payload = json.loads(res_read["result"]["contents"][0]["text"])
            self.assertEqual(res_payload["declared_native_count"], 14)

        # Verify untrusted binary string safety tag on extract_jni_onload_strings
        str_res = extract_jni_onload_strings(str(self.so_path))
        self.assertTrue(str_res["untrusted_binary_strings"])
        self.assertIn("safety_note", str_res)

    def test_arm64_emulator_init_array_xor_and_jni_onload_register_natives(self) -> None:
        from jnisleuth.elf_scanner import (
            DT_HASH,
            DT_INIT_ARRAY,
            DT_INIT_ARRAYSZ,
            DT_NULL,
            DT_STRSZ,
            DT_STRTAB,
            DT_SYMENT,
            DT_SYMTAB,
            ELFCLASS64,
            EM_AARCH64,
            PF_W,
            PT_DYNAMIC,
        )
        from jnisleuth.emulator import emulate_jni_onload, is_unicorn_available
        from jnisleuth.sample_generator import _arm64_adrp, _arm64_mov_reg

        # Build a realistic ARM64 ELF64 binary with:
        # 1. `.init_array` constructor @ 0x1000 that XOR-decrypts a C2 URL in writable .data @ 0x2000 (key 0x5A)
        # 2. `JNI_OnLoad(JavaVM *vm, void*)` @ 0x1200 that calls:
        #    (*vm)->GetEnv(vm, &env, 0x10006), (*env)->FindClass(env, "com/packed/Vault"),
        #    builds JNINativeMethod{"unlockSecret", "(Ljava/lang/String;)[B", 0x1800} on the stack,
        #    invokes (*env)->RegisterNatives(env, clazz, &stack_methods, 1), and triggers SVC #0 (ptrace=117).
        img = bytearray(0x4000)
        img[0:4] = ELF_MAGIC
        img[4] = ELFCLASS64
        img[5] = 1
        img[6] = 1
        struct.pack_into(
            "<HHIQQQIHHHHHH",
            img,
            16,
            3,
            EM_AARCH64,
            1,
            0x1000,
            64,
            0,
            0,
            64,
            56,
            3,
            64,
            0,
            0,
        )
        struct.pack_into("<IIQQQQQQ", img, 64, PT_LOAD, PF_R | PF_X, 0x1000, 0x1000, 0x1000, 0x1000, 0x1000, 0x1000)
        struct.pack_into("<IIQQQQQQ", img, 120, PT_LOAD, PF_R | PF_W, 0x2000, 0x2000, 0x2000, 0x1800, 0x1800, 0x1000)
        struct.pack_into("<IIQQQQQQ", img, 176, PT_DYNAMIC, PF_R | PF_W, 0x3000, 0x3000, 0x3000, 0x200, 0x200, 8)

        # Writable .data strings
        plain_c2 = b"https://emu-c2.example/v4/gate"
        enc_c2 = bytes(b ^ 0x5A for b in plain_c2) + b"\x00"
        img[0x2000 : 0x2000 + len(enc_c2)] = enc_c2
        img[0x2100 : 0x2100 + 17] = b"com/packed/Vault\x00"
        img[0x2120 : 0x2120 + 13] = b"unlockSecret\x00"
        img[0x2140 : 0x2140 + 23] = b"(Ljava/lang/String;)[B\x00"

        # Helper ARM64 encoders for the test binary
        def _ldr_b_uimm(rt: int, rn: int, imm: int) -> int:
            return 0x39400000 | ((imm & 0xFFF) << 10) | (rn << 5) | rt

        def _str_b_post(rt: int, rn: int, imm9: int) -> int:
            return 0x38000400 | ((imm9 & 0x1FF) << 12) | (rn << 5) | rt

        def _eor_reg32(rd: int, rn: int, rm: int) -> int:
            return 0x4A000000 | (rm << 16) | (rn << 5) | rd

        def _cbz32(rt: int, rel_insns: int) -> int:
            return 0x34000000 | (((rel_insns) & 0x7FFFF) << 5) | rt

        def _b_rel(rel_insns: int) -> int:
            return 0x14000000 | (rel_insns & 0x03FFFFFF)

        # 1. .init_array XOR loop @ 0x1000
        init_insns = [
            _arm64_adrp(1, 0x1000, 0x2000),      # +0:  adrp x1, #0x2000
            _arm64_add_imm(1, 1, 0x000),         # +4:  add x1, x1, #0
            _arm64_movz(3, 0x5A, 0),             # +8:  movz w3, #0x5a
            _ldr_b_uimm(2, 1, 0),                # +12: ldrb w2, [x1]
            _cbz32(2, 4),                        # +16: cbz w2, +16 (-> RET @ +32)
            _eor_reg32(2, 2, 3),                 # +20: eor w2, w2, w3
            _str_b_post(2, 1, 1),                # +24: strb w2, [x1], #1
            _b_rel(-4),                          # +28: b -16 (-> ldrb @ +12)
            ARM64_RET,                           # +32: ret
        ]
        for i, w in enumerate(init_insns):
            struct.pack_into("<I", img, 0x1000 + i * 4, w)

        # 2. JNI_OnLoad @ 0x1200
        pc = 0x1200
        onload_insns: list[int] = []

        def emit(word: int) -> None:
            nonlocal pc
            onload_insns.append(word)
            pc += 4

        emit(0xD10103FF)                                  # sub sp, sp, #64
        emit(_arm64_str_uimm64(30, 31, 56))               # str x30, [sp, #56]
        # (*vm)->GetEnv(vm, sp+8, 0x10006) — slot 6 -> offset 0x30
        emit(_arm64_ldr_uimm64(8, 0, 0))                  # ldr x8, [x0] (JavaVM vtable)
        emit(_arm64_ldr_uimm64(9, 8, 0x30))               # ldr x9, [x8, #0x30] (GetEnv)
        emit(_arm64_add_imm(1, 31, 8))                    # add x1, sp, #8
        emit(_arm64_movz(2, 0x0006, 0))                   # movz x2, #0x0006
        emit(_arm64_movk(2, 0x0001, 16))                  # movk x2, #0x0001, lsl #16
        emit(_arm64_blr(9))                               # blr x9
        emit(_arm64_ldr_uimm64(19, 31, 8))                # ldr x19, [sp, #8] (JNIEnv*)
        # clazz = (*env)->FindClass(env, "com/packed/Vault") — slot 6 -> offset 0x30
        emit(_arm64_mov_reg(0, 19))                       # mov x0, x19
        emit(_arm64_adrp(1, pc, 0x2100))                  # adrp x1, #0x2000
        emit(_arm64_add_imm(1, 1, 0x100))                 # add x1, x1, #0x100
        emit(_arm64_ldr_uimm64(8, 19, 0))                 # ldr x8, [x19]
        emit(_arm64_ldr_uimm64(9, 8, 0x30))               # ldr x9, [x8, #0x30] (FindClass)
        emit(_arm64_blr(9))                               # blr x9
        emit(_arm64_mov_reg(20, 0))                       # mov x20, x0 (jclass)
        # Construct JNINativeMethod on stack at [sp+16..sp+40]
        emit(_arm64_adrp(10, pc, 0x2120))
        emit(_arm64_add_imm(10, 10, 0x120))               # x10 = "unlockSecret"
        emit(_arm64_adrp(11, pc, 0x2140))
        emit(_arm64_add_imm(11, 11, 0x140))               # x11 = "(Ljava/lang/String;)[B"
        emit(_arm64_adrp(12, pc, 0x1800))
        emit(_arm64_add_imm(12, 12, 0x800))               # x12 = fnPtr @ 0x1800
        emit(_arm64_str_uimm64(10, 31, 16))               # methods[0].name
        emit(_arm64_str_uimm64(11, 31, 24))               # methods[0].signature
        emit(_arm64_str_uimm64(12, 31, 32))               # methods[0].fnPtr
        # (*env)->RegisterNatives(env, clazz, sp+16, 1) — slot 215 -> offset 0x6b8
        emit(_arm64_mov_reg(0, 19))                       # x0 = env
        emit(_arm64_mov_reg(1, 20))                       # x1 = clazz
        emit(_arm64_add_imm(2, 31, 16))                   # x2 = &methods[0]
        emit(_arm64_movz(3, 1, 0))                        # x3 = 1
        emit(_arm64_ldr_uimm64(8, 19, 0))
        emit(_arm64_ldr_uimm64(9, 8, 0x6B8))              # RegisterNatives
        emit(_arm64_blr(9))
        # Inline SVC #0 (ptrace = 117)
        emit(_arm64_movz(8, 117, 0))
        emit(0xD4000001)                                  # svc #0
        # Return JNI_VERSION_1_6
        emit(_arm64_movz(0, 0x0006, 0))
        emit(_arm64_movk(0, 0x0001, 16))
        emit(_arm64_ldr_uimm64(30, 31, 56))
        emit(0x910103FF)                                  # add sp, sp, #64
        emit(ARM64_RET)

        for i, w in enumerate(onload_insns):
            struct.pack_into("<I", img, 0x1200 + i * 4, w)
        struct.pack_into("<I", img, 0x1800, ARM64_RET)

        # .init_array @ 0x2600 -> 0x1000
        struct.pack_into("<Q", img, 0x2600, 0x1000)
        # DT_SYMTAB @ 0x2700, DT_STRTAB @ 0x2800 (JNI_OnLoad @ 0x1200), DT_HASH @ 0x2900
        dynstr = b"\x00JNI_OnLoad\x00"
        img[0x2800 : 0x2800 + len(dynstr)] = dynstr
        struct.pack_into("<IBBHQQ", img, 0x2700 + 24, 1, 0x12, 0, 1, 0x1200, len(onload_insns) * 4)
        struct.pack_into("<II", img, 0x2900, 1, 2)

        dyn_entries = [
            (DT_SYMTAB, 0x2700),
            (DT_STRTAB, 0x2800),
            (DT_STRSZ, len(dynstr)),
            (DT_SYMENT, 24),
            (DT_HASH, 0x2900),
            (DT_INIT_ARRAY, 0x2600),
            (DT_INIT_ARRAYSZ, 8),
            (DT_NULL, 0),
        ]
        for idx, (tag, val) in enumerate(dyn_entries):
            struct.pack_into("<qQ", img, 0x3000 + idx * 16, tag, val)

        elf = ElfBinary(bytes(img), name="libpacked_emu.so")
        engines_to_test = ["pure-arm64"]
        if is_unicorn_available():
            engines_to_test.append("unicorn")

        for eng in engines_to_test:
            res = emulate_jni_onload(elf, engine=eng)
            self.assertEqual(res.engine, eng)
            self.assertEqual(len(res.registrations), 1)
            reg = res.registrations[0]
            self.assertEqual(reg.class_name, "com.packed.Vault")
            self.assertEqual(reg.method_name, "unlockSecret")
            self.assertEqual(reg.jni_signature, "(Ljava/lang/String;)[B")
            self.assertEqual(reg.fn_offset, 0x1800)

            dec_vals = {s.value for s in res.decrypted_strings}
            self.assertIn("https://emu-c2.example/v4/gate", dec_vals)
            self.assertIn("com/packed/Vault", dec_vals)
            self.assertEqual([c["api"] for c in res.jni_calls], ["GetEnv", "FindClass", "RegisterNatives"])
            self.assertEqual([sc["syscall_name"] for sc in res.syscalls], ["ptrace"])

    def test_mcp_streamable_http_transport_and_prompts(self) -> None:
        import threading
        import urllib.request
        from jnisleuth.mcp_server import create_mcp_http_server

        server = create_mcp_http_server(host="127.0.0.1", port=0)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            port = server.server_address[1]
            base = f"http://127.0.0.1:{port}"

            # 1. GET /health
            with urllib.request.urlopen(f"{base}/health", timeout=5) as r:
                health = json.loads(r.read().decode("utf-8"))
                self.assertEqual(health["status"], "ok")
                self.assertEqual(health["transport"], "streamable-http")
                self.assertEqual(health["tool_count"], 9)

            # 2. GET /mcp (SSE endpoint announcement)
            with urllib.request.urlopen(f"{base}/mcp", timeout=5) as r:
                self.assertIn("text/event-stream", r.headers.get("Content-Type", ""))
                sse = r.read().decode("utf-8")
                self.assertIn("event: endpoint", sse)

            # 3. POST /mcp JSON-RPC (initialize, notification 202, prompts/list, prompts/get, tools/call)
            def post_rpc(payload: dict[str, object]) -> tuple[int, dict[str, object] | None]:
                req = urllib.request.Request(
                    f"{base}/mcp",
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    raw = resp.read()
                    return resp.status, (json.loads(raw.decode("utf-8")) if raw else None)

            st, init_res = post_rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            self.assertEqual(st, 200)
            assert init_res is not None
            self.assertIn("prompts", init_res["result"]["capabilities"])

            st_n, notif_res = post_rpc({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
            self.assertEqual(st_n, 202)
            self.assertIsNone(notif_res)

            _, pl_res = post_rpc({"jsonrpc": "2.0", "id": 2, "method": "prompts/list", "params": {}})
            assert pl_res is not None
            prompt_names = {p["name"] for p in pl_res["result"]["prompts"]}
            self.assertEqual(
                prompt_names,
                {"triage_apk_jni", "deobfuscate_jni_onload", "audit_native_reflection_and_syscalls"},
            )

            _, pg_res = post_rpc(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "prompts/get",
                    "params": {"name": "triage_apk_jni", "arguments": {"apk_path": "target.apk"}},
                }
            )
            assert pg_res is not None
            self.assertIn("emulate_jni_onload", pg_res["result"]["messages"][0]["content"]["text"])

            _, call_res = post_rpc(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "resolve_apk_jni_map", "arguments": {"apk_path": str(self.apk_path)}},
                }
            )
            assert call_res is not None
            self.assertFalse(call_res["result"]["isError"])
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()


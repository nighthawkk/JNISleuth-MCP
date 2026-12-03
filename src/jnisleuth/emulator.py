"""Dual-engine ARM64 micro-emulator for `.init_array` and `JNI_OnLoad` dynamic recovery.

Supports:
  1. Unicorn Engine (`pip install jnisleuth-mcp[emulate]`) for full AArch64 ISA fidelity.
  2. Built-in zero-dependency `PureArm64Emulator` covering core AArch64 instructions used by
     `.init_array` string decryptors and stack-constructed `RegisterNatives` routines.

Both backends share the same synthetic `JavaVM*` / `JNIEnv*` trampoline ABI, trap `GetEnv`,
`FindClass`, `RegisterNatives`, `NewStringUTF`, and `Get*MethodID`, and diff writable ELF
segments before/after execution to recover runtime-decrypted strings without an Android device.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import importlib.util
from pathlib import Path
import struct
from typing import Any

from .elf_scanner import PF_W, PT_LOAD, ElfBinary
from .models import class_descriptor_to_java_name
from .vtable_analyzer import (
    AARCH64_SYSCALL_NAMES,
    JAVAVM_INVOKE_INTERFACE_ENTRIES,
    JNI_NATIVE_INTERFACE_ENTRIES,
)

IMAGE_BASE = 0x0010_0000
JNI_MEM_BASE = 0x5000_0000
JAVAVM_PTR = JNI_MEM_BASE + 0x0000
JNIENV_PTR = JNI_MEM_BASE + 0x0008
JAVAVM_VTABLE = JNI_MEM_BASE + 0x0100
JNIENV_VTABLE = JNI_MEM_BASE + 0x0200
VM_TRAMP_BASE = JNI_MEM_BASE + 0x10000
ENV_TRAMP_BASE = JNI_MEM_BASE + 0x20000
STOP_PC = JNI_MEM_BASE + 0xF0000
HEAP_BASE = 0x6000_0000
STACK_BASE = 0x7000_0000
STACK_SIZE = 0x0010_0000
STACK_INIT_SP = STACK_BASE + STACK_SIZE - 0x4000
HANDLE_BASE = 0x6800_0000

ARM64_RET_WORD = 0xD65F03C0
MASK64 = 0xFFFFFFFFFFFFFFFF
MASK32 = 0xFFFFFFFF


@dataclass
class EmulatedRegistration:
    """A `RegisterNatives` binding intercepted during `JNI_OnLoad` emulation."""

    class_name: str
    method_name: str
    jni_signature: str
    so_name: str
    fn_va: int
    fn_offset: int
    engine: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "class_name": self.class_name,
            "method_name": self.method_name,
            "jni_signature": self.jni_signature,
            "so_name": self.so_name,
            "fn_va": f"0x{self.fn_va:06x}",
            "fn_offset": f"0x{self.fn_offset:06x}",
            "resolution_mode": f"Emulated ({self.engine})",
        }


@dataclass
class EmulatedString:
    """A runtime-decrypted or JNI-passed string captured during emulation."""

    value: str
    source: str
    va: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "encoding_type": self.source,
            "function_name": "JNI_OnLoad / .init_array",
            "offset": f"0x{self.va:06x}",
            "xor_key": None,
            "details": f"Captured during ARM64 micro-emulation ({self.source})",
        }


@dataclass
class EmulationResult:
    """Structured output of `.init_array` + `JNI_OnLoad` micro-emulation."""

    so_name: str
    arch: str
    engine: str
    executed_entries: list[str] = field(default_factory=list)
    instructions_executed: int = 0
    registrations: list[EmulatedRegistration] = field(default_factory=list)
    decrypted_strings: list[EmulatedString] = field(default_factory=list)
    jni_calls: list[dict[str, Any]] = field(default_factory=list)
    syscalls: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "so_name": self.so_name,
            "arch": self.arch,
            "engine": self.engine,
            "executed_entries": self.executed_entries,
            "instructions_executed": self.instructions_executed,
            "registration_count": len(self.registrations),
            "registrations": [r.to_dict() for r in self.registrations],
            "decrypted_string_count": len(self.decrypted_strings),
            "decrypted_strings": [s.to_dict() for s in self.decrypted_strings],
            "jni_calls": self.jni_calls,
            "syscalls": self.syscalls,
            "warnings": self.warnings,
            "untrusted_binary_strings": True,
        }


def is_unicorn_available() -> bool:
    """Returns True if the optional `unicorn` package is installed."""
    return importlib.util.find_spec("unicorn") is not None


def _sign_extend(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val & (sign - 1)) - (val & sign)


def _decode_arm64_bitmask_imm(n: int, immr: int, imms: int, reg_bits: int) -> int | None:
    """Decodes an ARM64 logical immediate (N:immr:imms) per the Armv8-A manual."""
    combined = (n << 6) | ((~imms) & 0x3F)
    length = combined.bit_length() - 1
    if length < 1:
        return None
    esize = 1 << length
    if esize > reg_bits:
        return None
    levels = esize - 1
    s = imms & levels
    r = immr & levels
    if s == levels:
        return None
    welem = (1 << (s + 1)) - 1
    # Rotate right by r within esize bits
    if r:
        welem = ((welem >> r) | ((welem << (esize - r)) & levels)) & levels
    # Replicate pattern across reg_bits
    result = 0
    for shift in range(0, reg_bits, esize):
        result |= welem << shift
    return result


def _extract_printable_strings_from_diff(
    before: bytes, after: bytes, base_va: int, min_len: int = 4
) -> list[tuple[int, str]]:
    """Extracts printable ASCII strings overlapping modified bytes in a writable memory region."""
    n = min(len(before), len(after))
    changed_indices = [i for i in range(n) if before[i] != after[i]]
    if not changed_indices:
        return []

    found: list[tuple[int, str]] = []
    seen_spans: set[tuple[int, int]] = set()
    for idx in changed_indices:
        if not (0x20 <= after[idx] <= 0x7E):
            continue
        start = idx
        while start > 0 and 0x20 <= after[start - 1] <= 0x7E:
            start -= 1
        end = idx + 1
        while end < n and 0x20 <= after[end] <= 0x7E:
            end += 1
        if (start, end) in seen_spans:
            continue
        seen_spans.add((start, end))
        if end - start >= min_len:
            raw = after[start:end]
            # Require at least 2 alphanumeric chars to filter trivial padding noise
            if sum(1 for b in raw if (48 <= b <= 57 or 65 <= b <= 90 or 97 <= b <= 122)) >= 2:
                found.append((base_va + start, raw.decode("ascii", errors="strict")))
    return found


class _SparseMemory:
    """Fast 4 KB page-backed sparse memory map for `PureArm64Emulator`."""

    PAGE_SIZE = 4096
    PAGE_MASK = ~(PAGE_SIZE - 1)

    def __init__(self) -> None:
        self.pages: dict[int, bytearray] = {}

    def _ensure_page(self, page_addr: int) -> bytearray:
        pg = self.pages.get(page_addr)
        if pg is None:
            pg = bytearray(self.PAGE_SIZE)
            self.pages[page_addr] = pg
        return pg

    def write(self, addr: int, data: bytes) -> None:
        pos = 0
        total = len(data)
        cur = addr
        while pos < total:
            page_addr = cur & self.PAGE_MASK
            off = cur - page_addr
            chunk = min(self.PAGE_SIZE - off, total - pos)
            pg = self._ensure_page(page_addr)
            pg[off : off + chunk] = data[pos : pos + chunk]
            cur += chunk
            pos += chunk

    def read(self, addr: int, size: int) -> bytes:
        out = bytearray(size)
        pos = 0
        cur = addr
        while pos < size:
            page_addr = cur & self.PAGE_MASK
            off = cur - page_addr
            chunk = min(self.PAGE_SIZE - off, size - pos)
            pg = self.pages.get(page_addr)
            if pg is not None:
                out[pos : pos + chunk] = pg[off : off + chunk]
            cur += chunk
            pos += chunk
        return bytes(out)

    def read_u8(self, addr: int) -> int:
        pg = self.pages.get(addr & self.PAGE_MASK)
        return pg[addr & 0xFFF] if pg is not None else 0

    def read_u16(self, addr: int) -> int:
        return struct.unpack("<H", self.read(addr, 2))[0]

    def read_u32(self, addr: int) -> int:
        return struct.unpack("<I", self.read(addr, 4))[0]

    def read_u64(self, addr: int) -> int:
        return struct.unpack("<Q", self.read(addr, 8))[0]

    def write_u8(self, addr: int, val: int) -> None:
        self._ensure_page(addr & self.PAGE_MASK)[addr & 0xFFF] = val & 0xFF

    def write_u16(self, addr: int, val: int) -> None:
        self.write(addr, struct.pack("<H", val & 0xFFFF))

    def write_u32(self, addr: int, val: int) -> None:
        self.write(addr, struct.pack("<I", val & MASK32))

    def write_u64(self, addr: int, val: int) -> None:
        self.write(addr, struct.pack("<Q", val & MASK64))

    def read_cstring(self, addr: int, max_len: int = 512) -> str | None:
        if addr == 0:
            return None
        raw = self.read(addr, max_len)
        nul = raw.find(b"\x00")
        if nul <= 0:
            return None
        s_bytes = raw[:nul]
        if any(b < 0x20 or b > 0x7E for b in s_bytes):
            return None
        return s_bytes.decode("ascii", errors="strict")


class _MockJNIBridge:
    """Shared JavaVM / JNIEnv trampoline dispatcher used by both Unicorn and PureArm64 engines."""

    def __init__(self, elf: ElfBinary, load_bias: int, engine_name: str) -> None:
        self.elf = elf
        self.load_bias = load_bias
        self.engine_name = engine_name
        self.next_handle = HANDLE_BASE + 0x100
        self.jclass_names: dict[int, str] = {}
        self.jstring_values: dict[int, str] = {}
        self.registrations: list[EmulatedRegistration] = []
        self.captured_strings: list[EmulatedString] = []
        self.seen_strings: set[str] = set()
        self.jni_calls: list[dict[str, Any]] = []

    def _alloc_handle(self) -> int:
        h = self.next_handle
        self.next_handle += 0x10
        return h

    def _record_string(self, value: str, source: str, va: int) -> None:
        if value and len(value) >= 3 and value not in self.seen_strings:
            self.seen_strings.add(value)
            self.captured_strings.append(EmulatedString(value=value, source=source, va=va))

    def handle_javavm_slot(
        self, slot_idx: int, args: list[int], mem_write_u64: Any
    ) -> int:
        api_name = (
            JAVAVM_INVOKE_INTERFACE_ENTRIES[slot_idx][0]
            if 0 <= slot_idx < len(JAVAVM_INVOKE_INTERFACE_ENTRIES)
            else f"vm_slot_{slot_idx}"
        )
        self.jni_calls.append({"interface": "JavaVM", "api": api_name, "slot": slot_idx})
        if api_name in ("GetEnv", "AttachCurrentThread", "AttachCurrentThreadAsDaemon"):
            out_env_ptr = args[1]
            if out_env_ptr:
                mem_write_u64(out_env_ptr, JNIENV_PTR)
            return 0  # JNI_OK
        return 0

    def handle_jnienv_slot(
        self, slot_idx: int, args: list[int], mem_read_bytes: Any, mem_read_cstr: Any
    ) -> int:
        api_name = (
            JNI_NATIVE_INTERFACE_ENTRIES[slot_idx][0]
            if 0 <= slot_idx < len(JNI_NATIVE_INTERFACE_ENTRIES)
            else f"env_slot_{slot_idx}"
        )
        call_rec: dict[str, Any] = {"interface": "JNIEnv", "api": api_name, "slot": slot_idx}

        if api_name == "GetVersion":
            self.jni_calls.append(call_rec)
            return 0x00010006

        if api_name == "FindClass":
            cls_raw = mem_read_cstr(args[1]) or "com/unknown/Native"
            cls_java = class_descriptor_to_java_name(cls_raw)
            h = self._alloc_handle()
            self.jclass_names[h] = cls_java
            call_rec["class_name"] = cls_java
            self.jni_calls.append(call_rec)
            self._record_string(cls_raw, "Emulated FindClass", args[1])
            return h

        if api_name == "RegisterNatives":
            clazz = args[1]
            methods_ptr = args[2]
            n_methods = min(max(int(_sign_extend(args[3] & MASK32, 32)), 0), 128)
            cls_name = self.jclass_names.get(clazz, "com.unknown.Native")
            call_rec["class_name"] = cls_name
            call_rec["nMethods"] = n_methods
            self.jni_calls.append(call_rec)

            for i in range(n_methods):
                ent_addr = methods_ptr + i * 24
                raw_ent = mem_read_bytes(ent_addr, 24)
                if len(raw_ent) < 24:
                    break
                name_ptr, sig_ptr, fn_ptr = struct.unpack("<QQQ", raw_ent)
                m_name = mem_read_cstr(name_ptr)
                m_sig = mem_read_cstr(sig_ptr)
                if not m_name or not m_sig or fn_ptr == 0:
                    continue
                rel_va = fn_ptr - self.load_bias if fn_ptr >= self.load_bias else fn_ptr
                fn_off = self.elf.va_to_offset(rel_va)
                if fn_off is None:
                    fn_off = rel_va
                self.registrations.append(
                    EmulatedRegistration(
                        class_name=cls_name,
                        method_name=m_name,
                        jni_signature=m_sig,
                        so_name=self.elf.name,
                        fn_va=rel_va,
                        fn_offset=fn_off,
                        engine=self.engine_name,
                    )
                )
                self._record_string(m_name, "Emulated RegisterNatives", name_ptr)
                self._record_string(m_sig, "Emulated RegisterNatives", sig_ptr)
            return 0  # JNI_OK

        if api_name == "NewStringUTF":
            s = mem_read_cstr(args[1])
            h = self._alloc_handle()
            if s:
                self.jstring_values[h] = s
                call_rec["value"] = s
                self._record_string(s, "Emulated NewStringUTF", args[1])
            self.jni_calls.append(call_rec)
            return h

        if api_name in ("GetMethodID", "GetStaticMethodID", "GetFieldID", "GetStaticFieldID"):
            m_name = mem_read_cstr(args[2]) or ""
            m_sig = mem_read_cstr(args[3]) or ""
            call_rec["member"] = m_name
            call_rec["signature"] = m_sig
            self.jni_calls.append(call_rec)
            if m_name:
                self._record_string(m_name, f"Emulated {api_name}", args[2])
            if m_sig:
                self._record_string(m_sig, f"Emulated {api_name}", args[3])
            return self._alloc_handle()

        self.jni_calls.append(call_rec)
        return self._alloc_handle()


class PureArm64Emulator:
    """Zero-dependency AArch64 micro-emulator for `.init_array` & `JNI_OnLoad`."""

    def __init__(self, elf: ElfBinary, load_bias: int = IMAGE_BASE) -> None:
        self.elf = elf
        self.load_bias = load_bias
        self.mem = _SparseMemory()
        self.regs = [0] * 31  # X0..X30
        self.sp = STACK_INIT_SP
        self.pc = 0
        self.flag_n = 0
        self.flag_z = 0
        self.flag_c = 0
        self.flag_v = 0
        self.instructions_executed = 0
        self.syscalls: list[dict[str, Any]] = []
        self.warnings: list[str] = []
        self.bridge = _MockJNIBridge(elf, load_bias, engine_name="pure-arm64")
        self._writable_snapshots: list[tuple[int, int, bytes]] = []
        self._setup_image_and_jni()

    def _setup_image_and_jni(self) -> None:
        # 1. Load PT_LOAD segments (or raw ELF image fallback)
        loaded_any = False
        for seg in self.elf.segments:
            if seg.p_type != PT_LOAD or seg.p_filesz <= 0:
                continue
            seg_bytes = self.elf.data[seg.p_offset : seg.p_offset + seg.p_filesz]
            dest_va = self.load_bias + seg.p_vaddr
            self.mem.write(dest_va, seg_bytes)
            loaded_any = True
            if seg.p_flags & PF_W:
                self._writable_snapshots.append((dest_va, len(seg_bytes), seg_bytes))
        if not loaded_any:
            self.mem.write(self.load_bias, self.elf.data)
            self._writable_snapshots.append((self.load_bias, len(self.elf.data), self.elf.data))

        # 2. Apply RELA / REL / RELR relative relocations with load_bias
        for rel_va, target_va in self.elf.relocations.items():
            self.mem.write_u64(self.load_bias + rel_va, self.load_bias + target_va)
        for idx, (base_va, sz, _) in enumerate(self._writable_snapshots):
            # Re-snapshot post-relocation so relocations aren't reported as decrypted strings
            self._writable_snapshots[idx] = (base_va, sz, self.mem.read(base_va, sz))

        # 3. Populate synthetic JavaVM* and JNIEnv* vtables + trampolines
        self.mem.write_u64(JAVAVM_PTR, JAVAVM_VTABLE)
        self.mem.write_u64(JNIENV_PTR, JNIENV_VTABLE)
        for i in range(len(JAVAVM_INVOKE_INTERFACE_ENTRIES)):
            tramp_pc = VM_TRAMP_BASE + i * 4
            self.mem.write_u64(JAVAVM_VTABLE + i * 8, tramp_pc)
            self.mem.write_u32(tramp_pc, ARM64_RET_WORD)
        for i in range(len(JNI_NATIVE_INTERFACE_ENTRIES)):
            tramp_pc = ENV_TRAMP_BASE + i * 4
            self.mem.write_u64(JNIENV_VTABLE + i * 8, tramp_pc)
            self.mem.write_u32(tramp_pc, ARM64_RET_WORD)

    def _get_r(self, reg: int, is_64: bool = True, sp_allowed: bool = False) -> int:
        if reg == 31:
            val = self.sp if sp_allowed else 0
        else:
            val = self.regs[reg]
        return (val & MASK64) if is_64 else (val & MASK32)

    def _set_r(self, reg: int, val: int, is_64: bool = True, sp_allowed: bool = False) -> None:
        masked = (val & MASK64) if is_64 else (val & MASK32)
        if reg == 31:
            if sp_allowed:
                self.sp = masked
        else:
            self.regs[reg] = masked

    def _set_add_flags(self, a: int, b: int, res: int, is_64: bool) -> None:
        bits = 64 if is_64 else 32
        mask = MASK64 if is_64 else MASK32
        sign = 1 << (bits - 1)
        ua = a & mask
        ub = b & mask
        ur = res & mask
        self.flag_n = 1 if (ur & sign) else 0
        self.flag_z = 1 if ur == 0 else 0
        self.flag_c = 1 if (ua + ub) > mask else 0
        self.flag_v = 1 if ((~(ua ^ ub) & (ua ^ ur)) & sign) else 0

    def _set_sub_flags(self, a: int, b: int, res: int, is_64: bool) -> None:
        bits = 64 if is_64 else 32
        mask = MASK64 if is_64 else MASK32
        sign = 1 << (bits - 1)
        ua = a & mask
        ub = b & mask
        ur = res & mask
        self.flag_n = 1 if (ur & sign) else 0
        self.flag_z = 1 if ur == 0 else 0
        self.flag_c = 1 if ua >= ub else 0
        self.flag_v = 1 if (((ua ^ ub) & (ua ^ ur)) & sign) else 0

    def _cond_holds(self, cond: int) -> bool:
        c = cond & 0xF
        if c == 0x0:
            return self.flag_z == 1
        if c == 0x1:
            return self.flag_z == 0
        if c == 0x2:
            return self.flag_c == 1
        if c == 0x3:
            return self.flag_c == 0
        if c == 0x4:
            return self.flag_n == 1
        if c == 0x5:
            return self.flag_n == 0
        if c == 0x6:
            return self.flag_v == 1
        if c == 0x7:
            return self.flag_v == 0
        if c == 0x8:
            return self.flag_c == 1 and self.flag_z == 0
        if c == 0x9:
            return not (self.flag_c == 1 and self.flag_z == 0)
        if c == 0xA:
            return self.flag_n == self.flag_v
        if c == 0xB:
            return self.flag_n != self.flag_v
        if c == 0xC:
            return self.flag_z == 0 and self.flag_n == self.flag_v
        if c == 0xD:
            return not (self.flag_z == 0 and self.flag_n == self.flag_v)
        return True

    def run_function(self, entry_va: int, args: list[int], max_instructions: int = 50000) -> int:
        self.sp = STACK_INIT_SP
        for i in range(31):
            self.regs[i] = 0
        for idx, val in enumerate(args[:8]):
            self.regs[idx] = val & MASK64
        self.regs[30] = STOP_PC
        self.pc = entry_va

        steps = 0
        while steps < max_instructions and self.pc != STOP_PC:
            # Intercept JavaVM / JNIEnv trampoline calls
            if VM_TRAMP_BASE <= self.pc < VM_TRAMP_BASE + len(JAVAVM_INVOKE_INTERFACE_ENTRIES) * 4:
                slot = (self.pc - VM_TRAMP_BASE) // 4
                ret_val = self.bridge.handle_javavm_slot(
                    slot, list(self.regs[:8]), self.mem.write_u64
                )
                self.regs[0] = ret_val & MASK64
                self.pc = self.regs[30]
                steps += 1
                continue

            if ENV_TRAMP_BASE <= self.pc < ENV_TRAMP_BASE + len(JNI_NATIVE_INTERFACE_ENTRIES) * 4:
                slot = (self.pc - ENV_TRAMP_BASE) // 4
                ret_val = self.bridge.handle_jnienv_slot(
                    slot, list(self.regs[:8]), self.mem.read, self.mem.read_cstring
                )
                self.regs[0] = ret_val & MASK64
                self.pc = self.regs[30]
                steps += 1
                continue

            insn = self.mem.read_u32(self.pc)
            if insn == 0:
                break
            next_pc = self.pc + 4
            steps += 1
            self.instructions_executed += 1

            # --- Decode & Execute core AArch64 subset ---
            if insn == 0xD503201F:  # NOP
                pass
            elif insn == 0xD4000001:  # SVC #0
                nr = self.regs[8] & MASK32
                self.syscalls.append(
                    {
                        "va": f"0x{self.pc - self.load_bias:06x}",
                        "syscall_number": nr,
                        "syscall_name": AARCH64_SYSCALL_NAMES.get(nr, f"syscall_{nr}"),
                    }
                )
                self.regs[0] = 0
            elif (insn & 0xFFFFFC1F) == 0xD65F0000:  # RET [Xn]
                rn = (insn >> 5) & 0x1F
                next_pc = self._get_r(rn, True)
            elif (insn & 0xFFFFFC1F) == 0xD61F0000:  # BR Xn
                rn = (insn >> 5) & 0x1F
                next_pc = self._get_r(rn, True)
            elif (insn & 0xFFFFFC1F) == 0xD63F0000:  # BLR Xn
                rn = (insn >> 5) & 0x1F
                self.regs[30] = next_pc
                next_pc = self._get_r(rn, True)
            elif (insn & 0xFC000000) == 0x14000000:  # B imm26
                imm26 = _sign_extend(insn & 0x03FFFFFF, 26)
                next_pc = self.pc + imm26 * 4
            elif (insn & 0xFC000000) == 0x94000000:  # BL imm26
                imm26 = _sign_extend(insn & 0x03FFFFFF, 26)
                self.regs[30] = next_pc
                next_pc = self.pc + imm26 * 4
            elif (insn & 0xFF000010) == 0x54000000:  # B.cond imm19
                cond = insn & 0xF
                imm19 = _sign_extend((insn >> 5) & 0x7FFFF, 19)
                if self._cond_holds(cond):
                    next_pc = self.pc + imm19 * 4
            elif (insn & 0x7E000000) == 0x34000000:  # CBZ / CBNZ
                is_64 = bool((insn >> 31) & 1)
                is_nz = bool((insn >> 24) & 1)
                rt = insn & 0x1F
                imm19 = _sign_extend((insn >> 5) & 0x7FFFF, 19)
                val = self._get_r(rt, is_64)
                if (val != 0) if is_nz else (val == 0):
                    next_pc = self.pc + imm19 * 4
            elif (insn & 0x7E000000) == 0x36000000:  # TBZ / TBNZ
                bit_pos = (((insn >> 31) & 1) << 5) | ((insn >> 19) & 0x1F)
                is_nz = bool((insn >> 24) & 1)
                rt = insn & 0x1F
                imm14 = _sign_extend((insn >> 5) & 0x3FFF, 14)
                bit_set = bool((self._get_r(rt, True) >> bit_pos) & 1)
                if bit_set == is_nz:
                    next_pc = self.pc + imm14 * 4
            elif (insn & 0x1F000000) == 0x10000000:  # ADR / ADRP
                is_adrp = bool((insn >> 31) & 1)
                rd = insn & 0x1F
                immlo = (insn >> 29) & 0x3
                immhi = (insn >> 5) & 0x7FFFF
                imm21 = _sign_extend((immhi << 2) | immlo, 21)
                if is_adrp:
                    self._set_r(rd, (self.pc & ~0xFFF) + (imm21 << 12), True)
                else:
                    self._set_r(rd, self.pc + imm21, True)
            elif ((insn >> 23) & 0x3F) == 0x25:  # MOVZ / MOVK / MOVN
                is_64 = bool((insn >> 31) & 1)
                opc = (insn >> 29) & 0x3
                hw = (insn >> 21) & 0x3
                imm16 = (insn >> 5) & 0xFFFF
                rd = insn & 0x1F
                shift = hw * 16
                if opc == 2:  # MOVZ
                    self._set_r(rd, imm16 << shift, is_64)
                elif opc == 3:  # MOVK
                    cur = self._get_r(rd, is_64)
                    mask = ~(0xFFFF << shift) & (MASK64 if is_64 else MASK32)
                    self._set_r(rd, (cur & mask) | (imm16 << shift), is_64)
                elif opc == 0:  # MOVN
                    self._set_r(rd, ~(imm16 << shift), is_64)
            elif (insn & 0x1F800000) == 0x11000000:  # ADD/ADDS/SUB/SUBS immediate
                is_64 = bool((insn >> 31) & 1)
                is_sub = bool((insn >> 30) & 1)
                set_flags = bool((insn >> 29) & 1)
                sh = (insn >> 22) & 0x1
                imm12 = ((insn >> 10) & 0xFFF) << (12 if sh else 0)
                rn = (insn >> 5) & 0x1F
                rd = insn & 0x1F
                a = self._get_r(rn, is_64, sp_allowed=True)
                res = (a - imm12) if is_sub else (a + imm12)
                if set_flags:
                    if is_sub:
                        self._set_sub_flags(a, imm12, res, is_64)
                    else:
                        self._set_add_flags(a, imm12, res, is_64)
                self._set_r(rd, res, is_64, sp_allowed=(not set_flags))
            elif (insn & 0x1F800000) == 0x12000000:  # Logical immediate (AND/ORR/EOR/ANDS)
                is_64 = bool((insn >> 31) & 1)
                opc = (insn >> 29) & 0x3
                n_bit = (insn >> 22) & 0x1
                immr = (insn >> 16) & 0x3F
                imms = (insn >> 10) & 0x3F
                rn = (insn >> 5) & 0x1F
                rd = insn & 0x1F
                imm = _decode_arm64_bitmask_imm(n_bit, immr, imms, 64 if is_64 else 32)
                if imm is not None:
                    a = self._get_r(rn, is_64)
                    if opc == 0:
                        res = a & imm
                    elif opc == 1:
                        res = a | imm
                    elif opc == 2:
                        res = a ^ imm
                    else:
                        res = a & imm
                        self.flag_n = 1 if (res & (1 << (63 if is_64 else 31))) else 0
                        self.flag_z = 1 if (res & (MASK64 if is_64 else MASK32)) == 0 else 0
                        self.flag_c = 0
                        self.flag_v = 0
                    self._set_r(rd, res, is_64, sp_allowed=(opc != 3))
            elif (insn & 0x1F800000) == 0x13000000:  # UBFM / SBFM (LSL/LSR/ASR/UXT/SXT)
                is_64 = bool((insn >> 31) & 1)
                opc = (insn >> 29) & 0x3
                immr = (insn >> 16) & 0x3F
                imms = (insn >> 10) & 0x3F
                rn = (insn >> 5) & 0x1F
                rd = insn & 0x1F
                bits = 64 if is_64 else 32
                mask = MASK64 if is_64 else MASK32
                src = self._get_r(rn, is_64)
                if imms >= immr:
                    width = imms - immr + 1
                    extracted = (src >> immr) & ((1 << width) - 1)
                    if opc == 0:  # SBFM
                        res = _sign_extend(extracted, width) & mask
                    else:  # UBFM
                        res = extracted
                else:
                    lshift = bits - immr
                    width = imms + 1
                    extracted = src & ((1 << width) - 1)
                    if opc == 0:
                        extracted = _sign_extend(extracted, width) & mask
                    res = (extracted << lshift) & mask
                self._set_r(rd, res, is_64)
            elif (insn & 0x1F200000) == 0x0B000000:  # ADD/ADDS/SUB/SUBS shifted register
                is_64 = bool((insn >> 31) & 1)
                is_sub = bool((insn >> 30) & 1)
                set_flags = bool((insn >> 29) & 1)
                shift_type = (insn >> 22) & 0x3
                rm = (insn >> 16) & 0x1F
                imm6 = (insn >> 10) & 0x3F
                rn = (insn >> 5) & 0x1F
                rd = insn & 0x1F
                a = self._get_r(rn, is_64)
                b = self._get_r(rm, is_64)
                if shift_type == 0:
                    b = (b << imm6) & (MASK64 if is_64 else MASK32)
                elif shift_type == 1:
                    b = b >> imm6
                elif shift_type == 2:
                    b = _sign_extend(b, 64 if is_64 else 32) >> imm6
                res = (a - b) if is_sub else (a + b)
                if set_flags:
                    if is_sub:
                        self._set_sub_flags(a, b, res, is_64)
                    else:
                        self._set_add_flags(a, b, res, is_64)
                self._set_r(rd, res, is_64)
            elif (insn & 0x1F000000) == 0x0A000000:  # Logical shifted register (AND/ORR/EOR/ANDS, MOV)
                is_64 = bool((insn >> 31) & 1)
                opc = (insn >> 29) & 0x3
                shift_type = (insn >> 22) & 0x3
                invert = bool((insn >> 21) & 1)
                rm = (insn >> 16) & 0x1F
                imm6 = (insn >> 10) & 0x3F
                rn = (insn >> 5) & 0x1F
                rd = insn & 0x1F
                mask = MASK64 if is_64 else MASK32
                a = self._get_r(rn, is_64)
                b = self._get_r(rm, is_64)
                if shift_type == 0:
                    b = (b << imm6) & mask
                elif shift_type == 1:
                    b = b >> imm6
                elif shift_type == 2:
                    b = (_sign_extend(b, 64 if is_64 else 32) >> imm6) & mask
                if invert:
                    b = (~b) & mask
                if opc == 0:
                    res = a & b
                elif opc == 1:
                    res = a | b
                elif opc == 2:
                    res = a ^ b
                else:
                    res = a & b
                    self.flag_n = 1 if (res & (1 << (63 if is_64 else 31))) else 0
                    self.flag_z = 1 if (res & mask) == 0 else 0
                    self.flag_c = 0
                    self.flag_v = 0
                self._set_r(rd, res, is_64)
            elif (insn & 0x1FE00800) == 0x1A800000:  # CSEL / CSINC / CSINV / CSNEG
                is_64 = bool((insn >> 31) & 1)
                op = bool((insn >> 30) & 1)
                o2 = bool((insn >> 10) & 1)
                cond = (insn >> 12) & 0xF
                rm = (insn >> 16) & 0x1F
                rn = (insn >> 5) & 0x1F
                rd = insn & 0x1F
                if self._cond_holds(cond):
                    res = self._get_r(rn, is_64)
                else:
                    res = self._get_r(rm, is_64)
                    if op:
                        res = ~res
                    if o2:
                        res = res + 1
                self._set_r(rd, res, is_64)
            elif (insn & 0x3A000000) == 0x28000000:  # STP / LDP (32-bit and 64-bit)
                is_64 = bool((insn >> 31) & 1)
                is_load = bool((insn >> 22) & 1)
                mode = (insn >> 23) & 0x3  # 1=post, 2=signed-off, 3=pre
                imm7 = _sign_extend((insn >> 15) & 0x7F, 7)
                scale = 8 if is_64 else 4
                off = imm7 * scale
                rt2 = (insn >> 10) & 0x1F
                rn = (insn >> 5) & 0x1F
                rt1 = insn & 0x1F
                base = self._get_r(rn, True, sp_allowed=True)
                addr = (base + off) if mode in (2, 3) else base
                if is_load:
                    v1 = self.mem.read_u64(addr) if is_64 else self.mem.read_u32(addr)
                    v2 = self.mem.read_u64(addr + scale) if is_64 else self.mem.read_u32(addr + scale)
                    self._set_r(rt1, v1, is_64)
                    self._set_r(rt2, v2, is_64)
                else:
                    v1 = self._get_r(rt1, is_64)
                    v2 = self._get_r(rt2, is_64)
                    if is_64:
                        self.mem.write_u64(addr, v1)
                        self.mem.write_u64(addr + 8, v2)
                    else:
                        self.mem.write_u32(addr, v1)
                        self.mem.write_u32(addr + 4, v2)
                if mode in (1, 3):
                    self._set_r(rn, base + off, True, sp_allowed=True)
            elif (insn & 0x3B000000) == 0x39000000:  # LDR/STR unsigned imm (B/H/W/X)
                size = (insn >> 30) & 0x3  # 0=1B, 1=2B, 2=4B, 3=8B
                opc = (insn >> 22) & 0x3   # 0=STR, 1=LDR, 2/3=LDRS
                imm12 = ((insn >> 10) & 0xFFF) << size
                rn = (insn >> 5) & 0x1F
                rt = insn & 0x1F
                addr = self._get_r(rn, True, sp_allowed=True) + imm12
                self._exec_mem_op(size, opc, rt, addr)
            elif (insn & 0x3B200C00) == 0x38200800:  # LDR/STR register offset
                size = (insn >> 30) & 0x3
                opc = (insn >> 22) & 0x3
                rm = (insn >> 16) & 0x1F
                opt = (insn >> 13) & 0x7
                s_flag = (insn >> 12) & 0x1
                rn = (insn >> 5) & 0x1F
                rt = insn & 0x1F
                idx_val = self._get_r(rm, is_64=(opt in (3, 7)))
                if opt in (6, 7):
                    idx_val = _sign_extend(idx_val, 32)
                if s_flag:
                    idx_val <<= size
                addr = (self._get_r(rn, True, sp_allowed=True) + idx_val) & MASK64
                self._exec_mem_op(size, opc, rt, addr)
            elif (insn & 0x3B200000) == 0x38000000 and ((insn >> 10) & 0x3) in (0, 1, 3):
                # LDUR/STUR (0), post-index (1), pre-index (3)
                size = (insn >> 30) & 0x3
                opc = (insn >> 22) & 0x3
                mode = (insn >> 10) & 0x3
                imm9 = _sign_extend((insn >> 12) & 0x1FF, 9)
                rn = (insn >> 5) & 0x1F
                rt = insn & 0x1F
                base = self._get_r(rn, True, sp_allowed=True)
                addr = (base + imm9) if mode in (0, 3) else base
                self._exec_mem_op(size, opc, rt, addr)
                if mode in (1, 3):
                    self._set_r(rn, base + imm9, True, sp_allowed=True)
            else:
                # Unknown/unhandled instruction (e.g., FP/SIMD/hint): record once and continue safely
                if len(self.warnings) < 8:
                    self.warnings.append(
                        f"Skipped unhandled ARM64 insn 0x{insn:08x} @ 0x{self.pc - self.load_bias:06x}"
                    )

            self.pc = next_pc

        return self.regs[0]

    def _exec_mem_op(self, size: int, opc: int, rt: int, addr: int) -> None:
        if opc == 0:  # Store
            val = self._get_r(rt, is_64=(size == 3))
            if size == 0:
                self.mem.write_u8(addr, val)
            elif size == 1:
                self.mem.write_u16(addr, val)
            elif size == 2:
                self.mem.write_u32(addr, val)
            else:
                self.mem.write_u64(addr, val)
        else:  # Load (unsigned or signed)
            if size == 0:
                raw = self.mem.read_u8(addr)
                if opc in (2, 3):
                    raw = _sign_extend(raw, 8)
                self._set_r(rt, raw, is_64=(opc == 2))
            elif size == 1:
                raw = self.mem.read_u16(addr)
                if opc in (2, 3):
                    raw = _sign_extend(raw, 16)
                self._set_r(rt, raw, is_64=(opc == 2))
            elif size == 2:
                raw = self.mem.read_u32(addr)
                if opc == 2:
                    raw = _sign_extend(raw, 32)
                self._set_r(rt, raw, is_64=(opc == 2))
            else:
                self._set_r(rt, self.mem.read_u64(addr), is_64=True)

    def harvest_decrypted_strings(self) -> list[EmulatedString]:
        """Diffs writable ELF memory before/after emulation to recover runtime-decrypted strings."""
        for base_va, sz, before_bytes in self._writable_snapshots:
            after_bytes = self.mem.read(base_va, sz)
            for va, s in _extract_printable_strings_from_diff(before_bytes, after_bytes, base_va):
                self.bridge._record_string(
                    s, "Emulated Runtime-Decrypted (.data)", va - self.load_bias
                )
        return list(self.bridge.captured_strings)


def _run_unicorn_emulation(
    elf: ElfBinary,
    entry_vas: list[tuple[str, int, list[int]]],
    max_instructions: int = 50000,
) -> EmulationResult:
    """Runs ARM64 `.init_array` & `JNI_OnLoad` under Unicorn Engine (optional dependency)."""
    import unicorn as uc  # type: ignore
    from unicorn import arm64_const  # type: ignore

    load_bias = IMAGE_BASE
    mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    bridge = _MockJNIBridge(elf, load_bias, engine_name="unicorn")
    syscalls: list[dict[str, Any]] = []
    warnings: list[str] = []

    # Map JNI + trampolines + heap + stack
    mu.mem_map(JNI_MEM_BASE, 0x0010_0000)
    mu.mem_map(HEAP_BASE, 0x0010_0000)
    mu.mem_map(STACK_BASE, STACK_SIZE)

    # Map ELF segments (page-aligned union)
    max_end = 0x10000
    for seg in elf.segments:
        if seg.p_type == PT_LOAD:
            max_end = max(max_end, seg.p_vaddr + max(seg.p_filesz, seg.p_memsz))
    map_size = ((max_end + 0xFFFF) // 0x10000) * 0x10000
    mu.mem_map(load_bias, map_size)

    writable_snapshots: list[tuple[int, int, bytes]] = []
    loaded_any = False
    for seg in elf.segments:
        if seg.p_type == PT_LOAD and seg.p_filesz > 0:
            seg_bytes = elf.data[seg.p_offset : seg.p_offset + seg.p_filesz]
            mu.mem_write(load_bias + seg.p_vaddr, seg_bytes)
            loaded_any = True
            if seg.p_flags & PF_W:
                writable_snapshots.append((load_bias + seg.p_vaddr, len(seg_bytes), seg_bytes))
    if not loaded_any:
        mu.mem_write(load_bias, elf.data)
        writable_snapshots.append((load_bias, len(elf.data), elf.data))

    for rel_va, target_va in elf.relocations.items():
        mu.mem_write(load_bias + rel_va, struct.pack("<Q", load_bias + target_va))
    for idx, (bva, sz, _) in enumerate(writable_snapshots):
        writable_snapshots[idx] = (bva, sz, bytes(mu.mem_read(bva, sz)))

    # Populate synthetic JavaVM* and JNIEnv* vtables
    mu.mem_write(JAVAVM_PTR, struct.pack("<Q", JAVAVM_VTABLE))
    mu.mem_write(JNIENV_PTR, struct.pack("<Q", JNIENV_VTABLE))
    for i in range(len(JAVAVM_INVOKE_INTERFACE_ENTRIES)):
        tramp_pc = VM_TRAMP_BASE + i * 4
        mu.mem_write(JAVAVM_VTABLE + i * 8, struct.pack("<Q", tramp_pc))
        mu.mem_write(tramp_pc, struct.pack("<I", ARM64_RET_WORD))
    for i in range(len(JNI_NATIVE_INTERFACE_ENTRIES)):
        tramp_pc = ENV_TRAMP_BASE + i * 4
        mu.mem_write(JNIENV_VTABLE + i * 8, struct.pack("<Q", tramp_pc))
        mu.mem_write(tramp_pc, struct.pack("<I", ARM64_RET_WORD))

    arg_regs = [
        arm64_const.UC_ARM64_REG_X0,
        arm64_const.UC_ARM64_REG_X1,
        arm64_const.UC_ARM64_REG_X2,
        arm64_const.UC_ARM64_REG_X3,
        arm64_const.UC_ARM64_REG_X4,
        arm64_const.UC_ARM64_REG_X5,
        arm64_const.UC_ARM64_REG_X6,
        arm64_const.UC_ARM64_REG_X7,
    ]

    def _uc_read_cstr(addr: int) -> str | None:
        if addr == 0:
            return None
        try:
            raw = bytes(mu.mem_read(addr, 256))
        except Exception:
            return None
        nul = raw.find(b"\x00")
        if nul <= 0:
            return None
        s = raw[:nul]
        if any(b < 0x20 or b > 0x7E for b in s):
            return None
        return s.decode("ascii", errors="strict")

    def _uc_write_u64(addr: int, val: int) -> None:
        mu.mem_write(addr, struct.pack("<Q", val & MASK64))

    def _uc_read_bytes(addr: int, size: int) -> bytes:
        try:
            return bytes(mu.mem_read(addr, size))
        except Exception:
            return b""

    insn_counter = [0]

    def _hook_code(_uc: Any, address: int, _size: int, _user_data: Any) -> None:
        insn_counter[0] += 1
        if VM_TRAMP_BASE <= address < VM_TRAMP_BASE + len(JAVAVM_INVOKE_INTERFACE_ENTRIES) * 4:
            slot = (address - VM_TRAMP_BASE) // 4
            args = [mu.reg_read(r) for r in arg_regs]
            ret = bridge.handle_javavm_slot(slot, args, _uc_write_u64)
            mu.reg_write(arm64_const.UC_ARM64_REG_X0, ret & MASK64)
        elif ENV_TRAMP_BASE <= address < ENV_TRAMP_BASE + len(JNI_NATIVE_INTERFACE_ENTRIES) * 4:
            slot = (address - ENV_TRAMP_BASE) // 4
            args = [mu.reg_read(r) for r in arg_regs]
            ret = bridge.handle_jnienv_slot(slot, args, _uc_read_bytes, _uc_read_cstr)
            mu.reg_write(arm64_const.UC_ARM64_REG_X0, ret & MASK64)

    def _hook_intr(_uc: Any, _intno: int, _user_data: Any) -> None:
        nr = mu.reg_read(arm64_const.UC_ARM64_REG_X8) & MASK32
        pc = mu.reg_read(arm64_const.UC_ARM64_REG_PC)
        syscalls.append(
            {
                "va": f"0x{pc - load_bias:06x}",
                "syscall_number": nr,
                "syscall_name": AARCH64_SYSCALL_NAMES.get(nr, f"syscall_{nr}"),
            }
        )
        mu.reg_write(arm64_const.UC_ARM64_REG_X0, 0)

    mu.hook_add(uc.UC_HOOK_CODE, _hook_code)
    mu.hook_add(uc.UC_HOOK_INTR, _hook_intr)

    executed_entries: list[str] = []
    for label, va, call_args in entry_vas:
        mu.reg_write(arm64_const.UC_ARM64_REG_SP, STACK_INIT_SP)
        mu.reg_write(arm64_const.UC_ARM64_REG_X30, STOP_PC)
        for reg_id, val in zip(arg_regs, call_args):
            mu.reg_write(reg_id, val & MASK64)
        executed_entries.append(label)
        try:
            mu.emu_start(load_bias + va, STOP_PC, count=max_instructions)
        except Exception as exc:  # pylint: disable=broad-except
            warnings.append(f"Unicorn stopped in {label}: {exc}")

    for bva, sz, before_bytes in writable_snapshots:
        after_bytes = bytes(mu.mem_read(bva, sz))
        for va, s in _extract_printable_strings_from_diff(before_bytes, after_bytes, bva):
            bridge._record_string(s, "Emulated Runtime-Decrypted (.data)", va - load_bias)

    return EmulationResult(
        so_name=elf.name,
        arch=elf.arch_abi,
        engine="unicorn",
        executed_entries=executed_entries,
        instructions_executed=insn_counter[0],
        registrations=bridge.registrations,
        decrypted_strings=bridge.captured_strings,
        jni_calls=bridge.jni_calls,
        syscalls=syscalls,
        warnings=warnings,
    )


def emulate_jni_onload(
    so_source: str | Path | ElfBinary,
    entry_offset: int | str | None = None,
    engine: str = "auto",
    max_instructions: int = 50000,
) -> EmulationResult:
    """Micro-emulates `.init_array` constructors and `JNI_OnLoad` to harvest dynamic `RegisterNatives` & decrypted strings."""
    elf = so_source if isinstance(so_source, ElfBinary) else ElfBinary.from_file(so_source)
    if elf.arch_abi != "arm64-v8a":
        return EmulationResult(
            so_name=elf.name,
            arch=elf.arch_abi,
            engine="unsupported",
            warnings=[f"ARM64 micro-emulation requires arm64-v8a (got {elf.arch_abi})"],
        )

    # Build ordered list of entry VAs: .init_array constructors first, then JNI_OnLoad (or explicit entry_offset)
    entry_vas: list[tuple[str, int, list[int]]] = []
    for idx, init_va in enumerate(elf.init_array_addrs):
        if elf.is_executable_va(init_va):
            entry_vas.append((f".init_array[{idx}]@0x{init_va:06x}", init_va, []))

    if entry_offset is not None and str(entry_offset).strip().lower() not in ("", "auto"):
        off_int = int(entry_offset, 16) if isinstance(entry_offset, str) else int(entry_offset)
        entry_va = elf.offset_to_va(off_int)
        entry_vas.append((f"entry@0x{entry_va:06x}", entry_va, [JAVAVM_PTR, 0]))
    else:
        onload_off = elf.find_jni_onload_offset()
        if onload_off is not None:
            onload_va = elf.offset_to_va(onload_off)
            entry_vas.append((f"JNI_OnLoad@0x{onload_va:06x}", onload_va, [JAVAVM_PTR, 0]))

    if not entry_vas:
        return EmulationResult(
            so_name=elf.name,
            arch=elf.arch_abi,
            engine="unicorn" if (engine == "unicorn" or (engine == "auto" and is_unicorn_available())) else "pure-arm64",
            warnings=["No .init_array entries or JNI_OnLoad symbol found; pass entry_offset explicitly."],
        )

    use_unicorn = engine == "unicorn" or (engine == "auto" and is_unicorn_available())
    if use_unicorn:
        if not is_unicorn_available():
            raise ImportError(
                "Unicorn Engine is not installed. Install with `pip install jnisleuth-mcp[emulate]` or pass engine='pure-arm64'."
            )
        return _run_unicorn_emulation(elf, entry_vas, max_instructions=max_instructions)

    emu = PureArm64Emulator(elf)
    executed_entries: list[str] = []
    for label, va, call_args in entry_vas:
        executed_entries.append(label)
        emu.run_function(emu.load_bias + va, call_args, max_instructions=max_instructions)
    decrypted = emu.harvest_decrypted_strings()

    return EmulationResult(
        so_name=elf.name,
        arch=elf.arch_abi,
        engine="pure-arm64",
        executed_entries=executed_entries,
        instructions_executed=emu.instructions_executed,
        registrations=emu.bridge.registrations,
        decrypted_strings=decrypted,
        jni_calls=emu.bridge.jni_calls,
        syscalls=emu.syscalls,
        warnings=emu.warnings,
    )

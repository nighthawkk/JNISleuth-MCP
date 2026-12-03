"""Self-contained, offline-capable interactive HTML report & JNISleuth Studio renderer."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

from .dex_parser import get_java_caller_source
from .elf_scanner import ElfBinary
from .ghidra_bridge import sync_ghidra_jni_types
from .ida_bridge import detect_ida9_environment, generate_ida_jni_c_header
from .ollvm_resolver import resolve_ollvm_indirect_branches
from .static_heuristic import analyze_apk_bundle, extract_jni_onload_strings
from .vtable_analyzer import reconstruct_decompiled_c, scan_inline_syscalls


_HIGH_RISK_UPCALLS = {
    "FindClass",
    "DefineClass",
    "GetMethodID",
    "GetStaticMethodID",
    "CallObjectMethod",
    "CallStaticObjectMethod",
    "CallVoidMethod",
    "CallStaticVoidMethod",
    "RegisterNatives",
    "GetByteArrayElements",
    "SetByteArrayRegion",
}

_HIGH_RISK_SYSCALLS = {"ptrace", "memfd_create", "execve", "connect", "socket", "mprotect", "openat"}

_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)


def _classify_string_tag(value: str) -> str:
    if _URL_RE.search(value) or any(
        tok in value.lower()
        for tok in ("/proc/", "frida", "xposed", "magisk", "su", "ptrace", "dexclassloader")
    ):
        return "IOC"
    if ("/" in value and " " not in value) or value.startswith("(") or value.startswith("L"):
        return "JNI"
    return "STRING"


def _classify_binding_risk(
    method_name: str,
    upcalls: list[dict[str, Any]],
    syscalls: list[dict[str, Any]],
) -> tuple[str, str]:
    api_names = {u.get("jni_api_name", "") for u in upcalls}
    sc_names = {s.get("syscall_name", "") for s in syscalls}
    low_name = method_name.lower()

    if sc_names & _HIGH_RISK_SYSCALLS:
        return "HIGH", f"Inline Syscall ({', '.join(sorted(sc_names & _HIGH_RISK_SYSCALLS))})"
    if {"FindClass", "GetStaticMethodID", "CallStaticObjectMethod"} <= api_names or {
        "FindClass",
        "GetMethodID",
        "CallObjectMethod",
    } <= api_names:
        return "HIGH", "Java Reflection Chain"
    if any(k in low_name for k in ("decrypt", "crypt", "cipher", "payload", "dex", "load", "unpack")):
        return "HIGH", "Crypto / Payload"
    if any(k in low_name for k in ("c2", "beacon", "socket", "connect", "http", "net", "send")):
        return "MEDIUM", "Network / C2"
    if api_names & _HIGH_RISK_UPCALLS:
        return "MEDIUM", "JNI Reflection / Buffer"
    return "LOW", "Native Helper"


def generate_oss_yara_rule(payload: dict[str, Any]) -> str:
    """Generates a clean starter YARA rule from recovered JNI triplets, upcalls, and native strings."""
    apk_stem = re.sub(r"[^a-zA-Z0-9_]", "_", Path(payload.get("apk_path", "target")).stem)
    if not apk_stem or apk_stem[0].isdigit():
        apk_stem = f"app_{apk_stem}"
    bindings = payload.get("bindings", [])
    strings = payload.get("strings", [])

    rule_lines = [
        f"rule Android_JNI_{apk_stem} {{",
        "  meta:",
        '    generator = "JNISleuth-MCP"',
        f'    target = "{Path(payload.get("apk_path", "unknown")).name}"',
        f'    arch = "{payload.get("arch", "arm64-v8a")}"',
        "  strings:",
    ]

    added = 0
    seen_vals: set[str] = set()
    for b in bindings[:6]:
        for label, val in (
            (f"m_{added}", b.get("method_name", "")),
            (f"s_{added}", b.get("jni_signature", "")),
        ):
            if val and len(val) >= 4 and val not in seen_vals:
                esc = val.replace("\\", "\\\\").replace('"', '\\"')
                rule_lines.append(f'    ${label} = "{esc}" ascii')
                seen_vals.add(val)
                added += 1
                if added >= 10:
                    break
        if added >= 10:
            break

    for s in strings:
        val = s.get("value", "")
        if s.get("tag") == "IOC" and len(val) >= 6 and val not in seen_vals:
            esc = val.replace("\\", "\\\\").replace('"', '\\"')
            rule_lines.append(f'    $ioc_{added} = "{esc}" ascii')
            seen_vals.add(val)
            added += 1
            if added >= 14:
                break

    if added == 0:
        rule_lines.append('    $jni = "JNI_OnLoad" ascii')
        cond = "uint32(0) == 0x464c457f and $jni"
    else:
        threshold = min(3, added)
        cond = f"uint32(0) == 0x464c457f and {threshold} of them"

    rule_lines.extend(["  condition:", f"    {cond}", "}"])
    return "\n".join(rule_lines) + "\n"


def build_full_studio_payload(
    apk_or_so_path: str | Path,
    arch: str = "arm64-v8a",
    dynamic_trace_path: str | Path | None = None,
    use_jadx: bool = True,
    enable_emulation: bool = True,
) -> dict[str, Any]:
    """Runs complete static/emulated/dynamic JNI analysis on an APK, Split-APK, or standalone `.so` for Studio/HTML reporting."""
    target = Path(apk_or_so_path)
    if not target.exists():
        raise FileNotFoundError(f"Target file not found: {target}")

    is_standalone_so = target.read_bytes()[:4] == b"\x7fELF"
    emulated_strings: list[dict[str, Any]] = []
    if is_standalone_so:
        elf = ElfBinary.from_file(target)
        elfs = [elf]
        dex_count = 0
        dex_methods: list[Any] = []
        bindings: list[Any] = []
        unresolved_methods: list[Any] = []
        table_offsets: list[int] = []
        static_resolved_count = 0
        emulated_resolved_count = 0
        dynamic_resolved_count = 0
        exported_count = len(elf.get_exported_jni_symbols())
        reloc_formats = {elf.name: list(elf.relocation_formats)}
        if enable_emulation and elf.arch_abi == "arm64-v8a":
            from .emulator import emulate_jni_onload

            emu = emulate_jni_onload(elf, max_instructions=25000).to_dict()
            emulated_strings.extend(emu.get("decrypted_strings", []))
    else:
        bundle = analyze_apk_bundle(
            apk_path=target,
            arch=arch,
            dynamic_trace_path=dynamic_trace_path,
            enable_emulation=enable_emulation,
        )
        elfs = bundle["elf_binaries"]
        dex_count = bundle["dex_count"]
        dex_methods = bundle["dex_methods"]
        bindings = bundle["bindings"]
        unresolved_methods = bundle.get("unresolved_methods", [])
        table_offsets = bundle["table_offsets"]
        static_resolved_count = bundle["static_resolved_count"]
        emulated_resolved_count = bundle.get("emulated_resolved_count", 0)
        dynamic_resolved_count = bundle["dynamic_resolved_count"]
        exported_count = bundle["exported_jni_symbol_count"]
        reloc_formats = bundle.get("elf_relocation_formats", {})
        emulated_strings.extend(bundle.get("emulated_strings", []))

    elf_by_name = {e.name: e for e in elfs}
    dex_by_key = {(dm.class_name, dm.method_name, dm.jni_signature): dm for dm in dex_methods}

    enriched_bindings: list[dict[str, Any]] = []
    total_upcalls = 0
    total_syscalls = 0
    high_risk_count = 0

    for b in bindings:
        elf = elf_by_name.get(b.so_name) or (elfs[0] if elfs else None)
        dm = dex_by_key.get((b.class_name, b.method_name, b.jni_signature))
        if dm is not None:
            java_src, java_mode = get_java_caller_source(
                dm, apk_path=target, so_name=b.so_name, use_jadx=use_jadx
            )
        else:
            java_src, java_mode = f"// Native method {b.qualified_method}", "static-stub"

        before_c, after_c, upcalls = reconstruct_decompiled_c(b, elf=elf)
        syscalls = scan_inline_syscalls(elf, b.fn_offset) if elf is not None else []
        upcall_dicts = [u.to_dict() for u in upcalls]
        syscall_dicts = [s.to_dict() for s in syscalls]
        risk_level, risk_tag = _classify_binding_risk(b.method_name, upcall_dicts, syscall_dicts)

        total_upcalls += len(upcall_dicts)
        total_syscalls += len(syscall_dicts)
        if risk_level == "HIGH":
            high_risk_count += 1

        entry = b.to_dict()
        entry.update(
            {
                "risk": risk_level,
                "risk_tag": risk_tag,
                "java_caller_source": java_src,
                "java_source_mode": java_mode,
                "decompiled_c_before": before_c,
                "decompiled_c_after": after_c,
                "c_source_mode": "static-vtable-stub",
                "upcalls": upcall_dicts,
                "inline_syscalls": syscall_dicts,
            }
        )
        enriched_bindings.append(entry)

    # OLLVM branches & strings across all ELF libraries
    ollvm_results: list[dict[str, Any]] = []
    all_ollvm_branches: list[dict[str, Any]] = []
    all_strings: list[dict[str, Any]] = []
    seen_strings: set[tuple[str, str]] = set()

    for elf in elfs:
        ollvm_res = resolve_ollvm_indirect_branches(elf, fn_offset=None)
        ollvm_results.append(ollvm_res)
        for br in ollvm_res.get("indirect_branches", []):
            br_copy = dict(br)
            br_copy["so_name"] = elf.name
            all_ollvm_branches.append(br_copy)

        for s in extract_jni_onload_strings(elf):
            key = (elf.name, s.value)
            if key not in seen_strings:
                seen_strings.add(key)
                sd = s.to_dict()
                sd["so_name"] = elf.name
                sd["tag"] = _classify_string_tag(s.value)
                all_strings.append(sd)

    for es in emulated_strings:
        val = es.get("value", "")
        key = ("emulated", val)
        if val and key not in seen_strings:
            seen_strings.add(key)
            sd = dict(es)
            sd["tag"] = _classify_string_tag(val)
            all_strings.append(sd)

    tag_priority = {"IOC": 0, "JNI": 1, "STRING": 2}
    all_strings.sort(key=lambda item: (tag_priority.get(item.get("tag", "STRING"), 9), item.get("offset", "")))

    stem = target.stem
    ghidra_manifest = sync_ghidra_jni_types(
        bindings,
        project_name=f"{stem}.gpr",
        run_headless=False,
    )
    ida_header = generate_ida_jni_c_header(
        is_64=(elfs[0].is_64 if elfs else True)
    )

    payload: dict[str, Any] = {
        "version": "0.4.0",
        "apk_path": str(target),
        "target_name": target.name,
        "arch": elfs[0].arch_abi if elfs else arch,
        "dex_count": dex_count,
        "declared_native_count": len(dex_methods),
        "exported_jni_symbol_count": exported_count,
        "static_resolved_count": static_resolved_count,
        "emulated_resolved_count": emulated_resolved_count,
        "dynamic_resolved_count": dynamic_resolved_count,
        "unresolved_count": len(unresolved_methods),
        "table_offsets": [f"0x{off:06x}" for off in table_offsets],
        "elf_libraries": [
            {
                "name": e.name,
                "path": e.path,
                "arch": e.arch_abi,
                "sections_count": len(e.sections),
                "segments_count": len(e.segments),
                "sectionless": len(e.sections) == 0,
                "relocation_formats": reloc_formats.get(e.name, []),
                "jni_onload_offset": (
                    f"0x{e.find_jni_onload_offset():06x}"
                    if e.find_jni_onload_offset() is not None
                    else None
                ),
            }
            for e in elfs
        ],
        "stats": {
            "total_upcalls": total_upcalls,
            "total_syscalls": total_syscalls,
            "high_risk_bindings": high_risk_count,
            "ollvm_branch_count": len(all_ollvm_branches),
            "string_count": len(all_strings),
            "ioc_string_count": sum(1 for s in all_strings if s["tag"] == "IOC"),
        },
        "bindings": enriched_bindings,
        "unresolved_methods": [m.to_dict() for m in unresolved_methods],
        "ollvm_branches": all_ollvm_branches,
        "ollvm_reports": ollvm_results,
        "strings": all_strings,
        "exports": {
            "ida_header": ida_header,
            "ghidra_manifest": {
                "project_name": ghidra_manifest["project_name"],
                "jni_vtable_slots_applied": ghidra_manifest["jni_vtable_slots_applied"],
                "synced_function_count": ghidra_manifest["synced_function_count"],
                "functions": ghidra_manifest["functions"],
            },
            "ida_env": detect_ida9_environment(),
        },
    }
    payload["exports"]["yara_rule"] = generate_oss_yara_rule(payload)
    return payload


def _safe_inline_json(obj: Any) -> str:
    """Serializes JSON safely for embedding inside HTML `<script>` blocks."""
    raw = json.dumps(obj, ensure_ascii=True)
    return raw.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def render_studio_html(
    payload: dict[str, Any] | None = None,
    interactive_api: bool = False,
) -> str:
    """Renders the zero-CDN, offline-capable JNISleuth Studio HTML workbench."""
    data_json = _safe_inline_json(payload)
    api_flag = "true" if interactive_api else "false"
    title_suffix = payload.get("target_name", "Workbench") if payload else "Workbench"
    safe_title = (
        str(title_suffix)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )

    return f"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>JNISleuth Studio — {safe_title}</title>
  <style>
    :root {{
      --bg: #09090b;
      --surface: #121216;
      --surface-2: #18181d;
      --border: #27272f;
      --fg: #f4f4f5;
      --muted: #a1a1aa;
      --accent: #f59e0b;
      --accent-fg: #09090b;
      --ok: #22c55e;
      --warn: #f59e0b;
      --err: #ef4444;
      --info: #38bdf8;
      --code-bg: #0c0c10;
    }}
    [data-theme="light"] {{
      --bg: #f8fafc;
      --surface: #ffffff;
      --surface-2: #f1f5f9;
      --border: #cbd5e1;
      --fg: #0f172a;
      --muted: #475569;
      --accent: #d97706;
      --accent-fg: #ffffff;
      --ok: #15803d;
      --warn: #b45309;
      --err: #dc2626;
      --info: #0284c7;
      --code-bg: #f1f5f9;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 0;
      background: var(--bg);
      color: var(--fg);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      font-size: 14px;
      line-height: 1.5;
    }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }}
    .wrap {{ max-width: 1360px; margin: 0 auto; padding: 16px; display: flex; flex-direction: column; gap: 14px; }}
    .card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; }}
    .header {{ padding: 16px; display: flex; flex-direction: column; gap: 14px; }}
    .header-top {{ display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; }}
    .brand {{ display: flex; align-items: center; gap: 12px; min-width: 0; }}
    .logo {{
      width: 38px; height: 38px; border-radius: 9px; display: flex; align-items: center; justify-content: center;
      font-weight: 800; font-size: 13px; background: rgba(245,158,11,0.16); color: var(--accent);
      border: 1px solid rgba(245,158,11,0.4); flex-shrink: 0;
    }}
    .title-row {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }}
    h1 {{ margin: 0; font-size: 18px; letter-spacing: -0.02em; }}
    .subtitle {{ margin: 2px 0 0; font-size: 12px; color: var(--muted); }}
    .actions {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }}
    button, select, input {{
      font: inherit; color: var(--fg); background: var(--surface-2);
      border: 1px solid var(--border); border-radius: 8px; padding: 6px 10px; font-size: 12px;
    }}
    button {{ cursor: pointer; transition: border-color .15s, background .15s; }}
    button:hover {{ border-color: var(--accent); }}
    button.primary {{ background: var(--accent); color: var(--accent-fg); border-color: var(--accent); font-weight: 600; }}
    .badge {{
      display: inline-flex; align-items: center; gap: 4px; padding: 2px 8px; border-radius: 999px;
      font-size: 11px; font-weight: 600; border: 1px solid var(--border);
    }}
    .b-ok {{ color: var(--ok); background: rgba(34,197,94,0.12); border-color: rgba(34,197,94,0.35); }}
    .b-warn {{ color: var(--warn); background: rgba(245,158,11,0.12); border-color: rgba(245,158,11,0.35); }}
    .b-err {{ color: var(--err); background: rgba(239,68,68,0.12); border-color: rgba(239,68,68,0.35); }}
    .b-info {{ color: var(--info); background: rgba(56,189,248,0.12); border-color: rgba(56,189,248,0.35); }}
    .kpi-grid {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
      gap: 8px; padding-top: 12px; border-top: 1px solid var(--border);
    }}
    .kpi {{ background: var(--surface-2); border: 1px solid var(--border); border-radius: 9px; padding: 10px 12px; }}
    .kpi-label {{ font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
    .kpi-val-row {{ display: flex; align-items: baseline; justify-content: space-between; gap: 6px; margin-top: 4px; }}
    .kpi-val {{ font-size: 16px; font-weight: 700; }}
    .tabs {{ display: flex; gap: 4px; border-bottom: 1px solid var(--border); overflow-x: auto; }}
    .tab {{
      background: transparent; border: none; border-bottom: 2px solid transparent; border-radius: 0;
      padding: 10px 14px; font-size: 13px; color: var(--muted); white-space: nowrap;
    }}
    .tab.active {{ color: var(--fg); border-bottom-color: var(--accent); font-weight: 600; }}
    .hidden {{ display: none !important; }}
    .split {{ display: grid; grid-template-columns: 300px minmax(0, 1fr); gap: 14px; align-items: start; }}
    .split > * {{ min-width: 0; }}
    @media (max-width: 960px) {{ .split {{ grid-template-columns: minmax(0, 1fr); }} }}
    .rail-head {{ padding: 12px; border-bottom: 1px solid var(--border); display: flex; flex-direction: column; gap: 8px; }}
    .rail-filters {{ display: flex; gap: 6px; }}
    .rail-filters input {{ flex: 1; min-width: 0; }}
    .method-list {{ max-height: 600px; overflow-y: auto; }}
    .method-item {{
      width: 100%; text-align: left; background: transparent; border: none; border-bottom: 1px solid var(--border);
      border-left: 3px solid transparent; border-radius: 0; padding: 10px 12px; display: flex; flex-direction: column; gap: 4px;
    }}
    .method-item:hover {{ background: var(--surface-2); }}
    .method-item.active {{ background: rgba(245,158,11,0.10); border-left-color: var(--accent); }}
    .row-between {{ display: flex; align-items: center; justify-content: space-between; gap: 8px; }}
    .truncate {{ overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
    .detail-stack {{ display: flex; flex-direction: column; gap: 12px; min-width: 0; }}
    .panel {{ padding: 14px; }}
    .pill-wrap {{ display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }}
    .upcall-pill {{
      display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px;
      border-radius: 8px; border: 1px solid var(--border); background: var(--surface-2); font-size: 12px;
    }}
    .upcall-pill.active {{ border-color: var(--accent); box-shadow: 0 0 0 1px var(--accent); }}
    .code-grid {{ display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 12px; }}
    .code-grid > * {{ min-width: 0; }}
    @media (max-width: 1080px) {{ .code-grid {{ grid-template-columns: minmax(0, 1fr); }} }}
    .code-head {{ padding: 8px 12px; border-bottom: 1px solid var(--border); display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; font-size: 12px; font-weight: 600; }}
    pre.code {{
      margin: 0; padding: 12px; background: var(--code-bg); overflow-x: auto; font-size: 11.5px;
      line-height: 1.55; border-bottom-left-radius: 12px; border-bottom-right-radius: 12px;
    }}
    .line-hi {{ display: block; background: rgba(245,158,11,0.18); border-left: 2px solid var(--accent); margin: 0 -12px; padding: 0 10px; }}
    .ln {{ color: var(--muted); user-select: none; margin-right: 10px; display: inline-block; width: 22px; text-align: right; }}
    .two-col {{ display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 14px; }}
    .two-col > * {{ min-width: 0; }}
    @media (max-width: 960px) {{ .two-col {{ grid-template-columns: minmax(0, 1fr); }} }}
    table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
    th, td {{ text-align: left; padding: 8px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }}
    th {{ color: var(--muted); font-weight: 600; }}
    .upload-bar {{
      padding: 12px 16px; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
      gap: 10px; background: rgba(245,158,11,0.06); border: 1px dashed rgba(245,158,11,0.45); border-radius: 10px;
    }}
    .svg-box {{ width: 100%; overflow-x: auto; background: var(--code-bg); border: 1px solid var(--border); border-radius: 10px; padding: 8px; }}
    .inspector {{ margin-top: 10px; padding: 10px 12px; background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; font-size: 12px; }}
    .empty-state {{ padding: 36px 20px; text-align: center; color: var(--muted); }}
  </style>
</head>
<body>
  <div class="wrap">
    <header class="card header">
      <div class="header-top">
        <div class="brand">
          <div class="logo mono">JNI</div>
          <div style="min-width:0">
            <div class="title-row">
              <h1>JNISleuth Studio</h1>
              <span class="badge b-warn mono" id="verBadge">v0.3.0</span>
              <span class="badge b-info mono" id="targetBadge">No Target Loaded</span>
            </div>
            <p class="subtitle">Cross-Boundary Android JNI Workbench &mdash; DEX &harr; Stripped ELF (RELA/RELR/PT_DYNAMIC) &harr; OLLVM &harr; JNIEnv* Upcalls</p>
          </div>
        </div>
        <div class="actions">
          <button id="downloadHtmlBtn" class="hidden">Export HTML Report</button>
          <button id="themeBtn">Light Theme</button>
        </div>
      </div>

      <div id="uploadBar" class="upload-bar hidden">
        <div style="font-size:12px;">
          <strong>Live Local Studio:</strong> Upload an <code class="mono">.apk</code>, <code class="mono">.apks</code>, or <code class="mono">.so</code> (plus optional Dobby <code class="mono">register_natives.json</code>) to inspect live.
        </div>
        <div class="actions">
          <input id="apkFileInput" type="file" accept=".apk,.apks,.xapk,.so,.dex" />
          <input id="traceFileInput" type="file" accept=".json" title="Optional register_natives.json trace" />
          <select id="archSelect">
            <option value="arm64-v8a">arm64-v8a</option>
            <option value="armeabi-v7a">armeabi-v7a</option>
            <option value="x86_64">x86_64</option>
          </select>
          <button id="scanUploadBtn" class="primary">Analyze</button>
          <span id="uploadStatus" class="mono" style="font-size:11px;color:var(--muted);"></span>
        </div>
      </div>

      <div id="kpiGrid" class="kpi-grid"></div>
    </header>

    <nav class="tabs" role="tablist">
      <button class="tab active" data-tab="bridge">1. Cross-Boundary Bridge</button>
      <button class="tab" data-tab="graph">2. Execution &amp; Call Graph</button>
      <button class="tab" data-tab="ollvm">3. OLLVM &amp; String Lab</button>
      <button class="tab" data-tab="export">4. Disassembler &amp; Detection Exports</button>
    </nav>

    <section id="tab-bridge">
      <div class="split">
        <aside class="card">
          <div class="rail-head">
            <div class="row-between">
              <strong style="font-size:12px;text-transform:uppercase;color:var(--muted);">Native Methods</strong>
              <span id="methodCount" class="mono" style="font-size:12px;color:var(--muted);">0</span>
            </div>
            <div class="rail-filters">
              <input id="searchInput" type="text" placeholder="Filter class, method, .so, risk..." />
              <select id="modeFilter">
                <option value="all">All</option>
                <option value="Export">Export</option>
                <option value="Static">Static</option>
                <option value="Emulated">Emulated</option>
                <option value="Dynamic">Dynamic</option>
              </select>
            </div>
          </div>
          <div id="methodList" class="method-list"></div>
        </aside>

        <main class="detail-stack" id="detailPane">
          <div class="card panel empty-state">Select a resolved JNI method on the left to inspect its Java caller, vtable upcalls, and native C view.</div>
        </main>
      </div>
    </section>

    <section id="tab-graph" class="hidden">
      <div class="card panel">
        <div class="row-between" style="flex-wrap:wrap;margin-bottom:10px;">
          <div>
            <strong>Cross-Boundary Call Graph</strong>
            <div class="subtitle">Java Callers &rarr; DEX Native Declarations &rarr; Stripped ELF Functions &rarr; Reflection Upcalls &amp; Inline Syscalls</div>
          </div>
          <div class="actions">
            <span class="badge b-info">DEX / Java</span>
            <span class="badge b-warn">JNI Bridge</span>
            <span class="badge b-ok">Native .so</span>
            <span class="badge b-err">Upcalls / SVC</span>
          </div>
        </div>
        <div class="svg-box">
          <svg id="graphSvg" viewBox="0 0 980 420" style="width:100%;min-width:740px;height:auto;"></svg>
        </div>
        <div id="graphInspector" class="inspector">Click any node in the graph to inspect addresses, resolution mode, and upcalls.</div>
      </div>
    </section>

    <section id="tab-ollvm" class="hidden">
      <div class="two-col">
        <div class="card panel">
          <div class="row-between" style="flex-wrap:wrap;margin-bottom:10px;">
            <div>
              <strong>OLLVM Indirect-Branch Resolver</strong>
              <div class="subtitle">CSEL + BR Xn dispatchers and jump tables in JNI_OnLoad / .text</div>
            </div>
            <div class="actions">
              <label style="font-size:12px;display:flex;align-items:center;gap:6px;cursor:pointer;">
                <input id="patchedToggle" type="checkbox" checked /> Patched Direct ASM
              </label>
              <button id="downloadPatchedSoBtn" class="hidden">Download .deobf.so</button>
            </div>
          </div>
          <div id="ollvmList" style="display:flex;flex-direction:column;gap:10px;"></div>
        </div>

        <div class="card panel">
          <div class="row-between" style="flex-wrap:wrap;margin-bottom:10px;">
            <div>
              <strong>Extracted Native Strings &amp; IOCs</strong>
              <div class="subtitle">ADRP+ADD, Stack MOVZ/MOVK, and XOR buffers (untrusted binary data)</div>
            </div>
            <select id="strTagFilter">
              <option value="all">All</option>
              <option value="IOC">IOCs Only</option>
              <option value="JNI">JNI Symbols</option>
            </select>
          </div>
          <div id="stringsWrap" style="overflow-x:auto;"></div>
        </div>
      </div>
    </section>

    <section id="tab-export" class="hidden">
      <div class="card panel">
        <div class="row-between" style="flex-wrap:wrap;margin-bottom:12px;">
          <div>
            <strong>Export &amp; Disassembler Sync Studio</strong>
            <div class="subtitle">Syntax-checked IDA Pro 9.0 header, Ghidra 233-slot manifest, starter YARA rule, and MCP context</div>
          </div>
          <div class="actions" id="exportBtns">
            <button data-exp="ida_header" class="primary">IDA Pro 9.0 Header (.h)</button>
            <button data-exp="ghidra_manifest">Ghidra Sync Manifest (.json)</button>
            <button data-exp="yara_rule">Starter YARA Rule</button>
            <button data-exp="mcp_bundle">MCP Context JSON</button>
            <button id="copyExportBtn">Copy</button>
          </div>
        </div>
        <pre id="exportPre" class="code mono" style="border:1px solid var(--border);border-radius:10px;max-height:540px;"></pre>
      </div>
    </section>
  </div>

  <script>
    const INTERACTIVE_API = {api_flag};
    let DATA = {data_json};
    let ui = {{
      selectedIdx: 0,
      showAfterC: true,
      highlightedApi: null,
      activeTab: "bridge",
      exportKey: "ida_header",
      search: "",
      modeFilter: "all",
      strTag: "all"
    }};

    function esc(s) {{
      return String(s ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
    }}

    function renderCode(src, matchToken) {{
      return String(src || "").split("\\n").map((line, i) => {{
        const hi = matchToken && line.includes(matchToken);
        const cls = hi ? "line-hi" : "";
        return `<span class="${{cls}}"><span class="ln">${{i + 1}}</span>${{esc(line)}}</span>`;
      }}).join("\\n");
    }}

    function riskClass(r) {{
      return r === "HIGH" ? "b-err" : (r === "MEDIUM" ? "b-warn" : "b-ok");
    }}

    function renderAll() {{
      if (!DATA) {{
        document.getElementById("kpiGrid").innerHTML = '<div class="kpi"><div class="kpi-label">Status</div><div class="kpi-val">Upload an APK or .so to begin</div></div>';
        return;
      }}
      document.getElementById("verBadge").textContent = "v" + (DATA.version || "0.3.0");
      document.getElementById("targetBadge").textContent = `${{DATA.target_name}} (${{DATA.arch}})`;

      const libs = DATA.elf_libraries || [];
      const relocs = Array.from(new Set(libs.flatMap(l => l.relocation_formats || []))).join("+") || "Direct";
      const totalDecl = DATA.declared_native_count || (DATA.bindings ? DATA.bindings.length : 0);
      const resolved = (DATA.bindings || []).length;
      const pct = totalDecl > 0 ? Math.round((resolved / totalDecl) * 100) : 100;

      const kpis = [
        {{ label: "JNI Coverage", val: `${{resolved}} / ${{totalDecl}}`, tag: `${{pct}}% mapped`, cls: pct === 100 ? "b-ok" : "b-warn" }},
        {{ label: "Static / Dynamic", val: `${{DATA.static_resolved_count || 0}} / ${{DATA.dynamic_resolved_count || 0}}`, tag: relocs, cls: "b-info" }},
        {{ label: "OLLVM Branches", val: String((DATA.stats && DATA.stats.ollvm_branch_count) || 0), tag: "Auto-discovered", cls: "b-warn" }},
        {{ label: "JNIEnv* Upcalls", val: String((DATA.stats && DATA.stats.total_upcalls) || 0), tag: `${{(DATA.stats && DATA.stats.total_syscalls) || 0}} SVC`, cls: "b-info" }},
        {{ label: "Recovered Strings", val: String((DATA.stats && DATA.stats.string_count) || 0), tag: `${{(DATA.stats && DATA.stats.ioc_string_count) || 0}} IOCs`, cls: "b-err" }},
        {{ label: "ELF Libraries", val: String(libs.length), tag: libs.some(l => l.sectionless) ? "Sectionless" : "Standard", cls: "b-ok" }}
      ];
      document.getElementById("kpiGrid").innerHTML = kpis.map(k => `
        <div class="kpi">
          <div class="kpi-label">${{esc(k.label)}}</div>
          <div class="kpi-val-row">
            <span class="kpi-val mono">${{esc(k.val)}}</span>
            <span class="badge ${{k.cls}}">${{esc(k.tag)}}</span>
          </div>
        </div>
      `).join("");

      renderBridge();
      renderGraph();
      renderOllvm();
      renderExport();

      const patchBtn = document.getElementById("downloadPatchedSoBtn");
      if (INTERACTIVE_API && (DATA.ollvm_branches || []).length > 0 && libs.length > 0) {{
        patchBtn.classList.remove("hidden");
      }} else {{
        patchBtn.classList.add("hidden");
      }}
    }}

    function renderBridge() {{
      const bindings = DATA.bindings || [];
      const q = ui.search.toLowerCase();
      const filtered = bindings.map((b, idx) => ({{ b, idx }})).filter(({{ b }}) => {{
        const modeOk = ui.modeFilter === "all" || (b.resolution_mode || "").includes(ui.modeFilter);
        const hay = `${{b.qualified_method}} ${{b.so_name}} ${{b.risk_tag}} ${{b.resolution_mode}}`.toLowerCase();
        return modeOk && (!q || hay.includes(q));
      }});

      document.getElementById("methodCount").textContent = `${{filtered.length}} / ${{bindings.length}}`;
      const listEl = document.getElementById("methodList");
      if (!filtered.length) {{
        listEl.innerHTML = '<div class="empty-state">No resolved bindings match this filter.</div>';
        document.getElementById("detailPane").innerHTML = '<div class="card panel empty-state">No binding selected.</div>';
        return;
      }}
      if (!filtered.some(x => x.idx === ui.selectedIdx)) {{
        ui.selectedIdx = filtered[0].idx;
      }}

      listEl.innerHTML = filtered.map(({{ b, idx }}) => `
        <button class="method-item ${{idx === ui.selectedIdx ? 'active' : ''}}" data-idx="${{idx}}">
          <div class="row-between">
            <span class="mono truncate" style="font-weight:600;font-size:12px;">${{esc(b.class_name.split('.').pop() + '#' + b.method_name)}}</span>
            <span class="badge ${{riskClass(b.risk)}}">${{esc(b.risk)}}</span>
          </div>
          <div class="mono truncate" style="font-size:11px;color:var(--muted);">${{esc(b.formatted_offset || (b.so_name + '+' + b.fn_offset))}}</div>
          <div class="row-between" style="font-size:11px;color:var(--muted);">
            <span class="truncate">${{esc(b.resolution_mode)}}</span>
            <span class="truncate">${{esc(b.risk_tag)}}</span>
          </div>
        </button>
      `).join("");

      listEl.querySelectorAll(".method-item").forEach(btn => {{
        btn.addEventListener("click", () => {{
          ui.selectedIdx = Number(btn.dataset.idx);
          ui.highlightedApi = null;
          renderBridge();
        }});
      }});

      const b = bindings[ui.selectedIdx];
      const upcalls = b.upcalls || [];
      const syscalls = b.inline_syscalls || [];
      const cSrc = ui.showAfterC ? b.decompiled_c_after : b.decompiled_c_before;
      const hiTok = ui.highlightedApi ? (ui.showAfterC ? ui.highlightedApi.api : ui.highlightedApi.slot) : null;

      document.getElementById("detailPane").innerHTML = `
        <div class="card panel">
          <div class="row-between" style="flex-wrap:wrap;gap:8px;">
            <div style="min-width:0">
              <div class="mono" style="font-size:15px;font-weight:700;word-break:break-all;">${{esc(b.qualified_method)}}</div>
              <div class="mono" style="font-size:12px;color:var(--muted);word-break:break-all;">${{esc(b.jni_signature)}}</div>
            </div>
            <div class="actions">
              <span class="badge b-info mono">${{esc(b.so_name)}} @ ${{esc(b.fn_offset)}}</span>
              <span class="badge b-ok">${{esc(b.resolution_mode)}}</span>
              <span class="badge ${{riskClass(b.risk)}}">${{esc(b.risk_tag)}}</span>
            </div>
          </div>
          <div style="margin-top:8px;padding-top:8px;border-top:1px solid var(--border);font-size:12px;color:var(--muted);display:flex;flex-wrap:wrap;gap:14px;">
            <span><strong>C Prototype:</strong> <code class="mono">${{esc(b.c_function_name)}}</code></span>
            <span><strong>Callers:</strong> <code class="mono">${{esc((b.callers && b.callers.length) ? b.callers.join(", ") : "None detected in DEX")}}</code></span>
          </div>
        </div>

        <div class="card panel">
          <div class="row-between" style="flex-wrap:wrap;">
            <strong style="font-size:12px;text-transform:uppercase;color:var(--muted);">JNIEnv* VTable Upcalls (${{upcalls.length}}) &amp; Inline Syscalls (${{syscalls.length}})</strong>
            <span style="font-size:11px;color:var(--muted);">Click an upcall to highlight in C view</span>
          </div>
          <div class="pill-wrap" id="upcallPills">
            ${{upcalls.length ? upcalls.map((u, i) => `
              <button class="upcall-pill ${{ui.highlightedApi && ui.highlightedApi.i === i ? 'active' : ''}}" data-ui="${{i}}">
                <span class="mono" style="color:var(--accent);font-weight:700;">+${{esc(u.vtable_offset)}}</span>
                <span class="mono" style="font-weight:600;">${{esc(u.jni_api_name)}}</span>
                <span style="color:var(--muted);">${{esc(Object.values(u.resolved_args || {{}}).join(" "))}}</span>
              </button>
            `).join("") : '<span style="font-size:12px;color:var(--muted);">No JNIEnv* vtable calls traced in this function.</span>'}}
            ${{syscalls.map(sc => `
              <span class="badge b-err mono">SVC #0: ${{esc(sc.syscall_name)}} (${{esc(sc.instruction_va)}})</span>
            `).join("")}}
          </div>
        </div>

        <div class="code-grid">
          <div class="card">
            <div class="code-head">
              <span>Java Caller</span>
              <span class="badge ${{b.java_source_mode === 'jadx' ? 'b-ok' : 'b-warn'}} mono">${{esc(b.java_source_mode)}}</span>
            </div>
            <pre class="code mono">${{renderCode(b.java_caller_source, null)}}</pre>
          </div>
          <div class="card">
            <div class="code-head">
              <span>Native C View <span class="badge b-info mono" style="margin-left:6px;">${{esc(b.c_source_mode)}}</span></span>
              <div class="actions">
                <button id="btnAfterC" class="${{ui.showAfterC ? 'primary' : ''}}">After (Typed)</button>
                <button id="btnBeforeC" class="${{!ui.showAfterC ? 'primary' : ''}}">Before (Raw)</button>
              </div>
            </div>
            <pre class="code mono">${{renderCode(cSrc, hiTok)}}</pre>
          </div>
        </div>
      `;

      document.getElementById("btnAfterC").addEventListener("click", () => {{ ui.showAfterC = true; renderBridge(); }});
      document.getElementById("btnBeforeC").addEventListener("click", () => {{ ui.showAfterC = false; renderBridge(); }});
      document.querySelectorAll("#upcallPills .upcall-pill").forEach(btn => {{
        btn.addEventListener("click", () => {{
          const idx = Number(btn.dataset.ui);
          const u = upcalls[idx];
          if (ui.highlightedApi && ui.highlightedApi.i === idx) {{
            ui.highlightedApi = null;
          }} else {{
            ui.highlightedApi = {{ i: idx, api: u.jni_api_name, slot: u.vtable_offset.replace(/^0x0*/, "0x") }};
          }}
          renderBridge();
        }});
      }});
    }}

    function renderGraph() {{
      const svg = document.getElementById("graphSvg");
      const bindings = (DATA.bindings || []).slice(0, 6);
      if (!bindings.length) {{
        svg.innerHTML = '<text x="30" y="50" fill="var(--muted)" font-size="14">No resolved JNI bindings to plot.</text>';
        return;
      }}
      const rowH = 62;
      const svgH = Math.max(240, bindings.length * rowH + 40);
      svg.setAttribute("viewBox", `0 0 980 ${{svgH}}`);

      const nodes = [];
      const edges = [];
      bindings.forEach((b, i) => {{
        const y = 24 + i * rowH;
        const callerTxt = (b.callers && b.callers[0]) ? b.callers[0].split("(")[0].split(".").pop() : "Java Caller";
        const upTxt = (b.upcalls && b.upcalls.length) ? b.upcalls.map(u => u.jni_api_name).slice(0, 2).join(", ") : "Native Only";
        nodes.push({{ id: `c_${{i}}`, x: 18, y, w: 205, h: 46, title: callerTxt.slice(0, 24), sub: b.class_name.split('.').pop(), color: "var(--info)", info: `Caller: ${{(b.callers || ["None"]).join(", ")}}` }});
        nodes.push({{ id: `d_${{i}}`, x: 265, y, w: 205, h: 46, title: b.method_name.slice(0, 24), sub: b.resolution_mode.slice(0, 24), color: "var(--warn)", info: `DEX Native: ${{b.qualified_method}}${{b.jni_signature}} via ${{b.resolution_mode}}` }});
        nodes.push({{ id: `n_${{i}}`, x: 512, y, w: 205, h: 46, title: `${{b.so_name}}`, sub: b.fn_offset, color: "var(--ok)", info: `Native ELF: ${{b.so_path}} @ ${{b.fn_offset}} (VA ${{b.fn_va}})` }});
        nodes.push({{ id: `u_${{i}}`, x: 758, y, w: 205, h: 46, title: upTxt.slice(0, 24), sub: b.risk_tag.slice(0, 24), color: b.risk === "HIGH" ? "var(--err)" : "var(--info)", info: `Upcalls: ${{(b.upcalls || []).map(u => u.jni_api_name).join(" -> ") || "None"}} | Syscalls: ${{(b.inline_syscalls || []).map(s => s.syscall_name).join(", ") || "None"}}` }});
        edges.push([223, y + 23, 265, y + 23], [470, y + 23, 512, y + 23], [717, y + 23, 758, y + 23]);
      }});

      svg.innerHTML = `
        <defs>
          <marker id="arr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--muted)" />
          </marker>
        </defs>
        ${{edges.map(([x1,y1,x2,y2]) => `<line x1="${{x1}}" y1="${{y1}}" x2="${{x2}}" y2="${{y2}}" stroke="var(--muted)" stroke-width="1.4" marker-end="url(#arr)" />`).join("")}}
        ${{nodes.map(n => `
          <g class="gnode" data-nid="${{n.id}}" style="cursor:pointer;">
            <rect x="${{n.x}}" y="${{n.y}}" width="${{n.w}}" height="${{n.h}}" rx="8" fill="var(--surface)" stroke="${{n.color}}" stroke-width="1.6" />
            <text x="${{n.x + 10}}" y="${{n.y + 19}}" fill="var(--fg)" font-size="12" font-weight="600" class="mono">${{esc(n.title)}}</text>
            <text x="${{n.x + 10}}" y="${{n.y + 36}}" fill="var(--muted)" font-size="11" class="mono">${{esc(n.sub)}}</text>
          </g>
        `).join("")}}
      `;
      svg.querySelectorAll(".gnode").forEach(g => {{
        g.addEventListener("click", () => {{
          const node = nodes.find(n => n.id === g.dataset.nid);
          document.getElementById("graphInspector").innerHTML = `<strong>${{esc(node.title)}}</strong> &mdash; ${{esc(node.info)}}`;
        }});
      }});
    }}

    function renderOllvm() {{
      const branches = DATA.ollvm_branches || [];
      const patched = document.getElementById("patchedToggle").checked;
      const ollvmEl = document.getElementById("ollvmList");
      if (!branches.length) {{
        ollvmEl.innerHTML = '<div class="empty-state">No OLLVM CSEL / BR Xn indirect branches detected in scanned ARM64 dispatchers.</div>';
      }} else {{
        ollvmEl.innerHTML = branches.map(br => `
          <div style="border:1px solid var(--border);border-radius:9px;padding:10px;background:var(--surface-2);">
            <div class="row-between" style="margin-bottom:6px;flex-wrap:wrap;">
              <span class="mono" style="font-weight:700;font-size:12px;">${{esc(br.so_name || "")}} @ ${{esc(br.site_va)}}</span>
              <span class="badge ${{patched ? 'b-ok' : 'b-warn'}}">${{esc(br.pattern_type)}}</span>
            </div>
            <pre class="code mono" style="border-radius:8px;border:1px solid var(--border);">${{esc(patched ? (br.patch_preview_asm || []).join("\\n") : (br.mnemonic + "  ; targets: " + (br.target_vas || []).join(", ")))}}</pre>
            <div style="font-size:11px;color:var(--muted);margin-top:6px;">
              State: <code class="mono">${{esc(br.state_register || "N/A")}} == ${{esc(br.compared_state_id || "N/A")}}</code> &bull;
              Targets: <code class="mono">${{esc((br.target_vas || []).join(", "))}}</code>
            </div>
          </div>
        `).join("");
      }}

      const strs = (DATA.strings || []).filter(s => ui.strTag === "all" || s.tag === ui.strTag);
      const wrap = document.getElementById("stringsWrap");
      if (!strs.length) {{
        wrap.innerHTML = '<div class="empty-state">No strings extracted matching current filter.</div>';
      }} else {{
        wrap.innerHTML = `
          <table>
            <thead><tr><th>Value</th><th>Method</th><th>Offset</th><th>Tag</th></tr></thead>
            <tbody>
              ${{strs.map(s => `
                <tr>
                  <td class="mono" style="word-break:break-all;">${{esc(s.value)}}</td>
                  <td style="color:var(--muted);white-space:nowrap;">${{esc(s.encoding_type)}}</td>
                  <td class="mono" style="white-space:nowrap;">${{esc(s.offset)}}</td>
                  <td><span class="badge ${{s.tag === 'IOC' ? 'b-err' : (s.tag === 'JNI' ? 'b-info' : 'b-ok')}}">${{esc(s.tag)}}</span></td>
                </tr>
              `).join("")}}
            </tbody>
          </table>
        `;
      }}
    }}

    function renderExport() {{
      const ex = (DATA && DATA.exports) || {{}};
      let content = "";
      if (ui.exportKey === "ida_header") content = ex.ida_header || "";
      else if (ui.exportKey === "ghidra_manifest") content = JSON.stringify(ex.ghidra_manifest || {{}}, null, 2);
      else if (ui.exportKey === "yara_rule") content = ex.yara_rule || "";
      else content = JSON.stringify({{ target: DATA.target_name, arch: DATA.arch, bindings: (DATA.bindings || []).map(b => ({{ method: b.qualified_method, offset: b.fn_offset, upcalls: (b.upcalls || []).map(u => u.jni_api_name) }})), untrusted_binary_strings: true }}, null, 2);
      document.getElementById("exportPre").textContent = content;
      document.querySelectorAll("#exportBtns button[data-exp]").forEach(btn => {{
        btn.classList.toggle("primary", btn.dataset.exp === ui.exportKey);
      }});
    }}

    // Tabs
    document.querySelectorAll(".tab").forEach(btn => {{
      btn.addEventListener("click", () => {{
        ui.activeTab = btn.dataset.tab;
        document.querySelectorAll(".tab").forEach(b => b.classList.toggle("active", b === btn));
        ["bridge", "graph", "ollvm", "export"].forEach(t => {{
          document.getElementById("tab-" + t).classList.toggle("hidden", t !== ui.activeTab);
        }});
      }});
    }});

    document.getElementById("themeBtn").addEventListener("click", () => {{
      const html = document.documentElement;
      const next = html.getAttribute("data-theme") === "dark" ? "light" : "dark";
      html.setAttribute("data-theme", next);
      document.getElementById("themeBtn").textContent = next === "dark" ? "Light Theme" : "Dark Theme";
    }});

    document.getElementById("searchInput").addEventListener("input", e => {{ ui.search = e.target.value; renderBridge(); }});
    document.getElementById("modeFilter").addEventListener("change", e => {{ ui.modeFilter = e.target.value; renderBridge(); }});
    document.getElementById("patchedToggle").addEventListener("change", renderOllvm);
    document.getElementById("strTagFilter").addEventListener("change", e => {{ ui.strTag = e.target.value; renderOllvm(); }});

    document.querySelectorAll("#exportBtns button[data-exp]").forEach(btn => {{
      btn.addEventListener("click", () => {{ ui.exportKey = btn.dataset.exp; renderExport(); }});
    }});
    document.getElementById("copyExportBtn").addEventListener("click", async () => {{
      try {{
        await navigator.clipboard.writeText(document.getElementById("exportPre").textContent);
        const btn = document.getElementById("copyExportBtn");
        btn.textContent = "Copied!";
        setTimeout(() => {{ btn.textContent = "Copy"; }}, 1200);
      }} catch (_) {{}}
    }});

    if (INTERACTIVE_API) {{
      document.getElementById("uploadBar").classList.remove("hidden");
      document.getElementById("downloadHtmlBtn").classList.remove("hidden");
      document.getElementById("downloadHtmlBtn").addEventListener("click", () => {{
        window.location.href = "/api/export/html";
      }});
      document.getElementById("downloadPatchedSoBtn").addEventListener("click", () => {{
        const libs = (DATA && DATA.elf_libraries) || [];
        const soName = libs.length ? libs[0].name : "";
        window.location.href = "/api/export/patched-so?so=" + encodeURIComponent(soName);
      }});
      document.getElementById("scanUploadBtn").addEventListener("click", async () => {{
        const apkInput = document.getElementById("apkFileInput");
        const traceInput = document.getElementById("traceFileInput");
        const status = document.getElementById("uploadStatus");
        if (!apkInput.files || !apkInput.files.length) {{
          status.textContent = "Select an .apk/.so first";
          return;
        }}
        status.textContent = "Analyzing...";
        const fd = new FormData();
        fd.append("file", apkInput.files[0]);
        fd.append("arch", document.getElementById("archSelect").value);
        if (traceInput.files && traceInput.files.length) {{
          fd.append("trace", traceInput.files[0]);
        }}
        try {{
          const resp = await fetch("/api/upload", {{ method: "POST", body: fd }});
          const json = await resp.json();
          if (!resp.ok) throw new Error(json.error || "Scan failed");
          DATA = json;
          ui.selectedIdx = 0;
          ui.highlightedApi = null;
          renderAll();
          status.textContent = "Done (" + (DATA.bindings || []).length + " bindings)";
        }} catch (err) {{
          status.textContent = "Error: " + err.message;
        }}
      }});
    }}

    // Optional URL query deep-links (?tab=bridge|graph|ollvm|export&method=...&c=before|after&upcall=0&exp=yara_rule&theme=light)
    (function applyUrlParams() {{
      const qs = new URLSearchParams(window.location.search);
      const theme = qs.get("theme");
      if (theme === "light" || theme === "dark") {{
        document.documentElement.setAttribute("data-theme", theme);
        document.getElementById("themeBtn").textContent = theme === "dark" ? "Light Theme" : "Dark Theme";
      }}
      const methodQ = qs.get("method");
      if (methodQ && DATA && Array.isArray(DATA.bindings)) {{
        const foundIdx = DATA.bindings.findIndex(b =>
          b.qualified_method === methodQ || b.method_name === methodQ || (b.qualified_method || "").includes(methodQ)
        );
        if (foundIdx >= 0) ui.selectedIdx = foundIdx;
      }}
      if (qs.get("c") === "before") ui.showAfterC = false;
      const upIdx = qs.get("upcall");
      if (upIdx !== null && DATA && DATA.bindings && DATA.bindings[ui.selectedIdx]) {{
        const uList = DATA.bindings[ui.selectedIdx].upcalls || [];
        const n = Number(upIdx);
        if (!Number.isNaN(n) && uList[n]) {{
          ui.highlightedApi = {{
            i: n,
            api: uList[n].jni_api_name,
            slot: uList[n].vtable_offset.replace(/^0x0*/, "0x")
          }};
        }}
      }}
      const expQ = qs.get("exp");
      if (expQ && ["ida_header", "ghidra_manifest", "yara_rule", "mcp_bundle"].includes(expQ)) {{
        ui.exportKey = expQ;
      }}
      const tabQ = qs.get("tab");
      if (tabQ && ["bridge", "graph", "ollvm", "export"].includes(tabQ)) {{
        ui.activeTab = tabQ;
        document.querySelectorAll(".tab").forEach(b => b.classList.toggle("active", b.dataset.tab === tabQ));
        ["bridge", "graph", "ollvm", "export"].forEach(t => {{
          document.getElementById("tab-" + t).classList.toggle("hidden", t !== tabQ);
        }});
      }}
    }})();

    renderAll();
  </script>
</body>
</html>
"""


def generate_html_report(
    apk_or_so_path: str | Path,
    output_html_path: str | Path,
    arch: str = "arm64-v8a",
    dynamic_trace_path: str | Path | None = None,
    use_jadx: bool = True,
) -> dict[str, Any]:
    """Analyzes an APK/`.so` and writes a standalone interactive JNISleuth Studio HTML report."""
    payload = build_full_studio_payload(
        apk_or_so_path=apk_or_so_path,
        arch=arch,
        dynamic_trace_path=dynamic_trace_path,
        use_jadx=use_jadx,
    )
    html = render_studio_html(payload, interactive_api=False)
    out_p = Path(output_html_path)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(html, encoding="utf-8")
    return {
        "status": "generated",
        "output_html_path": str(out_p),
        "bytes_written": len(html.encode("utf-8")),
        "target_name": payload["target_name"],
        "bindings_count": len(payload["bindings"]),
        "ollvm_branch_count": payload["stats"]["ollvm_branch_count"],
        "string_count": payload["stats"]["string_count"],
    }

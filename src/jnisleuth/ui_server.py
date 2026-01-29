"""Zero-dependency local HTTP workbench server (`jnisleuth ui`) for JNISleuth Studio."""

from __future__ import annotations

from email.parser import BytesParser
from email.policy import default as email_default_policy
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import tempfile
import threading
from typing import Any
from urllib.parse import parse_qs, urlparse
import webbrowser
import zipfile

from .elf_scanner import ElfBinary
from .emulator import is_unicorn_available
from .ida_bridge import detect_ida9_environment
from .ollvm_resolver import patch_ollvm_indirect_branches
from .report_html import build_full_studio_payload, render_studio_html

_MAX_UPLOAD_BYTES = 150 * 1024 * 1024  # 150 MB safety cap


def _parse_multipart_form(content_type: str, body: bytes) -> dict[str, tuple[str | None, bytes]]:
    """Parses multipart/form-data without relying on Python's removed `cgi` module."""
    raw_msg = (
        f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("latin-1")
        + body
    )
    msg = BytesParser(policy=email_default_policy).parsebytes(raw_msg)
    fields: dict[str, tuple[str | None, bytes]] = {}
    if not msg.is_multipart():
        return fields
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        filename = part.get_filename()
        payload = part.get_payload(decode=True) or b""
        if name:
            fields[str(name)] = (filename, payload)
    return fields


class StudioState:
    """Thread-safe holder for the active APK/ELF analysis loaded in JNISleuth Studio."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._tmpdir = tempfile.TemporaryDirectory(prefix="jnisleuth_ui_")
        self.payload: dict[str, Any] | None = None
        self.target_path: Path | None = None
        self.arch: str = "arm64-v8a"

    def load_target(
        self,
        target_path: str | Path,
        arch: str = "arm64-v8a",
        trace_path: str | Path | None = None,
    ) -> dict[str, Any]:
        payload = build_full_studio_payload(
            apk_or_so_path=target_path,
            arch=arch,
            dynamic_trace_path=trace_path,
        )
        with self._lock:
            self.payload = payload
            self.target_path = Path(target_path)
            self.arch = arch
        return payload

    def save_uploaded_file(self, filename: str, data: bytes) -> Path:
        safe_name = Path(filename or "upload.apk").name
        out = Path(self._tmpdir.name) / safe_name
        out.write_bytes(data)
        return out

    def load_elf_for_patching(self, so_name: str = "") -> ElfBinary | None:
        with self._lock:
            target = self.target_path
            arch = self.arch
        if target is None or not target.exists():
            return None
        raw_head = target.read_bytes()[:4]
        if raw_head == b"\x7fELF":
            return ElfBinary.from_file(target)
        if zipfile.is_zipfile(target):
            with zipfile.ZipFile(target, "r") as zf:
                for member in sorted(zf.namelist()):
                    if member.startswith(f"lib/{arch}/") and member.endswith(".so"):
                        if not so_name or Path(member).name == so_name:
                            return ElfBinary(zf.read(member), name=Path(member).name, path=member)
        return None

    def close(self) -> None:
        self._tmpdir.cleanup()


def detect_environment_capabilities() -> dict[str, Any]:
    """Reports locally available RE toolchains for the Studio health endpoint."""
    ghidra_dir = os.environ.get("GHIDRA_INSTALL_DIR", "")
    ghidra_headless = (
        str(Path(ghidra_dir) / "support" / "analyzeHeadless")
        if ghidra_dir and (Path(ghidra_dir) / "support" / "analyzeHeadless").exists()
        else None
    )
    return {
        "version": "0.4.0",
        "emulation_engine": "unicorn" if is_unicorn_available() else "pure-arm64",
        "jadx": os.environ.get("JADX_BIN") or shutil.which("jadx"),
        "ghidra_headless": ghidra_headless,
        "ida": detect_ida9_environment(),
        "gcc": shutil.which("gcc"),
    }


def create_ui_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    initial_apk: str | Path | None = None,
    arch: str = "arm64-v8a",
    trace_path: str | Path | None = None,
) -> tuple[ThreadingHTTPServer, StudioState]:
    """Creates a configured JNISleuth Studio HTTP server and its backing state."""
    state = StudioState()
    if initial_apk:
        state.load_target(initial_apk, arch=arch, trace_path=trace_path)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Keep stdout/stderr clean during CLI & test runs
            return

        def _send_bytes(
            self,
            body: bytes,
            content_type: str,
            status: int = HTTPStatus.OK,
            filename: str | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, obj: Any, status: int = HTTPStatus.OK) -> None:
            self._send_bytes(
                json.dumps(obj, indent=2).encode("utf-8"),
                "application/json; charset=utf-8",
                status=status,
            )

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            route = parsed.path
            qs = parse_qs(parsed.query)

            if route in ("/", "/index.html"):
                html = render_studio_html(state.payload, interactive_api=True)
                self._send_bytes(html.encode("utf-8"), "text/html; charset=utf-8")
                return

            if route == "/api/health":
                self._send_json(detect_environment_capabilities())
                return

            if route == "/api/report":
                if state.payload is None:
                    self._send_json({"error": "No target loaded"}, status=HTTPStatus.NOT_FOUND)
                    return
                self._send_json(state.payload)
                return

            if route == "/api/export/html":
                if state.payload is None:
                    self._send_json({"error": "No target loaded"}, status=HTTPStatus.NOT_FOUND)
                    return
                html = render_studio_html(state.payload, interactive_api=False)
                fname = f"{Path(state.payload.get('target_name', 'report')).stem}_jnisleuth.html"
                self._send_bytes(
                    html.encode("utf-8"),
                    "text/html; charset=utf-8",
                    filename=fname,
                )
                return

            if route == "/api/export/ida-header":
                if state.payload is None:
                    self._send_json({"error": "No target loaded"}, status=HTTPStatus.NOT_FOUND)
                    return
                hdr = state.payload.get("exports", {}).get("ida_header", "")
                self._send_bytes(
                    hdr.encode("utf-8"),
                    "text/plain; charset=utf-8",
                    filename="jnisleuth_jni.h",
                )
                return

            if route == "/api/export/yara":
                if state.payload is None:
                    self._send_json({"error": "No target loaded"}, status=HTTPStatus.NOT_FOUND)
                    return
                rule = state.payload.get("exports", {}).get("yara_rule", "")
                self._send_bytes(
                    rule.encode("utf-8"),
                    "text/plain; charset=utf-8",
                    filename="jnisleuth_generated.yar",
                )
                return

            if route == "/api/export/patched-so":
                so_name = (qs.get("so") or [""])[0]
                elf = state.load_elf_for_patching(so_name)
                if elf is None:
                    self._send_json({"error": "No ELF available to patch"}, status=HTTPStatus.NOT_FOUND)
                    return
                patch_res = patch_ollvm_indirect_branches(elf, fn_offset=None)
                out_name = f"{Path(elf.name).stem}.deobf.so"
                self._send_bytes(
                    patch_res["patched_elf_bytes"],
                    "application/octet-stream",
                    filename=out_name,
                )
                return

            self._send_json({"error": f"Not found: {route}"}, status=HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            route = parsed.path
            try:
                content_length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json({"error": "Invalid Content-Length"}, status=HTTPStatus.BAD_REQUEST)
                return

            if content_length <= 0 or content_length > _MAX_UPLOAD_BYTES:
                self._send_json(
                    {"error": f"Payload size must be 1..{_MAX_UPLOAD_BYTES} bytes"},
                    status=HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                )
                return

            body = self.rfile.read(content_length)

            if route == "/api/scan":
                try:
                    req = json.loads(body.decode("utf-8"))
                    apk_path = req.get("apk_path", "")
                    req_arch = req.get("arch", "arm64-v8a")
                    req_trace = req.get("trace_path") or None
                    payload = state.load_target(apk_path, arch=req_arch, trace_path=req_trace)
                    self._send_json(payload)
                except Exception as exc:  # pylint: disable=broad-except
                    self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                return

            if route == "/api/upload":
                ctype = self.headers.get("Content-Type", "")
                if "multipart/form-data" not in ctype:
                    self._send_json(
                        {"error": "Expected multipart/form-data"},
                        status=HTTPStatus.BAD_REQUEST,
                    )
                    return
                try:
                    fields = _parse_multipart_form(ctype, body)
                    if "file" not in fields:
                        self._send_json({"error": "Missing 'file' field"}, status=HTTPStatus.BAD_REQUEST)
                        return
                    apk_fname, apk_bytes = fields["file"]
                    saved_target = state.save_uploaded_file(apk_fname or "sample.apk", apk_bytes)
                    req_arch = (
                        fields["arch"][1].decode("utf-8", errors="ignore").strip()
                        if "arch" in fields
                        else "arm64-v8a"
                    ) or "arm64-v8a"
                    saved_trace: Path | None = None
                    if "trace" in fields and fields["trace"][1]:
                        t_fname, t_bytes = fields["trace"]
                        saved_trace = state.save_uploaded_file(t_fname or "trace.json", t_bytes)
                    payload = state.load_target(saved_target, arch=req_arch, trace_path=saved_trace)
                    self._send_json(payload)
                except Exception as exc:  # pylint: disable=broad-except
                    self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                return

            self._send_json({"error": f"Not found: {route}"}, status=HTTPStatus.NOT_FOUND)

    server = ThreadingHTTPServer((host, port), Handler)
    return server, state


def run_ui_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    initial_apk: str | Path | None = None,
    arch: str = "arm64-v8a",
    trace_path: str | Path | None = None,
    open_browser: bool = False,
) -> int:
    """Starts the local JNISleuth Studio HTTP server and blocks until Ctrl+C."""
    server, state = create_ui_server(
        host=host,
        port=port,
        initial_apk=initial_apk,
        arch=arch,
        trace_path=trace_path,
    )
    bound_host, bound_port = server.server_address
    url = f"http://{bound_host}:{bound_port}"
    print(f"[*] JNISleuth Studio running at {url}")
    if initial_apk:
        print(f"[*] Preloaded target: {initial_apk}")
    print("[*] Press Ctrl+C to stop.")
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down JNISleuth Studio.")
    finally:
        server.server_close()
        state.close()
    return 0

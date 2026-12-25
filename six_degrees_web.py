"""
six_degrees_web.py — Zero-Dependency Local Web Workbench for SixDegrees
=====================================================================
Pure Python stdlib HTTP server (`ThreadingHTTPServer` + `BaseHTTPRequestHandler`)
powering `visualizer/index.html` with workspace discovery, cached DumpIndex
triage, warm headless IDA / Ghidra sessions, and compact AI prompt packets.

Usage:
  python six_degrees_web.py [--workspace DIR] [--host 127.0.0.1] [--port 8765] [--open]
"""

from __future__ import annotations

import argparse
import contextlib
import importlib
import json
import os
import re
import sys
import threading
import urllib.parse
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

_REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import six_degrees_core as core  # noqa: E402
import six_degrees_dump as sdd  # noqa: E402
import sixdeg  # noqa: E402


_SKIP_DIRS = frozenset({
    ".git",
    ".worktrees",
    "node_modules",
    "__pycache__",
    "dist",
    ".venv",
    "venv",
})
_BINARY_EXTS = frozenset({".i64", ".idb", ".dll", ".exe", ".so", ".dylib"})
_STATIC_ROOT = os.path.join(_REPO_ROOT, "visualizer")
_INDEX_HTML_PATH = os.path.join(_STATIC_ROOT, "index.html")
_MAX_WORKSPACE_DEPTH = 4
_MAX_WORKSPACE_FILES = 400
_MAX_JSON_SCAN_BYTES = 8 * 1024 * 1024
_MAX_REQUEST_BODY_BYTES = 16 * 1024 * 1024


class PathAccessError(PermissionError):
    """Raised when a requested path escapes the allowed root directory."""


def _safe_resolve_path(
    base_dir: str,
    user_path: str,
    *,
    must_exist: bool = False,
    allow_dir: bool = False,
) -> str:
    """
    Resolve `user_path` strictly inside `base_dir`, blocking `..` traversal,
    null bytes, absolute paths outside `base_dir`, and symlink escapes.
    """
    if not isinstance(user_path, str) or not user_path.strip():
        raise ValueError("Path must be a non-empty string")
    if "\x00" in user_path:
        raise PathAccessError("Invalid null byte in path")

    real_base = os.path.realpath(base_dir)
    raw = user_path.strip()
    if os.path.isabs(raw):
        candidate = raw
    else:
        candidate = os.path.join(real_base, raw)

    real_target = os.path.realpath(candidate)
    try:
        common = os.path.commonpath([real_base, real_target])
    except ValueError as exc:
        raise PathAccessError(f"Path escapes allowed directory: {user_path}") from exc

    if common != real_base:
        raise PathAccessError(f"Path escapes allowed directory: {user_path}")

    if must_exist:
        if not os.path.exists(real_target):
            raise FileNotFoundError(f"File not found: {user_path}")
        if not allow_dir and os.path.isdir(real_target):
            raise ValueError(f"Expected a file, got directory: {user_path}")

    return real_target


def _resolve_input_file(workspace_dir: str, raw_path: str, *, must_exist: bool = True) -> str:
    """
    Resolve a user-supplied input file path (dump, binary, overlay, domain_pack).
    Relative paths are strictly confined to `workspace_dir`; explicit absolute
    paths are normalized and optionally existence-checked.
    """
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("File path must be a non-empty string")
    if "\x00" in raw_path:
        raise PathAccessError("Invalid null byte in path")

    cleaned = raw_path.strip()
    if os.path.isabs(cleaned):
        real_path = os.path.realpath(cleaned)
        if must_exist and not os.path.isfile(real_path):
            raise FileNotFoundError(f"File not found: {raw_path}")
        return real_path

    return _safe_resolve_path(workspace_dir, cleaned, must_exist=must_exist)


def _to_relpath(base_dir: str, target_path: str) -> str:
    rel = os.path.relpath(os.path.realpath(target_path), os.path.realpath(base_dir))
    return rel.replace("\\", "/")


def _normalize_packet(pkt: Dict[str, Any], schema: str, data: Dict[str, Any]) -> Dict[str, Any]:
    prompt = str(pkt.get("prompt", ""))
    est_tokens = int(pkt.get("estimated_tokens") or max(1, len(prompt) // 4))
    if "needs_ai" in pkt:
        needs_ai = bool(pkt["needs_ai"])
    elif schema.startswith("six-degrees-ida-map"):
        summary = data.get("summary") if isinstance(data.get("summary"), dict) else {}
        needs_ai = int(summary.get("needs_ai_count", 1)) > 0
    elif schema == "six-degrees-ida/v1":
        ls = (data.get("summary") or {}).get("local_suggestion") or {}
        needs_ai = bool(ls.get("needs_ai", True))
    else:
        needs_ai = True

    out = dict(pkt)
    out["prompt"] = prompt
    out["estimated_tokens"] = est_tokens
    out["needs_ai"] = needs_ai
    return out


def _build_packet_for_data(data: Dict[str, Any], max_chars: int = 2400) -> Dict[str, Any]:
    schema = str(data.get("schema", "")) if isinstance(data, dict) else ""
    if schema == "six-degrees-ida/v1":
        pkt = core.build_ai_prompt_pack(data)
        prompt = str(pkt.get("prompt", ""))
        if max_chars > 0 and len(prompt) > max_chars:
            cutoff = max(60, max_chars - 18)
            prompt = prompt[:cutoff].rstrip() + "\n... [truncated]"
            pkt = dict(pkt)
            pkt["prompt"] = prompt
            pkt["estimated_tokens"] = max(1, len(prompt) // 4)
        return _normalize_packet(pkt, schema, data)

    if schema.startswith("six-degrees-"):
        pkt = sdd.build_dump_packet(data, max_chars=max_chars)
        return _normalize_packet(pkt, schema, data)

    raise ValueError(f"Unsupported or missing SixDegrees bundle schema: {schema!r}")


def _summarize_bundle_preview(schema: str, data: Dict[str, Any]) -> str:
    if schema == "six-degrees-ida/v1":
        summary = data.get("summary") or {}
        nodes = data.get("nodes") or []
        conf = str(summary.get("confidence", "unknown")).upper()
        n_cnt = summary.get("node_count", len(nodes))
        roles = summary.get("top_roles") or []
        top_dom = roles[0].get("domain") if roles else ""
        return f"{n_cnt} nodes · {conf}" + (f" · {top_dom}" if top_dom else "")

    if schema.startswith("six-degrees-ida-map"):
        summary = data.get("summary") or {}
        mapped = summary.get("mapped_functions_total", 0)
        doms = len(data.get("top_by_domain") or {})
        return f"{mapped} mapped · {doms} domains"

    if schema.startswith("six-degrees-hunt"):
        anc = data.get("anchors_found", 0)
        reached = data.get("total_functions_reached", 0)
        kws = ", ".join((data.get("keywords") or [])[:3])
        return f"{anc} anchors · {reached} reached" + (f" ({kws})" if kws else "")

    if schema.startswith("six-degrees-dump-hunt"):
        summary = data.get("summary") or {}
        matches = summary.get("total_matches", len(data.get("matches") or []))
        kws = ", ".join((data.get("keywords") or [])[:3])
        return f"{matches} matches" + (f" ({kws})" if kws else "")

    if schema.startswith("six-degrees-dump-context"):
        tgt = data.get("target") or {}
        tname = tgt.get("full_name") or tgt.get("name") or "?"
        tva = tgt.get("va") or "no VA"
        return f"{tname} ({tva})"

    return schema


def scan_workspace(workspace_dir: str) -> Dict[str, Any]:
    """
    Scan `workspace_dir` (depth <= 4, max 400 files, skipping noisy dirs)
    and categorize bundles, dumps, binaries, and domain packs.
    """
    real_ws = os.path.realpath(workspace_dir)
    bundles: List[Dict[str, Any]] = []
    dumps: List[Dict[str, Any]] = []
    binaries: List[Dict[str, Any]] = []
    domain_packs: List[Dict[str, Any]] = []
    scanned_files = 0

    for root_dir, dirnames, filenames in os.walk(real_ws):
        rel_dir = os.path.relpath(root_dir, real_ws)
        depth = 0 if rel_dir == "." else len(rel_dir.split(os.sep))
        dirnames[:] = [
            d for d in sorted(dirnames)
            if d not in _SKIP_DIRS and not os.path.islink(os.path.join(root_dir, d))
        ]
        if depth >= _MAX_WORKSPACE_DEPTH:
            dirnames[:] = []

        for fname in sorted(filenames):
            if scanned_files >= _MAX_WORKSPACE_FILES:
                break
            fpath = os.path.join(root_dir, fname)
            if os.path.islink(fpath):
                try:
                    _safe_resolve_path(real_ws, fpath, must_exist=True)
                except (PathAccessError, OSError):
                    continue
            scanned_files += 1

            try:
                st = os.stat(fpath)
            except OSError:
                continue

            relpath = _to_relpath(real_ws, fpath)
            low_name = fname.lower()
            ext = os.path.splitext(low_name)[1]

            if ext in _BINARY_EXTS:
                binaries.append({
                    "relpath": relpath,
                    "name": fname,
                    "size": st.st_size,
                    "mtime": st.st_mtime,
                })
                continue

            if ext == ".cs":
                dumps.append({
                    "relpath": relpath,
                    "name": fname,
                    "size": st.st_size,
                    "mtime": st.st_mtime,
                })
                continue

            if ext == ".json":
                is_dump_name = low_name in ("il2cpp.json", "script.json") or low_name.startswith("dump")
                is_domain_name = "domain" in low_name
                parsed: Optional[Dict[str, Any]] = None
                if st.st_size <= _MAX_JSON_SCAN_BYTES:
                    try:
                        with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
                            obj = json.load(fh)
                        if isinstance(obj, dict):
                            parsed = obj
                    except Exception:
                        parsed = None

                schema = str(parsed.get("schema", "")) if parsed else ""
                if schema.startswith("six-degrees-"):
                    tgt = parsed.get("target") if isinstance(parsed.get("target"), dict) else {}
                    src = parsed.get("binary") or parsed.get("source") or ""
                    root_val = parsed.get("root") or tgt.get("va") or tgt.get("full_name") or ""
                    bundles.append({
                        "relpath": relpath,
                        "name": fname,
                        "schema": schema,
                        "binary": src,
                        "source": src,
                        "root": root_val,
                        "summary_preview": _summarize_bundle_preview(schema, parsed),
                        "mtime": st.st_mtime,
                    })
                    continue

                has_domain_keys = bool(parsed and ("domains" in parsed or "domain_patterns" in parsed))
                if is_domain_name or has_domain_keys:
                    domain_packs.append({
                        "relpath": relpath,
                        "name": fname,
                        "size": st.st_size,
                        "mtime": st.st_mtime,
                    })
                if is_dump_name:
                    dumps.append({
                        "relpath": relpath,
                        "name": fname,
                        "size": st.st_size,
                        "mtime": st.st_mtime,
                    })

        if scanned_files >= _MAX_WORKSPACE_FILES:
            break

    bundles.sort(key=lambda x: (-x["mtime"], x["relpath"]))
    dumps.sort(key=lambda x: x["relpath"])
    binaries.sort(key=lambda x: x["relpath"])
    domain_packs.sort(key=lambda x: x["relpath"])

    return {
        "workspace": real_ws,
        "scanned_files": scanned_files,
        "truncated": scanned_files >= _MAX_WORKSPACE_FILES,
        "bundles": bundles,
        "dumps": dumps,
        "binaries": binaries,
        "domain_packs": domain_packs,
    }


def _call_backend_method(mod: Any, names: Tuple[str, ...], *args: Any, **kwargs: Any) -> Any:
    for name in names:
        fn = getattr(mod, name, None)
        if callable(fn):
            return fn(*args, **kwargs)
    raise RuntimeError(f"Active backend module does not implement any of: {', '.join(names)}")


class WorkbenchSessionManager:
    """
    Thread-safe cache for `DumpIndex` instances and lifecycle manager for a warm
    headless disassembler session (IDA Pro via `sixdeg.open_ida_headless` or
    Ghidra via `six_degrees_ghidra.open_ghidra_headless`).
    """

    def __init__(self, workspace_dir: str) -> None:
        self.workspace_dir = os.path.realpath(workspace_dir)
        self._lock = threading.Lock()
        self._dump_cache: Dict[Tuple[str, float], sdd.DumpIndex] = {}

        self._session_stack: Optional[contextlib.ExitStack] = None
        self._active_backend: Optional[str] = None
        self._active_binary: Optional[str] = None
        self._active_module: Any = None
        self._active_overlay: Optional[str] = None
        self._active_domain_pack: Optional[str] = None
        self._active_abi: Optional[str] = None
        self._active_runtime_trace: Optional[str] = None
        self._active_coverage_pair: Optional[Tuple[str, str]] = None
        self._active_watch_hits: Optional[str] = None

    def get_dump_index(self, path: str) -> sdd.DumpIndex:
        abs_path = os.path.abspath(path)
        mtime = os.path.getmtime(abs_path)
        key = (abs_path, mtime)
        with self._lock:
            cached = self._dump_cache.get(key)
            if cached is not None:
                return cached
            idx = sdd.load_dump(abs_path)
            # Evict stale mtime entries for the same file path
            stale_keys = [k for k in self._dump_cache if k[0] == abs_path and k[1] != mtime]
            for sk in stale_keys:
                del self._dump_cache[sk]
            self._dump_cache[key] = idx
            return idx

    def status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "active": self._active_module is not None,
                "backend": self._active_backend,
                "binary": self._active_binary,
                "overlay": self._active_overlay,
                "domain_pack": self._active_domain_pack,
                "abi": self._active_abi,
            }

    def _close_disassembler_locked(self) -> bool:
        was_active = self._session_stack is not None or self._active_module is not None
        if self._active_module is not None:
            core.clear_runtime_overlay()
            core.clear_coverage_diff()
            core.clear_watch_hits()
            if isinstance(self._active_module, core.BinaryBackend):
                core.clear_symbol_overlay()
                core.reset_domain_packs()
                core.reset_abi_profiles()
            else:
                sixdeg._cleanup_ida_session_options(self._active_module)
        if self._session_stack is not None:
            try:
                self._session_stack.close()
            finally:
                self._session_stack = None
                self._active_backend = None
                self._active_binary = None
                self._active_module = None
                self._active_overlay = None
                self._active_domain_pack = None
                self._active_abi = None
                self._active_runtime_trace = None
                self._active_coverage_pair = None
                self._active_watch_hits = None
        return was_active

    def _open_backend_session_locked(self, backend: str, abs_binary: str) -> Any:
        if (
            self._active_module is not None
            and self._active_backend == backend
            and self._active_binary == abs_binary
        ):
            return self._active_module

        self._close_disassembler_locked()

        stack = contextlib.ExitStack()
        try:
            if backend == "ida":
                ctx = sixdeg.open_ida_headless(abs_binary)
                res = stack.enter_context(ctx)
                sd_mod = res[0] if isinstance(res, tuple) else res
            elif backend == "ghidra":
                try:
                    ghidra_mod = importlib.import_module("six_degrees_ghidra")
                except ImportError as exc:
                    raise RuntimeError(
                        "Ghidra backend unavailable: `six_degrees_ghidra` (or `pyghidra`) is not installed."
                    ) from exc
                opener = getattr(ghidra_mod, "open_ghidra_headless", None)
                if not callable(opener):
                    raise RuntimeError(
                        "Ghidra backend unavailable: `six_degrees_ghidra.open_ghidra_headless` not found."
                    )
                ctx = opener(abs_binary)
                res = stack.enter_context(ctx)
                sd_mod = res[0] if isinstance(res, tuple) else res
            else:
                raise ValueError(f"Unsupported disassembler backend: {backend!r}")
        except Exception:
            stack.close()
            raise

        self._session_stack = stack
        self._active_backend = backend
        self._active_binary = abs_binary
        self._active_module = sd_mod
        self._active_overlay = None
        self._active_domain_pack = None
        self._active_abi = None
        return sd_mod

    def _apply_options_locked(
        self,
        sd_mod: Any,
        overlay: Optional[str] = None,
        domain_pack: Optional[str] = None,
        abi: Optional[str] = None,
        runtime_trace: Optional[str] = None,
        coverage_baseline: Optional[str] = None,
        coverage_action: Optional[str] = None,
        watch_hits: Optional[str] = None,
    ) -> None:
        resolved_overlay = (
            _resolve_input_file(self.workspace_dir, overlay, must_exist=True)
            if overlay
            else None
        )
        resolved_pack = (
            _resolve_input_file(self.workspace_dir, domain_pack, must_exist=True)
            if domain_pack
            else None
        )
        resolved_rt = (
            _resolve_input_file(self.workspace_dir, runtime_trace, must_exist=True)
            if runtime_trace
            else None
        )
        resolved_cov: Optional[Tuple[str, str]] = None
        if coverage_baseline and coverage_action:
            resolved_cov = (
                _resolve_input_file(self.workspace_dir, coverage_baseline, must_exist=True),
                _resolve_input_file(self.workspace_dir, coverage_action, must_exist=True),
            )
        resolved_watch = (
            _resolve_input_file(self.workspace_dir, watch_hits, must_exist=True)
            if watch_hits
            else None
        )
        norm_abi = str(abi).strip() if abi else None
        is_proto_backend = isinstance(sd_mod, core.BinaryBackend)
        img_base = (
            int(sd_mod.image_base())
            if (is_proto_backend and hasattr(sd_mod, "image_base"))
            else (sixdeg._ida_imagebase() if self._active_backend == "ida" else 0)
        )

        if resolved_overlay != self._active_overlay:
            if self._active_overlay is not None:
                if is_proto_backend:
                    core.clear_symbol_overlay()
                else:
                    clr = getattr(sd_mod, "clear_symbol_overlay", None)
                    if callable(clr):
                        clr()
            if resolved_overlay is not None:
                if is_proto_backend:
                    img_base = int(sd_mod.image_base()) if hasattr(sd_mod, "image_base") else 0
                    core.load_symbol_overlay(resolved_overlay, image_base=img_base)
                else:
                    loader = getattr(sd_mod, "load_symbol_overlay", None)
                    if callable(loader):
                        img_base = sixdeg._ida_imagebase() if self._active_backend == "ida" else 0
                        loader(resolved_overlay, image_base=img_base)
            self._active_overlay = resolved_overlay

        if resolved_pack != self._active_domain_pack:
            if self._active_domain_pack is not None:
                if is_proto_backend:
                    core.reset_domain_packs()
                else:
                    rst = getattr(sd_mod, "reset_domain_packs", None)
                    if callable(rst):
                        rst()
            if resolved_pack is not None:
                if is_proto_backend:
                    core.load_domain_pack(resolved_pack)
                else:
                    loader = getattr(sd_mod, "load_domain_pack", None)
                    if callable(loader):
                        loader(resolved_pack)
            self._active_domain_pack = resolved_pack

        if norm_abi != self._active_abi:
            if norm_abi is None:
                if is_proto_backend:
                    core.reset_abi_profiles()
                else:
                    rst = getattr(sd_mod, "reset_abi_profiles", None)
                    if callable(rst):
                        rst()
            else:
                if is_proto_backend:
                    core.set_active_abi_profile(norm_abi)
                else:
                    setter = getattr(sd_mod, "set_active_abi_profile", None)
                    if callable(setter):
                        setter(norm_abi)
            self._active_abi = norm_abi

        if resolved_rt != self._active_runtime_trace:
            core.clear_runtime_overlay()
            if resolved_rt is not None:
                core.load_runtime_overlay(resolved_rt, image_base=img_base)
            self._active_runtime_trace = resolved_rt

        if resolved_cov != self._active_coverage_pair:
            core.clear_coverage_diff()
            if resolved_cov is not None:
                core.load_coverage_diff(resolved_cov[0], resolved_cov[1], image_base=img_base)
            self._active_coverage_pair = resolved_cov

        if resolved_watch != self._active_watch_hits:
            core.clear_watch_hits()
            if resolved_watch is not None:
                core.load_watch_hits(resolved_watch, image_base=img_base)
            self._active_watch_hits = resolved_watch

    def _resolve_root(self, sd_mod: Any, raw_root: str) -> int:
        if self._active_backend == "ida":
            return sixdeg._resolve_ida_root_ea(sd_mod, raw_root)
        if self._active_backend == "ghidra" and isinstance(sd_mod, core.BinaryBackend):
            ghidra_mod = importlib.import_module("six_degrees_ghidra")
            return int(ghidra_mod.resolve_ghidra_root_ea(sd_mod, raw_root))
        ea = core._parse_ea_any(raw_root)
        if ea is not None:
            return ea
        resolver = getattr(sd_mod, "resolve_root_ea", None)
        if callable(resolver):
            return int(resolver(raw_root))
        return sixdeg._resolve_ida_root_ea(sd_mod, raw_root)

    def run_context(
        self,
        *,
        backend: str,
        binary: str,
        root: str,
        overlay: Optional[str] = None,
        domain_pack: Optional[str] = None,
        abi: Optional[str] = None,
        max_hops: int = 2,
        max_nodes: int = 35,
        runtime_trace: Optional[str] = None,
        coverage_baseline: Optional[str] = None,
        coverage_action: Optional[str] = None,
        data_bridge_max_xrefs: int = 0,
        follow_callbacks: bool = False,
        follow_vtable_targets: bool = False,
        max_vtable_targets: int = 4,
    ) -> Dict[str, Any]:
        abs_binary = _resolve_input_file(self.workspace_dir, binary, must_exist=False)
        extra_kwargs: Dict[str, Any] = {}
        if int(data_bridge_max_xrefs or 0) > 0:
            extra_kwargs["data_bridge_max_xrefs"] = int(data_bridge_max_xrefs)
        if follow_callbacks:
            extra_kwargs["follow_callbacks"] = True
        if follow_vtable_targets:
            extra_kwargs["follow_vtable_targets"] = True
            extra_kwargs["max_vtable_targets"] = int(max_vtable_targets)

        with self._lock:
            sd_mod = self._open_backend_session_locked(backend, abs_binary)
            self._apply_options_locked(
                sd_mod,
                overlay=overlay,
                domain_pack=domain_pack,
                abi=abi,
                runtime_trace=runtime_trace,
                coverage_baseline=coverage_baseline,
                coverage_action=coverage_action,
            )
            ea = self._resolve_root(sd_mod, str(root))
            if isinstance(sd_mod, core.BinaryBackend):
                return core.extract_khop(
                    sd_mod,
                    ea,
                    max_hops=int(max_hops),
                    max_nodes=int(max_nodes),
                    **extra_kwargs,
                )
            return _call_backend_method(
                sd_mod,
                (f"extract_khop_from_{backend}", "extract_khop_from_ida", "extract_khop"),
                ea,
                max_hops=int(max_hops),
                max_nodes=int(max_nodes),
                **extra_kwargs,
            )

    def run_hunt(
        self,
        *,
        backend: str,
        binary: str,
        keywords: str | List[str],
        overlay: Optional[str] = None,
        domain_pack: Optional[str] = None,
        top: int = 15,
        group: Optional[str] = None,
        watch_hits: Optional[str] = None,
    ) -> Dict[str, Any]:
        abs_binary = _resolve_input_file(self.workspace_dir, binary, must_exist=False)
        with self._lock:
            sd_mod = self._open_backend_session_locked(backend, abs_binary)
            self._apply_options_locked(
                sd_mod,
                overlay=overlay,
                domain_pack=domain_pack,
                abi=None,
                watch_hits=watch_hits,
            )
            if isinstance(sd_mod, core.BinaryBackend):
                return core.hunt_keyword_neighborhood(
                    sd_mod,
                    keywords=keywords,
                    top_functions=int(top),
                    group_filter=group or None,
                )
            return _call_backend_method(
                sd_mod,
                (
                    f"hunt_keyword_neighborhood_from_{backend}",
                    "hunt_keyword_neighborhood_from_ida",
                    "hunt_keyword_neighborhood",
                ),
                keywords,
                top_functions=int(top),
                group_filter=group or None,
            )

    def run_map(
        self,
        *,
        backend: str,
        binary: str,
        overlay: Optional[str] = None,
        domain_pack: Optional[str] = None,
        max_hops: int = 2,
        top: int = 15,
        unnamed_only: bool = True,
    ) -> Dict[str, Any]:
        abs_binary = _resolve_input_file(self.workspace_dir, binary, must_exist=False)
        with self._lock:
            sd_mod = self._open_backend_session_locked(backend, abs_binary)
            self._apply_options_locked(sd_mod, overlay=overlay, domain_pack=domain_pack, abi=None)
            if isinstance(sd_mod, core.BinaryBackend):
                return core.propagate_landmarks(
                    sd_mod,
                    max_hops=int(max_hops),
                    top_per_domain=int(top),
                    unnamed_only=bool(unnamed_only),
                )
            return _call_backend_method(
                sd_mod,
                (
                    f"propagate_landmarks_from_{backend}",
                    "propagate_landmarks_from_ida",
                    "propagate_landmarks",
                ),
                max_hops=int(max_hops),
                top_per_domain=int(top),
                unnamed_only=bool(unnamed_only),
            )

    def close(self) -> bool:
        with self._lock:
            closed = self._close_disassembler_locked()
            self._dump_cache.clear()
            return closed


def _save_bundle_in_workspace(workspace_dir: str, prefix: str, label: str, data: Any) -> str:
    safe_label = re.sub(r"[^A-Za-z0-9_.-]+", "_", label).strip("_") or "bundle"
    filename = f"{prefix}_{safe_label[:48]}.json"
    out_path = _safe_resolve_path(workspace_dir, filename, must_exist=False)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    return _to_relpath(workspace_dir, out_path)


class SixDegreesRequestHandler(BaseHTTPRequestHandler):
    server_version = "SixDegreesWorkbench/1.0"

    @property
    def wb_server(self) -> "SixDegreesWebServer":
        return self.server  # type: ignore[return-value]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if self.wb_server.quiet:
            return
        super().log_message(format, *args)

    def _send_bytes(self, status: int, content_type: str, payload: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def _send_json(self, status: int, data: Any) -> None:
        body = json.dumps(data).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", body)

    def _send_error_json(self, status: int, message: str) -> None:
        self._send_json(status, {"error": message})

    def _read_json_body(self) -> Dict[str, Any]:
        raw_len = self.headers.get("Content-Length", "0").strip()
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header") from exc
        if length < 0 or length > _MAX_REQUEST_BODY_BYTES:
            raise ValueError("Request body size out of bounds")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise ValueError(f"Invalid JSON body: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError("JSON request body must be an object")
        return obj

    def _handle_exception(self, exc: Exception) -> None:
        if isinstance(exc, PathAccessError):
            self._send_error_json(HTTPStatus.FORBIDDEN, str(exc))
        elif isinstance(exc, FileNotFoundError):
            self._send_error_json(HTTPStatus.NOT_FOUND, str(exc))
        elif isinstance(exc, (ValueError, KeyError, TypeError)):
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
        else:
            self._send_error_json(HTTPStatus.INTERNAL_SERVER_ERROR, str(exc))

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        try:
            if path in ("/", "/index.html"):
                html_path = _safe_resolve_path(_STATIC_ROOT, "index.html", must_exist=True)
                with open(html_path, "rb") as fh:
                    self._send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", fh.read())
                return

            if path == "/api/status":
                self._send_json(HTTPStatus.OK, {
                    "ok": True,
                    "workspace": self.wb_server.workspace_dir,
                    "backends": sixdeg._collect_backends_status(),
                    "session": self.wb_server.session_manager.status(),
                    "abi_profiles": list(core.ABI_PROFILES.keys()),
                })
                return

            if path == "/api/workspace":
                self._send_json(HTTPStatus.OK, scan_workspace(self.wb_server.workspace_dir))
                return

            if path == "/api/bundle":
                rel_vals = qs.get("path") or []
                if not rel_vals or not rel_vals[0].strip():
                    raise ValueError("Missing required query parameter: path")
                rel = rel_vals[0].strip()
                resolved = _safe_resolve_path(self.wb_server.workspace_dir, rel, must_exist=True)
                try:
                    with open(resolved, "r", encoding="utf-8", errors="ignore") as fh:
                        data = json.load(fh)
                except Exception as exc:
                    raise ValueError(f"Failed to parse JSON bundle: {exc}") from exc
                if not isinstance(data, dict):
                    raise ValueError("Bundle JSON must be an object")
                schema = str(data.get("schema", ""))
                packet = _build_packet_for_data(data)
                self._send_json(HTTPStatus.OK, {
                    "path": _to_relpath(self.wb_server.workspace_dir, resolved),
                    "schema": schema,
                    "data": data,
                    "packet": packet,
                })
                return

            self._send_error_json(HTTPStatus.NOT_FOUND, f"Unknown endpoint: {path}")
        except Exception as exc:
            self._handle_exception(exc)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        try:
            body = self._read_json_body()

            if path == "/api/packet":
                max_chars = int(body.get("max_chars", 2400))
                if "path" in body and body["path"]:
                    resolved = _safe_resolve_path(
                        self.wb_server.workspace_dir, str(body["path"]), must_exist=True
                    )
                    with open(resolved, "r", encoding="utf-8", errors="ignore") as fh:
                        data = json.load(fh)
                elif "bundle" in body and isinstance(body["bundle"], dict):
                    data = body["bundle"]
                else:
                    raise ValueError("Provide either 'bundle' object or workspace 'path'")
                if not isinstance(data, dict):
                    raise ValueError("Bundle payload must be a JSON object")
                self._send_json(HTTPStatus.OK, _build_packet_for_data(data, max_chars=max_chars))
                return

            if path == "/api/dump/hunt":
                raw_dump = body.get("dump")
                keywords = body.get("keywords")
                if not raw_dump or not keywords:
                    raise ValueError("'dump' and 'keywords' are required")
                dump_path = _resolve_input_file(self.wb_server.workspace_dir, str(raw_dump), must_exist=True)
                idx = self.wb_server.session_manager.get_dump_index(dump_path)
                res = idx.hunt(
                    keywords=keywords,
                    top=int(body.get("top", 15)),
                    group_filter=body.get("group") or None,
                )
                pkt = _build_packet_for_data(res)
                saved_path = None
                if body.get("save"):
                    kw_lbl = "_".join(res.get("keywords", [])) or "hunt"
                    saved_path = _save_bundle_in_workspace(
                        self.wb_server.workspace_dir, "six_degrees_dump_hunt", kw_lbl, res
                    )
                self._send_json(HTTPStatus.OK, {"data": res, "packet": pkt, "saved_path": saved_path})
                return

            if path == "/api/dump/context":
                raw_dump = body.get("dump")
                target = body.get("target")
                if not raw_dump or not target:
                    raise ValueError("'dump' and 'target' are required")
                dump_path = _resolve_input_file(self.wb_server.workspace_dir, str(raw_dump), must_exist=True)
                idx = self.wb_server.session_manager.get_dump_index(dump_path)
                res = idx.triage_context(target=target)
                pkt = _build_packet_for_data(res)
                saved_path = None
                if body.get("save"):
                    saved_path = _save_bundle_in_workspace(
                        self.wb_server.workspace_dir, "six_degrees_dump_ctx", str(target), res
                    )
                self._send_json(HTTPStatus.OK, {"data": res, "packet": pkt, "saved_path": saved_path})
                return

            if path == "/api/context":
                backend = str(body.get("backend") or "ida").lower()
                binary = body.get("binary")
                root = body.get("root")
                if not binary or not root:
                    raise ValueError("'binary' and 'root' are required")
                bundle = self.wb_server.session_manager.run_context(
                    backend=backend,
                    binary=str(binary),
                    root=str(root),
                    overlay=body.get("overlay") or None,
                    domain_pack=body.get("domain_pack") or None,
                    abi=body.get("abi") or None,
                    max_hops=int(body.get("max_hops", 2)),
                    max_nodes=int(body.get("max_nodes", 35)),
                    runtime_trace=body.get("runtime_trace") or None,
                    coverage_baseline=body.get("coverage_baseline") or None,
                    coverage_action=body.get("coverage_action") or None,
                    data_bridge_max_xrefs=int(body.get("data_bridge_max_xrefs", 0) or 0),
                    follow_callbacks=bool(body.get("follow_callbacks", False)),
                    follow_vtable_targets=bool(body.get("follow_vtable_targets", False)),
                    max_vtable_targets=int(body.get("max_vtable_targets", 4) or 4),
                )
                pkt = _build_packet_for_data(bundle)
                saved_path = None
                if body.get("save"):
                    saved_path = _save_bundle_in_workspace(
                        self.wb_server.workspace_dir, "six_degrees", str(bundle.get("root", root)), bundle
                    )
                self._send_json(HTTPStatus.OK, {"data": bundle, "packet": pkt, "saved_path": saved_path})
                return

            if path == "/api/hunt":
                backend = str(body.get("backend") or "ida").lower()
                binary = body.get("binary")
                keywords = body.get("keywords")
                if not binary or not keywords:
                    raise ValueError("'binary' and 'keywords' are required")
                res = self.wb_server.session_manager.run_hunt(
                    backend=backend,
                    binary=str(binary),
                    keywords=keywords,
                    overlay=body.get("overlay") or None,
                    domain_pack=body.get("domain_pack") or None,
                    top=int(body.get("top", 15)),
                    group=body.get("group") or None,
                    watch_hits=body.get("watch_hits") or None,
                )
                pkt = _build_packet_for_data(res)
                saved_path = None
                if body.get("save"):
                    kw_lbl = "_".join(res.get("keywords", [])) or "hunt"
                    saved_path = _save_bundle_in_workspace(
                        self.wb_server.workspace_dir, "six_degrees_hunt", kw_lbl, res
                    )
                self._send_json(HTTPStatus.OK, {"data": res, "packet": pkt, "saved_path": saved_path})
                return

            if path == "/api/map":
                backend = str(body.get("backend") or "ida").lower()
                binary = body.get("binary")
                if not binary:
                    raise ValueError("'binary' is required")
                res = self.wb_server.session_manager.run_map(
                    backend=backend,
                    binary=str(binary),
                    overlay=body.get("overlay") or None,
                    domain_pack=body.get("domain_pack") or None,
                    max_hops=int(body.get("max_hops", 2)),
                    top=int(body.get("top", 15)),
                    unnamed_only=bool(body.get("unnamed_only", True)),
                )
                pkt = _build_packet_for_data(res)
                saved_path = None
                if body.get("save"):
                    bname = os.path.basename(str(binary))
                    saved_path = _save_bundle_in_workspace(
                        self.wb_server.workspace_dir, "six_degrees_map", bname, res
                    )
                self._send_json(HTTPStatus.OK, {"data": res, "packet": pkt, "saved_path": saved_path})
                return

            if path == "/api/session/close":
                self.wb_server.session_manager.close()
                self._send_json(HTTPStatus.OK, {"closed": True})
                return

            self._send_error_json(HTTPStatus.NOT_FOUND, f"Unknown endpoint: {path}")
        except Exception as exc:
            self._handle_exception(exc)


class SixDegreesWebServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        workspace_dir: str,
        quiet: bool = True,
    ) -> None:
        self.workspace_dir = os.path.realpath(workspace_dir)
        self.session_manager = WorkbenchSessionManager(self.workspace_dir)
        self.quiet = quiet
        super().__init__(server_address, SixDegreesRequestHandler)

    def server_close(self) -> None:
        try:
            self.session_manager.close()
        finally:
            super().server_close()


def create_server(
    workspace_dir: str,
    host: str = "127.0.0.1",
    port: int = 8765,
    open_browser: bool = False,
) -> SixDegreesWebServer:
    """Create a configured `SixDegreesWebServer` bound to `host:port`."""
    if not os.path.isdir(workspace_dir):
        raise FileNotFoundError(f"Workspace directory not found: {workspace_dir}")
    server = SixDegreesWebServer((host, int(port)), workspace_dir=workspace_dir)
    if open_browser:
        url = f"http://{host}:{server.server_port}/"
        threading.Timer(0.25, lambda: webbrowser.open(url)).start()
    return server


def serve(
    workspace_dir: str = ".",
    host: str = "127.0.0.1",
    port: int = 8765,
    open_browser: bool = False,
) -> int:
    """Start the local workbench server and block until Ctrl+C."""
    server = create_server(workspace_dir=workspace_dir, host=host, port=port, open_browser=False)
    server.quiet = False
    url = f"http://{host}:{server.server_port}/"
    print(f"SixDegrees Local Workbench listening on {url}")
    print(f"Workspace: {server.workspace_dir}")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down SixDegrees Local Workbench...")
    finally:
        server.shutdown()
        server.server_close()
    return 0


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="six_degrees_web.py",
        description="Launch the SixDegrees zero-dependency Local Web Workbench.",
    )
    parser.add_argument("--workspace", default=".", help="Workspace root directory (default: .)")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Bind port (default: 8765)")
    parser.add_argument("--open", action="store_true", help="Open browser automatically")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = _build_cli_parser().parse_args(argv)
    return serve(
        workspace_dir=args.workspace,
        host=args.host,
        port=args.port,
        open_browser=args.open,
    )


if __name__ == "__main__":
    raise SystemExit(main())

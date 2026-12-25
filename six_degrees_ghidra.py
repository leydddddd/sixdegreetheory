"""
Six Degrees Ghidra — Headless PyGhidra & Script Manager Backend for SixDegrees
==============================================================================
Implements `six_degrees_core.BinaryBackend` over a Ghidra `Program` object and
provides headless PyGhidra execution plus Ghidra Script Manager entry points.

Zero `pyghidra`, `ghidra`, or `jpype` imports are executed at module import time;
all Ghidra/Java imports happen lazily inside functions/methods so this module
imports cleanly in pure-Python test and CLI environments.

Usage (headless):
  python six_degrees_ghidra.py <binary> --root 0x140001420 --packet
  python six_degrees_ghidra.py <binary> --map --out out/
  python six_degrees_ghidra.py <binary> --hunt "health,damage" --packet
"""

from __future__ import annotations

import argparse
import contextlib
import glob
import json
import os
import re
import sys
import tempfile
from typing import Any, Callable, Dict, Iterable, Iterator, List, Set, Tuple

if "__file__" in globals():
    _THIS_DIR = os.path.dirname(os.path.abspath(__file__))
    if _THIS_DIR and _THIS_DIR not in sys.path:
        sys.path.insert(0, _THIS_DIR)

from six_degrees_core import (  # noqa: E402
    BUDGETS,
    GLOBAL_UBIQUITY_XREFS,
    build_ai_prompt_pack,
    classify_call_site,
    clear_symbol_overlay,
    collect_landmark_seeds,
    demangle_symbol_label,
    extract_khop,
    extract_offset_facts,
    hunt_keyword_neighborhood,
    is_crt_boilerplate,
    is_plausible_string,
    is_unnamed_symbol,
    iter_capped,
    load_domain_pack,
    load_symbol_overlay,
    propagate_landmarks,
    reset_abi_profiles,
    reset_domain_packs,
    set_active_abi_profile,
    _overlay_alias_count,
    _overlay_name,
    _overlay_string,
    _parse_ea_any,
    _rank_and_trim_facts,
)

_EXTERNAL_BLOCK_NAMES: Set[str] = {
    ".plt",
    ".plt.got",
    ".plt.sec",
    ".idata",
    "__stubs",
    "external",
}

_DATA_BLOCK_NAMES: Set[str] = {
    ".data",
    ".bss",
    ".data.rel.ro",
    "__data",
    "__bss",
}


# ---------------------------------------------------------------------------
# Ghidra Installation Discovery
# ---------------------------------------------------------------------------
def _is_valid_ghidra_dir(path: str | None) -> str | None:
    """Return normalized path if `path` looks like a Ghidra install root, else None."""
    if not path:
        return None
    cleaned = os.path.normpath(str(path).strip().strip('"').strip("'"))
    if not cleaned or not os.path.isdir(cleaned):
        return None
    if (
        os.path.isfile(os.path.join(cleaned, "Ghidra", "application.properties"))
        or os.path.isfile(os.path.join(cleaned, "ghidraRun"))
        or os.path.isfile(os.path.join(cleaned, "ghidraRun.bat"))
    ):
        return cleaned
    return None


def _lastrun_candidate_paths() -> List[str]:
    paths: List[str] = []
    appdata = os.environ.get("APPDATA")
    if appdata:
        paths.append(os.path.join(appdata, "ghidra", "lastrun"))
    paths.append(os.path.expanduser(os.path.join("~", ".ghidra", "lastrun")))
    paths.append(os.path.expanduser(os.path.join("~", ".config", "ghidra", "lastrun")))
    return paths


def _read_ghidra_lastrun_dir() -> str | None:
    """
    Read Ghidra's `lastrun` file if present. `lastrun` often stores
    `<install_dir>/<release_name>` (e.g. `D:\\Ghidra\\ghidra_12.2_PUBLIC`),
    so both the recorded path and its parent directory are validated.
    """
    for lr_path in _lastrun_candidate_paths():
        if not os.path.isfile(lr_path):
            continue
        try:
            with open(lr_path, "r", encoding="utf-8", errors="ignore") as fh:
                lines = [ln.strip() for ln in fh if ln.strip()]
        except OSError:
            continue
        for raw_line in reversed(lines):
            valid = _is_valid_ghidra_dir(raw_line)
            if valid:
                return valid
            parent = os.path.dirname(os.path.normpath(raw_line))
            valid_parent = _is_valid_ghidra_dir(parent)
            if valid_parent:
                return valid_parent
    return None


def _scan_common_ghidra_dirs() -> str | None:
    """Non-recursive, fast check of common Ghidra install directories."""
    patterns: List[str] = []
    if sys.platform == "win32":
        patterns.extend([r"C:\ghidra*", r"C:\Program Files\ghidra*"])
    else:
        patterns.extend(["/opt/ghidra*", os.path.expanduser("~/ghidra*")])

    for pat in patterns:
        try:
            matches = sorted(glob.glob(pat), reverse=True)
        except OSError:
            continue
        for cand in matches:
            valid = _is_valid_ghidra_dir(cand)
            if valid:
                return valid
    return None


def detect_ghidra_dir(explicit: str | None = None) -> str | None:
    """
    Locate a Ghidra installation directory.
    If `explicit` is provided, validate ONLY `explicit` without falling back.
    Otherwise check in order:
      1. `GHIDRA_INSTALL_DIR` environment variable
      2. `lastrun` under `%APPDATA%/ghidra/lastrun`, `~/.ghidra/lastrun`, or `~/.config/ghidra/lastrun`
      3. Common non-recursive fallback paths (`C:\\ghidra*`, `/opt/ghidra*`)
    """
    if explicit is not None:
        return _is_valid_ghidra_dir(explicit)

    env_dir = _is_valid_ghidra_dir(os.environ.get("GHIDRA_INSTALL_DIR"))
    if env_dir:
        return env_dir

    lr_dir = _read_ghidra_lastrun_dir()
    if lr_dir:
        return lr_dir

    return _scan_common_ghidra_dirs()


# ---------------------------------------------------------------------------
# Address & Symbol Helpers
# ---------------------------------------------------------------------------
def _is_memory_addr(addr: Any) -> bool:
    if addr is None:
        return False
    if hasattr(addr, "isExternalAddress") and addr.isExternalAddress():
        return False
    if hasattr(addr, "isMemoryAddress"):
        return bool(addr.isMemoryAddress())
    return True


def _clean_import_name(raw_name: str) -> str:
    name = (raw_name or "").strip()
    for prefix in ("__imp_", "cs:", "j_", "."):
        if name.startswith(prefix):
            name = name[len(prefix):]
    if name.startswith(("?", "_Z", "__Z")):
        return demangle_symbol_label(name)
    return name


def _is_flow_ref(ref: Any) -> bool:
    if ref is None or not hasattr(ref, "getReferenceType"):
        return False
    rtype = ref.getReferenceType()
    if rtype is None:
        return False
    return bool(
        (hasattr(rtype, "isFlow") and rtype.isFlow())
        or (hasattr(rtype, "isCall") and rtype.isCall())
        or (hasattr(rtype, "isJump") and rtype.isJump())
    )


# ---------------------------------------------------------------------------
# Ghidra BinaryBackend Implementation
# ---------------------------------------------------------------------------
class GhidraBackend:
    """`BinaryBackend` adapter backed by a Ghidra `Program` object."""

    def __init__(
        self,
        program: Any,
        binary_path: str | None = None,
        decompiler_factory: Callable[[], Any] | None = None,
    ) -> None:
        self._program = program
        self._binary_path = binary_path
        self._decompiler_factory = decompiler_factory
        self._func_mgr = program.getFunctionManager()
        self._ref_mgr = program.getReferenceManager()
        self._sym_tab = program.getSymbolTable()
        self._listing = program.getListing()
        self._memory = program.getMemory()
        self._addr_factory = program.getAddressFactory()
        self._decompiler: Any = None
        self._decompiler_init_failed = False

    def _to_addr(self, ea: int) -> Any:
        try:
            ea_int = int(ea)
        except (TypeError, ValueError):
            return None
        if ea_int < 0:
            return None
        try:
            space = self._addr_factory.getDefaultAddressSpace()
            if space is not None:
                return space.getAddress(ea_int)
        except Exception:
            pass
        try:
            return self._addr_factory.getAddress(f"0x{ea_int:x}")
        except Exception:
            return None

    def image_base(self) -> int:
        try:
            base = self._program.getImageBase()
            return int(base.getOffset()) if base is not None else 0
        except Exception:
            return 0

    def binary_name(self) -> str:
        try:
            nm = self._program.getName()
            return str(nm) if nm else "binary"
        except Exception:
            return "binary"

    def binary_size(self) -> int:
        candidates = [self._binary_path]
        try:
            candidates.append(self._program.getExecutablePath())
        except Exception:
            pass
        for path in candidates:
            if path and isinstance(path, str) and os.path.isfile(path):
                try:
                    return int(os.path.getsize(path))
                except OSError:
                    pass
        return 0

    def _raw_symbol_name(self, ea: int) -> str:
        addr = self._to_addr(ea)
        if addr is not None:
            try:
                fn = self._func_mgr.getFunctionAt(addr)
                if fn is not None and fn.getName():
                    return str(fn.getName())
            except Exception:
                pass
            try:
                sym = self._sym_tab.getPrimarySymbol(addr)
                if sym is not None and sym.getName():
                    return str(sym.getName())
            except Exception:
                pass
        return f"FUN_{ea:X}"

    def display_name(self, ea: int) -> str:
        raw = self._raw_symbol_name(ea)
        if is_unnamed_symbol(raw):
            ov = _overlay_name(ea)
            if ov:
                return ov
            return raw
        return demangle_symbol_label(raw)

    def function_start(self, ea: int) -> int | None:
        addr = self._to_addr(ea)
        if addr is None:
            return None
        fn = self._func_mgr.getFunctionContaining(addr)
        if fn is None:
            fn = self._func_mgr.getFunctionAt(addr)
        if fn is None:
            return None
        ep = fn.getEntryPoint()
        if not _is_memory_addr(ep):
            return None
        return int(ep.getOffset())

    def _is_external_or_import_block(self, addr: Any) -> bool:
        if addr is None:
            return False
        if hasattr(addr, "isExternalAddress") and addr.isExternalAddress():
            return True
        try:
            blk = self._memory.getBlock(addr)
        except Exception:
            blk = None
        if blk is None:
            return False
        bname = str(blk.getName() or "").lower()
        if bname in _EXTERNAL_BLOCK_NAMES:
            return True
        if hasattr(blk, "isExternal") and blk.isExternal():
            return True
        return False

    def _resolve_thunk_import(self, fn: Any) -> Tuple[str | None, int | None]:
        if fn is None:
            return None, None
        ep = fn.getEntryPoint()
        ep_ea = int(ep.getOffset()) if _is_memory_addr(ep) else None
        is_ext = bool(hasattr(fn, "isExternal") and fn.isExternal())
        if is_ext:
            return _clean_import_name(str(fn.getName() or "")), ep_ea

        is_thunk_fn = bool(hasattr(fn, "isThunk") and fn.isThunk())
        if is_thunk_fn and hasattr(fn, "getThunkedFunction"):
            try:
                target = fn.getThunkedFunction(True)
            except Exception:
                target = None
            if target is not None:
                t_ep = target.getEntryPoint()
                t_ext = bool(hasattr(target, "isExternal") and target.isExternal())
                if t_ext or self._is_external_or_import_block(t_ep):
                    t_name = str(target.getName() or fn.getName() or "")
                    return _clean_import_name(t_name), ep_ea

        if ep is not None and self._is_external_or_import_block(ep):
            return _clean_import_name(str(fn.getName() or "")), ep_ea

        return None, None

    def is_thunk(self, ea: int) -> bool:
        addr = self._to_addr(ea)
        if addr is None:
            return False
        if self._is_external_or_import_block(addr):
            return True
        fn = self._func_mgr.getFunctionAt(addr)
        if fn is None:
            fn = self._func_mgr.getFunctionContaining(addr)
        if fn is None:
            return False
        if hasattr(fn, "isThunk") and fn.isThunk():
            return True
        if hasattr(fn, "isExternal") and fn.isExternal():
            return True
        return False

    def count_xrefs(self, ea: int, cap: int) -> int:
        addr = self._to_addr(ea)
        if addr is None:
            return 0
        eff_cap = min(int(cap), BUDGETS["max_xrefs_inspect"])
        cnt = 0
        for _ in iter_capped(self._ref_mgr.getReferencesTo(addr), eff_cap):
            cnt += 1
        return cnt

    def _count_xrefs_addr(self, addr: Any, cap: int) -> int:
        if addr is None:
            return 0
        eff_cap = min(int(cap), BUDGETS["max_xrefs_inspect"])
        cnt = 0
        for _ in iter_capped(self._ref_mgr.getReferencesTo(addr), eff_cap):
            cnt += 1
        return cnt

    def segment_name(self, ea: int) -> str:
        addr = self._to_addr(ea)
        if addr is None:
            return "unknown"
        try:
            blk = self._memory.getBlock(addr)
            if blk is not None and blk.getName():
                return str(blk.getName())
        except Exception:
            pass
        return "unknown"

    def callers(self, ea: int, limit: int) -> List[int]:
        addr = self._to_addr(ea)
        if addr is None or limit <= 0:
            return []
        callers: List[int] = []
        seen: Set[int] = set()
        for ref in iter_capped(self._ref_mgr.getReferencesTo(addr), BUDGETS["max_xrefs_inspect"]):
            from_addr = ref.getFromAddress()
            if from_addr is None:
                continue
            fn = self._func_mgr.getFunctionContaining(from_addr)
            if fn is None:
                continue
            fn_ep = fn.getEntryPoint()
            if not _is_memory_addr(fn_ep):
                continue
            fn_ea = int(fn_ep.getOffset())
            if fn_ea == ea or fn_ea in seen:
                continue
            fname = str(fn.getName() or f"FUN_{fn_ea:X}")
            if is_crt_boilerplate(fname):
                continue
            seen.add(fn_ea)
            callers.append(fn_ea)
            if len(callers) >= limit:
                break
        return callers

    def _is_data_global(self, addr: Any) -> bool:
        if not _is_memory_addr(addr):
            return False
        try:
            blk = self._memory.getBlock(addr)
        except Exception:
            blk = None
        if blk is None:
            return False
        bname = str(blk.getName() or "").lower()
        if bname in _DATA_BLOCK_NAMES:
            return True
        is_write = bool(hasattr(blk, "isWrite") and blk.isWrite())
        is_exec = bool(hasattr(blk, "isExecute") and blk.isExecute())
        return is_write and not is_exec

    @staticmethod
    def _extract_string_from_data(data: Any) -> str | None:
        if data is None:
            return None
        has_str = bool(hasattr(data, "hasStringValue") and data.hasStringValue())
        is_str_type = has_str
        if not is_str_type and hasattr(data, "getDataType"):
            dt = data.getDataType()
            if dt is not None:
                dt_name = str(dt.getName() or "").lower()
                if "string" in dt_name or "unicode" in dt_name:
                    is_str_type = True
        if not is_str_type:
            return None

        val = data.getValue() if hasattr(data, "getValue") else None
        if val is None and hasattr(data, "getDefaultValueRepresentation"):
            val = data.getDefaultValueRepresentation()
        if val is None:
            return None
        text = str(val).strip("\x00 \t\r\n")
        if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
            text = text[1:-1]
        if is_plausible_string(text):
            return text[:80]
        return None

    def _read_string_literal(self, addr: Any) -> str | None:
        if not _is_memory_addr(addr):
            return None
        try:
            data = self._listing.getDefinedDataAt(addr)
        except Exception:
            data = None
        return self._extract_string_from_data(data)

    def _pointer_size(self, addr: Any) -> int:
        try:
            if hasattr(addr, "getPointerSize"):
                psz = int(addr.getPointerSize())
                if psz in (4, 8):
                    return psz
        except Exception:
            pass
        try:
            if hasattr(self._program, "getDefaultPointerSize"):
                psz = int(self._program.getDefaultPointerSize())
                if psz in (4, 8):
                    return psz
        except Exception:
            pass
        return 8

    def _resolve_slot_target_ea(self, slot_addr: Any) -> int | None:
        if not _is_memory_addr(slot_addr):
            return None
        try:
            refs_from = self._ref_mgr.getReferencesFrom(slot_addr)
        except Exception:
            refs_from = ()
        for s_ref in iter_capped(refs_from, 8):
            target_addr = s_ref.getToAddress()
            if _is_memory_addr(target_addr):
                target_fn = self._func_mgr.getFunctionAt(target_addr)
                if target_fn is not None:
                    imp_nm, _ = self._resolve_thunk_import(target_fn)
                    if not imp_nm and not self._is_external_or_import_block(target_addr):
                        return int(target_fn.getEntryPoint().getOffset())

        try:
            ptr_size = self._pointer_size(slot_addr)
            if ptr_size == 8:
                raw_ptr = int(self._memory.getLong(slot_addr)) & 0xFFFFFFFFFFFFFFFF
            else:
                raw_ptr = int(self._memory.getInt(slot_addr)) & 0xFFFFFFFF
            if raw_ptr > 0:
                target_addr = self._to_addr(raw_ptr)
                target_fn = self._func_mgr.getFunctionAt(target_addr) if target_addr is not None else None
                if target_fn is not None:
                    imp_nm, _ = self._resolve_thunk_import(target_fn)
                    if not imp_nm and not self._is_external_or_import_block(target_addr):
                        return int(target_fn.getEntryPoint().getOffset())
        except Exception:
            pass
        return None

    def _ensure_decompiler(self) -> Any:
        if self._decompiler is not None:
            return self._decompiler
        if self._decompiler_init_failed:
            return None
        try:
            if self._decompiler_factory is not None:
                ifc = self._decompiler_factory()
            else:
                from ghidra.app.decompiler import DecompInterface  # type: ignore

                ifc = DecompInterface()
            ifc.openProgram(self._program)
            self._decompiler = ifc
            return self._decompiler
        except Exception:
            self._decompiler_init_failed = True
            return None

    def _decompile_function(self, fn: Any, timeout_secs: int = 30) -> str | None:
        ifc = self._ensure_decompiler()
        if ifc is None or fn is None:
            return None
        try:
            try:
                from ghidra.util.task import ConsoleTaskMonitor  # type: ignore

                monitor = ConsoleTaskMonitor()
            except ImportError:
                monitor = None
            res = ifc.decompileFunction(fn, timeout_secs, monitor)
            if res is None:
                return None
            if hasattr(res, "decompileCompleted") and not res.decompileCompleted():
                return None
            df = res.getDecompiledFunction() if hasattr(res, "getDecompiledFunction") else None
            if df is None:
                return None
            c_code = df.getC() if hasattr(df, "getC") else None
            return str(c_code)[:1800] if c_code else None
        except Exception:
            return None

    def function_facts(
        self,
        ea: int,
        include_pseudocode: bool = False,
        caller_cap: int = 64,
        max_insns: int = 1500,
    ) -> Dict[str, Any]:
        addr = self._to_addr(ea)
        fn = None
        if addr is not None:
            fn = self._func_mgr.getFunctionContaining(addr)
            if fn is None:
                fn = self._func_mgr.getFunctionAt(addr)

        if fn is not None and _is_memory_addr(fn.getEntryPoint()):
            func_addr = fn.getEntryPoint()
            func_ea = int(func_addr.getOffset())
        else:
            func_addr = addr
            func_ea = ea

        name = self.display_name(func_ea)
        strings: List[str] = []
        imports: List[str] = []
        import_xrefs: Dict[str, int] = {}
        globals_touched: Set[str] = set()
        global_xrefs: Dict[str, int] = {}
        global_eas: Dict[str, int] = {}
        callback_targets: Set[int] = set()
        callees: Set[int] = set()
        callee_edge_types: Dict[int, str] = {}
        callers: Set[int] = set()
        disasm_lines: List[str] = []
        indirect_cliffs = 0
        indirect_sites: List[str] = []

        def _record_import(imp_name: str, imp_ea: int | None, ref_addr: Any) -> None:
            if not imp_name:
                return
            imports.append(imp_name)
            if imp_name not in import_xrefs:
                xref_target = self._to_addr(imp_ea) if imp_ea is not None else ref_addr
                import_xrefs[imp_name] = max(1, self._count_xrefs_addr(xref_target, 512))

        if fn is not None and func_addr is not None:
            for ref in iter_capped(self._ref_mgr.getReferencesTo(func_addr), BUDGETS["max_xrefs_inspect"]):
                if not _is_flow_ref(ref):
                    continue
                caller_fn = self._func_mgr.getFunctionContaining(ref.getFromAddress())
                if caller_fn is None:
                    continue
                c_ep = caller_fn.getEntryPoint()
                if not _is_memory_addr(c_ep):
                    continue
                c_ea = int(c_ep.getOffset())
                if c_ea != func_ea:
                    callers.add(c_ea)
                    if len(callers) >= caller_cap:
                        break

            insns_iter = self._listing.getInstructions(fn.getBody(), True)
            for instr in iter_capped(insns_iter, max_insns):
                disasm = str(instr) or ""
                disasm_lines.append(disasm)
                call_kind = classify_call_site(disasm)
                resolved_here = False

                ins_addr = instr.getAddress() if hasattr(instr, "getAddress") else None
                ins_ea = int(ins_addr.getOffset()) if _is_memory_addr(ins_addr) else 0
                if hasattr(instr, "getReferencesFrom"):
                    refs_from = instr.getReferencesFrom()
                elif ins_addr is not None:
                    refs_from = self._ref_mgr.getReferencesFrom(ins_addr)
                else:
                    refs_from = ()

                for ref in refs_from or ():
                    target_addr = ref.getToAddress()
                    if target_addr is None:
                        continue

                    if _is_flow_ref(ref):
                        callee_fn = self._func_mgr.getFunctionAt(target_addr)
                        if callee_fn is None and _is_memory_addr(target_addr):
                            callee_fn = self._func_mgr.getFunctionContaining(target_addr)

                        if callee_fn is not None:
                            imp_name, imp_ea = self._resolve_thunk_import(callee_fn)
                            if imp_name:
                                _record_import(imp_name, imp_ea, target_addr)
                                resolved_here = True
                            elif _is_memory_addr(callee_fn.getEntryPoint()):
                                callee_ea = int(callee_fn.getEntryPoint().getOffset())
                                if callee_ea != func_ea:
                                    callees.add(callee_ea)
                                    resolved_here = True
                                    t_off = int(target_addr.getOffset()) if _is_memory_addr(target_addr) else None
                                    if call_kind == "tail_jmp" and callee_ea == t_off:
                                        callee_edge_types.setdefault(callee_ea, "tail_call")
                                    elif call_kind == "rip_slot" and callee_ea == t_off:
                                        callee_edge_types.setdefault(callee_ea, "slot_call")
                                    elif call_kind == "direct":
                                        callee_edge_types[callee_ea] = "calls"
                        elif self._is_external_or_import_block(target_addr):
                            sym = self._sym_tab.getPrimarySymbol(target_addr)
                            imp_name = _clean_import_name(str(sym.getName() or "")) if sym is not None else ""
                            t_ea = int(target_addr.getOffset()) if _is_memory_addr(target_addr) else None
                            _record_import(imp_name, t_ea, target_addr)
                            resolved_here = True
                    else:
                        if self._is_external_or_import_block(target_addr):
                            fn_at = self._func_mgr.getFunctionAt(target_addr)
                            if fn_at is not None:
                                imp_name, imp_ea = self._resolve_thunk_import(fn_at)
                            else:
                                sym = self._sym_tab.getPrimarySymbol(target_addr)
                                imp_name = _clean_import_name(str(sym.getName() or "")) if sym is not None else ""
                                imp_ea = int(target_addr.getOffset()) if _is_memory_addr(target_addr) else None
                            _record_import(imp_name, imp_ea, target_addr)
                            resolved_here = True
                            continue

                        if call_kind == "rip_slot":
                            slot_target = self._resolve_slot_target_ea(target_addr)
                            if slot_target and slot_target != func_ea:
                                callees.add(slot_target)
                                callee_edge_types.setdefault(slot_target, "slot_call")
                                resolved_here = True
                                continue

                        if _is_memory_addr(target_addr):
                            target_ea = int(target_addr.getOffset())
                            ov_str = _overlay_string(target_ea)
                            if ov_str:
                                strings.append(ov_str[:80])
                                continue
                            decoded = self._read_string_literal(target_addr)
                            if decoded:
                                strings.append(decoded)
                            elif self._is_data_global(target_addr):
                                gname = self.display_name(target_ea)
                                glabel = f"{gname} (0x{target_ea:X})"
                                globals_touched.add(glabel)
                                global_eas[glabel] = target_ea
                                if glabel not in global_xrefs:
                                    global_xrefs[glabel] = max(
                                        1,
                                        self.count_xrefs(target_ea, GLOBAL_UBIQUITY_XREFS + 1),
                                    )
                            else:
                                cb_fn = self._func_mgr.getFunctionAt(target_addr)
                                if cb_fn is not None and _is_memory_addr(cb_fn.getEntryPoint()):
                                    cb_ea = int(cb_fn.getEntryPoint().getOffset())
                                    imp_nm, _ = self._resolve_thunk_import(cb_fn)
                                    if (
                                        cb_ea == target_ea
                                        and cb_ea != func_ea
                                        and not imp_nm
                                        and not self._is_external_or_import_block(target_addr)
                                    ):
                                        callback_targets.add(cb_ea)

                if call_kind in ("indirect_mem", "indirect_reg") and not resolved_here:
                    indirect_cliffs += 1
                    if len(indirect_sites) < 5:
                        indirect_sites.append(f"0x{ins_ea:X}")

        offset_facts = extract_offset_facts(disasm_lines)
        pseudocode = self._decompile_function(fn) if (include_pseudocode and fn is not None) else None

        trimmed = _rank_and_trim_facts(
            imports=imports,
            import_xrefs=import_xrefs,
            strings=strings,
            globals_touched=globals_touched,
            offsets=offset_facts["offsets"],
            vtable_slots=offset_facts["vtable_slots"],
            global_xrefs=global_xrefs,
        )
        return {
            "id": f"0x{func_ea:X}",
            "ea": func_ea,
            "name": name,
            "strings": trimmed["strings"],
            "imports": trimmed["imports"],
            "import_xrefs": trimmed["import_xrefs"],
            "offsets": trimmed["offsets"],
            "vtable_slots": trimmed["vtable_slots"],
            "globals": trimmed["globals"],
            "global_xrefs": trimmed["global_xrefs"],
            "global_eas": {g: global_eas[g] for g in trimmed["globals"] if g in global_eas},
            "callback_targets": sorted(callback_targets),
            "callers": sorted(callers),
            "callees": sorted(callees),
            "callee_edge_types": {k: callee_edge_types.get(k, "calls") for k in callees},
            "caller_count": len(callers),
            "icf_aliases": _overlay_alias_count(func_ea),
            "indirect_cliffs": indirect_cliffs,
            "indirect_sites": indirect_sites,
            "pseudocode": pseudocode,
        }

    def _resolve_external_to_local_eas(self, ext_fn: Any) -> List[int]:
        """Resolve an external function to local thunk or IAT/GOT memory EAs."""
        eas: List[int] = []
        seen: Set[int] = set()
        ext_ep = ext_fn.getEntryPoint()
        if ext_ep is None:
            return eas
        if _is_memory_addr(ext_ep):
            ea = int(ext_ep.getOffset())
            return [ea]

        for ref in iter_capped(self._ref_mgr.getReferencesTo(ext_ep), BUDGETS["max_xrefs_inspect"]):
            from_addr = ref.getFromAddress()
            if not _is_memory_addr(from_addr):
                continue
            fn = self._func_mgr.getFunctionContaining(from_addr)
            if fn is not None and _is_memory_addr(fn.getEntryPoint()):
                is_thunk_fn = bool(hasattr(fn, "isThunk") and fn.isThunk())
                if is_thunk_fn or self._is_external_or_import_block(fn.getEntryPoint()):
                    ea = int(fn.getEntryPoint().getOffset())
                    if ea not in seen:
                        seen.add(ea)
                        eas.append(ea)
                    continue
            if self._is_external_or_import_block(from_addr):
                ea = int(from_addr.getOffset())
                if ea not in seen:
                    seen.add(ea)
                    eas.append(ea)
        return eas

    @staticmethod
    def _external_module_name(fn: Any) -> str:
        try:
            ns = fn.getParentNamespace()
            if ns is not None and ns.getName():
                nm = str(ns.getName())
                if nm.lower() not in ("global", ""):
                    return nm
        except Exception:
            pass
        return "import"

    def iter_import_seeds(self) -> Iterable[Tuple[int, str, str, str]]:
        seeds: List[Tuple[int, str, str, str]] = []
        seen_import_eas: Set[int] = set()

        # 1. External functions resolved to local thunks / IAT slots
        if hasattr(self._func_mgr, "getExternalFunctions"):
            for ext_fn in self._func_mgr.getExternalFunctions() or ():
                raw_name = str(ext_fn.getName() or "")
                clean = _clean_import_name(raw_name)
                mod_name = self._external_module_name(ext_fn)
                local_eas = self._resolve_external_to_local_eas(ext_fn)
                for ea in local_eas:
                    if ea not in seen_import_eas:
                        seen_import_eas.add(ea)
                        seeds.append((ea, clean, mod_name, "import"))

        # 2. Local thunks / import-segment functions pointing to externals
        if hasattr(self._func_mgr, "getFunctions"):
            for fn in self._func_mgr.getFunctions(True) or ():
                ep = fn.getEntryPoint()
                if not _is_memory_addr(ep):
                    continue
                ea = int(ep.getOffset())
                if ea in seen_import_eas:
                    continue
                imp_name, _ = self._resolve_thunk_import(fn)
                if imp_name:
                    mod_name = "import"
                    if hasattr(fn, "isThunk") and fn.isThunk() and hasattr(fn, "getThunkedFunction"):
                        try:
                            target = fn.getThunkedFunction(True)
                            if target is not None:
                                mod_name = self._external_module_name(target)
                        except Exception:
                            pass
                    seen_import_eas.add(ea)
                    seeds.append((ea, imp_name, mod_name, "import"))

        # 3. Exported entry points
        if hasattr(self._sym_tab, "getExternalEntryPointIterator"):
            for addr in self._sym_tab.getExternalEntryPointIterator() or ():
                if not _is_memory_addr(addr):
                    continue
                ea = int(addr.getOffset())
                fn = self._func_mgr.getFunctionAt(addr)
                sym = self._sym_tab.getPrimarySymbol(addr)
                raw = (
                    str(fn.getName())
                    if (fn is not None and fn.getName())
                    else (str(sym.getName()) if (sym is not None and sym.getName()) else "")
                )
                if raw:
                    seeds.append((ea, _clean_import_name(raw), "export", "export"))

        return seeds

    def iter_named_symbols(self) -> Iterable[Tuple[int, str]]:
        if not hasattr(self._sym_tab, "getAllSymbols"):
            return
        for sym in self._sym_tab.getAllSymbols(True) or ():
            name = str(sym.getName() or "")
            if not name or is_unnamed_symbol(name):
                continue
            addr = sym.getAddress()
            if _is_memory_addr(addr):
                yield (int(addr.getOffset()), name)

    def iter_strings(self, limit: int) -> Iterable[Tuple[int, str]]:
        if limit <= 0:
            return
        data_iter = None
        try:
            from ghidra.program.util import DefinedDataIterator  # type: ignore

            data_iter = DefinedDataIterator.definedStrings(self._program)
        except Exception:
            data_iter = None

        if data_iter is None:
            data_iter = self._listing.getDefinedData(True)

        yielded = 0
        inspect_cap = max(limit * 8, 200000)
        for data in iter_capped(data_iter or (), inspect_cap):
            text = self._extract_string_from_data(data)
            if not text:
                continue
            addr = data.getAddress() if hasattr(data, "getAddress") else None
            if not _is_memory_addr(addr):
                continue
            yield (int(addr.getOffset()), text[:120])
            yielded += 1
            if yielded >= limit:
                break

    def strings_cache_ready(self) -> bool:
        return True

    def global_accessors(self, global_ea: int, limit: int) -> List[int]:
        addr = self._to_addr(global_ea)
        if addr is None or limit <= 0:
            return []
        accessors: List[int] = []
        seen: Set[int] = set()
        for ref in iter_capped(self._ref_mgr.getReferencesTo(addr), BUDGETS["max_xrefs_inspect"]):
            from_addr = ref.getFromAddress()
            if from_addr is None:
                continue
            fn = self._func_mgr.getFunctionContaining(from_addr)
            if fn is None or not _is_memory_addr(fn.getEntryPoint()):
                continue
            fn_ea = int(fn.getEntryPoint().getOffset())
            if fn_ea in seen:
                continue
            fname = str(fn.getName() or f"FUN_{fn_ea:X}")
            if is_crt_boilerplate(fname):
                continue
            seen.add(fn_ea)
            accessors.append(fn_ea)
            if len(accessors) >= limit:
                break
        return accessors

    def resolve_vtable_targets(
        self,
        func_ea: int,
        slot: Dict[str, Any],
        profile: str,
        limit: int,
    ) -> List[Tuple[int, str]]:
        return []

    def close(self) -> None:
        if self._decompiler is not None:
            try:
                self._decompiler.dispose()
            except Exception:
                pass
            self._decompiler = None


# ---------------------------------------------------------------------------
# Headless PyGhidra Context Manager & Root Resolver
# ---------------------------------------------------------------------------
@contextlib.contextmanager
def open_ghidra_headless(
    binary_path: str,
    ghidra_dir: str | None = None,
    project_dir: str | None = None,
    project_name: str | None = None,
    analyze: bool = True,
) -> Iterator[Tuple[GhidraBackend, Any]]:
    """
    Open a binary in headless Ghidra via `pyghidra`, yield `(GhidraBackend, program)`,
    and close both the backend decompiler and Ghidra project cleanly on exit.
    """
    resolved_dir = detect_ghidra_dir(ghidra_dir)
    if not resolved_dir:
        raise RuntimeError(
            "Ghidra installation directory was not found. "
            "Set GHIDRA_INSTALL_DIR or pass --ghidra-dir <GHIDRA_DIR>."
        )
    os.environ["GHIDRA_INSTALL_DIR"] = resolved_dir

    import pyghidra  # type: ignore

    pyghidra.start(install_dir=resolved_dir)

    temp_ctx: tempfile.TemporaryDirectory[str] | None = None
    if project_dir:
        os.makedirs(project_dir, exist_ok=True)
        proj_loc = project_dir
    else:
        temp_ctx = tempfile.TemporaryDirectory(prefix="sixdeg_ghidra_")
        proj_loc = temp_ctx.name

    backend: GhidraBackend | None = None
    try:
        with pyghidra.open_program(
            binary_path,
            project_location=proj_loc,
            project_name=project_name,
            analyze=analyze,
        ) as flat_api:
            program = flat_api.getCurrentProgram() if hasattr(flat_api, "getCurrentProgram") else flat_api
            backend = GhidraBackend(program, binary_path=binary_path)
            yield backend, program
    finally:
        if backend is not None:
            backend.close()
        if temp_ctx is not None:
            temp_ctx.cleanup()


def resolve_ghidra_root_ea(backend: GhidraBackend, raw_root: str | int) -> int:
    """
    Resolve a root function specification (hex/decimal VA, overlay symbol name,
    or Ghidra symbol/function name) to an integer EA.
    """
    if isinstance(raw_root, int) and not isinstance(raw_root, bool):
        if raw_root > 0:
            return raw_root
        raise ValueError(f"Invalid root address: {raw_root}")

    ea = _parse_ea_any(raw_root)
    if ea is not None:
        return ea

    query = str(raw_root).strip()
    query_low = query.lower()

    # Check loaded symbol overlay
    from six_degrees_core import _OVERLAY_STATE  # local import avoids unused top-level state warning

    for ov_ea, rec in _OVERLAY_STATE.get("symbols", {}).items():
        nm = str(rec.get("name", ""))
        if nm == query or nm.lower() == query_low:
            return int(ov_ea)

    # Check Ghidra symbol table direct lookup if available
    if hasattr(backend._sym_tab, "getSymbols"):
        try:
            for sym in backend._sym_tab.getSymbols(query) or ():
                addr = sym.getAddress()
                if _is_memory_addr(addr):
                    return int(addr.getOffset())
        except Exception:
            pass

    # Fallback scan of named symbols / functions
    ci_match: int | None = None
    for sym_ea, sym_name in backend.iter_named_symbols():
        if sym_name == query or demangle_symbol_label(sym_name) == query:
            return sym_ea
        if ci_match is None and (
            sym_name.lower() == query_low or demangle_symbol_label(sym_name).lower() == query_low
        ):
            ci_match = sym_ea
    if ci_match is not None:
        return ci_match

    raise ValueError(f"Could not resolve target address/symbol: {raw_root}")


# ---------------------------------------------------------------------------
# Ghidra Script Manager & Standalone CLI
# ---------------------------------------------------------------------------
def _safe_filename_part(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", text or "unknown").strip("_") or "unknown"


def _write_bundle(path: str, data: Any) -> str:
    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(abs_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    return abs_path


def run_in_ghidra(current_program: Any, current_address: Any, max_hops: int = 2) -> str:
    """Entry point for Ghidra Script Manager (uses currentProgram & currentAddress)."""
    backend = GhidraBackend(current_program)
    try:
        ea = (
            int(current_address.getOffset())
            if hasattr(current_address, "getOffset")
            else int(current_address)
        )
        bundle = extract_khop(backend, ea, max_hops=max_hops)
    finally:
        backend.close()

    exe_path = ""
    try:
        exe_path = current_program.getExecutablePath() or ""
    except Exception:
        pass
    out_dir = os.path.dirname(exe_path) if exe_path else os.getcwd()
    if not out_dir:
        out_dir = os.getcwd()
    root_name = bundle["nodes"][0]["name"] if bundle.get("nodes") else "func"
    out_path = os.path.join(out_dir, f"six_degrees_{_safe_filename_part(root_name)}.json")
    _write_bundle(out_path, bundle)
    print(f"[SixDegrees Ghidra] Exported bundle -> {out_path}")
    return out_path


def _parse_root_arg(val: str) -> int | str:
    ea = _parse_ea_any(val)
    if ea is not None:
        return ea
    cleaned = str(val).strip()
    if not cleaned:
        raise argparse.ArgumentTypeError("Root address/symbol must not be empty")
    return cleaned


def parse_args(argv: List[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="six_degrees_ghidra.py",
        description="Headless Ghidra backend for SixDegrees (k-hop context, whole-binary map, keyword hunt).",
    )
    parser.add_argument("binary", help="Path to target binary executable or library.")

    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--root", action="append", type=_parse_root_arg, help="Root VA or symbol name (repeatable).")
    mode.add_argument("--map", action="store_true", help="Run Reverse Six Degrees whole-binary subsystem map.")
    mode.add_argument("--hunt", default=None, help="Comma/space-separated keywords for goal-directed hunt.")

    parser.add_argument("--overlay", default=None, help="External symbol overlay (.cs/.json).")
    parser.add_argument("--domain-pack", default=None, help="Custom domain pack JSON path.")
    parser.add_argument("--abi", default=None, help="ABI vtable profile name.")
    parser.add_argument("--ghidra-dir", default=None, help="Explicit Ghidra installation directory.")
    parser.add_argument("--project-dir", default=None, help="Directory for Ghidra project persistence.")
    parser.add_argument("--out", default=None, help="Output directory (or JSON file path).")
    parser.add_argument("--packet", action="store_true", help="Print compact AI prompt packet(s) to stdout.")
    parser.add_argument("--max-hops", type=int, default=2, help="Maximum BFS/propagation hops (default: 2).")
    parser.add_argument("--max-nodes", type=int, default=35, help="Maximum nodes per k-hop bundle (default: 35).")
    parser.add_argument("--top", type=int, default=15, help="Maximum items per domain / hunt results (default: 15).")
    parser.add_argument("--group", default=None, help="Filter hunt matches by namespace/group substring.")
    parser.add_argument("--all-funcs", action="store_true", help="Include named functions in --map output.")
    return parser.parse_args(argv)


def _prepare_session_options(
    backend: GhidraBackend,
    overlay: str | None = None,
    domain_pack: str | None = None,
    abi: str | None = None,
) -> None:
    if overlay:
        load_symbol_overlay(overlay, image_base=backend.image_base())
    if domain_pack:
        load_domain_pack(domain_pack)
    if abi:
        set_active_abi_profile(abi)


def _cleanup_session_options() -> None:
    clear_symbol_overlay()
    reset_domain_packs()
    reset_abi_profiles()


def main(argv: List[str] | None = None) -> int:
    args = parse_args(argv)
    out_target = args.out

    with open_ghidra_headless(
        args.binary,
        ghidra_dir=args.ghidra_dir,
        project_dir=args.project_dir,
    ) as (backend, _program):
        try:
            _prepare_session_options(
                backend,
                overlay=args.overlay,
                domain_pack=args.domain_pack,
                abi=args.abi,
            )

            if args.root:
                bundles: List[Dict[str, Any]] = []
                prompts: List[str] = []
                for raw_r in args.root:
                    ea = resolve_ghidra_root_ea(backend, raw_r)
                    bundle = extract_khop(
                        backend,
                        ea,
                        max_hops=args.max_hops,
                        max_nodes=args.max_nodes,
                    )
                    bundles.append(bundle)
                    if args.packet:
                        pack = build_ai_prompt_pack(bundle)
                        prompts.append(
                            f"[Estimated Tokens: ~{pack['estimated_tokens']} | needs_ai={pack['needs_ai']}]\n"
                            + pack["prompt"]
                        )
                    if out_target:
                        if os.path.isdir(out_target) or not out_target.lower().endswith(".json"):
                            root_id = bundle.get("root", "func")
                            nodes = bundle.get("nodes", [])
                            root_name = next((n.get("name", root_id) for n in nodes if n.get("id") == root_id), root_id)
                            fname = f"six_degrees_{_safe_filename_part(root_name)}.json"
                            _write_bundle(os.path.join(out_target, fname), bundle)
                if out_target and out_target.lower().endswith(".json"):
                    payload: Any = bundles[0] if len(bundles) == 1 else {"bundles": bundles}
                    _write_bundle(out_target, payload)

                if args.packet:
                    print("\n---\n".join(prompts))
                elif not out_target:
                    payload = bundles[0] if len(bundles) == 1 else {"bundles": bundles}
                    print(json.dumps(payload, indent=2))
                return 0

            if args.map:
                res = propagate_landmarks(
                    backend,
                    max_hops=args.max_hops,
                    top_per_domain=args.top,
                    unnamed_only=not args.all_funcs,
                )
                if out_target:
                    dest = (
                        out_target
                        if out_target.lower().endswith(".json")
                        else os.path.join(out_target, f"six_degrees_map_{_safe_filename_part(res['binary'])}.json")
                    )
                    _write_bundle(dest, res)
                if args.packet:
                    import six_degrees_dump as sdd

                    print(sdd.build_dump_packet(res)["prompt"])
                elif not out_target:
                    print(json.dumps(res, indent=2))
                return 0

            if args.hunt is not None:
                res = hunt_keyword_neighborhood(
                    backend,
                    keywords=args.hunt,
                    max_hops=args.max_hops,
                    top_functions=args.top,
                    group_filter=args.group,
                )
                if out_target:
                    safe_kw = _safe_filename_part("_".join(res["keywords"])[:40])
                    dest = (
                        out_target
                        if out_target.lower().endswith(".json")
                        else os.path.join(out_target, f"six_degrees_hunt_{safe_kw}.json")
                    )
                    _write_bundle(dest, res)
                if args.packet:
                    import six_degrees_dump as sdd

                    print(sdd.build_dump_packet(res)["prompt"])
                elif not out_target:
                    print(json.dumps(res, indent=2))
                return 0
        finally:
            _cleanup_session_options()
    return 0


if __name__ == "__main__":
    if "currentProgram" in globals() and "currentAddress" in globals():
        run_in_ghidra(globals()["currentProgram"], globals()["currentAddress"])
    else:
        raise SystemExit(main())

"""
Six Degrees IDA — k-Hop Landmark & Probabilistic Context Extractor for IDA Pro
=============================================================================
Walks k degrees of separation (callers, callees, strings, imports, and struct
offsets) around the function at the current cursor, computes hop-decayed
probabilistic role scores, and exports a compact, token-efficient JSON bundle
for visual inspection or targeted AI analysis.

Usage inside IDA Pro:
  - Quick run:  File -> Script file... -> select six_degrees_ida.py
  - As plugin:  Copy six_degrees_ida.py (plus six_degrees_core.py, or build a
                single-file plugin via `python tools/bundle_ida_plugin.py`)
                into <IDA_DIR>/plugins/
                Press Ctrl+Shift+6 (or Edit -> Plugins -> Six Degrees Context)

Can also be imported/tested outside IDA using the built-in mock graph CLI:
  python six_degrees_ida.py --demo
"""

from __future__ import annotations

import json
import os
import re
import sys
from typing import Any, Dict, Iterable, List, Set, Tuple

# --- BEGIN CORE IMPORT (replaced by tools/bundle_ida_plugin.py) ---
if "__file__" in globals():
    _THIS_DIR = os.path.dirname(os.path.abspath(__file__))
    if _THIS_DIR and _THIS_DIR not in sys.path:
        sys.path.insert(0, _THIS_DIR)

from six_degrees_core import *  # noqa: E402,F401,F403
from six_degrees_core import (  # noqa: E402,F401
    _ACTIVE_ABI_PROFILE,
    _BASE_ABI_PROFILES,
    _BASE_DOMAIN_PATTERNS,
    _BASE_DOMAIN_SHORT_PREFIX,
    _BASE_DOMAIN_WEIGHTS,
    _NATIVE_DEMANGLER,
    _OVERLAY_STATE,
    _X86_REG_FAMILY,
    _clean_anchor_label,
    _extract_khop_graph,
    _is_framework_group,
    _load_csharp_stub_overlay,
    _match_keywords,
    _overlay_alias_count,
    _overlay_alias_names,
    _overlay_name,
    _overlay_string,
    _parse_ea_any,
    _rank_and_trim_facts,
    _record_overlay_symbol,
    _resolve_scan_strings,
    _select_overlay_keyword_matches,
    _strip_csharp_strings_and_comments,
)
# --- END CORE IMPORT (replaced by tools/bundle_ida_plugin.py) ---


# ---------------------------------------------------------------------------
# IDA Pro Integration (Loaded only when running inside IDA)
# ---------------------------------------------------------------------------
IN_IDA = False
try:
    import ida_entry
    import ida_funcs
    import ida_hexrays
    import ida_idaapi
    import ida_kernwin
    import ida_name
    import ida_nalt
    import ida_segment
    import ida_xref
    import idautils
    import idc

    IN_IDA = True
except ImportError:
    IN_IDA = False


def _ida_native_demangle(name: str) -> str | None:
    """Use IDA's native demangler to produce a compact symbol label."""
    try:
        flags = getattr(ida_name, "MNG_SHORT_FORM", 0)
        demangled = ida_name.demangle_name(name, flags)
        if demangled:
            head = demangled.split("(", 1)[0].strip()
            parts = head.split()
            if parts:
                return parts[-1][:120]
    except Exception:
        pass
    return None


if IN_IDA:
    set_native_demangler(_ida_native_demangle)


def _ida_is_import(ea: int) -> bool:
    seg = ida_segment.getseg(ea)
    if not seg:
        return False
    if seg.type == ida_segment.SEG_XTRN:
        return True
    seg_name = (ida_segment.get_segm_name(seg) or "").lower()
    if seg_name in (".plt", ".plt.got", ".plt.sec", ".idata", "__stubs"):
        return True
    return False


def _ida_clean_import_name(raw_name: str) -> str:
    """Normalize IDA import/thunk prefixes like __imp_, cs:, j_, or leading '.' and demangle C++ imports."""
    name = raw_name.strip()
    for prefix in ("__imp_", "cs:", "j_", "."):
        if name.startswith(prefix):
            name = name[len(prefix):]
    if name.startswith(("?", "_Z", "__Z")):
        return demangle_symbol_label(name)
    return name


def _ida_is_thunk_to_import(func) -> str | None:
    """If func is a thunk (e.g. ELF .plt or PE jump stub) pointing to an import, return its name."""
    if not func:
        return None
    if _ida_is_import(func.start_ea):
        return _ida_clean_import_name(ida_name.get_ea_name(func.start_ea) or "")
    if func.flags & ida_funcs.FUNC_THUNK:
        target = ida_funcs.calc_thunk_func_target(func)
        if isinstance(target, tuple):
            target = target[0]
        if target and target != ida_idaapi.BADADDR and _ida_is_import(target):
            return _ida_clean_import_name(ida_name.get_ea_name(target) or "")
    return None


def _ida_count_xrefs_capped(ea: int, cap: int = 512) -> int:
    """Count incoming xrefs to an address up to `cap` (fast even on huge binaries)."""
    eff_cap = min(cap, BUDGETS["max_xrefs_inspect"])
    count = 0
    for _ in iter_capped(idautils.XrefsTo(ea, 0), eff_cap):
        count += 1
    return max(1, count)


def _ida_read_string_literal(ea: int) -> str | None:
    """
    Read an ASCII/UTF-8 or UTF-16 (wide) string literal at `ea`.
    Respects IDA's detected string type first, then falls back to C / UTF-16.
    """
    def _decode(raw: bytes, encoding: str) -> str | None:
        if not raw:
            return None
        try:
            text = raw.decode(encoding, errors="ignore").strip("\x00 \t\r\n")
            if is_plausible_string(text):
                return text[:80]
        except Exception:
            pass
        return None

    str_type = idc.get_str_type(ea)
    if str_type is not None and str_type >= 0:
        raw = idc.get_strlit_contents(ea, -1, str_type)
        if raw:
            base_type = str_type & 0xFF
            if base_type in (
                getattr(ida_nalt, "STRTYPE_C_16", 1),
                getattr(ida_nalt, "STRTYPE_LEN2_16", 4),
                getattr(ida_nalt, "STRTYPE_LEN4_16", 7),
            ):
                decoded = _decode(raw, "utf-16-le")
                if decoded:
                    return decoded
            decoded = _decode(raw, "utf-8")
            if decoded:
                return decoded

    raw_c = idc.get_strlit_contents(ea, -1, ida_nalt.STRTYPE_C)
    if raw_c:
        decoded = _decode(raw_c, "utf-8")
        if decoded:
            return decoded

    raw_w = idc.get_strlit_contents(ea, -1, ida_nalt.STRTYPE_C_16)
    if raw_w:
        decoded = _decode(raw_w, "utf-16-le")
        if decoded:
            return decoded

    return None


def _ida_is_data_global(ea: int) -> bool:
    """Return True if `ea` points into a writable/static data segment (potential singleton/global)."""
    seg = ida_segment.getseg(ea)
    if not seg:
        return False
    if seg.type in (ida_segment.SEG_DATA, ida_segment.SEG_BSS):
        return True
    seg_name = (ida_segment.get_segm_name(seg) or "").lower()
    return seg_name in (".data", ".bss", ".data.rel.ro", "__data", "__bss")


def _ida_display_name(ea: int) -> str:
    """Return IDA's demangled symbol name, falling back to the loaded overlay if IDA only has unnamed symbols."""
    ida_nm = ida_name.get_ea_name(ea) or f"sub_{ea:X}"
    if is_unnamed_symbol(ida_nm):
        ov = _overlay_name(ea)
        if ov:
            return ov
        return ida_nm
    return demangle_symbol_label(ida_nm)


def _ida_resolve_slot_target_ea(slot_ea: int) -> int | None:
    """Resolve a deterministic 1-deref RIP/GOT/data slot address to a non-import function start."""
    for s_xref in iter_capped(idautils.XrefsFrom(slot_ea, 0), 8):
        target_ea = s_xref.to
        target_fn = ida_funcs.get_func(target_ea)
        if (
            target_fn
            and target_fn.start_ea == target_ea
            and not _ida_is_import(target_ea)
            and not _ida_is_thunk_to_import(target_fn)
        ):
            return target_fn.start_ea
    try:
        is_64 = False
        try:
            import ida_ida  # type: ignore

            is_64 = bool(ida_ida.inf_is_64bit())
        except Exception:
            is_64 = bool(ida_idaapi.get_inf_structure().is_64bit())
        ptr_size = 8 if is_64 else 4
        raw_ptr = idc.get_qword(slot_ea) if ptr_size == 8 else idc.get_wide_dword(slot_ea)
        if raw_ptr and raw_ptr != ida_idaapi.BADADDR:
            target_fn = ida_funcs.get_func(raw_ptr)
            if (
                target_fn
                and target_fn.start_ea == raw_ptr
                and not _ida_is_import(raw_ptr)
                and not _ida_is_thunk_to_import(target_fn)
            ):
                return target_fn.start_ea
    except Exception:
        pass
    return None


def _ida_extract_function_facts(
    func_ea: int,
    include_pseudocode: bool = False,
    caller_cap: int = 64,
    max_insns: int = 1500,
) -> Dict[str, Any]:
    """Extract strings, imports, struct offsets, shared globals, indirect cliffs, and optional pseudocode."""
    func = ida_funcs.get_func(func_ea)
    name = _ida_display_name(func_ea)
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

    def _record_import(imp_name: str, imp_ea: int) -> None:
        if not imp_name:
            return
        imports.append(imp_name)
        if imp_name not in import_xrefs:
            import_xrefs[imp_name] = _ida_count_xrefs_capped(imp_ea)

    if func:
        for xref in iter_capped(idautils.XrefsTo(func.start_ea, 0), BUDGETS["max_xrefs_inspect"]):
            if xref.iscode:
                caller_fn = ida_funcs.get_func(xref.frm)
                if caller_fn and caller_fn.start_ea != func.start_ea:
                    callers.add(caller_fn.start_ea)
                    if len(callers) > caller_cap:
                        break

        for head in iter_capped(idautils.FuncItems(func.start_ea), max_insns):
            disasm = idc.GetDisasm(head) or ""
            disasm_lines.append(disasm)
            call_kind = classify_call_site(disasm)
            resolved_here = False

            for xref in idautils.XrefsFrom(head, 0):
                target = xref.to
                if xref.iscode:
                    callee_fn = ida_funcs.get_func(target)
                    if callee_fn and callee_fn.start_ea != func.start_ea:
                        imp_name = _ida_is_thunk_to_import(callee_fn)
                        if imp_name:
                            _record_import(imp_name, callee_fn.start_ea)
                            resolved_here = True
                        else:
                            callees.add(callee_fn.start_ea)
                            resolved_here = True
                            if call_kind == "tail_jmp" and callee_fn.start_ea == target:
                                callee_edge_types.setdefault(callee_fn.start_ea, "tail_call")
                            elif call_kind == "rip_slot" and callee_fn.start_ea == target:
                                callee_edge_types.setdefault(callee_fn.start_ea, "slot_call")
                            elif call_kind == "direct":
                                callee_edge_types[callee_fn.start_ea] = "calls"
                    elif _ida_is_import(target):
                        imp_name = _ida_clean_import_name(ida_name.get_ea_name(target) or "")
                        _record_import(imp_name, target)
                        resolved_here = True
                else:
                    if _ida_is_import(target):
                        imp_name = _ida_clean_import_name(ida_name.get_ea_name(target) or "")
                        _record_import(imp_name, target)
                        resolved_here = True
                        continue
                    if call_kind == "rip_slot":
                        slot_target = _ida_resolve_slot_target_ea(target)
                        if slot_target and slot_target != func.start_ea:
                            callees.add(slot_target)
                            callee_edge_types.setdefault(slot_target, "slot_call")
                            resolved_here = True
                            continue
                    ov_str = _overlay_string(target)
                    if ov_str:
                        strings.append(ov_str[:80])
                        continue
                    decoded = _ida_read_string_literal(target)
                    if decoded:
                        strings.append(decoded)
                    elif _ida_is_data_global(target):
                        gname = _ida_display_name(target)
                        glabel = f"{gname} (0x{target:X})"
                        globals_touched.add(glabel)
                        global_eas[glabel] = int(target)
                        if glabel not in global_xrefs:
                            global_xrefs[glabel] = _ida_count_xrefs_capped(
                                target, cap=GLOBAL_UBIQUITY_XREFS + 1
                            )
                    else:
                        cb_fn = ida_funcs.get_func(target)
                        if (
                            cb_fn
                            and cb_fn.start_ea == target
                            and target != func.start_ea
                            and not _ida_is_import(target)
                            and not _ida_is_thunk_to_import(cb_fn)
                        ):
                            callback_targets.add(cb_fn.start_ea)

            if call_kind in ("indirect_mem", "indirect_reg") and not resolved_here:
                indirect_cliffs += 1
                if len(indirect_sites) < 5:
                    indirect_sites.append(f"0x{head:X}")

    offset_facts = extract_offset_facts(disasm_lines)

    pseudocode = None
    if include_pseudocode and func and ida_hexrays.init_hexrays_plugin():
        try:
            cfunc = ida_hexrays.decompile(func.start_ea)
            if cfunc:
                pseudocode = str(cfunc)[:1800]
        except Exception:
            pseudocode = None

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


def _ida_resolve_plt_seed_ea(ea: int) -> int:
    """
    On ELF binaries, enum_import_names returns the `extern` (SEG_XTRN) address,
    which is only referenced by the `.plt` thunk. Resolving to the `.plt` stub
    gives accurate caller xref counts (IDF) and full 2-hop propagation reach.
    """
    seg = ida_segment.getseg(ea)
    if not seg or seg.type != ida_segment.SEG_XTRN:
        return ea
    for xr in iter_capped(idautils.XrefsTo(ea, 0), BUDGETS["max_xrefs_inspect"]):
        fn = ida_funcs.get_func(xr.frm)
        if fn and (_ida_is_import(fn.start_ea) or (fn.flags & ida_funcs.FUNC_THUNK)):
            return fn.start_ea
    return ea


class IdaBackend:
    """`BinaryBackend` adapter backed by IDA Pro / idalib APIs."""

    def binary_name(self) -> str:
        return ida_nalt.get_root_filename() or "binary"

    def binary_size(self) -> int:
        input_path = ida_nalt.get_input_file_path() or ""
        try:
            if input_path and os.path.isfile(input_path):
                return os.path.getsize(input_path)
        except OSError:
            pass
        try:
            import ida_loader  # type: ignore

            idb_path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB) or ""
            if idb_path and os.path.isfile(idb_path):
                return os.path.getsize(idb_path)
        except Exception:
            pass
        try:
            total = 0
            for seg_ea in idautils.Segments():
                seg = ida_segment.getseg(seg_ea)
                if seg:
                    total += int(seg.end_ea - seg.start_ea)
            return total
        except Exception:
            return 0

    def display_name(self, ea: int) -> str:
        return _ida_display_name(ea)

    def function_start(self, ea: int) -> int | None:
        fn = ida_funcs.get_func(ea)
        return fn.start_ea if fn else None

    def function_facts(self, ea: int, include_pseudocode: bool = False) -> Dict[str, Any]:
        return _ida_extract_function_facts(ea, include_pseudocode=include_pseudocode)

    def callers(self, ea: int, limit: int) -> List[int]:
        callers: List[int] = []
        seen_c: Set[int] = set()
        for xr in iter_capped(idautils.XrefsTo(ea, 0), BUDGETS["max_xrefs_inspect"]):
            fn = ida_funcs.get_func(xr.frm)
            if not fn or fn.start_ea == ea or fn.start_ea in seen_c:
                continue
            fname = ida_name.get_ea_name(fn.start_ea) or f"sub_{fn.start_ea:X}"
            if is_crt_boilerplate(fname):
                continue
            seen_c.add(fn.start_ea)
            callers.append(fn.start_ea)
            if len(callers) >= limit:
                break
        return callers

    def is_thunk(self, ea: int) -> bool:
        fn = ida_funcs.get_func(ea)
        return bool(fn and (_ida_is_import(ea) or (fn.flags & ida_funcs.FUNC_THUNK)))

    def count_xrefs(self, ea: int, cap: int) -> int:
        eff_cap = min(cap, BUDGETS["max_xrefs_inspect"])
        cnt = 0
        for _ in iter_capped(idautils.XrefsTo(ea, 0), eff_cap):
            cnt += 1
        return cnt

    def segment_name(self, ea: int) -> str:
        seg = ida_segment.getseg(ea)
        return ida_segment.get_segm_name(seg) if seg else "unknown"

    def iter_import_seeds(self) -> Iterable[Tuple[int, str, str, str]]:
        seeds: List[Tuple[int, str, str, str]] = []
        nimps = ida_nalt.get_import_module_qty()
        for i in range(nimps):
            mod_name = ida_nalt.get_import_module_name(i) or f"mod_{i}"

            def _imp_cb(ea: int, name: str, ordinal: int, _mod: str = mod_name) -> bool:
                if ea == ida_idaapi.BADADDR:
                    seeds.append((0, "", _mod, "import"))
                    return True
                resolved_ea = _ida_resolve_plt_seed_ea(ea) if name else ea
                clean = _ida_clean_import_name(name) if name else ""
                seeds.append((resolved_ea, clean, _mod, "import"))
                return True

            ida_nalt.enum_import_names(i, _imp_cb)

        for i in range(ida_entry.get_entry_qty()):
            ord_ = ida_entry.get_entry_ordinal(i)
            ea = ida_entry.get_entry(ord_)
            name = ida_entry.get_entry_name(ord_) or ""
            if ea == ida_idaapi.BADADDR:
                seeds.append((0, "", "export", "export"))
            else:
                seeds.append((ea, _ida_clean_import_name(name) if name else "", "export", "export"))
        return seeds

    def iter_named_symbols(self) -> Iterable[Tuple[int, str]]:
        cap = BUDGETS["max_named_symbols_scan"]
        yielded = 0
        for ea, name in idautils.Names():
            if not name or is_unnamed_symbol(name):
                continue
            yield (_ida_resolve_plt_seed_ea(ea), name)
            yielded += 1
            if yielded >= cap:
                break

    def iter_strings(self, limit: int) -> Iterable[Tuple[int, str]]:
        for s in iter_capped(idautils.Strings(), limit):
            yield (s.ea, str(s))

    def strings_cache_ready(self) -> bool:
        try:
            import ida_strlist  # type: ignore

            return bool(ida_strlist.get_strlist_qty() > 0)
        except Exception:
            return False

    def global_accessors(self, global_ea: int, limit: int) -> List[int]:
        accessors: List[int] = []
        seen_a: Set[int] = set()
        for xr in iter_capped(idautils.XrefsTo(global_ea, 0), BUDGETS["max_xrefs_inspect"]):
            fn = ida_funcs.get_func(xr.frm)
            if not fn or fn.start_ea in seen_a:
                continue
            fname = ida_name.get_ea_name(fn.start_ea) or f"sub_{fn.start_ea:X}"
            if is_crt_boilerplate(fname):
                continue
            seen_a.add(fn.start_ea)
            accessors.append(fn.start_ea)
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
        # Conservative static resolution: only return verified function pointers
        # from referenced vtable-like data blocks if statically resolvable.
        return []


def extract_khop_from_ida(
    root_ea: int,
    max_hops: int = 2,
    max_nodes: int = 35,
    max_hub_callers: int = 60,
    skip_crt: bool = True,
    adaptive_max_hops: int = 3,
    data_bridge_max_xrefs: int = 0,
    follow_callbacks: bool = False,
    follow_vtable_targets: bool = False,
    max_vtable_targets: int = 4,
) -> Dict[str, Any]:
    """
    BFS up to max_hops around root_ea inside IDA Pro.
    If no domain landmarks are found within max_hops and the node budget has room,
    adaptively expands up to adaptive_max_hops to reach the nearest landmark.
    """
    return extract_khop(
        IdaBackend(),
        root_ea,
        max_hops=max_hops,
        max_nodes=max_nodes,
        max_hub_callers=max_hub_callers,
        skip_crt=skip_crt,
        adaptive_max_hops=adaptive_max_hops,
        data_bridge_max_xrefs=data_bridge_max_xrefs,
        follow_callbacks=follow_callbacks,
        follow_vtable_targets=follow_vtable_targets,
        max_vtable_targets=max_vtable_targets,
    )


def collect_landmark_seeds_from_ida(
    min_weight: float = 0.12,
    max_seeds_per_domain: int = 40,
    include_exports: bool = True,
) -> Dict[str, Any]:
    """Whole-binary landmark seed discovery inside IDA Pro."""
    return collect_landmark_seeds(
        IdaBackend(),
        min_weight=min_weight,
        max_seeds_per_domain=max_seeds_per_domain,
        include_exports=include_exports,
    )


def propagate_landmarks_from_ida(
    max_hops: int = 2,
    hop_decay: float = 0.5,
    caller_cap: int = 64,
    max_hub_callers: int = 60,
    top_per_domain: int = 15,
    unnamed_only: bool = True,
) -> Dict[str, Any]:
    """Reverse Six Degrees outward 2-hop propagation inside IDA Pro."""
    return propagate_landmarks(
        IdaBackend(),
        max_hops=max_hops,
        hop_decay=hop_decay,
        caller_cap=caller_cap,
        max_hub_callers=max_hub_callers,
        top_per_domain=top_per_domain,
        unnamed_only=unnamed_only,
    )


def hunt_keyword_neighborhood_from_ida(
    keywords: List[str] | str,
    max_anchors: int = 25,
    max_hops: int = 2,
    hop_decay: float = 0.5,
    caller_cap: int = 64,
    top_functions: int = 15,
    scan_strings: bool | None = None,
    max_string_scan: int = 60000,
    group_filter: str | None = None,
    prefer_app_code: bool = True,
) -> Dict[str, Any]:
    """Goal-directed RE data hunt inside IDA Pro."""
    return hunt_keyword_neighborhood(
        IdaBackend(),
        keywords=keywords,
        max_anchors=max_anchors,
        max_hops=max_hops,
        hop_decay=hop_decay,
        caller_cap=caller_cap,
        top_functions=top_functions,
        scan_strings=scan_strings,
        max_string_scan=max_string_scan,
        group_filter=group_filter,
        prefer_app_code=prefer_app_code,
    )


def run_in_ida(max_hops: int = 2) -> None:
    ea = idc.get_screen_ea()
    try:
        bundle = extract_khop_from_ida(ea, max_hops=max_hops)
    except Exception as exc:
        ida_kernwin.msg(f"[SixDegrees] Error: {exc}\n")
        return

    out_dir = os.path.dirname(ida_nalt.get_input_file_path() or os.getcwd())
    root_name = bundle["nodes"][0]["name"] if bundle["nodes"] else "func"
    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", root_name)
    out_path = os.path.join(out_dir, f"six_degrees_{safe_name}.json")

    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(bundle, fh, indent=2)

    eff_hops = bundle.get("effective_hops", max_hops)
    hop_label = f"{eff_hops} (adaptive)" if bundle.get("adaptive_expanded") else str(eff_hops)
    conf = bundle["summary"].get("confidence", "unknown").upper()
    raw_sc = bundle["summary"].get("total_raw_score", 0.0)
    ida_kernwin.msg("\n================ SIX DEGREES CONTEXT ================\n")
    ida_kernwin.msg(
        f"Root: {root_name} ({bundle['root']}) | Nodes: {bundle['summary']['node_count']} "
        f"| Hops: {hop_label} | Confidence: {conf} (raw={raw_sc:.2f})\n"
    )
    ida_kernwin.msg("Probabilistic Role Inference:\n")
    for role in bundle["summary"]["top_roles"]:
        pct = role["probability"] * 100.0
        ev = ", ".join(role["evidence"][:3])
        ida_kernwin.msg(f"  - {role['domain']:26s} {pct:5.1f}%   [{ev}]\n")
    if bundle["summary"]["shared_offsets"]:
        ida_kernwin.msg("Shared Struct Offsets in Neighborhood:\n")
        for item in bundle["summary"]["shared_offsets"][:6]:
            ida_kernwin.msg(f"  - +{item['offset']:6s} -> {', '.join(item['touched_by'][:3])}\n")
    if bundle["summary"].get("shared_globals"):
        ida_kernwin.msg("Shared Globals in Neighborhood:\n")
        for item in bundle["summary"]["shared_globals"][:6]:
            ida_kernwin.msg(f"  - {item['global']} -> {', '.join(item['touched_by'][:3])}\n")
    local_sug = bundle["summary"].get("local_suggestion", {})
    if local_sug:
        ida_kernwin.msg(f"Local Suggestion ($0): name={local_sug.get('suggested_name')} | solved_locally={local_sug.get('solved_locally')}\n")
        if local_sug.get("needs_ai"):
            pack = build_ai_prompt_pack(bundle)
            ida_kernwin.msg(
                f"AI Escalation Optional: reasons={local_sug.get('ai_reasons')} "
                f"(compact prompt ~{pack['estimated_tokens']} tokens)\n"
            )
    ida_kernwin.msg(f"Exported compact AI/Visualizer JSON -> {out_path}\n")
    ida_kernwin.msg("=====================================================\n")


def run_map_in_ida(
    max_hops: int = 2,
    top_per_domain: int = 15,
    unnamed_only: bool = True,
) -> str | None:
    """Run Reverse Six Degrees across the entire binary, print a summary table, and export JSON."""
    try:
        map_bundle = propagate_landmarks_from_ida(
            max_hops=max_hops,
            top_per_domain=top_per_domain,
            unnamed_only=unnamed_only,
        )
    except Exception as exc:
        ida_kernwin.msg(f"[SixDegrees Map] Error: {exc}\n")
        return None

    out_dir = os.path.dirname(ida_nalt.get_input_file_path() or os.getcwd())
    safe_bin = re.sub(r"[^A-Za-z0-9_.-]+", "_", map_bundle["binary"])
    out_path = os.path.join(out_dir, f"six_degrees_map_{safe_bin}.json")

    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(map_bundle, fh, indent=2)

    s = map_bundle["summary"]
    segs = ", ".join(f"{k}:{v}" for k, v in s["segment_breakdown"].items())
    ida_kernwin.msg("\n============ SIX DEGREES WHOLE-BINARY MAP ============\n")
    ida_kernwin.msg(
        f"Binary: {map_bundle['binary']} | Seeds: {s['seeds_used']} "
        f"| Mapped: {s['mapped_functions_total']} | Segments: [{segs}]\n"
    )
    for dom, items in map_bundle["top_by_domain"].items():
        total_dom = s["domain_candidate_counts"].get(dom, len(items))
        ida_kernwin.msg(f"\n[{dom}] ({total_dom} unnamed candidates)\n")
        for fn in items[:5]:
            pct = fn["probability"] * 100.0
            conf = fn["confidence"].upper()
            ev = ", ".join(fn["evidence"][:2])
            ida_kernwin.msg(
                f"  {fn['name']:18s} ({fn['segment']:8s}) {pct:5.1f}% [{conf:6s}]  {ev}\n"
            )
    ida_kernwin.msg(f"\nExported whole-binary subsystem map -> {out_path}\n")
    ida_kernwin.msg("======================================================\n")
    return out_path


# ---------------------------------------------------------------------------
# Stage 3 (Step 3.3): Safe, Opt-In IDA Annotation Applier (Local or AI)
# ---------------------------------------------------------------------------
def apply_annotations_to_ida(
    annotations: List[Dict[str, Any]],
    dry_run: bool = True,
    rename_unnamed: bool = True,
    set_comments: bool = True,
) -> Dict[str, Any]:
    """
    Safely apply deterministic (Stage 3.1) or AI-returned (Stage 3.2) function
    names and repeatable comments back into IDA Pro.

    Guardrails:
      - dry_run=True by default (preview planned changes without mutating IDB).
      - Never overwrites user-named functions (only renames unnamed symbols).
      - Idempotent comments (skips if '[SixDegrees]' is already present).
    """
    planned: List[Dict[str, Any]] = []
    applied_renames = 0
    applied_comments = 0
    skipped = 0

    for item in annotations:
        raw_ea = item.get("id") or item.get("ea")
        if raw_ea is None:
            skipped += 1
            continue
        ea = int(raw_ea, 16) if isinstance(raw_ea, str) else int(raw_ea)
        func = ida_funcs.get_func(ea)
        if not func:
            skipped += 1
            continue
        start_ea = func.start_ea
        cur_name = ida_name.get_ea_name(start_ea) or f"sub_{start_ea:X}"

        entry: Dict[str, Any] = {"ea": f"0x{start_ea:X}", "current_name": cur_name, "actions": []}

        sug_name = item.get("suggested_name")
        if rename_unnamed and sug_name and is_unnamed_symbol(cur_name):
            safe_name = re.sub(r"[^A-Za-z0-9_]+", "_", str(sug_name)).strip("_")
            if safe_name and safe_name[0].isdigit():
                safe_name = "sd_" + safe_name
            if safe_name and safe_name != cur_name:
                if dry_run:
                    entry["actions"].append(f"rename -> {safe_name}")
                else:
                    if ida_name.set_name(start_ea, safe_name, ida_name.SN_NOWARN):
                        applied_renames += 1
                        entry["actions"].append(f"renamed -> {safe_name}")
                    else:
                        entry["actions"].append(f"rename_skipped_collision({safe_name})")

        cmt = item.get("comment") or item.get("summary_comment")
        struct_fields = item.get("struct_fields")
        if struct_fields and isinstance(struct_fields, dict):
            fields_txt = ", ".join(f"+{k}={v}" for k, v in list(struct_fields.items())[:6])
            cmt = f"{cmt} | fields: {fields_txt}" if cmt else f"[SixDegrees] fields: {fields_txt}"

        if set_comments and cmt:
            if not cmt.startswith("[SixDegrees]"):
                cmt = f"[SixDegrees] {cmt}"
            existing = ida_funcs.get_func_cmt(func, True) or ""
            if "[SixDegrees]" not in existing:
                new_cmt = f"{existing}\n{cmt}".strip() if existing else cmt
                if dry_run:
                    entry["actions"].append(f"comment -> {cmt}")
                else:
                    if ida_funcs.set_func_cmt(func, new_cmt, True):
                        applied_comments += 1
                        entry["actions"].append(f"commented -> {cmt}")

        if entry["actions"]:
            planned.append(entry)
        else:
            skipped += 1

    return {
        "dry_run": dry_run,
        "planned_or_applied_count": len(planned),
        "applied_renames": applied_renames,
        "applied_comments": applied_comments,
        "skipped": skipped,
        "items": planned,
    }


def apply_local_map_annotations_in_ida(
    min_confidence: str = "high",
    dry_run: bool = True,
    max_hops: int = 2,
) -> Dict[str, Any]:
    """
    Zero-AI batch helper: run Reverse Six Degrees and preview (dry_run=True) or
    apply (dry_run=False) deterministic names & comments for high-confidence sub_* functions.
    """
    allowed = {"high"} if min_confidence == "high" else {"high", "medium"}
    map_bundle = propagate_landmarks_from_ida(max_hops=max_hops, top_per_domain=30, unnamed_only=True)
    candidates: List[Dict[str, Any]] = []
    for items in map_bundle["top_by_domain"].values():
        for fn in items:
            if fn.get("confidence") in allowed and fn.get("solved_locally"):
                candidates.append(fn)
    return apply_annotations_to_ida(candidates, dry_run=dry_run)


def run_hunt_dialog_in_ida() -> str | None:
    """Interactive IDA dialog (Ctrl+Shift+8) for goal-directed keyword hunting."""
    raw = ida_kernwin.ask_str("", 0, "Six Degrees Keyword Hunt (comma or space separated):")
    if not raw or not raw.strip():
        return None
    try:
        res = hunt_keyword_neighborhood_from_ida(raw.strip())
    except Exception as exc:
        ida_kernwin.msg(f"[SixDegrees Hunt] Error: {exc}\n")
        return None

    out_dir = os.path.dirname(ida_nalt.get_input_file_path() or os.getcwd())
    safe_kw = re.sub(r"[^A-Za-z0-9_.-]+", "_", "_".join(res["keywords"])[:40])
    out_path = os.path.join(out_dir, f"six_degrees_hunt_{safe_kw}.json")
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=2)

    ida_kernwin.msg("\n============ SIX DEGREES KEYWORD HUNT ============\n")
    ida_kernwin.msg(
        f"Keywords: {', '.join(res['keywords'])} | Anchors: {res['anchors_found']} "
        f"| Reached: {res['total_functions_reached']}\n"
    )
    for fn in res["top_functions"][:10]:
        ev = ", ".join(fn["evidence"][:2])
        ida_kernwin.msg(f"  {fn['name']:36s} ({fn['id']}) score={fn['score']:.2f}  [{ev}]\n")
    if res.get("shared_globals"):
        ida_kernwin.msg("Shared Globals:\n")
        for g in res["shared_globals"][:5]:
            ida_kernwin.msg(f"  - {g['global']} -> {', '.join(g['touched_by'][:3])}\n")
    ida_kernwin.msg(f"Exported hunt JSON -> {out_path}\n")
    ida_kernwin.msg("==================================================\n")
    return out_path


def run_load_overlay_dialog_in_ida() -> Dict[str, Any] | None:
    """Interactive file picker to load an external symbol/metadata overlay into memory."""
    path = ida_kernwin.ask_file(
        False,
        "*.cs;*.json",
        "Select Symbol Overlay (il2cpp.cs, dump.cs, il2cpp.json, script.json, generic JSON)",
    )
    if not path:
        return None
    try:
        img_base = ida_nalt.get_imagebase() or 0
        info = load_symbol_overlay(path, image_base=img_base)
        ida_kernwin.msg(
            f"[SixDegrees] Loaded overlay ({info['format']}): "
            f"{info['symbols_loaded']} symbols, {info['strings_loaded']} strings from {path}\n"
        )
        return info
    except Exception as exc:
        ida_kernwin.msg(f"[SixDegrees] Failed to load overlay: {exc}\n")
        return None


def run_load_domain_pack_dialog_in_ida() -> Dict[str, Any] | None:
    """Interactive file picker to load a custom JSON domain keyword pack."""
    path = ida_kernwin.ask_file(False, "*.json", "Select Custom Six Degrees Domain Pack JSON")
    if not path:
        return None
    try:
        info = load_domain_pack(path)
        ida_kernwin.msg(
            f"[SixDegrees] Loaded domain pack: {', '.join(info['domains_loaded'])} "
            f"(total domains={info['total_domains']})\n"
        )
        return info
    except Exception as exc:
        ida_kernwin.msg(f"[SixDegrees] Failed to load domain pack: {exc}\n")
        return None


def run_load_abi_profile_dialog_in_ida() -> Dict[str, Any] | None:
    """Interactive file picker to load custom runtime ABI vtable descriptors."""
    path = ida_kernwin.ask_file(False, "*.json", "Select Custom Six Degrees ABI Profile JSON")
    if not path:
        return None
    try:
        loaded = load_abi_profile(path)
        if len(loaded) == 1:
            set_active_abi_profile(loaded[0])
        ida_kernwin.msg(
            f"[SixDegrees] Loaded ABI profile(s): {', '.join(loaded)} "
            f"(active={get_active_abi_profile()})\n"
        )
        return {"loaded": loaded, "active": get_active_abi_profile()}
    except Exception as exc:
        ida_kernwin.msg(f"[SixDegrees] Failed to load ABI profile: {exc}\n")
        return None


if IN_IDA:
    class _SixDegreesMapAction(ida_kernwin.action_handler_t):
        def activate(self, ctx):
            run_map_in_ida(max_hops=2)
            return 1

        def update(self, ctx):
            return ida_kernwin.AST_ENABLE_ALWAYS

    class _SixDegreesHuntAction(ida_kernwin.action_handler_t):
        def activate(self, ctx):
            run_hunt_dialog_in_ida()
            return 1

        def update(self, ctx):
            return ida_kernwin.AST_ENABLE_ALWAYS

    class _SixDegreesOverlayAction(ida_kernwin.action_handler_t):
        def activate(self, ctx):
            run_load_overlay_dialog_in_ida()
            return 1

        def update(self, ctx):
            return ida_kernwin.AST_ENABLE_ALWAYS

    class _SixDegreesDomainPackAction(ida_kernwin.action_handler_t):
        def activate(self, ctx):
            run_load_domain_pack_dialog_in_ida()
            return 1

        def update(self, ctx):
            return ida_kernwin.AST_ENABLE_ALWAYS

    class _SixDegreesAbiProfileAction(ida_kernwin.action_handler_t):
        def activate(self, ctx):
            run_load_abi_profile_dialog_in_ida()
            return 1

        def update(self, ctx):
            return ida_kernwin.AST_ENABLE_ALWAYS

    class SixDegreesPlugin(ida_idaapi.plugin_t):
        flags = ida_idaapi.PLUGIN_KEEP
        comment = "k-Hop Landmark & Probabilistic Context Extractor"
        help = (
            "Extracts a compact k-hop subgraph (Ctrl+Shift+6), whole-binary subsystem map "
            "(Ctrl+Shift+7), or keyword hunt (Ctrl+Shift+8)."
        )
        wanted_name = "Six Degrees Context"
        wanted_hotkey = "Ctrl-Shift-6"
        _MAP_ACTION = "six_degrees:whole_binary_map"
        _HUNT_ACTION = "six_degrees:keyword_hunt"
        _OVERLAY_ACTION = "six_degrees:load_overlay"
        _DOMAIN_PACK_ACTION = "six_degrees:load_domain_pack"
        _ABI_PROFILE_ACTION = "six_degrees:load_abi_profile"

        def init(self):
            actions = [
                (
                    self._MAP_ACTION,
                    "Six Degrees: Whole-Binary Subsystem Map",
                    _SixDegreesMapAction(),
                    "Ctrl-Shift-7",
                    "Run Reverse Six Degrees across all imports/exports to map unnamed sub_* functions by domain",
                ),
                (
                    self._HUNT_ACTION,
                    "Six Degrees: Keyword Hunt...",
                    _SixDegreesHuntAction(),
                    "Ctrl-Shift-8",
                    "Search overlay/symbols/strings for keywords and rank converging functions",
                ),
                (
                    self._OVERLAY_ACTION,
                    "Six Degrees: Load Symbol Overlay...",
                    _SixDegreesOverlayAction(),
                    "",
                    "Load an external il2cpp.cs / dump.cs / il2cpp.json / script.json overlay into memory",
                ),
                (
                    self._DOMAIN_PACK_ACTION,
                    "Six Degrees: Load Custom Domain Pack...",
                    _SixDegreesDomainPackAction(),
                    "",
                    "Extend behavioral domain scoring from an external JSON pack",
                ),
                (
                    self._ABI_PROFILE_ACTION,
                    "Six Degrees: Load Runtime ABI Profile...",
                    _SixDegreesAbiProfileAction(),
                    "",
                    "Load custom vtable stride/header ABI descriptors from JSON",
                ),
            ]
            for act_id, label, handler, hotkey, tooltip in actions:
                try:
                    desc = ida_kernwin.action_desc_t(act_id, label, handler, hotkey, tooltip)
                    ida_kernwin.register_action(desc)
                    ida_kernwin.attach_action_to_menu("Edit/Plugins/", act_id, ida_kernwin.SETMENU_APP)
                except Exception:
                    pass
            return ida_idaapi.PLUGIN_OK

        def run(self, arg):
            run_in_ida(max_hops=2)

        def term(self):
            for act_id in (
                self._MAP_ACTION,
                self._HUNT_ACTION,
                self._OVERLAY_ACTION,
                self._DOMAIN_PACK_ACTION,
                self._ABI_PROFILE_ACTION,
            ):
                try:
                    ida_kernwin.unregister_action(act_id)
                except Exception:
                    pass

    def PLUGIN_ENTRY():
        return SixDegreesPlugin()


if __name__ == "__main__":
    if IN_IDA:
        run_in_ida(max_hops=2)
    else:
        run_demo_cli()

"""Reusable test fakes for Six Degrees offline tests."""

from __future__ import annotations

from typing import Any, Callable, Dict, Iterable, List, Tuple


def make_callbacks(
    graph: Dict[int, Dict[str, Any]],
) -> Tuple[Callable[[int, bool], Dict[str, Any]], Callable[[int], str]]:
    """Build (get_facts_fn, get_name_fn) callbacks backed by an in-memory graph dict."""

    def get_name(ea: int) -> str:
        return graph[ea]["name"]

    def get_facts(ea: int, include_pseudocode: bool = False) -> Dict[str, Any]:
        g = graph[ea]
        return {
            "id": f"0x{ea:X}",
            "ea": ea,
            "name": g["name"],
            "strings": list(g.get("strings", [])),
            "imports": list(g.get("imports", [])),
            "import_xrefs": dict(g.get("import_xrefs", {})),
            "offsets": list(g.get("offsets", [])),
            "vtable_slots": list(g.get("vtable_slots", [])),
            "globals": list(g.get("globals", [])),
            "global_xrefs": dict(g.get("global_xrefs", {})),
            "global_eas": dict(g.get("global_eas", {})),
            "callback_targets": list(g.get("callback_targets", [])),
            "callers": list(g.get("callers", [])),
            "callees": list(g.get("callees", [])),
            "callee_edge_types": dict(g.get("callee_edge_types", {})),
            "caller_count": g.get("caller_count", len(g.get("callers", []))),
            "icf_aliases": g.get("icf_aliases", 0),
            "indirect_cliffs": g.get("indirect_cliffs", 0),
            "indirect_sites": list(g.get("indirect_sites", [])),
            "pseudocode": g.get("pseudocode") if include_pseudocode else None,
        }

    return get_facts, get_name


class FakeBackend:
    """In-memory `BinaryBackend` implementation for offline testing of core algorithms."""

    def __init__(
        self,
        graph: Dict[int, Dict[str, Any]],
        binary_name: str = "fake.dll",
        binary_size: int = 1024,
        import_seeds: List[Tuple[int, str, str, str]] | None = None,
        named_symbols: List[Tuple[int, str]] | None = None,
        strings: List[Tuple[int, str]] | None = None,
        xref_counts: Dict[int, int] | None = None,
        string_callers: Dict[int, List[int]] | None = None,
        strings_cache_ready: bool = True,
        global_accessors: Dict[int, List[int]] | None = None,
        vtable_targets: Dict[Tuple[int, str], List[Tuple[int, str]]] | None = None,
    ) -> None:
        self._graph = graph
        self._binary_name = binary_name
        self._binary_size = binary_size
        self._import_seeds = import_seeds
        self._named_symbols = named_symbols
        self._strings = list(strings or [])
        self._xref_counts = dict(xref_counts or {})
        self._string_callers = dict(string_callers or {})
        self._strings_cache_ready = strings_cache_ready
        self._global_accessors = {int(k): list(v) for k, v in (global_accessors or {}).items()}
        self._vtable_targets = {tuple(k): list(v) for k, v in (vtable_targets or {}).items()}
        self._get_facts, self._get_name = make_callbacks(graph)

    def binary_name(self) -> str:
        return self._binary_name

    def binary_size(self) -> int:
        return self._binary_size

    def display_name(self, ea: int) -> str:
        if ea in self._graph:
            return self._get_name(ea)
        return f"sub_{ea:X}"

    def function_start(self, ea: int) -> int | None:
        return ea if ea in self._graph else None

    def function_facts(self, ea: int, include_pseudocode: bool = False) -> Dict[str, Any]:
        return self._get_facts(ea, include_pseudocode)

    def callers(self, ea: int, limit: int) -> List[int]:
        if ea in self._graph:
            raw = list(self._graph[ea].get("callers", []))
        elif ea in self._string_callers:
            raw = list(self._string_callers[ea])
        else:
            raw = []
        return raw[:limit]

    def is_thunk(self, ea: int) -> bool:
        g = self._graph.get(ea)
        return bool(g and (g.get("is_thunk") or g.get("is_import")))

    def count_xrefs(self, ea: int, cap: int) -> int:
        if ea in self._xref_counts:
            return min(cap, self._xref_counts[ea])
        if ea in self._graph:
            return min(cap, len(self._graph[ea].get("callers", [])))
        if ea in self._string_callers:
            return min(cap, len(self._string_callers[ea]))
        return 0

    def segment_name(self, ea: int) -> str:
        g = self._graph.get(ea)
        return str(g.get("segment", ".text")) if g else "unknown"

    def iter_import_seeds(self) -> Iterable[Tuple[int, str, str, str]]:
        if self._import_seeds is not None:
            return list(self._import_seeds)
        seeds: List[Tuple[int, str, str, str]] = []
        for ea, g in self._graph.items():
            if g.get("is_import"):
                seeds.append((ea, g["name"], g.get("module", "import"), "import"))
            elif g.get("is_export"):
                seeds.append((ea, g["name"], "export", "export"))
        return seeds

    def iter_named_symbols(self) -> Iterable[Tuple[int, str]]:
        if self._named_symbols is not None:
            return list(self._named_symbols)
        return [(ea, g["name"]) for ea, g in self._graph.items() if g.get("name")]

    def iter_strings(self, limit: int) -> Iterable[Tuple[int, str]]:
        return self._strings[:limit]

    def strings_cache_ready(self) -> bool:
        return self._strings_cache_ready

    def global_accessors(self, global_ea: int, limit: int) -> List[int]:
        return list(self._global_accessors.get(int(global_ea), []))[:limit]

    def resolve_vtable_targets(
        self,
        func_ea: int,
        slot: Dict[str, Any],
        profile: str,
        limit: int,
    ) -> List[Tuple[int, str]]:
        slot_off = str(slot.get("offset", ""))
        targets = self._vtable_targets.get((int(func_ea), slot_off))
        if targets is None and slot.get("offset_int") is not None:
            norm_off = f"0x{int(slot['offset_int']):X}"
            targets = self._vtable_targets.get((int(func_ea), norm_off))
        return list(targets or [])[:limit]

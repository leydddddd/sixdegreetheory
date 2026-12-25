"""Reusable test fakes for Six Degrees offline tests."""

from __future__ import annotations

from typing import Any, Callable, Dict, Tuple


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

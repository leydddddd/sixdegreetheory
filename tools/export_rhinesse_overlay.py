"""
export_rhinesse_overlay.py — Zero-Dependency Live Metadata Exporter for RhinesseLoader
=======================================================================================
Pure Python stdlib CLI + library that queries a running RhinesseLoader loopback HTTP
server and exports SixDegrees-compatible symbol overlays (`overlay` or `il2cpp_json`)
plus optional `six-degrees-runtime/v1` trace templates.

Usage:
  python tools/export_rhinesse_overlay.py --url http://127.0.0.1:27015 --out rhinesse_overlay.json
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Sequence, Tuple


DEFAULT_FRAMEWORK_PATTERNS: Tuple[str, ...] = (
    "mscorlib.dll",
    "netstandard.dll",
    "System.dll",
    "System.*.dll",
    "UnityEngine.dll",
    "UnityEngine.*.dll",
    "Unity.*.dll",
    "Mono.*.dll",
    "Microsoft.*.dll",
)


def parse_ea(value: Any) -> Optional[int]:
    """Parse an integer or hex/decimal address string into a positive int (or None)."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    text = str(value).strip()
    if not text or text.startswith("-"):
        return None
    try:
        parsed = int(text, 16) if text.lower().startswith("0x") else int(text, 10)
        return parsed if parsed > 0 else None
    except ValueError:
        return None


def is_framework_assembly(name: str) -> bool:
    """Return True if an assembly filename matches standard Unity/.NET framework DLLs."""
    base = os.path.basename((name or "").strip()).lower()
    if not base:
        return False
    return any(fnmatch.fnmatch(base, pat.lower()) for pat in DEFAULT_FRAMEWORK_PATTERNS)


def extract_method_rva(method: Dict[str, Any], game_assembly_base: int = 0) -> Optional[int]:
    """
    Compute a method's non-zero RVA from RhinesseLoader `/core/class` method records.
    Prefers explicit non-zero `rva`, then falls back to `va - game_assembly_base`
    (or `native_ptr - game_assembly_base`).
    """
    explicit_rva = parse_ea(method.get("rva"))
    if explicit_rva:
        return explicit_rva

    va = parse_ea(method.get("va")) or parse_ea(method.get("native_ptr"))
    if va and game_assembly_base > 0 and va >= game_assembly_base:
        rva = va - game_assembly_base
        return rva if rva > 0 else None

    return None


class RhinesseHttpClient:
    """Pure-stdlib HTTP client for RhinesseLoader's loopback REST API."""

    def __init__(self, base_url: str, token: Optional[str] = None, timeout: float = 10.0) -> None:
        cleaned = (base_url or "").strip().rstrip("/")
        if not cleaned:
            raise ValueError("RhinesseLoader base URL must not be empty")
        self.base_url = cleaned
        self.token = token.strip() if isinstance(token, str) and token.strip() else None
        self.timeout = float(timeout)

    def _get_json(self, path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        if params:
            filtered = [(k, str(v)) for k, v in params.items() if v is not None and str(v) != ""]
            if filtered:
                url = f"{url}?{urllib.parse.urlencode(filtered)}"

        headers: Dict[str, str] = {"Accept": "application/json"}
        if self.token:
            headers["X-Rhinesse-Token"] = self.token

        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            with exc:
                body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"Rhinesse HTTP {exc.code} on {path}: {body}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Failed to connect to RhinesseLoader at {url}: {exc.reason}") from exc

        data = json.loads(raw) if raw.strip() else {}
        if not isinstance(data, dict):
            raise RuntimeError(f"Expected JSON object from {path}, got {type(data).__name__}")
        return data

    def health(self) -> Dict[str, Any]:
        return self._get_json("/core/health")

    def assemblies(self) -> List[Dict[str, Any]]:
        data = self._get_json("/core/assemblies")
        items = data.get("assemblies")
        return list(items) if isinstance(items, list) else []

    def classes(self, assembly: str, filter_substr: str = "", limit: int = 2000) -> List[Dict[str, Any]]:
        params: Dict[str, Any] = {"assembly": assembly, "limit": int(limit)}
        if filter_substr:
            params["filter"] = filter_substr
        data = self._get_json("/core/classes", params=params)
        items = data.get("classes")
        return list(items) if isinstance(items, list) else []

    def class_detail(self, assembly: str, namespace: str, name: str) -> Dict[str, Any]:
        # Pass namespace explicitly (even when empty) for global-namespace classes.
        query = urllib.parse.urlencode({
            "assembly": assembly,
            "namespace": namespace or "",
            "name": name,
        })
        return self._get_json(f"/core/class?{query}")


def _format_dotnet_signature(method: Dict[str, Any]) -> str:
    """Build a C# / Il2CppInspector-style signature string for a method record."""
    ret = str(method.get("return_type") or "void").strip()
    mname = str(method.get("name") or "").strip()
    params = method.get("params")
    if isinstance(params, list):
        p_parts = []
        for idx, p in enumerate(params):
            if isinstance(p, dict):
                ptype = str(p.get("type") or "object").strip()
                pname = str(p.get("name") or f"arg{idx}").strip()
                p_parts.append(f"{ptype} {pname}")
            else:
                p_parts.append(str(p).strip())
        param_str = ", ".join(p_parts)
    else:
        cnt = int(method.get("param_count") or 0)
        param_str = ", ".join(f"arg{i}" for i in range(cnt))
    return f"{ret} {mname}({param_str})".strip()


def _format_group(assembly: str, namespace: str, cls_name: str, fmt: str) -> str:
    asm_stem = os.path.splitext(os.path.basename(assembly or ""))[0]
    ns = (namespace or "").strip()
    cls = (cls_name or "").strip()
    if fmt == "il2cpp_json":
        # Compatible with both six_degrees_core.load_symbol_overlay and six_degrees_dump.load_dump:
        # group.split("/")[0] -> namespace, group.split("/")[-1] -> short class name.
        return f"{ns}/{cls}" if ns else f"{asm_stem}/{cls}"
    prefix = f"{asm_stem}/{ns}" if ns else asm_stem
    return f"{prefix}.{cls}" if prefix and cls else (prefix or cls)


def build_runtime_template(health: Dict[str, Any]) -> Dict[str, Any]:
    """Build a valid `six-degrees-runtime/v1` skeleton pre-populated from `/core/health`."""
    base = parse_ea(health.get("game_assembly_base")) or 0
    module_name = str(health.get("module") or "GameAssembly.dll")
    return {
        "schema": "six-degrees-runtime/v1",
        "module": module_name,
        "image_base": f"0x{base:X}" if base else "0x0",
        "runtime_edges": [],
        "runtime_apis": [],
        "runtime_strings": [],
    }


def export_overlay(
    client: RhinesseHttpClient,
    out_path: str,
    *,
    fmt: str = "overlay",
    assemblies: Optional[Sequence[str]] = None,
    filter_substr: str = "",
    limit_per_assembly: int = 2000,
    skip_framework: bool = True,
    emit_runtime_template: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Query RhinesseLoader endpoints and export a SixDegrees symbol overlay JSON file.
    Supports `overlay` (generic list) and `il2cpp_json` (`addressMap.methodDefinitions`).
    """
    if fmt not in ("overlay", "il2cpp_json"):
        raise ValueError(f"Unsupported format {fmt!r}; expected 'overlay' or 'il2cpp_json'")

    health = client.health()
    game_assembly_base = parse_ea(health.get("game_assembly_base")) or 0

    explicit_assemblies: List[str] = []
    if assemblies:
        for entry in assemblies:
            for part in str(entry).split(","):
                cleaned = part.strip()
                if cleaned:
                    explicit_assemblies.append(cleaned)

    target_assemblies: List[str] = []
    assemblies_skipped = 0
    if explicit_assemblies:
        for asm_name in explicit_assemblies:
            if skip_framework and is_framework_assembly(asm_name):
                assemblies_skipped += 1
                continue
            target_assemblies.append(asm_name)
    else:
        for asm_rec in client.assemblies():
            asm_name = str(asm_rec.get("name") or "").strip()
            if not asm_name:
                continue
            if skip_framework and is_framework_assembly(asm_name):
                assemblies_skipped += 1
                continue
            target_assemblies.append(asm_name)

    overlay_records: List[Dict[str, Any]] = []
    method_definitions: List[Dict[str, Any]] = []
    type_info_pointers: List[Dict[str, Any]] = []
    seen_types: set[str] = set()

    classes_scanned = 0
    methods_exported = 0
    methods_without_rva = 0

    for asm_name in target_assemblies:
        cls_list = client.classes(asm_name, filter_substr=filter_substr, limit=limit_per_assembly)
        for cls_entry in cls_list:
            cls_name = str(cls_entry.get("name") or "").strip()
            cls_ns = str(cls_entry.get("namespace") or "").strip()
            if not cls_name:
                continue

            detail = client.class_detail(asm_name, cls_ns, cls_name)
            classes_scanned += 1
            detail_ns = str(detail.get("namespace") if detail.get("namespace") is not None else cls_ns).strip()
            detail_name = str(detail.get("name") or cls_name).strip()
            fq_type = f"{detail_ns}.{detail_name}" if detail_ns else detail_name

            if fq_type not in seen_types:
                seen_types.add(fq_type)
                type_va = parse_ea(detail.get("va")) or parse_ea(detail.get("rva"))
                if type_va:
                    type_rva = (type_va - game_assembly_base) if (game_assembly_base and type_va >= game_assembly_base) else type_va
                    if type_rva > 0:
                        type_info_pointers.append({
                            "virtualAddress": f"0x{type_rva:X}",
                            "dotNetType": fq_type,
                        })

            for method in detail.get("methods") or []:
                if not isinstance(method, dict):
                    continue
                m_name = str(method.get("name") or "").strip()
                if not m_name:
                    continue
                rva = extract_method_rva(method, game_assembly_base=game_assembly_base)
                if not rva:
                    methods_without_rva += 1
                    continue

                methods_exported += 1
                rva_hex = f"0x{rva:X}"
                if fmt == "il2cpp_json":
                    method_definitions.append({
                        "virtualAddress": rva_hex,
                        "dotNetSignature": _format_dotnet_signature(method),
                        "group": _format_group(asm_name, detail_ns, detail_name, fmt="il2cpp_json"),
                    })
                else:
                    overlay_records.append({
                        "address": rva_hex,
                        "name": f"{detail_name}.{m_name}",
                        "group": _format_group(asm_name, detail_ns, detail_name, fmt="overlay"),
                    })

    if fmt == "il2cpp_json":
        payload: Any = {
            "addressMap": {
                "methodDefinitions": method_definitions,
                "typeInfoPointers": type_info_pointers,
            }
        }
    else:
        payload = overlay_records

    out_dir = os.path.dirname(os.path.abspath(out_path))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)

    template_written: Optional[str] = None
    if emit_runtime_template:
        tpl_dir = os.path.dirname(os.path.abspath(emit_runtime_template))
        if tpl_dir:
            os.makedirs(tpl_dir, exist_ok=True)
        with open(emit_runtime_template, "w", encoding="utf-8") as fh:
            json.dump(build_runtime_template(health), fh, indent=2)
        template_written = emit_runtime_template

    return {
        "out_path": out_path,
        "format": fmt,
        "game_assembly_base": f"0x{game_assembly_base:X}" if game_assembly_base else "0x0",
        "assemblies_scanned": len(target_assemblies),
        "assemblies_skipped": assemblies_skipped,
        "classes_scanned": classes_scanned,
        "methods_exported": methods_exported,
        "methods_without_rva": methods_without_rva,
        "runtime_template_path": template_written,
    }


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Export live IL2CPP metadata from a running RhinesseLoader HTTP server into a SixDegrees overlay.",
    )
    parser.add_argument("--url", default="http://127.0.0.1:27015", help="RhinesseLoader loopback HTTP base URL")
    parser.add_argument("--out", default="rhinesse_overlay.json", help="Output overlay JSON path")
    parser.add_argument("--token", default=None, help="Optional X-Rhinesse-Token header value")
    parser.add_argument("--assembly", action="append", default=None, help="Specific assembly DLL(s) to export")
    parser.add_argument("--filter", default="", help="Optional substring filter passed to /core/classes")
    parser.add_argument("--limit-per-assembly", type=int, default=2000, help="Max classes to fetch per assembly")
    parser.add_argument(
        "--format",
        choices=["overlay", "il2cpp_json"],
        default="overlay",
        help="Output JSON format (default: overlay)",
    )
    parser.add_argument(
        "--skip-framework",
        dest="skip_framework",
        action="store_true",
        default=True,
        help="Skip framework assemblies such as mscorlib/System/UnityEngine (default)",
    )
    parser.add_argument(
        "--include-framework",
        dest="skip_framework",
        action="store_false",
        help="Include framework assemblies as well as app assemblies",
    )
    parser.add_argument(
        "--emit-runtime-template",
        default=None,
        help="Optional output path for a six-degrees-runtime/v1 trace skeleton",
    )
    parser.add_argument("--timeout", type=float, default=10.0, help="HTTP request timeout in seconds")
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    client = RhinesseHttpClient(args.url, token=args.token, timeout=args.timeout)
    stats = export_overlay(
        client,
        args.out,
        fmt=args.format,
        assemblies=args.assembly,
        filter_substr=args.filter,
        limit_per_assembly=args.limit_per_assembly,
        skip_framework=args.skip_framework,
        emit_runtime_template=args.emit_runtime_template,
    )
    print(
        f"[RhinesseOverlay] Exported {stats['methods_exported']} methods across "
        f"{stats['classes_scanned']} classes ({stats['assemblies_scanned']} assemblies, "
        f"skipped={stats['assemblies_skipped']}, without_rva={stats['methods_without_rva']}) "
        f"-> {stats['out_path']} (format={stats['format']}, base={stats['game_assembly_base']})"
    )
    if stats["runtime_template_path"]:
        print(f"[RhinesseOverlay] Wrote runtime trace template -> {stats['runtime_template_path']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

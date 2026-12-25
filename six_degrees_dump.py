"""
Six Degrees Dump — Zero-Disassembler Dump Triage Backend
=======================================================
Fast, pure-Python (stdlib-only) triage engine for IL2CPP/Unity metadata dumps
(`il2cpp.cs`, `dump.cs`, `il2cpp.json`, `script.json`), generic VA symbol JSONs,
and previously exported `six_degrees_*.json` bundles.

Extracts types, inheritance, fields + offsets, methods + VAs, and COMDAT/ICF
aliases in milliseconds so LLMs and engineers can narrow 190k+ symbols to exact
candidate VAs before invoking Ghidra or IDA.
"""

from __future__ import annotations

import json
import os
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Set, Tuple


FRAMEWORK_GROUP_PREFIXES: Tuple[str, ...] = (
    "mscorlib",
    "system.",
    "system/",
    "system",
    "mono.",
    "microsoft.",
    "unityengine.",
    "unityengine",
    "unity.",
    "newtonsoft.",
)

_CS_MODIFIERS: Set[str] = {
    "public",
    "private",
    "protected",
    "internal",
    "static",
    "readonly",
    "volatile",
    "const",
    "new",
    "unsafe",
    "fixed",
    "ref",
    "required",
    "virtual",
    "override",
    "abstract",
    "sealed",
    "extern",
    "async",
}

_PRIMITIVE_TYPES: Set[str] = {
    "void", "bool", "byte", "sbyte", "char", "short", "ushort", "int", "uint",
    "long", "ulong", "float", "double", "decimal", "string", "object",
    "intptr", "uintptr", "nint", "nuint", "int32", "uint32", "int64", "uint64",
    "single", "boolean",
}

_NS_COMMENT_RE = re.compile(r"^\s*//\s*Namespace:\s*([A-Za-z0-9_.<>]+)")
_NS_BLOCK_RE = re.compile(r"^\s*namespace\s+([A-Za-z0-9_.]+)")
_TYPE_DECL_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|internal|static|sealed|abstract|partial|"
    r"readonly|ref|unsafe|new|extern)\s+)*"
    r"(class|struct|interface|enum)\s+([A-Za-z0-9_`<>.]+(?:\s*<[^>]+>)?)(.*)$"
)
_VA_INLINE_RE = re.compile(r"//\s*(0x[0-9a-fA-F]+)(?:-0x[0-9a-fA-F]+)?")
_VA_COMMENT_RE = re.compile(r"//\s*RVA:\s*(-?0x[0-9a-fA-F]+|-?\d+).*?VA:\s*(-?0x[0-9a-fA-F]+|-?\d+)")
_METHOD_NAME_RE = re.compile(r"([A-Za-z0-9_.<>~`]+)\s*\(")
_GENERIC_SUFFIX_RE = re.compile(r"<[^>]*>$")


@dataclass
class DumpField:
    name: str
    type_name: str
    offset: str | None = None
    offset_int: int | None = None
    is_static: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "type_name": self.type_name,
            "offset": self.offset,
            "is_static": self.is_static,
        }


@dataclass
class DumpMethod:
    name: str
    full_name: str
    va: int = 0
    signature: str = ""
    type_name: str = ""
    namespace: str = ""
    aliases: int = 0
    alias_names: List[str] = field(default_factory=list)

    @property
    def va_hex(self) -> str:
        return f"0x{self.va:X}" if self.va else ""


@dataclass
class DumpType:
    name: str
    namespace: str = ""
    kind: str = "class"
    bases: List[str] = field(default_factory=list)
    fields: List[DumpField] = field(default_factory=list)
    methods: List[DumpMethod] = field(default_factory=list)
    enclosing_type: str = ""
    va: int = 0


def _parse_ea_any(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val if val > 0 else None
    s = str(val).strip()
    if not s or s.startswith("-"):
        return None
    try:
        ea = int(s, 16) if s.lower().startswith("0x") else int(s, 10)
        return ea if ea > 0 else None
    except ValueError:
        return None


def _tokenize_symbol(text: str) -> Set[str]:
    """Split identifiers on camelCase, underscores, and punctuation into lowercase tokens."""
    if not text:
        return set()
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", spaced)
    tokens = set(re.findall(r"[A-Za-z0-9]+", spaced.lower()))
    for m in re.findall(r"[a-z0-9]+(?:_[a-z0-9]+)+", text.lower()):
        tokens.add(m)
    return tokens


def _is_framework_namespace(ns: str) -> bool:
    low = (ns or "").strip().lower()
    if not low:
        return False
    return any(low == p.rstrip("./") or low.startswith(p) for p in FRAMEWORK_GROUP_PREFIXES)


def _match_keywords(text: str, kw_list: List[str]) -> Tuple[str | None, bool]:
    """Return (matched_keyword, is_exact_token_match)."""
    if not text:
        return None, False
    tokens = _tokenize_symbol(text)
    for kw in kw_list:
        if kw in tokens:
            return kw, True
    low = text.lower()
    for kw in kw_list:
        if len(kw) >= 3 or not kw.isalnum():
            if kw in low:
                return kw, False
    return None, False


def _strip_generic_args(name: str) -> str:
    """Strip trailing <...> or `N generic arity suffixes for type matching."""
    out = _GENERIC_SUFFIX_RE.sub("", name.strip())
    out = re.sub(r"`\d+$", "", out)
    return out


def _short_type_name(name: str) -> str:
    """Return final unqualified type segment with generic args stripped."""
    cleaned = _strip_generic_args(name)
    if "." in cleaned:
        cleaned = cleaned.rsplit(".", 1)[-1]
    if "/" in cleaned:
        cleaned = cleaned.rsplit("/", 1)[-1]
    return cleaned.strip()


def _extract_referenced_type_names(type_expr: str) -> List[str]:
    """Extract candidate user-defined type names from a C# field type expression."""
    if not type_expr:
        return []
    parts = re.findall(r"[A-Za-z_][A-Za-z0-9_.]*", type_expr)
    names: List[str] = []
    seen: Set[str] = set()
    for p in parts:
        short = p.rsplit(".", 1)[-1]
        low = short.lower()
        if low in _PRIMITIVE_TYPES or len(short) <= 1:
            continue
        if short not in seen:
            seen.add(short)
            names.append(short)
    return names


def _strip_csharp_strings_and_comments(line: str) -> str:
    """Remove // comments and string/char literals so stray braces don't corrupt depth."""
    if '"' not in line and "'" not in line:
        return line.split("//", 1)[0] if "//" in line else line
    out: List[str] = []
    i = 0
    n = len(line)
    in_quote: str | None = None
    while i < n:
        ch = line[i]
        if in_quote:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch == "/" and i + 1 < n and line[i + 1] == "/":
            break
        if ch in ('"', "'"):
            in_quote = ch
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_leading_attributes(text: str) -> str:
    """Strip leading C# [Attr(...)] annotations from a cleaned declaration line."""
    s = text.lstrip()
    while s.startswith("["):
        depth = 0
        end = -1
        for idx, ch in enumerate(s):
            if ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
                if depth == 0:
                    end = idx
                    break
        if end < 0:
            break
        s = s[end + 1 :].lstrip()
    return s


def _split_top_level_commas(text: str) -> List[str]:
    """Split a base/interface list on commas only at angle-bracket depth 0."""
    items: List[str] = []
    buf: List[str] = []
    depth = 0
    for ch in text:
        if ch == "<":
            depth += 1
            buf.append(ch)
        elif ch == ">":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            part = "".join(buf).strip()
            if part:
                items.append(part)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _parse_base_list(trailing: str) -> List[str]:
    """Extract base class / interface names from the tail of a C# type declaration."""
    s = trailing.split("{", 1)[0].strip()
    if not s.startswith(":"):
        return []
    s = s[1:].strip()
    s = re.split(r"\bwhere\b", s, maxsplit=1)[0].strip()
    if not s:
        return []
    return _split_top_level_commas(s)


def _parse_field_decl(clean_no_attrs: str, raw_line: str) -> DumpField | None:
    """Parse a C# field declaration line inside a type body."""
    s = clean_no_attrs.strip()
    if not s.endswith(";"):
        return None
    if any(ch in s for ch in ("{", "}", "(", ")")):
        return None
    head_kw = s.split(None, 1)[0].lower() if s else ""
    if head_kw in ("using", "namespace", "delegate", "return", "throw", "event"):
        return None

    decl = s[:-1].strip()
    if "=" in decl:
        decl = decl.split("=", 1)[0].strip()
    if not decl:
        return None

    parts = decl.split()
    is_static = False
    while parts and parts[0] in _CS_MODIFIERS:
        if parts[0] in ("static", "const"):
            is_static = True
        parts.pop(0)
    if len(parts) < 2:
        return None

    field_name = parts[-1].strip()
    type_name = " ".join(parts[:-1]).strip()
    if not field_name or not type_name:
        return None

    offset_str: str | None = None
    offset_int: int | None = None
    m_off = _VA_INLINE_RE.search(raw_line)
    if m_off:
        try:
            offset_int = int(m_off.group(1), 16)
            offset_str = f"0x{offset_int:X}"
        except ValueError:
            pass

    return DumpField(
        name=field_name,
        type_name=type_name,
        offset=offset_str,
        offset_int=offset_int,
        is_static=is_static,
    )


class DumpIndex:
    """In-memory structural index over a symbol/metadata dump or saved bundle."""

    def __init__(
        self,
        source: str,
        fmt: str,
        image_base: int = 0,
        types: Dict[str, DumpType] | None = None,
        methods_by_va: Dict[int, DumpMethod] | None = None,
        methods: List[DumpMethod] | None = None,
        strings: Dict[int, str] | None = None,
        raw_bundle: Dict[str, Any] | None = None,
    ) -> None:
        self.source = source
        self.format = fmt
        self.image_base = image_base
        self.types: Dict[str, DumpType] = types or {}
        self.methods_by_va: Dict[int, DumpMethod] = methods_by_va or {}
        self.methods: List[DumpMethod] = methods or []
        self.strings: Dict[int, str] = strings or {}
        self.raw_bundle: Dict[str, Any] | None = raw_bundle

        self._types_by_key: Dict[str, List[DumpType]] = defaultdict(list)
        self._methods_by_full_lower: Dict[str, List[DumpMethod]] = defaultdict(list)
        self.derived_map: Dict[str, List[str]] = defaultdict(list)
        self.referenced_by_map: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        self.finalize()

    def finalize(self) -> None:
        """Build fast lookup tables, derived-type links, and field-reference backlinks."""
        self._types_by_key.clear()
        self._methods_by_full_lower.clear()
        self.derived_map.clear()
        self.referenced_by_map.clear()

        seen_derived: Dict[str, Set[str]] = defaultdict(set)
        seen_ref_by: Dict[str, Set[Tuple[str, str]]] = defaultdict(set)

        for t in self.types.values():
            keys = {
                t.name.lower(),
                _short_type_name(t.name).lower(),
            }
            if t.namespace:
                keys.add(f"{t.namespace}.{t.name}".lower())
                keys.add(f"{t.namespace}.{_short_type_name(t.name)}".lower())
            if t.enclosing_type:
                keys.add(f"{t.enclosing_type}.{t.name}".lower())
            for k in keys:
                self._types_by_key[k].append(t)

            for base in t.bases:
                base_short = _short_type_name(base)
                if base_short and t.name not in seen_derived[base_short]:
                    seen_derived[base_short].add(t.name)
                    self.derived_map[base_short].append(t.name)

            for fld in t.fields:
                for ref_name in _extract_referenced_type_names(fld.type_name):
                    pair = (t.name, fld.name)
                    if pair not in seen_ref_by[ref_name]:
                        seen_ref_by[ref_name].add(pair)
                        self.referenced_by_map[ref_name].append({
                            "type": t.name,
                            "field": fld.name,
                            "field_type": fld.type_name,
                            "offset": fld.offset,
                        })

        for m in self.methods:
            self._methods_by_full_lower[m.full_name.lower()].append(m)
            if m.type_name:
                short_cls = _short_type_name(m.type_name)
                self._methods_by_full_lower[f"{short_cls}.{m.name}".lower()].append(m)
            if m.namespace and m.type_name:
                self._methods_by_full_lower[f"{m.namespace}.{m.type_name}.{m.name}".lower()].append(m)

    def get_type(self, name: str) -> DumpType | None:
        if not name:
            return None
        if name in self.types:
            return self.types[name]
        hits = self._types_by_key.get(name.strip().lower())
        return hits[0] if hits else None

    def _icf_info(self, method: DumpMethod) -> Tuple[int, List[str]]:
        if method.va and method.va in self.methods_by_va:
            primary = self.methods_by_va[method.va]
            others = [primary.full_name] + list(primary.alias_names)
            others = [o for o in others if o != method.full_name]
            return primary.aliases, others[:6]
        return method.aliases, list(method.alias_names)

    def _make_next_step(self, target: str) -> str:
        return f'python sixdeg.py context --backend dump --dump "{self.source}" --target "{target}" --packet'

    def hunt(
        self,
        keywords: List[str] | str,
        top: int = 15,
        group_filter: str | None = None,
        prefer_app_code: bool = True,
    ) -> Dict[str, Any]:
        """Search across types, methods, fields, and strings with app-code priority."""
        if isinstance(keywords, str):
            kw_list = [k.strip().lower() for k in re.split(r"[,;\s]+", keywords) if k.strip()]
        else:
            kw_list = [str(k).strip().lower() for k in keywords if k and str(k).strip()]
        if not kw_list:
            raise ValueError("Provide at least one keyword to hunt.")

        gf_low = group_filter.lower() if group_filter else None
        scored: List[Tuple[float, int, Dict[str, Any]]] = []

        # 1. Methods
        for m in self.methods:
            if gf_low and gf_low not in m.namespace.lower() and gf_low not in m.type_name.lower():
                continue
            kw_short, exact_short = _match_keywords(m.name, kw_list)
            kw_full, exact_full = (None, False) if kw_short else _match_keywords(m.full_name, kw_list)
            kw_ns, exact_ns = (None, False) if (kw_short or kw_full) else _match_keywords(m.namespace, kw_list)
            hit_kw = kw_short or kw_full or kw_ns
            if not hit_kw:
                continue

            score = 0.0
            if kw_short:
                score += 6.0 if exact_short else 2.6
            elif kw_full:
                score += 4.2 if exact_full else 2.0
            else:
                score += 1.2 if exact_ns else 0.6

            if prefer_app_code and not _is_framework_namespace(m.namespace):
                score += 10.0
            if "<" in m.full_name or "d__" in m.full_name:
                score -= 2.5

            icf_aliases, _ = self._icf_info(m)
            if icf_aliases >= 3:
                score -= 1.5
            elif icf_aliases >= 1:
                score -= 0.4

            owner = self.get_type(m.type_name) if m.type_name else None
            fields_preview = [
                f"{f.name}: {f.type_name}" + (f" (+{f.offset})" if f.offset else "")
                for f in (owner.fields[:4] if owner else [])
            ]
            target_ref = m.va_hex or m.full_name
            scored.append((
                score,
                -len(m.full_name),
                {
                    "kind": "method",
                    "name": m.full_name,
                    "va": m.va_hex,
                    "type_name": m.type_name,
                    "namespace": m.namespace,
                    "score": round(score, 2),
                    "matched_keyword": hit_kw,
                    "icf_aliases": icf_aliases,
                    "fields_preview": fields_preview,
                    "next_step": self._make_next_step(target_ref),
                },
            ))

        # 2. Types and Fields
        for t in self.types.values():
            if gf_low and gf_low not in t.namespace.lower() and gf_low not in t.name.lower():
                continue
            is_app = not _is_framework_namespace(t.namespace)
            fields_preview = [
                f"{f.name}: {f.type_name}" + (f" (+{f.offset})" if f.offset else "")
                for f in t.fields[:4]
            ]
            first_va = next((m.va_hex for m in t.methods if m.va), "")

            kw_t, exact_t = _match_keywords(t.name, kw_list)
            if not kw_t and t.bases:
                kw_t, exact_t = _match_keywords(" ".join(t.bases), kw_list)
                type_base_score = 2.0 if exact_t else 0.9
            else:
                type_base_score = 5.0 if exact_t else 2.2
            if kw_t:
                sc = type_base_score + (10.0 if (prefer_app_code and is_app) else 0.0)
                if "<" in t.name or "d__" in t.name:
                    sc -= 2.5
                scored.append((
                    sc,
                    -len(t.name),
                    {
                        "kind": "type",
                        "name": t.name,
                        "va": first_va,
                        "type_name": t.name,
                        "namespace": t.namespace,
                        "score": round(sc, 2),
                        "matched_keyword": kw_t,
                        "icf_aliases": 0,
                        "fields_preview": fields_preview,
                        "next_step": self._make_next_step(t.name),
                    },
                ))

            for f in t.fields:
                kw_f, exact_f = _match_keywords(f.name, kw_list)
                kw_ft, exact_ft = (None, False) if kw_f else _match_keywords(f.type_name, kw_list)
                hit_f = kw_f or kw_ft
                if not hit_f:
                    continue
                sc = (4.5 if exact_f else 1.8) if kw_f else (2.4 if exact_ft else 1.0)
                if prefer_app_code and is_app:
                    sc += 10.0
                if "<" in t.name or "<" in f.name:
                    sc -= 2.0
                scored.append((
                    sc,
                    -len(f.name),
                    {
                        "kind": "field",
                        "name": f.name,
                        "va": first_va,
                        "type_name": t.name,
                        "namespace": t.namespace,
                        "offset": f.offset,
                        "field_type": f.type_name,
                        "score": round(sc, 2),
                        "matched_keyword": hit_f,
                        "icf_aliases": 0,
                        "fields_preview": fields_preview,
                        "next_step": self._make_next_step(t.name),
                    },
                ))

        # 3. Strings
        if not gf_low:
            for va, txt in self.strings.items():
                hit_s, exact_s = _match_keywords(txt, kw_list)
                if not hit_s:
                    continue
                sc = (4.0 if exact_s else 1.7) + (6.0 if prefer_app_code else 0.0)
                va_hex = f"0x{va:X}"
                scored.append((
                    sc,
                    -len(txt),
                    {
                        "kind": "string",
                        "name": txt[:90],
                        "va": va_hex,
                        "type_name": "",
                        "namespace": "",
                        "score": round(sc, 2),
                        "matched_keyword": hit_s,
                        "icf_aliases": 0,
                        "fields_preview": [],
                        "next_step": self._make_next_step(va_hex),
                    },
                ))

        scored.sort(key=lambda item: (-item[0], -item[1], item[2]["name"]))
        top_matches = [item[2] for item in scored[:max(1, top)]]

        return {
            "schema": "six-degrees-dump-hunt/v1",
            "source": self.source,
            "format": self.format,
            "keywords": kw_list,
            "group_filter": group_filter,
            "summary": {
                "total_types": len(self.types),
                "total_methods": len(self.methods),
                "total_unique_vas": len(self.methods_by_va),
                "total_strings": len(self.strings),
                "total_matches": len(scored),
                "returned_matches": len(top_matches),
            },
            "matches": top_matches,
        }

    def _build_next_commands(self, va_hex: str) -> Tuple[str | None, Dict[str, str]]:
        if not va_hex:
            return None, {}
        overlay_arg = f' --overlay "{self.source}"' if self.format != "saved_bundle" else ""
        ida_cmd = f"python sixdeg.py context --backend ida --binary <target.i64|dll> --root {va_hex}{overlay_arg} --packet"
        ghidra_cmd = f"python sixdeg.py context --backend ghidra --binary <target.dll|so> --root {va_hex}{overlay_arg} --packet"
        return ida_cmd, {"ida": ida_cmd, "ghidra": ghidra_cmd}

    def _build_type_info(
        self,
        t: DumpType,
        exclude_method: DumpMethod | None = None,
        max_siblings: int = 12,
        max_fields: int = 12,
    ) -> Dict[str, Any]:
        short_t = _short_type_name(t.name)
        sorted_fields = sorted(
            t.fields,
            key=lambda f: (f.is_static, f.offset_int if f.offset_int is not None else 1 << 30, f.name),
        )
        siblings: List[Dict[str, Any]] = []
        for m in t.methods:
            if exclude_method is not None and m is exclude_method:
                continue
            icf_aliases, _ = self._icf_info(m)
            siblings.append({
                "name": m.name,
                "full_name": m.full_name,
                "va": m.va_hex,
                "signature": m.signature,
                "icf_aliases": icf_aliases,
            })

        return {
            "name": t.name,
            "namespace": t.namespace,
            "kind": t.kind,
            "bases": list(t.bases),
            "derived_types": list(self.derived_map.get(short_t, [])),
            "fields": [f.to_dict() for f in sorted_fields[:max_fields]],
            "total_fields": len(t.fields),
            "sibling_methods": siblings[:max_siblings],
            "total_methods": len(t.methods),
            "referenced_by_types": list(self.referenced_by_map.get(short_t, [])[:max_fields]),
        }

    def triage_context(
        self,
        target: str | int,
        max_siblings: int = 12,
        max_fields: int = 12,
    ) -> Dict[str, Any]:
        """Build a structural neighborhood for a VA, ClassName.MethodName, or ClassName."""
        va = _parse_ea_any(target) if (isinstance(target, int) or str(target).strip().lower().startswith("0x")) else None

        matched_method: DumpMethod | None = None
        matched_type: DumpType | None = None
        matched_string: Tuple[int, str] | None = None

        if va is not None:
            matched_method = self.methods_by_va.get(va)
            if matched_method is None and va in self.strings:
                matched_string = (va, self.strings[va])
        else:
            q = str(target).strip()
            norm_q = q.replace("$$", ".")
            method_hits = self._methods_by_full_lower.get(norm_q.lower())
            if method_hits:
                matched_method = method_hits[0]
            else:
                matched_type = self.get_type(q)
                if matched_type is None and "." in norm_q:
                    cls_part, meth_part = norm_q.rsplit(".", 1)
                    cls_obj = self.get_type(cls_part)
                    if cls_obj:
                        for m in cls_obj.methods:
                            if m.name.lower() == meth_part.lower():
                                matched_method = m
                                break

        if matched_method is not None:
            owner = self.get_type(matched_method.type_name) if matched_method.type_name else None
            icf_aliases, alias_names = self._icf_info(matched_method)
            type_info = (
                self._build_type_info(owner, exclude_method=matched_method, max_siblings=max_siblings, max_fields=max_fields)
                if owner
                else {
                    "name": matched_method.type_name,
                    "namespace": matched_method.namespace,
                    "kind": "unknown",
                    "bases": [],
                    "derived_types": [],
                    "fields": [],
                    "total_fields": 0,
                    "sibling_methods": [],
                    "total_methods": 0,
                    "referenced_by_types": [],
                }
            )
            next_cmd, next_cmds = self._build_next_commands(matched_method.va_hex)
            return {
                "schema": "six-degrees-dump-context/v1",
                "found": True,
                "source": self.source,
                "format": self.format,
                "call_graph_available": False,
                "target": {
                    "kind": "method",
                    "name": matched_method.name,
                    "full_name": matched_method.full_name,
                    "va": matched_method.va_hex,
                    "signature": matched_method.signature,
                    "type_name": matched_method.type_name,
                    "namespace": matched_method.namespace,
                    "icf_aliases": icf_aliases,
                    "alias_names": alias_names,
                },
                "type_info": type_info,
                "recommended_next_command": next_cmd,
                "recommended_next_commands": next_cmds,
            }

        if matched_type is not None:
            first_va = next((m.va_hex for m in matched_type.methods if m.va), "")
            next_cmd, next_cmds = self._build_next_commands(first_va)
            return {
                "schema": "six-degrees-dump-context/v1",
                "found": True,
                "source": self.source,
                "format": self.format,
                "call_graph_available": False,
                "target": {
                    "kind": "type",
                    "name": matched_type.name,
                    "full_name": f"{matched_type.namespace}.{matched_type.name}" if matched_type.namespace else matched_type.name,
                    "va": first_va,
                    "signature": f"{matched_type.kind} {matched_type.name}",
                    "type_name": matched_type.name,
                    "namespace": matched_type.namespace,
                    "icf_aliases": 0,
                    "alias_names": [],
                },
                "type_info": self._build_type_info(matched_type, max_siblings=max_siblings, max_fields=max_fields),
                "recommended_next_command": next_cmd,
                "recommended_next_commands": next_cmds,
            }

        if matched_string is not None:
            s_va, s_val = matched_string
            va_hex = f"0x{s_va:X}"
            next_cmd, next_cmds = self._build_next_commands(va_hex)
            return {
                "schema": "six-degrees-dump-context/v1",
                "found": True,
                "source": self.source,
                "format": self.format,
                "call_graph_available": False,
                "target": {
                    "kind": "string",
                    "name": s_val,
                    "full_name": s_val,
                    "va": va_hex,
                    "signature": "",
                    "type_name": "",
                    "namespace": "",
                    "icf_aliases": 0,
                    "alias_names": [],
                },
                "type_info": {
                    "name": "",
                    "namespace": "",
                    "kind": "string",
                    "bases": [],
                    "derived_types": [],
                    "fields": [],
                    "total_fields": 0,
                    "sibling_methods": [],
                    "total_methods": 0,
                    "referenced_by_types": [],
                },
                "recommended_next_command": next_cmd,
                "recommended_next_commands": next_cmds,
            }

        return {
            "schema": "six-degrees-dump-context/v1",
            "found": False,
            "source": self.source,
            "format": self.format,
            "call_graph_available": False,
            "error": f"Target not found in dump: {target}",
            "target": {"kind": "unknown", "name": str(target), "full_name": str(target), "va": ""},
            "type_info": {},
            "recommended_next_command": None,
            "recommended_next_commands": {},
        }


# ---------------------------------------------------------------------------
# Format Parsers & Public Loader
# ---------------------------------------------------------------------------
def _record_method(
    methods_by_va: Dict[int, DumpMethod],
    methods_list: List[DumpMethod],
    method: DumpMethod,
) -> None:
    methods_list.append(method)
    if not method.va:
        return
    if method.va not in methods_by_va:
        methods_by_va[method.va] = method
        return
    primary = methods_by_va[method.va]
    if method.full_name != primary.full_name and method.full_name not in primary.alias_names:
        primary.aliases += 1
        if len(primary.alias_names) < 8:
            primary.alias_names.append(method.full_name)


def _ensure_type(
    types: Dict[str, DumpType],
    name: str,
    namespace: str = "",
    kind: str = "class",
    bases: List[str] | None = None,
    enclosing_type: str = "",
    va: int = 0,
) -> DumpType:
    key = name if (name not in types or types[name].namespace == namespace) else f"{namespace}.{name}"
    if key in types:
        existing = types[key]
        if bases and not existing.bases:
            existing.bases = list(bases)
        if va and not existing.va:
            existing.va = va
        return existing
    obj = DumpType(
        name=name,
        namespace=namespace,
        kind=kind,
        bases=list(bases or []),
        enclosing_type=enclosing_type,
        va=va,
    )
    types[key] = obj
    return obj


def _parse_csharp_stub(path: str, image_base: int = 0) -> DumpIndex:
    """Single-pass streaming parser for Il2CppInspector (il2cpp.cs) and Il2CppDumper (dump.cs)."""
    types: Dict[str, DumpType] = {}
    methods_by_va: Dict[int, DumpMethod] = {}
    methods_list: List[DumpMethod] = []

    comment_ns = ""
    ns_stack: List[Tuple[str, int]] = []
    pending_ns: str | None = None
    type_stack: List[Tuple[DumpType, int]] = []
    pending_type: DumpType | None = None
    brace_depth = 0
    pending_rva_va: int | None = None
    has_pending_rva = False

    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            if "Namespace:" in line:
                m_ns = _NS_COMMENT_RE.search(line)
                if m_ns:
                    comment_ns = m_ns.group(1).strip()
                continue

            if "RVA:" in line and "VA:" in line:
                m_va = _VA_COMMENT_RE.search(line)
                if m_va:
                    va = _parse_ea_any(m_va.group(2))
                    rva = _parse_ea_any(m_va.group(1))
                    pending_rva_va = va if va else ((rva + image_base) if rva else 0)
                    has_pending_rva = True
                continue

            clean = _strip_csharp_strings_and_comments(line)
            clean_no_attrs = _strip_leading_attributes(clean)
            stripped = clean_no_attrs.strip()

            if not stripped and not has_pending_rva and pending_type is None and pending_ns is None:
                continue

            if stripped.startswith("namespace "):
                m_nsb = _NS_BLOCK_RE.match(stripped)
                if m_nsb:
                    pending_ns = m_nsb.group(1).strip()

            if any(kw in stripped for kw in ("class ", "struct ", "interface ", "enum ")):
                m_t = _TYPE_DECL_RE.match(clean_no_attrs)
                if m_t:
                    t_kind = m_t.group(1)
                    t_name = re.sub(r"\s+", "", m_t.group(2).strip())
                    bases = _parse_base_list(m_t.group(3) or "")
                    cur_ns = ns_stack[-1][0] if ns_stack else comment_ns
                    enclosing = type_stack[-1][0].name if type_stack else ""
                    pending_type = _ensure_type(
                        types,
                        name=t_name,
                        namespace=cur_ns,
                        kind=t_kind,
                        bases=bases,
                        enclosing_type=enclosing,
                    )

            active_type = type_stack[-1][0] if type_stack else pending_type
            for ch in clean:
                if ch == "{":
                    brace_depth += 1
                    if pending_ns is not None:
                        ns_stack.append((pending_ns, brace_depth))
                        pending_ns = None
                    if pending_type is not None:
                        type_stack.append((pending_type, brace_depth))
                        active_type = pending_type
                        pending_type = None
                elif ch == "}":
                    brace_depth = max(0, brace_depth - 1)
                    while type_stack and brace_depth < type_stack[-1][1]:
                        type_stack.pop()
                    while ns_stack and brace_depth < ns_stack[-1][1]:
                        ns_stack.pop()

            # Preserve pending RVA/VA across attribute-only lines like [CompilerGenerated]
            if not stripped and clean.lstrip().startswith("["):
                continue

            ea: int | None = None
            is_method_line = False
            if has_pending_rva:
                ea = pending_rva_va or 0
                pending_rva_va = None
                has_pending_rva = False
                is_method_line = "(" in clean_no_attrs
            elif "// 0x" in line and "(" in clean_no_attrs:
                m_in = _VA_INLINE_RE.search(line)
                if m_in:
                    parsed = _parse_ea_any(m_in.group(1))
                    if parsed:
                        ea = parsed + image_base if (image_base and parsed < image_base) else parsed
                        is_method_line = True

            if is_method_line:
                m_fn = _METHOD_NAME_RE.search(clean_no_attrs)
                if m_fn:
                    mname = m_fn.group(1).strip()
                    cur_type_name = active_type.name if active_type else ""
                    cur_ns = (active_type.namespace if active_type else "") or (ns_stack[-1][0] if ns_stack else comment_ns)
                    full_name = f"{cur_type_name}.{mname}" if cur_type_name else mname
                    sig = stripped.rstrip("{}; ").strip()
                    meth = DumpMethod(
                        name=mname,
                        full_name=full_name,
                        va=ea or 0,
                        signature=sig,
                        type_name=cur_type_name,
                        namespace=cur_ns,
                    )
                    _record_method(methods_by_va, methods_list, meth)
                    if active_type is not None:
                        active_type.methods.append(meth)
                continue

            if active_type is not None and stripped.endswith(";"):
                fld = _parse_field_decl(clean_no_attrs, line)
                if fld is not None:
                    active_type.fields.append(fld)

    return DumpIndex(
        source=path,
        fmt="csharp_stub",
        image_base=image_base,
        types=types,
        methods_by_va=methods_by_va,
        methods=methods_list,
    )


def _parse_il2cpp_inspector(path: str, data: Dict[str, Any], image_base: int = 0) -> DumpIndex:
    types: Dict[str, DumpType] = {}
    methods_by_va: Dict[int, DumpMethod] = {}
    methods_list: List[DumpMethod] = []
    strings: Dict[int, str] = {}
    amap = data["addressMap"]

    for item in amap.get("typeInfoPointers", []) or []:
        ea = _parse_ea_any(item.get("virtualAddress"))
        dn_type = (item.get("dotNetType") or item.get("name") or "").strip()
        if not dn_type:
            continue
        ns, short = dn_type.rsplit(".", 1) if "." in dn_type else ("", dn_type)
        _ensure_type(types, name=short, namespace=ns, kind="type", va=(ea + image_base) if ea else 0)

    for section in ("methodDefinitions", "constructedGenericMethods"):
        for item in amap.get(section, []) or []:
            ea = _parse_ea_any(item.get("virtualAddress"))
            if not ea:
                continue
            ea += image_base
            group = (item.get("group") or "").strip()
            dn_sig = (item.get("dotNetSignature") or item.get("signature") or item.get("name") or "").strip()
            cls_full = group.split("/")[-1] if "/" in group else ""
            ns = group.split("/")[0] if "/" in group else group
            if "." in cls_full and not ns:
                ns, cls_name = cls_full.rsplit(".", 1)
            else:
                cls_name = cls_full.rsplit(".", 1)[-1] if "." in cls_full else cls_full
            method_part = dn_sig.split("(", 1)[0].strip().split()[-1] if dn_sig else ""
            if "." in method_part and not cls_name:
                cls_name, method_part = method_part.rsplit(".", 1)
            full_name = f"{cls_name}.{method_part}" if (cls_name and method_part and cls_name not in method_part) else (method_part or dn_sig)
            if not full_name:
                continue
            if cls_name:
                t_obj = _ensure_type(types, name=cls_name, namespace=ns, kind="type")
            else:
                t_obj = None
            meth = DumpMethod(
                name=method_part or full_name,
                full_name=full_name,
                va=ea,
                signature=dn_sig,
                type_name=cls_name,
                namespace=ns,
            )
            _record_method(methods_by_va, methods_list, meth)
            if t_obj is not None:
                t_obj.methods.append(meth)

    for item in amap.get("stringLiterals", []) or []:
        ea = _parse_ea_any(item.get("virtualAddress"))
        txt = item.get("string")
        if ea and isinstance(txt, str) and len(txt.strip()) >= 2:
            strings[ea + image_base] = txt.strip()[:160]

    return DumpIndex(
        source=path,
        fmt="il2cpp_inspector",
        image_base=image_base,
        types=types,
        methods_by_va=methods_by_va,
        methods=methods_list,
        strings=strings,
    )


def _parse_il2cpp_dumper(path: str, data: Dict[str, Any], image_base: int = 0) -> DumpIndex:
    types: Dict[str, DumpType] = {}
    methods_by_va: Dict[int, DumpMethod] = {}
    methods_list: List[DumpMethod] = []
    strings: Dict[int, str] = {}

    for item in data.get("ScriptMetadata", []) or []:
        ea = _parse_ea_any(item.get("Address"))
        name = (item.get("Name") or "").strip()
        if not name:
            continue
        short = re.sub(r"_(?:TypeInfo|Class)$", "", name)
        ns, cls = short.rsplit(".", 1) if "." in short else ("", short)
        _ensure_type(types, name=cls, namespace=ns, kind="type", va=(ea + image_base) if ea else 0)

    for item in data.get("ScriptMethod", []) or []:
        ea = _parse_ea_any(item.get("Address"))
        raw_name = (item.get("Name") or "").strip()
        sig = (item.get("Signature") or "").strip()
        if not ea or not raw_name:
            continue
        ea += image_base
        if "$$" in raw_name:
            cls_full, m_name = raw_name.split("$$", 1)
            ns, cls_name = cls_full.rsplit(".", 1) if "." in cls_full else ("", cls_full)
            full_name = f"{cls_name}.{m_name}" if cls_name else m_name
        elif "." in raw_name:
            cls_name, m_name = raw_name.rsplit(".", 1)
            ns = ""
            full_name = raw_name
        else:
            ns, cls_name, m_name, full_name = "", "", raw_name, raw_name

        t_obj = _ensure_type(types, name=cls_name, namespace=ns, kind="type") if cls_name else None
        meth = DumpMethod(
            name=m_name,
            full_name=full_name,
            va=ea,
            signature=sig,
            type_name=cls_name,
            namespace=ns,
        )
        _record_method(methods_by_va, methods_list, meth)
        if t_obj is not None:
            t_obj.methods.append(meth)

    for item in data.get("ScriptString", []) or []:
        ea = _parse_ea_any(item.get("Address"))
        val = item.get("Value")
        if ea and isinstance(val, str) and len(val.strip()) >= 2:
            strings[ea + image_base] = val.strip()[:160]

    return DumpIndex(
        source=path,
        fmt="il2cpp_dumper",
        image_base=image_base,
        types=types,
        methods_by_va=methods_by_va,
        methods=methods_list,
        strings=strings,
    )


def _parse_saved_bundle(path: str, data: Dict[str, Any]) -> DumpIndex:
    methods_by_va: Dict[int, DumpMethod] = {}
    methods_list: List[DumpMethod] = []
    strings: Dict[int, str] = {}
    schema = str(data.get("schema", ""))

    if schema.startswith("six-degrees-ida-map"):
        for dom, items in (data.get("top_by_domain") or {}).items():
            for it in items or []:
                ea = _parse_ea_any(it.get("id"))
                nm = it.get("name") or ""
                if ea and nm:
                    _record_method(methods_by_va, methods_list, DumpMethod(name=nm, full_name=nm, va=ea, namespace=dom))
    elif schema.startswith("six-degrees-hunt"):
        for fn in data.get("top_functions") or []:
            ea = _parse_ea_any(fn.get("id"))
            nm = fn.get("name") or ""
            if ea and nm:
                _record_method(methods_by_va, methods_list, DumpMethod(name=nm, full_name=nm, va=ea))
        for anc in data.get("anchors") or []:
            ea = _parse_ea_any(anc.get("ea"))
            lbl = anc.get("label") or ""
            if ea and anc.get("kind") in ("string", "overlay_string"):
                strings[ea] = lbl
    else:
        for node in data.get("nodes") or []:
            ea = _parse_ea_any(node.get("id"))
            nm = node.get("name") or ""
            if ea and nm:
                _record_method(methods_by_va, methods_list, DumpMethod(name=nm, full_name=nm, va=ea))

    return DumpIndex(
        source=path,
        fmt="saved_bundle",
        methods_by_va=methods_by_va,
        methods=methods_list,
        strings=strings,
        raw_bundle=data,
    )


def _parse_generic_json(path: str, data: Any, image_base: int = 0) -> DumpIndex:
    methods_by_va: Dict[int, DumpMethod] = {}
    methods_list: List[DumpMethod] = []

    pairs: List[Tuple[int | None, str, str]] = []
    if isinstance(data, dict):
        for k, v in data.items():
            if isinstance(v, str) and v.strip():
                pairs.append((_parse_ea_any(k), v.strip(), ""))
    elif isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            ea = _parse_ea_any(item.get("address") or item.get("ea") or item.get("virtualAddress"))
            nm = str(item.get("name") or item.get("label") or "").strip()
            grp = str(item.get("group") or "").strip()
            if nm:
                pairs.append((ea, nm, grp))

    for ea, nm, grp in pairs:
        if not ea:
            continue
        ea += image_base
        cls_name, m_name = nm.rsplit(".", 1) if "." in nm else ("", nm)
        _record_method(
            methods_by_va,
            methods_list,
            DumpMethod(name=m_name, full_name=nm, va=ea, type_name=cls_name, namespace=grp),
        )

    return DumpIndex(
        source=path,
        fmt="generic_json",
        image_base=image_base,
        methods_by_va=methods_by_va,
        methods=methods_list,
    )


def load_dump(path: str, image_base: int = 0) -> DumpIndex:
    """
    Load an external dump or saved SixDegrees bundle into a DumpIndex.
    Auto-detects csharp_stub (.cs), il2cpp_inspector (il2cpp.json),
    il2cpp_dumper (script.json), saved_bundle (six-degrees-*), and generic_json.
    """
    if not os.path.exists(path):
        raise FileNotFoundError(f"Dump file not found: {path}")

    if path.lower().endswith(".cs"):
        return _parse_csharp_stub(path, image_base=image_base)

    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        data = json.load(fh)

    if isinstance(data, dict) and str(data.get("schema", "")).startswith("six-degrees-"):
        return _parse_saved_bundle(path, data)
    if isinstance(data, dict) and isinstance(data.get("addressMap"), dict):
        return _parse_il2cpp_inspector(path, data, image_base=image_base)
    if isinstance(data, dict) and any(k in data for k in ("ScriptMethod", "ScriptString", "ScriptMetadata")):
        return _parse_il2cpp_dumper(path, data, image_base=image_base)
    return _parse_generic_json(path, data, image_base=image_base)


# ---------------------------------------------------------------------------
# Module-Level Convenience & Compact LLM Packetizer
# ---------------------------------------------------------------------------
def hunt(
    dump: DumpIndex | str,
    keywords: List[str] | str,
    top: int = 15,
    group_filter: str | None = None,
    prefer_app_code: bool = True,
    image_base: int = 0,
) -> Dict[str, Any]:
    idx = load_dump(dump, image_base=image_base) if isinstance(dump, str) else dump
    return idx.hunt(keywords=keywords, top=top, group_filter=group_filter, prefer_app_code=prefer_app_code)


def triage_context(
    dump: DumpIndex | str,
    target: str | int,
    max_siblings: int = 12,
    max_fields: int = 12,
    image_base: int = 0,
) -> Dict[str, Any]:
    idx = load_dump(dump, image_base=image_base) if isinstance(dump, str) else dump
    return idx.triage_context(target=target, max_siblings=max_siblings, max_fields=max_fields)


def _trim_packet_text(lines: List[str], max_chars: int) -> str:
    text = "\n".join(lines).strip()
    if len(text) <= max_chars:
        return text
    cutoff = max(60, max_chars - 18)
    return text[:cutoff].rstrip() + "\n... [truncated]"


def _format_dump_hunt_packet(result: Dict[str, Any]) -> List[str]:
    summary = result.get("summary", {})
    matches = result.get("matches", [])
    kws = ", ".join(result.get("keywords", []))
    lines = [
        f"Mode: dump_hunt | Format: {result.get('format')} | Keywords: {kws}",
        f"Indexed: {summary.get('total_types', 0)} types, {summary.get('total_methods', 0)} methods, {summary.get('total_strings', 0)} strings | Matches: {summary.get('total_matches', 0)}",
        "",
        "Top Matches:",
    ]
    for m in matches[:10]:
        va_part = f" @ {m['va']}" if m.get("va") else ""
        icf_part = f" [ICF:+{m['icf_aliases']}]" if m.get("icf_aliases") else ""
        ns_part = f" ({m['namespace']})" if m.get("namespace") else ""
        lines.append(f"- [{m.get('kind')}] {m.get('name')}{va_part}{ns_part}{icf_part} score={m.get('score')}")
        if m.get("fields_preview"):
            lines.append("  fields: " + "; ".join(m["fields_preview"][:3]))
    if not matches:
        lines.append("- None")
    if matches:
        lines.extend(["", f"Next: {matches[0].get('next_step', '')}"])
    return lines


def _format_dump_context_packet(result: Dict[str, Any]) -> List[str]:
    target = result.get("target", {})
    tinfo = result.get("type_info", {})
    if not result.get("found", False):
        return [
            f"Mode: dump_context | Target: {target.get('name')} | Found: False",
            f"Error: {result.get('error', 'Not found')}",
        ]

    va_str = target.get("va") or "N/A"
    icf = int(target.get("icf_aliases", 0))
    icf_note = f" | ICF aliases: +{icf}" if icf else ""
    lines = [
        f"Mode: dump_context | Target: {target.get('full_name')} ({va_str}){icf_note}",
        f"Namespace: {target.get('namespace') or '(global)'} | call_graph_available=False (metadata-only triage)",
    ]
    if target.get("signature"):
        lines.append(f"Signature: {target['signature']}")
    if tinfo.get("bases"):
        lines.append("Bases: " + ", ".join(tinfo["bases"][:6]))
    if tinfo.get("derived_types"):
        lines.append("Derived Types: " + ", ".join(tinfo["derived_types"][:6]))

    fields = tinfo.get("fields", [])
    lines.append(f"Fields ({tinfo.get('total_fields', len(fields))}):")
    if fields:
        for f in fields[:8]:
            off = f" +{f['offset']}" if f.get("offset") else ""
            st = " [static]" if f.get("is_static") else ""
            lines.append(f"- {f['name']}: {f['type_name']}{off}{st}")
    else:
        lines.append("- None")

    siblings = tinfo.get("sibling_methods", [])
    lines.append(f"Sibling Methods ({len(siblings)} shown / {tinfo.get('total_methods', len(siblings))} total):")
    if siblings:
        for s in siblings[:8]:
            sva = f" ({s['va']})" if s.get("va") else ""
            lines.append(f"- {s['name']}{sva}")
    else:
        lines.append("- None")

    refs = tinfo.get("referenced_by_types", [])
    if refs:
        lines.append("Referenced By: " + ", ".join(f"{r['type']}.{r['field']}" for r in refs[:6]))

    if result.get("recommended_next_command"):
        lines.extend(["", f"Next (Disassembler Call Graph): {result['recommended_next_command']}"])
    return lines


def _format_saved_bundle_packet(result: Dict[str, Any]) -> List[str]:
    schema = str(result.get("schema", ""))
    binary = result.get("binary", "binary")

    if schema.startswith("six-degrees-ida-map"):
        summary = result.get("summary", {})
        lines = [
            f"Mode: saved_bundle (map) | Binary: {binary} | Mapped: {summary.get('mapped_functions_total', 0)} (local={summary.get('solved_locally_count', 0)}, needs_ai={summary.get('needs_ai_count', 0)})",
            "",
            "Top Domain Candidates:",
        ]
        first_va = ""
        for dom, items in list((result.get("top_by_domain") or {}).items())[:5]:
            top_items = ", ".join(f"{it.get('name')} ({it.get('id')}, {it.get('confidence')})" for it in items[:3])
            lines.append(f"- {dom}: {top_items}")
            if not first_va and items and items[0].get("id"):
                first_va = str(items[0]["id"])
        if first_va:
            lines.extend(["", f"Next: python sixdeg.py context --backend ida --binary {binary} --root {first_va} --packet"])
        return lines

    if schema.startswith("six-degrees-hunt"):
        lines = [
            f"Mode: saved_bundle (hunt) | Binary: {binary} | Keywords: {', '.join(result.get('keywords', []))}",
            f"Anchors: {result.get('anchors_found', 0)} | Functions Reached: {result.get('total_functions_reached', 0)}",
            "",
            "Top Converging Functions:",
        ]
        top_fns = result.get("top_functions") or []
        for fn in top_fns[:8]:
            lines.append(f"- {fn.get('name')} ({fn.get('id')}) score={fn.get('score')} hits={fn.get('anchor_hits')}")
        if top_fns and top_fns[0].get("id"):
            lines.extend(["", f"Next: python sixdeg.py context --backend ida --binary {binary} --root {top_fns[0]['id']} --packet"])
        return lines

    # Default: six-degrees-ida/v1 k-hop context bundle
    summary = result.get("summary", {})
    nodes = result.get("nodes", [])
    root_id = result.get("root", "")
    root_node = next((n for n in nodes if n.get("id") == root_id), nodes[0] if nodes else {})
    lines = [
        f"Mode: saved_bundle (khop) | Binary: {binary} | Target: {root_node.get('name')} ({root_id})",
        f"Confidence: {str(summary.get('confidence', 'unknown')).upper()}",
        "",
        "Roles:",
    ]
    for r in (summary.get("top_roles") or [])[:3]:
        lines.append(f"- {r.get('domain')}: {float(r.get('probability', 0.0)) * 100:.1f}% ({', '.join(r.get('evidence', [])[:3])})")
    if summary.get("shared_offsets"):
        lines.append("Offsets: " + ", ".join(f"+{o.get('offset')}" for o in summary["shared_offsets"][:6]))
    if summary.get("shared_globals"):
        lines.append("Globals: " + ", ".join(g.get("global", "").split(" (0x", 1)[0] for g in summary["shared_globals"][:5]))
    hop1 = [n for n in nodes if n.get("hop") == 1][:6]
    if hop1:
        lines.append("Hop-1 Neighbors:")
        for n in hop1:
            detail = "; ".join(
                p for p in (
                    f"apis={','.join(n['imports'][:4])}" if n.get("imports") else "",
                    f"strs={','.join(n['strings'][:2])}" if n.get("strings") else "",
                ) if p
            )
            lines.append(f"- {n.get('name')} ({n.get('id')}) [{n.get('relation', '')}]" + (f": {detail}" if detail else ""))
    pseudo = (root_node.get("pseudocode") or "").strip()
    if pseudo:
        lines.extend(["", "Root Pseudocode:", "```c", pseudo[:600], "```"])
    return lines


def build_dump_packet(result: Dict[str, Any], max_chars: int = 2400) -> Dict[str, Any]:
    """
    Distill a dump hunt, dump triage context, or saved SixDegrees bundle into a
    compact ~200-550 token AI prompt packet (`six-degrees-ai-prompt/v1`).
    """
    schema = str(result.get("schema", ""))
    if schema == "six-degrees-dump-hunt/v1":
        mode = "dump_hunt"
        lines = _format_dump_hunt_packet(result)
        root = ""
    elif schema == "six-degrees-dump-context/v1":
        mode = "dump_context"
        lines = _format_dump_context_packet(result)
        root = (result.get("target") or {}).get("va") or (result.get("target") or {}).get("full_name", "")
    else:
        mode = "saved_bundle"
        lines = _format_saved_bundle_packet(result)
        root = str(result.get("root", ""))

    prompt_text = _trim_packet_text(lines, max_chars=max_chars)
    est_tokens = max(1, len(prompt_text) // 4)
    return {
        "schema": "six-degrees-ai-prompt/v1",
        "mode": mode,
        "root": root,
        "estimated_tokens": est_tokens,
        "prompt": prompt_text,
    }

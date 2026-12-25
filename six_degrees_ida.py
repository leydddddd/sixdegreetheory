"""
Six Degrees IDA — k-Hop Landmark & Probabilistic Context Extractor for IDA Pro
=============================================================================
Walks k degrees of separation (callers, callees, strings, imports, and struct
offsets) around the function at the current cursor, computes hop-decayed
probabilistic role scores, and exports a compact, token-efficient JSON bundle
for visual inspection or targeted AI analysis.

Usage inside IDA Pro:
  - Quick run:  File -> Script file... -> select six_degrees_ida.py
  - As plugin:  Copy six_degrees_ida.py into <IDA_DIR>/plugins/
                Press Ctrl+Shift+6 (or Edit -> Plugins -> Six Degrees Context)

Can also be imported/tested outside IDA using the built-in mock graph CLI:
  python six_degrees_ida.py --demo
"""

from __future__ import annotations

import json
import math
import os
import re
import sys
from collections import defaultdict, deque
from typing import Any, Dict, List, Set, Tuple

# ---------------------------------------------------------------------------
# Landmark Domain Heuristics (Hop-Decayed Probabilistic Scoring)
# ---------------------------------------------------------------------------
DOMAIN_PATTERNS: Dict[str, List[str]] = {
    "File / Storage I/O": [
        "fopen", "fread", "fwrite", "fclose", "open", "read", "write",
        "createfile", "readfile", "writefile", "save", "load", "config",
        "file", "path", "stream", "serialize", "deserialize", "json", "dat",
    ],
    "Networking / Protocol": [
        "socket", "connect", "send", "recv", "wsastartup", "http", "https",
        "packet", "tcp", "udp", "url", "ssl", "tls", "curl", "net", "network",
        "rpc", "photon", "websocket", "client", "server",
    ],
    "UI / Logging / Text": [
        "printf", "puts", "sprintf", "snprintf", "log", "print", "format",
        "ui", "hud", "text", "label", "render", "draw", "window", "error", "warn",
        "canvas", "button", "dialog", "android_log_print",
    ],
    "Memory / Allocation": [
        "malloc", "calloc", "realloc", "free", "new", "delete", "memcpy",
        "memset", "memmove", "virtualalloc", "heapalloc", "alloc", "gc",
    ],
    "Math / Physics / Transform": [
        "sin", "cos", "tan", "sqrt", "atan", "vec", "vector", "vector2", "vector3",
        "quaternion", "matrix", "transform", "position", "rotation", "velocity",
        "raycast", "physics", "delta", "gravity", "clamp", "lerp", "collider", "rigidbody",
    ],
    "Gameplay / Entity State": [
        "health", "hp", "damage", "heal", "player", "enemy", "inventory",
        "item", "gold", "coin", "score", "level", "spawn", "respawn", "death",
        "alive", "attack", "weapon", "skill", "titan", "character",
    ],
    "Engine / Runtime / Bridge": [
        "unity", "unitymain", "unitymain2", "il2cpp", "monobehaviour", "gameobject",
        "component", "assetbundle", "animator", "shader", "jni", "jnienv",
        "findclass", "getmethodid", "jobject", "jclass", "android",
    ],
    "Concurrency / Sync": [
        "mutex", "futex", "semaphore", "spinlock", "rwlock", "condvar",
        "criticalsection", "entercriticalsection", "leavecriticalsection",
        "waitforsingleobject", "waitformultipleobjects", "interlocked",
        "pthread_mutex_lock", "pthread_mutex_unlock", "pthread_create",
    ],
    "Security / Anti-Cheat / Crypto": [
        "obscured", "cheat", "cheating", "speedhack", "anticheat", "detector",
        "tamper", "integrity", "encrypt", "decrypt", "cipher", "aes", "sha256",
        "sha1", "md5", "hmac", "rsa", "checksum", "signature", "verify",
        "crypt", "bcrypt", "openssl", "auth", "token",
    ],
}

# Domain-level relative weights (low-level plumbing like Concurrency/Sync
# shouldn't overpower primary behavioral domains like Networking or File I/O).
DOMAIN_WEIGHTS: Dict[str, float] = {
    "Concurrency / Sync": 0.45,
}

DOMAIN_SHORT_PREFIX: Dict[str, str] = {
    "File / Storage I/O": "file",
    "Networking / Protocol": "net",
    "UI / Logging / Text": "ui",
    "Memory / Allocation": "mem",
    "Math / Physics / Transform": "math",
    "Gameplay / Entity State": "game",
    "Engine / Runtime / Bridge": "eng",
    "Concurrency / Sync": "sync",
    "Security / Anti-Cheat / Crypto": "sec",
}

_BASE_DOMAIN_PATTERNS: Dict[str, List[str]] = {k: list(v) for k, v in DOMAIN_PATTERNS.items()}
_BASE_DOMAIN_WEIGHTS: Dict[str, float] = dict(DOMAIN_WEIGHTS)
_BASE_DOMAIN_SHORT_PREFIX: Dict[str, str] = dict(DOMAIN_SHORT_PREFIX)

RELATION_WEIGHTS: Dict[str, float] = {
    "root": 1.0,
    "callee": 1.0,
    "lateral": 0.45,
    "caller": 0.35,
}


def load_domain_pack(source: str | Dict[str, Any]) -> Dict[str, Any]:
    """
    Extend DOMAIN_PATTERNS / DOMAIN_WEIGHTS / DOMAIN_SHORT_PREFIX from a JSON file
    or dict without editing core code.
    Accepts either:
      {"Domain Name": ["kw1", "kw2"]}
    or:
      {"Domain Name": {"keywords": ["kw1"], "short_prefix": "dom", "weight": 1.0}}
    """
    if isinstance(source, str):
        with open(source, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    elif isinstance(source, dict):
        data = source
    else:
        raise TypeError("source must be a JSON file path or dict")

    if not isinstance(data, dict):
        raise ValueError("Domain pack JSON must be an object mapping domain names to specs")

    loaded: List[str] = []
    for dom, spec in data.items():
        if isinstance(spec, list):
            kws = [str(k).strip().lower() for k in spec if str(k).strip()]
            prefix = None
            weight = None
        elif isinstance(spec, dict):
            kws = [str(k).strip().lower() for k in spec.get("keywords", []) if str(k).strip()]
            prefix = spec.get("short_prefix")
            weight = spec.get("weight")
        else:
            continue
        if not kws:
            continue
        existing = DOMAIN_PATTERNS.get(dom, [])
        merged = list(dict.fromkeys(existing + kws))
        DOMAIN_PATTERNS[dom] = merged
        if prefix:
            DOMAIN_SHORT_PREFIX[dom] = re.sub(r"[^a-z0-9]+", "", str(prefix).lower())[:8] or "dom"
        elif dom not in DOMAIN_SHORT_PREFIX:
            DOMAIN_SHORT_PREFIX[dom] = re.sub(r"[^a-z0-9]+", "", dom.lower())[:4] or "dom"
        if weight is not None:
            DOMAIN_WEIGHTS[dom] = float(weight)
        loaded.append(dom)

    return {"domains_loaded": loaded, "total_domains": len(DOMAIN_PATTERNS)}


def reset_domain_packs() -> None:
    """Restore built-in domain patterns, weights, and short prefixes."""
    DOMAIN_PATTERNS.clear()
    DOMAIN_PATTERNS.update({k: list(v) for k, v in _BASE_DOMAIN_PATTERNS.items()})
    DOMAIN_WEIGHTS.clear()
    DOMAIN_WEIGHTS.update(_BASE_DOMAIN_WEIGHTS)
    DOMAIN_SHORT_PREFIX.clear()
    DOMAIN_SHORT_PREFIX.update(_BASE_DOMAIN_SHORT_PREFIX)

# Universal OS plumbing APIs that should not false-match domain keywords
# (e.g. TlsSetValue != SSL/TLS networking, GetLastError != UI error text).
GENERIC_OS_APIS: Set[str] = {
    "getlasterror", "setlasterror",
    "tlssetvalue", "tlsgetvalue", "tlsalloc", "tlsfree",
    "flssetvalue", "flsgetvalue", "flsalloc", "flsfree",
    "getcurrentthreadid", "getcurrentprocessid", "getcurrentthread", "getcurrentprocess",
    "queryperformancecounter", "queryperformancefrequency", "gettickcount", "gettickcount64",
    "sleep", "sleepex", "switchtothread", "errno", "__errno_location",
}

# Explicit API -> Domain overrides for high-signal platform APIs whose names
# might otherwise collide with generic keywords (e.g. WSAGetLastError).
API_DOMAIN_OVERRIDES: Dict[str, str] = {
    "wsagetlasterror": "Networking / Protocol",
    "wsasetlasterror": "Networking / Protocol",
    "wsastartup": "Networking / Protocol",
    "wsacleanup": "Networking / Protocol",
    "wsasend": "Networking / Protocol",
    "wsarecv": "Networking / Protocol",
    "wsasocketw": "Networking / Protocol",
    "wsasocketa": "Networking / Protocol",
    "getaddrinfo": "Networking / Protocol",
    "freeaddrinfo": "Networking / Protocol",
    "inet_ntop": "Networking / Protocol",
    "inet_pton": "Networking / Protocol",
    "jni_onload": "Engine / Runtime / Bridge",
    "jni_onunload": "Engine / Runtime / Bridge",
    "deletecriticalsection": "Concurrency / Sync",
    "initializecriticalsection": "Concurrency / Sync",
    "initializecriticalsectionandspincount": "Concurrency / Sync",
    "entercriticalsection": "Concurrency / Sync",
    "leavecriticalsection": "Concurrency / Sync",
}

SYNC_TOKENS: Set[str] = {
    "mutex", "futex", "semaphore", "spinlock", "rwlock", "condvar",
    "criticalsection", "interlocked", "lock", "unlock",
}

GLOBAL_UBIQUITY_XREFS = 64

BUDGETS: Dict[str, int] = {
    "max_xrefs_inspect": 4096,
    "large_binary_bytes": 64 * 1024 * 1024,
}


def iter_capped(iterable, cap: int):
    """Yield at most `cap` items from `iterable` without pulling item `cap + 1`."""
    if cap <= 0:
        return
    it = iter(iterable)
    for _ in range(cap):
        try:
            yield next(it)
        except StopIteration:
            return


_BASE_ABI_PROFILES: Dict[str, Dict[str, Any]] = {
    "ptr8_generic": {
        "slot_stride": 8,
        "header_slots": [],
        "table_base_offset": 0,
        "verified_when_aligned": False,
    },
    "msvc_cpp": {
        "slot_stride": 8,
        "header_slots": [],
        "table_base_offset": 0,
        "verified_when_aligned": True,
    },
    "itanium_cpp": {
        "slot_stride": 8,
        "header_slots": [],
        "table_base_offset": 0,
        "verified_when_aligned": True,
    },
    "rust_dyn": {
        "slot_stride": 8,
        "header_slots": ["drop_in_place", "size", "align"],
        "table_base_offset": 0,
        "verified_when_aligned": True,
    },
    "il2cpp_v39": {
        "slot_stride": 16,
        "header_slots": [],
        "table_base_offset": None,
        "verified_when_aligned": True,
    },
}

ABI_PROFILES: Dict[str, Dict[str, Any]] = {
    k: {
        "slot_stride": v["slot_stride"],
        "header_slots": list(v["header_slots"]),
        "table_base_offset": v["table_base_offset"],
        "verified_when_aligned": v["verified_when_aligned"],
    }
    for k, v in _BASE_ABI_PROFILES.items()
}
_ACTIVE_ABI_PROFILE: str = "ptr8_generic"


def set_active_abi_profile(name: str) -> None:
    """Select an active ABI vtable descriptor profile by name."""
    global _ACTIVE_ABI_PROFILE
    if name not in ABI_PROFILES:
        raise ValueError(f"Unknown ABI profile: {name}")
    _ACTIVE_ABI_PROFILE = name


def get_active_abi_profile() -> str:
    """Return the active ABI profile name."""
    return _ACTIVE_ABI_PROFILE


def load_abi_profile(source: str | Dict[str, Any]) -> List[str]:
    """Load custom ABI descriptor profiles from a JSON file path or dict."""
    if isinstance(source, str):
        with open(source, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    elif isinstance(source, dict):
        data = source
    else:
        raise TypeError("source must be a JSON file path or dict")

    if not isinstance(data, dict):
        raise ValueError("ABI profile JSON must map profile names to specs")

    loaded: List[str] = []
    for name, spec in data.items():
        if not isinstance(spec, dict):
            continue
        base_off = spec.get("table_base_offset", 0)
        ABI_PROFILES[str(name)] = {
            "slot_stride": int(spec.get("slot_stride", 8)),
            "header_slots": [str(h) for h in (spec.get("header_slots") or [])],
            "table_base_offset": int(base_off) if base_off is not None else None,
            "verified_when_aligned": bool(spec.get("verified_when_aligned", False)),
        }
        loaded.append(str(name))
    return loaded


def reset_abi_profiles() -> None:
    """Restore built-in ABI profiles and reset active profile to ptr8_generic."""
    global _ACTIVE_ABI_PROFILE
    ABI_PROFILES.clear()
    for k, v in _BASE_ABI_PROFILES.items():
        ABI_PROFILES[k] = {
            "slot_stride": v["slot_stride"],
            "header_slots": list(v["header_slots"]),
            "table_base_offset": v["table_base_offset"],
            "verified_when_aligned": v["verified_when_aligned"],
        }
    _ACTIVE_ABI_PROFILE = "ptr8_generic"


def vtable_slot_index(offset: int, profile: str | None = None) -> Dict[str, Any]:
    """Map a byte offset inside a vtable/class table to a slot index & role under the ABI profile."""
    prof_name = profile or _ACTIVE_ABI_PROFILE
    if prof_name not in ABI_PROFILES:
        raise ValueError(f"Unknown ABI profile: {prof_name}")
    prof = ABI_PROFILES[prof_name]
    base = prof.get("table_base_offset")
    stride = int(prof.get("slot_stride", 8) or 0)
    headers = prof.get("header_slots") or []
    verified = bool(prof.get("verified_when_aligned", False))

    if base is None or stride <= 0 or offset < int(base):
        return {"slot": None, "role": None, "confidence": "heuristic_slot"}
    rel = offset - int(base)
    if rel % stride != 0:
        return {"slot": None, "role": None, "confidence": "heuristic_slot"}
    slot_idx = rel // stride
    role = str(headers[slot_idx]) if slot_idx < len(headers) else None
    conf = "verified_abi" if verified else "heuristic_slot"
    return {"slot": slot_idx, "role": role, "confidence": conf}


# x86/x64: [rax+0x18] or [rdi+16] (skip stack/frame pointers rsp/esp/rbp/ebp)
X86_OFFSET_REGEX = re.compile(
    r"\[(?!(?:[re]?[sb]p|rip)\b)[a-z0-9_]+\s*\+\s*(0x[0-9a-fA-F]+|[0-9a-fA-F]+h|\d+)\b",
    re.IGNORECASE,
)
# ARM/ARM64: [X0, #0x18] or [R0, #24] (skip stack pointer SP)
ARM_OFFSET_REGEX = re.compile(
    r"\[(?!(?:sp|wsp|x29|fp)\b)[a-z0-9_]+\s*,\s*#(0x[0-9a-fA-F]+|\d+)\b",
    re.IGNORECASE,
)

CRT_PREFIXES = (
    "__scrt_", "_seh_", "_initterm", "_guard_", "__security_",
    "__cxa_", "_unwind_", "__stack_chk", "__aeabi_", "unknown_libname",
    "_znst", "_znkst", "_zst",
)
CRT_EXACT = {
    "_c_exit", "_cexit", "_exit", "exit", "atexit", "_onexit",
    "_register_thread_local_exe_atexit_callback", "start",
}


def is_crt_boilerplate(name: str) -> bool:
    """Return True for compiler/CRT startup and runtime helper functions."""
    if not name:
        return False
    low = name.lower().lstrip("?@")
    if low in CRT_EXACT:
        return True
    return any(low.startswith(p) for p in CRT_PREFIXES)


RUNTIME_PLUMBING_PREFIXES = (
    "il2cpp_", "baselib_", "gc_", "mono_gc_", "boehm_",
    "unity_malloc", "unity_free", "operator new", "operator delete",
)


def is_runtime_plumbing(name: str) -> bool:
    """Return True for high-fan-in runtime/VM plumbing (e.g. il2cpp_runtime_class_init_0, Baselib_SystemFutex_*)."""
    if not name:
        return False
    if is_crt_boilerplate(name):
        return True
    low = name.lower().lstrip("?@_")
    return any(low.startswith(p) for p in RUNTIME_PLUMBING_PREFIXES)


def _rank_and_trim_facts(
    imports: List[str],
    import_xrefs: Dict[str, int],
    strings: List[str],
    globals_touched: List[str] | Set[str],
    offsets: List[str] | Set[str],
    max_imports: int = 12,
    max_strings: int = 10,
    max_globals: int = 12,
    max_offsets: int = 12,
    vtable_slots: List[str] | Set[str] | None = None,
    max_vtable_slots: int = 8,
    global_xrefs: Dict[str, int] | None = None,
) -> Dict[str, Any]:
    """
    Rank imports, strings, globals, struct offsets, and vtable slots by signal
    strength before trimming so alphabetical 'A...' boilerplate never evicts 'Z...' landmarks.
    """
    uniq_imports = list(set(imports))
    uniq_imports.sort(
        key=lambda imp: (
            -int(bool(score_landmark_text(imp, is_api=True))),
            -idf_damping(import_xrefs.get(imp, 1)),
            import_xrefs.get(imp, 1),
            imp,
        )
    )
    top_imports = uniq_imports[:max_imports]

    uniq_strings = list(set(strings))
    uniq_strings.sort(
        key=lambda s: (
            int(is_boilerplate_string(s)),
            -int(bool(score_landmark_text(s, is_api=False))),
            -min(len(s), 64),
            s,
        )
    )
    top_strings = uniq_strings[:max_strings]

    def _global_rank(g: str) -> Tuple[int, int, str]:
        label = g.split(" (0x", 1)[0]
        is_anon = label.startswith(("qword_", "dword_", "unk_", "off_", "byte_", "word_", "xmmword_", "stru_"))
        has_domain = bool(score_landmark_text(label, is_api=False)) or any(
            tok in label.lower() for tok in ("typeinfo", "instance", "manager", "singleton")
        )
        return (int(is_anon), -int(has_domain), g)

    top_globals = sorted(set(globals_touched), key=_global_rank)[:max_globals]

    def _offset_rank(off: str) -> Tuple[int, int, str]:
        val = parse_offset_value(off)
        if val is None:
            return (2, 0, off)
        is_header = 1 if val <= 0x18 else 0
        return (is_header, val, off)

    top_offsets = sorted(set(offsets), key=_offset_rank)[:max_offsets]
    top_vtable_slots = sorted(
        set(vtable_slots or []),
        key=lambda off: (parse_offset_value(off) if parse_offset_value(off) is not None else 0, off),
    )[:max_vtable_slots]

    g_xref_map = global_xrefs or {}
    return {
        "imports": top_imports,
        "import_xrefs": {k: import_xrefs[k] for k in top_imports if k in import_xrefs},
        "strings": top_strings,
        "globals": top_globals,
        "global_xrefs": {k: g_xref_map[k] for k in top_globals if k in g_xref_map},
        "offsets": top_offsets,
        "vtable_slots": top_vtable_slots,
    }


def tokenize_landmark(text: str) -> Set[str]:
    """
    Split symbols, API names, and strings into lowercase word tokens on
    underscores, punctuation, and camelCase boundaries so short keywords
    like 'ui', 'text', or 'read' don't false-match 'acquire'/'Context'/'thread'.
    """
    if not text:
        return set()
    # Insert spaces at camelCase / PascalCase transitions (e.g. RtlCaptureContext -> Rtl Capture Context)
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", spaced)
    raw_tokens = re.findall(r"[A-Za-z0-9]+", spaced.lower())
    tokens = set(raw_tokens)
    # Preserve underscored compound APIs like android_log_print
    for m in re.findall(r"[a-z0-9]+(?:_[a-z0-9]+)+", text.lower()):
        tokens.add(m)
    return tokens


def parse_offset_value(raw: str) -> int | None:
    """Parse an IDA hex/decimal immediate (e.g. '0x18', '18h', '24') into an int."""
    s = raw.strip().lower()
    try:
        if s.startswith("0x"):
            return int(s, 16)
        if s.endswith("h"):
            return int(s[:-1], 16)
        return int(s, 10)
    except ValueError:
        return None


_SKIP_BASE_REGS: Set[str] = {
    "rsp", "esp", "rbp", "ebp", "rip", "eip", "sp", "wsp", "x29", "fp",
}


def _build_x86_reg_family() -> Dict[str, str]:
    fam: Dict[str, str] = {
        "rax": "rax", "eax": "rax", "ax": "rax", "al": "rax", "ah": "rax",
        "rbx": "rbx", "ebx": "rbx", "bx": "rbx", "bl": "rbx", "bh": "rbx",
        "rcx": "rcx", "ecx": "rcx", "cx": "rcx", "cl": "rcx", "ch": "rcx",
        "rdx": "rdx", "edx": "rdx", "dx": "rdx", "dl": "rdx", "dh": "rdx",
        "rsi": "rsi", "esi": "rsi", "si": "rsi", "sil": "rsi",
        "rdi": "rdi", "edi": "rdi", "di": "rdi", "dil": "rdi",
        "rbp": "rbp", "ebp": "rbp", "bp": "rbp", "bpl": "rbp",
        "rsp": "rsp", "esp": "rsp", "sp": "rsp", "spl": "rsp",
        "rip": "rip", "eip": "rip", "ip": "rip",
    }
    for i in range(8, 16):
        r = f"r{i}"
        fam[r] = r
        fam[f"{r}d"] = r
        fam[f"{r}w"] = r
        fam[f"{r}b"] = r
    return fam


_X86_REG_FAMILY: Dict[str, str] = _build_x86_reg_family()
_ARM_REG_RE = re.compile(r"^(?:[xw](?:[0-9]|[12][0-9]|30)|r(?:[0-9]|1[0-5])|wsp|sp|fp|lr|xzr|wzr)$", re.IGNORECASE)
_BRACKET_OP_RE = re.compile(r"\[([^\[\]]+)\]")
_SCALED_OR_SHIFT_RE = re.compile(r"(\*\s*[248]|lsl\s*#)", re.IGNORECASE)
_X86_MEM_OFF_RE = re.compile(r"^\s*([a-z0-9_]+)\s*\+\s*(0x[0-9a-f]+|[0-9a-f]+h|\d+)\s*$", re.IGNORECASE)
_ARM_MEM_OFF_RE = re.compile(r"^\s*([a-z0-9_]+)\s*,\s*#(0x[0-9a-f]+|\d+)\s*$", re.IGNORECASE)
_ZERO_DEREF_RE = re.compile(
    r"^(?:(?:[qdxb]|dq|xmm|ymm)?word\s+ptr\s+)?\[\s*([a-z0-9_]+)\s*(?:(?:\+|,\s*#)\s*(?:0x0+|0+h|0+))?\s*\]$",
    re.IGNORECASE,
)
_NON_DEST_MNEMS: Set[str] = {
    "cmp", "test", "tst", "cmn", "str", "strb", "strh", "stp", "stur",
    "push", "ret", "retn", "cbz", "cbnz", "tbz", "tbnz", "b", "nop",
}
_PRINTF_SPEC_RE = re.compile(r"%[-+ #0]*(?:\d+|\*)?(?:\.(?:\d+|\*))?(?:hh|h|ll|l|j|z|t|L)?[a-zA-Z%]")
_DOTNET_PLACEHOLDER_RE = re.compile(r"\{\d+(?::[^}]*)?\}")


def _canonical_reg(reg: str) -> str:
    r = reg.strip().lower()
    if r in _X86_REG_FAMILY:
        return _X86_REG_FAMILY[r]
    if len(r) >= 2 and r[0] in ("x", "w") and r[1:].isdigit():
        return f"x{r[1:]}"
    if r in ("wsp", "sp"):
        return "sp"
    if r == "fp":
        return "x29"
    if r == "lr":
        return "x30"
    if r == "wzr":
        return "xzr"
    return r


def _is_register_token(tok: str) -> bool:
    t = tok.strip().lower()
    return (t in _X86_REG_FAMILY) or bool(_ARM_REG_RE.match(t))


def _split_disasm_line(line: str) -> Tuple[str, str]:
    clean = line.split(";", 1)[0].split("//", 1)[0].strip()
    if not clean:
        return "", ""
    parts = clean.split(None, 1)
    mnem = parts[0].lower()
    ops = parts[1].strip() if len(parts) > 1 else ""
    while mnem in ("lock", "rep", "repe", "repz", "repne", "repnz") and ops:
        parts = ops.split(None, 1)
        mnem = parts[0].lower()
        ops = parts[1].strip() if len(parts) > 1 else ""
    return mnem, ops


def _has_tls_prefix(ops: str, bracket_start: int) -> bool:
    prefix = ops[max(0, bracket_start - 10):bracket_start].rstrip().lower()
    return prefix.endswith(("gs:", "fs:"))


def extract_offset_facts(disasm_lines: List[str]) -> Dict[str, Set[str]]:
    """
    Extract struct field offsets and vtable-tainted slot offsets across a
    function's disassembly lines (IDA & Ghidra dialects, x86/x64 & ARM64).
    """
    offsets: Set[str] = set()
    vtable_slots: Set[str] = set()
    tainted_regs: Set[str] = set()

    for line in disasm_lines:
        mnem, ops = _split_disasm_line(line)
        if not mnem or mnem in ("call", "callq", "jmp", "blr", "br"):
            continue

        for m in _BRACKET_OP_RE.finditer(ops):
            if _has_tls_prefix(ops, m.start()):
                continue
            inner = m.group(1)
            if _SCALED_OR_SHIFT_RE.search(inner):
                continue
            m_off = _X86_MEM_OFF_RE.match(inner) or _ARM_MEM_OFF_RE.match(inner)
            if not m_off:
                continue
            base_raw, off_raw = m_off.groups()
            if base_raw.lower() in _SKIP_BASE_REGS:
                continue
            val = parse_offset_value(off_raw)
            if val is None or not (0x4 <= val <= 0x4000):
                continue
            norm_off = f"0x{val:X}"
            if _canonical_reg(base_raw) in tainted_regs:
                vtable_slots.add(norm_off)
            else:
                offsets.add(norm_off)

        # 1-step taint tracking on destination register
        if mnem not in _NON_DEST_MNEMS and not mnem.startswith(("j", "b.")) and ops:
            comma_parts = ops.split(",", 1)
            dst_tok = comma_parts[0].strip()
            if _is_register_token(dst_tok):
                canon_dst = _canonical_reg(dst_tok)
                tainted_now = False
                if mnem in ("mov", "ldr", "ldur") and len(comma_parts) == 2:
                    src_part = comma_parts[1].strip()
                    if not re.match(r"^(?:gs|fs)\s*:", src_part, re.IGNORECASE):
                        m_zero = _ZERO_DEREF_RE.match(src_part)
                        if m_zero and m_zero.group(1).lower() not in _SKIP_BASE_REGS:
                            tainted_now = True
                if tainted_now:
                    tainted_regs.add(canon_dst)
                else:
                    tainted_regs.discard(canon_dst)

            if mnem == "ldp" and len(comma_parts) == 2:
                rest = comma_parts[1].split(",", 1)[0].strip()
                if _is_register_token(rest):
                    tainted_regs.discard(_canonical_reg(rest))

    return {"offsets": offsets, "vtable_slots": vtable_slots}


def extract_offsets_from_disasm(disasm: str) -> Set[str]:
    """Extract normalized hex struct-like field offsets from x86/x64 or ARM/ARM64 disasm."""
    return extract_offset_facts([disasm])["offsets"]


def classify_call_site(disasm: str) -> str:
    """
    Classify a disassembly instruction's call/branch site across IDA and Ghidra
    dialects (x86/x64 and ARM64).
    """
    mnem, ops = _split_disasm_line(disasm)
    if not mnem:
        return "none"
    if mnem == "bl":
        return "direct"
    if mnem in ("blr", "br"):
        return "indirect_reg"
    if mnem not in ("call", "callq", "jmp", "b"):
        return "none"

    ops_clean = re.sub(
        r"\b(?:qword|dword|word|byte|xword|near|far|short)\s+(?:ptr\s+)?|\bptr\b",
        "",
        ops,
        flags=re.IGNORECASE,
    ).strip()

    m_br = _BRACKET_OP_RE.search(ops_clean)
    if m_br:
        inner = m_br.group(1)
        if mnem in ("jmp", "b") and _SCALED_OR_SHIFT_RE.search(inner):
            return "none"
        tokens = re.findall(r"[A-Za-z0-9_]+", inner)
        has_gp_reg = any(
            _is_register_token(t) and t.lower() not in ("rip", "eip")
            for t in tokens
        )
        return "indirect_mem" if has_gp_reg else "rip_slot"

    if re.match(r"^(?:cs|ds)\s*:", ops_clean, re.IGNORECASE):
        return "rip_slot"
    if _is_register_token(ops_clean):
        return "indirect_reg"
    if ops_clean:
        return "direct" if mnem in ("call", "callq") else "tail_jmp"
    return "none"


def is_boilerplate_string(s: str) -> bool:
    """Return True if stripping printf/format specifiers and .NET placeholders leaves <3 alpha chars."""
    if not s:
        return True
    stripped = _PRINTF_SPEC_RE.sub("", s)
    stripped = _DOTNET_PLACEHOLDER_RE.sub("", stripped)
    return sum(1 for ch in stripped if ch.isalpha()) < 3


def looks_obfuscated_symbol(name: str) -> bool:
    """
    Detect randomly generated / obfuscated identifiers (e.g. BeeByte / ProGuard /
    IL2CPP export scrambling like 'CZMAdGCNhMB', 'EtWUi_CxVsQ', 'aqCuDAzegHP')
    characterized by many erratic case transitions producing 1-2 char fragments.
    """
    if not name or len(name) < 8 or any(c in name for c in ("@", "?", "::", " ")):
        return False
    compact = name.replace("_", "")
    if len(compact) < 8 or not compact.isalpha():
        return False
    spaced = re.sub(r"([a-z])([A-Z])", r"\1 \2", compact)
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", spaced)
    frags = spaced.split()
    # Real camelCase identifiers (e.g. CreateNLSocket, GetNetworkParams) have
    # readable words; random gibberish fragments into many tiny 1-2 char pieces.
    if len(frags) >= 4:
        tiny = sum(1 for f in frags if len(f) <= 2)
        if tiny >= 2 and (tiny / len(frags)) >= 0.45:
            return True
    return False


def is_plausible_string(text: str) -> bool:
    """Filter out binary garbage accidentally decoded as UTF-16/UTF-8 strings."""
    if not text or len(text) < 3:
        return False
    printable = sum(1 for ch in text if ch.isprintable() and ord(ch) < 0x10000)
    alnum = sum(1 for ch in text if ch.isalnum())
    return alnum >= 2 and (printable / len(text)) >= 0.85


def score_landmark_text(text: str, is_api: bool = False) -> Dict[str, float]:
    """Return raw domain matches for a single landmark string or symbol name."""
    if not text:
        return {}
    clean_low = text.strip().lower()
    if clean_low in API_DOMAIN_OVERRIDES:
        return {API_DOMAIN_OVERRIDES[clean_low]: 1.0}
    if is_api and clean_low in GENERIC_OS_APIS:
        return {}

    tokens = tokenize_landmark(text)
    if not tokens:
        return {}

    # Guard against C++ STL containers (std::vector is a dynamic array, not a 3D math vector)
    if "std" in tokens:
        tokens.discard("vector")
    # Guard against OS file/sync deletion APIs (DeleteFileW, DeleteCriticalSection) false-matching Memory 'delete'
    if tokens & {"file", "volume", "directory", "registry", "key", "criticalsection"}:
        tokens.discard("delete")

    # If an API/symbol is clearly a low-level synchronization primitive (e.g.
    # Baselib_SystemFutex_Wait@il2cpp_baselib), score it only as Concurrency/Sync
    # so its runtime namespace doesn't inflate Engine/Runtime/Bridge.
    if is_api and (tokens & SYNC_TOKENS):
        return {"Concurrency / Sync": 1.0}

    hits: Dict[str, float] = {}
    for domain, keywords in DOMAIN_PATTERNS.items():
        for kw in keywords:
            if kw in tokens:
                hits[domain] = hits.get(domain, 0.0) + 1.0
                break
    return hits


def idf_damping(xref_count: int) -> float:
    """
    Ubiquity damping (TF-IDF style): landmarks called in 1-2 places keep full
    weight (1.0), while plumbing called in hundreds of places decays smoothly.
    """
    return 1.0 / math.log2(max(2.0, float(xref_count)))


def compute_probabilistic_roles(
    nodes: Dict[str, Dict[str, Any]],
    hop_decay: float = 0.5,
) -> List[Dict[str, Any]]:
    """
    Propagate landmark evidence across the k-hop neighborhood with exponential
    hop decay (weight = hop_decay ** hop), directional caller/callee weighting,
    IDF ubiquity damping, and family deduplication, then normalize into probabilities.
    """
    raw_scores: Dict[str, float] = defaultdict(float)
    evidence_scored: Dict[str, List[Tuple[float, str]]] = defaultdict(list)
    seen_sym_family: Dict[Tuple[str, str], int] = defaultdict(int)
    seen_str_family: Dict[Tuple[str, str], int] = defaultdict(int)

    for node_id, info in nodes.items():
        hop = info.get("hop", 0)
        relation = info.get("relation")
        rel_w = RELATION_WEIGHTS.get(relation, 1.0) if relation else 1.0
        weight = (hop_decay ** hop) * rel_w
        import_xrefs: Dict[str, int] = info.get("import_xrefs", {})
        caller_cnt = int(info.get("caller_count", 0))

        # Score function name if non-generic (skip runtime plumbing hubs at hop > 0
        # and COMDAT/ICF-folded stubs whose chosen alias name is arbitrary)
        name = info.get("name", "")
        icf_aliases = int(info.get("icf_aliases", 0))
        if name and not name.startswith(("sub_", "FUN_", "loc_")) and icf_aliases < 3:
            if not (hop > 0 and is_runtime_plumbing(name)):
                sym_damp = idf_damping(caller_cnt) if (hop > 0 and caller_cnt > 2) else 1.0
                sym_key = name.lower().strip()
                for dom, val in score_landmark_text(name, is_api=False).items():
                    dom_w = DOMAIN_WEIGHTS.get(dom, 1.0)
                    fam_cnt = seen_sym_family[(dom, sym_key)]
                    seen_sym_family[(dom, sym_key)] = fam_cnt + 1
                    fam_damp = 1.0 / (1.0 + fam_cnt)
                    contrib = val * weight * 1.4 * dom_w * sym_damp * fam_damp
                    raw_scores[dom] += contrib
                    evidence_scored[dom].append((contrib, f"sym:{name} (hop {hop})"))

        # Score strings referenced by this node (with diminishing returns for duplicates)
        for s in info.get("strings", []):
            if is_boilerplate_string(s):
                continue
            s_key = s.lower().strip()
            for dom, val in score_landmark_text(s, is_api=False).items():
                dom_w = DOMAIN_WEIGHTS.get(dom, 1.0)
                fam_cnt = seen_str_family[(dom, s_key)]
                seen_str_family[(dom, s_key)] = fam_cnt + 1
                fam_damp = 1.0 / (1.0 + fam_cnt)
                contrib = val * weight * 1.6 * dom_w * fam_damp
                raw_scores[dom] += contrib
                short = s if len(s) <= 28 else s[:25] + "..."
                evidence_scored[dom].append((contrib, f'str:"{short}" (hop {hop})'))

        # Score imported APIs called by this node (with IDF ubiquity damping)
        for imp in info.get("imports", []):
            for dom, val in score_landmark_text(imp, is_api=True).items():
                dom_w = DOMAIN_WEIGHTS.get(dom, 1.0)
                xref_cnt = import_xrefs.get(imp, 1)
                damp = idf_damping(xref_cnt)
                contrib = val * weight * 1.8 * dom_w * damp
                raw_scores[dom] += contrib
                xref_note = f", {xref_cnt}x" if xref_cnt > 2 else ""
                evidence_scored[dom].append((contrib, f"api:{imp} (hop {hop}{xref_note})"))

    total = sum(raw_scores.values())
    if total <= 0:
        return [{"domain": "Unknown / Pure Logic", "probability": 1.0, "evidence": []}]

    ranked = []
    for dom, sc in sorted(raw_scores.items(), key=lambda kv: kv[1], reverse=True):
        top_ev: List[str] = []
        seen_ev: Set[str] = set()
        for _c, label in sorted(evidence_scored[dom], key=lambda item: (-item[0], item[1])):
            if label in seen_ev:
                continue
            seen_ev.add(label)
            top_ev.append(label)
            if len(top_ev) >= 5:
                break
        ranked.append({
            "domain": dom,
            "probability": round(sc / total, 4),
            "raw_score": round(sc, 3),
            "evidence": top_ev,
        })
    return ranked


def classify_confidence(total_raw_score: float) -> str:
    """Classify overall landmark evidence strength independent of normalized percentages."""
    if total_raw_score <= 0.0:
        return "none"
    if total_raw_score < 0.75:
        return "low"
    if total_raw_score < 2.0:
        return "medium"
    return "high"


def demangle_symbol_label(name: str) -> str:
    """
    Produce a concise, readable C++ symbol label (e.g. 'BattleUnit::ApplyDamage')
    from MSVC ('?...') or Itanium ('_ZN...E') mangled names. Uses IDA's native
    demangler when running inside IDA, with a lightweight pure-Python fallback.
    """
    if not name:
        return name
    s = name.strip()
    if not s.startswith(("?", "_Z")):
        return s

    if IN_IDA:
        try:
            flags = getattr(ida_name, "MNG_SHORT_FORM", 0)
            demangled = ida_name.demangle_name(s, flags)
            if demangled:
                # Trim parameter list / return type noise for compact labels
                head = demangled.split("(", 1)[0].strip()
                parts = head.split()
                if parts:
                    return parts[-1][:120]
        except Exception:
            pass

    # Pure-Python MSVC fallback: ?Method@Class@Namespace@@... -> Namespace::Class::Method
    if s.startswith("?") and "@@" in s:
        body = s[1:].split("@@", 1)[0]
        parts = [p for p in body.split("@") if p and not p.startswith("?")]
        if parts:
            return "::".join(reversed(parts))[:120]

    # Pure-Python Itanium fallback: _ZN10BattleUnit11ApplyDamageEf -> BattleUnit::ApplyDamage
    if s.startswith("_ZN"):
        idx = 3
        n = len(s)
        parts = []
        while idx < n and s[idx] != "E":
            if not s[idx].isdigit():
                break
            num_start = idx
            while idx < n and s[idx].isdigit():
                idx += 1
            length = int(s[num_start:idx])
            if length <= 0 or idx + length > n:
                break
            parts.append(s[idx:idx + length])
            idx += length
        if parts:
            return "::".join(parts)[:120]

    return s


def _clean_anchor_label(evidence_item: str) -> str:
    """Extract a short, IDA-safe identifier from a landmark evidence string."""
    if not evidence_item:
        return "logic"
    # Strip leading kind tag ('api:', 'sym:', 'str:') and trailing '(hop ...)'
    s = re.sub(r"^(?:api|sym|str):", "", evidence_item.strip())
    s = re.sub(r"\s*\([^)]*\)\s*$", "", s).strip().strip('"').strip("'")
    # Strip ELF symbol versions (connect@@LIBC) before demangling
    if "@@" in s and not s.startswith("?"):
        s = s.split("@@")[0]
    s = demangle_symbol_label(s)
    # Keep safe identifier characters, max 24 chars
    s = re.sub(r"[^A-Za-z0-9_]+", "_", s).strip("_")
    return (s[:24] or "logic")


def evaluate_local_suggestion(
    root_id: str,
    root_name: str,
    top_roles: List[Dict[str, Any]],
    confidence: str,
    shared_offsets: List[Dict[str, Any]] | None = None,
    node_count: int = 0,
) -> Dict[str, Any]:
    """
    Stage 3.1 (Local-First, $0):
    Generate a deterministic name + IDA comment when evidence is clear, and decide
    whether this function actually warrants AI escalation (last resort / speed-up).
    """
    top = top_roles[0] if top_roles else {"domain": "Unknown / Pure Logic", "probability": 1.0, "evidence": []}
    top_dom = top.get("domain", "Unknown / Pure Logic")
    top_prob = float(top.get("probability", 0.0))
    ev_list = top.get("evidence", []) or []

    ai_reasons: List[str] = []
    if confidence in ("none", "low") or top_dom == "Unknown / Pure Logic":
        ai_reasons.append("low_or_no_confidence")
    if len(top_roles) >= 2:
        second_prob = float(top_roles[1].get("probability", 0.0))
        if (top_prob - second_prob) < 0.20 and confidence not in ("none", "low"):
            ai_reasons.append("ambiguous_domain_split")
    if shared_offsets:
        # On large graphs (e.g. 64-bit C++/IL2CPP), 0x0..0x18 alias almost every object header;
        # require non-header shared offsets (> 0x18) before escalating solely for struct layout.
        if node_count > 10:
            multi_fn_offsets = [
                o for o in shared_offsets
                if not o.get("is_hub", False)
                and len(o.get("touched_by", [])) >= 2
                and not o.get("header_like", (parse_offset_value(str(o.get("offset", ""))) or 0) <= 0x18)
            ]
        else:
            multi_fn_offsets = [
                o for o in shared_offsets
                if not o.get("is_hub", False) and len(o.get("touched_by", [])) >= 2
            ]
        if len(multi_fn_offsets) >= 3:
            ai_reasons.append("rich_shared_struct_offsets")

    # Deterministic naming only when unnamed and evidence is clear (HIGH/MEDIUM + dominant role)
    addr_hex = root_id.replace("0x", "").replace("0X", "")
    is_unnamed = root_name.startswith(("sub_", "FUN_", "loc_"))
    suggested_name = None
    if is_unnamed and confidence in ("high", "medium") and top_prob >= 0.55 and top_dom in DOMAIN_SHORT_PREFIX:
        prefix = DOMAIN_SHORT_PREFIX[top_dom]
        anchor = _clean_anchor_label(ev_list[0]) if ev_list else "fn"
        suggested_name = f"sd_{prefix}_{anchor}_{addr_hex}"

    # Deterministic concise IDA comment
    if top_dom == "Unknown / Pure Logic":
        comment = "[SixDegrees] Unknown / Pure Logic (no nearby landmarks; candidate for AI review)"
    else:
        ev_preview = ", ".join(_clean_anchor_label(e) for e in ev_list[:3])
        comment = f"[SixDegrees] {top_dom} ({top_prob * 100:.1f}%, {confidence.upper()}) | via {ev_preview}"

    return {
        "suggested_name": suggested_name,
        "comment": comment,
        "solved_locally": len(ai_reasons) == 0,
        "needs_ai": len(ai_reasons) > 0,
        "ai_reasons": ai_reasons,
    }


def build_context_bundle(
    root_id: str,
    nodes: Dict[str, Dict[str, Any]],
    edges: List[Dict[str, Any]],
    max_hops: int,
    binary_name: str = "unknown",
    effective_hops: int | None = None,
) -> Dict[str, Any]:
    """Assemble the compact, token-efficient Six-Degrees JSON bundle."""
    roles = compute_probabilistic_roles(nodes)
    total_raw = round(sum(r.get("raw_score", 0.0) for r in roles), 3)
    confidence = classify_confidence(total_raw)
    all_offsets: Dict[str, List[str]] = defaultdict(list)
    all_vtable_slots: Dict[str, List[str]] = defaultdict(list)
    all_globals: Dict[str, List[str]] = defaultdict(list)
    global_xref_map: Dict[str, int] = {}

    for nid, info in nodes.items():
        for g_name, g_cnt in (info.get("global_xrefs") or {}).items():
            if int(g_cnt) > global_xref_map.get(g_name, 0):
                global_xref_map[g_name] = int(g_cnt)
        if info.get("is_hub", False):
            continue
        label = f"{info.get('name', nid)} (hop {info.get('hop', 0)})"
        for off in info.get("offsets", []):
            all_offsets[off].append(label)
        for slot_off in info.get("vtable_slots", []):
            all_vtable_slots[slot_off].append(label)
        for g in info.get("globals", []):
            all_globals[g].append(label)

    def _shared_offset_sort_key(kv: Tuple[str, List[str]]) -> Tuple[int, int, int, str]:
        off, fn_list = kv
        val = parse_offset_value(off)
        is_hdr = 1 if (val is not None and val <= 0x18 and len(nodes) > 10) else 0
        return (is_hdr, -len(fn_list), val if val is not None else 0, off)

    shared_offsets = [
        {
            "offset": off,
            "header_like": (parse_offset_value(off) or 0) <= 0x18,
            "touched_by": fn_list[:6],
        }
        for off, fn_list in sorted(all_offsets.items(), key=_shared_offset_sort_key)[:12]
    ]

    vtable_slots_summary: List[Dict[str, Any]] = []
    for off, fn_list in sorted(
        all_vtable_slots.items(),
        key=lambda kv: (-len(kv[1]), parse_offset_value(kv[0]) or 0, kv[0]),
    )[:12]:
        val = parse_offset_value(off)
        slot_info = (
            vtable_slot_index(val)
            if val is not None
            else {"slot": None, "role": None, "confidence": "heuristic_slot"}
        )
        vtable_slots_summary.append({
            "offset": off,
            "slot": slot_info["slot"],
            "role": slot_info["role"],
            "confidence": slot_info["confidence"],
            "touched_by": fn_list[:6],
        })

    shared_globals = [
        {"global": g, "touched_by": fn_list[:6]}
        for g, fn_list in sorted(all_globals.items(), key=lambda kv: len(kv[1]), reverse=True)
        if len(fn_list) >= 2 and global_xref_map.get(g, 0) < GLOBAL_UBIQUITY_XREFS
    ][:10]

    ubiquitous_globals = [
        {
            "global": g,
            "xref_count": global_xref_map.get(g, 0),
            "touched_by": fn_list[:6],
        }
        for g, fn_list in sorted(
            all_globals.items(),
            key=lambda kv: (-global_xref_map.get(kv[0], 0), -len(kv[1]), kv[0]),
        )
        if global_xref_map.get(g, 0) >= GLOBAL_UBIQUITY_XREFS
    ][:5]

    root_name = nodes.get(root_id, {}).get("name", root_id)
    local_suggestion = evaluate_local_suggestion(
        root_id=root_id,
        root_name=root_name,
        top_roles=roles[:4],
        confidence=confidence,
        shared_offsets=shared_offsets,
        node_count=len(nodes),
    )

    eff_hops = effective_hops if effective_hops is not None else max_hops
    return {
        "schema": "six-degrees-ida/v1",
        "binary": binary_name,
        "root": root_id,
        "max_hops": max_hops,
        "effective_hops": eff_hops,
        "adaptive_expanded": eff_hops > max_hops,
        "summary": {
            "node_count": len(nodes),
            "edge_count": len(edges),
            "confidence": confidence,
            "total_raw_score": total_raw,
            "abi_profile": get_active_abi_profile(),
            "top_roles": roles[:4],
            "shared_offsets": shared_offsets,
            "vtable_slots": vtable_slots_summary,
            "shared_globals": shared_globals,
            "ubiquitous_globals": ubiquitous_globals,
            "local_suggestion": local_suggestion,
        },
        "nodes": list(nodes.values()),
        "edges": edges,
    }


def build_ai_prompt_pack(
    bundle: Dict[str, Any],
    max_pseudocode_chars: int = 1200,
) -> Dict[str, Any]:
    """
    Stage 3.2 (Optional Last-Resort / Speed-Up AI Prompt Pack):
    Distill a Six Degrees bundle into a minimal ~350-700 token prompt containing
    only the deterministic summary, shared struct offsets, informative hop-1
    landmarks, and trimmed root pseudocode — never dumping full neighbor bodies.
    """
    summary = bundle.get("summary", {})
    local_sug = summary.get("local_suggestion", {})
    nodes = bundle.get("nodes", [])
    root_id = bundle.get("root", "")
    root_node = next((n for n in nodes if n.get("id") == root_id), nodes[0] if nodes else {})

    node_count = int(summary.get("node_count", len(nodes)))
    roles_lines = [
        f"- {r['domain']}: {r['probability']*100:.1f}% ({', '.join(r.get('evidence', [])[:3])})"
        for r in summary.get("top_roles", [])[:3]
    ]
    offset_lines = [
        f"- +{o['offset']}{' [hdr?]' if (node_count > 10 and o.get('header_like')) else ''} "
        f"(touched by {len(o.get('touched_by', []))} fns: {', '.join(o.get('touched_by', [])[:3])})"
        for o in summary.get("shared_offsets", [])[:6]
    ]
    global_lines = [
        f"- {g['global']} (touched by {len(g.get('touched_by', []))} fns: {', '.join(g.get('touched_by', [])[:3])})"
        for g in summary.get("shared_globals", [])[:6]
    ]

    # Rank hop-1 neighbors by informativeness instead of arbitrary dict order
    hop1_candidates: List[Tuple[float, str]] = []
    for n in nodes:
        if n.get("hop") != 1:
            continue
        nm = n.get("name", "")
        rel = n.get("relation", "")
        is_hub = bool(n.get("is_hub", False))
        caller_cnt = int(n.get("caller_count", 0))
        icf_aliases = int(n.get("icf_aliases", 0))
        n_cliffs = int(n.get("indirect_cliffs", 0))
        imps = n.get("imports", []) or []
        strs = n.get("strings", []) or []
        globs = n.get("globals", []) or []
        has_named_sym = bool(nm and not nm.startswith(("sub_", "FUN_", "loc_")))

        if not (imps or strs or globs or is_hub or has_named_sym or n_cliffs > 0):
            continue

        score = 0.0
        if rel == "callee":
            score += 5.0
        elif rel == "caller":
            score += 1.0
        score += sum(3.0 if score_landmark_text(i, is_api=True) else 0.5 for i in imps[:5])
        score += sum(3.0 if score_landmark_text(s) else 1.5 for s in strs[:3])
        score += min(len(globs), 3) * 1.5
        if has_named_sym and not is_runtime_plumbing(nm):
            score += 2.5
        if is_hub:
            score += -4.0 if is_runtime_plumbing(nm) else 3.5

        tags: List[str] = []
        if rel:
            tags.append(rel)
        if is_hub:
            tags.append(f"HUB:{caller_cnt}+ callers" if caller_cnt else "HUB")
        if icf_aliases > 0:
            tags.append(f"ICF:+{icf_aliases}")
        if n_cliffs > 0:
            tags.append(f"CLIFF:{n_cliffs}")
        tag_str = f" [{' | '.join(tags)}]" if tags else ""

        parts: List[str] = []
        if imps:
            parts.append("apis=" + ",".join(imps[:5]))
        if strs:
            parts.append("strs=" + " | ".join(f'"{s[:40]}"' for s in strs[:3]))
        if globs:
            parts.append("globals=" + ",".join(g.split(" (0x", 1)[0] for g in globs[:2]))
        detail = f": {'; '.join(parts)}" if parts else ""
        hop1_candidates.append((score, f"- {nm} ({n.get('id')}){tag_str}{detail}"))

    hop1_candidates.sort(key=lambda item: (-item[0], item[1]))
    hop1_lines = [line for _sc, line in hop1_candidates[:6]]

    pseudo = (root_node.get("pseudocode") or "// Pseudocode unavailable").strip()
    if len(pseudo) > max_pseudocode_chars:
        pseudo = pseudo[:max_pseudocode_chars] + "\n// [truncated]"

    root_cliffs = int(root_node.get("indirect_cliffs", 0))
    root_sites = root_node.get("indirect_sites", []) or []
    conf_line = (
        f"Local Confidence: {summary.get('confidence', 'unknown').upper()} | "
        f"Escalation Reasons: {', '.join(local_sug.get('ai_reasons', [])) or 'manual'}"
    )
    if root_cliffs > 0:
        sites_note = f" ({', '.join(root_sites[:3])})" if root_sites else ""
        conf_line += f" | Indirect Cliffs: {root_cliffs}{sites_note}"

    prompt_parts = [
        f"Binary: {bundle.get('binary')} | Target: {root_node.get('name')} ({root_id})",
        conf_line,
        "",
        "Neighborhood Roles:",
        *(roles_lines or ["- None"]),
        "",
        "Shared Struct Offsets:",
        *(offset_lines or ["- None"]),
    ]
    if global_lines:
        prompt_parts.extend([
            "",
            "Shared Globals:",
            *global_lines,
        ])
    prompt_parts.extend([
        "",
        "Informative Hop-1 Neighbors:",
        *(hop1_lines or ["- None"]),
        "",
        "Root Pseudocode:",
        "```c",
        pseudo,
        "```",
        "",
        'Respond ONLY with compact JSON: {"suggested_name": "snake_or_camel_name", "summary_comment": "1-sentence role", "struct_fields": {"0xOFF": "field_name"}}',
    ])
    prompt_text = "\n".join(prompt_parts)
    est_tokens = max(1, len(prompt_text) // 4)

    return {
        "schema": "six-degrees-ai-prompt/v1",
        "root": root_id,
        "needs_ai": bool(local_sug.get("needs_ai", True)),
        "ai_reasons": local_sug.get("ai_reasons", []),
        "estimated_tokens": est_tokens,
        "local_suggestion": local_sug,
        "prompt": prompt_text,
    }


# ---------------------------------------------------------------------------
# Pluggable Symbol / Metadata Overlay (Read-Only In-Memory Adapter)
# ---------------------------------------------------------------------------
# Allows plugging in external symbol/metadata exports (Il2CppInspector il2cpp.json,
# Il2CppDumper script.json, or generic {"0xADDR": "Name"} maps) without bloating
# the engine-agnostic core or waiting for IDA to rename 200k+ functions.
_OVERLAY_STATE: Dict[str, Any] = {
    "source": None,
    "format": None,
    "symbols": {},   # ea_int -> {"name": str, "group": str, "kind": str}
    "strings": {},   # ea_int -> str
}


def _parse_ea_any(val: Any) -> int | None:
    if val is None:
        return None
    if isinstance(val, int):
        return val if val > 0 else None
    s = str(val).strip()
    if not s:
        return None
    try:
        ea = int(s, 16) if s.lower().startswith("0x") else int(s, 10)
        return ea if ea > 0 else None
    except ValueError:
        return None


def clear_symbol_overlay() -> None:
    """Unload any active symbol/metadata overlay."""
    _OVERLAY_STATE["source"] = None
    _OVERLAY_STATE["format"] = None
    _OVERLAY_STATE["symbols"] = {}
    _OVERLAY_STATE["strings"] = {}


def _record_overlay_symbol(
    symbols: Dict[int, Dict[str, Any]],
    ea: int,
    name: str,
    group: str,
    kind: str,
) -> None:
    """Insert an overlay symbol or record a COMDAT/ICF-folded alias on an existing VA."""
    clean_name = name[:120]
    if ea not in symbols:
        symbols[ea] = {
            "name": clean_name,
            "group": group,
            "kind": kind,
            "aliases": 0,
            "alias_names": [],
        }
        return
    rec = symbols[ea]
    if clean_name != rec["name"] and clean_name not in rec["alias_names"]:
        rec["aliases"] = int(rec.get("aliases", 0)) + 1
        if len(rec["alias_names"]) < 4:
            rec["alias_names"].append(clean_name)


def _strip_csharp_strings_and_comments(line: str) -> str:
    """Remove // comments and string/char literals so braces inside them don't shift depth."""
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


def _load_csharp_stub_overlay(path: str, image_base: int = 0) -> Dict[int, Dict[str, Any]]:
    """
    Fast single-pass streaming parser for Il2CppInspector (`il2cpp.cs`) and
    Il2CppDumper (`dump.cs`) C# stub files. Tracks brace-scoped nested classes so
    compiler state machines don't bleed into enclosing classes, and records
    COMDAT/ICF-folded alias counts on shared virtual addresses.
    """
    symbols: Dict[int, Dict[str, Any]] = {}
    comment_ns = ""
    ns_stack: List[Tuple[str, int]] = []
    pending_ns: str | None = None
    type_stack: List[Tuple[str, int]] = []
    pending_type: str | None = None
    brace_depth = 0
    pending_rva_va: int | None = None

    ns_comment_re = re.compile(r"^\s*//\s*Namespace:\s*([A-Za-z0-9_.]+)")
    ns_block_re = re.compile(r"^\s*namespace\s+([A-Za-z0-9_.]+)")
    type_decl_re = re.compile(
        r"^\s*(?:(?:public|private|protected|internal|static|sealed|abstract|partial|"
        r"readonly|ref|unsafe|new|extern)\s+)*"
        r"(?:class|struct|interface|enum)\s+([A-Za-z0-9_`<>,.]+)"
    )
    va_inline_re = re.compile(r"//\s*(0x[0-9a-fA-F]+)(?:-0x[0-9a-fA-F]+)?")
    va_comment_re = re.compile(r"//\s*RVA:\s*(0x[0-9a-fA-F]+).*?VA:\s*(0x[0-9a-fA-F]+)")
    method_name_re = re.compile(r"([A-Za-z0-9_.<>~`]+)\s*\(")

    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            if "Namespace:" in line:
                m_ns = ns_comment_re.search(line)
                if m_ns:
                    comment_ns = m_ns.group(1).strip()
                continue

            # Il2CppDumper dump.cs style: comment line precedes method signature
            if "RVA:" in line and "VA:" in line:
                m_va = va_comment_re.search(line)
                if m_va:
                    va = _parse_ea_any(m_va.group(2))
                    rva = _parse_ea_any(m_va.group(1))
                    pending_rva_va = va if va else ((rva + image_base) if rva else None)
                continue

            clean = _strip_csharp_strings_and_comments(line)

            m_nsb = ns_block_re.match(clean)
            if m_nsb:
                pending_ns = m_nsb.group(1).strip()

            m_t = type_decl_re.match(clean)
            if m_t:
                pending_type = m_t.group(1).strip()

            # Walk braces on this line to push pending scopes and pop closed ones.
            # Track the active type visible for any method defined on this same line.
            active_type_for_line = type_stack[-1][0] if type_stack else (pending_type or "")
            for ch in clean:
                if ch == "{":
                    brace_depth += 1
                    if pending_ns is not None:
                        ns_stack.append((pending_ns, brace_depth))
                        pending_ns = None
                    if pending_type is not None:
                        type_stack.append((pending_type, brace_depth))
                        active_type_for_line = pending_type
                        pending_type = None
                elif ch == "}":
                    brace_depth = max(0, brace_depth - 1)
                    while type_stack and brace_depth < type_stack[-1][1]:
                        type_stack.pop()
                    while ns_stack and brace_depth < ns_stack[-1][1]:
                        ns_stack.pop()

            ea = None
            if pending_rva_va is not None:
                ea = pending_rva_va
                pending_rva_va = None
            elif "// 0x" in line and "(" in clean:
                m_in = va_inline_re.search(line)
                if m_in:
                    ea = _parse_ea_any(m_in.group(1))
                    if ea and image_base and ea < image_base:
                        ea += image_base

            if ea:
                m_fn = method_name_re.search(clean)
                if m_fn:
                    mname = m_fn.group(1).strip()
                    cur_type = active_type_for_line
                    cur_ns = ns_stack[-1][0] if ns_stack else comment_ns
                    label = f"{cur_type}.{mname}" if cur_type else mname
                    _record_overlay_symbol(symbols, ea, label, cur_ns or cur_type, "method")
    return symbols


def load_symbol_overlay(path: str, image_base: int = 0) -> Dict[str, Any]:
    """
    Load an external symbol/metadata overlay into memory.
    Auto-detects:
      - Il2CppInspector / Il2CppDumper C# stubs (`il2cpp.cs`, `dump.cs`) — fast streaming
      - Il2CppInspector `il2cpp.json` (addressMap.methodDefinitions / stringLiterals / typeInfoPointers)
      - Il2CppDumper `script.json` (ScriptMethod / ScriptString / ScriptMetadata)
      - Generic JSON map ({"0xADDR": "Name"} or [{"address": ..., "name": ...}])
    """
    if path.lower().endswith(".cs"):
        symbols = _load_csharp_stub_overlay(path, image_base=image_base)
        _OVERLAY_STATE["source"] = path
        _OVERLAY_STATE["format"] = "csharp_stub"
        _OVERLAY_STATE["symbols"] = symbols
        _OVERLAY_STATE["strings"] = {}
        return {
            "source": path,
            "format": "csharp_stub",
            "symbols_loaded": len(symbols),
            "strings_loaded": 0,
        }

    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    symbols: Dict[int, Dict[str, str]] = {}
    strings: Dict[int, str] = {}
    fmt = "generic"

    if isinstance(data, dict) and "addressMap" in data and isinstance(data["addressMap"], dict):
        fmt = "il2cpp_inspector"
        amap = data["addressMap"]

        for section in ("methodDefinitions", "constructedGenericMethods"):
            for item in amap.get(section, []) or []:
                ea = _parse_ea_any(item.get("virtualAddress"))
                if not ea:
                    continue
                ea += image_base
                group = item.get("group") or ""
                # Prefer readable dotNetSignature over mangled C++ name
                dn_sig = item.get("dotNetSignature") or item.get("signature") or item.get("name") or ""
                # Build concise Class.Method label from group + dotNetSignature
                short_cls = group.split("/")[-1] if group else ""
                method_part = dn_sig.split("(")[0].strip().split()[-1] if dn_sig else ""
                label = f"{short_cls}.{method_part}" if (short_cls and method_part and short_cls not in method_part) else (method_part or dn_sig)
                if label:
                    _record_overlay_symbol(symbols, ea, label, group, "method")

        for item in amap.get("typeInfoPointers", []) or []:
            ea = _parse_ea_any(item.get("virtualAddress"))
            if ea:
                dn_type = item.get("dotNetType") or item.get("name") or ""
                if dn_type:
                    symbols[ea + image_base] = {"name": f"TypeInfo:{dn_type[:90]}", "group": "", "kind": "type"}

        for item in amap.get("stringLiterals", []) or []:
            ea = _parse_ea_any(item.get("virtualAddress"))
            txt = item.get("string")
            if ea and isinstance(txt, str) and len(txt.strip()) >= 2:
                strings[ea + image_base] = txt.strip()[:120]

    elif isinstance(data, dict) and ("ScriptMethod" in data or "ScriptString" in data):
        fmt = "il2cpp_dumper"
        for item in data.get("ScriptMethod", []) or []:
            ea = _parse_ea_any(item.get("Address"))
            name = item.get("Name") or ""
            if ea and name:
                _record_overlay_symbol(symbols, ea + image_base, name, "", "method")
        for item in data.get("ScriptMetadata", []) or []:
            ea = _parse_ea_any(item.get("Address"))
            name = item.get("Name") or ""
            if ea and name and (ea + image_base) not in symbols:
                symbols[ea + image_base] = {"name": name[:120], "group": "", "kind": "type"}
        for item in data.get("ScriptString", []) or []:
            ea = _parse_ea_any(item.get("Address"))
            val = item.get("Value")
            if ea and isinstance(val, str) and len(val.strip()) >= 2:
                strings[ea + image_base] = val.strip()[:120]

    elif isinstance(data, dict):
        for k, v in data.items():
            ea = _parse_ea_any(k)
            if ea and isinstance(v, str) and v.strip():
                symbols[ea + image_base] = {"name": v.strip()[:120], "group": "", "kind": "symbol"}

    elif isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            ea = _parse_ea_any(item.get("address") or item.get("ea") or item.get("virtualAddress"))
            name = item.get("name") or item.get("label") or ""
            if ea and name:
                symbols[ea + image_base] = {"name": str(name)[:120], "group": str(item.get("group", "")), "kind": "symbol"}

    _OVERLAY_STATE["source"] = path
    _OVERLAY_STATE["format"] = fmt
    _OVERLAY_STATE["symbols"] = symbols
    _OVERLAY_STATE["strings"] = strings
    return {
        "source": path,
        "format": fmt,
        "symbols_loaded": len(symbols),
        "strings_loaded": len(strings),
    }


def _overlay_name(ea: int) -> str | None:
    rec = _OVERLAY_STATE["symbols"].get(ea)
    return rec["name"] if rec else None


def _overlay_alias_count(ea: int) -> int:
    rec = _OVERLAY_STATE["symbols"].get(ea)
    return int(rec.get("aliases", 0)) if rec else 0


def _overlay_alias_names(ea: int) -> List[str]:
    rec = _OVERLAY_STATE["symbols"].get(ea)
    return list(rec.get("alias_names", [])) if rec else []


def _overlay_string(ea: int) -> str | None:
    return _OVERLAY_STATE["strings"].get(ea)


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
    """Normalize IDA import/thunk prefixes like __imp_, cs:, j_, or leading '.'."""
    name = raw_name.strip()
    for prefix in ("__imp_", "cs:", "j_", "."):
        if name.startswith(prefix):
            name = name[len(prefix):]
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

    # Fallback: try C (UTF-8) then UTF-16LE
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
    """Return IDA's demangled symbol name, falling back to the loaded overlay if IDA only has sub_/unk_."""
    ida_nm = ida_name.get_ea_name(ea) or f"sub_{ea:X}"
    if ida_nm.startswith(("sub_", "FUN_", "loc_", "unk_", "qword_", "dword_", "off_", "byte_")):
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
        ptr_size = 8 if ida_idaapi.get_inf_structure().is_64bit() else 4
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
        # Walk callers (bounded so 40k-caller hubs in large binaries never stall)
        for xref in iter_capped(idautils.XrefsTo(func.start_ea, 0), BUDGETS["max_xrefs_inspect"]):
            if xref.iscode:
                caller_fn = ida_funcs.get_func(xref.frm)
                if caller_fn and caller_fn.start_ea != func.start_ea:
                    callers.add(caller_fn.start_ea)
                    if len(callers) > caller_cap:
                        break

        # Walk items inside function (bounded so giant generated functions stay fast)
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
                    # Indirect IAT calls (e.g. PE x64 `call cs:UnityMain2`) appear as data xrefs to SEG_XTRN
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
                    # Check for ASCII/UTF-8, UTF-16 wide string literal, or overlay C# string literal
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
                        if glabel not in global_xrefs:
                            global_xrefs[glabel] = _ida_count_xrefs_capped(
                                target, cap=GLOBAL_UBIQUITY_XREFS + 1
                            )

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
        "callers": sorted(callers),
        "callees": sorted(callees),
        "callee_edge_types": {k: callee_edge_types.get(k, "calls") for k in callees},
        "caller_count": len(callers),
        "icf_aliases": _overlay_alias_count(func_ea),
        "indirect_cliffs": indirect_cliffs,
        "indirect_sites": indirect_sites,
        "pseudocode": pseudocode,
    }


def _extract_khop_graph(
    root_ea: int,
    get_facts_fn,
    get_name_fn,
    binary_name: str = "binary",
    max_hops: int = 2,
    max_nodes: int = 35,
    max_hub_callers: int = 60,
    skip_crt: bool = True,
    adaptive_max_hops: int = 3,
    max_icf_aliases: int = 3,
) -> Dict[str, Any]:
    """
    Disassembler-agnostic k-hop BFS with hub boundary-stopping and relation tracking.
    High-fan-in hubs, runtime plumbing, and COMDAT/ICF-folded stubs remain visible
    at hop 1+ as terminal leaves (is_hub=True), but BFS does not expand through
    their callers or internal callees into hops 2-3.
    """
    visited: Dict[int, Dict[str, Any]] = {}
    edges: List[Dict[str, Any]] = []
    seen_edges: Set[Tuple[int, int, str]] = set()
    queue: deque[Tuple[int, int, str]] = deque([(root_ea, 0, "root")])
    frontier: List[Tuple[int, int, str]] = []

    def _next_relation(cur_rel: str, step_dir: str) -> str:
        if cur_rel == "root":
            return step_dir
        if cur_rel == step_dir:
            return step_dir
        return "lateral"

    def _run_bfs(limit_hops: int) -> None:
        while queue and len(visited) < max_nodes:
            cur_ea, hop, relation = queue.popleft()
            if cur_ea in visited:
                continue

            cur_name = get_name_fn(cur_ea) or f"sub_{cur_ea:X}"
            if hop > 0 and skip_crt and is_crt_boilerplate(cur_name):
                continue

            facts = get_facts_fn(cur_ea, hop == 0)
            caller_count = int(facts.get("caller_count", len(facts.get("callers", []))))
            icf_aliases = int(facts.get("icf_aliases", 0))
            is_hub = bool(
                hop > 0
                and (
                    caller_count > max_hub_callers
                    or is_runtime_plumbing(facts.get("name", cur_name))
                    or icf_aliases >= max_icf_aliases
                )
            )

            facts["hop"] = hop
            facts["relation"] = relation
            facts["is_hub"] = is_hub
            facts["caller_count"] = caller_count
            facts["icf_aliases"] = icf_aliases
            visited[cur_ea] = facts

            # Terminal hub boundary: keep this node visible, but do not expand through it
            if is_hub:
                continue

            target_list = queue if hop < limit_hops else frontier
            if hop < max(limit_hops, adaptive_max_hops):
                # Prioritize non-runtime-plumbing neighbors so hubs don't starve game logic
                ordered_callees = sorted(
                    facts.get("callees", []),
                    key=lambda ea: (1 if is_runtime_plumbing(get_name_fn(ea) or "") else 0, ea),
                )
                callee_edge_types = facts.get("callee_edge_types", {})
                for c_ea in ordered_callees:
                    c_name = get_name_fn(c_ea) or f"sub_{c_ea:X}"
                    if skip_crt and is_crt_boilerplate(c_name):
                        continue
                    edge_type = callee_edge_types.get(c_ea, "calls")
                    if (cur_ea, c_ea, edge_type) not in seen_edges:
                        seen_edges.add((cur_ea, c_ea, edge_type))
                        edges.append({"from": f"0x{cur_ea:X}", "to": f"0x{c_ea:X}", "type": edge_type})
                    if c_ea not in visited:
                        target_list.append((c_ea, hop + 1, _next_relation(relation, "callee")))

                if hop == 0 or caller_count <= max_hub_callers:
                    ordered_callers = sorted(
                        facts.get("callers", []),
                        key=lambda ea: (1 if is_runtime_plumbing(get_name_fn(ea) or "") else 0, ea),
                    )
                    for p_ea in ordered_callers:
                        p_name = get_name_fn(p_ea) or f"sub_{p_ea:X}"
                        if skip_crt and is_crt_boilerplate(p_name):
                            continue
                        if (p_ea, cur_ea, "calls") not in seen_edges:
                            seen_edges.add((p_ea, cur_ea, "calls"))
                            edges.append({"from": f"0x{p_ea:X}", "to": f"0x{cur_ea:X}", "type": "calls"})
                        if p_ea not in visited:
                            target_list.append((p_ea, hop + 1, _next_relation(relation, "caller")))

    def _build_nodes_map() -> Dict[str, Dict[str, Any]]:
        return {
            f["id"]: {
                "id": f["id"],
                "name": f["name"],
                "hop": f["hop"],
                "relation": f.get("relation", "root" if f["hop"] == 0 else "callee"),
                "is_hub": bool(f.get("is_hub", False)),
                "caller_count": int(f.get("caller_count", 0)),
                "icf_aliases": int(f.get("icf_aliases", 0)),
                "indirect_cliffs": int(f.get("indirect_cliffs", 0)),
                "indirect_sites": list(f.get("indirect_sites", [])),
                "strings": f["strings"],
                "imports": f["imports"],
                "import_xrefs": f.get("import_xrefs", {}),
                "offsets": f["offsets"],
                "vtable_slots": list(f.get("vtable_slots", [])),
                "globals": f.get("globals", []),
                "global_xrefs": dict(f.get("global_xrefs", {})),
                "pseudocode": f["pseudocode"],
            }
            for f in visited.values()
        }

    effective_hops = max_hops
    _run_bfs(max_hops)

    # Adaptive expansion: if 2 hops yielded no or weak plumbing-only evidence and budget remains, stretch to 3 hops
    if adaptive_max_hops > max_hops and frontier and len(visited) < max_nodes:
        prelim_roles = compute_probabilistic_roles(_build_nodes_map())
        prelim_raw = sum(r.get("raw_score", 0.0) for r in prelim_roles)
        if classify_confidence(prelim_raw) in ("none", "low"):
            queue.extend(frontier)
            frontier.clear()
            effective_hops = adaptive_max_hops
            _run_bfs(adaptive_max_hops)

    valid_ids = {f"0x{ea:X}" for ea in visited}
    clean_edges = [e for e in edges if e["from"] in valid_ids and e["to"] in valid_ids]

    return build_context_bundle(
        f"0x{root_ea:X}",
        _build_nodes_map(),
        clean_edges,
        max_hops,
        binary_name,
        effective_hops=effective_hops,
    )


def extract_khop_from_ida(
    root_ea: int,
    max_hops: int = 2,
    max_nodes: int = 35,
    max_hub_callers: int = 60,
    skip_crt: bool = True,
    adaptive_max_hops: int = 3,
) -> Dict[str, Any]:
    """
    BFS up to max_hops around root_ea inside IDA Pro.
    If no domain landmarks are found within max_hops and the node budget has room,
    adaptively expands up to adaptive_max_hops to reach the nearest landmark.
    """
    func = ida_funcs.get_func(root_ea)
    if not func:
        raise ValueError(f"No function found at cursor 0x{root_ea:X}")

    bin_name = ida_nalt.get_root_filename() or "binary"
    return _extract_khop_graph(
        root_ea=func.start_ea,
        get_facts_fn=lambda ea, inc_pseudo: _ida_extract_function_facts(ea, include_pseudocode=inc_pseudo),
        get_name_fn=_ida_display_name,
        binary_name=bin_name,
        max_hops=max_hops,
        max_nodes=max_nodes,
        max_hub_callers=max_hub_callers,
        skip_crt=skip_crt,
        adaptive_max_hops=adaptive_max_hops,
    )


# ---------------------------------------------------------------------------
# Stage 2 (Step 2.1): Whole-Binary Landmark Seed Collector
# ---------------------------------------------------------------------------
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


def collect_landmark_seeds_from_ida(
    min_weight: float = 0.12,
    max_seeds_per_domain: int = 40,
    include_exports: bool = True,
) -> Dict[str, Any]:
    """
    Fast, whole-binary seed discovery (O(imports + exports), no full-binary scan).
    Collects domain-matching imported APIs and named exports, scores each with
    IDF ubiquity damping, and groups them by behavioral domain for Stage 2
    outward propagation.
    """
    seeds_by_domain: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    seen_ea: Set[int] = set()
    total_imports = 0
    total_exports = 0

    def _consider_symbol(ea: int, raw_name: str, module: str, kind: str) -> None:
        if not raw_name or ea == ida_idaapi.BADADDR:
            return
        resolved_ea = _ida_resolve_plt_seed_ea(ea) if kind == "import" else ea
        if resolved_ea in seen_ea:
            return
        clean = _ida_clean_import_name(raw_name)
        if not clean or is_crt_boilerplate(clean) or looks_obfuscated_symbol(clean):
            return
        hits = score_landmark_text(clean, is_api=(kind == "import"))
        if not hits:
            return

        # Count incoming xrefs on resolved address (`.plt` on ELF, IAT on PE); skip unused
        xref_cnt = 0
        for _ in iter_capped(idautils.XrefsTo(resolved_ea, 0), min(512, BUDGETS["max_xrefs_inspect"])):
            xref_cnt += 1
        if xref_cnt == 0:
            return

        damp = idf_damping(xref_cnt)
        added = False
        for dom, val in hits.items():
            dom_w = DOMAIN_WEIGHTS.get(dom, 1.0)
            weight = round(val * dom_w * damp, 4)
            if weight < min_weight:
                continue
            seeds_by_domain[dom].append({
                "ea": f"0x{resolved_ea:X}",
                "ea_int": resolved_ea,
                "name": clean,
                "module": module,
                "kind": kind,
                "xref_count": xref_cnt,
                "weight": weight,
            })
            added = True
        if added:
            seen_ea.add(resolved_ea)

    # 1. Enumerate PE/ELF/Mach-O import tables
    nimps = ida_nalt.get_import_module_qty()
    for i in range(nimps):
        mod_name = ida_nalt.get_import_module_name(i) or f"mod_{i}"

        def _imp_cb(ea: int, name: str, ordinal: int) -> bool:
            nonlocal total_imports
            total_imports += 1
            if name:
                _consider_symbol(ea, name, mod_name, "import")
            return True

        ida_nalt.enum_import_names(i, _imp_cb)

    # 2. Enumerate named exports (useful for DLLs / .so libraries with public APIs)
    if include_exports:
        for i in range(ida_entry.get_entry_qty()):
            ord_ = ida_entry.get_entry_ordinal(i)
            ea = ida_entry.get_entry(ord_)
            name = ida_entry.get_entry_name(ord_) or ""
            total_exports += 1
            if name:
                _consider_symbol(ea, name, "export", "export")

    # Sort each domain's seeds by highest specificity (weight desc, then fewer xrefs)
    ranked_domains: Dict[str, List[Dict[str, Any]]] = {}
    for dom, items in sorted(seeds_by_domain.items(), key=lambda kv: len(kv[1]), reverse=True):
        items.sort(key=lambda x: (-x["weight"], x["xref_count"], x["name"]))
        ranked_domains[dom] = [
            {k: v for k, v in item.items() if k != "ea_int"}
            for item in items[:max_seeds_per_domain]
        ]

    return {
        "binary": ida_nalt.get_root_filename() or "binary",
        "total_imports_scanned": total_imports,
        "total_exports_scanned": total_exports,
        "total_seeds": sum(len(v) for v in ranked_domains.values()),
        "domain_counts": {dom: len(v) for dom, v in ranked_domains.items()},
        "seeds_by_domain": ranked_domains,
    }


# ---------------------------------------------------------------------------
# Stage 2 (Step 2.2): Reverse Six Degrees — Outward 2-Hop Propagation
# ---------------------------------------------------------------------------
def propagate_landmarks_from_ida(
    max_hops: int = 2,
    hop_decay: float = 0.5,
    caller_cap: int = 64,
    max_hub_callers: int = 60,
    top_per_domain: int = 15,
    unnamed_only: bool = True,
) -> Dict[str, Any]:
    """
    Reverse Six Degrees: starting from high-signal binary landmarks (Step 2.1),
    walk 1..max_hops backwards along callers to score and rank unnamed functions
    across the entire binary by behavioral domain.
    """
    seed_report = collect_landmark_seeds_from_ida()
    # Best contribution per (func_ea, domain, seed_name) to avoid diamond double-counting
    best_contrib: Dict[Tuple[int, str, str], Tuple[float, str]] = {}

    def _get_callers_bounded(ea: int, limit: int) -> List[int]:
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
            if len(callers) > limit:
                break
        return callers

    for dom, seeds in seed_report["seeds_by_domain"].items():
        for seed in seeds:
            seed_ea = int(seed["ea"], 16)
            seed_name = seed["name"]
            base_w = float(seed["weight"])

            # BFS backwards from the seed up to max_hops
            frontier: List[Tuple[int, int, str]] = [(seed_ea, 0, seed_name)]
            visited_for_seed: Set[int] = {seed_ea}

            while frontier:
                cur_ea, dist, via_label = frontier.pop(0)
                if dist >= max_hops:
                    continue

                callers = _get_callers_bounded(cur_ea, caller_cap)
                # Skip expanding callers of massive utility hubs past hop 1
                if dist > 0 and len(callers) > max_hub_callers:
                    continue

                next_dist = dist + 1
                score_add = base_w * (hop_decay ** next_dist) * 1.8

                for c_ea in callers:
                    c_fn = ida_funcs.get_func(c_ea)
                    # Treat .plt / jump thunks as 0-hop pass-throughs so ELF binaries keep full reach
                    is_thunk = bool(c_fn and (_ida_is_import(c_ea) or (c_fn.flags & ida_funcs.FUNC_THUNK)))
                    if is_thunk:
                        if c_ea not in visited_for_seed:
                            visited_for_seed.add(c_ea)
                            frontier.append((c_ea, dist, via_label))
                        continue

                    key = (c_ea, dom, seed_name)
                    ev = f"{seed_name} ({next_dist}-hop)" if dist == 0 else f"{seed_name} ({next_dist}-hop via {via_label})"
                    prev = best_contrib.get(key)
                    if prev is None or score_add > prev[0]:
                        best_contrib[key] = (score_add, ev)

                    if c_ea not in visited_for_seed and next_dist < max_hops:
                        visited_for_seed.add(c_ea)
                        c_name = ida_name.get_ea_name(c_ea) or f"sub_{c_ea:X}"
                        frontier.append((c_ea, next_dist, c_name))

    # Aggregate per-function domain scores
    func_dom_scores: Dict[int, Dict[str, float]] = defaultdict(lambda: defaultdict(float))
    func_dom_ev: Dict[int, Dict[str, List[str]]] = defaultdict(lambda: defaultdict(list))
    for (func_ea, dom, _seed_name), (val, ev) in best_contrib.items():
        func_dom_scores[func_ea][dom] += val
        func_dom_ev[func_ea][dom].append(ev)

    # Rank candidate functions per primary domain
    candidates_by_domain: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    segment_counts: Dict[str, int] = defaultdict(int)

    for func_ea, dom_map in func_dom_scores.items():
        name = ida_name.get_ea_name(func_ea) or f"sub_{func_ea:X}"
        is_unnamed = name.startswith(("sub_", "FUN_", "loc_"))
        if unnamed_only and not is_unnamed:
            continue

        total_raw = sum(dom_map.values())
        if total_raw <= 0:
            continue

        ranked_doms = sorted(dom_map.items(), key=lambda kv: kv[1], reverse=True)
        top_dom, top_sc = ranked_doms[0]
        prob = round(top_sc / total_raw, 4)
        conf = classify_confidence(total_raw)
        seg = ida_segment.getseg(func_ea)
        seg_name = ida_segment.get_segm_name(seg) if seg else "unknown"
        segment_counts[seg_name] += 1

        ev_list = sorted(set(func_dom_ev[func_ea][top_dom]))[:5]
        mini_roles = [
            {
                "domain": d,
                "probability": round(sc / total_raw, 4),
                "evidence": sorted(set(func_dom_ev[func_ea][d]))[:5],
            }
            for d, sc in ranked_doms[:2]
        ]
        local_sug = evaluate_local_suggestion(
            root_id=f"0x{func_ea:X}",
            root_name=name,
            top_roles=mini_roles,
            confidence=conf,
        )

        candidates_by_domain[top_dom].append({
            "id": f"0x{func_ea:X}",
            "name": name,
            "segment": seg_name,
            "primary_domain": top_dom,
            "probability": prob,
            "raw_score": round(top_sc, 3),
            "total_raw_score": round(total_raw, 3),
            "confidence": conf,
            "evidence": ev_list,
            "suggested_name": local_sug["suggested_name"],
            "comment": local_sug["comment"],
            "solved_locally": local_sug["solved_locally"],
            "needs_ai": local_sug["needs_ai"],
            "ai_reasons": local_sug["ai_reasons"],
        })

    ranked_map: Dict[str, List[Dict[str, Any]]] = {}
    solved_local_cnt = 0
    needs_ai_cnt = 0
    for dom, items in sorted(candidates_by_domain.items(), key=lambda kv: len(kv[1]), reverse=True):
        for it in items:
            if it["solved_locally"]:
                solved_local_cnt += 1
            else:
                needs_ai_cnt += 1
        items.sort(key=lambda x: (-x["raw_score"], -x["probability"], x["name"]))
        ranked_map[dom] = items[:top_per_domain]

    return {
        "schema": "six-degrees-ida-map/v1",
        "binary": seed_report["binary"],
        "max_hops": max_hops,
        "unnamed_only": unnamed_only,
        "summary": {
            "seeds_used": seed_report["total_seeds"],
            "mapped_functions_total": len(func_dom_scores),
            "solved_locally_count": solved_local_cnt,
            "needs_ai_count": needs_ai_cnt,
            "segment_breakdown": dict(sorted(segment_counts.items(), key=lambda kv: kv[1], reverse=True)),
            "domain_candidate_counts": {dom: len(items) for dom, items in candidates_by_domain.items()},
        },
        "top_by_domain": ranked_map,
    }


# ---------------------------------------------------------------------------
# Goal-Directed Anchor Search (Keyword / String / Symbol -> Six Degrees Hunt)
# ---------------------------------------------------------------------------
FRAMEWORK_GROUP_PREFIXES = (
    "mscorlib", "system.", "system/", "mono.", "unityengine.", "unity.", "newtonsoft.",
)


def _is_framework_group(group: str) -> bool:
    low = (group or "").lower()
    return any(low.startswith(p) for p in FRAMEWORK_GROUP_PREFIXES)


def _resolve_scan_strings(
    scan_strings: bool | None,
    binary_size: int = 0,
    strings_cache_ready: bool = False,
) -> bool:
    """
    Resolve whether to scan disassembler strings:
      - Explicit bool wins.
      - Overlay loaded -> False.
      - binary_size > BUDGETS['large_binary_bytes'] without ready cache -> False.
      - Otherwise -> True.
    """
    if scan_strings is not None:
        return bool(scan_strings)
    if _OVERLAY_STATE["symbols"] or _OVERLAY_STATE["strings"]:
        return False
    if binary_size > BUDGETS["large_binary_bytes"] and not strings_cache_ready:
        return False
    return True


def _match_keywords(text: str, kw_list: List[str]) -> Tuple[str | None, bool]:
    """Return (matched_keyword, is_exact_token_match)."""
    if not text:
        return None, False
    low = text.lower()
    tokens = tokenize_landmark(text)
    for kw in kw_list:
        if kw in tokens:
            return kw, True
    for kw in kw_list:
        if len(kw) > 4 or not kw.isalnum():
            if kw in low:
                return kw, False
    return None, False


def _select_overlay_keyword_matches(
    symbols: Dict[int, Dict[str, Any]],
    kw_list: List[str],
    max_anchors: int = 25,
    group_filter: str | None = None,
    prefer_app_code: bool = True,
) -> List[Tuple[int, Dict[str, Any], str]]:
    """
    Scan all overlay method entries and rank by match specificity + app-code priority
    so high-signal late matches aren't evicted by early noisy matches in file order.
    """
    gf_low = group_filter.lower() if group_filter else None
    scored: List[Tuple[float, int, int, Dict[str, Any], str]] = []

    for ea, rec in symbols.items():
        if rec.get("kind") != "method":
            continue
        grp = rec.get("group", "")
        if gf_low and gf_low not in grp.lower():
            continue
        nm = rec.get("name", "")
        kw_nm, exact_nm = _match_keywords(nm, kw_list)
        kw_grp, exact_grp = (None, False) if kw_nm else _match_keywords(grp, kw_list)
        hit_kw = kw_nm or kw_grp
        if not hit_kw:
            continue

        score = 0.0
        if kw_nm:
            score += 4.0 if exact_nm else 2.2
        else:
            score += 1.2 if exact_grp else 0.7
        if prefer_app_code and not _is_framework_group(grp):
            score += 10.0
        if "<" in nm or "d__" in nm:
            score -= 1.5
        if int(rec.get("aliases", 0)) >= 3:
            score -= 1.0
        scored.append((score, -len(nm), ea, rec, hit_kw))

    scored.sort(key=lambda item: (-item[0], -item[1], item[2]))
    return [(ea, rec, kw) for _sc, _nlen, ea, rec, kw in scored[:max_anchors]]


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
    """
    Goal-directed RE data hunt: find strings and named symbols matching `keywords`,
    propagate 1..max_hops backwards along callers, and surface the top unnamed
    functions + shared global pointers + shared struct offsets converging on those anchors.
    """
    if isinstance(keywords, str):
        kw_list = [k.strip().lower() for k in re.split(r"[,;\s]+", keywords) if k.strip()]
    else:
        kw_list = [k.strip().lower() for k in keywords if k and k.strip()]
    if not kw_list:
        raise ValueError("Provide at least one keyword to hunt.")

    input_path = ida_nalt.get_input_file_path() or ""
    try:
        binary_size = os.path.getsize(input_path) if input_path and os.path.isfile(input_path) else 0
    except OSError:
        binary_size = 0
    strings_cache_ready = False
    try:
        import ida_strlist  # type: ignore

        strings_cache_ready = bool(ida_strlist.get_strlist_qty() > 0)
    except Exception:
        strings_cache_ready = False

    effective_scan_strings = _resolve_scan_strings(
        scan_strings,
        binary_size=binary_size,
        strings_cache_ready=strings_cache_ready,
    )
    anchors: List[Dict[str, Any]] = []
    seen_anchor_ea: Set[int] = set()

    def _matches(text: str) -> str | None:
        kw, _exact = _match_keywords(text, kw_list)
        return kw

    # 0. If a symbol/metadata overlay is loaded, search & rank all overlay methods & C# string literals first!
    if _OVERLAY_STATE["symbols"] or _OVERLAY_STATE["strings"]:
        ranked_overlay = _select_overlay_keyword_matches(
            _OVERLAY_STATE["symbols"],
            kw_list=kw_list,
            max_anchors=max_anchors * 2,
            group_filter=group_filter,
            prefer_app_code=prefer_app_code,
        )
        for ea, rec, hit_kw in ranked_overlay:
            if len(anchors) >= max_anchors:
                break
            if ea in seen_anchor_ea or not ida_funcs.get_func(ea):
                continue
            seen_anchor_ea.add(ea)
            nm = rec["name"]
            grp = rec.get("group", "")
            anchors.append({
                "ea": f"0x{ea:X}",
                "ea_int": ea,
                "kind": "overlay_method",
                "label": f"{nm} [{grp.split('/')[0]}]" if grp else nm,
                "matched_keyword": hit_kw,
                "xref_count": 1,
                "weight": 1.2,
            })

        for ea, txt in _OVERLAY_STATE["strings"].items():
            if len(anchors) >= max_anchors:
                break
            hit_kw = _matches(txt)
            if not hit_kw or ea in seen_anchor_ea:
                continue
            xref_cnt = 0
            for _ in iter_capped(idautils.XrefsTo(ea, 0), min(256, BUDGETS["max_xrefs_inspect"])):
                xref_cnt += 1
            if xref_cnt == 0:
                continue
            seen_anchor_ea.add(ea)
            anchors.append({
                "ea": f"0x{ea:X}",
                "ea_int": ea,
                "kind": "overlay_string",
                "label": txt[:80],
                "matched_keyword": hit_kw,
                "xref_count": xref_cnt,
                "weight": round(idf_damping(xref_cnt) * 1.3, 4),
            })

    # 1. Fast scan of named symbols (exports, imports, named funcs/globals)
    for ea, name in idautils.Names():
        if len(anchors) >= max_anchors:
            break
        if not name or name.startswith(("sub_", "loc_", "unk_", "off_", "byte_", "word_", "dword_", "qword_", "jpt_")):
            continue
        if is_crt_boilerplate(name) or looks_obfuscated_symbol(name):
            continue
        hit_kw = _matches(name)
        if not hit_kw:
            continue
        resolved_ea = _ida_resolve_plt_seed_ea(ea)
        if resolved_ea in seen_anchor_ea:
            continue
        # Ensure anchor has at least 1 incoming xref
        xref_cnt = 0
        for _ in iter_capped(idautils.XrefsTo(resolved_ea, 0), min(256, BUDGETS["max_xrefs_inspect"])):
            xref_cnt += 1
        if xref_cnt == 0:
            continue
        seen_anchor_ea.add(resolved_ea)
        anchors.append({
            "ea": f"0x{resolved_ea:X}",
            "ea_int": resolved_ea,
            "kind": "symbol",
            "label": name[:80],
            "matched_keyword": hit_kw,
            "xref_count": xref_cnt,
            "weight": round(idf_damping(xref_cnt), 4),
        })

    # 2. Bounded scan of IDA's already-indexed string list (skipped by default when overlay is active)
    if effective_scan_strings and len(anchors) < max_anchors:
        for idx, s in enumerate(idautils.Strings()):
            if idx >= max_string_scan or len(anchors) >= max_anchors:
                break
            txt = str(s)
            if len(txt) < 4:
                continue
            hit_kw = _matches(txt)
            if not hit_kw or s.ea in seen_anchor_ea:
                continue
            xref_cnt = 0
            for _ in iter_capped(idautils.XrefsTo(s.ea, 0), min(256, BUDGETS["max_xrefs_inspect"])):
                xref_cnt += 1
            if xref_cnt == 0:
                continue
            seen_anchor_ea.add(s.ea)
            anchors.append({
                "ea": f"0x{s.ea:X}",
                "ea_int": s.ea,
                "kind": "string",
                "label": txt[:80],
                "matched_keyword": hit_kw,
                "xref_count": xref_cnt,
                "weight": round(idf_damping(xref_cnt) * 1.2, 4),
            })

    # 3. Propagate 1..max_hops backwards from every matched anchor
    best_contrib: Dict[Tuple[int, str], Tuple[float, str]] = {}
    for anc in anchors:
        anc_ea = anc["ea_int"]
        anc_label = f'{anc["kind"]}:"{anc["label"][:44]}"'
        base_w = anc["weight"]

        # If the anchor itself is a matched method (e.g. from overlay), score it directly at 0-hop
        if anc["kind"] == "overlay_method":
            best_contrib[(anc_ea, anc_label)] = (base_w, f"{anc_label} (0-hop direct)")

        frontier: List[Tuple[int, int, str]] = [(anc_ea, 0, anc_label)]
        visited: Set[int] = {anc_ea}

        while frontier:
            cur_ea, dist, via = frontier.pop(0)
            if dist >= max_hops:
                continue
            callers: List[int] = []
            seen_c: Set[int] = set()
            for xr in iter_capped(idautils.XrefsTo(cur_ea, 0), BUDGETS["max_xrefs_inspect"]):
                fn = ida_funcs.get_func(xr.frm)
                if not fn or fn.start_ea == cur_ea or fn.start_ea in seen_c:
                    continue
                fname = ida_name.get_ea_name(fn.start_ea) or f"sub_{fn.start_ea:X}"
                if is_crt_boilerplate(fname):
                    continue
                seen_c.add(fn.start_ea)
                callers.append(fn.start_ea)
                if len(callers) > caller_cap:
                    break

            if dist > 0 and len(callers) > 60:
                continue

            next_dist = dist + 1
            score_add = base_w * (hop_decay ** next_dist)

            for c_ea in callers:
                c_fn = ida_funcs.get_func(c_ea)
                is_thunk = bool(c_fn and (_ida_is_import(c_ea) or (c_fn.flags & ida_funcs.FUNC_THUNK)))
                if is_thunk:
                    if c_ea not in visited:
                        visited.add(c_ea)
                        frontier.append((c_ea, dist, via))
                    continue

                key = (c_ea, anc_label)
                ev = f"{anc_label} ({next_dist}-hop)" if dist == 0 else f"{anc_label} ({next_dist}-hop via {via})"
                prev = best_contrib.get(key)
                if prev is None or score_add > prev[0]:
                    best_contrib[key] = (score_add, ev)

                if c_ea not in visited and next_dist < max_hops:
                    visited.add(c_ea)
                    c_name = ida_name.get_ea_name(c_ea) or f"sub_{c_ea:X}"
                    frontier.append((c_ea, next_dist, c_name))

    # 4. Rank converging functions and collect shared globals & offsets across top hits
    fn_scores: Dict[int, float] = defaultdict(float)
    fn_evidence: Dict[int, List[str]] = defaultdict(list)
    for (func_ea, _anc_label), (val, ev) in best_contrib.items():
        fn_scores[func_ea] += val
        fn_evidence[func_ea].append(ev)

    ranked_eas = sorted(fn_scores.items(), key=lambda kv: (-kv[1], kv[0]))[:top_functions]
    top_hits: List[Dict[str, Any]] = []
    cluster_globals: Dict[str, List[str]] = defaultdict(list)
    cluster_offsets: Dict[str, List[str]] = defaultdict(list)

    for func_ea, sc in ranked_eas:
        facts = _ida_extract_function_facts(func_ea, include_pseudocode=False, caller_cap=32, max_insns=800)
        seg = ida_segment.getseg(func_ea)
        seg_name = ida_segment.get_segm_name(seg) if seg else "unknown"
        for g in facts["globals"]:
            cluster_globals[g].append(facts["name"])
        for off in facts["offsets"]:
            cluster_offsets[off].append(facts["name"])

        top_hits.append({
            "id": facts["id"],
            "name": facts["name"],
            "segment": seg_name,
            "score": round(sc, 3),
            "anchor_hits": len(fn_evidence[func_ea]),
            "evidence": sorted(set(fn_evidence[func_ea]))[:5],
            "globals": facts["globals"][:6],
            "offsets": facts["offsets"][:8],
            "strings": facts["strings"][:4],
            "imports": facts["imports"][:6],
        })

    return {
        "schema": "six-degrees-hunt/v1",
        "binary": ida_nalt.get_root_filename() or "binary",
        "keywords": kw_list,
        "anchors_found": len(anchors),
        "anchors": [{k: v for k, v in a.items() if k != "ea_int"} for a in anchors[:15]],
        "total_functions_reached": len(fn_scores),
        "shared_globals": [
            {"global": g, "touched_by": sorted(set(fns))[:6]}
            for g, fns in sorted(cluster_globals.items(), key=lambda kv: len(set(kv[1])), reverse=True)[:10]
            if len(set(fns)) >= 2
        ],
        "shared_offsets": [
            {"offset": o, "touched_by": sorted(set(fns))[:6]}
            for o, fns in sorted(cluster_offsets.items(), key=lambda kv: len(set(kv[1])), reverse=True)[:10]
            if len(set(fns)) >= 2
        ],
        "top_functions": top_hits,
    }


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
      - Never overwrites user-named functions (only renames sub_/FUN_/loc_).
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

        # 1. Optional rename (unnamed functions only)
        sug_name = item.get("suggested_name")
        if rename_unnamed and sug_name and cur_name.startswith(("sub_", "FUN_", "loc_")):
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

        # 2. Optional repeatable function comment (idempotent)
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


# ---------------------------------------------------------------------------
# Standalone Demo / Verification Mode (Outside IDA)
# ---------------------------------------------------------------------------
def build_demo_bundle() -> Dict[str, Any]:
    """Build a realistic stripped-binary demo graph matching sample_target/mini_sim.c."""
    nodes = {
        "0x140001420": {
            "id": "0x140001420",
            "name": "sub_140001420",
            "hop": 0,
            "relation": "root",
            "is_hub": False,
            "caller_count": 1,
            "icf_aliases": 0,
            "strings": [],
            "imports": [],
            "offsets": ["0x10", "0x14", "0x18"],
            "globals": ["g_player_state (0x140008020)"],
            "pseudocode": (
                "void sub_140001420(void *param_1, float dmg) {\n"
                "  float hp = *(float *)(param_1 + 0x10) - dmg;\n"
                "  *(float *)(param_1 + 0x10) = hp;\n"
                "  if (hp <= 0.0f) {\n"
                "    *(int *)(param_1 + 0x18) = 0;\n"
                "    sub_140001610(param_1);\n"
                "  }\n"
                "}"
            ),
        },
        "0x140001610": {
            "id": "0x140001610",
            "name": "sub_140001610",
            "hop": 1,
            "relation": "callee",
            "is_hub": False,
            "caller_count": 1,
            "icf_aliases": 0,
            "strings": ["[EVENT] Player health reached 0 -> Respawn triggered"],
            "imports": ["printf"],
            "offsets": ["0x10", "0x14", "0x18"],
            "globals": ["g_player_state (0x140008020)"],
            "pseudocode": None,
        },
        "0x140001200": {
            "id": "0x140001200",
            "name": "sub_140001200",
            "hop": 1,
            "relation": "caller",
            "is_hub": False,
            "caller_count": 1,
            "icf_aliases": 0,
            "strings": ["[SIM] Tick #%d pos=(%.1f, %.1f) hp=%.1f"],
            "imports": ["printf"],
            "offsets": ["0x00", "0x04", "0x10"],
            "globals": ["g_player_state (0x140008020)"],
            "pseudocode": None,
        },
        "0x140001500": {
            "id": "0x140001500",
            "name": "sub_140001500",
            "hop": 2,
            "relation": "lateral",
            "is_hub": False,
            "caller_count": 1,
            "icf_aliases": 0,
            "strings": [],
            "imports": ["sin", "cos", "sqrt"],
            "offsets": ["0x00", "0x04", "0x08"],
            "globals": [],
            "pseudocode": None,
        },
        "0x140001780": {
            "id": "0x140001780",
            "name": "sub_140001780",
            "hop": 2,
            "relation": "callee",
            "is_hub": False,
            "caller_count": 1,
            "icf_aliases": 0,
            "strings": ["save_state.dat", "wb"],
            "imports": ["fopen", "fwrite", "fclose"],
            "offsets": ["0x10", "0x14", "0x1C"],
            "globals": [],
            "pseudocode": None,
        },
    }
    edges = [
        {"from": "0x140001200", "to": "0x140001420", "type": "calls"},
        {"from": "0x140001420", "to": "0x140001610", "type": "calls"},
        {"from": "0x140001200", "to": "0x140001500", "type": "calls"},
        {"from": "0x140001610", "to": "0x140001780", "type": "calls"},
    ]
    return build_context_bundle("0x140001420", nodes, edges, max_hops=2, binary_name="mini_sim.exe")


if __name__ == "__main__":
    if IN_IDA:
        run_in_ida(max_hops=2)
    else:
        bundle = build_demo_bundle()
        if "--json" in sys.argv:
            print(json.dumps(bundle, indent=2))
        elif "--ai-prompt" in sys.argv:
            pack = build_ai_prompt_pack(bundle)
            print(f"[Estimated Tokens: ~{pack['estimated_tokens']} | needs_ai={pack['needs_ai']}]")
            print(pack["prompt"])
        else:
            conf = bundle["summary"].get("confidence", "unknown").upper()
            raw_sc = bundle["summary"].get("total_raw_score", 0.0)
            print(
                f"Binary: {bundle['binary']} | Root: {bundle['root']} | Nodes: {bundle['summary']['node_count']} "
                f"| Confidence: {conf} (raw={raw_sc:.2f})"
            )
            print("Probabilistic Role Inference (Six Degrees):")
            for r in bundle["summary"]["top_roles"]:
                print(f"  - {r['domain']:26s} {r['probability']*100:5.1f}%  {r['evidence']}")
            print("Shared Struct Offsets:")
            for o in bundle["summary"]["shared_offsets"]:
                print(f"  - +{o['offset']:4s} touched by {o['touched_by']}")

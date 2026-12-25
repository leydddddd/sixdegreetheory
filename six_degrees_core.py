"""
Six Degrees Core — Disassembler-Agnostic k-Hop Landmark & Probabilistic Context Engine
====================================================================================
Pure-Python (stdlib-only) core module for SixDegrees. Contains zero IDA Pro or
Ghidra imports and defines the `BinaryBackend` Protocol consumed by backend
adapters (`six_degrees_ida.py`, `six_degrees_ghidra.py`, and test fakes).

Can also be executed directly to inspect the built-in stripped-binary demo:
  python six_degrees_core.py
  python six_degrees_core.py --ai-prompt
  python six_degrees_core.py --json
"""

from __future__ import annotations

import json
import math
import re
import sys
from collections import defaultdict, deque
from typing import Any, Callable, Dict, Iterable, List, Protocol, Set, Tuple, runtime_checkable

# ---------------------------------------------------------------------------
# Landmark Domain Heuristics (Hop-Decayed Probabilistic Scoring)
# ---------------------------------------------------------------------------
DOMAIN_PATTERNS: Dict[str, List[str]] = {
    "File / Storage I/O": [
        "fopen", "fopen_s", "wfopen", "fread", "fwrite", "fclose", "fgets",
        "fseek", "ftell", "fflush", "open", "read", "write",
        "createfile", "readfile", "writefile", "save", "load", "config",
        "file", "path", "stream", "serialize", "deserialize", "json", "dat",
    ],
    "Networking / Protocol": [
        "socket", "connect", "send", "recv", "wsastartup", "http", "https",
        "packet", "tcp", "udp", "url", "ssl", "tls", "curl", "net", "network",
        "rpc", "photon", "websocket", "client", "server",
    ],
    "UI / Logging / Text": [
        "printf", "vprintf", "wprintf", "puts", "putchar", "sprintf", "snprintf",
        "log", "print", "format", "ui", "hud", "text", "label", "render", "draw",
        "window", "error", "warn", "canvas", "button", "dialog", "android_log_print",
    ],
    "Memory / Allocation": [
        "malloc", "calloc", "realloc", "free", "new", "delete", "memcpy",
        "memset", "memmove", "virtualalloc", "heapalloc", "alloc", "gc",
    ],
    "Math / Physics / Transform": [
        "sin", "sinf", "cos", "cosf", "tan", "tanf", "sqrt", "sqrtf",
        "atan", "atanf", "atan2", "atan2f", "asin", "asinf", "acos", "acosf",
        "fabs", "fabsf", "floor", "floorf", "ceil", "ceilf", "pow", "powf",
        "fmod", "fmodf", "hypot", "hypotf",
        "vec", "vector", "vector2", "vector3", "quaternion", "matrix", "transform",
        "position", "rotation", "velocity", "raycast", "physics", "delta",
        "gravity", "clamp", "lerp", "collider", "rigidbody",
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
    "data_bridge": 0.40,
    "callback_ref": 0.65,
    "vtable": 0.70,
    "runtime_call": 0.90,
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
    "max_named_symbols_scan": 100000,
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

UNNAMED_SYMBOL_PREFIXES: Tuple[str, ...] = (
    # IDA auto-generated prefixes
    "sub_", "loc_", "unk_", "nullsub_", "j_sub_",
    "qword_", "dword_", "byte_", "word_", "off_", "xmmword_", "stru_", "jpt_",
    # Ghidra auto-generated prefixes
    "FUN_", "thunk_FUN_", "LAB_", "DAT_", "PTR_",
)


_IDA_AUTO_STR_LABEL_RE = re.compile(r"^a[A-Z][A-Za-z0-9_]{2,}$")


def is_unnamed_symbol(name: str) -> bool:
    """Return True if `name` is an auto-generated IDA or Ghidra placeholder symbol."""
    return bool(name) and name.startswith(UNNAMED_SYMBOL_PREFIXES)


def is_auto_string_label(name: str) -> bool:
    """
    Return True for disassembler auto-generated data-string labels
    (e.g. IDA's `aSystemNetHttpD`, `aSocketaddress`, `asc_18001234`, `unicode_*`).
    """
    if not name:
        return False
    low = name.lower()
    if low.startswith(("asc_", "unicode_", "utf16_", "str_")):
        return True
    return bool(_IDA_AUTO_STR_LABEL_RE.match(name))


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
        is_anon = is_unnamed_symbol(label)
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
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", spaced)
    raw_tokens = re.findall(r"[A-Za-z0-9]+", spaced.lower())
    tokens = set(raw_tokens)
    for m in re.findall(r"[a-z0-9]+(?:_[a-z0-9]+)+", text.lower()):
        tokens.add(m)
    return tokens


def parse_offset_value(raw: str) -> int | None:
    """Parse an IDA/Ghidra hex/decimal immediate (e.g. '0x18', '18h', '24') into an int."""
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
    if len(frags) >= 4:
        tiny = sum(1 for f in frags if len(f) <= 2)
        if tiny >= 2 and (tiny / len(frags)) >= 0.45:
            return True
    return False


def is_plausible_string(text: str) -> bool:
    """Filter out binary garbage or ASCII bytes misdecoded as UTF-16-LE mojibake."""
    if not text or len(text) < 3:
        return False
    printable = 0
    alnum = 0
    ascii_pair_mojibake = 0
    for ch in text:
        cp = ord(ch)
        if ch.isprintable() and cp < 0x10000:
            printable += 1
        if ch.isalnum():
            alnum += 1
        lo = cp & 0xFF
        hi = cp >> 8
        if 0x20 <= hi <= 0x7E and 0x20 <= lo <= 0x7E:
            ascii_pair_mojibake += 1
    if ascii_pair_mojibake >= 3 and (ascii_pair_mojibake / len(text)) >= 0.70:
        return False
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

    if "std" in tokens:
        tokens.discard("vector")
    if tokens & {"file", "volume", "directory", "registry", "key", "criticalsection"}:
        tokens.discard("delete")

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

        name = info.get("name", "")
        icf_aliases = int(info.get("icf_aliases", 0))
        if name and not is_unnamed_symbol(name) and icf_aliases < 3:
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


_NATIVE_DEMANGLER: Callable[[str], str | None] | None = None


def set_native_demangler(fn: Callable[[str], str | None] | None) -> None:
    """Register (or clear) an optional backend-native symbol demangler."""
    global _NATIVE_DEMANGLER
    _NATIVE_DEMANGLER = fn


def demangle_symbol_label(name: str) -> str:
    """
    Produce a concise, readable C++ symbol label (e.g. 'BattleUnit::ApplyDamage')
    from MSVC ('?...') or Itanium ('_ZN...E') mangled names. Tries any registered
    native demangler first, then falls back to pure-Python MSVC/Itanium parsing.
    """
    if not name:
        return name
    s = name.strip()
    if not s.startswith(("?", "_Z")):
        return s

    if _NATIVE_DEMANGLER is not None:
        try:
            demangled = _NATIVE_DEMANGLER(s)
            if demangled:
                return str(demangled)[:120]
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
    """Extract a short, disassembler-safe identifier from a landmark evidence string."""
    if not evidence_item:
        return "logic"
    s = re.sub(r"^(?:api|sym|str):", "", evidence_item.strip())
    s = re.sub(r"\s*\([^)]*\)\s*$", "", s).strip().strip('"').strip("'")
    if "@@" in s and not s.startswith("?"):
        s = s.split("@@")[0]
    s = demangle_symbol_label(s)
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
    Generate a deterministic name + comment when evidence is clear, and decide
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

    addr_hex = root_id.replace("0x", "").replace("0X", "")
    is_unnamed = is_unnamed_symbol(root_name)
    suggested_name = None
    if is_unnamed and confidence in ("high", "medium") and top_prob >= 0.55 and top_dom in DOMAIN_SHORT_PREFIX:
        prefix = DOMAIN_SHORT_PREFIX[top_dom]
        anchor = _clean_anchor_label(ev_list[0]) if ev_list else "fn"
        suggested_name = f"sd_{prefix}_{anchor}_{addr_hex}"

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

    def _shared_offset_sort_key(kv: Tuple[str, List[str]]) -> Tuple[int, int, int, int, str]:
        off, fn_list = kv
        val = parse_offset_value(off)
        not_shared = 0 if len(fn_list) >= 2 else 1
        is_hdr = 1 if (val is not None and val <= 0x18 and len(nodes) > 10) else 0
        return (not_shared, is_hdr, -len(fn_list), val if val is not None else 0, off)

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
        rt_apis = n.get("runtime_apis", []) or []
        rt_strs = n.get("runtime_strings", []) or []
        rt_edge_cnt = int(n.get("runtime_edge_count", 0) or 0)
        n_heat = float(n.get("action_heat", 0.0) or 0.0)
        has_rt = (
            rel == "runtime_call"
            or bool(rt_apis)
            or bool(rt_strs)
            or rt_edge_cnt > 0
        )
        has_named_sym = bool(nm and not is_unnamed_symbol(nm))

        if not (
            imps or strs or globs or is_hub or has_named_sym
            or n_cliffs > 0 or has_rt or n_heat >= 0.5
        ):
            continue

        score = 0.0
        if rel in ("callee", "runtime_call", "vtable", "callback_ref"):
            score += 5.0
        elif rel == "data_bridge":
            score += 3.0
        elif rel == "caller":
            score += 1.0
        all_imps = list(dict.fromkeys(list(imps) + list(rt_apis)))
        score += sum(3.0 if score_landmark_text(i, is_api=True) else 0.5 for i in all_imps[:5])
        score += sum(3.0 if score_landmark_text(s) else 1.5 for s in strs[:3])
        score += sum(3.0 if score_landmark_text(s) else 1.5 for s in rt_strs[:2])
        score += min(len(globs), 3) * 1.5
        if has_rt:
            score += 3.5
        if n_heat >= 0.5:
            score += 2.5
        if n_cliffs > 0:
            score += 1.5
        if has_named_sym and not is_runtime_plumbing(nm):
            score += 2.5
        if is_hub:
            score += -4.0 if is_runtime_plumbing(nm) else 3.5

        tags: List[str] = []
        if rel:
            tags.append(rel)
        if has_rt:
            tags.append("RT")
        if n_heat >= 0.5:
            tags.append(f"HEAT:{n_heat:.1f}")
        if is_hub:
            tags.append(f"HUB:{caller_cnt}+ callers" if caller_cnt else "HUB")
        if icf_aliases > 0:
            tags.append(f"ICF:+{icf_aliases}")
        if n_cliffs > 0:
            tags.append(f"CLIFF:{n_cliffs}")
        tag_str = f" [{' | '.join(tags)}]" if tags else ""

        parts: List[str] = []
        if all_imps:
            parts.append("apis=" + ",".join(all_imps[:5]))
        rt_str_set = set(rt_strs)
        static_strs = [s for s in strs if s not in rt_str_set]
        str_items = (
            [f'"{s[:36]}"' for s in static_strs[:2]]
            + [f'rt:"{s[:36]}"' for s in rt_strs[:2]]
        )
        if str_items:
            parts.append("strs=" + " | ".join(str_items[:3]))
        if globs:
            parts.append("globals=" + ",".join(g.split(" (0x", 1)[0] for g in globs[:2]))
        detail = f": {'; '.join(parts)}" if parts else ""
        hop1_candidates.append((score, f"- {nm} ({n.get('id')}){tag_str}{detail}"))

    hop1_candidates.sort(key=lambda item: (-item[0], item[1]))
    hop1_lines = [line for _sc, line in hop1_candidates[:6]]

    root_cliffs = int(root_node.get("indirect_cliffs", 0))
    root_sites = root_node.get("indirect_sites", []) or []
    root_heat = float(root_node.get("action_heat", 0.0) or 0.0)
    root_rt_edges = int(root_node.get("runtime_edge_count", 0) or 0)
    bundle_rt_edges = sum(
        1 for e in (bundle.get("edges") or []) if isinstance(e, dict) and e.get("type") == "runtime_call"
    )
    rt_edges_shown = root_rt_edges if root_rt_edges > 0 else bundle_rt_edges

    conf_line = (
        f"Local Confidence: {summary.get('confidence', 'unknown').upper()} | "
        f"Escalation Reasons: {', '.join(local_sug.get('ai_reasons', [])) or 'manual'}"
    )
    if root_cliffs > 0:
        sites_note = f" ({', '.join(root_sites[:3])})" if root_sites else ""
        conf_line += f" | Indirect Cliffs: {root_cliffs}{sites_note}"
    if root_heat > 0.0:
        conf_line += f" | Action Heat: {root_heat:.2f}"
    if rt_edges_shown > 0:
        conf_line += f" | Runtime Edges: {rt_edges_shown}"

    thunk_meta = bundle.get("resolved_from_thunk")
    thunk_note = f" [via thunk {thunk_meta.get('name')} ({thunk_meta.get('id')})]" if isinstance(thunk_meta, dict) and thunk_meta.get("name") else ""

    def _assemble_prompt(
        r_lines: List[str],
        o_lines: List[str],
        g_lines: List[str],
        h_lines: List[str],
        pseudo_body: str,
    ) -> str:
        parts = [
            f"Binary: {bundle.get('binary')} | Target: {root_node.get('name')} ({root_id}){thunk_note}",
            conf_line,
            "",
            "Neighborhood Roles:",
            *(r_lines or ["- None"]),
            "",
            "Shared Struct Offsets:",
            *(o_lines or ["- None"]),
        ]
        if g_lines:
            parts.extend([
                "",
                "Shared Globals:",
                *g_lines,
            ])
        parts.extend([
            "",
            "Informative Hop-1 Neighbors:",
            *(h_lines or ["- None"]),
            "",
            "Root Pseudocode:",
            "```c",
            pseudo_body,
            "```",
            "",
            'Respond ONLY with compact JSON: {"suggested_name": "snake_or_camel_name", "summary_comment": "1-sentence role", "struct_fields": {"0xOFF": "field_name"}}',
        ])
        return "\n".join(parts)

    raw_pseudo = (root_node.get("pseudocode") or "// Pseudocode unavailable").strip()
    r_cur = list(roles_lines)
    o_cur = list(offset_lines)
    g_cur = list(global_lines)
    h_cur = list(hop1_lines)

    budget_chars = 2400
    min_pseudo_reserve = min(max_pseudocode_chars, 240)
    overhead = len(_assemble_prompt(r_cur, o_cur, g_cur, h_cur, ""))

    # Trim lower-priority list entries only if section overhead would starve pseudocode/600-token budget
    while overhead + min_pseudo_reserve > budget_chars:
        if len(g_cur) > 2:
            g_cur.pop()
        elif len(o_cur) > 2:
            o_cur.pop()
        elif len(h_cur) > 3:
            h_cur.pop()
        elif len(g_cur) > 1:
            g_cur.pop()
        elif len(o_cur) > 1:
            o_cur.pop()
        elif len(h_cur) > 2:
            h_cur.pop()
        elif len(r_cur) > 2:
            r_cur.pop()
        else:
            break
        overhead = len(_assemble_prompt(r_cur, o_cur, g_cur, h_cur, ""))

    avail_pseudo = max(0, budget_chars - overhead)
    eff_pseudo_limit = min(max_pseudocode_chars, avail_pseudo)
    pseudo = raw_pseudo
    if len(pseudo) > eff_pseudo_limit:
        trunc_marker = "\n// [truncated]"
        if eff_pseudo_limit > len(trunc_marker) + 16:
            pseudo = pseudo[:eff_pseudo_limit - len(trunc_marker)] + trunc_marker
        else:
            pseudo = pseudo[:eff_pseudo_limit]

    prompt_text = _assemble_prompt(r_cur, o_cur, g_cur, h_cur, pseudo)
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
_OVERLAY_STATE: Dict[str, Any] = {
    "source": None,
    "format": None,
    "symbols": {},   # ea_int -> {"name": str, "group": str, "kind": str}
    "strings": {},   # ea_int -> str
}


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


def _parse_rva_any(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val if val >= 0 else None
    s = str(val).strip()
    if not s or s.startswith("-"):
        return None
    try:
        rva = int(s, 16) if s.lower().startswith("0x") else int(s, 10)
        return rva if rva >= 0 else None
    except ValueError:
        return None


_GLOBAL_EA_RE = re.compile(r"\((0x[0-9a-fA-F]+)\)")


def _parse_global_ea(g_label: str) -> int | None:
    """Parse `(0xHEX)` from a global label like `'g_State (0x18001234)'`."""
    if not g_label:
        return None
    m = _GLOBAL_EA_RE.search(str(g_label))
    if not m:
        return None
    return _parse_ea_any(m.group(1))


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

    symbols: Dict[int, Dict[str, Any]] = {}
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
                dn_sig = item.get("dotNetSignature") or item.get("signature") or item.get("name") or ""
                short_cls = group.split("/")[-1] if group else ""
                method_part = dn_sig.split("(")[0].strip().split()[-1] if dn_sig else ""
                label = (
                    f"{short_cls}.{method_part}"
                    if (short_cls and method_part and short_cls not in method_part)
                    else (method_part or dn_sig)
                )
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
                symbols[ea + image_base] = {
                    "name": str(name)[:120],
                    "group": str(item.get("group", "")),
                    "kind": "symbol",
                }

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
# Pluggable Runtime Trace Overlay & Coverage/Watchpoint State (Stage 5)
# ---------------------------------------------------------------------------
_RUNTIME_STATE: Dict[str, Any] = {
    "source": None,
    "module": None,
    "trace_image_base": 0,
    "target_image_base": 0,
    "edges_by_caller": {},    # ea_int -> List[Dict[str, Any]]
    "apis_by_caller": {},     # ea_int -> List[Dict[str, Any]]
    "strings_by_caller": {},  # ea_int -> List[str]
}

_COVERAGE_STATE: Dict[str, Any] = {
    "action_heat": {},  # ea_int -> float
    "watch_hits": [],   # List[Dict[str, Any]]
}


def clear_runtime_overlay() -> None:
    """Unload any active runtime trace overlay."""
    _RUNTIME_STATE["source"] = None
    _RUNTIME_STATE["module"] = None
    _RUNTIME_STATE["trace_image_base"] = 0
    _RUNTIME_STATE["target_image_base"] = 0
    _RUNTIME_STATE["edges_by_caller"] = {}
    _RUNTIME_STATE["apis_by_caller"] = {}
    _RUNTIME_STATE["strings_by_caller"] = {}


def clear_coverage_diff() -> None:
    """Clear any loaded differential action heat map."""
    _COVERAGE_STATE["action_heat"] = {}


def clear_watch_hits() -> None:
    """Clear any loaded canary/watchpoint hit anchors."""
    _COVERAGE_STATE["watch_hits"] = []


def _rebase_runtime_addr(
    rva_val: Any,
    va_val: Any,
    trace_base: int,
    target_base: int,
) -> int | None:
    """Rebase a runtime trace RVA or VA onto `target_base` (or `trace_base`)."""
    rva = _parse_rva_any(rva_val)
    if rva is not None:
        base = target_base if target_base else trace_base
        addr = base + rva
        return addr if addr > 0 else None
    va = _parse_ea_any(va_val)
    if va is not None:
        if trace_base and target_base and trace_base != target_base:
            rebased = (va - trace_base) + target_base
            return rebased if rebased > 0 else None
        return va
    return None


def _load_json_or_dict(source: str | Dict[str, Any]) -> Dict[str, Any]:
    if isinstance(source, str):
        with open(source, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    elif isinstance(source, dict):
        data = source
    else:
        raise TypeError("source must be a JSON file path or dict")
    if not isinstance(data, dict):
        raise ValueError("JSON payload must be an object")
    return data


def load_runtime_overlay(
    source: str | Dict[str, Any],
    image_base: int = 0,
) -> Dict[str, Any]:
    """
    Load a `six-degrees-runtime/v1` dynamic trace overlay (runtime edges,
    resolved runtime APIs, decrypted runtime strings) and rebase to `image_base`.
    """
    data = _load_json_or_dict(source)
    trace_base = _parse_ea_any(data.get("image_base")) or 0
    target_base = int(image_base or 0)
    eff_base = target_base if target_base else trace_base

    edges_by_caller: Dict[int, List[Dict[str, Any]]] = defaultdict(list)
    seen_edges_cnt: Dict[Tuple[int, int], int] = {}
    for item in data.get("runtime_edges", []) or []:
        if not isinstance(item, dict):
            continue
        from_ea = _rebase_runtime_addr(item.get("from_rva"), item.get("from_va"), trace_base, target_base)
        to_ea = _rebase_runtime_addr(item.get("to_rva"), item.get("to_va"), trace_base, target_base)
        if not from_ea or not to_ea or from_ea == to_ea:
            continue
        cnt = int(item.get("count", 1) or 1)
        key = (from_ea, to_ea)
        seen_edges_cnt[key] = seen_edges_cnt.get(key, 0) + cnt
    for (from_ea, to_ea), cnt in seen_edges_cnt.items():
        edges_by_caller[from_ea].append({"to_ea": to_ea, "count": cnt})

    apis_by_caller: Dict[int, List[Dict[str, Any]]] = defaultdict(list)
    apis_loaded = 0
    for item in data.get("runtime_apis", []) or []:
        if not isinstance(item, dict):
            continue
        caller_ea = _rebase_runtime_addr(item.get("caller_rva"), item.get("caller_va"), trace_base, target_base)
        api_name = str(item.get("api") or "").strip()
        if not caller_ea or not api_name:
            continue
        cnt = int(item.get("count", 1) or 1)
        apis_by_caller[caller_ea].append({"api": api_name, "count": cnt})
        apis_loaded += 1

    strings_by_caller: Dict[int, List[str]] = defaultdict(list)
    strings_loaded = 0
    for item in data.get("runtime_strings", []) or []:
        if not isinstance(item, dict):
            continue
        caller_ea = _rebase_runtime_addr(item.get("caller_rva"), item.get("caller_va"), trace_base, target_base)
        raw_val = item.get("value") if item.get("value") is not None else item.get("string")
        val_str = str(raw_val).strip()[:160] if raw_val is not None else ""
        if not caller_ea or not val_str:
            continue
        if val_str not in strings_by_caller[caller_ea]:
            strings_by_caller[caller_ea].append(val_str)
            strings_loaded += 1

    src_label = source if isinstance(source, str) else str(data.get("source") or "inline")
    _RUNTIME_STATE["source"] = src_label
    _RUNTIME_STATE["module"] = data.get("module")
    _RUNTIME_STATE["trace_image_base"] = trace_base
    _RUNTIME_STATE["target_image_base"] = target_base
    _RUNTIME_STATE["edges_by_caller"] = dict(edges_by_caller)
    _RUNTIME_STATE["apis_by_caller"] = dict(apis_by_caller)
    _RUNTIME_STATE["strings_by_caller"] = dict(strings_by_caller)

    edges_loaded = sum(len(v) for v in edges_by_caller.values())
    return {
        "schema": "six-degrees-runtime/v1",
        "source": src_label,
        "module": _RUNTIME_STATE["module"],
        "image_base": f"0x{eff_base:X}",
        "edges_loaded": edges_loaded,
        "apis_loaded": apis_loaded,
        "strings_loaded": strings_loaded,
    }


def _parse_coverage_rvas(
    payload: Dict[str, Any],
    image_base: int = 0,
) -> Tuple[Dict[int, float], bool]:
    payload_base = _parse_ea_any(payload.get("image_base")) or 0
    eff_base = int(image_base or 0) or payload_base
    raw_rvas = payload.get("rvas")
    out: Dict[int, float] = {}
    if isinstance(raw_rvas, dict):
        for k, v in raw_rvas.items():
            rva = _parse_rva_any(k)
            if rva is None:
                continue
            ea = eff_base + rva
            if ea > 0:
                out[ea] = float(v)
        return out, True
    if isinstance(raw_rvas, list):
        for k in raw_rvas:
            rva = _parse_rva_any(k)
            if rva is None:
                continue
            ea = eff_base + rva
            if ea > 0:
                out[ea] = 1.0
        return out, False
    return out, False


def load_coverage_diff(
    baseline: str | Dict[str, Any],
    action: str | Dict[str, Any],
    image_base: int = 0,
) -> Dict[int, float]:
    """
    Compute differential action heat in `[0.0, 1.0]` from baseline vs action
    coverage traces and store it for k-hop node annotation.
    """
    base_data = _load_json_or_dict(baseline)
    act_data = _load_json_or_dict(action)
    base_map, base_counts = _parse_coverage_rvas(base_data, image_base=image_base)
    act_map, act_counts = _parse_coverage_rvas(act_data, image_base=image_base)
    both_counts = base_counts and act_counts

    heat: Dict[int, float] = {}
    for ea in set(base_map.keys()) | set(act_map.keys()):
        in_base = ea in base_map
        in_act = ea in act_map
        if in_act and not in_base:
            heat[ea] = 1.0
        elif in_base and not in_act:
            heat[ea] = 0.0
        elif both_counts and act_map[ea] > base_map[ea]:
            a = act_map[ea]
            b = base_map[ea]
            val = round((a - b) / (a + b), 3) if (a + b) > 0 else 0.0
            heat[ea] = max(0.0, min(1.0, val))
        else:
            heat[ea] = 0.0

    _COVERAGE_STATE["action_heat"] = heat
    return dict(heat)


def load_watch_hits(
    source: str | Dict[str, Any] | List[Dict[str, Any]],
    image_base: int = 0,
) -> List[Dict[str, Any]]:
    """
    Load hardware watchpoint / canary hit records as 0-hop hunt anchors,
    rebasing `func_rva` / `func_va` onto `image_base`.
    """
    if isinstance(source, str):
        with open(source, "r", encoding="utf-8") as fh:
            raw_data = json.load(fh)
    elif isinstance(source, (dict, list)):
        raw_data = source
    else:
        raise TypeError("source must be a JSON file path, dict, or list of dicts")

    items = [raw_data] if isinstance(raw_data, dict) else list(raw_data)
    target_base = int(image_base or 0)
    normalized: List[Dict[str, Any]] = []

    for item in items:
        if not isinstance(item, dict):
            continue
        payload_base = _parse_ea_any(item.get("image_base")) or 0
        default_label = str(item.get("label") or "watch")
        hits = item.get("hits") if isinstance(item.get("hits"), list) else [item]
        for h in hits:
            if not isinstance(h, dict):
                continue
            rva_val = h.get("func_rva") if h.get("func_rva") is not None else h.get("rva")
            va_val = h.get("func_va") if h.get("func_va") is not None else h.get("va")
            ea = _rebase_runtime_addr(rva_val, va_val, payload_base, target_base)
            if not ea:
                continue
            normalized.append({
                "ea": ea,
                "label": str(h.get("label") or default_label),
                "access": str(h.get("access") or "access"),
                "address": str(h.get("address") or ""),
            })

    _COVERAGE_STATE["watch_hits"] = normalized
    return list(normalized)


# ---------------------------------------------------------------------------
# Disassembler-Agnostic BinaryBackend Protocol & Graph Algorithms
# ---------------------------------------------------------------------------
@runtime_checkable
class BinaryBackend(Protocol):
    """Protocol implemented by disassembler adapters (IDA, Ghidra, test fakes)."""

    def binary_name(self) -> str: ...
    def binary_size(self) -> int: ...
    def display_name(self, ea: int) -> str: ...
    def function_start(self, ea: int) -> int | None: ...
    def function_facts(self, ea: int, include_pseudocode: bool = False) -> Dict[str, Any]: ...
    def callers(self, ea: int, limit: int) -> List[int]: ...
    def is_thunk(self, ea: int) -> bool: ...
    def count_xrefs(self, ea: int, cap: int) -> int: ...
    def segment_name(self, ea: int) -> str: ...
    def iter_import_seeds(self) -> Iterable[Tuple[int, str, str, str]]: ...
    def iter_named_symbols(self) -> Iterable[Tuple[int, str]]: ...
    def iter_strings(self, limit: int) -> Iterable[Tuple[int, str]]: ...
    def strings_cache_ready(self) -> bool: ...


def _extract_khop_graph(
    root_ea: int,
    get_facts_fn: Callable[[int, bool], Dict[str, Any]],
    get_name_fn: Callable[[int], str],
    binary_name: str = "binary",
    max_hops: int = 2,
    max_nodes: int = 35,
    max_hub_callers: int = 60,
    skip_crt: bool = True,
    adaptive_max_hops: int = 3,
    max_icf_aliases: int = 3,
    data_bridge_max_xrefs: int = 0,
    get_global_accessors_fn: Callable[[int, int], List[int]] | None = None,
    follow_callbacks: bool = False,
    follow_vtable_targets: bool = False,
    max_vtable_targets: int = 4,
    resolve_vtable_fn: Callable[[int, Dict[str, Any], str, int], List[Tuple[int, str]]] | None = None,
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

            facts = dict(get_facts_fn(cur_ea, hop == 0))
            facts["imports"] = list(facts.get("imports", []))
            facts["import_xrefs"] = dict(facts.get("import_xrefs") or {})
            facts["strings"] = list(facts.get("strings", []))

            # Merge runtime overlay APIs, strings, and edge counts for cur_ea
            rt_api_recs = _RUNTIME_STATE["apis_by_caller"].get(cur_ea, [])
            rt_apis: List[str] = []
            for rec in rt_api_recs:
                api_name = rec["api"]
                if api_name not in rt_apis:
                    rt_apis.append(api_name)
                if api_name not in facts["imports"]:
                    facts["imports"].append(api_name)
                facts["import_xrefs"].setdefault(api_name, 1)

            rt_str_raw = _RUNTIME_STATE["strings_by_caller"].get(cur_ea, [])
            rt_strings: List[str] = []
            for s in rt_str_raw:
                if is_plausible_string(s):
                    if s not in rt_strings:
                        rt_strings.append(s)
                    if s not in facts["strings"]:
                        facts["strings"].append(s)

            rt_edges = _RUNTIME_STATE["edges_by_caller"].get(cur_ea, [])
            facts["runtime_apis"] = rt_apis
            facts["runtime_strings"] = rt_strings
            facts["runtime_edge_count"] = len(rt_edges)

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

            if is_hub:
                continue

            target_list = queue if hop < limit_hops else frontier
            if hop < max(limit_hops, adaptive_max_hops):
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

                # 5.1a Low-fan-in shared global bridges (opt-in)
                if data_bridge_max_xrefs > 0 and get_global_accessors_fn is not None:
                    eff_cap = min(int(data_bridge_max_xrefs), GLOBAL_UBIQUITY_XREFS - 1)
                    g_xref_map = facts.get("global_xrefs") or {}
                    g_ea_map = facts.get("global_eas") or {}
                    for g_label in facts.get("globals", []) or []:
                        xref_cnt = int(g_xref_map.get(g_label, 0))
                        if xref_cnt >= GLOBAL_UBIQUITY_XREFS or (xref_cnt > eff_cap and xref_cnt > 0):
                            continue
                        g_ea = _parse_ea_any(g_ea_map.get(g_label)) or _parse_global_ea(g_label)
                        if not g_ea:
                            continue
                        accessors = list(get_global_accessors_fn(g_ea, eff_cap + 1) or [])
                        if len(accessors) > eff_cap:
                            continue
                        for peer_ea in accessors:
                            if not peer_ea or peer_ea == cur_ea:
                                continue
                            peer_name = get_name_fn(peer_ea) or f"sub_{peer_ea:X}"
                            if skip_crt and is_crt_boilerplate(peer_name):
                                continue
                            if (cur_ea, peer_ea, "data_bridge") not in seen_edges:
                                seen_edges.add((cur_ea, peer_ea, "data_bridge"))
                                edges.append({
                                    "from": f"0x{cur_ea:X}",
                                    "to": f"0x{peer_ea:X}",
                                    "type": "data_bridge",
                                    "via_global": g_label,
                                })
                            if peer_ea not in visited:
                                target_list.append((peer_ea, hop + 1, "data_bridge"))

                # 5.1b Callback & data-ref cliff bridging (opt-in)
                if follow_callbacks:
                    for raw_cb in facts.get("callback_targets", []) or []:
                        cb_ea = raw_cb if isinstance(raw_cb, int) else _parse_ea_any(raw_cb)
                        if not cb_ea or cb_ea == cur_ea:
                            continue
                        cb_name = get_name_fn(cb_ea) or f"sub_{cb_ea:X}"
                        if skip_crt and is_crt_boilerplate(cb_name):
                            continue
                        if (cur_ea, cb_ea, "callback_ref") not in seen_edges:
                            seen_edges.add((cur_ea, cb_ea, "callback_ref"))
                            edges.append({"from": f"0x{cur_ea:X}", "to": f"0x{cb_ea:X}", "type": "callback_ref"})
                        if cb_ea not in visited:
                            target_list.append((cb_ea, hop + 1, "callback_ref"))

                # 5.1c ABI-aware vtable slot bridging (opt-in)
                if follow_vtable_targets and resolve_vtable_fn is not None:
                    cap = max(1, int(max_vtable_targets))
                    active_prof = get_active_abi_profile()
                    for slot_off in facts.get("vtable_slots", []) or []:
                        off_val = parse_offset_value(str(slot_off))
                        if off_val is None:
                            continue
                        slot_info = vtable_slot_index(off_val, profile=active_prof)
                        targets = list(
                            resolve_vtable_fn(
                                cur_ea,
                                {"offset": slot_off, "offset_int": off_val, **slot_info},
                                active_prof,
                                cap,
                            )
                            or []
                        )[:cap]
                        for t_ea, conf_tag in targets:
                            if not t_ea or t_ea == cur_ea:
                                continue
                            t_name = get_name_fn(t_ea) or f"sub_{t_ea:X}"
                            if skip_crt and is_crt_boilerplate(t_name):
                                continue
                            effective_conf = conf_tag or slot_info.get("confidence", "heuristic_slot")
                            if (cur_ea, t_ea, "vtable") not in seen_edges:
                                seen_edges.add((cur_ea, t_ea, "vtable"))
                                edges.append({
                                    "from": f"0x{cur_ea:X}",
                                    "to": f"0x{t_ea:X}",
                                    "type": "vtable",
                                    "confidence": effective_conf,
                                    "slot_offset": slot_off,
                                })
                            if t_ea not in visited:
                                target_list.append((t_ea, hop + 1, "vtable"))

                # 5.2b Unified static + runtime trace BFS edges
                for rt_e in rt_edges:
                    to_ea = rt_e["to_ea"]
                    cnt = int(rt_e.get("count", 1) or 1)
                    if not to_ea or to_ea == cur_ea:
                        continue
                    to_name = get_name_fn(to_ea) or f"sub_{to_ea:X}"
                    if skip_crt and is_crt_boilerplate(to_name):
                        continue
                    if (cur_ea, to_ea, "runtime_call") not in seen_edges:
                        seen_edges.add((cur_ea, to_ea, "runtime_call"))
                        edges.append({
                            "from": f"0x{cur_ea:X}",
                            "to": f"0x{to_ea:X}",
                            "type": "runtime_call",
                            "count": cnt,
                        })
                    if to_ea not in visited:
                        target_list.append((to_ea, hop + 1, "runtime_call"))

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
                "action_heat": round(float(_COVERAGE_STATE["action_heat"].get(f["ea"], 0.0)), 3),
                "runtime_apis": list(f.get("runtime_apis", [])),
                "runtime_strings": list(f.get("runtime_strings", [])),
                "runtime_edge_count": int(f.get("runtime_edge_count", 0)),
                "pseudocode": f["pseudocode"],
            }
            for f in visited.values()
        }

    effective_hops = max_hops
    _run_bfs(max_hops)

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


def _resolve_root_thunk(backend: BinaryBackend, start_ea: int, max_depth: int = 3) -> Tuple[int, Dict[str, str] | None]:
    """
    If `start_ea` is a thin export/jump thunk (e.g. `il2cpp_gchandle_new` ->
    `il2cpp_gchandle_new_0`), follow up to `max_depth` hops to the real target
    function so hop-0 decompilation and BFS inspect the actual implementation.
    """
    cur_ea = start_ea
    orig_name = backend.display_name(start_ea)
    visited: Set[int] = {cur_ea}

    for _ in range(max_depth):
        facts = backend.function_facts(cur_ea, include_pseudocode=False)
        callees = list(facts.get("callees") or [])
        if len(callees) != 1:
            break
        target_ea = callees[0]
        if target_ea in visited:
            break
        edge_type = (facts.get("callee_edge_types") or {}).get(target_ea, "calls")
        is_thin_stub = (
            backend.is_thunk(cur_ea)
            or (
                edge_type == "tail_call"
                and not facts.get("strings")
                and not facts.get("imports")
                and not facts.get("offsets")
            )
        )
        if not is_thin_stub:
            break
        resolved_target = backend.function_start(target_ea)
        if resolved_target is None or resolved_target != target_ea:
            break
        # Don't hop into a dead-end import stub that has no callees/body of its own
        if backend.is_thunk(resolved_target):
            next_facts = backend.function_facts(resolved_target, include_pseudocode=False)
            if not next_facts.get("callees"):
                break
        visited.add(resolved_target)
        cur_ea = resolved_target

    if cur_ea != start_ea:
        return cur_ea, {"id": f"0x{start_ea:X}", "name": orig_name}
    return start_ea, None


def extract_khop(
    backend: BinaryBackend,
    root_ea: int,
    follow_root_thunk: bool = True,
    data_bridge_max_xrefs: int = 0,
    follow_callbacks: bool = False,
    follow_vtable_targets: bool = False,
    max_vtable_targets: int = 4,
    **kwargs: Any,
) -> Dict[str, Any]:
    """
    Extract a k-hop context bundle around `root_ea` using any `BinaryBackend`.
    """
    start_ea = backend.function_start(root_ea)
    if start_ea is None:
        raise ValueError(f"No function found at cursor 0x{root_ea:X}")
    thunk_info: Dict[str, str] | None = None
    if follow_root_thunk:
        start_ea, thunk_info = _resolve_root_thunk(backend, start_ea)
    if "get_global_accessors_fn" not in kwargs:
        ga_fn = getattr(backend, "global_accessors", None)
        if callable(ga_fn):
            kwargs["get_global_accessors_fn"] = ga_fn
    if "resolve_vtable_fn" not in kwargs:
        rv_fn = getattr(backend, "resolve_vtable_targets", None)
        if callable(rv_fn):
            kwargs["resolve_vtable_fn"] = rv_fn
    bin_name = backend.binary_name() or "binary"
    bundle = _extract_khop_graph(
        root_ea=start_ea,
        get_facts_fn=lambda ea, inc_pseudo: backend.function_facts(ea, include_pseudocode=inc_pseudo),
        get_name_fn=backend.display_name,
        binary_name=bin_name,
        data_bridge_max_xrefs=data_bridge_max_xrefs,
        follow_callbacks=follow_callbacks,
        follow_vtable_targets=follow_vtable_targets,
        max_vtable_targets=max_vtable_targets,
        **kwargs,
    )
    if thunk_info:
        bundle["resolved_from_thunk"] = thunk_info
    return bundle


def collect_landmark_seeds(
    backend: BinaryBackend,
    min_weight: float = 0.12,
    max_seeds_per_domain: int = 40,
    include_exports: bool = True,
) -> Dict[str, Any]:
    """
    Fast, whole-binary seed discovery over `BinaryBackend`.
    Collects domain-matching imported APIs and named exports, scores each with
    IDF ubiquity damping, and groups them by behavioral domain.
    """
    seeds_by_domain: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    seen_ea: Set[int] = set()
    total_imports = 0
    total_exports = 0
    xref_cap = min(512, BUDGETS["max_xrefs_inspect"])

    for ea, raw_name, module, kind in backend.iter_import_seeds():
        if kind == "export":
            if not include_exports:
                continue
            total_exports += 1
        else:
            total_imports += 1

        if not raw_name or ea <= 0 or ea in seen_ea:
            continue
        clean = raw_name.strip()
        for prefix in ("__imp_", "cs:", "j_", "."):
            if clean.startswith(prefix):
                clean = clean[len(prefix):]
        if not clean or is_crt_boilerplate(clean) or looks_obfuscated_symbol(clean):
            continue

        hits = score_landmark_text(clean, is_api=(kind == "import"))
        if not hits:
            continue

        xref_cnt = backend.count_xrefs(ea, xref_cap)
        if xref_cnt == 0:
            continue

        damp = idf_damping(xref_cnt)
        added = False
        for dom, val in hits.items():
            dom_w = DOMAIN_WEIGHTS.get(dom, 1.0)
            weight = round(val * dom_w * damp, 4)
            if weight < min_weight:
                continue
            seeds_by_domain[dom].append({
                "ea": f"0x{ea:X}",
                "ea_int": ea,
                "name": clean,
                "module": module,
                "kind": kind,
                "xref_count": xref_cnt,
                "weight": weight,
            })
            added = True
        if added:
            seen_ea.add(ea)

    ranked_domains: Dict[str, List[Dict[str, Any]]] = {}
    for dom, items in sorted(seeds_by_domain.items(), key=lambda kv: len(kv[1]), reverse=True):
        items.sort(key=lambda x: (-x["weight"], x["xref_count"], x["name"]))
        ranked_domains[dom] = [
            {k: v for k, v in item.items() if k != "ea_int"}
            for item in items[:max_seeds_per_domain]
        ]

    return {
        "binary": backend.binary_name() or "binary",
        "total_imports_scanned": total_imports,
        "total_exports_scanned": total_exports,
        "total_seeds": sum(len(v) for v in ranked_domains.values()),
        "domain_counts": {dom: len(v) for dom, v in ranked_domains.items()},
        "seeds_by_domain": ranked_domains,
    }


def propagate_landmarks(
    backend: BinaryBackend,
    max_hops: int = 2,
    hop_decay: float = 0.5,
    caller_cap: int = 64,
    max_hub_callers: int = 60,
    top_per_domain: int = 15,
    unnamed_only: bool = True,
) -> Dict[str, Any]:
    """
    Reverse Six Degrees over `BinaryBackend`: starting from landmark seeds,
    walk 1..max_hops backwards along callers to score and rank functions
    across the binary by behavioral domain.
    """
    seed_report = collect_landmark_seeds(backend)
    best_contrib: Dict[Tuple[int, str, str], Tuple[float, str]] = {}

    for dom, seeds in seed_report["seeds_by_domain"].items():
        for seed in seeds:
            seed_ea = int(seed["ea"], 16)
            seed_name = seed["name"]
            base_w = float(seed["weight"])

            frontier: List[Tuple[int, int, str]] = [(seed_ea, 0, seed_name)]
            visited_for_seed: Set[int] = {seed_ea}

            while frontier:
                cur_ea, dist, via_label = frontier.pop(0)
                if dist >= max_hops:
                    continue

                callers = backend.callers(cur_ea, caller_cap)
                if dist > 0 and len(callers) > max_hub_callers:
                    continue

                next_dist = dist + 1
                score_add = base_w * (hop_decay ** next_dist) * 1.8

                for c_ea in callers:
                    if backend.is_thunk(c_ea):
                        if c_ea not in visited_for_seed:
                            visited_for_seed.add(c_ea)
                            frontier.append((c_ea, dist, via_label))
                        continue

                    key = (c_ea, dom, seed_name)
                    ev = (
                        f"{seed_name} ({next_dist}-hop)"
                        if dist == 0
                        else f"{seed_name} ({next_dist}-hop via {via_label})"
                    )
                    prev = best_contrib.get(key)
                    if prev is None or score_add > prev[0]:
                        best_contrib[key] = (score_add, ev)

                    if c_ea not in visited_for_seed and next_dist < max_hops:
                        visited_for_seed.add(c_ea)
                        c_name = backend.display_name(c_ea) or f"sub_{c_ea:X}"
                        frontier.append((c_ea, next_dist, c_name))

    func_dom_scores: Dict[int, Dict[str, float]] = defaultdict(lambda: defaultdict(float))
    func_dom_ev: Dict[int, Dict[str, List[str]]] = defaultdict(lambda: defaultdict(list))
    for (func_ea, dom, _seed_name), (val, ev) in best_contrib.items():
        func_dom_scores[func_ea][dom] += val
        func_dom_ev[func_ea][dom].append(ev)

    candidates_by_domain: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    segment_counts: Dict[str, int] = defaultdict(int)

    for func_ea, dom_map in func_dom_scores.items():
        name = backend.display_name(func_ea) or f"sub_{func_ea:X}"
        is_unnamed = is_unnamed_symbol(name)
        if unnamed_only and not is_unnamed:
            continue

        total_raw = sum(dom_map.values())
        if total_raw <= 0:
            continue

        ranked_doms = sorted(dom_map.items(), key=lambda kv: kv[1], reverse=True)
        top_dom, top_sc = ranked_doms[0]
        prob = round(top_sc / total_raw, 4)
        conf = classify_confidence(total_raw)
        seg_name = backend.segment_name(func_ea) or "unknown"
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
    if not any(kw in low for kw in kw_list):
        return None, False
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


def hunt_keyword_neighborhood(
    backend: BinaryBackend,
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
    Goal-directed RE data hunt over `BinaryBackend`: find strings and named symbols
    matching `keywords`, propagate 1..max_hops backwards along callers, and surface
    the top converging functions + shared globals + shared struct offsets.
    """
    if isinstance(keywords, str):
        kw_list = [k.strip().lower() for k in re.split(r"[,;\s]+", keywords) if k.strip()]
    else:
        kw_list = [k.strip().lower() for k in keywords if k and k.strip()]
    if not kw_list:
        raise ValueError("Provide at least one keyword to hunt.")

    effective_scan_strings = _resolve_scan_strings(
        scan_strings,
        binary_size=backend.binary_size(),
        strings_cache_ready=backend.strings_cache_ready(),
    )
    anchors: List[Dict[str, Any]] = []
    seen_anchor_ea: Set[int] = set()
    xref_cap = min(256, BUDGETS["max_xrefs_inspect"])

    def _matches(text: str) -> str | None:
        kw, _exact = _match_keywords(text, kw_list)
        return kw

    # 0a. Watchpoint / canary hits take highest priority as 0-hop anchors
    for wh in _COVERAGE_STATE["watch_hits"]:
        if len(anchors) >= max_anchors:
            break
        ea = wh["ea"]
        if ea in seen_anchor_ea or backend.function_start(ea) is None:
            continue
        label = wh.get("label", "watch")
        access = wh.get("access", "")
        hit_kw = _matches(label) or _matches(access)
        if not hit_kw:
            if "watch" in kw_list:
                hit_kw = "watch"
            elif "canary" in kw_list:
                hit_kw = "canary"
        if not hit_kw:
            continue
        seen_anchor_ea.add(ea)
        addr_note = f" @ {wh['address']}" if wh.get("address") else ""
        anc_label_str = f"{label} ({access}{addr_note})".strip()
        anchors.append({
            "ea": f"0x{ea:X}",
            "ea_int": ea,
            "kind": "watch_hit",
            "label": anc_label_str[:80],
            "matched_keyword": hit_kw,
            "xref_count": 1,
            "weight": 1.35,
        })

    # 0. Search & rank overlay methods & string literals first if loaded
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
            if ea in seen_anchor_ea or backend.function_start(ea) is None:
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
            xref_cnt = backend.count_xrefs(ea, xref_cap)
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

    # 1. Fast bounded scan of named symbols (exports, imports, named funcs/globals)
    for ea, name in iter_capped(backend.iter_named_symbols(), BUDGETS["max_named_symbols_scan"]):
        if len(anchors) >= max_anchors:
            break
        if not name or is_unnamed_symbol(name):
            continue
        if is_auto_string_label(name) and backend.function_start(ea) != ea:
            continue
        if is_crt_boilerplate(name) or looks_obfuscated_symbol(name):
            continue
        hit_kw = _matches(name)
        if not hit_kw or ea in seen_anchor_ea:
            continue
        xref_cnt = backend.count_xrefs(ea, xref_cap)
        if xref_cnt == 0:
            continue
        seen_anchor_ea.add(ea)
        anchors.append({
            "ea": f"0x{ea:X}",
            "ea_int": ea,
            "kind": "symbol",
            "label": name[:80],
            "matched_keyword": hit_kw,
            "xref_count": xref_cnt,
            "weight": round(idf_damping(xref_cnt), 4),
        })

    # 2. Bounded scan of indexed string list (skipped by default when overlay is active)
    if effective_scan_strings and len(anchors) < max_anchors:
        for ea, txt in backend.iter_strings(max_string_scan):
            if len(anchors) >= max_anchors:
                break
            if len(txt) < 4:
                continue
            hit_kw = _matches(txt)
            if not hit_kw or ea in seen_anchor_ea:
                continue
            xref_cnt = backend.count_xrefs(ea, xref_cap)
            if xref_cnt == 0:
                continue
            seen_anchor_ea.add(ea)
            anchors.append({
                "ea": f"0x{ea:X}",
                "ea_int": ea,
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

        if anc["kind"] == "overlay_method":
            best_contrib[(anc_ea, anc_label)] = (base_w, f"{anc_label} (0-hop direct)")
        elif anc["kind"] == "watch_hit":
            best_contrib[(anc_ea, anc_label)] = (base_w, f"{anc_label} (0-hop watch_hit)")

        frontier: List[Tuple[int, int, str]] = [(anc_ea, 0, anc_label)]
        visited: Set[int] = {anc_ea}

        while frontier:
            cur_ea, dist, via = frontier.pop(0)
            if dist >= max_hops:
                continue
            callers = backend.callers(cur_ea, caller_cap)
            if dist > 0 and len(callers) > 60:
                continue

            next_dist = dist + 1
            score_add = base_w * (hop_decay ** next_dist)

            for c_ea in callers:
                if backend.is_thunk(c_ea):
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
                    c_name = backend.display_name(c_ea) or f"sub_{c_ea:X}"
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
        facts = backend.function_facts(func_ea, include_pseudocode=False)
        seg_name = backend.segment_name(func_ea) or "unknown"
        for g in facts.get("globals", []):
            cluster_globals[g].append(facts["name"])
        for off in facts.get("offsets", []):
            cluster_offsets[off].append(facts["name"])

        top_hits.append({
            "id": facts["id"],
            "name": facts["name"],
            "segment": seg_name,
            "score": round(sc, 3),
            "anchor_hits": len(fn_evidence[func_ea]),
            "evidence": sorted(set(fn_evidence[func_ea]))[:5],
            "globals": list(facts.get("globals", []))[:6],
            "offsets": list(facts.get("offsets", []))[:8],
            "strings": list(facts.get("strings", []))[:4],
            "imports": list(facts.get("imports", []))[:6],
        })

    return {
        "schema": "six-degrees-hunt/v1",
        "binary": backend.binary_name() or "binary",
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


def validate_bundle_schema(bundle: Dict[str, Any]) -> List[str]:
    """
    Validate a SixDegrees JSON output bundle (`six-degrees-ida/v1`,
    `six-degrees-ida-map/v1`, or `six-degrees-hunt/v1`).
    Returns a list of error strings (`[]` when valid).
    """
    errors: List[str] = []
    if not isinstance(bundle, dict):
        return ["bundle must be a dict"]

    schema = bundle.get("schema")
    if schema == "six-degrees-ida/v1":
        for req in ("binary", "root", "max_hops", "summary", "nodes", "edges"):
            if req not in bundle:
                errors.append(f"missing top-level key: {req}")
        summary = bundle.get("summary")
        if not isinstance(summary, dict):
            errors.append("summary must be a dict")
        else:
            for sreq in ("node_count", "edge_count", "confidence", "top_roles", "shared_offsets", "local_suggestion"):
                if sreq not in summary:
                    errors.append(f"summary missing key: {sreq}")
            conf = summary.get("confidence")
            if conf not in ("none", "low", "medium", "high"):
                errors.append(f"invalid summary.confidence: {conf!r}")
            if not isinstance(summary.get("top_roles"), list):
                errors.append("summary.top_roles must be a list")
            if not isinstance(summary.get("shared_offsets"), list):
                errors.append("summary.shared_offsets must be a list")
            ls = summary.get("local_suggestion")
            if not isinstance(ls, dict):
                errors.append("summary.local_suggestion must be a dict")
            else:
                for lreq in ("comment", "solved_locally", "needs_ai", "ai_reasons"):
                    if lreq not in ls:
                        errors.append(f"summary.local_suggestion missing key: {lreq}")

        nodes = bundle.get("nodes")
        if not isinstance(nodes, list):
            errors.append("nodes must be a list")
        else:
            for idx, n in enumerate(nodes):
                if not isinstance(n, dict):
                    errors.append(f"nodes[{idx}] must be a dict")
                    continue
                for nreq in ("id", "name", "hop", "strings", "imports", "offsets"):
                    if nreq not in n:
                        errors.append(f"nodes[{idx}] missing key: {nreq}")

        edges = bundle.get("edges")
        if not isinstance(edges, list):
            errors.append("edges must be a list")
        else:
            for idx, e in enumerate(edges):
                if not isinstance(e, dict):
                    errors.append(f"edges[{idx}] must be a dict")
                    continue
                for ereq in ("from", "to", "type"):
                    if ereq not in e:
                        errors.append(f"edges[{idx}] missing key: {ereq}")
        return errors

    if schema == "six-degrees-ida-map/v1":
        for req in ("binary", "max_hops", "unnamed_only", "summary", "top_by_domain"):
            if req not in bundle:
                errors.append(f"missing top-level key: {req}")
        if not isinstance(bundle.get("summary"), dict):
            errors.append("summary must be a dict")
        if not isinstance(bundle.get("top_by_domain"), dict):
            errors.append("top_by_domain must be a dict")
        return errors

    if schema == "six-degrees-hunt/v1":
        for req in ("binary", "keywords", "anchors_found", "anchors", "total_functions_reached", "top_functions"):
            if req not in bundle:
                errors.append(f"missing top-level key: {req}")
        for lreq in ("keywords", "anchors", "top_functions"):
            if lreq in bundle and not isinstance(bundle.get(lreq), list):
                errors.append(f"{lreq} must be a list")
        return errors

    errors.append(f"Unsupported or missing schema: {schema!r}")
    return errors


def _normalize_bundle_node_id(raw_id: Any) -> str:
    """Normalize a hex address ID (e.g. '0x00001000' -> '0x1000') to lowercase."""
    s = str(raw_id or "").strip()
    if not s:
        return ""
    ea = _parse_ea_any(s)
    if ea is not None:
        return f"0x{ea:x}"
    return s.lower()


def _normalize_bundle_node_name(node: Dict[str, Any], norm_id: str) -> str:
    """Normalize unnamed symbols (sub_*/FUN_*) to their normalized hex ID, else demangle."""
    raw_name = str(node.get("name") or "").strip()
    if not raw_name or is_unnamed_symbol(raw_name):
        return norm_id
    return demangle_symbol_label(raw_name).lower()


def compare_bundles(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
    """
    Compare two SixDegrees context bundles (e.g. IDA vs Ghidra) for structural
    and semantic parity: node overlap (Jaccard), domain alignment, and schema health.
    """
    nodes_a = a.get("nodes") if isinstance(a, dict) else None
    nodes_b = b.get("nodes") if isinstance(b, dict) else None
    list_a = [n for n in nodes_a if isinstance(n, dict)] if isinstance(nodes_a, list) else []
    list_b = [n for n in nodes_b if isinstance(n, dict)] if isinstance(nodes_b, list) else []

    set_a: Set[str] = set()
    id_set_a: Set[str] = set()
    for n in list_a:
        nid = _normalize_bundle_node_id(n.get("id"))
        if nid:
            id_set_a.add(nid)
        nm = _normalize_bundle_node_name(n, nid)
        if nm:
            set_a.add(nm)

    set_b: Set[str] = set()
    id_set_b: Set[str] = set()
    for n in list_b:
        nid = _normalize_bundle_node_id(n.get("id"))
        if nid:
            id_set_b.add(nid)
        nm = _normalize_bundle_node_name(n, nid)
        if nm:
            set_b.add(nm)

    name_union = set_a | set_b
    node_name_jaccard = round(len(set_a & set_b) / len(name_union), 4) if name_union else 1.0

    id_union = id_set_a | id_set_b
    node_id_jaccard = round(len(id_set_a & id_set_b) / len(id_union), 4) if id_union else 1.0

    roles_a = (a.get("summary") or {}).get("top_roles") if isinstance(a, dict) and isinstance(a.get("summary"), dict) else []
    roles_b = (b.get("summary") or {}).get("top_roles") if isinstance(b, dict) and isinstance(b.get("summary"), dict) else []
    top2_a = [str(r.get("domain")) for r in (roles_a or [])[:2] if isinstance(r, dict) and r.get("domain")]
    top2_b = [str(r.get("domain")) for r in (roles_b or [])[:2] if isinstance(r, dict) and r.get("domain")]
    top_domain_a = top2_a[0] if top2_a else None
    top_domain_b = top2_b[0] if top2_b else None

    same_top_domain = bool(top_domain_a is not None and top_domain_a == top_domain_b)
    top2_overlap = bool(
        (top_domain_a is not None and top_domain_a in top2_b)
        or (top_domain_b is not None and top_domain_b in top2_a)
    )

    return {
        "node_name_jaccard": node_name_jaccard,
        "node_id_jaccard": node_id_jaccard,
        "same_top_domain": same_top_domain,
        "top2_overlap": top2_overlap,
        "top_domain_a": top_domain_a,
        "top_domain_b": top_domain_b,
        "node_count_a": len(list_a),
        "node_count_b": len(list_b),
        "schema_problems": {
            "a": validate_bundle_schema(a),
            "b": validate_bundle_schema(b),
        },
        "only_in_a": sorted(set_a - set_b),
        "only_in_b": sorted(set_b - set_a),
    }


# ---------------------------------------------------------------------------
# Standalone Demo / Verification Mode (Outside Disassemblers)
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


def run_demo_cli(argv: List[str] | None = None) -> None:
    """Run the standalone demo CLI against `build_demo_bundle()`."""
    args = sys.argv[1:] if argv is None else argv
    bundle = build_demo_bundle()
    if "--json" in args:
        print(json.dumps(bundle, indent=2))
    elif "--ai-prompt" in args:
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


if __name__ == "__main__":
    run_demo_cli()

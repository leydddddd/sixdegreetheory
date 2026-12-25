"""
sixdeg.py — Unified CLI for SixDegrees (Dump Triage + Headless IDA Pro)
======================================================================
Single scriptable and interactive entry point for SixDegrees:
  - `guide`    Print the LLM/Agent operating guide (AGENT_GUIDE.md)
  - `backends` Inspect availability of dump, IDA (idalib), and Ghidra backends
  - `hunt`     Keyword hunt across dumps or binaries
  - `context`  Structural triage (dump) or k-hop call-graph context (IDA)
  - `map`      Whole-binary Reverse Six Degrees subsystem mapping (IDA)
  - `packet`   Convert any saved SixDegrees / dump JSON into a compact AI packet
  - `menu`     Interactive guided terminal menu
  - `web`      Status & pointer to visualizer/index.html (Step 4.5 workbench)
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import json
import os
import re
import sys
from typing import Any, Dict, Iterator, List, Tuple


_REPO_ROOT = os.path.dirname(os.path.abspath(__file__))

_BUILTIN_GUIDE_FALLBACK = """# SixDegrees Agent Operating Guide

Use `sixdeg.py` from the repository root:
1. Fast dump triage (~0.2s):
   python sixdeg.py hunt --backend dump --dump <file> --keywords "damage,health" --packet
   python sixdeg.py context --backend dump --dump <file> --target <Class.Method|0xVA> --packet
2. Headless IDA k-hop call graph (batch multiple --root VAs in one call):
   python sixdeg.py context --backend ida --binary <target.i64|dll> --root 0x180100200 --overlay <dump> --packet
3. Whole-binary Reverse Six Degrees map:
   python sixdeg.py map --backend ida --binary <target.i64|dll>
4. Re-pack any saved bundle JSON:
   python sixdeg.py packet --input six_degrees_MyFunc.json
"""


def _idalib_filename() -> str:
    if sys.platform == "win32":
        return "idalib.dll"
    if sys.platform == "darwin":
        return "libidalib.dylib"
    return "libidalib.so"


def _is_valid_ida_dir(path: str | None) -> str | None:
    if not path:
        return None
    cleaned = os.path.normpath(str(path).strip().strip('"').strip("'"))
    if not cleaned or not os.path.isdir(cleaned):
        return None
    if os.path.isfile(os.path.join(cleaned, _idalib_filename())):
        return cleaned
    return None


def _read_ida_config_dir() -> str | None:
    candidates: List[str] = []
    appdata = os.environ.get("APPDATA")
    if appdata:
        candidates.append(os.path.join(appdata, "Hex-Rays", "IDA Pro", "ida-config.json"))
    candidates.append(os.path.expanduser(os.path.join("~", ".idapro", "ida-config.json")))

    for cfg_path in candidates:
        if not os.path.isfile(cfg_path):
            continue
        try:
            with open(cfg_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            paths = data.get("Paths") if isinstance(data, dict) else None
            if isinstance(paths, dict):
                cand = paths.get("ida-install-dir")
                valid = _is_valid_ida_dir(cand)
                if valid:
                    return valid
        except Exception:
            continue
    return None


def _read_windows_registry_ida_dir() -> str | None:
    if sys.platform != "win32":
        return None
    try:
        import winreg
    except ImportError:
        return None

    uninstall_roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    for hive, subkey_path in uninstall_roots:
        try:
            with winreg.OpenKey(hive, subkey_path) as root_key:
                idx = 0
                while True:
                    try:
                        name = winreg.EnumKey(root_key, idx)
                        idx += 1
                    except OSError:
                        break
                    try:
                        with winreg.OpenKey(root_key, name) as item_key:
                            disp, _ = winreg.QueryValueEx(item_key, "DisplayName")
                            disp_str = str(disp)
                            if "IDA Professional" in disp_str or "IDA Pro" in disp_str:
                                loc, _ = winreg.QueryValueEx(item_key, "InstallLocation")
                                valid = _is_valid_ida_dir(str(loc))
                                if valid:
                                    return valid
                    except OSError:
                        continue
        except OSError:
            continue
    return None


def detect_ida_dir(explicit: str | None = None) -> str | None:
    """
    Locate an IDA Pro installation directory containing `idalib`.
    If `explicit` is provided, only that directory is validated.
    Otherwise checks in order:
      1. `IDADIR` environment variable
      2. `%APPDATA%/Hex-Rays/IDA Pro/ida-config.json` (`Paths.ida-install-dir`)
      3. Windows Uninstall registry keys (`IDA Professional` / `IDA Pro`)
    """
    if explicit is not None:
        return _is_valid_ida_dir(explicit)

    for candidate in (
        os.environ.get("IDADIR"),
        _read_ida_config_dir(),
        _read_windows_registry_ida_dir(),
    ):
        valid = _is_valid_ida_dir(candidate)
        if valid:
            return valid
    return None


@contextlib.contextmanager
def open_ida_headless(
    binary_path: str,
    ida_dir: str | None = None,
    run_auto_analysis: bool | None = None,
    save_idb: bool = False,
) -> Iterator[Tuple[Any, str]]:
    """
    Open a binary or `.i64`/`.idb` in headless IDA Pro via `idapro` (`idalib`),
    wait for auto-analysis, yield `(six_degrees_ida_module, ida_dir)`, and
    close the database cleanly on exit.
    """
    resolved_dir = detect_ida_dir(ida_dir)
    if not resolved_dir:
        raise RuntimeError(
            f"IDA Pro installation containing {_idalib_filename()} was not found. "
            "Set IDADIR or pass --ida-dir <IDA_DIR>."
        )
    os.environ["IDADIR"] = resolved_dir

    if run_auto_analysis is None:
        ext = os.path.splitext(binary_path)[1].lower()
        run_auto_analysis = ext not in (".i64", ".idb")

    if _REPO_ROOT not in sys.path:
        sys.path.insert(0, _REPO_ROOT)

    import idapro  # type: ignore
    import ida_auto  # type: ignore

    rc = idapro.open_database(binary_path, run_auto_analysis=bool(run_auto_analysis))
    if rc != 0:
        raise RuntimeError(
            f"idapro.open_database failed (rc={rc}) for '{binary_path}'. "
            "Check that the file exists and is not locked by an open IDA GUI window."
        )
    try:
        if run_auto_analysis:
            ida_auto.auto_wait()
        import six_degrees_ida as sd_ida

        yield sd_ida, resolved_dir
    finally:
        idapro.close_database(save=bool(save_idb))


def _write_json_file(path: str, data: Any) -> str:
    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(abs_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    return abs_path


def _resolve_ida_root_ea(sd_ida: Any, raw_root: str) -> int:
    import six_degrees_core as core

    ea = core._parse_ea_any(raw_root)
    if ea is not None:
        return ea
    query = raw_root.strip()
    query_low = query.lower()
    # Check loaded overlay symbols (e.g. GlobalGameManager.Awake)
    for ov_ea, rec in core._OVERLAY_STATE.get("symbols", {}).items():
        nm = str(rec.get("name", ""))
        if nm == query or nm.lower() == query_low:
            return int(ov_ea)
    try:
        import ida_idaapi  # type: ignore
        import ida_name  # type: ignore

        resolved = ida_name.get_name_ea(ida_idaapi.BADADDR, query)
        if resolved != ida_idaapi.BADADDR and resolved > 0:
            return int(resolved)
    except Exception:
        pass
    raise ValueError(f"Could not resolve target address/symbol: {raw_root}")


def _ida_imagebase() -> int:
    try:
        import ida_nalt  # type: ignore

        return int(ida_nalt.get_imagebase() or 0)
    except Exception:
        return 0


def _prepare_ida_session_options(
    sd_ida: Any,
    overlay: str | None = None,
    domain_pack: str | None = None,
    abi: str | None = None,
    runtime_trace: str | None = None,
    coverage_baseline: str | None = None,
    coverage_action: str | None = None,
    watch_hits: str | None = None,
) -> None:
    import six_degrees_core as core

    img_base = _ida_imagebase()
    if overlay:
        sd_ida.load_symbol_overlay(overlay, image_base=img_base)
    if domain_pack:
        sd_ida.load_domain_pack(domain_pack)
    if abi:
        sd_ida.set_active_abi_profile(abi)
    if runtime_trace:
        core.load_runtime_overlay(runtime_trace, image_base=img_base)
    if coverage_baseline and coverage_action:
        core.load_coverage_diff(coverage_baseline, coverage_action, image_base=img_base)
    if watch_hits:
        core.load_watch_hits(watch_hits, image_base=img_base)


def _cleanup_ida_session_options(sd_ida: Any) -> None:
    import six_degrees_core as core

    for fn_name in ("clear_symbol_overlay", "reset_domain_packs", "reset_abi_profiles"):
        fn = getattr(sd_ida, fn_name, None)
        if callable(fn):
            try:
                fn()
            except Exception:
                pass
    core.clear_runtime_overlay()
    core.clear_coverage_diff()
    core.clear_watch_hits()


# ---------------------------------------------------------------------------
# Subcommand Handlers
# ---------------------------------------------------------------------------
def _cmd_guide(_args: argparse.Namespace) -> int:
    guide_path = os.path.join(_REPO_ROOT, "AGENT_GUIDE.md")
    if os.path.isfile(guide_path):
        with open(guide_path, "r", encoding="utf-8") as fh:
            print(fh.read().rstrip())
    else:
        print(_BUILTIN_GUIDE_FALLBACK.rstrip())
    return 0


def _collect_backends_status(
    ida_dir_arg: str | None = None,
    ghidra_dir_arg: str | None = None,
) -> Dict[str, Any]:
    idapro_spec = importlib.util.find_spec("idapro") is not None
    detected_ida = detect_ida_dir(ida_dir_arg)

    pyghidra_spec = importlib.util.find_spec("pyghidra") is not None
    detected_ghidra: str | None = None
    try:
        import six_degrees_ghidra as sd_ghidra

        detected_ghidra = sd_ghidra.detect_ghidra_dir(ghidra_dir_arg)
    except Exception:
        ghidra_dir = ghidra_dir_arg or os.environ.get("GHIDRA_INSTALL_DIR")
        detected_ghidra = ghidra_dir if (ghidra_dir and os.path.isdir(ghidra_dir)) else None

    return {
        "dump": {
            "available": True,
            "module": "six_degrees_dump",
            "note": "Always available (pure Python stdlib)",
        },
        "ida": {
            "available": bool(idapro_spec and detected_ida),
            "idapro_installed": idapro_spec,
            "ida_dir": detected_ida,
            "idalib_filename": _idalib_filename(),
        },
        "ghidra": {
            "available": bool(pyghidra_spec and detected_ghidra),
            "pyghidra_installed": pyghidra_spec,
            "ghidra_install_dir": detected_ghidra,
        },
    }


def _cmd_backends(args: argparse.Namespace) -> int:
    status = _collect_backends_status(args.ida_dir, getattr(args, "ghidra_dir", None))
    if args.json:
        print(json.dumps(status, indent=2))
        return 0

    print("SixDegrees Backends:")
    print(f"  - dump   : AVAILABLE ({status['dump']['note']})")
    ida_info = status["ida"]
    ida_state = "AVAILABLE" if ida_info["available"] else "UNAVAILABLE"
    print(
        f"  - ida    : {ida_state} "
        f"(idapro={ida_info['idapro_installed']}, ida_dir={ida_info['ida_dir']})"
    )
    gh_info = status["ghidra"]
    gh_state = "AVAILABLE" if gh_info["available"] else "UNAVAILABLE"
    print(
        f"  - ghidra : {gh_state} "
        f"(pyghidra={gh_info['pyghidra_installed']}, ghidra_dir={gh_info['ghidra_install_dir']})"
    )
    return 0


def _post_warm_server(server_url: str, endpoint: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    import urllib.error
    import urllib.request

    base = server_url.rstrip("/")
    url = f"{base}{endpoint}"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=600) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="ignore")
        try:
            msg = json.loads(err_body).get("error", err_body)
        except Exception:
            msg = err_body or str(exc)
        raise RuntimeError(f"Warm server {url} returned HTTP {exc.code}: {msg}") from exc


def _cmd_hunt(args: argparse.Namespace) -> int:
    import six_degrees_dump as sdd

    if getattr(args, "server", None):
        if args.backend == "dump":
            if not args.dump:
                raise ValueError("--dump <file> is required when using --backend dump")
            resp = _post_warm_server(
                args.server,
                "/api/dump/hunt",
                {"dump": args.dump, "keywords": args.keywords, "top": args.top, "group": args.group},
            )
        else:
            if not args.binary:
                raise ValueError(f"--binary <file> is required when using --backend {args.backend}")
            resp = _post_warm_server(
                args.server,
                "/api/hunt",
                {
                    "backend": args.backend,
                    "binary": args.binary,
                    "keywords": args.keywords,
                    "overlay": args.overlay,
                    "domain_pack": args.domain_pack,
                    "top": args.top,
                    "group": args.group,
                },
            )
        res = resp["data"]
        if args.out:
            _write_json_file(args.out, res)
        if args.packet:
            print(resp["packet"]["prompt"])
        elif not args.out:
            print(json.dumps(res, indent=2))
        else:
            print(f"Wrote hunt results -> {os.path.abspath(args.out)}")
        return 0

    if args.backend == "dump":
        if not args.dump:
            raise ValueError("--dump <file> is required when using --backend dump")
        res = sdd.hunt(
            args.dump,
            keywords=args.keywords,
            top=args.top,
            group_filter=args.group,
        )
        if args.out:
            _write_json_file(args.out, res)
        if args.packet:
            pkt = sdd.build_dump_packet(res)
            print(pkt["prompt"])
        elif not args.out:
            print(json.dumps(res, indent=2))
        else:
            print(f"Wrote hunt results -> {os.path.abspath(args.out)}")
        return 0

    if args.backend == "ghidra":
        if not args.binary:
            raise ValueError("--binary <file> is required when using --backend ghidra")
        import six_degrees_core as core
        import six_degrees_ghidra as sd_ghidra

        with sd_ghidra.open_ghidra_headless(
            args.binary,
            ghidra_dir=getattr(args, "ghidra_dir", None),
            project_dir=getattr(args, "project_dir", None),
        ) as (backend, _prog):
            try:
                if args.overlay:
                    core.load_symbol_overlay(args.overlay, image_base=backend.image_base())
                if args.domain_pack:
                    core.load_domain_pack(args.domain_pack)
                if getattr(args, "watch_hits", None):
                    core.load_watch_hits(args.watch_hits, image_base=backend.image_base())
                res = core.hunt_keyword_neighborhood(
                    backend,
                    keywords=args.keywords,
                    top_functions=args.top,
                    group_filter=args.group,
                )
            finally:
                core.clear_symbol_overlay()
                core.reset_domain_packs()
                core.clear_watch_hits()

        if args.out:
            _write_json_file(args.out, res)
        if args.packet:
            pkt = sdd.build_dump_packet(res)
            print(pkt["prompt"])
        elif not args.out:
            print(json.dumps(res, indent=2))
        else:
            print(f"Wrote hunt results -> {os.path.abspath(args.out)}")
        return 0

    # --backend ida
    if not args.binary:
        raise ValueError("--binary <file> is required when using --backend ida")

    with open_ida_headless(args.binary, ida_dir=args.ida_dir, save_idb=args.save_idb) as (sd_ida, _dir):
        try:
            _prepare_ida_session_options(
                sd_ida,
                overlay=args.overlay,
                domain_pack=args.domain_pack,
                watch_hits=getattr(args, "watch_hits", None),
            )
            res = sd_ida.hunt_keyword_neighborhood_from_ida(
                args.keywords,
                top_functions=args.top,
                group_filter=args.group,
            )
        finally:
            _cleanup_ida_session_options(sd_ida)

    if args.out:
        _write_json_file(args.out, res)
    if args.packet:
        pkt = sdd.build_dump_packet(res)
        print(pkt["prompt"])
    elif not args.out:
        print(json.dumps(res, indent=2))
    else:
        print(f"Wrote hunt results -> {os.path.abspath(args.out)}")
    return 0


def _cmd_context(args: argparse.Namespace) -> int:
    import six_degrees_dump as sdd

    if getattr(args, "server", None):
        if args.backend == "dump":
            if not args.dump:
                raise ValueError("--dump <file> is required when using --backend dump")
            targets_s: List[str] = []
            if args.target:
                targets_s.append(args.target)
            targets_s.extend(args.root or [])
            if not targets_s:
                raise ValueError("--target <Class.Method|0xVA> (or --root) is required for --backend dump")
            results_s = []
            prompts_s = []
            for t in targets_s:
                resp = _post_warm_server(args.server, "/api/dump/context", {"dump": args.dump, "target": t})
                results_s.append(resp["data"])
                prompts_s.append(resp["packet"]["prompt"])
            if args.out:
                payload_s: Any = results_s[0] if len(results_s) == 1 else {"results": results_s}
                _write_json_file(args.out, payload_s)
            if args.packet:
                print("\n---\n".join(prompts_s))
            elif not args.out:
                payload_s = results_s[0] if len(results_s) == 1 else {"results": results_s}
                print(json.dumps(payload_s, indent=2))
            else:
                print(f"Wrote context results -> {os.path.abspath(args.out)}")
            return 0

        if not args.binary:
            raise ValueError(f"--binary <file> is required when using --backend {args.backend}")
        raw_roots_s: List[str] = list(args.root or [])
        if not raw_roots_s and args.target:
            raw_roots_s = [args.target]
        if not raw_roots_s:
            raise ValueError(f"Provide at least one --root 0xVA (or --target) for --backend {args.backend}")
        bundles_s: List[Dict[str, Any]] = []
        prompts_s = []
        for raw_r in raw_roots_s:
            resp = _post_warm_server(
                args.server,
                "/api/context",
                {
                    "backend": args.backend,
                    "binary": args.binary,
                    "root": raw_r,
                    "overlay": args.overlay,
                    "domain_pack": args.domain_pack,
                    "abi": args.abi,
                    "max_hops": args.max_hops,
                    "max_nodes": args.max_nodes,
                    "runtime_trace": getattr(args, "runtime_trace", None),
                    "coverage_baseline": getattr(args, "coverage_baseline", None),
                    "coverage_action": getattr(args, "coverage_action", None),
                    "data_bridge_max_xrefs": getattr(args, "data_bridge", 0),
                    "follow_callbacks": getattr(args, "follow_callbacks", False),
                    "follow_vtable_targets": getattr(args, "follow_vtable", False),
                    "max_vtable_targets": getattr(args, "max_vtable_targets", 4),
                },
            )
            bundles_s.append(resp["data"])
            pkt = resp["packet"]
            prompts_s.append(
                f"[Estimated Tokens: ~{pkt['estimated_tokens']} | needs_ai={pkt['needs_ai']}]\n"
                + pkt["prompt"]
            )
        if args.out:
            if os.path.isdir(args.out):
                for b in bundles_s:
                    root_id = b.get("root", "func")
                    nodes = b.get("nodes", [])
                    root_name = next((n.get("name", root_id) for n in nodes if n.get("id") == root_id), root_id)
                    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", root_name)
                    _write_json_file(os.path.join(args.out, f"six_degrees_{safe_name}.json"), b)
            else:
                payload_s = bundles_s[0] if len(bundles_s) == 1 else {"bundles": bundles_s}
                _write_json_file(args.out, payload_s)
        if args.packet:
            print("\n---\n".join(prompts_s))
        elif not args.out:
            payload_s = bundles_s[0] if len(bundles_s) == 1 else {"bundles": bundles_s}
            print(json.dumps(payload_s, indent=2))
        else:
            print(f"Wrote {len(bundles_s)} context bundle(s) -> {os.path.abspath(args.out)}")
        return 0

    if args.backend == "dump":
        if not args.dump:
            raise ValueError("--dump <file> is required when using --backend dump")
        targets: List[str] = []
        if args.target:
            targets.append(args.target)
        targets.extend(args.root or [])
        if not targets:
            raise ValueError("--target <Class.Method|0xVA> (or --root) is required for --backend dump")

        idx = sdd.load_dump(args.dump)
        results = [idx.triage_context(t) for t in targets]
        if args.out:
            payload: Any = results[0] if len(results) == 1 else {"results": results}
            _write_json_file(args.out, payload)
        if args.packet:
            packets = [sdd.build_dump_packet(r)["prompt"] for r in results]
            print("\n---\n".join(packets))
        elif not args.out:
            payload = results[0] if len(results) == 1 else {"results": results}
            print(json.dumps(payload, indent=2))
        else:
            print(f"Wrote context results -> {os.path.abspath(args.out)}")
        return 0

    if args.backend == "ghidra":
        if not args.binary:
            raise ValueError("--binary <file> is required when using --backend ghidra")
        raw_roots_g: List[str] = list(args.root or [])
        if not raw_roots_g and args.target:
            raw_roots_g = [args.target]
        if not raw_roots_g:
            raise ValueError("Provide at least one --root 0xVA (or --target) for --backend ghidra")

        import six_degrees_core as core
        import six_degrees_ghidra as sd_ghidra

        bundles_g: List[Dict[str, Any]] = []
        prompts_g: List[str] = []
        with sd_ghidra.open_ghidra_headless(
            args.binary,
            ghidra_dir=getattr(args, "ghidra_dir", None),
            project_dir=getattr(args, "project_dir", None),
        ) as (backend, _prog):
            try:
                if args.overlay:
                    core.load_symbol_overlay(args.overlay, image_base=backend.image_base())
                if args.domain_pack:
                    core.load_domain_pack(args.domain_pack)
                if args.abi:
                    core.set_active_abi_profile(args.abi)
                if getattr(args, "runtime_trace", None):
                    core.load_runtime_overlay(args.runtime_trace, image_base=backend.image_base())
                if getattr(args, "coverage_baseline", None) and getattr(args, "coverage_action", None):
                    core.load_coverage_diff(
                        args.coverage_baseline,
                        args.coverage_action,
                        image_base=backend.image_base(),
                    )
                extra_s5_g: Dict[str, Any] = {}
                if getattr(args, "data_bridge", 0) > 0:
                    extra_s5_g["data_bridge_max_xrefs"] = int(args.data_bridge)
                if getattr(args, "follow_callbacks", False):
                    extra_s5_g["follow_callbacks"] = True
                if getattr(args, "follow_vtable", False):
                    extra_s5_g["follow_vtable_targets"] = True
                    extra_s5_g["max_vtable_targets"] = int(getattr(args, "max_vtable_targets", 4))
                for raw_r in raw_roots_g:
                    ea = sd_ghidra.resolve_ghidra_root_ea(backend, raw_r)
                    bundle = core.extract_khop(
                        backend,
                        ea,
                        max_hops=args.max_hops,
                        max_nodes=args.max_nodes,
                        **extra_s5_g,
                    )
                    bundles_g.append(bundle)
                    if args.packet:
                        pack = core.build_ai_prompt_pack(bundle)
                        prompts_g.append(
                            f"[Estimated Tokens: ~{pack['estimated_tokens']} | needs_ai={pack['needs_ai']}]\n"
                            + pack["prompt"]
                        )
            finally:
                core.clear_symbol_overlay()
                core.reset_domain_packs()
                core.reset_abi_profiles()
                core.clear_runtime_overlay()
                core.clear_coverage_diff()

        if args.out:
            if os.path.isdir(args.out):
                for b in bundles_g:
                    root_id = b.get("root", "func")
                    nodes = b.get("nodes", [])
                    root_name = next((n.get("name", root_id) for n in nodes if n.get("id") == root_id), root_id)
                    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", root_name)
                    _write_json_file(os.path.join(args.out, f"six_degrees_{safe_name}.json"), b)
            else:
                payload = bundles_g[0] if len(bundles_g) == 1 else {"bundles": bundles_g}
                _write_json_file(args.out, payload)

        if args.packet:
            print("\n---\n".join(prompts_g))
        elif not args.out:
            payload = bundles_g[0] if len(bundles_g) == 1 else {"bundles": bundles_g}
            print(json.dumps(payload, indent=2))
        else:
            print(f"Wrote {len(bundles_g)} context bundle(s) -> {os.path.abspath(args.out)}")
        return 0

    # --backend ida
    if not args.binary:
        raise ValueError("--binary <file> is required when using --backend ida")
    raw_roots: List[str] = list(args.root or [])
    if not raw_roots and args.target:
        raw_roots = [args.target]
    if not raw_roots:
        raise ValueError("Provide at least one --root 0xVA (or --target) for --backend ida")

    bundles: List[Dict[str, Any]] = []
    prompts: List[str] = []

    with open_ida_headless(args.binary, ida_dir=args.ida_dir, save_idb=args.save_idb) as (sd_ida, _dir):
        try:
            _prepare_ida_session_options(
                sd_ida,
                overlay=args.overlay,
                domain_pack=args.domain_pack,
                abi=args.abi,
                runtime_trace=getattr(args, "runtime_trace", None),
                coverage_baseline=getattr(args, "coverage_baseline", None),
                coverage_action=getattr(args, "coverage_action", None),
            )
            extra_s5: Dict[str, Any] = {}
            if getattr(args, "data_bridge", 0) > 0:
                extra_s5["data_bridge_max_xrefs"] = int(args.data_bridge)
            if getattr(args, "follow_callbacks", False):
                extra_s5["follow_callbacks"] = True
            if getattr(args, "follow_vtable", False):
                extra_s5["follow_vtable_targets"] = True
                extra_s5["max_vtable_targets"] = int(getattr(args, "max_vtable_targets", 4))
            for raw_r in raw_roots:
                ea = _resolve_ida_root_ea(sd_ida, raw_r)
                bundle = sd_ida.extract_khop_from_ida(
                    ea,
                    max_hops=args.max_hops,
                    max_nodes=args.max_nodes,
                    **extra_s5,
                )
                bundles.append(bundle)
                if args.packet:
                    pack = sd_ida.build_ai_prompt_pack(bundle)
                    prompts.append(
                        f"[Estimated Tokens: ~{pack['estimated_tokens']} | needs_ai={pack['needs_ai']}]\n"
                        + pack["prompt"]
                    )
        finally:
            _cleanup_ida_session_options(sd_ida)

    if args.out:
        if os.path.isdir(args.out):
            for b in bundles:
                root_id = b.get("root", "func")
                nodes = b.get("nodes", [])
                root_name = next((n.get("name", root_id) for n in nodes if n.get("id") == root_id), root_id)
                safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", root_name)
                _write_json_file(os.path.join(args.out, f"six_degrees_{safe_name}.json"), b)
        else:
            payload = bundles[0] if len(bundles) == 1 else {"bundles": bundles}
            _write_json_file(args.out, payload)

    if args.packet:
        print("\n---\n".join(prompts))
    elif not args.out:
        payload = bundles[0] if len(bundles) == 1 else {"bundles": bundles}
        print(json.dumps(payload, indent=2))
    else:
        print(f"Wrote {len(bundles)} context bundle(s) -> {os.path.abspath(args.out)}")
    return 0


def _cmd_map(args: argparse.Namespace) -> int:
    import six_degrees_dump as sdd

    if not args.binary:
        raise ValueError("--binary <file> is required for map")

    if getattr(args, "server", None):
        resp = _post_warm_server(
            args.server,
            "/api/map",
            {
                "backend": args.backend,
                "binary": args.binary,
                "overlay": args.overlay,
                "domain_pack": args.domain_pack,
                "max_hops": args.max_hops,
                "top": args.top,
                "unnamed_only": not args.all_funcs,
            },
        )
        res = resp["data"]
        if args.out:
            _write_json_file(args.out, res)
        if args.packet:
            print(resp["packet"]["prompt"])
        elif not args.out:
            print(json.dumps(res, indent=2))
        else:
            print(f"Wrote map bundle -> {os.path.abspath(args.out)}")
        return 0

    if args.backend == "ghidra":
        import six_degrees_core as core
        import six_degrees_ghidra as sd_ghidra

        with sd_ghidra.open_ghidra_headless(
            args.binary,
            ghidra_dir=getattr(args, "ghidra_dir", None),
            project_dir=getattr(args, "project_dir", None),
        ) as (backend, _prog):
            try:
                if args.overlay:
                    core.load_symbol_overlay(args.overlay, image_base=backend.image_base())
                if args.domain_pack:
                    core.load_domain_pack(args.domain_pack)
                res = core.propagate_landmarks(
                    backend,
                    max_hops=args.max_hops,
                    top_per_domain=args.top,
                    unnamed_only=not args.all_funcs,
                )
            finally:
                core.clear_symbol_overlay()
                core.reset_domain_packs()
    else:
        with open_ida_headless(args.binary, ida_dir=args.ida_dir, save_idb=args.save_idb) as (sd_ida, _dir):
            try:
                _prepare_ida_session_options(sd_ida, overlay=args.overlay, domain_pack=args.domain_pack)
                res = sd_ida.propagate_landmarks_from_ida(
                    max_hops=args.max_hops,
                    top_per_domain=args.top,
                    unnamed_only=not args.all_funcs,
                )
            finally:
                _cleanup_ida_session_options(sd_ida)

    if args.out:
        _write_json_file(args.out, res)
    if args.packet:
        pkt = sdd.build_dump_packet(res)
        print(pkt["prompt"])
    elif not args.out:
        print(json.dumps(res, indent=2))
    else:
        print(f"Wrote map bundle -> {os.path.abspath(args.out)}")
    return 0


def _cmd_packet(args: argparse.Namespace) -> int:
    import six_degrees_core as core
    import six_degrees_dump as sdd

    if not os.path.isfile(args.input):
        raise FileNotFoundError(f"Input file not found: {args.input}")

    with open(args.input, "r", encoding="utf-8", errors="ignore") as fh:
        data = json.load(fh)

    schema = str(data.get("schema", "")) if isinstance(data, dict) else ""
    if schema == "six-degrees-ida/v1":
        pack = core.build_ai_prompt_pack(data)
        text = pack["prompt"]
        if len(text) > args.max_chars:
            cutoff = max(60, args.max_chars - 18)
            text = text[:cutoff].rstrip() + "\n... [truncated]"
        print(text)
        return 0

    if schema.startswith("six-degrees-"):
        pkt = sdd.build_dump_packet(data, max_chars=args.max_chars)
        print(pkt["prompt"])
        return 0

    # Raw dump JSON (il2cpp.json / script.json / generic map)
    idx = sdd.load_dump(args.input)
    lines = [
        f"Mode: dump_summary | Source: {idx.source} | Format: {idx.format}",
        f"Indexed: {len(idx.types)} types, {len(idx.methods)} methods, {len(idx.strings)} strings",
        "",
        f'Next (Hunt): python sixdeg.py hunt --backend dump --dump "{idx.source}" --keywords "<kw1,kw2>" --packet',
        f'Next (Context): python sixdeg.py context --backend dump --dump "{idx.source}" --target "<Class.Method|0xVA>" --packet',
    ]
    print("\n".join(lines))
    return 0


def _cmd_web(args: argparse.Namespace) -> int:
    import six_degrees_web as sd_web

    return sd_web.serve(
        workspace_dir=args.workspace,
        host=args.host,
        port=args.port,
        open_browser=args.open,
    )


def _prompt_nonempty(label: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    while True:
        val = input(f"{label}{suffix}: ").strip()
        if val:
            return val
        if default:
            return default


def _cmd_menu(_args: argparse.Namespace) -> int:
    print("\n=== SixDegrees Interactive Menu ===")
    print("  1) Dump Hunt        (fast keyword search over il2cpp.cs/dump.cs/json)")
    print("  2) Dump Context     (structural neighborhood for a class/method/VA)")
    print("  3) IDA Context      (headless idalib k-hop call graph)")
    print("  4) IDA Map          (headless idalib whole-binary subsystem map)")
    print("  5) Packet           (convert saved JSON bundle to AI prompt packet)")
    print("  6) Backends Status  (check dump / ida / ghidra availability)")
    print("  7) Guide            (print AGENT_GUIDE.md)")
    print("  0) Exit")

    choice = input("\nSelect option [0-7]: ").strip()
    if choice == "0" or not choice:
        return 0
    if choice == "1":
        dump_file = _prompt_nonempty("Dump file path")
        kws = _prompt_nonempty("Keywords (comma-separated)")
        return main(["hunt", "--backend", "dump", "--dump", dump_file, "--keywords", kws, "--packet"])
    if choice == "2":
        dump_file = _prompt_nonempty("Dump file path")
        target = _prompt_nonempty("Target (Class.Method, ClassName, or 0xVA)")
        return main(["context", "--backend", "dump", "--dump", dump_file, "--target", target, "--packet"])
    if choice == "3":
        binary = _prompt_nonempty("Binary / .i64 path")
        root = _prompt_nonempty("Root VA (e.g. 0x180100200)")
        overlay = input("Overlay file path (optional, Enter to skip): ").strip()
        argv = ["context", "--backend", "ida", "--binary", binary, "--root", root, "--packet"]
        if overlay:
            argv.extend(["--overlay", overlay])
        return main(argv)
    if choice == "4":
        binary = _prompt_nonempty("Binary / .i64 path")
        overlay = input("Overlay file path (optional, Enter to skip): ").strip()
        argv = ["map", "--backend", "ida", "--binary", binary, "--packet"]
        if overlay:
            argv.extend(["--overlay", overlay])
        return main(argv)
    if choice == "5":
        inp = _prompt_nonempty("Saved bundle / dump JSON path")
        return main(["packet", "--input", inp])
    if choice == "6":
        return main(["backends"])
    if choice == "7":
        return main(["guide"])

    print(f"Unknown choice: {choice}", file=sys.stderr)
    return 1


# ---------------------------------------------------------------------------
# Argument Parser
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sixdeg.py",
        description="Unified SixDegrees CLI for dump triage and headless IDA Pro analysis.",
    )
    sub = parser.add_subparsers(dest="command")

    # 1. guide
    p_guide = sub.add_parser("guide", help="Print AGENT_GUIDE.md for AI agents and engineers.")
    p_guide.set_defaults(func=_cmd_guide)

    # 2. backends
    p_back = sub.add_parser("backends", help="Check availability of dump, IDA (idalib), and Ghidra backends.")
    p_back.add_argument("--ida-dir", default=None, help="Explicit IDA Pro installation directory.")
    p_back.add_argument("--ghidra-dir", default=None, help="Explicit Ghidra installation directory.")
    p_back.add_argument("--json", action="store_true", help="Emit backend status as JSON.")
    p_back.set_defaults(func=_cmd_backends)

    # 3. hunt
    p_hunt = sub.add_parser("hunt", help="Search dumps or binaries for keywords and rank converging targets.")
    p_hunt.add_argument("--backend", required=True, choices=["dump", "ida", "ghidra"], help="Analysis backend.")
    p_hunt.add_argument("--dump", default=None, help="Dump file (.cs/.json) for --backend dump.")
    p_hunt.add_argument("--binary", default=None, help="Target binary or .i64/.idb for --backend ida|ghidra.")
    p_hunt.add_argument("--keywords", required=True, help="Comma/space-separated keywords.")
    p_hunt.add_argument("--overlay", default=None, help="External symbol overlay (.cs/.json) for IDA/Ghidra.")
    p_hunt.add_argument("--domain-pack", default=None, help="Custom domain pack JSON path.")
    p_hunt.add_argument("--top", type=int, default=15, help="Maximum matches/functions to return.")
    p_hunt.add_argument("--group", default=None, help="Filter matches by namespace/group substring.")
    p_hunt.add_argument("--out", default=None, help="Write full JSON output to FILE.")
    p_hunt.add_argument("--packet", action="store_true", help="Print compact AI prompt packet to stdout.")
    p_hunt.add_argument("--save-idb", action="store_true", help="Save IDA database changes on close.")
    p_hunt.add_argument("--ida-dir", default=None, help="Explicit IDA Pro installation directory.")
    p_hunt.add_argument("--ghidra-dir", default=None, help="Explicit Ghidra installation directory.")
    p_hunt.add_argument("--project-dir", default=None, help="Ghidra project directory for caching.")
    p_hunt.add_argument("--watch-hits", default=None, help="Optional canary/memory-watch JSON for 0-hop watch_hit anchors.")
    p_hunt.add_argument("--server", default=None, help="Warm sixdeg web URL (e.g. http://127.0.0.1:8765) to avoid cold DB boot.")
    p_hunt.set_defaults(func=_cmd_hunt)

    # 4. context
    p_ctx = sub.add_parser("context", help="Extract structural dump context or headless IDA/Ghidra k-hop context.")
    p_ctx.add_argument("--backend", required=True, choices=["dump", "ida", "ghidra"], help="Analysis backend.")
    p_ctx.add_argument("--dump", default=None, help="Dump file (.cs/.json) for --backend dump.")
    p_ctx.add_argument("--binary", default=None, help="Target binary or .i64/.idb for --backend ida|ghidra.")
    p_ctx.add_argument("--target", default=None, help="Class.Method, ClassName, or VA for dump triage.")
    p_ctx.add_argument("--root", action="append", default=[], help="Target function VA/name (repeatable for batching).")
    p_ctx.add_argument("--overlay", default=None, help="External symbol overlay (.cs/.json) for IDA/Ghidra.")
    p_ctx.add_argument("--domain-pack", default=None, help="Custom domain pack JSON path.")
    p_ctx.add_argument("--abi", default=None, help="ABI vtable profile name (e.g. msvc_cpp, il2cpp_v39).")
    p_ctx.add_argument("--max-hops", type=int, default=2, help="Maximum BFS hops (default: 2).")
    p_ctx.add_argument("--max-nodes", type=int, default=35, help="Maximum nodes in k-hop bundle (default: 35).")
    p_ctx.add_argument("--out", default=None, help="Write full JSON output to FILE or directory.")
    p_ctx.add_argument("--packet", action="store_true", help="Print compact AI prompt packet(s) to stdout.")
    p_ctx.add_argument("--save-idb", action="store_true", help="Save IDA database changes on close.")
    p_ctx.add_argument("--ida-dir", default=None, help="Explicit IDA Pro installation directory.")
    p_ctx.add_argument("--ghidra-dir", default=None, help="Explicit Ghidra installation directory.")
    p_ctx.add_argument("--project-dir", default=None, help="Ghidra project directory for caching.")
    p_ctx.add_argument("--runtime-trace", default=None, help="Optional six-degrees-runtime/v1 trace JSON overlay.")
    p_ctx.add_argument("--coverage-baseline", default=None, help="Baseline coverage JSON for differential action_heat.")
    p_ctx.add_argument("--coverage-action", default=None, help="Action coverage JSON for differential action_heat.")
    p_ctx.add_argument("--data-bridge", type=int, default=0, help="Enable low-fan-in shared-global data_bridge edges (max xrefs, e.g. 12).")
    p_ctx.add_argument("--follow-callbacks", action="store_true", help="Follow non-call callback_ref function-pointer registrations.")
    p_ctx.add_argument("--follow-vtable", action="store_true", help="Follow ABI-aware vtable slot targets (capped by --max-vtable-targets).")
    p_ctx.add_argument("--max-vtable-targets", type=int, default=4, help="Maximum vtable targets per slot (default: 4).")
    p_ctx.add_argument("--server", default=None, help="Warm sixdeg web URL (e.g. http://127.0.0.1:8765) to avoid cold DB boot.")
    p_ctx.set_defaults(func=_cmd_context)

    # 5. map
    p_map = sub.add_parser("map", help="Run Reverse Six Degrees whole-binary subsystem mapping (IDA/Ghidra).")
    p_map.add_argument("--backend", default="ida", choices=["ida", "ghidra"], help="Analysis backend (default: ida).")
    p_map.add_argument("--binary", required=True, help="Target binary or .i64/.idb.")
    p_map.add_argument("--overlay", default=None, help="External symbol overlay (.cs/.json).")
    p_map.add_argument("--domain-pack", default=None, help="Custom domain pack JSON path.")
    p_map.add_argument("--max-hops", type=int, default=2, help="Maximum propagation hops (default: 2).")
    p_map.add_argument("--top", type=int, default=15, help="Top candidates per domain (default: 15).")
    p_map.add_argument("--all-funcs", action="store_true", help="Include named functions (not only unnamed).")
    p_map.add_argument("--out", default=None, help="Write full map JSON to FILE.")
    p_map.add_argument("--packet", action="store_true", help="Print compact AI prompt packet to stdout.")
    p_map.add_argument("--save-idb", action="store_true", help="Save IDA database changes on close.")
    p_map.add_argument("--ida-dir", default=None, help="Explicit IDA Pro installation directory.")
    p_map.add_argument("--ghidra-dir", default=None, help="Explicit Ghidra installation directory.")
    p_map.add_argument("--project-dir", default=None, help="Ghidra project directory for caching.")
    p_map.add_argument("--server", default=None, help="Warm sixdeg web URL (e.g. http://127.0.0.1:8765) to avoid cold DB boot.")
    p_map.set_defaults(func=_cmd_map)

    # 6. packet
    p_pkt = sub.add_parser("packet", help="Convert any saved SixDegrees or dump JSON into a compact AI packet.")
    p_pkt.add_argument("--input", required=True, help="Path to saved six_degrees_*.json or dump JSON.")
    p_pkt.add_argument("--max-chars", type=int, default=2400, help="Maximum packet characters (default: 2400).")
    p_pkt.set_defaults(func=_cmd_packet)

    # 7. menu
    p_menu = sub.add_parser("menu", help="Launch interactive guided terminal menu.")
    p_menu.set_defaults(func=_cmd_menu)

    # 8. web
    p_web = sub.add_parser("web", help="Launch the zero-dependency Local Web Workbench (visualizer/index.html).")
    p_web.add_argument("--workspace", default=".", help="Workspace root directory (default: .)")
    p_web.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p_web.add_argument("--port", type=int, default=8765, help="Bind port (default: 8765)")
    p_web.add_argument("--open", action="store_true", help="Automatically open browser tab")
    p_web.set_defaults(func=_cmd_web)

    return parser


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    arg_list = sys.argv[1:] if argv is None else argv
    if not arg_list:
        parser.print_help()
        print("\nTip: Run 'python sixdeg.py menu' for an interactive menu, or 'python sixdeg.py guide' for the agent guide.")
        return 0

    args = parser.parse_args(arg_list)
    if not hasattr(args, "func"):
        parser.print_help()
        return 1
    try:
        return int(args.func(args))
    except Exception as exc:
        print(f"[sixdeg] Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

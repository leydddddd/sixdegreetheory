"""
Tests for Stage 5 UI (`visualizer/index.html`), RhinesseLoader Live Metadata
Exporter (`tools/export_rhinesse_overlay.py`), and Reference Read-Only Frida
Tracer (`tools/frida/trace_runtime.js`).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import six_degrees_core as core
import six_degrees_dump as sdd
from tools import export_rhinesse_overlay as rh_exp


_MOCK_ASSEMBLIES = [
    {"name": "Assembly-CSharp.dll", "class_count": 3},
    {"name": "mscorlib.dll", "class_count": 1},
    {"name": "System.Core.dll", "class_count": 1},
    {"name": "UnityEngine.CoreModule.dll", "class_count": 1},
    {"name": "Mono.Security.dll", "class_count": 1},
]

_MOCK_CLASSES = {
    "Assembly-CSharp.dll": [
        {"assembly": "Assembly-CSharp.dll", "namespace": "Game.Battle", "name": "BattleUnit", "handle": "0x1001"},
        {"assembly": "Assembly-CSharp.dll", "namespace": "", "name": "GlobalBootstrap", "handle": "0x1002"},
    ],
    "mscorlib.dll": [
        {"assembly": "mscorlib.dll", "namespace": "System", "name": "Object", "handle": "0x2001"},
    ],
    "System.Core.dll": [
        {"assembly": "System.Core.dll", "namespace": "System.Linq", "name": "Enumerable", "handle": "0x2002"},
    ],
    "UnityEngine.CoreModule.dll": [
        {"assembly": "UnityEngine.CoreModule.dll", "namespace": "UnityEngine", "name": "MonoBehaviour", "handle": "0x2003"},
    ],
    "Mono.Security.dll": [
        {"assembly": "Mono.Security.dll", "namespace": "Mono.Security", "name": "ASN1", "handle": "0x2004"},
    ],
}

_MOCK_CLASS_DETAILS = {
    ("Assembly-CSharp.dll", "Game.Battle", "BattleUnit"): {
        "assembly": "Assembly-CSharp.dll",
        "namespace": "Game.Battle",
        "name": "BattleUnit",
        "parent": "MonoBehaviour",
        "fields": [{"name": "hp", "type": "System.Int32", "offset": "0x10", "static": False, "const": False}],
        "methods": [
            {
                "name": "TakeDamage",
                "param_count": 1,
                "params": [{"type": "System.Int32", "name": "amount"}],
                "return_type": "System.Void",
                "has_native_ptr": True,
                "rva": "0x12340",
            },
            {
                "name": "Heal",
                "param_count": 1,
                "params": [{"type": "System.Int32", "name": "amount"}],
                "return_type": "System.Void",
                "has_native_ptr": True,
                "va": "0x180050100",
            },
            {
                "name": "UnresolvedAbstract",
                "param_count": 0,
                "params": [],
                "return_type": "System.Void",
                "has_native_ptr": False,
            },
            {
                "name": "ZeroRvaStub",
                "param_count": 0,
                "params": [],
                "return_type": "System.Void",
                "has_native_ptr": True,
                "rva": "0x0",
            },
        ],
    },
    ("Assembly-CSharp.dll", "", "GlobalBootstrap"): {
        "assembly": "Assembly-CSharp.dll",
        "namespace": "",
        "name": "GlobalBootstrap",
        "parent": "Object",
        "fields": [],
        "methods": [
            {
                "name": "Initialize",
                "param_count": 0,
                "params": [],
                "return_type": "System.Boolean",
                "has_native_ptr": True,
                "native_ptr": "0x180060200",
            },
        ],
    },
    ("mscorlib.dll", "System", "Object"): {
        "assembly": "mscorlib.dll",
        "namespace": "System",
        "name": "Object",
        "parent": "",
        "fields": [],
        "methods": [
            {
                "name": "ToString",
                "param_count": 0,
                "params": [],
                "return_type": "System.String",
                "has_native_ptr": True,
                "rva": "0x90010",
            },
        ],
    },
}


class _MockRhinesseServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(self, server_address, expected_token: str | None = None):
        self.expected_token = expected_token
        self.requests_seen: list[str] = []
        super().__init__(server_address, _MockRhinesseHandler)


class _MockRhinesseHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _send_json(self, code: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        expected = self.server.expected_token
        if expected and self.headers.get("X-Rhinesse-Token") != expected:
            self._send_json(401, {"error": "unauthorized"})
            return

        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        self.server.requests_seen.append(parsed.path)

        if parsed.path == "/core/health":
            self._send_json(200, {
                "status": "ok",
                "pid": 4242,
                "port": self.server.server_port,
                "backend": "il2cpp",
                "game_assembly_base": "0x180000000",
            })
            return

        if parsed.path == "/core/assemblies":
            self._send_json(200, {"assemblies": _MOCK_ASSEMBLIES})
            return

        if parsed.path == "/core/classes":
            asm = (qs.get("assembly") or [""])[0]
            flt = (qs.get("filter") or [""])[0].lower()
            limit = int((qs.get("limit") or ["2000"])[0])
            items = list(_MOCK_CLASSES.get(asm, []))
            if flt:
                items = [c for c in items if flt in f"{c['namespace']}.{c['name']}".lower()]
            self._send_json(200, {"classes": items[:limit]})
            return

        if parsed.path == "/core/class":
            asm = (qs.get("assembly") or [""])[0]
            ns = (qs.get("namespace") or [""])[0]
            name = (qs.get("name") or [""])[0]
            detail = _MOCK_CLASS_DETAILS.get((asm, ns, name))
            if not detail:
                self._send_json(404, {"error": "class not found"})
                return
            self._send_json(200, detail)
            return

        self._send_json(404, {"error": "not found"})


class TestRhinesseOverlayExporter(unittest.TestCase):
    def setUp(self) -> None:
        core.clear_symbol_overlay()
        self._tmp = tempfile.TemporaryDirectory()
        self.server = _MockRhinesseServer(("127.0.0.1", 0), expected_token="dev-secret")
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self) -> None:
        core.clear_symbol_overlay()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self._tmp.cleanup()

    def test_auth_token_required_when_configured(self) -> None:
        bad_client = rh_exp.RhinesseHttpClient(self.base_url, token="wrong")
        with self.assertRaises(RuntimeError) as ctx:
            bad_client.health()
        self.assertIn("401", str(ctx.exception))

    def test_export_overlay_default_and_loads_into_core_and_dump(self) -> None:
        out_path = os.path.join(self._tmp.name, "rhinesse_overlay.json")
        tpl_path = os.path.join(self._tmp.name, "runtime_template.json")
        rc = rh_exp.main([
            "--url", self.base_url,
            "--token", "dev-secret",
            "--out", out_path,
            "--emit-runtime-template", tpl_path,
        ])
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.isfile(out_path))
        self.assertTrue(os.path.isfile(tpl_path))

        with open(out_path, "r", encoding="utf-8") as fh:
            records = json.load(fh)
        self.assertIsInstance(records, list)
        by_name = {r["name"]: r for r in records}
        self.assertEqual(by_name["BattleUnit.TakeDamage"]["address"], "0x12340")
        self.assertEqual(by_name["BattleUnit.Heal"]["address"], "0x50100")
        self.assertEqual(by_name["GlobalBootstrap.Initialize"]["address"], "0x60200")
        # Framework assemblies skipped by default
        self.assertNotIn("Object.ToString", by_name)

        # Loads cleanly into six_degrees_core.load_symbol_overlay
        ov_info = core.load_symbol_overlay(out_path, image_base=0x180000000)
        self.assertEqual(ov_info["symbols_loaded"], 3)
        self.assertEqual(core._overlay_name(0x180012340), "BattleUnit.TakeDamage")
        self.assertEqual(core._overlay_name(0x180050100), "BattleUnit.Heal")
        self.assertEqual(core._overlay_name(0x180060200), "GlobalBootstrap.Initialize")

        # Loads cleanly into six_degrees_dump.load_dump
        dump_idx = sdd.load_dump(out_path, image_base=0x180000000)
        self.assertIn(0x180012340, dump_idx.methods_by_va)
        self.assertIn(0x180050100, dump_idx.methods_by_va)
        self.assertIn(0x180060200, dump_idx.methods_by_va)
        hunt_res = sdd.hunt(dump_idx, "TakeDamage")
        self.assertGreaterEqual(hunt_res["summary"]["total_matches"], 1)
        self.assertEqual(hunt_res["matches"][0]["va"], "0x180012340")

        # Runtime template is valid six-degrees-runtime/v1
        with open(tpl_path, "r", encoding="utf-8") as fh:
            tpl = json.load(fh)
        self.assertEqual(tpl["schema"], "six-degrees-runtime/v1")
        self.assertEqual(tpl["module"], "GameAssembly.dll")
        self.assertEqual(tpl["image_base"], "0x180000000")
        self.assertEqual(tpl["runtime_edges"], [])
        self.assertEqual(tpl["runtime_apis"], [])
        self.assertEqual(tpl["runtime_strings"], [])

    def test_export_il2cpp_json_counts_missing_rvas_and_filter_and_include_framework(self) -> None:
        out_path = os.path.join(self._tmp.name, "rhinesse_il2cpp.json")
        client = rh_exp.RhinesseHttpClient(self.base_url, token="dev-secret")

        # Filtered export on Assembly-CSharp (Battle only)
        stats_filtered = rh_exp.export_overlay(
            client,
            out_path,
            fmt="il2cpp_json",
            filter_substr="Battle",
            skip_framework=True,
        )
        self.assertEqual(stats_filtered["assemblies_scanned"], 1)
        self.assertEqual(stats_filtered["assemblies_skipped"], 4)
        self.assertEqual(stats_filtered["classes_scanned"], 1)
        self.assertEqual(stats_filtered["methods_exported"], 2)
        self.assertEqual(stats_filtered["methods_without_rva"], 2)

        # Loads into BOTH load_symbol_overlay AND load_dump
        ov_info = core.load_symbol_overlay(out_path, image_base=0x180000000)
        self.assertEqual(ov_info["format"], "il2cpp_inspector")
        self.assertEqual(ov_info["symbols_loaded"], 2)
        self.assertEqual(core._overlay_name(0x180012340), "BattleUnit.TakeDamage")
        self.assertEqual(core._overlay_name(0x180050100), "BattleUnit.Heal")

        dump_idx = sdd.load_dump(out_path, image_base=0x180000000)
        self.assertEqual(dump_idx.format, "il2cpp_inspector")
        self.assertIn(0x180012340, dump_idx.methods_by_va)
        self.assertIn("BattleUnit", dump_idx.types)
        ctx_res = sdd.triage_context(dump_idx, "BattleUnit.TakeDamage")
        self.assertTrue(ctx_res["found"])
        self.assertEqual(ctx_res["target"]["va"], "0x180012340")

        # Include-framework option pulls mscorlib.dll too
        out_all = os.path.join(self._tmp.name, "rhinesse_all.json")
        stats_all = rh_exp.export_overlay(
            client,
            out_all,
            fmt="overlay",
            assemblies=["Assembly-CSharp.dll", "mscorlib.dll"],
            skip_framework=False,
        )
        self.assertEqual(stats_all["assemblies_skipped"], 0)
        self.assertEqual(stats_all["methods_exported"], 4)


class TestStage5VisualizerAndFrida(unittest.TestCase):
    def test_visualizer_stage5_rendering_inspector_and_zero_cdn(self) -> None:
        html_path = os.path.join(REPO_ROOT, "visualizer", "index.html")
        with open(html_path, "r", encoding="utf-8") as fh:
            html = fh.read()

        # Zero external CDN or http(s) references (dual-mode standalone safety)
        self.assertNotIn("http://", html)
        self.assertNotIn("https://", html)

        # Stage 5 edge types
        for etype in ("runtime_call", "data_bridge", "vtable", "callback_ref", "tail_call", "slot_call"):
            self.assertIn(etype, html)

        # Node visual overlays: action_heat radial halo + indirect_cliffs warning badge
        self.assertIn("action_heat", html)
        self.assertIn("rgba(251, 146, 60", html)
        self.assertIn("indirect_cliffs", html)
        self.assertIn("!${cliffs}", html)

        # Inspector + Packet synthesis upgrades
        self.assertIn("runtime_edge_count", html)
        self.assertIn("runtime_apis", html)
        self.assertIn("runtime_strings", html)
        self.assertIn('rt:"', html)
        self.assertIn("resolved_from_thunk", html)
        self.assertIn("via thunk", html)

        # Hybrid demo alongside original Demo
        self.assertIn("DEMO_BUNDLE", html)
        self.assertIn("btnLoadDemo", html)
        self.assertIn("HYBRID_DEMO_BUNDLE", html)
        self.assertIn("btnLoadHybridDemo", html)

        # Sidebar Stage 5 controls
        self.assertIn("disasmRuntimeTraceInput", html)
        self.assertIn("disasmDataBridgeInput", html)
        self.assertIn("disasmFollowCallbacksCheck", html)
        self.assertIn("disasmFollowVtableCheck", html)
        self.assertIn("runtime_trace", html)
        self.assertIn("data_bridge_max_xrefs", html)
        self.assertIn("follow_callbacks", html)
        self.assertIn("follow_vtable_targets", html)

    def test_frida_trace_runtime_script_structure(self) -> None:
        frida_path = os.path.join(REPO_ROOT, "tools", "frida", "trace_runtime.js")
        self.assertTrue(os.path.isfile(frida_path))
        with open(frida_path, "r", encoding="utf-8") as fh:
            js = fh.read()

        for marker in (
            "six-degrees-runtime/v1",
            "dumpTrace",
            "exportCoverage",
            "resetTrace",
            "runtime_edges",
            "runtime_apis",
            "runtime_strings",
            "Stalker.follow",
            "Interceptor.attach",
            "rpc.exports",
        ):
            self.assertIn(marker, js)

    def test_export_rhinesse_cli_help(self) -> None:
        proc = subprocess.run(
            [sys.executable, os.path.join(REPO_ROOT, "tools", "export_rhinesse_overlay.py"), "--help"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("--emit-runtime-template", proc.stdout)
        self.assertIn("--skip-framework", proc.stdout)


if __name__ == "__main__":
    unittest.main()

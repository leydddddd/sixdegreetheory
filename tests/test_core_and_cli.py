"""
TDD test suite for Step 4.2 (Core Split, BinaryBackend, Bundler) and
Step 4.3 (Unified sixdeg.py CLI & headless IDA helpers).
"""

from __future__ import annotations

import ast
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

try:
    from tests.fakes import FakeBackend
except ImportError:
    from fakes import FakeBackend


SAMPLE_CS = """\
// Namespace: Limbus.Core
public class PlayerStats // TypeDefIndex: 50
{
    public int health; // 0x10
    public void ApplyDamage(int amount) {} // 0x0000000180050100-0x0000000180050160
}

// Namespace: Limbus.Core
public class GlobalGameManager : MonoBehaviour // TypeDefIndex: 100
{
    public int maxPlayers; // 0x18
    public void InitEarly() {} // 0x0000000180100010-0x0000000180100050
    public void Awake() {} // 0x0000000180100200-0x0000000180100280
    public void OnSpeedHackDetected() {} // 0x0000000180100300-0x0000000180100340
}
"""


def _write_temp(content: str, suffix: str) -> str:
    fh = tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False, encoding="utf-8")
    try:
        fh.write(content)
        return fh.name
    finally:
        fh.close()


class TestCoreSplitAndHelpers(unittest.TestCase):
    def test_core_has_zero_disassembler_imports(self) -> None:
        import six_degrees_core as core

        core_path = os.path.abspath(core.__file__)
        with open(core_path, "r", encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=core_path)

        forbidden_prefixes = ("ida_", "idc", "idautils", "idapro", "ghidra", "pyghidra")
        imported: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.append(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.append(node.module)

        for mod in imported:
            self.assertFalse(
                mod.startswith(forbidden_prefixes),
                f"six_degrees_core.py must not import {mod}",
            )

    def test_is_unnamed_symbol_covers_ida_and_ghidra_prefixes(self) -> None:
        import six_degrees_core as core

        ida_unnamed = [
            "sub_140001000", "loc_140001020", "unk_140008000", "nullsub_4",
            "j_sub_140001000", "qword_180001234", "dword_180001234",
            "byte_180001234", "word_180001234", "off_180001234",
            "xmmword_180001234", "stru_180001234", "jpt_140001100",
        ]
        ghidra_unnamed = [
            "FUN_140001000", "thunk_FUN_140001000", "LAB_140001020",
            "DAT_180001234", "PTR_180001234",
        ]
        for sym in ida_unnamed + ghidra_unnamed:
            self.assertTrue(core.is_unnamed_symbol(sym), f"Expected unnamed: {sym}")

        for named in ("main", "BattleUnit.TakeDamage", "Player_Update", "g_player_state", ""):
            self.assertFalse(core.is_unnamed_symbol(named), f"Expected named/false: {named}")

    def test_set_native_demangler_precedence_and_fallback(self) -> None:
        import six_degrees_core as core

        try:
            core.set_native_demangler(lambda s: "Custom::Demangled" if s == "?Foo@Bar@@QAEXXZ" else None)
            self.assertEqual(core.demangle_symbol_label("?Foo@Bar@@QAEXXZ"), "Custom::Demangled")
            # Falls back to pure Python when native returns None
            self.assertEqual(core.demangle_symbol_label("_ZN10BattleUnit11ApplyDamageEf"), "BattleUnit::ApplyDamage")

            # Falls back gracefully if native demangler raises
            def _boom(_s: str):
                raise RuntimeError("boom")

            core.set_native_demangler(_boom)
            self.assertEqual(core.demangle_symbol_label("?ApplyDamage@BattleUnit@@QEAAXM@Z"), "BattleUnit::ApplyDamage")
        finally:
            core.set_native_demangler(None)


class TestFakeBackendAndCoreEntrypoints(unittest.TestCase):
    def _build_sample_backend(self) -> FakeBackend:
        graph = {
            0x1000: {
                "name": "WSASend",
                "is_import": True,
                "is_thunk": True,
                "module": "ws2_32.dll",
                "callers": [0x2000],
                "callees": [],
            },
            0x1500: {
                "name": "CreateFileW",
                "is_import": True,
                "is_thunk": True,
                "module": "kernel32.dll",
                "callers": [0x3000],
                "callees": [],
            },
            0x2000: {
                "name": "sub_2000",
                "segment": ".text",
                "callers": [0x4000],
                "callees": [0x1000],
                "imports": ["WSASend"],
                "import_xrefs": {"WSASend": 2},
                "strings": ["Connecting to game socket"],
                "offsets": ["0x20", "0x28"],
                "globals": ["g_NetClient (0x9000)"],
                "global_xrefs": {"g_NetClient (0x9000)": 2},
                "pseudocode": "void sub_2000() { WSASend(); }",
            },
            0x3000: {
                "name": "FUN_3000",
                "segment": ".text",
                "callers": [],
                "callees": [0x1500],
                "imports": ["CreateFileW"],
                "import_xrefs": {"CreateFileW": 2},
                "strings": ["save_profile.dat"],
                "offsets": ["0x30"],
            },
            0x4000: {
                "name": "sub_4000",
                "segment": ".text",
                "callers": [],
                "callees": [0x2000],
                "globals": ["g_NetClient (0x9000)"],
                "global_xrefs": {"g_NetClient (0x9000)": 2},
            },
            0x5000: {
                "name": "Player_ExportedDamage",
                "is_export": True,
                "segment": ".text",
                "callers": [0x6000],
                "callees": [],
            },
            0x6000: {
                "name": "sub_6000",
                "segment": ".text",
                "callers": [],
                "callees": [0x5000],
            },
        }
        return FakeBackend(
            graph=graph,
            binary_name="game_client.dll",
            strings=[(0x7000, "SpeedHack detected on packet"), (0x7010, "ok")],
            xref_counts={0x1000: 2, 0x1500: 2, 0x5000: 1, 0x7000: 1},
            string_callers={0x7000: [0x2000]},
        )

    def test_extract_khop_and_schema_validation(self) -> None:
        import six_degrees_core as core

        backend = self._build_sample_backend()
        bundle = core.extract_khop(backend, 0x2000, max_hops=2)
        self.assertEqual(bundle["schema"], "six-degrees-ida/v1")
        self.assertEqual(bundle["binary"], "game_client.dll")
        self.assertEqual(core.validate_bundle_schema(bundle), [])
        self.assertEqual(bundle["summary"]["top_roles"][0]["domain"], "Networking / Protocol")

        with self.assertRaises(ValueError):
            core.extract_khop(backend, 0xDEAD)

    def test_collect_landmark_seeds_and_propagate_landmarks(self) -> None:
        import six_degrees_core as core

        backend = self._build_sample_backend()
        seeds = core.collect_landmark_seeds(backend, include_exports=True)
        self.assertIn("Networking / Protocol", seeds["seeds_by_domain"])
        self.assertIn("File / Storage I/O", seeds["seeds_by_domain"])
        self.assertIn("Gameplay / Entity State", seeds["seeds_by_domain"])

        no_exp = core.collect_landmark_seeds(backend, include_exports=False)
        self.assertNotIn("Gameplay / Entity State", no_exp["seeds_by_domain"])

        map_res = core.propagate_landmarks(backend, max_hops=2, unnamed_only=True)
        self.assertEqual(map_res["schema"], "six-degrees-ida-map/v1")
        self.assertEqual(core.validate_bundle_schema(map_res), [])
        net_ids = [item["id"] for item in map_res["top_by_domain"].get("Networking / Protocol", [])]
        self.assertIn("0x2000", net_ids)
        self.assertIn("0x4000", net_ids)
        file_ids = [item["id"] for item in map_res["top_by_domain"].get("File / Storage I/O", [])]
        self.assertIn("0x3000", file_ids)

    def test_hunt_keyword_neighborhood_over_fake_backend(self) -> None:
        import six_degrees_core as core

        backend = self._build_sample_backend()
        hunt_res = core.hunt_keyword_neighborhood(backend, keywords="speedhack", max_hops=2)
        self.assertEqual(hunt_res["schema"], "six-degrees-hunt/v1")
        self.assertEqual(core.validate_bundle_schema(hunt_res), [])
        self.assertGreaterEqual(hunt_res["anchors_found"], 1)
        hit_ids = [fn["id"] for fn in hunt_res["top_functions"]]
        self.assertIn("0x2000", hit_ids)

    def test_validate_bundle_schema_rejects_invalid_bundles(self) -> None:
        import six_degrees_core as core

        self.assertEqual(core.validate_bundle_schema(core.build_demo_bundle()), [])
        self.assertTrue(core.validate_bundle_schema({}))
        self.assertTrue(core.validate_bundle_schema({"schema": "six-degrees-ida/v1"}))
        bad_conf = core.build_demo_bundle()
        bad_conf["summary"]["confidence"] = "bogus"
        self.assertTrue(core.validate_bundle_schema(bad_conf))


class TestIdaPluginBundler(unittest.TestCase):
    def test_bundler_produces_standalone_exec_safe_plugin(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "six_degrees_ida_bundled.py")
            proc = subprocess.run(
                [sys.executable, "tools/bundle_ida_plugin.py", "--out", out_path],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(os.path.isfile(out_path))
            with open(out_path, "r", encoding="utf-8") as fh:
                src = fh.read()
            self.assertNotIn("six_degrees_core", src)
            ns: dict = {}
            exec(compile(src, out_path, "exec"), ns)
            bundle = ns["build_demo_bundle"]()
            self.assertEqual(bundle["schema"], "six-degrees-ida/v1")
            self.assertTrue(ns["is_unnamed_symbol"]("FUN_140001000"))
            self.assertIn("IdaBackend", ns)


class TestSixdegCli(unittest.TestCase):
    def test_guide_and_no_args_help(self) -> None:
        import sixdeg

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = sixdeg.main(["guide"])
        self.assertEqual(rc, 0)
        self.assertIn("SixDegrees Agent Operating Guide", buf.getvalue())

        buf_empty = io.StringIO()
        with contextlib.redirect_stdout(buf_empty):
            rc_empty = sixdeg.main([])
        self.assertEqual(rc_empty, 0)
        out = buf_empty.getvalue()
        self.assertIn("menu", out)
        self.assertIn("guide", out)

    def test_backends_json(self) -> None:
        import sixdeg

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = sixdeg.main(["backends", "--json"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertTrue(payload["dump"]["available"])
        self.assertIn("ida", payload)
        self.assertIn("ghidra", payload)

    def test_hunt_and_context_dump_with_packet_and_out(self) -> None:
        import sixdeg

        cs_path = _write_temp(SAMPLE_CS, ".cs")
        out_hunt = cs_path + ".hunt.json"
        out_ctx = cs_path + ".ctx.json"
        try:
            buf_h = io.StringIO()
            with contextlib.redirect_stdout(buf_h):
                rc_h = sixdeg.main([
                    "hunt", "--backend", "dump", "--dump", cs_path,
                    "--keywords", "speedhack", "--packet", "--out", out_hunt,
                ])
            self.assertEqual(rc_h, 0)
            self.assertIn("GlobalGameManager.OnSpeedHackDetected", buf_h.getvalue())
            self.assertTrue(os.path.isfile(out_hunt))
            with open(out_hunt, "r", encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["schema"], "six-degrees-dump-hunt/v1")

            buf_c = io.StringIO()
            with contextlib.redirect_stdout(buf_c):
                rc_c = sixdeg.main([
                    "context", "--backend", "dump", "--dump", cs_path,
                    "--target", "GlobalGameManager.Awake", "--packet", "--out", out_ctx,
                ])
            self.assertEqual(rc_c, 0)
            self.assertIn("call_graph_available=False", buf_c.getvalue())
            self.assertIn("0x180100200", buf_c.getvalue())
            self.assertTrue(os.path.isfile(out_ctx))
            with open(out_ctx, "r", encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["schema"], "six-degrees-dump-context/v1")

            # Also accepts --root alias on dump context
            buf_r = io.StringIO()
            with contextlib.redirect_stdout(buf_r):
                rc_r = sixdeg.main([
                    "context", "--backend", "dump", "--dump", cs_path,
                    "--root", "0x180100200", "--packet",
                ])
            self.assertEqual(rc_r, 0)
            self.assertIn("GlobalGameManager.Awake", buf_r.getvalue())
        finally:
            for p in (cs_path, out_hunt, out_ctx):
                if os.path.exists(p):
                    os.unlink(p)

    def test_packet_subcommand_converts_saved_bundle(self) -> None:
        import six_degrees_core as core
        import sixdeg

        bundle = core.build_demo_bundle()
        path = _write_temp(json.dumps(bundle), ".json")
        try:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = sixdeg.main(["packet", "--input", path])
            self.assertEqual(rc, 0)
            out = buf.getvalue()
            self.assertIn("mini_sim.exe", out)
            self.assertIn("0x140001420", out)
        finally:
            os.unlink(path)

    def test_context_ida_batches_multiple_roots_in_one_session(self) -> None:
        import six_degrees_core as core
        import sixdeg

        seen_roots: list[int] = []

        class _FakeIdaModule:
            @staticmethod
            def extract_khop_from_ida(ea: int, max_hops: int = 2, max_nodes: int = 35):
                seen_roots.append(ea)
                b = core.build_demo_bundle()
                b["root"] = f"0x{ea:X}"
                return b

            @staticmethod
            def build_ai_prompt_pack(bundle: dict):
                return core.build_ai_prompt_pack(bundle)

            @staticmethod
            def set_active_abi_profile(_abi: str):
                pass

            @staticmethod
            def reset_abi_profiles():
                pass

            @staticmethod
            def reset_domain_packs():
                pass

            @staticmethod
            def clear_symbol_overlay():
                pass

        @contextlib.contextmanager
        def _fake_open(binary_path: str, ida_dir=None, run_auto_analysis=None, save_idb: bool = False):
            yield _FakeIdaModule(), ida_dir

        with mock.patch.object(sixdeg, "open_ida_headless", side_effect=_fake_open) as m_open:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = sixdeg.main([
                    "context", "--backend", "ida", "--binary", "fake.i64",
                    "--root", "0x180100200", "--root", "0x180100300", "--packet",
                ])
            self.assertEqual(rc, 0)
            self.assertEqual(m_open.call_count, 1)
            self.assertEqual(seen_roots, [0x180100200, 0x180100300])
            self.assertIn("0x180100200", buf.getvalue())
            self.assertIn("0x180100300", buf.getvalue())

    def test_detect_ida_dir_checks_explicit_env_and_idalib_presence(self) -> None:
        import sixdeg

        lib_name = (
            "idalib.dll"
            if sys.platform == "win32"
            else ("libidalib.dylib" if sys.platform == "darwin" else "libidalib.so")
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            # Missing idalib file -> returns None
            self.assertIsNone(sixdeg.detect_ida_dir(explicit=tmpdir))

            # With idalib file -> explicit wins
            with open(os.path.join(tmpdir, lib_name), "wb") as fh:
                fh.write(b"")
            self.assertEqual(sixdeg.detect_ida_dir(explicit=tmpdir), os.path.normpath(tmpdir))

            # Via IDADIR env var
            with mock.patch.dict(os.environ, {"IDADIR": tmpdir}, clear=False):
                self.assertEqual(sixdeg.detect_ida_dir(), os.path.normpath(tmpdir))

            # Via ida-config.json when IDADIR is unset
            appdata_dir = os.path.join(tmpdir, "appdata")
            cfg_dir = os.path.join(appdata_dir, "Hex-Rays", "IDA Pro")
            os.makedirs(cfg_dir, exist_ok=True)
            with open(os.path.join(cfg_dir, "ida-config.json"), "w", encoding="utf-8") as fh:
                json.dump({"Paths": {"ida-install-dir": tmpdir}}, fh)
            env_clean = {k: v for k, v in os.environ.items() if k != "IDADIR"}
            env_clean["APPDATA"] = appdata_dir
            with mock.patch.dict(os.environ, env_clean, clear=True):
                with mock.patch.object(sixdeg, "_read_windows_registry_ida_dir", return_value=None):
                    self.assertEqual(sixdeg.detect_ida_dir(), os.path.normpath(tmpdir))

    def test_hunt_and_map_ida_and_web_subcommands(self) -> None:
        import six_degrees_core as core
        import sixdeg

        class _FakeIdaModule:
            @staticmethod
            def hunt_keyword_neighborhood_from_ida(keywords, top_functions=15, group_filter=None):
                return {
                    "schema": "six-degrees-hunt/v1",
                    "binary": "target.dll",
                    "keywords": [str(keywords)],
                    "anchors_found": 1,
                    "anchors": [],
                    "total_functions_reached": 1,
                    "shared_globals": [],
                    "shared_offsets": [],
                    "top_functions": [{"id": "0x180100200", "name": "sub_180100200", "score": 2.5, "anchor_hits": 1}],
                }

            @staticmethod
            def propagate_landmarks_from_ida(max_hops=2, top_per_domain=15, unnamed_only=True):
                return {
                    "schema": "six-degrees-ida-map/v1",
                    "binary": "target.dll",
                    "max_hops": max_hops,
                    "unnamed_only": unnamed_only,
                    "summary": {"seeds_used": 1, "mapped_functions_total": 1, "solved_locally_count": 1, "needs_ai_count": 0, "domain_candidate_counts": {}},
                    "top_by_domain": {"Networking / Protocol": [{"id": "0x180200100", "name": "sub_180200100", "confidence": "high"}]},
                }

        @contextlib.contextmanager
        def _fake_open(binary_path: str, ida_dir=None, run_auto_analysis=None, save_idb: bool = False):
            yield _FakeIdaModule(), ida_dir

        with mock.patch.object(sixdeg, "open_ida_headless", side_effect=_fake_open):
            buf_h = io.StringIO()
            with contextlib.redirect_stdout(buf_h):
                rc_h = sixdeg.main(["hunt", "--backend", "ida", "--binary", "target.i64", "--keywords", "socket", "--packet"])
            self.assertEqual(rc_h, 0)
            self.assertIn("0x180100200", buf_h.getvalue())

            buf_m = io.StringIO()
            with contextlib.redirect_stdout(buf_m):
                rc_m = sixdeg.main(["map", "--backend", "ida", "--binary", "target.i64", "--packet"])
            self.assertEqual(rc_m, 0)
            self.assertIn("0x180200100", buf_m.getvalue())

        import six_degrees_web as sd_web

        with mock.patch.object(sd_web, "serve", return_value=0) as m_serve:
            rc_w = sixdeg.main(["web", "--port", "9012", "--workspace", "."])
        self.assertEqual(rc_w, 0)
        m_serve.assert_called_once_with(workspace_dir=".", host="127.0.0.1", port=9012, open_browser=False)

        # Verify --backend ghidra routes through open_ghidra_headless across context, hunt, and map
        import six_degrees_ghidra as sd_ghidra

        fake_backend = FakeBackend(
            graph={
                0x1000: {"name": "WSASend", "is_import": True, "is_thunk": True, "module": "ws2_32.dll", "callers": [0x2000], "callees": []},
                0x2000: {"name": "FUN_2000", "callers": [], "callees": [0x1000], "imports": ["WSASend"], "import_xrefs": {"WSASend": 2}, "strings": ["socket_connect"], "pseudocode": "void FUN_2000() {}"},
            },
            binary_name="ghidra_target.dll",
            strings=[(0x3000, "socket_connect")],
            xref_counts={0x1000: 2, 0x3000: 1},
            string_callers={0x3000: [0x2000]},
        )
        fake_backend.image_base = lambda: 0  # type: ignore[attr-defined]

        @contextlib.contextmanager
        def _fake_open_ghidra(binary_path: str, ghidra_dir=None, project_dir=None, project_name=None, analyze=True):
            yield fake_backend, object()

        with mock.patch.object(sd_ghidra, "open_ghidra_headless", side_effect=_fake_open_ghidra):
            buf_gc = io.StringIO()
            with contextlib.redirect_stdout(buf_gc):
                rc_gc = sixdeg.main(["context", "--backend", "ghidra", "--binary", "ghidra_target.dll", "--root", "0x2000", "--packet"])
            self.assertEqual(rc_gc, 0)
            self.assertIn("ghidra_target.dll", buf_gc.getvalue())

            buf_gh = io.StringIO()
            with contextlib.redirect_stdout(buf_gh):
                rc_gh = sixdeg.main(["hunt", "--backend", "ghidra", "--binary", "ghidra_target.dll", "--keywords", "socket", "--packet"])
            self.assertEqual(rc_gh, 0)
            self.assertIn("0x2000", buf_gh.getvalue())

            buf_gm = io.StringIO()
            with contextlib.redirect_stdout(buf_gm):
                rc_gm = sixdeg.main(["map", "--backend", "ghidra", "--binary", "ghidra_target.dll", "--packet"])
            self.assertEqual(rc_gm, 0)
            self.assertIn("0x2000", buf_gm.getvalue())

        # Keep core import referenced cleanly
        self.assertTrue(callable(core.build_demo_bundle))

    def test_warm_server_flag_routes_cli_to_live_workbench(self) -> None:
        import threading
        import six_degrees_web as sd_web
        import sixdeg

        with tempfile.TemporaryDirectory() as tmpdir:
            cs_path = os.path.join(tmpdir, "il2cpp.cs")
            with open(cs_path, "w", encoding="utf-8") as fh:
                fh.write(SAMPLE_CS)

            srv = sd_web.create_server(tmpdir, host="127.0.0.1", port=0)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            base_url = f"http://127.0.0.1:{srv.server_port}"
            try:
                buf_h = io.StringIO()
                with contextlib.redirect_stdout(buf_h):
                    rc_h = sixdeg.main([
                        "hunt", "--server", base_url, "--backend", "dump",
                        "--dump", "il2cpp.cs", "--keywords", "speedhack", "--packet",
                    ])
                self.assertEqual(rc_h, 0)
                self.assertIn("OnSpeedHackDetected", buf_h.getvalue())

                buf_c = io.StringIO()
                with contextlib.redirect_stdout(buf_c):
                    rc_c = sixdeg.main([
                        "context", "--server", base_url, "--backend", "dump",
                        "--dump", "il2cpp.cs", "--target", "GlobalGameManager.Awake", "--packet",
                    ])
                self.assertEqual(rc_c, 0)
                self.assertIn("0x180100200", buf_c.getvalue())
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()

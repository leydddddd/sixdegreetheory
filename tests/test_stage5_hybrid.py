"""Offline tests for Stage 5 hybrid core engine (static bridges, runtime overlay, coverage heat, watch hits, prompt budget)."""

from __future__ import annotations

import json
import os
import tempfile
import unittest

import six_degrees_core as core
from tests.fakes import FakeBackend


class TestStage5StaticBridges(unittest.TestCase):
    def tearDown(self) -> None:
        core.clear_runtime_overlay()
        core.clear_coverage_diff()
        core.clear_watch_hits()
        core.reset_abi_profiles()

    def test_data_bridge_links_producer_consumer(self) -> None:
        graph = {
            0x1000: {
                "name": "sub_1000",
                "globals": ["g_PacketQueue (0x18005000)"],
                "global_xrefs": {"g_PacketQueue (0x18005000)": 2},
                "callees": [],
                "callers": [],
            },
            0x2000: {
                "name": "PacketConsumer",
                "globals": ["g_PacketQueue (0x18005000)"],
                "global_xrefs": {"g_PacketQueue (0x18005000)": 2},
                "imports": ["WSASend"],
                "import_xrefs": {"WSASend": 1},
                "callees": [],
                "callers": [],
            },
        }
        backend = FakeBackend(
            graph,
            global_accessors={0x18005000: [0x1000, 0x2000]},
        )

        # Off by default
        default_bundle = core.extract_khop(backend, 0x1000, max_hops=1)
        self.assertEqual(core.validate_bundle_schema(default_bundle), [])
        self.assertNotIn("0x2000", {n["id"] for n in default_bundle["nodes"]})

        # Opt-in via data_bridge_max_xrefs > 0
        bridged = core.extract_khop(backend, 0x1000, max_hops=1, data_bridge_max_xrefs=4)
        self.assertEqual(core.validate_bundle_schema(bridged), [])
        nodes_by_id = {n["id"]: n for n in bridged["nodes"]}
        self.assertIn("0x2000", nodes_by_id)
        self.assertEqual(nodes_by_id["0x2000"]["relation"], "data_bridge")
        db_edges = [e for e in bridged["edges"] if e["type"] == "data_bridge"]
        forward_edges = [e for e in db_edges if e["from"] == "0x1000" and e["to"] == "0x2000"]
        self.assertEqual(len(forward_edges), 1)
        self.assertEqual(forward_edges[0]["via_global"], "g_PacketQueue (0x18005000)")

    def test_ubiquitous_global_never_bridges(self) -> None:
        many_accessors = [0x1000] + [0x3000 + i * 0x10 for i in range(70)]
        graph = {
            0x1000: {
                "name": "sub_1000",
                "globals": [
                    "g_Everywhere (0x18009000)",
                    "g_EverywhereNoXrefCnt (0x18009008)",
                ],
                "global_xrefs": {"g_Everywhere (0x18009000)": 64},
                "global_eas": {"g_EverywhereNoXrefCnt (0x18009008)": 0x18009008},
            },
        }
        for ea in many_accessors[1:]:
            graph[ea] = {"name": f"sub_{ea:X}"}

        backend = FakeBackend(
            graph,
            global_accessors={
                0x18009000: many_accessors,
                0x18009008: many_accessors,
            },
        )
        bundle = core.extract_khop(backend, 0x1000, max_hops=1, data_bridge_max_xrefs=100)
        self.assertEqual(len(bundle["nodes"]), 1)
        self.assertEqual([e for e in bundle["edges"] if e["type"] == "data_bridge"], [])

    def test_callback_registration_becomes_edge(self) -> None:
        graph = {
            0x1000: {
                "name": "RegisterPacketHandler",
                "callback_targets": [0x2000],
            },
            0x2000: {
                "name": "OnPacketCallback",
                "strings": ["recv_packet_ok"],
            },
        }
        backend = FakeBackend(graph)

        off_bundle = core.extract_khop(backend, 0x1000, max_hops=1)
        self.assertNotIn("0x2000", {n["id"] for n in off_bundle["nodes"]})

        on_bundle = core.extract_khop(backend, 0x1000, max_hops=1, follow_callbacks=True)
        self.assertEqual(core.validate_bundle_schema(on_bundle), [])
        nodes_by_id = {n["id"]: n for n in on_bundle["nodes"]}
        self.assertIn("0x2000", nodes_by_id)
        self.assertEqual(nodes_by_id["0x2000"]["relation"], "callback_ref")
        cb_edges = [e for e in on_bundle["edges"] if e["type"] == "callback_ref"]
        self.assertEqual(len(cb_edges), 1)
        self.assertEqual((cb_edges[0]["from"], cb_edges[0]["to"]), ("0x1000", "0x2000"))

    def test_heuristic_slot_edges_tagged_and_capped(self) -> None:
        graph = {
            0x1000: {
                "name": "DispatchVirtual",
                "vtable_slots": ["0x18"],
            },
            0x2001: {"name": "ImplA"},
            0x2002: {"name": "ImplB"},
            0x2003: {"name": "ImplC"},
        }
        backend = FakeBackend(
            graph,
            vtable_targets={
                (0x1000, "0x18"): [
                    (0x2001, "heuristic_slot"),
                    (0x2002, ""),
                    (0x2003, "verified_abi"),
                ],
            },
        )
        core.set_active_abi_profile("msvc_cpp")

        off_bundle = core.extract_khop(backend, 0x1000, max_hops=1)
        self.assertEqual(len(off_bundle["nodes"]), 1)

        bundle = core.extract_khop(
            backend,
            0x1000,
            max_hops=1,
            follow_vtable_targets=True,
            max_vtable_targets=2,
        )
        self.assertEqual(core.validate_bundle_schema(bundle), [])
        vt_edges = [e for e in bundle["edges"] if e["type"] == "vtable"]
        self.assertEqual(len(vt_edges), 2)
        self.assertEqual({e["to"] for e in vt_edges}, {"0x2001", "0x2002"})
        by_to = {e["to"]: e for e in vt_edges}
        self.assertEqual(by_to["0x2001"]["confidence"], "heuristic_slot")
        self.assertEqual(by_to["0x2002"]["confidence"], "verified_abi")
        self.assertEqual(by_to["0x2001"]["slot_offset"], "0x18")

    def test_static_bridges_respect_hub_boundary(self) -> None:
        graph = {
            0x1000: {"name": "RootFn", "callees": [0x2000]},
            0x2000: {
                "name": "HubFn",
                "caller_count": 120,
                "globals": ["g_LowFanIn (0x18005500)"],
                "global_xrefs": {"g_LowFanIn (0x18005500)": 2},
                "callback_targets": [0x3001],
                "vtable_slots": ["0x10"],
            },
            0x3001: {"name": "BehindCallback"},
            0x3002: {"name": "BehindDataBridge"},
            0x3003: {"name": "BehindVtable"},
        }
        backend = FakeBackend(
            graph,
            global_accessors={0x18005500: [0x2000, 0x3002]},
            vtable_targets={(0x2000, "0x10"): [(0x3003, "verified_abi")]},
        )
        bundle = core.extract_khop(
            backend,
            0x1000,
            max_hops=3,
            data_bridge_max_xrefs=4,
            follow_callbacks=True,
            follow_vtable_targets=True,
        )
        node_ids = {n["id"] for n in bundle["nodes"]}
        self.assertIn("0x2000", node_ids)
        self.assertNotIn("0x3001", node_ids)
        self.assertNotIn("0x3002", node_ids)
        self.assertNotIn("0x3003", node_ids)


class TestStage5RuntimeOverlayAndCoverage(unittest.TestCase):
    def tearDown(self) -> None:
        core.clear_runtime_overlay()
        core.clear_coverage_diff()
        core.clear_watch_hits()
        core.reset_abi_profiles()

    def test_runtime_overlay_rebases_rva_to_loaded_image_base(self) -> None:
        trace = {
            "schema": "six-degrees-runtime/v1",
            "module": "GameAssembly.dll",
            "image_base": "0x180000000",
            "runtime_edges": [
                {"from_rva": "0x1000", "to_rva": "0x2000", "count": 4},
                {"from_va": "0x180002000", "to_va": "0x180003000", "count": 2},
            ],
            "runtime_apis": [
                {"caller_rva": "0x1000", "api": "VirtualProtect", "count": 1},
            ],
            "runtime_strings": [
                {"caller_va": "0x180002000", "value": "decrypted_session_token"},
            ],
        }
        target_base = 0x7FF600000000
        summary = core.load_runtime_overlay(trace, image_base=target_base)
        self.assertEqual(summary["schema"], "six-degrees-runtime/v1")
        self.assertEqual(summary["image_base"], "0x7FF600000000")
        self.assertEqual(summary["edges_loaded"], 2)
        self.assertEqual(summary["apis_loaded"], 1)
        self.assertEqual(summary["strings_loaded"], 1)

        graph = {
            0x7FF600001000: {"name": "sub_7FF600001000", "indirect_cliffs": 1},
            0x7FF600002000: {"name": "sub_7FF600002000"},
            0x7FF600003000: {"name": "sub_7FF600003000"},
        }
        backend = FakeBackend(graph)
        bundle = core.extract_khop(backend, 0x7FF600001000, max_hops=2)
        nodes_by_id = {n["id"]: n for n in bundle["nodes"]}
        self.assertIn("0x7FF600002000", nodes_by_id)
        self.assertIn("0x7FF600003000", nodes_by_id)
        self.assertIn("VirtualProtect", nodes_by_id["0x7FF600001000"]["runtime_apis"])
        self.assertIn("decrypted_session_token", nodes_by_id["0x7FF600002000"]["runtime_strings"])

    def test_runtime_edge_bridges_indirect_cliff(self) -> None:
        trace = {
            "schema": "six-degrees-runtime/v1",
            "module": "game.dll",
            "image_base": "0x180000000",
            "runtime_edges": [
                {"from_rva": "0x1000", "to_rva": "0x4000", "count": 7},
            ],
            "runtime_apis": [
                {"caller_rva": "0x4000", "api": "WSASend", "count": 7},
            ],
            "runtime_strings": [
                {"caller_rva": "0x4000", "value": "auth_packet_secret"},
            ],
        }
        core.load_runtime_overlay(trace, image_base=0x180000000)

        graph = {
            0x180001000: {
                "name": "sub_180001000",
                "indirect_cliffs": 2,
                "indirect_sites": ["0x180001020", "0x180001040"],
            },
            0x180004000: {
                "name": "sub_180004000",
            },
        }
        backend = FakeBackend(graph)
        bundle = core.extract_khop(backend, 0x180001000, max_hops=1)
        self.assertEqual(core.validate_bundle_schema(bundle), [])

        rt_edges = [e for e in bundle["edges"] if e["type"] == "runtime_call"]
        self.assertEqual(len(rt_edges), 1)
        self.assertEqual((rt_edges[0]["from"], rt_edges[0]["to"]), ("0x180001000", "0x180004000"))
        self.assertEqual(rt_edges[0]["count"], 7)

        nodes_by_id = {n["id"]: n for n in bundle["nodes"]}
        root = nodes_by_id["0x180001000"]
        callee = nodes_by_id["0x180004000"]
        self.assertEqual(root["runtime_edge_count"], 1)
        self.assertEqual(callee["relation"], "runtime_call")
        self.assertIn("WSASend", callee["imports"])
        self.assertIn("WSASend", callee["runtime_apis"])
        self.assertIn("auth_packet_secret", callee["strings"])
        self.assertIn("auth_packet_secret", callee["runtime_strings"])

    def test_runtime_edges_respect_hub_boundary(self) -> None:
        trace = {
            "schema": "six-degrees-runtime/v1",
            "module": "game.dll",
            "image_base": "0x180000000",
            "runtime_edges": [
                {"from_rva": "0x1000", "to_rva": "0x2000", "count": 1},
                {"from_rva": "0x2000", "to_rva": "0x3000", "count": 5},
            ],
        }
        core.load_runtime_overlay(trace, image_base=0x180000000)

        graph = {
            0x180001000: {"name": "sub_180001000"},
            0x180002000: {"name": "il2cpp_runtime_class_init_0", "caller_count": 200},
            0x180003000: {"name": "HiddenBehindHub", "imports": ["CreateFileW"]},
        }
        backend = FakeBackend(graph)
        bundle = core.extract_khop(backend, 0x180001000, max_hops=3)
        nodes_by_id = {n["id"]: n for n in bundle["nodes"]}
        self.assertIn("0x180002000", nodes_by_id)
        self.assertTrue(nodes_by_id["0x180002000"]["is_hub"])
        self.assertNotIn("0x180003000", nodes_by_id)

    def test_action_only_functions_get_heat_one_and_baseline_zero(self) -> None:
        baseline = {
            "module": "game.dll",
            "image_base": "0x180000000",
            "rvas": ["0x1000", "0x2000"],
        }
        action = {
            "module": "game.dll",
            "image_base": "0x180000000",
            "rvas": ["0x2000", "0x3000"],
        }
        heat = core.load_coverage_diff(baseline, action, image_base=0x7FF600000000)
        self.assertEqual(heat[0x7FF600001000], 0.0)
        self.assertEqual(heat[0x7FF600002000], 0.0)
        self.assertEqual(heat[0x7FF600003000], 1.0)

        graph = {
            0x7FF600001000: {"name": "IdleTick", "callees": [0x7FF600003000]},
            0x7FF600003000: {"name": "SpendGold", "callers": [0x7FF600001000]},
        }
        bundle = core.extract_khop(FakeBackend(graph), 0x7FF600001000, max_hops=1)
        nodes_by_id = {n["id"]: n for n in bundle["nodes"]}
        self.assertEqual(nodes_by_id["0x7FF600001000"]["action_heat"], 0.0)
        self.assertEqual(nodes_by_id["0x7FF600003000"]["action_heat"], 1.0)

        # Count-dict differential heat: (a - b) / (a + b)
        count_heat = core.load_coverage_diff(
            {"image_base": "0x180000000", "rvas": {"0x1000": 10, "0x2000": 1}},
            {"image_base": "0x180000000", "rvas": {"0x1000": 5, "0x2000": 9, "0x3000": 3}},
        )
        self.assertEqual(count_heat[0x180001000], 0.0)
        self.assertEqual(count_heat[0x180002000], 0.8)
        self.assertEqual(count_heat[0x180003000], 1.0)

    def test_watch_hit_becomes_zero_hop_anchor(self) -> None:
        watch_payload = {
            "label": "hp_watch",
            "image_base": "0x180000000",
            "hits": [
                {"func_rva": "0x1044", "access": "write", "address": "0x24A0010"},
            ],
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
            json.dump(watch_payload, fh)
            watch_path = fh.name
        try:
            hits = core.load_watch_hits(watch_path, image_base=0x7FF600000000)
        finally:
            os.unlink(watch_path)

        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["ea"], 0x7FF600001044)

        graph = {
            0x7FF600001044: {
                "name": "sub_7FF600001044",
                "callers": [0x7FF600001000],
                "offsets": ["0x10"],
            },
            0x7FF600001000: {
                "name": "sub_7FF600001000",
                "callees": [0x7FF600001044],
                "offsets": ["0x10"],
            },
        }
        backend = FakeBackend(graph)
        res = core.hunt_keyword_neighborhood(backend, keywords="hp", max_hops=2)
        self.assertGreaterEqual(res["anchors_found"], 1)
        self.assertEqual(res["anchors"][0]["kind"], "watch_hit")

        top_by_id = {f["id"]: f for f in res["top_functions"]}
        self.assertIn("0x7FF600001044", top_by_id)
        self.assertIn("0x7FF600001000", top_by_id)
        self.assertTrue(any("0-hop watch_hit" in ev for ev in top_by_id["0x7FF600001044"]["evidence"]))
        self.assertGreater(top_by_id["0x7FF600001044"]["score"], top_by_id["0x7FF600001000"]["score"])

    def test_prompt_stays_under_600_tokens_with_all_annotations(self) -> None:
        long_pseudo = "\n".join(
            f"  v{i} = *(int *)(a1 + 0x{0x20 + i * 4:X}); // state step {i} processing"
            for i in range(45)
        )
        nodes = {
            "0x1000": {
                "id": "0x1000",
                "name": "sub_1000",
                "hop": 0,
                "relation": "root",
                "is_hub": False,
                "caller_count": 2,
                "icf_aliases": 0,
                "indirect_cliffs": 2,
                "indirect_sites": ["0x1018", "0x1040"],
                "strings": [],
                "imports": [],
                "offsets": ["0x20", "0x24", "0x28", "0x2C"],
                "globals": ["g_CombatState (0x18007000)", "g_NetClient (0x18007020)"],
                "action_heat": 1.0,
                "runtime_apis": [],
                "runtime_strings": [],
                "runtime_edge_count": 2,
                "pseudocode": f"void sub_1000(void *a1) {{\n{long_pseudo}\n}}",
            },
            "0x2000": {
                "id": "0x2000",
                "name": "sub_2000",
                "hop": 1,
                "relation": "runtime_call",
                "is_hub": False,
                "caller_count": 1,
                "icf_aliases": 0,
                "indirect_cliffs": 1,
                "indirect_sites": ["0x2010"],
                "strings": ["apply_dmg_decrypted"],
                "imports": ["WSASend"],
                "import_xrefs": {"WSASend": 1},
                "offsets": ["0x20", "0x24", "0x28", "0x2C"],
                "globals": ["g_CombatState (0x18007000)", "g_NetClient (0x18007020)"],
                "action_heat": 1.0,
                "runtime_apis": ["WSASend"],
                "runtime_strings": ["apply_dmg_decrypted"],
                "runtime_edge_count": 1,
                "pseudocode": None,
            },
        }
        for i in range(1, 5):
            nid = f"0x210{i}"
            nodes[nid] = {
                "id": nid,
                "name": f"sub_210{i}",
                "hop": 1,
                "relation": "callee",
                "is_hub": False,
                "caller_count": 1,
                "icf_aliases": 0,
                "indirect_cliffs": 0,
                "strings": [f"extra_signal_string_{i}"],
                "imports": ["SendPacket"],
                "offsets": ["0x20", "0x24", "0x28"],
                "globals": ["g_CombatState (0x18007000)"],
                "action_heat": 0.8,
                "runtime_apis": [],
                "runtime_strings": [],
                "runtime_edge_count": 0,
                "pseudocode": None,
            }

        edges = [
            {"from": "0x1000", "to": "0x2000", "type": "runtime_call", "count": 5},
            {"from": "0x1000", "to": "0x2101", "type": "calls"},
        ]
        bundle = core.build_context_bundle("0x1000", nodes, edges, max_hops=1, binary_name="Game.dll")
        pack = core.build_ai_prompt_pack(bundle)
        prompt = pack["prompt"]

        self.assertLessEqual(pack["estimated_tokens"], 600)
        self.assertIn("Action Heat: 1.00", prompt)
        self.assertIn("Runtime Edges: 2", prompt)
        self.assertIn("RT", prompt)
        self.assertIn("HEAT:1.0", prompt)
        self.assertIn("CLIFF:1", prompt)
        self.assertIn('rt:"apply_dmg_decrypted"', prompt)
        self.assertIn("Shared Struct Offsets:", prompt)
        self.assertIn("Shared Globals:", prompt)
        self.assertIn("v0 = *(int *)(a1 + 0x20)", prompt)

    def test_cli_and_web_stage5_flags_end_to_end(self) -> None:
        import contextlib
        import io
        import threading
        import urllib.request
        from unittest import mock

        import six_degrees_ghidra as sd_ghidra
        import six_degrees_web as sd_web
        import sixdeg

        graph = {
            0x180001000: {
                "name": "sub_180001000",
                "callees": [],
                "callers": [],
                "indirect_cliffs": 1,
                "callback_targets": [0x180003000],
                "globals": ["g_EventBus (0x18009000)"],
                "global_xrefs": {"g_EventBus (0x18009000)": 2},
                "global_eas": {"g_EventBus (0x18009000)": 0x18009000},
                "pseudocode": "void sub_180001000() {}",
            },
            0x180002000: {
                "name": "sub_180002000",
                "callees": [],
                "callers": [],
                "strings": ["battle_hit_applied"],
            },
            0x180003000: {
                "name": "sub_180003000",
                "callees": [],
                "callers": [],
                "strings": ["callback_registered"],
            },
            0x180004000: {
                "name": "sub_180004000",
                "callees": [],
                "callers": [],
                "globals": ["g_EventBus (0x18009000)"],
                "global_xrefs": {"g_EventBus (0x18009000)": 2},
            },
        }
        fake = FakeBackend(
            graph=graph,
            binary_name="GameAssembly.dll",
            global_accessors={0x18009000: [0x180001000, 0x180004000]},
        )
        fake.image_base = lambda: 0x180000000  # type: ignore[attr-defined]

        @contextlib.contextmanager
        def _fake_open_ghidra(binary_path: str, ghidra_dir=None, project_dir=None, project_name=None, analyze=True):
            yield fake, object()

        with tempfile.TemporaryDirectory() as tmpdir:
            rt_path = os.path.join(tmpdir, "trace.json")
            with open(rt_path, "w", encoding="utf-8") as fh:
                json.dump({
                    "schema": "six-degrees-runtime/v1",
                    "module": "GameAssembly.dll",
                    "image_base": "0x7FF600000000",
                    "runtime_edges": [{"from_rva": "0x1000", "to_rva": "0x2000", "count": 4}],
                    "runtime_strings": [{"caller_rva": "0x2000", "value": "decrypted_hit_url"}],
                }, fh)
            base_cov = os.path.join(tmpdir, "base.json")
            act_cov = os.path.join(tmpdir, "act.json")
            with open(base_cov, "w", encoding="utf-8") as fh:
                json.dump({"module": "GameAssembly.dll", "rvas": ["0x3000"]}, fh)
            with open(act_cov, "w", encoding="utf-8") as fh:
                json.dump({"module": "GameAssembly.dll", "rvas": ["0x1000", "0x2000", "0x3000"]}, fh)
            watch_path = os.path.join(tmpdir, "watch.json")
            with open(watch_path, "w", encoding="utf-8") as fh:
                json.dump({
                    "label": "hp_canary",
                    "hits": [{"func_rva": "0x1000", "access": "write"}],
                }, fh)

            with mock.patch.object(sd_ghidra, "open_ghidra_headless", side_effect=_fake_open_ghidra):
                buf_ctx = io.StringIO()
                with contextlib.redirect_stdout(buf_ctx):
                    rc_c = sixdeg.main([
                        "context", "--backend", "ghidra", "--binary", "GameAssembly.dll",
                        "--root", "0x180001000",
                        "--runtime-trace", rt_path,
                        "--coverage-baseline", base_cov,
                        "--coverage-action", act_cov,
                        "--data-bridge", "12",
                        "--follow-callbacks",
                    ])
                self.assertEqual(rc_c, 0)
                bundle = json.loads(buf_ctx.getvalue())
                edge_types = {e["type"] for e in bundle["edges"]}
                self.assertIn("runtime_call", edge_types)
                self.assertIn("callback_ref", edge_types)
                self.assertIn("data_bridge", edge_types)
                nodes_by_id = {n["id"]: n for n in bundle["nodes"]}
                self.assertEqual(nodes_by_id["0x180002000"]["action_heat"], 1.0)
                self.assertEqual(nodes_by_id["0x180003000"]["action_heat"], 0.0)

                buf_hunt = io.StringIO()
                with contextlib.redirect_stdout(buf_hunt):
                    rc_h = sixdeg.main([
                        "hunt", "--backend", "ghidra", "--binary", "GameAssembly.dll",
                        "--keywords", "hp_canary", "--watch-hits", watch_path,
                    ])
                self.assertEqual(rc_h, 0)
                hunt_res = json.loads(buf_hunt.getvalue())
                self.assertTrue(any(a["kind"] == "watch_hit" for a in hunt_res["anchors"]))

                # Also verify web /api/context forwards Stage 5 options
                srv = sd_web.create_server(tmpdir, host="127.0.0.1", port=0)
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                try:
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{srv.server_port}/api/context",
                        data=json.dumps({
                            "backend": "ghidra",
                            "binary": "GameAssembly.dll",
                            "root": "0x180001000",
                            "runtime_trace": "trace.json",
                            "data_bridge_max_xrefs": 12,
                            "follow_callbacks": True,
                        }).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=10) as resp:
                        web_res = json.loads(resp.read().decode("utf-8"))
                    web_edge_types = {e["type"] for e in web_res["data"]["edges"]}
                    self.assertIn("runtime_call", web_edge_types)
                    self.assertIn("callback_ref", web_edge_types)
                    self.assertIn("data_bridge", web_edge_types)
                finally:
                    srv.shutdown()
                    srv.server_close()


if __name__ == "__main__":
    unittest.main()

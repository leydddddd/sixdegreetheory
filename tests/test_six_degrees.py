"""
Offline unit test suite for Six Degrees IDA (runs outside IDA Pro).
Covers overlay parsing, ICF alias tracking, hunt ranking, BFS hub boundary-stopping,
directional/deduplicated scoring, struct-offset filtering, AI prompt packing, and
custom domain packs.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest

import six_degrees_ida as sd


class TestCSharpStubOverlay(unittest.TestCase):
    def tearDown(self) -> None:
        sd.clear_symbol_overlay()

    def test_nested_class_does_not_bleed_into_enclosing_class_methods(self) -> None:
        stub = """
// Namespace: Limbus.Core
public class GlobalGameManager : MonoBehaviour // TypeDefIndex: 100
{
    public void InitEarly() {} // 0x0000000180100010-0x0000000180100050

    private sealed class <PlayLoginSceneSound>d__76 : IEnumerator<object> // TypeDefIndex: 101
    {
        private bool MoveNext() {} // 0x0000000180100100-0x0000000180100180
        private void Dispose() {} // 0x0000000180100190-0x00000001801001A0
    }

    public void Awake() {} // 0x0000000180100200-0x0000000180100280
    public void OnSpeedHackDetected() {} // 0x0000000180100300-0x0000000180100340
}
"""
        with tempfile.NamedTemporaryFile("w", suffix=".cs", delete=False, encoding="utf-8") as fh:
            fh.write(stub)
            path = fh.name
        try:
            res = sd.load_symbol_overlay(path)
            self.assertEqual(res["format"], "csharp_stub")
            self.assertEqual(sd._overlay_name(0x180100010), "GlobalGameManager.InitEarly")
            self.assertEqual(sd._overlay_name(0x180100100), "<PlayLoginSceneSound>d__76.MoveNext")
            self.assertEqual(sd._overlay_name(0x180100200), "GlobalGameManager.Awake")
            self.assertEqual(sd._overlay_name(0x180100300), "GlobalGameManager.OnSpeedHackDetected")
        finally:
            os.unlink(path)

    def test_nested_class_with_braces_in_comments_and_strings(self) -> None:
        stub = """
public class OuterManager
{
    // comment with stray } brace
    private const string BAD = "}}}";
    public struct InnerState { public void Step() {} // 0x0000000180200010-0x0000000180200020
    }
    public void AfterInner() {} // 0x0000000180200040-0x0000000180200050
}
"""
        with tempfile.NamedTemporaryFile("w", suffix=".cs", delete=False, encoding="utf-8") as fh:
            fh.write(stub)
            path = fh.name
        try:
            sd.load_symbol_overlay(path)
            self.assertEqual(sd._overlay_name(0x180200010), "InnerState.Step")
            self.assertEqual(sd._overlay_name(0x180200040), "OuterManager.AfterInner")
        finally:
            os.unlink(path)

    def test_icf_folded_duplicate_va_tracks_alias_count(self) -> None:
        stub = """
public class Alpha // TypeDefIndex: 1
{
    public bool IsEnabled() {} // 0x0000000180300000-0x0000000180300010
}
public class Beta // TypeDefIndex: 2
{
    public bool CanAttack() {} // 0x0000000180300000-0x0000000180300010
}
public class Gamma // TypeDefIndex: 3
{
    public bool HasBuff() {} // 0x0000000180300000-0x0000000180300010
}
"""
        with tempfile.NamedTemporaryFile("w", suffix=".cs", delete=False, encoding="utf-8") as fh:
            fh.write(stub)
            path = fh.name
        try:
            sd.load_symbol_overlay(path)
            self.assertEqual(sd._overlay_name(0x180300000), "Alpha.IsEnabled")
            self.assertEqual(sd._overlay_alias_count(0x180300000), 2)
        finally:
            os.unlink(path)


class TestHuntOverlayHelpers(unittest.TestCase):
    def tearDown(self) -> None:
        sd.clear_symbol_overlay()

    def test_should_scan_strings_defaults_false_when_overlay_loaded(self) -> None:
        sd.clear_symbol_overlay()
        self.assertTrue(sd._resolve_scan_strings(None))
        self.assertFalse(sd._resolve_scan_strings(False))

        sd._OVERLAY_STATE["symbols"] = {0x1000: {"name": "Foo.Bar", "group": "App", "kind": "method"}}
        self.assertFalse(sd._resolve_scan_strings(None))
        self.assertTrue(sd._resolve_scan_strings(True))

    def test_overlay_keyword_ranking_does_not_truncate_best_late_matches(self) -> None:
        symbols = {}
        # 20 weak/noisy matches appearing early in dict order
        for i in range(20):
            symbols[0x1000 + i * 0x10] = {
                "name": f"AaaNoiseHelper{i}.UpdateWrapper",
                "group": "Game.DamageMisc",
                "kind": "method",
            }
        # Exact high-signal match appearing late in dict order
        symbols[0x9000] = {
            "name": "BattleUnit.TakeDamage",
            "group": "Game.Battle",
            "kind": "method",
        }
        ranked = sd._select_overlay_keyword_matches(
            symbols, kw_list=["damage"], max_anchors=5, prefer_app_code=True
        )
        selected_eas = [ea for ea, _rec, _kw in ranked]
        self.assertIn(0x9000, selected_eas)
        self.assertEqual(selected_eas[0], 0x9000)


class TestBfsHubBoundaryAndRanking(unittest.TestCase):
    def _make_graph_callbacks(self, graph: dict[int, dict]):
        def get_name(ea: int) -> str:
            return graph[ea]["name"]

        def get_facts(ea: int, include_pseudocode: bool = False) -> dict:
            g = graph[ea]
            return {
                "id": f"0x{ea:X}",
                "ea": ea,
                "name": g["name"],
                "strings": list(g.get("strings", [])),
                "imports": list(g.get("imports", [])),
                "import_xrefs": dict(g.get("import_xrefs", {})),
                "offsets": list(g.get("offsets", [])),
                "globals": list(g.get("globals", [])),
                "callers": list(g.get("callers", [])),
                "callees": list(g.get("callees", [])),
                "caller_count": g.get("caller_count", len(g.get("callers", []))),
                "icf_aliases": g.get("icf_aliases", 0),
                "pseudocode": g.get("pseudocode") if include_pseudocode else None,
            }

        return get_facts, get_name

    def test_runtime_hub_is_terminal_leaf_without_expanding_internal_callees(self) -> None:
        graph = {
            0x1000: {
                "name": "SpeedHackDetector.Update",
                "callees": [0x2000, 0x3000],
                "callers": [],
            },
            0x2000: {
                "name": "il2cpp_runtime_class_init_0",
                "callees": [0x2100, 0x2101, 0x2102],
                "callers": [0x1000, 0x9999],
                "caller_count": 500,
            },
            0x2100: {"name": "sub_1807CC2D0", "callees": [], "callers": [0x2000]},
            0x2101: {"name": "Baselib_SystemFutex_Wait", "callees": [], "callers": [0x2000]},
            0x2102: {"name": "il2cpp_gc_alloc", "callees": [], "callers": [0x2000]},
            0x3000: {
                "name": "SpeedHackDetector.CheckTimeDrift",
                "callees": [0x4000],
                "callers": [0x1000],
            },
            0x4000: {
                "name": "SpeedHackDetector.ReportViolation",
                "callees": [],
                "callers": [0x3000],
            },
            0x9999: {"name": "UnrelatedSystem.Tick", "callees": [0x2000], "callers": []},
        }
        get_facts, get_name = self._make_graph_callbacks(graph)
        bundle = sd._extract_khop_graph(
            0x1000,
            get_facts_fn=get_facts,
            get_name_fn=get_name,
            binary_name="GameAssembly.dll",
            max_hops=2,
            max_nodes=12,
            max_hub_callers=60,
        )
        nodes_by_id = {n["id"]: n for n in bundle["nodes"]}
        # Hub is visible at hop 1 and flagged as hub, NOT deleted
        self.assertIn("0x2000", nodes_by_id)
        self.assertTrue(nodes_by_id["0x2000"]["is_hub"])
        # Hub's internal callees and unrelated callers were NOT expanded
        self.assertNotIn("0x2100", nodes_by_id)
        self.assertNotIn("0x2101", nodes_by_id)
        self.assertNotIn("0x2102", nodes_by_id)
        self.assertNotIn("0x9999", nodes_by_id)
        # Real game logic at hop 2 survived
        self.assertIn("0x3000", nodes_by_id)
        self.assertIn("0x4000", nodes_by_id)

    def test_app_domain_high_fan_in_hub_stays_visible_as_terminal_leaf(self) -> None:
        graph = {
            0x1000: {"name": "BattleUnit.TakeDamage", "callees": [0x2000], "callers": []},
            0x2000: {
                "name": "ObscuredInt.InternalDecrypt",
                "callees": [0x2100],
                "callers": [0x1000, 0x2200],
                "caller_count": 412,
            },
            0x2100: {"name": "ObscuredInt.XorKeyHelper", "callees": [], "callers": [0x2000]},
            0x2200: {"name": "ShopUI.GetPrice", "callees": [0x2000], "callers": []},
        }
        get_facts, get_name = self._make_graph_callbacks(graph)
        bundle = sd._extract_khop_graph(
            0x1000,
            get_facts_fn=get_facts,
            get_name_fn=get_name,
            binary_name="GameAssembly.dll",
            max_hops=2,
            max_nodes=20,
            max_hub_callers=60,
        )
        nodes_by_id = {n["id"]: n for n in bundle["nodes"]}
        self.assertIn("0x2000", nodes_by_id)
        self.assertTrue(nodes_by_id["0x2000"]["is_hub"])
        self.assertEqual(nodes_by_id["0x2000"]["caller_count"], 412)
        self.assertNotIn("0x2100", nodes_by_id)
        self.assertNotIn("0x2200", nodes_by_id)

    def test_icf_folded_stub_acts_as_terminal_boundary(self) -> None:
        graph = {
            0x1000: {"name": "Battle.Apply", "callees": [0x2000], "callers": []},
            0x2000: {
                "name": "Alpha.ReturnTrue",
                "callees": [],
                "callers": [0x1000, 0x2200],
                "icf_aliases": 5,
            },
            0x2200: {"name": "UnrelatedUI.Render", "callees": [0x2000], "callers": []},
        }
        get_facts, get_name = self._make_graph_callbacks(graph)
        bundle = sd._extract_khop_graph(
            0x1000,
            get_facts_fn=get_facts,
            get_name_fn=get_name,
            binary_name="GameAssembly.dll",
            max_hops=2,
        )
        nodes_by_id = {n["id"]: n for n in bundle["nodes"]}
        self.assertIn("0x2000", nodes_by_id)
        self.assertTrue(nodes_by_id["0x2000"]["is_hub"])
        self.assertEqual(nodes_by_id["0x2000"]["icf_aliases"], 5)
        self.assertNotIn("0x2200", nodes_by_id)

    def test_relation_tracks_root_callee_caller_and_lateral(self) -> None:
        graph = {
            0x1000: {"name": "RootFn", "callees": [0x2000], "callers": [0x3000]},
            0x2000: {"name": "CalleeFn", "callees": [0x2100], "callers": [0x1000]},
            0x2100: {"name": "DeepCalleeFn", "callees": [], "callers": [0x2000]},
            0x3000: {"name": "CallerFn", "callees": [0x1000, 0x3100], "callers": []},
            0x3100: {"name": "SiblingFn", "callees": [], "callers": [0x3000]},
        }
        get_facts, get_name = self._make_graph_callbacks(graph)
        bundle = sd._extract_khop_graph(
            0x1000,
            get_facts_fn=get_facts,
            get_name_fn=get_name,
            binary_name="test.exe",
            max_hops=2,
        )
        nodes_by_id = {n["id"]: n for n in bundle["nodes"]}
        self.assertEqual(nodes_by_id["0x1000"]["relation"], "root")
        self.assertEqual(nodes_by_id["0x2000"]["relation"], "callee")
        self.assertEqual(nodes_by_id["0x2100"]["relation"], "callee")
        self.assertEqual(nodes_by_id["0x3000"]["relation"], "caller")
        self.assertEqual(nodes_by_id["0x3100"]["relation"], "lateral")

    def test_fact_ranking_keeps_high_signal_z_landmarks_over_alphabetical_a_noise(self) -> None:
        imports = [f"A_NoisyApi{i}" for i in range(12)] + ["WSASend", "CreateFileW"]
        import_xrefs = {imp: 400 for imp in imports}
        import_xrefs["WSASend"] = 2
        import_xrefs["CreateFileW"] = 3

        globals_ = [f"qword_{180000 + i:X} (0x{180000 + i:X})" for i in range(12)] + [
            "GlobalGameManager_TypeInfo (0x190000)",
            "s_NetworkClient (0x190008)",
        ]
        strings = [f"AAA_{i}" for i in range(10)] + ["SpeedHack detected on client socket"]
        offsets = ["0x4", "0x8", "0x10", "0x18"] + [f"0x{0x20 + i * 8:X}" for i in range(12)]

        trimmed = sd._rank_and_trim_facts(
            imports=imports,
            import_xrefs=import_xrefs,
            strings=strings,
            globals_touched=globals_,
            offsets=offsets,
        )
        self.assertIn("WSASend", trimmed["imports"])
        self.assertIn("CreateFileW", trimmed["imports"])
        self.assertIn("GlobalGameManager_TypeInfo (0x190000)", trimmed["globals"])
        self.assertIn("s_NetworkClient (0x190008)", trimmed["globals"])
        self.assertIn("SpeedHack detected on client socket", trimmed["strings"])
        self.assertIn("0x78", trimmed["offsets"])


class TestScoringOffsetsPromptAndDomainPacks(unittest.TestCase):
    def tearDown(self) -> None:
        sd.reset_domain_packs()

    def test_obscured_cheating_detector_not_hijacked_by_repeated_file_prefs_callers(self) -> None:
        nodes = {
            "0x1808EB1B0": {
                "id": "0x1808EB1B0",
                "name": "ObscuredCheatingDetector.ExistsAndIsRunning",
                "hop": 0,
                "relation": "root",
                "strings": [],
                "imports": [],
                "offsets": [],
            }
        }
        for i in range(8):
            nid = f"0x180900{i:03X}"
            nodes[nid] = {
                "id": nid,
                "name": "ObscuredFilePrefs.Get",
                "hop": 1,
                "relation": "caller",
                "strings": [],
                "imports": [],
                "offsets": [],
            }
        roles = sd.compute_probabilistic_roles(nodes)
        self.assertEqual(roles[0]["domain"], "Security / Anti-Cheat / Crypto")

    def test_callees_outweigh_callers_in_probabilistic_scoring(self) -> None:
        nodes = {
            "0x1000": {
                "id": "0x1000",
                "name": "sub_1000",
                "hop": 0,
                "relation": "root",
                "strings": [],
                "imports": [],
            },
            "0x2000": {
                "id": "0x2000",
                "name": "sub_2000",
                "hop": 1,
                "relation": "callee",
                "strings": [],
                "imports": ["WSASend"],
                "import_xrefs": {"WSASend": 2},
            },
            "0x3000": {
                "id": "0x3000",
                "name": "sub_3000",
                "hop": 1,
                "relation": "caller",
                "strings": [],
                "imports": ["CreateFileW"],
                "import_xrefs": {"CreateFileW": 2},
            },
            "0x3001": {
                "id": "0x3001",
                "name": "sub_3001",
                "hop": 1,
                "relation": "caller",
                "strings": [],
                "imports": ["ReadFile"],
                "import_xrefs": {"ReadFile": 2},
            },
        }
        roles = sd.compute_probabilistic_roles(nodes)
        self.assertEqual(roles[0]["domain"], "Networking / Protocol")

    def test_evidence_sorted_by_weight_not_insertion_order(self) -> None:
        nodes = {
            "0x2000": {
                "id": "0x2000",
                "name": "FileHelper_Weak",
                "hop": 2,
                "relation": "caller",
                "strings": [],
                "imports": [],
            },
            "0x1000": {
                "id": "0x1000",
                "name": "sub_1000",
                "hop": 0,
                "relation": "root",
                "strings": [],
                "imports": ["CreateFileW"],
                "import_xrefs": {"CreateFileW": 1},
            },
        }
        bundle = sd.build_context_bundle("0x1000", nodes, [], max_hops=2, binary_name="app.exe")
        top_role = bundle["summary"]["top_roles"][0]
        self.assertTrue(top_role["evidence"][0].startswith("api:CreateFileW"))
        self.assertIn("CreateFileW", bundle["summary"]["local_suggestion"]["suggested_name"] or "")

    def test_runtime_plumbing_hub_does_not_inflate_engine_domain(self) -> None:
        nodes = {
            "0x1000": {
                "id": "0x1000",
                "name": "sub_1000",
                "hop": 0,
                "relation": "root",
                "strings": [],
                "imports": [],
            },
            "0x2000": {
                "id": "0x2000",
                "name": "il2cpp_runtime_class_init_0",
                "hop": 1,
                "relation": "callee",
                "is_hub": True,
                "caller_count": 500,
                "strings": [],
                "imports": [],
            },
            "0x3000": {
                "id": "0x3000",
                "name": "BattleUnit.ApplyDamage",
                "hop": 1,
                "relation": "callee",
                "strings": [],
                "imports": [],
            },
        }
        roles = sd.compute_probabilistic_roles(nodes)
        self.assertEqual(roles[0]["domain"], "Gameplay / Entity State")
        self.assertGreater(roles[0]["probability"], 0.85)

    def test_header_only_offsets_do_not_trigger_rich_shared_offsets_on_large_graph(self) -> None:
        nodes = {}
        for i in range(15):
            nid = f"0x{0x1000 + i * 0x10:X}"
            nodes[nid] = {
                "id": nid,
                "name": f"sub_{0x1000 + i * 0x10:X}",
                "hop": 0 if i == 0 else 1,
                "relation": "root" if i == 0 else "callee",
                "strings": [],
                "imports": ["CreateFileW"] if i == 0 else [],
                "import_xrefs": {"CreateFileW": 1} if i == 0 else {},
                "offsets": ["0x8", "0x10", "0x18"],
            }
        bundle = sd.build_context_bundle("0x1000", nodes, [], max_hops=2, binary_name="GameAssembly.dll")
        self.assertNotIn("rich_shared_struct_offsets", bundle["summary"]["local_suggestion"]["ai_reasons"])

        # Adding 3 non-header shared offsets (> 0x18) should trigger escalation
        nodes["0x1000"]["offsets"].extend(["0x40", "0x48", "0x50"])
        nodes["0x1010"]["offsets"].extend(["0x40", "0x48", "0x50"])
        bundle2 = sd.build_context_bundle("0x1000", nodes, [], max_hops=2, binary_name="GameAssembly.dll")
        self.assertIn("rich_shared_struct_offsets", bundle2["summary"]["local_suggestion"]["ai_reasons"])

    def test_ai_prompt_pack_includes_shared_globals_and_ranks_best_hop1_neighbors(self) -> None:
        nodes = {
            "0x1000": {
                "id": "0x1000",
                "name": "SpeedHackDetector.Update",
                "hop": 0,
                "relation": "root",
                "strings": [],
                "imports": [],
                "globals": ["GlobalGameManager_TypeInfo (0x18500000)"],
                "offsets": ["0x48"],
                "pseudocode": "void SpeedHackDetector_Update() { /* ... */ }",
            }
        }
        # 6 noisy callers first
        for i in range(6):
            nid = f"0x200{i}"
            nodes[nid] = {
                "id": nid,
                "name": f"CallerNoise_{i}",
                "hop": 1,
                "relation": "caller",
                "strings": [],
                "imports": ["Sleep"],
                "globals": [],
                "offsets": [],
            }
        # High-signal callees at positions #7 and #8
        nodes["0x3001"] = {
            "id": "0x3001",
            "name": "SpeedHackDetector.CheckTime",
            "hop": 1,
            "relation": "callee",
            "strings": ["Speed hack detected!"],
            "imports": ["QueryPerformanceCounter"],
            "globals": ["GlobalGameManager_TypeInfo (0x18500000)"],
            "offsets": ["0x48"],
        }
        nodes["0x3002"] = {
            "id": "0x3002",
            "name": "ObscuredInt.InternalDecrypt",
            "hop": 1,
            "relation": "callee",
            "is_hub": True,
            "caller_count": 412,
            "strings": [],
            "imports": [],
            "globals": [],
            "offsets": [],
        }

        bundle = sd.build_context_bundle("0x1000", nodes, [], max_hops=2, binary_name="GameAssembly.dll")
        pack = sd.build_ai_prompt_pack(bundle)
        prompt = pack["prompt"]
        self.assertIn("Shared Globals:", prompt)
        self.assertIn("GlobalGameManager_TypeInfo", prompt)
        self.assertIn("SpeedHackDetector.CheckTime", prompt)
        self.assertIn("ObscuredInt.InternalDecrypt", prompt)
        self.assertIn("HUB", prompt)

    def test_custom_domain_pack_extends_scoring_and_resets_cleanly(self) -> None:
        pack_data = {
            "Audio / DSP": {
                "keywords": ["fmod", "wwise", "reverb"],
                "short_prefix": "aud",
                "weight": 1.0,
            }
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
            json.dump(pack_data, fh)
            path = fh.name
        try:
            info = sd.load_domain_pack(path)
            self.assertIn("Audio / DSP", info["domains_loaded"])
            hits = sd.score_landmark_text("FmodAudioMixer.SetReverb")
            self.assertIn("Audio / DSP", hits)
            sd.reset_domain_packs()
            hits_after = sd.score_landmark_text("FmodAudioMixer.SetReverb")
            self.assertNotIn("Audio / DSP", hits_after)
        finally:
            os.unlink(path)


class TestDemanglingAndDemoBundle(unittest.TestCase):
    def test_demangle_symbol_label_handles_msvc_and_itanium_offline(self) -> None:
        self.assertEqual(
            sd.demangle_symbol_label("?ApplyDamage@BattleUnit@@QEAAXM@Z"),
            "BattleUnit::ApplyDamage",
        )
        self.assertEqual(
            sd.demangle_symbol_label("_ZN10BattleUnit11ApplyDamageEf"),
            "BattleUnit::ApplyDamage",
        )
        # Plain / non-mangled names pass through untouched
        self.assertEqual(sd.demangle_symbol_label("SpeedHackDetector.Update"), "SpeedHackDetector.Update")

    def test_demo_bundle_emits_relation_and_shared_globals(self) -> None:
        bundle = sd.build_demo_bundle()
        self.assertIn("shared_globals", bundle["summary"])
        self.assertTrue(bundle["summary"]["shared_globals"])
        relations = {n["id"]: n.get("relation") for n in bundle["nodes"]}
        self.assertEqual(relations["0x140001420"], "root")
        self.assertEqual(relations["0x140001610"], "callee")
        self.assertEqual(relations["0x140001200"], "caller")


if __name__ == "__main__":
    unittest.main()

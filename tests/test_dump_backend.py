"""
Unit test suite for the zero-disassembler Dump Triage Backend (six_degrees_dump.py).
Covers il2cpp.cs / dump.cs / il2cpp.json / script.json / saved bundles / generic JSON,
keyword hunt ranking, structural triage context, and compact AI packet generation.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest

import six_degrees_dump as sdd


IL2CPP_CS_SAMPLE = """\
// Namespace: UnityEngine
public class MonoBehaviour // TypeDefIndex: 1
{
    public void Invoke(string methodName, float time) {} // 0x0000000180010000-0x0000000180010040
}

// Namespace: System.Security
public class SystemCheatHelper // TypeDefIndex: 2
{
    public void CheckSpeedHack() {} // 0x0000000180020000-0x0000000180020020
}

// Namespace: Limbus.Core
public interface IInit // TypeDefIndex: 10
{
    void Initialize(); // RVA: -1 Offset: -1 VA: 0x0
}

// Namespace: Limbus.Core
public class PlayerStats // TypeDefIndex: 50
{
    public int health; // 0x10
    public float stamina; // 0x14
    public void ApplyDamage(int amount) {} // 0x0000000180050100-0x0000000180050160
}

// Namespace: Limbus.Core
public class GlobalGameManager : MonoBehaviour, IInit // TypeDefIndex: 100
{
    // comment with stray } brace
    private const string TRICKY = "{{{ } // not a comment";
    [Range(1, 10)]
    public int maxPlayers; // 0x18
    private PlayerStats _stats; // 0x20
    public static int instanceCount; // 0x0

    public void InitEarly() {} // 0x0000000180100010-0x0000000180100050

    private sealed class <PlayLoginSceneSound>d__76 : IEnumerator<object> // TypeDefIndex: 101
    {
        private int <>1__state; // 0x10
        private bool MoveNext() {} // 0x0000000180100100-0x0000000180100180
        private void Dispose() {} // 0x0000000180100190-0x00000001801001A0
    }

    public void Awake() {} // 0x0000000180100200-0x0000000180100280
    public void OnSpeedHackDetected() {} // 0x0000000180100300-0x0000000180100340
}

// Namespace: Limbus.Core
public class BattleGameManager : GlobalGameManager // TypeDefIndex: 102
{
    public int turnLimit; // 0x28
    public void StartTurn() {} // 0x0000000180100500-0x0000000180100580
}

// Namespace: Limbus.Core
public class GenericRepo<T> : Dictionary<string, T>, IDisposable where T : class // TypeDefIndex: 103
{
    public void Clear() {} // 0x0000000180100700-0x0000000180100720
}
"""

DUMP_CS_SAMPLE = """\
// Namespace: Game.Combat
[Serializable]
public class DamageCalculator : MonoBehaviour // TypeDefIndex: 42
{
    // Fields
    [SerializeField]
    private float baseMultiplier; // 0x18
    public PlayerStats targetStats; // 0x20

    // Methods

    // RVA: 0x100500 Offset: 0xFF900 VA: 0x180100500
    [CompilerGenerated]
    public float ComputeDamage(int raw, bool crit) { }

    // RVA: 0x100600 Offset: 0xFFA00 VA: 0x180100600 Slot: 4
    public virtual void ResetState() { }
}

// Namespace: Game.Combat
public enum DamageType // TypeDefIndex: 43
{
    public int value__; // 0x0
    public const DamageType Physical = 0; // 0x0
}

// Namespace: Game.Combat
public class AlphaStub
{
    public bool IsEnabled() { } // 0x0000000180300000-0x0000000180300010
}
public class BetaStub
{
    public bool CanAttack() { } // 0x0000000180300000-0x0000000180300010
}
public class GammaStub
{
    public bool CheckSpeedHackFolded() { } // 0x0000000180300000-0x0000000180300010
}
public class DeltaStub
{
    public bool HasBuff() { } // 0x0000000180300000-0x0000000180300010
}
"""


def _write_temp(content: str, suffix: str) -> str:
    fh = tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False, encoding="utf-8")
    try:
        fh.write(content)
        return fh.name
    finally:
        fh.close()


class TestCSharpStubParsing(unittest.TestCase):
    def test_il2cpp_cs_nested_classes_fields_bases_and_derived(self) -> None:
        path = _write_temp(IL2CPP_CS_SAMPLE, ".cs")
        try:
            idx = sdd.load_dump(path)
            self.assertEqual(idx.format, "csharp_stub")

            ggm = idx.get_type("GlobalGameManager")
            self.assertIsNotNone(ggm)
            self.assertEqual(ggm.namespace, "Limbus.Core")
            self.assertEqual(ggm.bases, ["MonoBehaviour", "IInit"])

            field_map = {f.name: f for f in ggm.fields}
            self.assertIn("maxPlayers", field_map)
            self.assertEqual(field_map["maxPlayers"].type_name, "int")
            self.assertEqual(field_map["maxPlayers"].offset, "0x18")
            self.assertEqual(field_map["_stats"].type_name, "PlayerStats")
            self.assertEqual(field_map["_stats"].offset, "0x20")
            self.assertTrue(field_map["instanceCount"].is_static)

            # Nested class method must NOT bleed into GlobalGameManager
            self.assertEqual(idx.methods_by_va[0x180100100].full_name, "<PlayLoginSceneSound>d__76.MoveNext")
            self.assertEqual(idx.methods_by_va[0x180100200].full_name, "GlobalGameManager.Awake")
            self.assertEqual(idx.methods_by_va[0x180100300].full_name, "GlobalGameManager.OnSpeedHackDetected")

            # Generic base comma handling + where clause stripping
            repo = idx.get_type("GenericRepo<T>") or idx.get_type("GenericRepo")
            self.assertIsNotNone(repo)
            self.assertEqual(repo.bases, ["Dictionary<string, T>", "IDisposable"])
        finally:
            os.unlink(path)

    def test_dump_cs_rva_va_comments_attributes_enums_and_icf_aliases(self) -> None:
        path = _write_temp(DUMP_CS_SAMPLE, ".cs")
        try:
            idx = sdd.load_dump(path)
            self.assertEqual(idx.format, "csharp_stub")

            dc = idx.get_type("DamageCalculator")
            self.assertIsNotNone(dc)
            self.assertEqual(dc.namespace, "Game.Combat")
            self.assertEqual(dc.bases, ["MonoBehaviour"])
            self.assertEqual([f.name for f in dc.fields], ["baseMultiplier", "targetStats"])
            self.assertEqual(dc.fields[0].offset, "0x18")

            m_compute = idx.methods_by_va[0x180100500]
            self.assertEqual(m_compute.full_name, "DamageCalculator.ComputeDamage")
            self.assertEqual(idx.methods_by_va[0x180100600].full_name, "DamageCalculator.ResetState")

            dt = idx.get_type("DamageType")
            self.assertIsNotNone(dt)
            self.assertEqual(dt.kind, "enum")

            # 4 methods share 0x180300000 -> 3 ICF aliases
            icf_method = idx.methods_by_va[0x180300000]
            self.assertEqual(icf_method.aliases, 3)
            self.assertGreaterEqual(len(icf_method.alias_names), 3)
        finally:
            os.unlink(path)


class TestJsonAndBundleFormats(unittest.TestCase):
    def test_il2cpp_inspector_json(self) -> None:
        payload = {
            "addressMap": {
                "methodDefinitions": [
                    {
                        "virtualAddress": "0x1000",
                        "group": "Game.Combat/PlayerHealth",
                        "dotNetSignature": "System.Void TakeDamage(System.Int32 dmg)",
                    },
                    {
                        "virtualAddress": "0x2000",
                        "group": "mscorlib/System.String",
                        "dotNetSignature": "System.Boolean IsNullOrEmpty(System.String s)",
                    },
                ],
                "constructedGenericMethods": [
                    {
                        "virtualAddress": "0x3000",
                        "group": "Game.Inventory/Bag",
                        "signature": "Item GetFirst<Item>()",
                    }
                ],
                "typeInfoPointers": [
                    {"virtualAddress": "0x4000", "dotNetType": "Game.Combat.PlayerHealth"}
                ],
                "stringLiterals": [
                    {"virtualAddress": "0x5000", "string": "SpeedHack detected!"}
                ],
            }
        }
        path = _write_temp(json.dumps(payload), ".json")
        try:
            idx = sdd.load_dump(path, image_base=0x180000000)
            self.assertEqual(idx.format, "il2cpp_inspector")
            self.assertIn(0x180001000, idx.methods_by_va)
            self.assertEqual(idx.methods_by_va[0x180001000].full_name, "PlayerHealth.TakeDamage")
            self.assertIn(0x180003000, idx.methods_by_va)
            self.assertEqual(idx.strings[0x180005000], "SpeedHack detected!")
            self.assertIsNotNone(idx.get_type("PlayerHealth"))
        finally:
            os.unlink(path)

    def test_il2cpp_dumper_script_json(self) -> None:
        payload = {
            "ScriptMethod": [
                {"Address": 0x1000, "Name": "CombatManager$$ApplyHit", "Signature": "void CombatManager__ApplyHit()"},
                {"Address": 0x2000, "Name": "System.Net.Sockets.Socket$$Send", "Signature": "int Socket__Send()"},
            ],
            "ScriptMetadata": [
                {"Address": 0x9000, "Name": "CombatManager_TypeInfo"}
            ],
            "ScriptString": [
                {"Address": 0xA000, "Value": "Fatal network timeout"}
            ],
        }
        path = _write_temp(json.dumps(payload), ".json")
        try:
            idx = sdd.load_dump(path, image_base=0x180000000)
            self.assertEqual(idx.format, "il2cpp_dumper")
            self.assertEqual(idx.methods_by_va[0x180001000].type_name, "CombatManager")
            self.assertEqual(idx.methods_by_va[0x180001000].name, "ApplyHit")
            self.assertEqual(idx.strings[0x18000A000], "Fatal network timeout")
        finally:
            os.unlink(path)

    def test_generic_json_formats(self) -> None:
        dict_path = _write_temp(json.dumps({"0x180001234": "MyPlayer.Jump"}), ".json")
        list_path = _write_temp(json.dumps([{"address": "0x180005678", "name": "NetClient.Connect"}]), ".json")
        try:
            idx1 = sdd.load_dump(dict_path)
            self.assertEqual(idx1.format, "generic_json")
            self.assertEqual(idx1.methods_by_va[0x180001234].full_name, "MyPlayer.Jump")

            idx2 = sdd.load_dump(list_path)
            self.assertEqual(idx2.format, "generic_json")
            self.assertEqual(idx2.methods_by_va[0x180005678].full_name, "NetClient.Connect")
        finally:
            os.unlink(dict_path)
            os.unlink(list_path)

    def test_saved_bundle_loading_and_packet(self) -> None:
        bundle = {
            "schema": "six-degrees-ida/v1",
            "binary": "GameAssembly.dll",
            "root": "0x180100200",
            "summary": {
                "node_count": 3,
                "confidence": "high",
                "top_roles": [
                    {"domain": "Gameplay / Entity State", "probability": 0.85, "evidence": ["health", "ApplyDamage"]}
                ],
                "shared_offsets": [
                    {"offset": "0x18", "touched_by": ["GlobalGameManager.Awake", "PlayerStats.ApplyDamage"], "header_like": True}
                ],
                "shared_globals": [
                    {"global": "g_GameInstance (0x180900000)", "touched_by": ["GlobalGameManager.Awake"]}
                ],
                "local_suggestion": {
                    "suggested_name": "sd_game_awake_180100200",
                    "needs_ai": False,
                    "ai_reasons": [],
                },
            },
            "nodes": [
                {
                    "id": "0x180100200",
                    "name": "GlobalGameManager.Awake",
                    "hop": 0,
                    "relation": "root",
                    "imports": [],
                    "strings": ["Booting manager"],
                    "globals": ["g_GameInstance (0x180900000)"],
                    "pseudocode": "void Awake() { init_core(); }",
                },
                {
                    "id": "0x180050100",
                    "name": "PlayerStats.ApplyDamage",
                    "hop": 1,
                    "relation": "callee",
                    "imports": ["printf"],
                    "strings": ["Player health reached 0"],
                    "globals": [],
                },
            ],
        }
        path = _write_temp(json.dumps(bundle), ".json")
        try:
            idx = sdd.load_dump(path)
            self.assertEqual(idx.format, "saved_bundle")
            self.assertIn(0x180100200, idx.methods_by_va)

            pkt = sdd.build_dump_packet(idx.raw_bundle)
            self.assertEqual(pkt["schema"], "six-degrees-ai-prompt/v1")
            self.assertEqual(pkt["mode"], "saved_bundle")
            self.assertIn("GlobalGameManager.Awake", pkt["prompt"])
            self.assertIn("Gameplay / Entity State", pkt["prompt"])
            self.assertLessEqual(pkt["estimated_tokens"], 700)
        finally:
            os.unlink(path)


class TestHuntAndTriageContext(unittest.TestCase):
    def setUp(self) -> None:
        self.cs_path = _write_temp(IL2CPP_CS_SAMPLE, ".cs")
        self.dump_path = _write_temp(DUMP_CS_SAMPLE, ".cs")
        self.idx = sdd.load_dump(self.cs_path)
        self.dump_idx = sdd.load_dump(self.dump_path)

    def tearDown(self) -> None:
        os.unlink(self.cs_path)
        os.unlink(self.dump_path)

    def test_hunt_app_code_priority_and_penalties(self) -> None:
        res = self.idx.hunt("speedhack", top=10)
        self.assertEqual(res["schema"], "six-degrees-dump-hunt/v1")
        self.assertGreaterEqual(len(res["matches"]), 2)
        top_hit = res["matches"][0]
        # App-code Limbus.Core must outrank System.Security
        self.assertEqual(top_hit["name"], "GlobalGameManager.OnSpeedHackDetected")
        self.assertEqual(top_hit["namespace"], "Limbus.Core")
        self.assertEqual(top_hit["va"], "0x180100300")
        self.assertTrue(top_hit["next_step"])

        # Group filter narrows results
        sys_only = self.idx.hunt("speedhack", group_filter="System.Security")
        self.assertEqual(len(sys_only["matches"]), 1)
        self.assertEqual(sys_only["matches"][0]["namespace"], "System.Security")

    def test_hunt_icf_alias_tracking_and_penalty(self) -> None:
        res = self.dump_idx.hunt("speedhack", top=10)
        self.assertEqual(res["matches"][0]["va"], "0x180300000")
        self.assertEqual(res["matches"][0]["icf_aliases"], 3)

    def test_hunt_matches_fields_and_types(self) -> None:
        res = self.idx.hunt("stamina", top=5)
        self.assertTrue(any(m["kind"] == "field" and m["name"] == "stamina" for m in res["matches"]))

    def test_triage_context_by_va_method_and_class(self) -> None:
        # 1. By hex VA string
        ctx_va = self.idx.triage_context("0x180100200")
        self.assertEqual(ctx_va["schema"], "six-degrees-dump-context/v1")
        self.assertTrue(ctx_va["found"])
        self.assertFalse(ctx_va["call_graph_available"])
        self.assertEqual(ctx_va["target"]["full_name"], "GlobalGameManager.Awake")
        self.assertEqual(ctx_va["type_info"]["bases"], ["MonoBehaviour", "IInit"])
        self.assertIn("BattleGameManager", ctx_va["type_info"]["derived_types"])
        sibling_names = [s["name"] for s in ctx_va["type_info"]["sibling_methods"]]
        self.assertIn("InitEarly", sibling_names)
        self.assertIn("OnSpeedHackDetected", sibling_names)
        self.assertNotIn("Awake", sibling_names)
        self.assertIn("--backend ida", ctx_va["recommended_next_command"])
        self.assertIn("0x180100200", ctx_va["recommended_next_command"])

        # 2. By int VA
        ctx_int = self.idx.triage_context(0x180100200)
        self.assertEqual(ctx_int["target"]["full_name"], "GlobalGameManager.Awake")

        # 3. By ClassName.MethodName
        ctx_meth = self.idx.triage_context("GlobalGameManager.OnSpeedHackDetected")
        self.assertEqual(ctx_meth["target"]["va"], "0x180100300")

        # 4. By ClassName -> includes referenced_by_types
        ctx_cls = self.idx.triage_context("PlayerStats")
        self.assertTrue(ctx_cls["found"])
        self.assertEqual(ctx_cls["target"]["kind"], "type")
        ref_owners = [r["type"] for r in ctx_cls["type_info"]["referenced_by_types"]]
        self.assertIn("GlobalGameManager", ref_owners)
        self.assertIn("0x180050100", ctx_cls["recommended_next_command"])

    def test_build_dump_packet_compact_for_hunt_and_context(self) -> None:
        hunt_res = self.idx.hunt("speedhack")
        hunt_pkt = sdd.build_dump_packet(hunt_res, max_chars=2400)
        self.assertEqual(hunt_pkt["schema"], "six-degrees-ai-prompt/v1")
        self.assertEqual(hunt_pkt["mode"], "dump_hunt")
        self.assertLessEqual(len(hunt_pkt["prompt"]), 2400)
        self.assertLessEqual(hunt_pkt["estimated_tokens"], 600)
        self.assertIn("GlobalGameManager.OnSpeedHackDetected", hunt_pkt["prompt"])

        ctx_res = self.idx.triage_context("GlobalGameManager.Awake")
        ctx_pkt = sdd.build_dump_packet(ctx_res, max_chars=2400)
        self.assertEqual(ctx_pkt["schema"], "six-degrees-ai-prompt/v1")
        self.assertEqual(ctx_pkt["mode"], "dump_context")
        self.assertLessEqual(len(ctx_pkt["prompt"]), 2400)
        self.assertLessEqual(ctx_pkt["estimated_tokens"], 600)
        self.assertIn("call_graph_available=False", ctx_pkt["prompt"])
        self.assertIn("0x180100200", ctx_pkt["prompt"])
        self.assertIn("sixdeg.py context --backend ida", ctx_pkt["prompt"])

    def test_unknown_target_and_saved_map_hunt_packets(self) -> None:
        missing = self.idx.triage_context("NonExistentClass.MissingMethod")
        self.assertFalse(missing["found"])
        self.assertFalse(missing["call_graph_available"])
        self.assertIsNone(missing["recommended_next_command"])

        map_bundle = {
            "schema": "six-degrees-ida-map/v1",
            "binary": "GameAssembly.dll",
            "summary": {"mapped_functions_total": 12, "solved_locally_count": 9, "needs_ai_count": 3},
            "top_by_domain": {
                "Networking / Protocol": [
                    {"id": "0x180400100", "name": "sub_180400100", "confidence": "high"}
                ]
            },
        }
        map_pkt = sdd.build_dump_packet(map_bundle)
        self.assertEqual(map_pkt["mode"], "saved_bundle")
        self.assertIn("0x180400100", map_pkt["prompt"])

        hunt_bundle = {
            "schema": "six-degrees-hunt/v1",
            "binary": "GameAssembly.dll",
            "keywords": ["damage"],
            "anchors_found": 2,
            "total_functions_reached": 5,
            "top_functions": [{"id": "0x180500200", "name": "sub_180500200", "score": 3.5, "anchor_hits": 2}],
        }
        hunt_pkt = sdd.build_dump_packet(hunt_bundle)
        self.assertEqual(hunt_pkt["mode"], "saved_bundle")
        self.assertIn("0x180500200", hunt_pkt["prompt"])


if __name__ == "__main__":
    unittest.main()

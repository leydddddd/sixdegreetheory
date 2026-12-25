"""
Step 4.1 hardening test suite (TDD):
1. Instruction-role & 1-step taint offset filter (IDA & Ghidra, x86/x64 & ARM64)
2. Resolvable indirects & indirect_cliff node markers + prompt pack tags
3. Pluggable runtime ABI descriptors (built-ins, custom JSON, vtable_slot_index)
4. Uniform multi-channel hub/IDF/boilerplate/ICF filtering & calibrated needs_ai
5. Cross-backend resource-budget (BUDGETS, iter_capped, large-binary guard) & exec scope safety
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest

import six_degrees_ida as sd

try:
    from tests.fakes import make_callbacks
except ImportError:
    from fakes import make_callbacks


class TestOffsetFilterAndTaint(unittest.TestCase):
    def test_skips_call_jmp_blr_br_lines(self) -> None:
        lines = [
            "call qword ptr [rax+3C8h]",
            "CALL qword ptr [RAX + 0x3c8]",
            "jmp qword ptr [rcx+10h]",
            "blr x8",
            "br x9",
            "mov edx, [rcx+28h]",
        ]
        facts = sd.extract_offset_facts(lines)
        self.assertEqual(facts["offsets"], {"0x28"})
        self.assertEqual(facts["vtable_slots"], set())

    def test_skips_tls_scaled_indices_and_stack_frame_rip_bases(self) -> None:
        lines = [
            "mov rax, gs:[60h]",
            "mov rax, qword ptr fs:[rcx+18h]",
            "mov eax, [rbx+rcx*4+20h]",
            "MOV EAX,dword ptr [RBX + RCX*8 + 0x30]",
            "mov rdx, [rax+rsi*2+10h]",
            "ldr x0, [x1, x2, lsl #3]",
            "mov rax, [rsp+40h]",
            "mov rcx, [rbp+20h]",
            "mov eax, [esp+14h]",
            "mov eax, [ebp+10h]",
            "mov rax, [rip+100h]",
            "ldr x0, [sp, #0x20]",
            "ldr x1, [x29, #0x18]",
            "ldr w2, [wsp, #0x8]",
            "ldr x3, [fp, #0x10]",
            "mov eax, [rdi+34h]",
        ]
        facts = sd.extract_offset_facts(lines)
        self.assertEqual(facts["offsets"], {"0x34"})

    def test_one_step_taint_and_clearing_in_ida_and_ghidra_dialects(self) -> None:
        ida_lines = [
            "mov rax, [rcx]",
            "mov rdx, [rax+530h]",
            "call qword ptr [rax+3C8h]",
            "mov r8, [rcx+20h]",
            "lea rax, [rbx+10h]",
            "mov r9, [rax+40h]",
        ]
        ida_facts = sd.extract_offset_facts(ida_lines)
        self.assertEqual(ida_facts["vtable_slots"], {"0x530"})
        self.assertEqual(ida_facts["offsets"], {"0x20", "0x10", "0x40"})

        ghidra_lines = [
            "MOV RAX,qword ptr [RCX]",
            "MOV RDX,qword ptr [RAX + 0x530]",
            "CALL qword ptr [RAX + 0x3c8]",
            "MOV R8,qword ptr [RCX + 0x20]",
            "XOR EAX,EAX",
            "MOV R9,qword ptr [RAX + 0x40]",
        ]
        ghidra_facts = sd.extract_offset_facts(ghidra_lines)
        self.assertEqual(ghidra_facts["vtable_slots"], {"0x530"})
        self.assertEqual(ghidra_facts["offsets"], {"0x20", "0x40"})

    def test_taint_register_family_canonicalization_and_arm64(self) -> None:
        lines = [
            "mov rax, [rcx+0]",
            "mov edx, [eax+108h]",
            "add rax, 8",
            "mov ecx, [rax+1Ch]",
            "ldr x8, [x0]",
            "ldr x9, [w8, #0x48]",
            "ldr x8, [x1, #0x14]",
            "ldr x10, [x8, #0x24]",
        ]
        facts = sd.extract_offset_facts(lines)
        self.assertEqual(facts["vtable_slots"], {"0x108", "0x48"})
        self.assertEqual(facts["offsets"], {"0x1C", "0x14", "0x24"})

    def test_extract_offsets_from_disasm_wrapper_preserves_contract(self) -> None:
        self.assertEqual(sd.extract_offsets_from_disasm("MOV RDX,qword ptr [RCX + 0x48]"), {"0x48"})
        self.assertEqual(sd.extract_offsets_from_disasm("call qword ptr [rax+3C8h]"), set())


class TestClassifyCallSiteAndIndirectCliffs(unittest.TestCase):
    def test_classify_call_site_x86_and_arm64_both_dialects(self) -> None:
        self.assertEqual(sd.classify_call_site("call sub_140001000"), "direct")
        self.assertEqual(sd.classify_call_site("CALL FUN_140001000"), "direct")
        self.assertEqual(sd.classify_call_site("bl sub_1000"), "direct")

        self.assertEqual(sd.classify_call_site("jmp sub_140002000"), "tail_jmp")
        self.assertEqual(sd.classify_call_site("JMP FUN_140002000"), "tail_jmp")
        self.assertEqual(sd.classify_call_site("b sub_1000"), "tail_jmp")

        self.assertEqual(sd.classify_call_site("call qword ptr [rip+1234h]"), "rip_slot")
        self.assertEqual(sd.classify_call_site("CALL qword ptr [RIP + 0x1234]"), "rip_slot")
        self.assertEqual(sd.classify_call_site("call cs:off_18001234"), "rip_slot")
        self.assertEqual(sd.classify_call_site("call qword ptr [0x140008010]"), "rip_slot")

        self.assertEqual(sd.classify_call_site("call qword ptr [rax+3C8h]"), "indirect_mem")
        self.assertEqual(sd.classify_call_site("CALL qword ptr [RAX + 0x3c8]"), "indirect_mem")

        self.assertEqual(sd.classify_call_site("call rax"), "indirect_reg")
        self.assertEqual(sd.classify_call_site("CALL R12"), "indirect_reg")
        self.assertEqual(sd.classify_call_site("blr x8"), "indirect_reg")
        self.assertEqual(sd.classify_call_site("br x16"), "indirect_reg")

        self.assertEqual(sd.classify_call_site("mov rax, rbx"), "none")
        self.assertEqual(sd.classify_call_site("jne loc_140001020"), "none")
        self.assertEqual(sd.classify_call_site("jmp qword ptr [rax+rcx*8]"), "none")

    def test_khop_graph_preserves_edge_types_and_indirect_cliff_markers(self) -> None:
        graph = {
            0x1000: {
                "name": "Player.Update",
                "callees": [0x2000, 0x3000, 0x4000],
                "callee_edge_types": {0x2000: "slot_call", 0x3000: "tail_call"},
                "indirect_cliffs": 2,
                "indirect_sites": ["0x1010", "0x1044"],
            },
            0x2000: {"name": "SlotTarget", "imports": ["WSASend"], "import_xrefs": {"WSASend": 1}},
            0x3000: {"name": "TailTarget", "indirect_cliffs": 1, "indirect_sites": ["0x3018"]},
            0x4000: {"name": "NormalTarget"},
        }
        get_facts, get_name = make_callbacks(graph)
        bundle = sd._extract_khop_graph(0x1000, get_facts, get_name, binary_name="game.exe", max_hops=1)

        edges_by_pair = {(e["from"], e["to"]): e["type"] for e in bundle["edges"]}
        self.assertEqual(edges_by_pair[("0x1000", "0x2000")], "slot_call")
        self.assertEqual(edges_by_pair[("0x1000", "0x3000")], "tail_call")
        self.assertEqual(edges_by_pair[("0x1000", "0x4000")], "calls")

        nodes_by_id = {n["id"]: n for n in bundle["nodes"]}
        self.assertEqual(nodes_by_id["0x1000"]["indirect_cliffs"], 2)
        self.assertEqual(nodes_by_id["0x1000"]["indirect_sites"], ["0x1010", "0x1044"])
        self.assertEqual(nodes_by_id["0x3000"]["indirect_cliffs"], 1)

        pack = sd.build_ai_prompt_pack(bundle)
        self.assertIn("CLIFF:1", pack["prompt"])
        self.assertIn("Indirect Cliffs", pack["prompt"])


class TestAbiProfiles(unittest.TestCase):
    def tearDown(self) -> None:
        sd.reset_abi_profiles()

    def test_builtin_abi_profiles_and_slot_index(self) -> None:
        self.assertEqual(sd.get_active_abi_profile(), "ptr8_generic")

        gen = sd.vtable_slot_index(0x18)
        self.assertEqual(gen, {"slot": 3, "role": None, "confidence": "heuristic_slot"})

        sd.set_active_abi_profile("msvc_cpp")
        self.assertEqual(sd.get_active_abi_profile(), "msvc_cpp")
        self.assertEqual(
            sd.vtable_slot_index(0x18),
            {"slot": 3, "role": None, "confidence": "verified_abi"},
        )
        # Misaligned offset falls back to heuristic_slot with slot=None
        self.assertEqual(
            sd.vtable_slot_index(0x14),
            {"slot": None, "role": None, "confidence": "heuristic_slot"},
        )

        # Rust dyn Trait 3-slot header
        self.assertEqual(
            sd.vtable_slot_index(0x0, "rust_dyn"),
            {"slot": 0, "role": "drop_in_place", "confidence": "verified_abi"},
        )
        self.assertEqual(
            sd.vtable_slot_index(0x8, "rust_dyn"),
            {"slot": 1, "role": "size", "confidence": "verified_abi"},
        )
        self.assertEqual(
            sd.vtable_slot_index(0x10, "rust_dyn"),
            {"slot": 2, "role": "align", "confidence": "verified_abi"},
        )
        self.assertEqual(
            sd.vtable_slot_index(0x18, "rust_dyn"),
            {"slot": 3, "role": None, "confidence": "verified_abi"},
        )

        # IL2CPP v39 never guesses a table_base_offset
        self.assertEqual(
            sd.vtable_slot_index(0x3C8, "il2cpp_v39"),
            {"slot": None, "role": None, "confidence": "heuristic_slot"},
        )

    def test_load_custom_abi_profile_and_context_bundle_summary(self) -> None:
        custom = {
            "custom_vtable": {
                "slot_stride": 8,
                "header_slots": ["rtti"],
                "table_base_offset": 8,
                "verified_when_aligned": True,
            }
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
            json.dump(custom, fh)
            path = fh.name
        try:
            loaded = sd.load_abi_profile(path)
            self.assertEqual(loaded, ["custom_vtable"])
            sd.set_active_abi_profile("custom_vtable")
            self.assertEqual(
                sd.vtable_slot_index(0x8),
                {"slot": 0, "role": "rtti", "confidence": "verified_abi"},
            )

            nodes = {
                "0x1000": {
                    "id": "0x1000",
                    "name": "sub_1000",
                    "hop": 0,
                    "relation": "root",
                    "is_hub": False,
                    "strings": [],
                    "imports": [],
                    "offsets": [],
                    "vtable_slots": ["0x8", "0x18"],
                },
                "0x2000": {
                    "id": "0x2000",
                    "name": "HubFn",
                    "hop": 1,
                    "relation": "callee",
                    "is_hub": True,
                    "strings": [],
                    "imports": [],
                    "offsets": [],
                    "vtable_slots": ["0x998"],
                },
            }
            bundle = sd.build_context_bundle("0x1000", nodes, [], max_hops=1, binary_name="app.exe")
            self.assertEqual(bundle["summary"]["abi_profile"], "custom_vtable")
            slot_offsets = [v["offset"] for v in bundle["summary"]["vtable_slots"]]
            self.assertIn("0x8", slot_offsets)
            self.assertIn("0x18", slot_offsets)
            self.assertNotIn("0x998", slot_offsets)
        finally:
            os.unlink(path)


class TestUniformMultiChannelFiltering(unittest.TestCase):
    def test_boilerplate_strings_filtered_and_ranked_last(self) -> None:
        self.assertTrue(sd.is_boilerplate_string("%d %s"))
        self.assertTrue(sd.is_boilerplate_string("{0}: {1:0.00}"))
        self.assertTrue(sd.is_boilerplate_string("ok:%d"))
        self.assertFalse(sd.is_boilerplate_string("error: %s"))
        self.assertFalse(sd.is_boilerplate_string("Socket connect failed"))

        trimmed = sd._rank_and_trim_facts(
            imports=[],
            import_xrefs={},
            strings=["%d %s", "{0} {1}", "err: %s", "save_file.json"],
            globals_touched=[],
            offsets=[],
            max_strings=2,
        )
        self.assertEqual(trimmed["strings"], ["save_file.json", "err: %s"])

        nodes = {
            "0x1000": {
                "id": "0x1000",
                "name": "sub_1000",
                "hop": 0,
                "relation": "root",
                "strings": ["%d %s", "{0}: {1:N2}"],
                "imports": [],
            }
        }
        roles = sd.compute_probabilistic_roles(nodes)
        self.assertEqual(roles[0]["domain"], "Unknown / Pure Logic")

    def test_icf_aliases_ge_3_contributes_no_symbol_name_evidence(self) -> None:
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
                "name": "SocketManager.SendPacket",
                "hop": 1,
                "relation": "callee",
                "icf_aliases": 4,
                "strings": [],
                "imports": [],
            },
        }
        roles = sd.compute_probabilistic_roles(nodes)
        self.assertEqual(roles[0]["domain"], "Unknown / Pure Logic")

    def test_hub_and_ubiquitous_globals_excluded_and_needs_ai_calibrated(self) -> None:
        nodes = {
            "0x1000": {
                "id": "0x1000",
                "name": "sub_1000",
                "hop": 0,
                "relation": "root",
                "is_hub": False,
                "strings": [],
                "imports": ["CreateFileW"],
                "import_xrefs": {"CreateFileW": 1},
                "offsets": ["0x20"],
                "globals": ["g_Singleton (0x180000)", "g_SaveCfg (0x180008)"],
                "global_xrefs": {"g_Singleton (0x180000)": 64, "g_SaveCfg (0x180008)": 3},
            },
            "0x2000": {
                "id": "0x2000",
                "name": "WriteSaveFile",
                "hop": 1,
                "relation": "callee",
                "is_hub": False,
                "strings": [],
                "imports": [],
                "offsets": ["0x20"],
                "globals": ["g_Singleton (0x180000)", "g_SaveCfg (0x180008)"],
                "global_xrefs": {"g_Singleton (0x180000)": 64, "g_SaveCfg (0x180008)": 3},
            },
            # Hub node touching 3 non-header offsets & a hub-only global should NOT pollute bundle or trigger needs_ai
            "0x3000": {
                "id": "0x3000",
                "name": "il2cpp_runtime_class_init_0",
                "hop": 1,
                "relation": "callee",
                "is_hub": True,
                "strings": [],
                "imports": [],
                "offsets": ["0x40", "0x48", "0x50"],
                "globals": ["g_HubOnly (0x180010)"],
                "global_xrefs": {"g_HubOnly (0x180010)": 5},
            },
            "0x3001": {
                "id": "0x3001",
                "name": "RuntimeHelper",
                "hop": 1,
                "relation": "callee",
                "is_hub": True,
                "strings": [],
                "imports": [],
                "offsets": ["0x40", "0x48", "0x50"],
                "globals": ["g_HubOnly (0x180010)"],
                "global_xrefs": {"g_HubOnly (0x180010)": 5},
            },
        }
        bundle = sd.build_context_bundle("0x1000", nodes, [], max_hops=1, binary_name="game.dll")
        shared_offs = {o["offset"] for o in bundle["summary"]["shared_offsets"]}
        self.assertEqual(shared_offs, {"0x20"})

        shared_globs = [g["global"] for g in bundle["summary"]["shared_globals"]]
        self.assertEqual(shared_globs, ["g_SaveCfg (0x180008)"])

        ubiq = [u["global"] for u in bundle["summary"]["ubiquitous_globals"]]
        self.assertIn("g_Singleton (0x180000)", ubiq)

        self.assertNotIn("rich_shared_struct_offsets", bundle["summary"]["local_suggestion"]["ai_reasons"])

    def test_c99_float_math_tokens_and_shared_offset_priority(self) -> None:
        nodes = {
            "0x1000": {
                "id": "0x1000", "name": "sub_1000", "hop": 0, "relation": "root",
                "is_hub": False, "strings": [], "imports": [], "offsets": ["0x10", "0x18"], "globals": [],
            },
            "0x2000": {
                "id": "0x2000", "name": "sub_2000", "hop": 1, "relation": "callee",
                "is_hub": False, "strings": ["sqrtf"], "imports": [], "offsets": ["0x10", "0x18"], "globals": [],
            },
        }
        # Add 10 filler nodes (>10 nodes total) where one filler touches a single-function offset 0x20
        for i in range(10):
            nid = f"0x{3000 + i:X}"
            nodes[nid] = {
                "id": nid, "name": f"sub_{3000 + i:X}", "hop": 2, "relation": "callee",
                "is_hub": False, "strings": [], "imports": [],
                "offsets": ["0x20"] if i == 0 else [], "globals": [],
            }
        bundle = sd.build_context_bundle("0x1000", nodes, [], max_hops=2, binary_name="native.exe")
        domains = [r["domain"] for r in bundle["summary"]["top_roles"]]
        self.assertIn("Math / Physics / Transform", domains)
        # Multi-function shared offsets (+0x10, +0x18) must sort ahead of single-function +0x20
        ordered_offs = [o["offset"] for o in bundle["summary"]["shared_offsets"]]
        self.assertLess(ordered_offs.index("0x10"), ordered_offs.index("0x20"))
        self.assertLess(ordered_offs.index("0x18"), ordered_offs.index("0x20"))


class TestResourceBudgetsAndScopeSafety(unittest.TestCase):
    def tearDown(self) -> None:
        sd.clear_symbol_overlay()

    def test_iter_capped_does_not_pull_past_cap(self) -> None:
        pulled = []

        def gen():
            for i in range(10):
                if i >= 3:
                    raise AssertionError("pulled item cap + 1")
                pulled.append(i)
                yield i

        out = list(sd.iter_capped(gen(), 3))
        self.assertEqual(out, [0, 1, 2])
        self.assertEqual(pulled, [0, 1, 2])
        self.assertEqual(list(sd.iter_capped([1, 2], 0)), [])

    def test_resolve_scan_strings_large_binary_guard(self) -> None:
        sd.clear_symbol_overlay()
        large = sd.BUDGETS["large_binary_bytes"] + 1
        self.assertFalse(sd._resolve_scan_strings(None, binary_size=large, strings_cache_ready=False))
        self.assertTrue(sd._resolve_scan_strings(None, binary_size=large, strings_cache_ready=True))
        self.assertTrue(sd._resolve_scan_strings(True, binary_size=large, strings_cache_ready=False))
        self.assertTrue(sd._resolve_scan_strings(None, binary_size=1024, strings_cache_ready=False))

    def test_single_namespace_exec_safety(self) -> None:
        src_path = os.path.abspath(sd.__file__)
        with open(src_path, "r", encoding="utf-8") as fh:
            src = fh.read()
        ns: dict = {}
        exec(compile(src, src_path, "exec"), ns)
        bundle = ns["build_demo_bundle"]()
        self.assertEqual(bundle["schema"], "six-degrees-ida/v1")

    def test_is_plausible_string_rejects_utf16_ascii_mojibake(self) -> None:
        # "user32.dll" and "CrashReport" misdecoded as UTF-16-LE (seen on BlueArchive stress test)
        self.assertFalse(sd.is_plausible_string("\u7375\u7265\u3233\u642e\u6c6c"))
        self.assertFalse(sd.is_plausible_string("\u7243\u7361\u5268\u7065\u726f\u6574"))
        # Real ASCII and normal strings remain accepted
        self.assertTrue(sd.is_plausible_string("user32.dll"))
        self.assertTrue(sd.is_plausible_string("CrashReporter_SendStartupInfo"))

    def test_hunt_caps_named_symbols_scan_budget(self) -> None:
        from tests.fakes import FakeBackend

        pulled = []

        class _HugeNamesBackend(FakeBackend):
            def iter_named_symbols(self):
                for i in range(50):
                    pulled.append(i)
                    yield (0x1000 + i * 4, f"UnrelatedFunc_{i}")

        orig_cap = sd.BUDGETS["max_named_symbols_scan"]
        try:
            sd.BUDGETS["max_named_symbols_scan"] = 7
            backend = _HugeNamesBackend(graph={})
            sd.hunt_keyword_neighborhood(backend, "socket", scan_strings=False)
            self.assertEqual(len(pulled), 7)
        finally:
            sd.BUDGETS["max_named_symbols_scan"] = orig_cap

    def test_clean_import_name_demangles_cpp_exports(self) -> None:
        import six_degrees_ghidra as sdg
        import six_degrees_ida as sdi

        mangled = "?Baselib_SystemSemaphore_Acquire@il2cpp_baselib@@YAXUBaselib_SystemSemaphore_Handle@1@@Z"
        self.assertEqual(sdi._ida_clean_import_name(mangled), "il2cpp_baselib::Baselib_SystemSemaphore_Acquire")
        self.assertEqual(sdg._clean_import_name(mangled), "il2cpp_baselib::Baselib_SystemSemaphore_Acquire")

    def test_root_thunk_passthrough_promotes_real_target(self) -> None:
        from tests.fakes import FakeBackend

        graph = {
            0x1000: {
                "name": "il2cpp_gchandle_new",
                "is_thunk": True,
                "callees": [0x2000],
                "callee_edge_types": {0x2000: "tail_call"},
                "callers": [],
                "pseudocode": "return il2cpp_gchandle_new_0();",
            },
            0x2000: {
                "name": "il2cpp_gchandle_new_0",
                "callees": [0x3000],
                "callers": [0x1000],
                "globals": ["g_GcHandleTable (0x9000)"],
                "pseudocode": "uint32_t il2cpp_gchandle_new_0(void* obj) { return alloc_handle(obj); }",
            },
            0x3000: {
                "name": "sub_3000",
                "callees": [],
                "callers": [0x2000],
                "imports": ["malloc"],
                "import_xrefs": {"malloc": 2},
            },
        }
        backend = FakeBackend(graph=graph, binary_name="GameAssembly.dll")
        bundle = sd.extract_khop(backend, 0x1000, max_hops=2)
        self.assertEqual(bundle["root"], "0x2000")
        self.assertEqual(bundle["resolved_from_thunk"], {"id": "0x1000", "name": "il2cpp_gchandle_new"})
        self.assertEqual(sd.validate_bundle_schema(bundle), [])
        root_node = next(n for n in bundle["nodes"] if n["id"] == "0x2000")
        self.assertIn("alloc_handle", root_node["pseudocode"])
        self.assertFalse(root_node["is_hub"])
        pkt = sd.build_ai_prompt_pack(bundle)
        self.assertIn("via thunk il2cpp_gchandle_new", pkt["prompt"])

        # Can also opt out explicitly
        raw_bundle = sd.extract_khop(backend, 0x1000, follow_root_thunk=False)
        self.assertEqual(raw_bundle["root"], "0x1000")

    def test_hunt_filters_ida_auto_string_data_labels_but_keeps_real_functions(self) -> None:
        from tests.fakes import FakeBackend

        self.assertTrue(sd.is_auto_string_label("aSystemNetHttpD"))
        self.assertTrue(sd.is_auto_string_label("aSocketaddress"))
        self.assertTrue(sd.is_auto_string_label("asc_18001234"))
        self.assertFalse(sd.is_auto_string_label("WSASend"))
        self.assertFalse(sd.is_auto_string_label("s_SocketManager"))

        graph = {
            0x1000: {"name": "aSocketFunc", "callers": [0x2000], "callees": []},
            0x2000: {"name": "sub_2000", "callers": [], "callees": [0x1000]},
        }
        backend = FakeBackend(
            graph=graph,
            named_symbols=[
                (0x9000, "aSystemNetHttpD"),  # data label (not a function) -> must be skipped
                (0x9010, "aSocketaddress"),   # data label -> must be skipped
                (0x1000, "aSocketFunc"),      # actual function entry -> must be kept!
            ],
            xref_counts={0x9000: 1, 0x9010: 1, 0x1000: 1},
            string_callers={0x9000: [0x2000], 0x9010: [0x2000]},
        )
        res = sd.hunt_keyword_neighborhood(backend, "socket,http", scan_strings=False)
        labels = [a["label"] for a in res["anchors"]]
        self.assertNotIn("aSystemNetHttpD", labels)
        self.assertNotIn("aSocketaddress", labels)
        self.assertIn("aSocketFunc", labels)


if __name__ == "__main__":
    unittest.main()

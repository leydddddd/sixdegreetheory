"""
Integration test suite for Step 4.5 — Zero-Dependency Local Web Workbench
(`six_degrees_web.py` + `visualizer/index.html`).
"""

from __future__ import annotations

import contextlib
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

import six_degrees_core as core
import six_degrees_dump as sdd
import six_degrees_web as web
import sixdeg


SAMPLE_CS = """\
// Namespace: Game.Combat
public class PlayerStats // TypeDefIndex: 10
{
    public int health; // 0x10
    public float armor; // 0x14
    public void ApplyDamage(int amount) {} // 0x0000000180050100-0x0000000180050160
    public void Heal(int amount) {} // 0x0000000180050200-0x0000000180050240
}

// Namespace: Game.Security
public class SpeedHackDetector // TypeDefIndex: 20
{
    public void OnSpeedHackDetected() {} // 0x0000000180100300-0x0000000180100340
}
"""


def _http_request(url: str, method: str = "GET", json_body: dict | None = None):
    data = None
    headers = {}
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, dict(resp.headers), resp.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        with err:
            return err.code, dict(err.headers), err.read().decode("utf-8")


class TestWebWorkbench(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = self._tmp.name

        # Populate workspace with bundles, dump, binary, domain pack, and skipped .git file
        self.khop_bundle = core.build_demo_bundle()
        self.map_bundle = {
            "schema": "six-degrees-ida-map/v1",
            "binary": "target.i64",
            "max_hops": 2,
            "unnamed_only": True,
            "summary": {
                "seeds_used": 3,
                "mapped_functions_total": 2,
                "solved_locally_count": 1,
                "needs_ai_count": 1,
                "segment_breakdown": {".text": 2},
                "domain_candidate_counts": {"Networking / Protocol": 2},
            },
            "top_by_domain": {
                "Networking / Protocol": [
                    {
                        "id": "0x180200100",
                        "name": "sub_180200100",
                        "segment": ".text",
                        "probability": 0.91,
                        "confidence": "high",
                        "evidence": ["api:WSASend (1-hop)"],
                        "suggested_name": "net_sub_180200100",
                        "solved_locally": True,
                        "needs_ai": False,
                    }
                ]
            },
        }
        self.hunt_bundle = {
            "schema": "six-degrees-hunt/v1",
            "binary": "target.i64",
            "keywords": ["socket"],
            "anchors_found": 1,
            "anchors": [{"ea": "0x180001000", "kind": "symbol", "label": "WSASend", "xref_count": 2}],
            "total_functions_reached": 1,
            "shared_globals": [],
            "shared_offsets": [],
            "top_functions": [
                {"id": "0x180200100", "name": "sub_180200100", "segment": ".text", "score": 2.5, "anchor_hits": 1, "evidence": ["symbol:WSASend (1-hop)"]}
            ],
        }

        with open(os.path.join(self.ws, "demo_khop.json"), "w", encoding="utf-8") as fh:
            json.dump(self.khop_bundle, fh)
        os.makedirs(os.path.join(self.ws, "reports"), exist_ok=True)
        with open(os.path.join(self.ws, "reports", "subsystems_map.json"), "w", encoding="utf-8") as fh:
            json.dump(self.map_bundle, fh)
        with open(os.path.join(self.ws, "reports", "socket_hunt.json"), "w", encoding="utf-8") as fh:
            json.dump(self.hunt_bundle, fh)
        with open(os.path.join(self.ws, "il2cpp.cs"), "w", encoding="utf-8") as fh:
            fh.write(SAMPLE_CS)
        with open(os.path.join(self.ws, "custom_domains.json"), "w", encoding="utf-8") as fh:
            json.dump({"domains": {"Telemetry": ["metric", "analytics"]}}, fh)

        git_dir = os.path.join(self.ws, ".git")
        os.makedirs(git_dir, exist_ok=True)
        with open(os.path.join(git_dir, "ignored_bundle.json"), "w", encoding="utf-8") as fh:
            json.dump(self.khop_bundle, fh)

        # Outside file for path traversal test
        self._outside = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
        self._outside.write('{"secret": true}')
        self._outside.close()

        self.server = web.create_server(self.ws, host="127.0.0.1", port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        if os.path.exists(self._outside.name):
            os.unlink(self._outside.name)
        self._tmp.cleanup()

    def test_index_serves_dual_mode_html(self) -> None:
        status, headers, body = _http_request(f"{self.base_url}/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers.get("Content-Type", ""))
        self.assertIn("Copy AI Packet", body)
        self.assertIn("/api/workspace", body)
        self.assertIn("DEMO_BUNDLE", body)
        # Ensure zero external CDN dependencies
        self.assertNotIn("https://", body)
        self.assertNotIn("http://", body)

    def test_api_status_returns_backends_and_abi_profiles(self) -> None:
        status, _hdrs, body = _http_request(f"{self.base_url}/api/status")
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["workspace"], os.path.realpath(self.ws))
        self.assertTrue(payload["backends"]["dump"]["available"])
        self.assertIn("ida", payload["backends"])
        self.assertIn("ghidra", payload["backends"])
        self.assertEqual(payload["abi_profiles"], list(core.ABI_PROFILES.keys()))
        self.assertFalse(payload["session"]["active"])

    def test_api_workspace_discovers_bundles_and_dumps_and_skips_git(self) -> None:
        status, _hdrs, body = _http_request(f"{self.base_url}/api/workspace")
        self.assertEqual(status, 200)
        payload = json.loads(body)

        bundle_paths = {b["relpath"] for b in payload["bundles"]}
        self.assertIn("demo_khop.json", bundle_paths)
        self.assertIn("reports/subsystems_map.json", bundle_paths)
        self.assertIn("reports/socket_hunt.json", bundle_paths)
        self.assertNotIn(".git/ignored_bundle.json", bundle_paths)

        dump_paths = {d["relpath"] for d in payload["dumps"]}
        self.assertIn("il2cpp.cs", dump_paths)

        pack_paths = {p["relpath"] for p in payload["domain_packs"]}
        self.assertIn("custom_domains.json", pack_paths)

    def test_api_bundle_loads_and_blocks_path_traversal(self) -> None:
        status, _hdrs, body = _http_request(
            f"{self.base_url}/api/bundle?path=" + urllib.parse.quote("reports/subsystems_map.json")
        )
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertEqual(payload["schema"], "six-degrees-ida-map/v1")
        self.assertIn("Networking / Protocol", payload["packet"]["prompt"])
        self.assertGreater(payload["packet"]["estimated_tokens"], 0)
        self.assertIn("needs_ai", payload["packet"])

        # Relative traversal
        bad_status, _bh, bad_body = _http_request(
            f"{self.base_url}/api/bundle?path=" + urllib.parse.quote("../../outside.json")
        )
        self.assertIn(bad_status, (400, 403))
        self.assertIn("error", json.loads(bad_body))

        # Absolute outside path
        abs_status, _ah, abs_body = _http_request(
            f"{self.base_url}/api/bundle?path=" + urllib.parse.quote(self._outside.name)
        )
        self.assertIn(abs_status, (400, 403))
        self.assertIn("error", json.loads(abs_body))

    def test_api_packet_inline_and_workspace_path(self) -> None:
        st1, _h1, b1 = _http_request(
            f"{self.base_url}/api/packet",
            method="POST",
            json_body={"bundle": self.khop_bundle, "max_chars": 2400},
        )
        self.assertEqual(st1, 200)
        p1 = json.loads(b1)
        self.assertIn("mini_sim.exe", p1["prompt"])
        self.assertGreater(p1["estimated_tokens"], 0)
        self.assertIn("needs_ai", p1)

        st2, _h2, b2 = _http_request(
            f"{self.base_url}/api/packet",
            method="POST",
            json_body={"path": "reports/socket_hunt.json", "max_chars": 1200},
        )
        self.assertEqual(st2, 200)
        p2 = json.loads(b2)
        self.assertIn("0x180200100", p2["prompt"])
        self.assertGreater(p2["estimated_tokens"], 0)

    def test_api_dump_hunt_and_context_cache_dump_index(self) -> None:
        with mock.patch.object(sdd, "load_dump", wraps=sdd.load_dump) as m_load:
            st1, _h1, b1 = _http_request(
                f"{self.base_url}/api/dump/hunt",
                method="POST",
                json_body={"dump": "il2cpp.cs", "keywords": "damage", "top": 5, "save": True},
            )
            self.assertEqual(st1, 200)
            p1 = json.loads(b1)
            self.assertEqual(p1["data"]["schema"], "six-degrees-dump-hunt/v1")
            self.assertIn("ApplyDamage", p1["packet"]["prompt"])
            self.assertIsNotNone(p1["saved_path"])
            self.assertTrue(os.path.isfile(os.path.join(self.ws, p1["saved_path"])))

            # Second call on same dump reuses cached DumpIndex
            st2, _h2, b2 = _http_request(
                f"{self.base_url}/api/dump/context",
                method="POST",
                json_body={"dump": "il2cpp.cs", "target": "PlayerStats.ApplyDamage"},
            )
            self.assertEqual(st2, 200)
            p2 = json.loads(b2)
            self.assertEqual(p2["data"]["schema"], "six-degrees-dump-context/v1")
            self.assertTrue(p2["data"]["found"])
            self.assertIn("health", p2["packet"]["prompt"])
            self.assertEqual(m_load.call_count, 1)

    def test_warm_ida_session_reuse_switch_and_close(self) -> None:
        events: list[tuple[str, str]] = []

        class _FakeIdaModule:
            def __init__(self, binary_name: str) -> None:
                self.binary_name = binary_name
                self.abi = "ptr8_generic"

            def set_active_abi_profile(self, abi: str) -> None:
                self.abi = abi

            def reset_abi_profiles(self) -> None:
                self.abi = "ptr8_generic"

            def clear_symbol_overlay(self) -> None:
                pass

            def reset_domain_packs(self) -> None:
                pass

            def extract_khop_from_ida(self, ea: int, max_hops: int = 2, max_nodes: int = 35):
                b = core.build_demo_bundle()
                b["binary"] = os.path.basename(self.binary_name)
                b["root"] = f"0x{ea:X}"
                b["summary"]["abi_profile"] = self.abi
                return b

            def hunt_keyword_neighborhood_from_ida(self, keywords, top_functions=15, group_filter=None):
                return {
                    "schema": "six-degrees-hunt/v1",
                    "binary": os.path.basename(self.binary_name),
                    "keywords": [str(keywords)],
                    "anchors_found": 1,
                    "anchors": [],
                    "total_functions_reached": 1,
                    "shared_globals": [],
                    "shared_offsets": [],
                    "top_functions": [{"id": "0x180100200", "name": "sub_180100200", "score": 3.0, "anchor_hits": 1}],
                }

            def propagate_landmarks_from_ida(self, max_hops=2, top_per_domain=15, unnamed_only=True):
                return {
                    "schema": "six-degrees-ida-map/v1",
                    "binary": os.path.basename(self.binary_name),
                    "max_hops": max_hops,
                    "unnamed_only": unnamed_only,
                    "summary": {"seeds_used": 1, "mapped_functions_total": 1, "solved_locally_count": 1, "needs_ai_count": 0},
                    "top_by_domain": {"Networking / Protocol": [{"id": "0x180200100", "name": "sub_180200100", "confidence": "high"}]},
                }

        @contextlib.contextmanager
        def _fake_open_ida(binary_path: str, ida_dir=None, run_auto_analysis=None, save_idb: bool = False):
            events.append(("open", os.path.basename(binary_path)))
            mod = _FakeIdaModule(binary_path)
            try:
                yield mod, "C:\\IDA"
            finally:
                events.append(("close", os.path.basename(binary_path)))

        with mock.patch.object(sixdeg, "open_ida_headless", side_effect=_fake_open_ida) as m_open:
            # 1) First context call on alpha.i64 opens session
            st1, _h1, b1 = _http_request(
                f"{self.base_url}/api/context",
                method="POST",
                json_body={"backend": "ida", "binary": "alpha.i64", "root": "0x180100200", "abi": "msvc_cpp"},
            )
            self.assertEqual(st1, 200)
            r1 = json.loads(b1)
            self.assertEqual(r1["data"]["root"], "0x180100200")
            self.assertEqual(r1["data"]["summary"]["abi_profile"], "msvc_cpp")

            # 2) Second context call on same binary reuses warm session
            st2, _h2, b2 = _http_request(
                f"{self.base_url}/api/context",
                method="POST",
                json_body={"backend": "ida", "binary": "alpha.i64", "root": "0x180100300"},
            )
            self.assertEqual(st2, 200)
            self.assertEqual(json.loads(b2)["data"]["root"], "0x180100300")
            self.assertEqual(m_open.call_count, 1)

            # 3) Hunt & Map reuse the exact same warm session
            st_h, _hh, bh = _http_request(
                f"{self.base_url}/api/hunt",
                method="POST",
                json_body={"backend": "ida", "binary": "alpha.i64", "keywords": "socket"},
            )
            self.assertEqual(st_h, 200)
            self.assertEqual(json.loads(bh)["data"]["schema"], "six-degrees-hunt/v1")

            st_m, _hm, bm = _http_request(
                f"{self.base_url}/api/map",
                method="POST",
                json_body={"backend": "ida", "binary": "alpha.i64"},
            )
            self.assertEqual(st_m, 200)
            self.assertEqual(json.loads(bm)["data"]["schema"], "six-degrees-ida-map/v1")
            self.assertEqual(m_open.call_count, 1)

            # 4) Switching binary closes alpha.i64 before opening beta.i64
            st3, _h3, b3 = _http_request(
                f"{self.base_url}/api/context",
                method="POST",
                json_body={"backend": "ida", "binary": "beta.i64", "root": "0x180400000"},
            )
            self.assertEqual(st3, 200)
            self.assertEqual(json.loads(b3)["data"]["binary"], "beta.i64")
            self.assertEqual(m_open.call_count, 2)
            self.assertEqual(events, [
                ("open", "alpha.i64"),
                ("close", "alpha.i64"),
                ("open", "beta.i64"),
            ])

            # 5) Explicit session close
            st_c, _hc, bc = _http_request(f"{self.base_url}/api/session/close", method="POST", json_body={})
            self.assertEqual(st_c, 200)
            self.assertTrue(json.loads(bc)["closed"])
            self.assertEqual(events[-1], ("close", "beta.i64"))

            # Verify status now reports inactive session
            _ss, _hs, bs = _http_request(f"{self.base_url}/api/status")
            self.assertFalse(json.loads(bs)["session"]["active"])

    def test_ghidra_unavailable_returns_clean_error(self) -> None:
        with mock.patch.dict(sys.modules, {"six_degrees_ghidra": None}):
            st, _h, body = _http_request(
                f"{self.base_url}/api/context",
                method="POST",
                json_body={"backend": "ghidra", "binary": "target.dll", "root": "0x180100200"},
            )
        self.assertEqual(st, 500)
        payload = json.loads(body)
        self.assertIn("Ghidra", payload["error"])

    def test_ghidra_protocol_backend_works_through_warm_session(self) -> None:
        import six_degrees_ghidra as sd_ghidra
        from tests.fakes import FakeBackend

        fake_backend = FakeBackend(
            graph={
                0x1000: {"name": "WSASend", "is_import": True, "is_thunk": True, "module": "ws2_32.dll", "callers": [0x2000], "callees": []},
                0x2000: {"name": "FUN_2000", "callers": [], "callees": [0x1000], "imports": ["WSASend"], "import_xrefs": {"WSASend": 2}, "strings": ["socket_ready"], "pseudocode": "void FUN_2000() {}"},
            },
            binary_name="native_gh.dll",
            strings=[(0x3000, "socket_ready")],
            xref_counts={0x1000: 2, 0x3000: 1},
            string_callers={0x3000: [0x2000]},
        )
        fake_backend.image_base = lambda: 0  # type: ignore[attr-defined]

        @contextlib.contextmanager
        def _fake_open_ghidra(binary_path: str, ghidra_dir=None, project_dir=None, project_name=None, analyze=True):
            yield fake_backend, object()

        with mock.patch.object(sd_ghidra, "open_ghidra_headless", side_effect=_fake_open_ghidra) as m_open:
            st1, _h1, b1 = _http_request(
                f"{self.base_url}/api/context",
                method="POST",
                json_body={"backend": "ghidra", "binary": "native_gh.dll", "root": "0x2000"},
            )
            self.assertEqual(st1, 200)
            self.assertEqual(json.loads(b1)["data"]["root"], "0x2000")

            st2, _h2, b2 = _http_request(
                f"{self.base_url}/api/map",
                method="POST",
                json_body={"backend": "ghidra", "binary": "native_gh.dll"},
            )
            self.assertEqual(st2, 200)
            self.assertEqual(json.loads(b2)["data"]["schema"], "six-degrees-ida-map/v1")
            self.assertEqual(m_open.call_count, 1)


if __name__ == "__main__":
    unittest.main()

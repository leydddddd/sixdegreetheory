"""
Comprehensive offline + optional live smoke test suite for Step 4.4:
  - six_degrees_ghidra.py (GhidraBackend, detect_ghidra_dir, open_ghidra_headless, CLI)
  - six_degrees_core.compare_bundles & tools/compare_bundles.py
"""

from __future__ import annotations

import ast
import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT and _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import six_degrees_core as core  # noqa: E402
import six_degrees_ghidra as sdg  # noqa: E402
from tools import compare_bundles as compare_cli  # noqa: E402


# ---------------------------------------------------------------------------
# In-Memory Fake Ghidra Program Object Model
# ---------------------------------------------------------------------------
class _FakeAddress:
    def __init__(self, offset: int, external: bool = False, pointer_size: int = 8) -> None:
        self._offset = int(offset)
        self._external = external
        self._pointer_size = pointer_size

    def getOffset(self) -> int:
        return self._offset

    def isExternalAddress(self) -> bool:
        return self._external

    def isMemoryAddress(self) -> bool:
        return not self._external

    def getPointerSize(self) -> int:
        return self._pointer_size

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, _FakeAddress):
            return False
        return self._offset == other._offset and self._external == other._external

    def __hash__(self) -> int:
        return hash((self._offset, self._external))


class _FakeAddressSpace:
    def getAddress(self, ea: int) -> _FakeAddress:
        return _FakeAddress(int(ea), external=False)


class _FakeAddressFactory:
    def __init__(self) -> None:
        self._space = _FakeAddressSpace()

    def getDefaultAddressSpace(self) -> _FakeAddressSpace:
        return self._space

    def getAddress(self, text: str) -> _FakeAddress:
        return _FakeAddress(int(text, 16), external=False)


class _FakeRefType:
    def __init__(self, flow: bool = False, call: bool = False, jump: bool = False) -> None:
        self._flow = flow
        self._call = call
        self._jump = jump

    def isFlow(self) -> bool:
        return self._flow or self._call or self._jump

    def isCall(self) -> bool:
        return self._call

    def isJump(self) -> bool:
        return self._jump


class _FakeReference:
    def __init__(self, from_addr: _FakeAddress, to_addr: _FakeAddress, rtype: _FakeRefType) -> None:
        self._from = from_addr
        self._to = to_addr
        self._rtype = rtype

    def getFromAddress(self) -> _FakeAddress:
        return self._from

    def getToAddress(self) -> _FakeAddress:
        return self._to

    def getReferenceType(self) -> _FakeRefType:
        return self._rtype


class _FakeInstruction:
    def __init__(self, ea: int, text: str, refs_from: list[_FakeReference] | None = None) -> None:
        self._addr = _FakeAddress(ea)
        self._text = text
        self._refs_from = list(refs_from or [])

    def getAddress(self) -> _FakeAddress:
        return self._addr

    def getReferencesFrom(self) -> list[_FakeReference]:
        return list(self._refs_from)

    def __str__(self) -> str:
        return self._text


class _FakeDataType:
    def __init__(self, name: str) -> None:
        self._name = name

    def getName(self) -> str:
        return self._name


class _FakeData:
    def __init__(self, ea: int, value: str, dt_name: str = "string", has_string: bool = True) -> None:
        self._addr = _FakeAddress(ea)
        self._value = value
        self._dt = _FakeDataType(dt_name)
        self._has_string = has_string

    def getAddress(self) -> _FakeAddress:
        return self._addr

    def hasStringValue(self) -> bool:
        return self._has_string

    def getDataType(self) -> _FakeDataType:
        return self._dt

    def getValue(self) -> str:
        return self._value


class _FakeNamespace:
    def __init__(self, name: str) -> None:
        self._name = name

    def getName(self) -> str:
        return self._name


class _FakeSymbol:
    def __init__(self, ea: int, name: str, external: bool = False) -> None:
        self._addr = _FakeAddress(ea, external=external)
        self._name = name

    def getAddress(self) -> _FakeAddress:
        return self._addr

    def getName(self) -> str:
        return self._name


class _FakeAddressSet:
    def __init__(self, start: int, end: int) -> None:
        self.start = start
        self.end = end

    def contains(self, ea: int) -> bool:
        return self.start <= ea <= self.end


class _FakeFunction:
    def __init__(
        self,
        entry_ea: int,
        name: str,
        end_ea: int | None = None,
        external: bool = False,
        thunk_target: "_FakeFunction | None" = None,
        namespace: str = "Global",
    ) -> None:
        self._entry = _FakeAddress(entry_ea, external=external)
        self._name = name
        self._body = _FakeAddressSet(entry_ea, end_ea if end_ea is not None else entry_ea + 0x40)
        self._external = external
        self._thunk_target = thunk_target
        self._namespace = _FakeNamespace(namespace)

    def getEntryPoint(self) -> _FakeAddress:
        return self._entry

    def getName(self) -> str:
        return self._name

    def getBody(self) -> _FakeAddressSet:
        return self._body

    def isExternal(self) -> bool:
        return self._external

    def isThunk(self) -> bool:
        return self._thunk_target is not None

    def getThunkedFunction(self, _recursive: bool = True) -> "_FakeFunction | None":
        return self._thunk_target

    def getParentNamespace(self) -> _FakeNamespace:
        return self._namespace


class _FakeMemoryBlock:
    def __init__(
        self,
        name: str,
        start: int,
        end: int,
        write: bool = False,
        execute: bool = False,
        external: bool = False,
    ) -> None:
        self._name = name
        self.start = start
        self.end = end
        self._write = write
        self._execute = execute
        self._external = external

    def getName(self) -> str:
        return self._name

    def isWrite(self) -> bool:
        return self._write

    def isExecute(self) -> bool:
        return self._execute

    def isExternal(self) -> bool:
        return self._external


class _FakeMemory:
    def __init__(self, blocks: list[_FakeMemoryBlock], qwords: dict[int, int] | None = None) -> None:
        self._blocks = blocks
        self._qwords = dict(qwords or {})

    def getBlock(self, addr: _FakeAddress) -> _FakeMemoryBlock | None:
        if addr is None or addr.isExternalAddress():
            return None
        ea = addr.getOffset()
        for blk in self._blocks:
            if blk.start <= ea <= blk.end:
                return blk
        return None

    def getLong(self, addr: _FakeAddress) -> int:
        return self._qwords.get(addr.getOffset(), 0)

    def getInt(self, addr: _FakeAddress) -> int:
        return self._qwords.get(addr.getOffset(), 0) & 0xFFFFFFFF


class _FakeFunctionManager:
    def __init__(self, functions: list[_FakeFunction]) -> None:
        self._funcs = functions
        self._by_ep = {
            (fn.getEntryPoint().getOffset(), fn.getEntryPoint().isExternalAddress()): fn
            for fn in functions
        }

    def getFunctionAt(self, addr: _FakeAddress) -> _FakeFunction | None:
        if addr is None:
            return None
        return self._by_ep.get((addr.getOffset(), addr.isExternalAddress()))

    def getFunctionContaining(self, addr: _FakeAddress) -> _FakeFunction | None:
        if addr is None or addr.isExternalAddress():
            return None
        ea = addr.getOffset()
        for fn in self._funcs:
            if not fn.isExternal() and fn.getBody().contains(ea):
                return fn
        return None

    def getExternalFunctions(self) -> list[_FakeFunction]:
        return [fn for fn in self._funcs if fn.isExternal()]

    def getFunctions(self, _forward: bool = True) -> list[_FakeFunction]:
        return [fn for fn in self._funcs if not fn.isExternal()]


class _FakeReferenceManager:
    def __init__(self, refs: list[_FakeReference]) -> None:
        self._refs = refs

    def getReferencesTo(self, addr: _FakeAddress) -> list[_FakeReference]:
        return [r for r in self._refs if r.getToAddress() == addr]

    def getReferencesFrom(self, addr: _FakeAddress) -> list[_FakeReference]:
        return [r for r in self._refs if r.getFromAddress() == addr]


class _FakeSymbolTable:
    def __init__(self, symbols: list[_FakeSymbol], exports: list[_FakeAddress] | None = None) -> None:
        self._symbols = symbols
        self._exports = list(exports or [])

    def getPrimarySymbol(self, addr: _FakeAddress) -> _FakeSymbol | None:
        for s in self._symbols:
            if s.getAddress() == addr:
                return s
        return None

    def getAllSymbols(self, _include_dynamic: bool = True) -> list[_FakeSymbol]:
        return list(self._symbols)

    def getSymbols(self, name: str) -> list[_FakeSymbol]:
        return [s for s in self._symbols if s.getName() == name]

    def getExternalEntryPointIterator(self) -> list[_FakeAddress]:
        return list(self._exports)


class _FakeListing:
    def __init__(
        self,
        instructions: list[_FakeInstruction],
        defined_data: list[_FakeData],
    ) -> None:
        self._insns = instructions
        self._data_by_ea = {d.getAddress().getOffset(): d for d in defined_data}
        self._data = defined_data

    def getInstructions(self, body: _FakeAddressSet, _forward: bool = True) -> list[_FakeInstruction]:
        return [ins for ins in self._insns if body.contains(ins.getAddress().getOffset())]

    def getDefinedDataAt(self, addr: _FakeAddress) -> _FakeData | None:
        if addr is None or addr.isExternalAddress():
            return None
        return self._data_by_ea.get(addr.getOffset())

    def getDefinedData(self, _forward: bool = True) -> list[_FakeData]:
        return list(self._data)


class _FakeDecompiledFunc:
    def __init__(self, c_text: str) -> None:
        self._c = c_text

    def getC(self) -> str:
        return self._c


class _FakeDecompileResult:
    def __init__(self, c_text: str) -> None:
        self._df = _FakeDecompiledFunc(c_text)

    def decompileCompleted(self) -> bool:
        return True

    def getDecompiledFunction(self) -> _FakeDecompiledFunc:
        return self._df


class _CountingFakeDecompInterface:
    def __init__(self) -> None:
        self.open_count = 0
        self.decompile_calls: list[int] = []
        self.disposed = False

    def openProgram(self, _program: object) -> bool:
        self.open_count += 1
        return True

    def decompileFunction(self, fn: _FakeFunction, _timeout: int, _monitor: object) -> _FakeDecompileResult:
        ep = fn.getEntryPoint().getOffset()
        self.decompile_calls.append(ep)
        return _FakeDecompileResult(f"void {fn.getName()}(void *p) {{ /* decompiled 0x{ep:X} */ }}")

    def dispose(self) -> None:
        self.disposed = True


class _FakeProgram:
    def __init__(
        self,
        name: str,
        image_base: int,
        exe_path: str,
        func_mgr: _FakeFunctionManager,
        ref_mgr: _FakeReferenceManager,
        sym_tab: _FakeSymbolTable,
        listing: _FakeListing,
        memory: _FakeMemory,
    ) -> None:
        self._name = name
        self._image_base = _FakeAddress(image_base)
        self._exe_path = exe_path
        self._func_mgr = func_mgr
        self._ref_mgr = ref_mgr
        self._sym_tab = sym_tab
        self._listing = listing
        self._memory = memory
        self._addr_factory = _FakeAddressFactory()

    def getName(self) -> str:
        return self._name

    def getImageBase(self) -> _FakeAddress:
        return self._image_base

    def getExecutablePath(self) -> str:
        return self._exe_path

    def getDefaultPointerSize(self) -> int:
        return 8

    def getFunctionManager(self) -> _FakeFunctionManager:
        return self._func_mgr

    def getReferenceManager(self) -> _FakeReferenceManager:
        return self._ref_mgr

    def getSymbolTable(self) -> _FakeSymbolTable:
        return self._sym_tab

    def getListing(self) -> _FakeListing:
        return self._listing

    def getMemory(self) -> _FakeMemory:
        return self._memory

    def getAddressFactory(self) -> _FakeAddressFactory:
        return self._addr_factory


def _build_rich_fake_program(exe_path: str = "") -> tuple[_FakeProgram, _CountingFakeDecompInterface]:
    """
    Build a realistic Ghidra Program fixture covering:
      - External function `WSASend` in ws2_32.dll + local `.plt` thunk at 0x1000
      - Root function `FUN_2000` at 0x2000 with:
        * vtable taint: MOV RAX, qword ptr [RCX] -> MOV RDX, qword ptr [RAX + 0x530]
        * real field offset: MOV dword ptr [RDI + 0x18], EAX
        * indirect cliff: CALL qword ptr [RAX + 0x3C8]
        * direct call to `.plt` thunk `WSASend` (0x1000)
        * string ref 0x7000 ("SpeedHack detected on packet")
        * writable `.data` global ref 0x9000 (`g_NetClient`)
        * RIP-slot call `CALL qword ptr [0x8050]` -> resolves via memory pointer to 0x3000 (`FUN_3000`)
        * tail jump `JMP 0x4000` -> `tail_call` edge to 0x4000 (`FUN_4000`)
      - Caller `FUN_5000` at 0x5000 calling `FUN_2000`
      - Exported `Player_ExportedDamage` at 0x6000
    """
    blocks = [
        _FakeMemoryBlock(".text", 0x2000, 0x6FFF, write=False, execute=True),
        _FakeMemoryBlock(".plt", 0x1000, 0x1FFF, write=False, execute=True),
        _FakeMemoryBlock(".rdata", 0x7000, 0x8FFF, write=False, execute=False),
        _FakeMemoryBlock(".data", 0x9000, 0x9FFF, write=True, execute=False),
    ]
    memory = _FakeMemory(blocks, qwords={0x8050: 0x3000})

    fn_ext_wsa = _FakeFunction(1, "WSASend", external=True, namespace="ws2_32.dll")
    fn_thunk_wsa = _FakeFunction(0x1000, "thunk_FUN_1000", end_ea=0x1010, thunk_target=fn_ext_wsa)
    fn_root = _FakeFunction(0x2000, "FUN_2000", end_ea=0x2080)
    fn_slot_callee = _FakeFunction(0x3000, "FUN_3000", end_ea=0x3040)
    fn_tail_callee = _FakeFunction(0x4000, "FUN_4000", end_ea=0x4040)
    fn_caller = _FakeFunction(0x5000, "FUN_5000", end_ea=0x5040)
    fn_export = _FakeFunction(0x6000, "Player_ExportedDamage", end_ea=0x6040)

    functions = [fn_ext_wsa, fn_thunk_wsa, fn_root, fn_slot_callee, fn_tail_callee, fn_caller, fn_export]
    func_mgr = _FakeFunctionManager(functions)

    call_ref = _FakeRefType(flow=True, call=True)
    jump_ref = _FakeRefType(flow=True, jump=True)
    data_ref = _FakeRefType(flow=False)

    # References inside the program
    refs: list[_FakeReference] = [
        # Thunk 0x1000 -> external WSASend
        _FakeReference(_FakeAddress(0x1000), fn_ext_wsa.getEntryPoint(), jump_ref),
        # Root 0x2000 instructions
        _FakeReference(_FakeAddress(0x2020), _FakeAddress(0x1000), call_ref),
        _FakeReference(_FakeAddress(0x2028), _FakeAddress(0x7000), data_ref),
        _FakeReference(_FakeAddress(0x2030), _FakeAddress(0x9000), data_ref),
        _FakeReference(_FakeAddress(0x2038), _FakeAddress(0x8050), data_ref),
        _FakeReference(_FakeAddress(0x2040), _FakeAddress(0x4000), jump_ref),
        # Caller 0x5000 -> 0x2000
        _FakeReference(_FakeAddress(0x5010), _FakeAddress(0x2000), call_ref),
        # Export 0x6000 -> 0x2000
        _FakeReference(_FakeAddress(0x6010), _FakeAddress(0x2000), call_ref),
    ]
    ref_mgr = _FakeReferenceManager(refs)

    insns = [
        # 0x1000 thunk
        _FakeInstruction(0x1000, "JMP qword ptr [0x1000]", [refs[0]]),
        # 0x2000 root
        _FakeInstruction(0x2000, "MOV RAX, qword ptr [RCX]"),
        _FakeInstruction(0x2008, "MOV RDX, qword ptr [RAX + 0x530]"),
        _FakeInstruction(0x2010, "MOV dword ptr [RDI + 0x18], EAX"),
        _FakeInstruction(0x2018, "CALL qword ptr [RAX + 0x3C8]"),
        _FakeInstruction(0x2020, "CALL 0x1000", [refs[1]]),
        _FakeInstruction(0x2028, "LEA RCX, [0x7000]", [refs[2]]),
        _FakeInstruction(0x2030, "MOV RAX, qword ptr [0x9000]", [refs[3]]),
        _FakeInstruction(0x2038, "CALL qword ptr [0x8050]", [refs[4]]),
        _FakeInstruction(0x2040, "JMP 0x4000", [refs[5]]),
        # 0x3000 slot callee
        _FakeInstruction(0x3000, "RET"),
        # 0x4000 tail callee
        _FakeInstruction(0x4000, "RET"),
        # 0x5000 caller
        _FakeInstruction(0x5010, "CALL 0x2000", [refs[6]]),
        # 0x6000 export
        _FakeInstruction(0x6010, "CALL 0x2000", [refs[7]]),
    ]

    defined_data = [
        _FakeData(0x7000, "SpeedHack detected on packet", dt_name="string", has_string=True),
        _FakeData(0x7040, "ok", dt_name="string", has_string=True),
    ]
    listing = _FakeListing(insns, defined_data)

    symbols = [
        _FakeSymbol(0x1000, "thunk_FUN_1000"),
        _FakeSymbol(0x2000, "FUN_2000"),
        _FakeSymbol(0x3000, "FUN_3000"),
        _FakeSymbol(0x4000, "FUN_4000"),
        _FakeSymbol(0x5000, "FUN_5000"),
        _FakeSymbol(0x6000, "Player_ExportedDamage"),
        _FakeSymbol(0x7000, "s_SpeedHack"),
        _FakeSymbol(0x9000, "g_NetClient"),
    ]
    sym_tab = _FakeSymbolTable(symbols, exports=[_FakeAddress(0x6000)])

    prog = _FakeProgram(
        name="game_client.dll",
        image_base=0x140000000,
        exe_path=exe_path,
        func_mgr=func_mgr,
        ref_mgr=ref_mgr,
        sym_tab=sym_tab,
        listing=listing,
        memory=memory,
    )
    decomp = _CountingFakeDecompInterface()
    return prog, decomp


# ---------------------------------------------------------------------------
# Test 1 & Test 2: Zero-Package Import & Ghidra Dir Discovery
# ---------------------------------------------------------------------------
class TestGhidraImportAndDetection(unittest.TestCase):
    def test_module_has_zero_top_level_ghidra_imports(self) -> None:
        gh_path = os.path.abspath(sdg.__file__)
        with open(gh_path, "r", encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=gh_path)

        # Only inspect top-level module statements (body) so lazy imports inside defs are allowed
        for node in tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertFalse(
                        alias.name.startswith(("pyghidra", "ghidra", "jpype")),
                        f"Top-level forbidden import: {alias.name}",
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertFalse(
                    node.module.startswith(("pyghidra", "ghidra", "jpype")),
                    f"Top-level forbidden import: {node.module}",
                )

    def test_detect_ghidra_dir_explicit_env_and_lastrun(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Valid install dir containing Ghidra/application.properties
            install_dir = os.path.join(tmp, "Ghidra")
            os.makedirs(os.path.join(install_dir, "Ghidra"))
            with open(os.path.join(install_dir, "Ghidra", "application.properties"), "w", encoding="utf-8") as fh:
                fh.write("application.name=Ghidra\n")

            # Nested release dir stored in lastrun whose PARENT is the valid install dir
            release_dir = os.path.join(install_dir, "ghidra_12.2_PUBLIC")
            os.makedirs(release_dir)

            # Invalid dir
            bad_dir = os.path.join(tmp, "not_ghidra")
            os.makedirs(bad_dir)

            # Explicit valid passes; explicit invalid MUST NOT fall back to env
            with mock.patch.dict(os.environ, {"GHIDRA_INSTALL_DIR": install_dir}, clear=False):
                self.assertEqual(sdg.detect_ghidra_dir(install_dir), os.path.normpath(install_dir))
                self.assertIsNone(sdg.detect_ghidra_dir(bad_dir))
                self.assertEqual(sdg.detect_ghidra_dir(None), os.path.normpath(install_dir))

            # lastrun resolution (parent-dir resolution!)
            lastrun_file = os.path.join(tmp, "appdata", "ghidra", "lastrun")
            os.makedirs(os.path.dirname(lastrun_file))
            with open(lastrun_file, "w", encoding="utf-8") as fh:
                fh.write(release_dir + "\n")

            with mock.patch.dict(
                os.environ,
                {"GHIDRA_INSTALL_DIR": "", "APPDATA": os.path.join(tmp, "appdata")},
                clear=False,
            ):
                with mock.patch.object(sdg, "_scan_common_ghidra_dirs", return_value=None):
                    self.assertEqual(sdg.detect_ghidra_dir(None), os.path.normpath(install_dir))


# ---------------------------------------------------------------------------
# Test 3: GhidraBackend Protocol, Facts, BFS, Decompiler Budget, Map & Hunt
# ---------------------------------------------------------------------------
class TestGhidraBackendExtraction(unittest.TestCase):
    def test_protocol_conformance_and_khop_extraction(self) -> None:
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(b"MZ" + b"\x00" * 100)
            bin_path = tf.name
        try:
            prog, decomp = _build_rich_fake_program(exe_path=bin_path)
            backend = sdg.GhidraBackend(prog, binary_path=bin_path, decompiler_factory=lambda: decomp)
            self.assertIsInstance(backend, core.BinaryBackend)
            self.assertEqual(backend.image_base(), 0x140000000)
            self.assertEqual(backend.binary_name(), "game_client.dll")
            self.assertEqual(backend.binary_size(), 102)
            self.assertTrue(backend.strings_cache_ready())
            self.assertTrue(backend.is_thunk(0x1000))
            self.assertFalse(backend.is_thunk(0x2000))
            self.assertEqual(backend.segment_name(0x2000), ".text")
            self.assertEqual(backend.function_start(0x2020), 0x2000)

            bundle = core.extract_khop(backend, 0x2000, max_hops=2)
            self.assertEqual(bundle["schema"], "six-degrees-ida/v1")
            self.assertEqual(core.validate_bundle_schema(bundle), [])

            # Decompiler MUST only be called ONCE (for hop-0 root) across the multi-node graph!
            self.assertEqual(decomp.open_count, 1)
            self.assertEqual(decomp.decompile_calls, [0x2000])

            nodes_by_id = {n["id"]: n for n in bundle["nodes"]}
            root = nodes_by_id["0x2000"]
            self.assertIn("0x530", root["vtable_slots"])
            self.assertIn("0x18", root["offsets"])
            self.assertNotIn("0x530", root["offsets"])
            self.assertEqual(root["indirect_cliffs"], 1)
            self.assertEqual(root["indirect_sites"], ["0x2018"])
            self.assertIn("WSASend", root["imports"])
            self.assertIn("SpeedHack detected on packet", root["strings"])
            self.assertIn("g_NetClient (0x9000)", root["globals"])
            self.assertIn("decompiled 0x2000", root["pseudocode"])

            # Non-root nodes must have pseudocode=None
            self.assertIsNone(nodes_by_id["0x3000"]["pseudocode"])

            # Verify edge types: tail_call and slot_call
            self.assertIn({"from": "0x2000", "to": "0x4000", "type": "tail_call"}, bundle["edges"])
            self.assertIn({"from": "0x2000", "to": "0x3000", "type": "slot_call"}, bundle["edges"])

            # Verify top domain matches Networking / Protocol from WSASend
            self.assertEqual(bundle["summary"]["top_roles"][0]["domain"], "Networking / Protocol")

            # Clean close disposes decompiler
            backend.close()
            self.assertTrue(decomp.disposed)
        finally:
            if os.path.exists(bin_path):
                os.unlink(bin_path)

    def test_seeds_propagate_map_and_keyword_hunt(self) -> None:
        prog, decomp = _build_rich_fake_program()
        backend = sdg.GhidraBackend(prog, decompiler_factory=lambda: decomp)

        seeds = core.collect_landmark_seeds(backend, include_exports=True)
        self.assertIn("Networking / Protocol", seeds["seeds_by_domain"])
        net_eas = [s["ea"] for s in seeds["seeds_by_domain"]["Networking / Protocol"]]
        self.assertIn("0x1000", net_eas)  # resolved external WSASend -> local thunk 0x1000

        map_res = core.propagate_landmarks(backend, max_hops=2, unnamed_only=True)
        self.assertEqual(map_res["schema"], "six-degrees-ida-map/v1")
        self.assertEqual(core.validate_bundle_schema(map_res), [])
        net_cands = [c["id"] for c in map_res["top_by_domain"].get("Networking / Protocol", [])]
        self.assertIn("0x2000", net_cands)

        hunt_res = core.hunt_keyword_neighborhood(backend, keywords="speedhack", max_hops=2)
        self.assertEqual(hunt_res["schema"], "six-degrees-hunt/v1")
        self.assertEqual(core.validate_bundle_schema(hunt_res), [])
        self.assertGreaterEqual(hunt_res["anchors_found"], 1)

        # Decompiler must NEVER be invoked during map or hunt!
        self.assertEqual(decomp.decompile_calls, [])

        # Symbol resolution helper
        self.assertEqual(sdg.resolve_ghidra_root_ea(backend, "0x2000"), 0x2000)
        self.assertEqual(sdg.resolve_ghidra_root_ea(backend, "Player_ExportedDamage"), 0x6000)
        with self.assertRaises(ValueError):
            sdg.resolve_ghidra_root_ea(backend, "NoSuchFunctionAnywhere")

    def test_run_in_ghidra_and_headless_context_manager(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_path = os.path.join(tmp, "sample.dll")
            with open(bin_path, "wb") as fh:
                fh.write(b"MZ" + b"\x00" * 64)

            prog, decomp = _build_rich_fake_program(exe_path=bin_path)

            # Test Script Manager entry point
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                out_path = sdg.run_in_ghidra(prog, _FakeAddress(0x2000), max_hops=1)
            self.assertTrue(os.path.isfile(out_path))
            self.assertEqual(os.path.basename(out_path), "six_degrees_FUN_2000.json")
            with open(out_path, "r", encoding="utf-8") as fh:
                written = json.load(fh)
            self.assertEqual(written["schema"], "six-degrees-ida/v1")
            self.assertEqual(core.validate_bundle_schema(written), [])

            # Test open_ghidra_headless with mocked pyghidra
            gh_dir = os.path.join(tmp, "ghidra")
            os.makedirs(os.path.join(gh_dir, "Ghidra"))
            with open(os.path.join(gh_dir, "Ghidra", "application.properties"), "w", encoding="utf-8") as fh:
                fh.write("application.name=Ghidra\n")

            fake_pyghidra = types.ModuleType("pyghidra")
            fake_pyghidra.started_with = None

            def _fake_start(install_dir=None):
                fake_pyghidra.started_with = install_dir

            @contextlib.contextmanager
            def _fake_open_program(_bin, project_location=None, project_name=None, analyze=True):
                class _FlatApi:
                    def getCurrentProgram(self):
                        return prog
                yield _FlatApi()

            fake_pyghidra.start = _fake_start
            fake_pyghidra.open_program = _fake_open_program

            with mock.patch.dict(sys.modules, {"pyghidra": fake_pyghidra}):
                with sdg.open_ghidra_headless(bin_path, ghidra_dir=gh_dir) as (backend, yielded_prog):
                    self.assertIs(yielded_prog, prog)
                    self.assertEqual(backend.binary_name(), "game_client.dll")
                self.assertEqual(fake_pyghidra.started_with, os.path.normpath(gh_dir))

                # Also exercise CLI main() in --root, --map, --hunt modes
                cli_out = os.path.join(tmp, "cli_out")
                buf_cli = io.StringIO()
                with contextlib.redirect_stdout(buf_cli):
                    rc1 = sdg.main([bin_path, "--root", "0x2000", "--ghidra-dir", gh_dir, "--out", cli_out, "--packet"])
                self.assertEqual(rc1, 0)
                self.assertIn("0x2000", buf_cli.getvalue())
                self.assertTrue(os.path.isfile(os.path.join(cli_out, "six_degrees_FUN_2000.json")))

                rc2 = sdg.main([bin_path, "--map", "--ghidra-dir", gh_dir, "--out", cli_out])
                self.assertEqual(rc2, 0)
                self.assertTrue(os.path.isfile(os.path.join(cli_out, "six_degrees_map_game_client.dll.json")))

                rc3 = sdg.main([bin_path, "--hunt", "speedhack", "--ghidra-dir", gh_dir, "--out", cli_out])
                self.assertEqual(rc3, 0)
                self.assertTrue(os.path.isfile(os.path.join(cli_out, "six_degrees_hunt_speedhack.json")))


# ---------------------------------------------------------------------------
# Test 4: CLI Argument Parsing
# ---------------------------------------------------------------------------
class TestGhidraCliParseArgs(unittest.TestCase):
    def test_mutually_exclusive_modes(self) -> None:
        a_root = sdg.parse_args(["app.exe", "--root", "0x140001420", "--root", "MainFunc"])
        self.assertEqual(a_root.root, [0x140001420, "MainFunc"])
        self.assertFalse(a_root.map)
        self.assertIsNone(a_root.hunt)

        a_map = sdg.parse_args(["app.exe", "--map", "--all-funcs", "--top", "20"])
        self.assertTrue(a_map.map)
        self.assertTrue(a_map.all_funcs)
        self.assertEqual(a_map.top, 20)

        a_hunt = sdg.parse_args(["app.exe", "--hunt", "health,damage", "--group", "Limbus"])
        self.assertEqual(a_hunt.hunt, "health,damage")
        self.assertEqual(a_hunt.group, "Limbus")

        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                sdg.parse_args(["app.exe"])  # missing mode

            with self.assertRaises(SystemExit):
                sdg.parse_args(["app.exe", "--root", "0x1000", "--map"])  # two modes

            with self.assertRaises(SystemExit):
                sdg.parse_args(["app.exe", "--map", "--hunt", "damage"])  # two modes


# ---------------------------------------------------------------------------
# Test 5: compare_bundles & tools/compare_bundles.py
# ---------------------------------------------------------------------------
class TestCompareBundlesAndCli(unittest.TestCase):
    def test_identical_unnamed_variants_and_differing_bundles(self) -> None:
        ida_bundle = core.build_demo_bundle()
        ghidra_bundle = json.loads(json.dumps(ida_bundle))
        # Rename IDA unnamed nodes (`sub_*`) to Ghidra unnamed nodes (`FUN_*`) at same IDs
        for node in ghidra_bundle["nodes"]:
            if node["name"].startswith("sub_"):
                node["name"] = "FUN_" + node["name"][4:]

        cmp_same = core.compare_bundles(ida_bundle, ghidra_bundle)
        self.assertEqual(cmp_same["node_name_jaccard"], 1.0)
        self.assertEqual(cmp_same["node_id_jaccard"], 1.0)
        self.assertTrue(cmp_same["same_top_domain"])
        self.assertTrue(cmp_same["top2_overlap"])
        self.assertEqual(cmp_same["schema_problems"], {"a": [], "b": []})
        self.assertEqual(cmp_same["only_in_a"], [])
        self.assertEqual(cmp_same["only_in_b"], [])

        # Modify second bundle to introduce divergence
        divergent = json.loads(json.dumps(ida_bundle))
        divergent["nodes"].pop()
        divergent["nodes"].append({
            "id": "0x140009999",
            "name": "ExtraHelper",
            "hop": 2,
            "strings": [],
            "imports": [],
            "offsets": [],
        })
        divergent["summary"]["top_roles"] = [
            {"domain": "Networking / Protocol", "probability": 0.6, "evidence": []},
            {"domain": ida_bundle["summary"]["top_roles"][0]["domain"], "probability": 0.4, "evidence": []},
        ]
        cmp_diff = core.compare_bundles(ida_bundle, divergent)
        self.assertLess(cmp_diff["node_name_jaccard"], 1.0)
        self.assertFalse(cmp_diff["same_top_domain"])
        self.assertTrue(cmp_diff["top2_overlap"])
        self.assertEqual(cmp_diff["only_in_b"], ["extrahelper"])

    def test_compare_bundles_cli(self) -> None:
        a = core.build_demo_bundle()
        b = json.loads(json.dumps(a))
        with tempfile.TemporaryDirectory() as tmp:
            pa = os.path.join(tmp, "a.json")
            pb = os.path.join(tmp, "b.json")
            pbad = os.path.join(tmp, "bad.json")
            with open(pa, "w", encoding="utf-8") as fh:
                json.dump(a, fh)
            with open(pb, "w", encoding="utf-8") as fh:
                json.dump(b, fh)
            with open(pbad, "w", encoding="utf-8") as fh:
                json.dump({"schema": "six-degrees-ida/v1"}, fh)

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_ok = compare_cli.main([pa, pb, "--json", "--min-jaccard", "0.9"])
            self.assertEqual(rc_ok, 0)
            rep = json.loads(buf.getvalue())
            self.assertEqual(rep["node_name_jaccard"], 1.0)

            # Threshold failure exits non-zero
            b_div = json.loads(json.dumps(a))
            b_div["nodes"] = b_div["nodes"][:1]
            with open(pb, "w", encoding="utf-8") as fh:
                json.dump(b_div, fh)
            with contextlib.redirect_stdout(io.StringIO()):
                rc_fail = compare_cli.main([pa, pb, "--min-jaccard", "0.7"])
            self.assertNotEqual(rc_fail, 0)

            # Schema problem exits non-zero
            with contextlib.redirect_stdout(io.StringIO()):
                rc_bad = compare_cli.main([pa, pbad])
            self.assertNotEqual(rc_bad, 0)

            # Subprocess smoke test
            proc = subprocess.run(
                [sys.executable, "tools/compare_bundles.py", pa, pa, "--json"],
                cwd=_REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(json.loads(proc.stdout)["node_name_jaccard"], 1.0)


# ---------------------------------------------------------------------------
# Test 6: Optional Live PyGhidra Smoke Check
# ---------------------------------------------------------------------------
_HAS_LIVE_GHIDRA = (
    importlib.util.find_spec("pyghidra") is not None
    and sdg.detect_ghidra_dir() is not None
    and os.path.isfile(os.path.join(_REPO_ROOT, "sample_target", "mini_sim.exe"))
)


class TestLivePyGhidraSmoke(unittest.TestCase):
    @unittest.skipUnless(_HAS_LIVE_GHIDRA, "pyghidra + GHIDRA_INSTALL_DIR + sample_target/mini_sim.exe not available")
    def test_live_pyghidra_smoke_on_sample_target(self) -> None:
        sample_bin = os.path.join(_REPO_ROOT, "sample_target", "mini_sim.exe")
        with sdg.open_ghidra_headless(sample_bin) as (backend, _program):
            self.assertIsInstance(backend, core.BinaryBackend)
            map_res = core.propagate_landmarks(backend, max_hops=2)
            self.assertEqual(core.validate_bundle_schema(map_res), [])


if __name__ == "__main__":
    unittest.main()

# Six Degrees — Roadmap & Tracking

## Stage 1 — Single-Function k-Hop Context Extractor (Complete)

- [x] Core k-hop BFS + hop-decayed probabilistic domain scoring (`6701451`)
- [x] Token-based landmark matching (camelCase / `_` splitting), PE IAT + ELF `.plt` import resolution, x86 + ARM64 struct offsets, CRT & hub filtering (`a85f20e`)
- [x] **Point 1:** IDF ubiquity damping (`1 / log2(max(2, xref_count))`), generic OS plumbing stop-list, Winsock overrides, and low-weight _Concurrency / Sync_ domain (`f53be82`)
- [x] **Point 2:** UTF-16 / wide string extraction (`STRTYPE_C_16`) with printable-string validation + `std::vector` container guard (`1d8f23d`)
- [x] **Point 3:** Adaptive hop expansion (2 → 3 hops when sparse/weak) + bounded caller (`caller_cap=64`) and instruction (`max_insns=1500`) scans for large binaries (`b8f1373`)
- [x] **Wrap-up:** Confidence tiers (`high`/`medium`/`low`/`none`), visualizer HTML escaping, and 3-hop ring scaling (`c52a0c1`)

## Stage 2 — Reverse Six Degrees (Whole-Binary Landmark Mapping) (Complete)

- [x] **Step 2.1 — Landmark Seed Collector:** Enumerate high-signal imports and exports across the binary with IDF damping and obfuscated-symbol filtering (`9a9e600`)
- [x] **Step 2.2 — Outward 2-Hop Propagation:** Walk 1–2 hops backwards from seeds to rank unnamed `sub_*` functions per domain (`e9faf9f`)
- [x] **Step 2.3 — Exportable Subsystem Map:** Export `six_degrees_map_<binary>.json` + IDA output table and `Ctrl+Shift+7` action (`246192d`)

## Stage 3 — Local-First Semantic Synthesis & Pluggable Overlays (Complete)

- [x] **Step 3.1 — Zero-AI Deterministic Suggestions & Escalation Gate:** Local `sd_<domain>_<anchor>_<addr>` naming + `[SixDegrees]` comments at $0; `needs_ai` escalation only for ambiguous splits, low/none confidence, or rich shared struct offsets (`20b08cf`)
- [x] **Step 3.2 — Ultra-Compact AI Prompt Pack:** ~350–700 token prompt generator (`--ai-prompt`) with upfront token estimation (`cb8cf74`)
- [x] **Step 3.3 — Safe, Opt-In IDA Annotation Applier:** Dry-run default, never overwrites user-named functions, idempotent comments (`6f635b0`)
- [x] **Cross-Platform ELF/ARM64 Patch:** `.plt` 0-hop pass-through, accurate `.plt` IDF xref counts, Itanium C++ STL filter, JNI overrides (`8cb3a28`)
- [x] **RE Data Hunt Upgrades:** Shared globals (`drefs`) tracking + goal-directed anchor search (`hunt_keyword_neighborhood_from_ida`) (`8d7c1b9`)
- [x] **Pluggable Symbol/Metadata Overlays:** Read-only in-memory adapter supporting `il2cpp.json`, `script.json`, streaming `il2cpp.cs` / `dump.cs`, and generic JSON maps + app-code priority (`eff5612`, `99971c1`)
- [x] **Windows Sync Polish:** `CriticalSection` APIs mapped to _Concurrency / Sync_ (`f6220ed`)

### Verified Real-World Benchmarks

1. **Aottg2 (`GameAssembly.dll`)** — 75.7 MB, 193,639 functions, Windows PE x64, encrypted metadata (pure static mode)
2. **Android APK (`libil2cpp.so`)** — 70.7 MB, 235,688 functions, Android ELF ARM64 + `il2cpp.json` overlay (190k symbols)
3. **Limbus Company (`GameAssembly.dll`)** — 175.7 MB, 387,942 functions, Unity 6 v39 Windows PE x64 + streaming `il2cpp.cs` overlay (192k symbols)

---

## Stage 4 — Core Split, Unified CLI, Ghidra/IDA Backends & Local Web Workbench (Next Target)

### Primary Architecture: One Core, Three Backends, Agent-Friendly CLI & Local Web
```text
  six_degrees_core.py  (hardened scoring, BFS, overlays, packetizer)
         ├── Dump Backend    (il2cpp.cs / dump.cs / json / saved packets — instant triage)
         ├── Ghidra Backend  (headless PyGhidra — full call graph + decompiler)
         └── IDA Backend     (GUI plugin + headless idat64 / idalib / optional local bridge)
                │
                ▼
         sixdeg CLI  (guided menu + scriptable subcommands + LLM quickstart guide)
                │
                ▼
         sixdeg web  (zero-dependency local web workbench over visualizer/index.html)
```

### Completed Pre-Ghidra Hardening & Polish (Option A)

- [x] **Overlay Parser & ICF Tracking:** Brace-depth stack in `_load_csharp_stub_overlay` (fixes nested state-machine bleed), COMDAT/ICF folded alias tracking, and ranked overlay keyword matching.
- [x] **BFS Hub Boundary-Stopping & Signal Ranking:** Keep high-fan-in, runtime-plumbing, and ICF-folded stubs visible as terminal leaves (`is_hub=True`) without expanding callers/callees into hops 2–3; track node `relation` (`root`/`callee`/`caller`/`lateral`); rank facts by signal instead of alphabetical slicing.
- [x] **Scoring, Offsets & AI Prompt Pack:** Callee-weighted directional scoring, symbol/string family dedup + symbol IDF, top-weighted evidence sorting, `Security / Anti-Cheat / Crypto` domain, object-header offset guard (`<= 0x18`) on large graphs, and `shared_globals` + ranked hop-1 neighbors in `build_ai_prompt_pack`.
- [x] **IDA Hotkey & Dialogs (`Ctrl+Shift+8`):** Interactive input box for `hunt_keyword_neighborhood_from_ida` + file pickers for `load_symbol_overlay` and `load_domain_pack`.
- [x] **Cold String-Scan Guard:** Default `scan_strings=False` in `hunt_keyword_neighborhood_from_ida` whenever a symbol overlay is loaded (prevents cold `idautils.Strings()` stalls on 150MB+ binaries).
- [x] **C++ Symbol Demangling:** `demangle_symbol_label` using `ida_name.demangle_name` inside IDA with pure-Python MSVC/Itanium fallback.
- [x] **External Custom Domain Packs:** `load_domain_pack` / `reset_domain_packs` for optional JSON domain keyword extensions without editing core code.
- [x] **Visualizer Sync & Offline Unit Tests:** Updated `visualizer/index.html` (directional arrows, hub/ICF badges, shared globals, local suggestions) and added `tests/test_six_degrees.py`.

### Step 4.1 — Pre-Split Failure-Mode Hardening (Limbus Audit + Hop-1 Alter Invariants) (Complete)

- [x] **Instruction-Role & 1-Step Taint Offset Filter (`extract_offsets_from_disasm`):** Ignore memory operands inside indirect `call`/`jmp`, switch/jump tables, and segment/TLS reads (`gs:`/`fs:`); taint `[reg+0]` loads (`mov reg, [obj+0]` on x86, `ldr x8, [x0]` on ARM64) as `vtable_or_class_ptr` rather than instance struct bases to kill virtual-dispatch false positives (`+0x528`/`+0x530`) and enforce the same filter contract in Ghidra.
- [x] **Resolvable Indirects & `indirect_cliff` Node Markers:** Promote statically deterministic 1-deref slots (RIP-relative slots, IAT/GOT) and compiler tail-call `jmp`s into typed graph edges; emit explicit `indirect_cliff` counts/sites on nodes for unresolvable polymorphic calls (virtual dispatch, Rust `dyn Trait`, `std::function`, Windows CFG icalls, callback/coroutine data-refs) so static traversal never fails silently.
- [x] **Pluggable Runtime ABI Descriptors (Vtable Stride & Call-Idiom Profiles):** Keep table stride, header layout, and dispatch idioms out of core code in declarative profiles (`il2cpp_v39` 16-byte `(methodPtr, MethodInfo*)` `VirtualInvokeData` pairs vs. 8-byte pointer tables, MSVC/Itanium C++ vtables, Rust 3-slot `dyn Trait` headers, relative/PAC vtables), tagging resolutions as `verified_abi` vs. `heuristic_slot`.
- [x] **Uniform Multi-Channel Hub/IDF Filtering & Calibrated `needs_ai` Gate (`evaluate_local_suggestion`):** Apply the same hub-exclusion and ubiquity damping across _all_ channels (`symbols`, `strings`, `shared_offsets`, `shared_globals`)—filtering runtime plumbing (`il2cpp_runtime_class_init_0`, `il2cpp_array_new_specific_0`), vtable-tainted offsets, boilerplate format strings, and ICF alias bleed—so neither `rich_shared_struct_offsets` nor global singletons force false `needs_ai=True` escalations or super-hub explosions in Stage 5.1.
- [x] **Cross-Backend Resource-Budget & Scope Guard:** Enforce hard backend caps uniformly across IDA and Ghidra (`strings_cache_ready` / binary-size guard even when no overlay is loaded, `max_xrefs_inspect` to prevent 50k-xref hub stalls, zero `DecompInterface` calls inside BFS loops, indexed/streaming overlay lookups), and remove generator-expression variable-capture patterns inside IDA `exec()`/`py_eval` scopes.

### Step 4.2 — Disassembler-Agnostic Core Split (`six_degrees_core.py`) (Complete)

- [x] **Extract `six_degrees_core.py` + `BinaryBackend` Protocol:** Move scoring, IDF damping, tokenizing, hub-bounded BFS, Reverse Six Degrees, keyword hunt, local-first naming, AI prompt pack, and pluggable overlay loaders into a pure-Python core module with zero IDA/Ghidra imports.
- [x] **Thin `IdaBackend` + Single-File Plugin Bundler:** Refactor `six_degrees_ida.py` to delegate to `six_degrees_core.py` and add a lightweight bundler (`tools/bundle_ida_plugin.py`) so IDA users can still drop in one file if preferred.

### Step 4.3 — Unified CLI (`sixdeg`), Dump Triage Backend & LLM Operating Guide (Complete)

- [x] **Unified `sixdeg` CLI (Interactive Menu + Scriptable Subcommands):** Single entry point (`python sixdeg.py ...`) supporting both a guided interactive menu for humans and clean subcommands (`guide`, `backends`, `map`, `hunt`, `context`, `packet`, `menu`, `web`) with `--backend dump|ida` (and `ghidra` ready to plug in) so even weaker LLMs can operate SixDegrees reliably from the shell.
- [x] **Direct `--backend dump` Triage Mode (Zero Disassembler Needed):** Query `il2cpp.cs`, `dump.cs`, `il2cpp.json`, `script.json`, or saved `six_degrees_*.json` bundles directly for instant (~0.2s) class/method/field/sibling-method search, structural triage packets, and AI prompt re-packing—narrowing 190k+ symbols to exact candidate VAs before invoking Ghidra or IDA.
- [x] **Clear LLM Operating Guide (`sixdeg guide` & `AGENT_GUIDE.md`):** Concise, copy-pasteable procedure and command cheat sheet explaining exact backend selection (`dump` → `ghidra`/`ida`), overlay flags, and ~400-token packet output format so weaker LLMs never guess plugin hotkeys or grep raw dumps.

### Step 4.4 — Headless Ghidra & IDA CLI Backends (Complete)

- [x] **Build Ghidra Backend (`six_degrees_ghidra.py` — PyGhidra / Ghidra 11–12+):** Implement `BinaryBackend` using Ghidra's `FunctionManager`, `ReferenceManager`, `SymbolTable`, and `DecompInterface`, wired directly into `sixdeg --backend ghidra` and Script Manager, emitting the **exact same `six-degrees-ida/v1` JSON schema** (with `detect_ghidra_dir` auto-detecting local Ghidra via `GHIDRA_INSTALL_DIR` / `lastrun`).
- [x] **Wire Headless IDA Backend (`sixdeg --backend ida`):** Headless in-process execution via IDA Pro 9.0+ `idalib` (`idapro`) with auto-detected `IDADIR`, multi-`--root` batching, and cached `.i64` reuse (optional live-GUI localhost bridge deferred if needed).
- [x] **Cross-Backend Parity Check:** Live-verified IDA Pro 9.0 vs. Ghidra 12.2 (`pyghidra`) on `mini_sim_stripped.exe` across all 5 probes via `tools/compare_bundles.py` (`node_id_jaccard = 1.0000` on 5/5 probes, `node_name_jaccard = 0.8462–1.0000`, `same_top_domain = True` on 5/5, zero schema errors).

### Step 4.5 — Zero-Dependency Local Web Workbench (`sixdeg web`) (Complete)

- [x] **Local Stdlib Web Server + Unified Dashboard (`six_degrees_web.py` + `visualizer/index.html`):** Serve a zero-dependency local web app via Python's built-in `http.server` (`sixdeg web`) that exposes every SixDegrees feature in one interconnected browser UI:
  - Browse all workspace packets (Subsystem Maps, Keyword Hunts, Dump Triages, k-Hop Contexts) and click any function to jump into or generate its interconnected k-hop spider-web.
  - One-click **"Copy AI Packet"** (~400-token prompt) for pasting into any external LLM (works both live via `/api/packet` and offline via client-side fallback).
  - Trigger Dump Hunt, Dump Context, and warm Ghidra/IDA Context/Hunt/Map queries (with Overlay, Domain Pack, and ABI Profile controls) directly through local API endpoints backed by `six_degrees_core.py`.

### Remaining Polish Items (Post-Split Validation) (Complete)

- [x] **Non-Unity Native Test Case:** Live-validated on two pure-C MSVC stripped binaries (`mini_sim_stripped.exe` + `lua_stripped.exe` Lua 5.4.7): **8/8 probes Top-1 accurate**, **0% `Engine / Runtime / Bridge` bias**, and **5/5** IDA-vs-Ghidra `node_id_jaccard = 1.0000` parity (see `docs/benchmarks/native_validation.md`).

---

## Stage 5 — Hybrid Runtime-Augmented Ego-Graphs & Cliff Bridges (Future Direction)

> **Core Idea:** Pure static analysis excels at cheap whole-binary mapping, while runtime observation obeys the OS/hardware boundary even under obfuscation. Rather than replacing static `SixDegrees`, Stage 5 treats **live execution residue** as another pluggable overlay that draws missing roads (indirect calls, vtables, API hashing, decrypted strings) directly onto the static ego-graph.

### Step 5.1 — Static Cliff Bridges (Zero-Runtime)

- [ ] **Low-Fan-In Shared Global Edges (`data_bridge`):** Allow `_extract_khop_graph` to optionally traverse low-xref static globals/singletons (`xref_count <= N`, e.g. `<= 12`, filtered by Stage 4's multi-channel hub/IDF guard) as secondary `data_bridge` edges so producer/consumer pairs connected only through shared state (UnityEvents, flags, singletons) become reachable without a direct `call` edge.
- [ ] **Callback & Data-Ref Cliff Bridging:** Extend Stage 4's `indirect_cliff` markers to optionally link deterministic callback/thread/coroutine function-pointer registrations (`lea rdx, sub_Target` passed into schedulers, state machines, or delegates) as typed edges.
- [ ] **ABI-Aware Metadata / Vtable Slot Bridging:** Combine Stage 4's declarative ABI descriptors with C++ RTTI or IL2CPP class/interface metadata overlays to link indirect virtual call sites (`[reg + 0xOFF]`) to plausible concrete override targets without cross-table stride confusion.

### Step 5.2 — Pluggable Runtime Trace Overlay (`runtime_trace.json`)

- [ ] **Disassembler-Agnostic Runtime Overlay Loader (`load_runtime_overlay`):** Extend the existing read-only overlay adapter to ingest lightweight JSON traces captured externally (e.g., Frida Stalker/Interceptor, x64dbg, Intel PT, or DynamoRIO) containing:
  - `runtime_edges`: Observed `caller_rva -> callee_rva` transitions (bridges indirect `call rax`, vtables, delegates, and API-hashed calls).
  - `runtime_apis`: Observed OS-boundary API hits (`WSASend`, `CreateFileW`, `QueryPerformanceCounter`, etc.) linked back to their caller RVA when static IAT xrefs are hidden.
  - `runtime_strings`: Decrypted string literals captured from string-decryptor hooks or runtime memory snapshots, keyed by caller RVA.
- [ ] **Unified Static + Runtime BFS:** Merge `runtime_edges` into `_extract_khop_graph` with explicit edge typing (`type: "runtime_call"`) and hub boundary-stopping intact, so static and dynamic neighborhoods compress into the same compact bundle.

### Step 5.3 — Differential Coverage & Execution Residue ("Idle vs. Action")

- [ ] **Differential Action Heat (`baseline` vs. `action` traces):** Accept a baseline (idle) coverage set and an active-interaction coverage set (e.g., pressing Attack, saving a file, triggering a network sync), computing `action_heat` for functions that execute _only_ during the target behavior.
- [ ] **Canary / Memory-Watch Residue Links:** Allow optional memory-watchpoint / canary-hit logs (`address -> touching_func_rva`) to surface as synthetic landmarks/anchors in `hunt_keyword_neighborhood_from_ida` and k-hop scoring—exposing state-mutating functions even when symbols and strings are stripped or obfuscated.

### Step 5.4 — Visualizer & AI Prompt Pack Hybrid Upgrades

- [ ] **Hybrid Edge Styling in `visualizer/index.html`:** Visually differentiate edge types (`calls` solid, `runtime_call` glowing/highlighted, `data_bridge` dotted, `vtable` dashed), highlight `indirect_cliff` boundary nodes, and render `action_heat` halos for differential-coverage nodes.
- [ ] **Prompt Pack Runtime Annotations:** Surface `indirect_cliff` counts, runtime-resolved indirect targets, decrypted runtime strings, and differential `action_heat` tags inside `build_ai_prompt_pack` while preserving the ~400–600 token budget.

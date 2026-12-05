# Six Degrees — Roadmap & Tracking

## Stage 1 — Single-Function k-Hop Context Extractor (Complete)

- [x] Core k-hop BFS + hop-decayed probabilistic domain scoring (`6701451`)
- [x] Token-based landmark matching (camelCase / `_` splitting), PE IAT + ELF `.plt` import resolution, x86 + ARM64 struct offsets, CRT & hub filtering (`a85f20e`)
- [x] **Point 1:** IDF ubiquity damping (`1 / log2(max(2, xref_count))`), generic OS plumbing stop-list, Winsock overrides, and low-weight *Concurrency / Sync* domain (`f53be82`)
- [x] **Point 2:** UTF-16 / wide string extraction (`STRTYPE_C_16`) with printable-string validation + `std::vector` container guard (`1d8f23d`)
- [x] **Point 3:** Adaptive hop expansion (2 → 3 hops when sparse/weak) + bounded caller (`caller_cap=64`) and instruction (`max_insns=1500`) scans for large binaries (`b8f1373`)
- [x] **Wrap-up:** Confidence tiers (`high`/`medium`/`low`/`none`), visualizer HTML escaping, and 3-hop ring scaling (`c52a0c1`)

## Stage 2 — Reverse Six Degrees (Whole-Binary Landmark Mapping) (Complete)

- [x] **Step 2.1 — Landmark Seed Collector:** Enumerate high-signal imports and exports across the binary with IDF damping and obfuscated-symbol filtering (`9a9e600`)
- [x] **Step 2.2 — Outward 2-Hop Propagation:** Walk 1–2 hops backwards from seeds to rank unnamed `sub_*` functions per domain (`e9faf9f`)
- [x] **Step 2.3 — Exportable Subsystem Map:** Export `six_degrees_map_<binary>.json` + IDA output table and `Ctrl+Shift+7` action (`246192d`)

## Stage 3 — Local-First Semantic Synthesis & Pluggable Overlays (Complete)

- [x] **Step 3.1 — Zero-AI Deterministic Suggestions & Escalation Gate:** Local `sd_<domain>_<anchor>_<addr>` naming + `[SixDegrees]` comments at \$0; `needs_ai` escalation only for ambiguous splits, low/none confidence, or rich shared struct offsets (`20b08cf`)
- [x] **Step 3.2 — Ultra-Compact AI Prompt Pack:** ~350–700 token prompt generator (`--ai-prompt`) with upfront token estimation (`cb8cf74`)
- [x] **Step 3.3 — Safe, Opt-In IDA Annotation Applier:** Dry-run default, never overwrites user-named functions, idempotent comments (`6f635b0`)
- [x] **Cross-Platform ELF/ARM64 Patch:** `.plt` 0-hop pass-through, accurate `.plt` IDF xref counts, Itanium C++ STL filter, JNI overrides (`8cb3a28`)
- [x] **RE Data Hunt Upgrades:** Shared globals (`drefs`) tracking + goal-directed anchor search (`hunt_keyword_neighborhood_from_ida`) (`8d7c1b9`)
- [x] **Pluggable Symbol/Metadata Overlays:** Read-only in-memory adapter supporting `il2cpp.json`, `script.json`, streaming `il2cpp.cs` / `dump.cs`, and generic JSON maps + app-code priority (`eff5612`, `99971c1`)
- [x] **Windows Sync Polish:** `CriticalSection` APIs mapped to *Concurrency / Sync* (`f6220ed`)

### Verified Real-World Benchmarks
1. **Aottg2 (`GameAssembly.dll`)** — 75.7 MB, 193,639 functions, Windows PE x64, encrypted metadata (pure static mode)
2. **Android APK (`libil2cpp.so`)** — 70.7 MB, 235,688 functions, Android ELF ARM64 + `il2cpp.json` overlay (190k symbols)
3. **Limbus Company (`GameAssembly.dll`)** — 175.7 MB, 387,942 functions, Unity 6 v39 Windows PE x64 + streaming `il2cpp.cs` overlay (192k symbols)

---

## Stage 4 — Ghidra Port & Polish (Next Target)

### Primary Goal: Free & Open-Source Ghidra Support
- [ ] **Split shared pure-Python core (`six_degrees_core.py`):** Move scoring, IDF damping, tokenizing, local-first naming, AI prompt pack, and pluggable overlay loaders into a disassembler-agnostic core module.
- [ ] **Build Ghidra backend (`six_degrees_ghidra.py` — PyGhidra / Ghidra 11–12+):** Implement k-hop BFS, Reverse Six Degrees, shared offsets/globals, and keyword hunt using Ghidra's `FunctionManager`, `ReferenceManager`, `SymbolTable`, and `DecompInterface`, emitting the **exact same JSON bundle schema** so `visualizer/index.html` works identically for both IDA and Ghidra users.

### Remaining Polish Items (Both IDA & Ghidra)
- [ ] **IDA Hotkey & Dialogs (`Ctrl+Shift+8`):** Interactive input box for `hunt_keyword_neighborhood_from_ida` + file picker for `load_symbol_overlay`.
- [ ] **Cold String-Scan Guard:** Default `scan_strings=False` in `hunt_keyword_neighborhood_from_ida` whenever a symbol overlay is loaded (prevents cold `idautils.Strings()` stalls on 150MB+ binaries).
- [ ] **C++ Symbol Demangling:** Use `ida_name.demangle_name` / Ghidra `DemanglerUtil` for cleaner MSVC and Itanium (`_Z...`) evidence labels.
- [ ] **External Custom Domain Packs:** Optional JSON domain keyword extensions (Crypto, Audio, Graphics/D3D/Vulkan, etc.) without editing core code.
- [ ] **Non-Unity Native Test Case:** Validate on a pure C/C++/Rust binary (e.g., open-source game or native library) to confirm zero Unity bias.

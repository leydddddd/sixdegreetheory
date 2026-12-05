# Six Degrees IDA — Roadmap & Tracking

## Stage 1 — Single-Function k-Hop Context Extractor (Complete)

- [x] Core k-hop BFS + hop-decayed probabilistic domain scoring (`6701451`)
- [x] Token-based landmark matching (camelCase / `_` splitting), PE IAT + ELF `.plt` import resolution, x86 + ARM64 struct offsets, CRT & hub filtering (`a85f20e`)
- [x] **Point 1:** IDF ubiquity damping (`1 / log2(max(2, xref_count))`), generic OS plumbing stop-list, Winsock overrides, and low-weight *Concurrency / Sync* domain (`f53be82`)
- [x] **Point 2:** UTF-16 / wide string extraction (`STRTYPE_C_16`) with printable-string validation + `std::vector` container guard (`1d8f23d`)
- [x] **Point 3:** Adaptive hop expansion (2 → 3 hops when sparse/weak) + bounded caller (`caller_cap=64`) and instruction (`max_insns=1500`) scans for large binaries (`b8f1373`)
- [x] **Wrap-up:** Confidence tiers (`high`/`medium`/`low`/`none`), visualizer HTML escaping, and 3-hop ring scaling (`c52a0c1`)

### Stage 1 Leftovers (Revisit Across New Environments)

1. **C++ Symbol Demangling (`ida_name.demangle_name`):**
   Demangle MSVC (`?...@@...`) and Itanium (`_Z...` on Linux/Android) symbols before display and tokenization so evidence labels are cleaner and easier to read.
2. **ARM64 ELF (`lib*.so`) Live Verification (Done):**
   Verified on Android ARM64 `libil2cpp.so` (235,688 functions); added `.plt` 0-hop pass-through, accurate `.plt` IDF xref counting, `JNI_OnLoad`/`JNI_OnUnload` overrides, and Itanium C++ STL (`_ZSt`/`_ZNSt`/`_ZNKSt`) filtering.
3. **Indirect / Virtual Calls Boundary:**
   Static `XrefsFrom` does not cross indirect calls (`call [rax+0x28]`, vtable dispatch, function pointers). Consider optional vtable/RTTI heuristics or explicitly flagging high indirect-call density in a function's summary.
4. **External / Custom Domain Profiles:**
   Allow loading extra domain keyword packs (e.g., Crypto, Anti-Cheat, Audio, Graphics/D3D/Vulkan) from an external JSON file without editing `six_degrees_ida.py`.

---

## Stage 2 — Reverse Six Degrees (Whole-Binary Landmark Mapping)

- [x] **Step 2.1 — Landmark Seed Collector:** Enumerate high-signal imports and exports across the entire binary, score them with IDF damping, and group seeds by domain in <1s.
- [x] **Step 2.2 — Outward 2-Hop Propagation:** Walk 1–2 hops backwards from collected seeds to score unnamed `sub_*` functions across the binary and rank top candidates per domain.
- [x] **Step 2.3 — Exportable Subsystem Map:** Export a compact `six_degrees_map.json` summary (plus IDA output table and `Ctrl+Shift+7` action) so analysts can jump directly to high-confidence `sub_*` clusters.

---

## Stage 3 — Local-First Semantic Synthesis (AI as Last Resort / Speed-Up)

- [x] **Step 3.1 — Zero-AI Deterministic Suggestions & Escalation Gate:** Automatically generate safe local names (`sd_<domain>_<anchor>_<addr>`) and `[SixDegrees]` comments for clear HIGH/MEDIUM `sub_*` functions at \$0 cost; flag `needs_ai` only for ambiguous splits, low/none confidence, or rich shared struct offsets.
- [x] **Step 3.2 — Ultra-Compact AI Prompt Pack:** Distill escalated functions into ~350–700 token prompts (summary + shared offsets + informative hop-1 neighbors + trimmed root pseudocode) with upfront token-budget estimation (`--ai-prompt`).
- [x] **Step 3.3 — Safe, Opt-In IDA Annotation Applier:** Apply either zero-AI deterministic or AI-returned names/comments back into IDA (`apply_annotations_to_ida`, `apply_local_map_annotations_in_ida`), dry-run by default, never overwriting user-named functions.

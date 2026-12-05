<div align="center">

### Six Degrees Separation of IDA

</div>

---

A lightweight **IDAPython plugin + interactive k-hop spider-web visualizer** that applies the **"Six Degrees of Separation"** principle to reverse engineering and AI-assisted program comprehension.

Instead of dumping thousands of lines of raw decompiled code into an AI (costly and noisy), **Six Degrees IDA** walks **2–3 hops** around your current cursor in IDA Pro, collects nearby **landmarks** (strings, standard library/engine APIs, and shared struct offsets), computes **hop-decayed probabilistic role scores**, and exports a compact JSON context bundle.

## Project Structure

- `six_degrees_ida.py` — Drop-in IDAPython script & plugin (also runnable standalone via `python six_degrees_ida.py`)
- `sample_target/mini_sim.c` — Benign self-contained C test target (designed to be compiled with stripped symbols `-s` so you can test unmasking anonymous `sub_*` functions)
- `visualizer/index.html` — Zero-dependency interactive browser viewer for inspecting exported `six_degrees_*.json` bundles

## Using in IDA Pro

### Option 1: Quick Run (No Install)
1. Open any binary in IDA Pro (for example, a compiled `mini_sim.exe`).
2. Place your cursor inside an unnamed function (e.g., `sub_*`).
3. Click **File → Script file...** and select `six_degrees_ida.py`.
4. View the probabilistic role summary in IDA's **Output** window, and open the exported `six_degrees_<func>.json` in `visualizer/index.html` (or share that tiny JSON slice with an AI).

### Option 2: Install as a Hotkey Plugin
1. Copy `six_degrees_ida.py` into your IDA plugins folder (e.g., `<IDA_DIR>\plugins\six_degrees_ida.py`).
2. Restart IDA Pro.
3. Place your cursor inside any function and press **`Ctrl + Shift + 6`** (or **Edit → Plugins → Six Degrees Context**).

## Compiling the Benign Test Target

If you have `gcc` or `clang` installed:

```bash
gcc -O1 -s sample_target/mini_sim.c -lm -o mini_sim.exe
```

Notice that `apply_damage` has **zero strings and zero library calls of its own**—once stripped, it looks like an anonymous `sub_*` function. Running **Six Degrees IDA** on it walks 1–2 hops to `on_respawn`, `sim_tick`, `save_state`, and `update_physics` to surface the nearby strings (`"Player health reached 0"`), APIs (`printf`, `fopen`, `sin`, `cos`), and shared struct offsets (`+0x10`, `+0x14`, `+0x18`).

## Testing Standalone (Outside IDA)

```bash
python six_degrees_ida.py
```

Or open `visualizer/index.html` directly in your browser to explore the built-in `mini_sim.exe` demo graph.

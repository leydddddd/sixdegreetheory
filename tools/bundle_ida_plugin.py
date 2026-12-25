"""
Bundle `six_degrees_core.py` and `six_degrees_ida.py` into a single standalone
IDA Pro plugin `.py` file so users can drop one file into `<IDA_DIR>/plugins/`.

Usage:
  python tools/bundle_ida_plugin.py [--out dist/six_degrees_ida_bundled.py]
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from typing import List


_BEGIN_MARKER = "# --- BEGIN CORE IMPORT (replaced by tools/bundle_ida_plugin.py) ---"
_END_MARKER = "# --- END CORE IMPORT (replaced by tools/bundle_ida_plugin.py) ---"


def _prepare_core_body(core_src: str) -> str:
    """Strip module docstring, `from __future__`, and `__main__` tail from core source."""
    text = core_src.lstrip()
    # Strip leading module docstring if present
    if text.startswith('"""'):
        end_doc = text.find('"""', 3)
        if end_doc != -1:
            text = text[end_doc + 3 :].lstrip("\r\n")

    # Strip `from __future__ import ...` lines
    text = re.sub(r"^from\s+__future__\s+import\s+[^\r\n]+\r?\n?", "", text, flags=re.MULTILINE)

    # Strip trailing `if __name__ == "__main__":` block
    main_idx = text.rfind('\nif __name__ == "__main__":')
    if main_idx != -1:
        text = text[:main_idx].rstrip() + "\n"

    return (
        "# --- BEGIN INLINED CORE ---\n"
        + text
        + "# --- END INLINED CORE ---"
    )


def bundle_plugin(repo_root: str, out_path: str) -> str:
    """Build standalone bundled IDA plugin and write it to `out_path`."""
    core_path = os.path.join(repo_root, "six_degrees_core.py")
    ida_path = os.path.join(repo_root, "six_degrees_ida.py")

    with open(core_path, "r", encoding="utf-8") as fh:
        core_src = fh.read()
    with open(ida_path, "r", encoding="utf-8") as fh:
        ida_src = fh.read()

    start_idx = ida_src.find(_BEGIN_MARKER)
    end_idx = ida_src.find(_END_MARKER)
    if start_idx == -1 or end_idx == -1 or end_idx <= start_idx:
        raise RuntimeError("Could not locate CORE IMPORT markers in six_degrees_ida.py")

    core_body = _prepare_core_body(core_src)
    bundled = (
        ida_src[:start_idx]
        + core_body
        + ida_src[end_idx + len(_END_MARKER) :]
    )
    # Remove any remaining docstring mention of six_degrees_core.py in standalone bundle
    bundled = bundled.replace(" (plus six_degrees_core.py, or build a\n                single-file plugin via `python tools/bundle_ida_plugin.py`)", "")

    out_abs = os.path.abspath(out_path)
    os.makedirs(os.path.dirname(out_abs), exist_ok=True)
    with open(out_abs, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(bundled)
    return out_abs


def main(argv: List[str] | None = None) -> int:
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    default_out = os.path.join(repo_root, "dist", "six_degrees_ida_bundled.py")

    parser = argparse.ArgumentParser(
        description="Bundle six_degrees_core.py + six_degrees_ida.py into a single-file IDA plugin."
    )
    parser.add_argument(
        "--out",
        default=default_out,
        help=f"Output file path (default: {default_out})",
    )
    args = parser.parse_args(argv)

    out_abs = bundle_plugin(repo_root, args.out)
    size = os.path.getsize(out_abs)
    print(f"Bundled single-file IDA plugin -> {out_abs} ({size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

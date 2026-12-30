#!/usr/bin/env python3
"""Thin wrapper around rustup's bundled `ld.lld.exe` for `x86_64-pc-windows-gnu`.

GNU `ld.exe` in `windows-gnu` self-contained builds mislinks `raw-dylib` short import
libraries (causing `.idata` IAT corruption and `STATUS_ACCESS_VIOLATION` on startup when
linking crates using `windows`/`windows-sys` `raw-dylib`). Rust's bundled `ld.lld.exe`
links `raw-dylib` cleanly, but parses GNU `@response` files with POSIX backslash escaping,
which splits workspace paths containing spaces. This wrapper quotes `@response` file lines
and delegates directly to `ld.lld.exe`.
"""

from __future__ import annotations

import os
import pathlib
import shlex
import shutil
import subprocess
import sys
import tempfile


def find_lld() -> str:
    home = pathlib.Path.home()
    candidate = (
        home
        / ".rustup"
        / "toolchains"
        / "stable-x86_64-pc-windows-gnu"
        / "lib"
        / "rustlib"
        / "x86_64-pc-windows-gnu"
        / "bin"
        / "gcc-ld"
        / "ld.lld.exe"
    )
    if candidate.exists():
        return str(candidate)
    found = shutil.which("ld.lld") or shutil.which("ld.lld.exe")
    if found:
        return found
    sys.stderr.write("error: could not locate ld.lld.exe for x86_64-pc-windows-gnu\n")
    sys.exit(1)


def normalize_rsp(path: str) -> str:
    raw = pathlib.Path(path).read_bytes()
    # rustc writes UTF-16LE (with BOM) or UTF-8 response files on Windows.
    if raw.startswith(b"\xff\xfe"):
        text = raw.decode("utf-16")
    else:
        text = raw.decode("utf-8", errors="replace")

    out_lines: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        tokens = shlex.split(stripped, posix=True)
        for tok in tokens:
            # Convert Windows backslashes to forward slashes so lld never treats them as escapes.
            cleaned = tok.replace("\\", "/")
            escaped = cleaned.replace('"', '\\"')
            out_lines.append(f'"{escaped}"')

    fd, tmp_path = tempfile.mkstemp(prefix="gtt-lld-", suffix=".rsp")
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(out_lines) + "\n")
    return tmp_path


def main() -> int:
    lld = find_lld()
    new_args: list[str] = []
    temp_files: list[str] = []
    try:
        for arg in sys.argv[1:]:
            if arg.startswith("@") and len(arg) > 1 and os.path.isfile(arg[1:]):
                fixed = normalize_rsp(arg[1:])
                temp_files.append(fixed)
                new_args.append(f"@{fixed}")
            else:
                new_args.append(arg)
        res = subprocess.run([lld, *new_args])
        return res.returncode
    finally:
        for tmp in temp_files:
            try:
                os.unlink(tmp)
            except OSError:
                pass


if __name__ == "__main__":
    sys.exit(main())

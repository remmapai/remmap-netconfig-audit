"""Input loading for remmap-netconfig-audit. Offline: reads local files or stdin only."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass

CONFIG_SUFFIXES = (".cfg", ".conf", ".txt", ".config", ".ios", ".junos", ".eos", ".nxos", ".frr")
MAX_BYTES = 20 * 1024 * 1024


@dataclass
class Loaded:
    path: str
    text: str | None
    error: str | None = None


def _read_file(path: str, display: str) -> Loaded:
    try:
        size = os.path.getsize(path)
        if size > MAX_BYTES:
            return Loaded(display, None, "file is larger than %d bytes" % MAX_BYTES)
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        return Loaded(display, None, "cannot read file: %s" % (exc.strerror or exc))
    if b"\x00" in data[:8192]:
        return Loaded(display, None, "not a text configuration (binary data)")
    try:
        return Loaded(display, data.decode("utf-8"))
    except UnicodeDecodeError:
        return Loaded(display, data.decode("latin-1"))


def _read_stdin() -> Loaded:
    data = sys.stdin.buffer.read() if hasattr(sys.stdin, "buffer") else sys.stdin.read().encode("utf-8")
    if b"\x00" in data[:8192]:
        return Loaded("<stdin>", None, "not a text configuration (binary data)")
    try:
        return Loaded("<stdin>", data.decode("utf-8"))
    except UnicodeDecodeError:
        return Loaded("<stdin>", data.decode("latin-1"))


def load_paths(paths: list[str]) -> list[Loaded]:
    out: list[Loaded] = []
    seen: set[str] = set()
    for p in paths:
        if p == "-":
            out.append(_read_stdin())
            continue
        if os.path.isdir(p):
            found = []
            for root, dirs, files in os.walk(p):
                dirs[:] = sorted(d for d in dirs if not d.startswith("."))
                for f in sorted(files):
                    if f.lower().endswith(CONFIG_SUFFIXES):
                        found.append(os.path.join(root, f))
            if not found:
                out.append(Loaded(p, None, "no configuration files (%s) found in directory" % ", ".join(CONFIG_SUFFIXES)))
            for f in found:
                rp = os.path.realpath(f)
                if rp in seen:
                    continue
                seen.add(rp)
                out.append(_read_file(f, f))
            continue
        if not os.path.exists(p):
            out.append(Loaded(p, None, "path does not exist"))
            continue
        rp = os.path.realpath(p)
        if rp in seen:
            continue
        seen.add(rp)
        out.append(_read_file(p, p))
    return out

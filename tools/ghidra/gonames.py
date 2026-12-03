#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""Function names of a Go program, read from its pclntab (the table the Go runtime keeps for stack traces).

Go binaries are usually stripped of symbols, but the runtime needs every function's name, so the table stays. Ghidra
reads it only for the Go versions it knows; this reader handles the table layouts of Go 1.2 to 1.26 itself.

Usage: gonames.py <file>   prints "<hex address> <name>" lines, or nothing when the file is not a Go program.
Lines starting with "# note:" explain what was found when it is worth telling the owner.
Reads bytes only; every offset is bounds-checked because the file was written by an attacker.
"""
from __future__ import annotations

import re
import struct
import sys

MAGICS = {0xFFFFFFFB: "1.2", 0xFFFFFFFA: "1.16", 0xFFFFFFF0: "1.18", 0xFFFFFFF1: "1.20"}
MAX_FUNCS = 200_000
MAX_NAME = 512


class Bad(Exception):
    pass


class Table:
    def __init__(self, data: bytes, start: int, little: bool, version: str = ""):
        self.d, self.s, self.e = data, start, "<" if little else ">"
        self.version = version or MAGICS.get(self.u32(0))
        if not self.version or data[start + 4:start + 6] != b"\0\0":
            raise Bad("not a pclntab")
        self.quantum, self.ptr = data[start + 6], data[start + 7]
        if self.quantum not in (1, 2, 4) or self.ptr not in (4, 8):
            raise Bad("bad header")

    def need(self, off: int, n: int):
        if off < 0 or self.s + off + n > len(self.d):
            raise Bad("out of bounds")

    def u32(self, off: int) -> int:
        self.need(off, 4)
        return struct.unpack_from(self.e + "I", self.d, self.s + off)[0]

    def i32(self, off: int) -> int:
        self.need(off, 4)
        return struct.unpack_from(self.e + "i", self.d, self.s + off)[0]

    def uptr(self, off: int) -> int:
        self.need(off, self.ptr)
        return struct.unpack_from(self.e + ("Q" if self.ptr == 8 else "I"), self.d, self.s + off)[0]

    def word(self, i: int) -> int:                 # i-th pointer-sized header field after the first 8 bytes
        return self.uptr(8 + i * self.ptr)

    def cstr(self, off: int) -> str:
        self.need(off, 1)
        end = self.d.find(b"\0", self.s + off, self.s + off + MAX_NAME)
        if end < 0:
            raise Bad("unterminated name")
        raw = self.d[self.s + off:end]
        try:
            name = raw.decode("utf-8")              # Go uses a middle dot in some generated names
        except UnicodeDecodeError:
            raise Bad("unreadable name") from None
        if not name or any(ord(c) < 0x20 or ord(c) == 0x7F for c in name):
            raise Bad("unreadable name")
        # Ghidra symbol names: printable ASCII without spaces
        return "".join(c if 0x21 <= ord(c) <= 0x7E else "_" for c in name)

    def functions(self) -> list[tuple[int, str]]:
        nfunc = self.word(0)
        if not 0 < nfunc <= MAX_FUNCS:
            raise Bad("bad function count")
        out = []
        if self.version in ("1.18", "1.20"):
            # nfunc, nfiles, textStart, funcnameOffset, cuOffset, filetabOffset, pctabOffset, pclnOffset
            text, names, pcln = self.word(2), self.word(3), self.word(7)
            for i in range(nfunc):
                entry_off, func_off = self.u32(pcln + 8 * i), self.u32(pcln + 8 * i + 4)
                name_off = self.i32(pcln + func_off + 4)
                out.append((text + entry_off, self.cstr(names + name_off)))
        elif self.version == "1.16":
            # nfunc, nfiles, funcnameOffset, cuOffset, filetabOffset, pctabOffset, pclnOffset
            names, pcln = self.word(2), self.word(6)
            for i in range(nfunc):
                entry, func_off = self.uptr(pcln + 2 * self.ptr * i), self.uptr(pcln + 2 * self.ptr * i + self.ptr)
                name_off = self.i32(pcln + func_off + self.ptr)
                out.append((entry, self.cstr(names + name_off)))
        else:
            # nfunc, then the function table right after it; names are offsets from the table start
            tab = 8 + self.ptr
            for i in range(nfunc):
                entry, func_off = self.uptr(tab + 2 * self.ptr * i), self.uptr(tab + 2 * self.ptr * i + self.ptr)
                name_off = self.i32(func_off + self.ptr)
                out.append((entry, self.cstr(name_off)))
        return out


def _plausible(funcs: list[tuple[int, str]]) -> bool:
    return (len(funcs) >= 4 and any(n.startswith("runtime.") for _, n in funcs)
            and sum(1 for _, n in funcs if "." in n) * 2 >= len(funcs))


def find_damaged(data: bytes, limit: int = 20000) -> list[tuple[int, str]]:
    """Some bots overwrite the table's magic number so that tools don't recognize it. The rest of the header is
    still intact (the runtime needs it), so look for that shape and try each layout on it."""
    tries = 0
    for m in re.finditer(rb"\x00\x00[\x01\x02\x04][\x04\x08]", data):
        start = m.start() - 4
        if start < 0 or start % 4:
            continue
        tries += 1
        if tries > limit:
            break
        for version in ("1.20", "1.16", "1.2"):
            for little in (True, False):
                try:
                    funcs = Table(data, start, little, version).functions()
                    if _plausible(funcs):
                        return funcs
                except Bad:
                    pass
    return []


def find(data: bytes) -> list[tuple[int, str]]:
    """Every place that starts like a pclntab is tried; the first one that parses completely wins."""
    for magic in MAGICS:
        for little in (True, False):
            pat = struct.pack("<I" if little else ">I", magic) + b"\0\0"
            pos = data.find(pat)
            tries = 0
            while pos >= 0 and tries < 50:
                tries += 1
                try:
                    funcs = Table(data, pos, little).functions()
                    if _plausible(funcs):
                        return funcs
                except Bad:
                    pass
                pos = data.find(pat, pos + 1)
    return []


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__.strip().splitlines()[-2], file=sys.stderr)
        return 2
    with open(argv[1], "rb") as f:
        data = f.read(64 * 1024 * 1024)
    funcs = find(data)
    if not funcs:
        funcs = find_damaged(data)
        if funcs:
            print("# note: the Go function table's header had been altered (a trick to hide it from analysis tools); "
                  "names were read from it anyway")
    for addr, name in funcs:
        print(f"{addr:x} {name}")
    if not funcs and (b"runtime.morestack" in data or b"Go buildinf:" in data or b"runtime.goexit" in data):
        print("# note: this looks like a Go program, but its function table could not be read, so functions keep "
              "Ghidra's FUN_ names")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

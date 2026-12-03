# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""Read-only tools the AI investigator uses on a sample Ghidra has analyzed.

Everything here reads data LanPulse already has: the Ghidra report, the index the report script wrote beside it
(functions, callers, callees, strings, pre-decompiled C) and the bytes of the file Ghidra read. Nothing runs the
sample, nothing touches the network, and the decryptors are fixed code: the model chooses which one to try and with
what key, never what code runs. Every argument comes from the model and is treated as untrusted.
"""
from __future__ import annotations

import base64
import binascii
import re
import struct

import ghidralook

MAX_OUT = 6000           # characters of one tool result shown to the model
MAX_READ = 512           # bytes one read_bytes or decrypt call may cover


class ToolError(Exception):
    pass


# --------------------------------------------------------------------------- addresses -> file offsets
def _addr(v) -> int:
    """'00012088', '0x12088', 'ram:00012088' or an integer."""
    if isinstance(v, bool):
        raise ToolError("address must be hex text like 0x12088")
    if isinstance(v, int):
        a = v
    else:
        t = str(v or "").strip().lower().split(":")[-1]
        t = t[2:] if t.startswith("0x") else t
        if not re.fullmatch(r"[0-9a-f]{1,16}", t):
            raise ToolError("address must be hex text like 0x12088")
        a = int(t, 16)
    if a < 0 or a >= 1 << 64:
        raise ToolError("address out of range")
    return a


def segments(data: bytes) -> list[tuple[int, int, int]]:
    """(virtual address, file offset, size) of each part of an ELF or PE file that is loaded from the file."""
    out = []
    try:
        if data[:4] == b"\x7fELF":
            b64, little = data[4] == 2, data[5] == 1
            e = "<" if little else ">"
            if b64:
                phoff, = struct.unpack_from(e + "Q", data, 0x20)
                phentsize, phnum = struct.unpack_from(e + "HH", data, 0x36)
            else:
                phoff, = struct.unpack_from(e + "I", data, 0x1C)
                phentsize, phnum = struct.unpack_from(e + "HH", data, 0x2A)
            for i in range(min(phnum, 64)):
                o = phoff + i * phentsize
                if b64:
                    p_type, _flags, off, vaddr, _paddr, filesz = struct.unpack_from(e + "IIQQQQ", data, o)
                else:
                    p_type, off, vaddr, _paddr, filesz = struct.unpack_from(e + "IIIII", data, o)
                if p_type == 1 and filesz:
                    out.append((vaddr, off, filesz))
        elif data[:2] == b"MZ":
            pe, = struct.unpack_from("<I", data, 0x3C)
            if data[pe:pe + 4] != b"PE\0\0":
                return []
            nsec, = struct.unpack_from("<H", data, pe + 6)
            optsize, = struct.unpack_from("<H", data, pe + 20)
            opt = pe + 24
            magic, = struct.unpack_from("<H", data, opt)
            base = struct.unpack_from("<Q", data, opt + 24)[0] if magic == 0x20B else struct.unpack_from("<I", data, opt + 28)[0]
            sec = opt + optsize
            for i in range(min(nsec, 96)):
                vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", data, sec + 40 * i + 8)
                size = min(vsize or rawsize, rawsize)
                if size:
                    out.append((base + va, rawptr, size))
    except struct.error:
        return out
    return [(v, o, n) for v, o, n in out if 0 <= o < len(data)]


# --------------------------------------------------------------------------- decryptors (fixed code)
def rc4(key: bytes, data: bytes) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray()
    for c in data:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(c ^ s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


def _hexkey(v, lo: int = 1, hi: int = 32) -> bytes:
    t = re.sub(r"[\s:]|0x", "", str(v or "").lower())
    try:
        k = bytes.fromhex(t)
    except ValueError:
        raise ToolError("key must be hex bytes, like 22 or deadbeef") from None
    if not lo <= len(k) <= hi:
        raise ToolError(f"key must be {lo} to {hi} bytes")
    return k


def _text_of(b: bytes) -> str:
    return ghidralook._show(b)


def _readability(b: bytes) -> float:
    body = b.rstrip(b"\0")
    if not body:
        return 0.0
    return sum(1 for c in body if 32 <= c < 127 or c in (9, 10)) / len(body)


def _wordiness(b: bytes) -> float:
    """Tie-break between equally printable results: letters, digits and common path/URL punctuation."""
    body = b.rstrip(b"\0")
    return sum(1 for c in body if chr(c).isalnum() or c in b" ./:-_") / max(1, len(body))


def _char_constants(c: str) -> list[str]:
    """Hex constants in decompiled code that are printable ASCII (0x3a is ':', the host:port joiner), at most 12."""
    out = []
    for m in re.finditer(r"\b0x([2-7][0-9a-f])\b", c, re.I):
        v = int(m.group(1), 16)
        if 0x20 <= v < 0x7f:
            label = f"0x{v:02x}={chr(v)!r}"
            if label not in out:
                out.append(label)
        if len(out) >= 12:
            break
    return out


# --------------------------------------------------------------------------- the workspace
TOOLS = [
    ("list_functions", "query (text in the name, optional), own_code_only (default true), offset, limit (max 60)",
     "Functions with address, score and why they were flagged. Library code (Go/Rust/C++ runtime) is hidden unless "
     "own_code_only is false."),
    ("function", "name_or_address",
     "One function: size, score, why, what it calls, who calls it, strings it uses, kernel calls, and decompiled C "
     "when Ghidra decompiled it ahead of time."),
    ("search_strings", "query (text, optional), offset, limit (max 80)", "Strings Ghidra found, with the functions that use them."),
    ("callers", "name_or_address", "Functions that call this one, and their scores."),
    ("read_bytes", "address, length (max 512)", "Raw bytes at a program address, as hex and text."),
    ("decrypt", "address, length (max 512), method (xor | xor_brute | rc4 | mirai_arm5 | base64), key (hex, for xor/rc4; 16-byte seed for mirai_arm5)",
     "Runs one of LanPulse's fixed decryptors on bytes from the file. xor_brute tries every single-byte key and "
     "shows the most readable results."),
    ("string_table", "", "The Mirai-style encrypted string table LanPulse found and its decryption, if any."),
]


class Workspace:
    def __init__(self, report: dict, index: dict | None, data: bytes):
        self.report = report or {}
        self.index = index or {}
        self.data = data or b""
        self.segs = segments(self.data)
        self.fns = [f for f in self.index.get("functions", []) if isinstance(f, dict)]
        if not self.fns:                                    # an older analysis without an index: use the report
            self.fns = [dict(f, calls=[], called_by=[]) for f in self.report.get("functions", [])]
        self.by_addr = {self._norm(f.get("address")): f for f in self.fns}
        self.by_name = {}
        for f in self.fns:
            self.by_name.setdefault(str(f.get("name", "")).lower(), f)
        dec = self.index.get("decompiled") or {}
        if not dec:
            dec = {d.get("address"): d.get("c") for d in self.report.get("decompiled", []) if isinstance(d, dict)}
        self.c = {self._norm(a): c for a, c in dec.items() if isinstance(c, str)}
        self.strings = self.index.get("strings") or self.report.get("strings") or []

    @staticmethod
    def _norm(a) -> int:
        try:
            return _addr(a)
        except ToolError:
            return -1

    def call(self, name: str, args) -> str:
        args = args if isinstance(args, dict) else {}
        fn = {"list_functions": self.list_functions, "function": self.function, "search_strings": self.search_strings,
              "callers": self.callers, "read_bytes": self.read_bytes, "decrypt": self.decrypt,
              "string_table": self.string_table}.get(str(name))
        if fn is None:
            raise ToolError(f"unknown tool {str(name)[:40]!r}; the tools are " + ", ".join(t[0] for t in TOOLS))
        out = fn(args)
        return out if len(out) <= MAX_OUT else out[:MAX_OUT] + f"\n[cut at {MAX_OUT} characters]"

    # ---- helpers
    def _find(self, key) -> dict:
        k = str(key or "").strip()
        if not k:
            raise ToolError("name_or_address is required")
        f = self.by_name.get(k.lower())
        if f is None:
            a = self._norm(k)
            f = self.by_addr.get(a)
            if f is None and a >= 0:                          # an address inside a function
                for x in self.fns:
                    start = self._norm(x.get("address"))
                    if 0 <= start <= a < start + max(1, int(x.get("size") or 0)):
                        f = x
                        break
        if f is None:
            raise ToolError(f"no function named or at {k[:80]!r}; use list_functions")
        return f

    @staticmethod
    def _int(v, default: int, lo: int, hi: int) -> int:
        try:
            n = int(v)
        except (TypeError, ValueError):
            n = default
        return max(lo, min(hi, n))

    def _bytes(self, address, length) -> bytes:
        a, n = _addr(address), self._int(length, 64, 1, MAX_READ)
        for vaddr, off, size in self.segs:
            if vaddr <= a < vaddr + size:
                end = min(a + n, vaddr + size)
                return self.data[off + (a - vaddr):off + (end - vaddr)]
        raise ToolError(f"0x{a:x} is not in any part of the file that is loaded into memory")

    @staticmethod
    def _line(f: dict) -> str:
        why = "; ".join(f.get("why") or [])
        lib = f" [{f['library']}]" if f.get("library") else ""
        return f"{f.get('address')} {f.get('name')} score={f.get('score', 0)} size={f.get('size', 0)}{lib}" + (f" :: {why}" if why else "")

    # ---- tools
    def list_functions(self, a: dict) -> str:
        q = str(a.get("query") or "").lower()[:80]
        own = a.get("own_code_only", True) is not False
        rows = [f for f in self.fns if (not own or not f.get("library")) and q in str(f.get("name", "")).lower()]
        rows.sort(key=lambda f: -int(f.get("score") or 0))
        off, lim = self._int(a.get("offset"), 0, 0, 10 ** 6), self._int(a.get("limit"), 40, 1, 60)
        page = rows[off:off + lim]
        head = f"{len(rows)} functions match" + (" (library code hidden)" if own else "") + f"; showing {off + 1}-{off + len(page)}:"
        return "\n".join([head] + [self._line(f) for f in page]) if page else head.replace("; showing", "; none at offset")

    def function(self, a: dict) -> str:
        f = self._find(a.get("name_or_address"))
        lines = [self._line(f)]
        for key, label in (("calls", "calls"), ("called_by", "called by"), ("kernel_calls", "kernel calls"), ("strings", "strings used")):
            if f.get(key):
                vals = f[key] if key != "strings" else [repr(s) for s in f[key]]
                lines.append(f"{label}: " + ", ".join(str(v) for v in vals))
        c = self.c.get(self._norm(f.get("address")))
        lines.append("decompiled C:\n" + c if c else "decompiled C: not available (only the most relevant functions were decompiled ahead of time)")
        chars = _char_constants(c or "")
        if chars:
            lines.append("note: these constants are also printable characters, so in string building they are most likely "
                         "characters, not numbers: " + ", ".join(chars))
        return "\n".join(lines)

    def callers(self, a: dict) -> str:
        f = self._find(a.get("name_or_address"))
        names = f.get("called_by") or []
        if not names:
            return f"No callers recorded for {f.get('name')}."
        return f"{f.get('name')} is called by:\n" + "\n".join(
            self._line(self.by_name[n.lower()]) if n.lower() in self.by_name else n for n in names)

    def search_strings(self, a: dict) -> str:
        q = str(a.get("query") or "").lower()[:120]
        rows = [s for s in self.strings if isinstance(s, dict) and q in str(s.get("value", "")).lower()]
        off, lim = self._int(a.get("offset"), 0, 0, 10 ** 6), self._int(a.get("limit"), 60, 1, 80)
        page = rows[off:off + lim]
        out = [f"{len(rows)} strings match; showing {len(page)}:"]
        for s in page:
            used = ", ".join(s.get("used_by") or [])
            out.append(f"{s.get('address')} {str(s.get('value'))[:200]!r}" + (f"  <- {used}" if used else ""))
        return "\n".join(out)

    def read_bytes(self, a: dict) -> str:
        b = self._bytes(a.get("address"), a.get("length"))
        start = _addr(a.get("address"))
        rows = []
        for i in range(0, len(b), 16):
            chunk = b[i:i + 16]
            rows.append(f"{start + i:08x}  {chunk.hex(' '):<47}  {''.join(chr(c) if 32 <= c < 127 else '.' for c in chunk)}")
        return "\n".join(rows)

    def decrypt(self, a: dict) -> str:
        b = self._bytes(a.get("address"), a.get("length"))
        m = str(a.get("method") or "").lower()
        if m == "xor":
            k = _hexkey(a.get("key"))
            p = bytes(c ^ k[i % len(k)] for i, c in enumerate(b))
        elif m == "rc4":
            p = rc4(_hexkey(a.get("key"), 1, 64), b)
        elif m == "mirai_arm5":
            p = ghidralook.arm5_decrypt(ghidralook.arm5_build_key(_hexkey(a.get("key"), 16, 16)), b)
        elif m == "base64":
            try:
                p = base64.b64decode(b.rstrip(b"\0"), validate=False)
            except (binascii.Error, ValueError):
                raise ToolError("those bytes are not base64") from None
        elif m == "xor_brute":
            ranked = sorted(range(1, 256), key=lambda k: (-_readability(bytes(c ^ k for c in b)),
                                                          -_wordiness(bytes(c ^ k for c in b))))[:5]
            return "\n".join(f"key {k:02x} ({_readability(bytes(c ^ k for c in b)):.0%} readable): "
                             f"{_text_of(bytes(c ^ k for c in b))[:600]}" for k in ranked)
        else:
            raise ToolError("method must be xor, xor_brute, rc4, mirai_arm5 or base64")
        return f"{_readability(p):.0%} readable: {_text_of(p)[:2000]}"

    def string_table(self, a: dict) -> str:
        t = self.report.get("mirai_table")
        if not t:
            s = self.report.get("string_table_search") or {}
            return "No encrypted string table was found." + (" Tried: " + "; ".join(s.get("tried") or []) if s.get("tried") else "")
        head = (f"Table built in {t.get('init_name') or t.get('init')}, {t.get('total')} entries. "
                + (f"Decrypted with {t.get('key')}; {t.get('readable')} entries read as text." if t.get("decrypted") else t.get("note", "")))
        rows = [f"{e.get('id'):>3} {e.get('address')} {e.get('text')}" for e in t.get("entries", [])]
        return "\n".join([head] + rows)

    def overview(self) -> str:
        r = self.report
        p = r.get("program") or {}
        own = [f for f in self.fns if not f.get("library")]
        top = sorted(own, key=lambda f: -int(f.get("score") or 0))[:15]
        lines = [f"Program: {p.get('format')} {p.get('language')}, {r.get('function_count')} functions "
                 f"({len(own)} the program's own), {len(self.c)} decompiled ahead of time.",
                 f"Language: {r.get('language') or 'unknown'}; unpacked: {r.get('unpacked') or 'not packed'}."]
        if r.get("kernel_calls"):
            lines.append("Direct kernel calls: " + ", ".join(f"{k} x{v}" for k, v in list(r["kernel_calls"].items())[:40]))
        if (r.get("go") or {}).get("main_functions"):
            lines.append("Go main package: " + ", ".join(r["go"]["main_functions"][:40]))
        t = r.get("mirai_table")
        if t and t.get("decrypted"):
            lines.append(f"Encrypted string table: {t.get('total')} entries built in {t.get('init_name') or t.get('init')}, "
                         f"decrypted by LanPulse ({t.get('key')}); call string_table to read it."
                         + (" Domains inside: " + ", ".join(t.get("domains")[:20]) if t.get("domains") else ""))
        elif t:
            lines.append(f"Encrypted string table: {t.get('total')} entries built in {t.get('init_name') or t.get('init')}, "
                         "not decrypted by the known schemes; its entries can be read with read_bytes and tried with decrypt.")
        elif r.get("string_table_search") is not None:
            lines.append("No Mirai-style encrypted string table was found, so the program's text is probably in plain "
                         "strings (use search_strings).")
        lines.append("Highest-scoring functions:")
        lines += [self._line(f) for f in top]
        return "\n".join(lines)

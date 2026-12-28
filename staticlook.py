# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""
A closer static look at captured honeypot data: decoding content that was hidden by encoding, and reading the structure
of a Linux program (ELF).

SAFETY: everything here treats its input as bytes to be read. Nothing is executed, loaded or passed to another program.
Every loop and every output is bounded, because the input is written by an attacker.
"""
from __future__ import annotations

import array
import base64
import re
import struct
import sys
import zlib

MAX_BLOBS = 12                 # decoded pieces reported for one script or session
MAX_ENCODED = 3_000_000        # longest encoded run looked at (characters)
MAX_DECODED = 1_000_000        # most bytes kept of one decoded piece, also the cap when decompressing
MAX_DEPTH = 2                  # an encoded script inside an encoded script is followed once

_B64 = re.compile(r"[A-Za-z0-9+/]{32,}={0,2}")
_HEXESC = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
_MAGIC = (b"\x7fELF", b"MZ", b"\x1f\x8b", b"#!", b"PK\x03\x04", b"BZh", b"\xfd7zXZ")


def _meaningful(b: bytes) -> bool:
    """True when decoded bytes look like something real (readable text or a known file type), not a random match."""
    if len(b) < 12:
        return False
    if b.startswith(_MAGIC):
        return True
    head = b[:4096]
    return sum(1 for c in head if c in (9, 10, 13) or 32 <= c < 127) / len(head) >= 0.9


def _b64(s: str) -> bytes | None:
    s = s.rstrip("=")
    if len(s) % 4 == 1:
        return None
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
    except ValueError:
        return None


def _gunzip(b: bytes) -> bytes | None:
    try:
        return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(b, MAX_DECODED)
    except zlib.error:
        return None


def decode_blobs(text: str, depth: int = 1, via: tuple = ()) -> list[dict]:
    """Encoded content found in a script or in typed commands, decoded: base64 runs, and bytes written as \\xNN escapes
    (how droppers echo a program into a file). Each item is {how, line, encoded_chars, data}."""
    out: list[dict] = []

    def add(how: str, pos: int, n: int, data: bytes):
        layers = via + (how,)
        if data[:2] == b"\x1f\x8b":
            plain = _gunzip(data)
            if plain:
                data, layers = plain, layers + ("gzip",)
        data = data[:MAX_DECODED]
        out.append({"how": " > ".join(layers), "line": text.count("\n", 0, pos) + 1, "encoded_chars": n, "data": data})
        if depth < MAX_DEPTH and _meaningful(data) and not data.startswith(_MAGIC):
            out.extend(decode_blobs(data.decode("latin-1"), depth + 1, layers))

    for m in _B64.finditer(text):
        if len(out) >= MAX_BLOBS:
            break
        if m.end() - m.start() > MAX_ENCODED:
            continue
        data = _b64(m.group())
        if data and _meaningful(data):
            add("base64", m.start(), m.end() - m.start(), data)

    runs = [m for m in _HEXESC.finditer(text)][:5000]
    if runs and len(out) < MAX_BLOBS:
        pieces, total = [], 0
        for m in runs:
            if total > MAX_ENCODED:
                break
            pieces.append(bytes.fromhex(m.group().replace("\\x", "")))
            total += m.end() - m.start()
        joined = b"".join(pieces)
        if len(pieces) > 1 and _meaningful(joined):         # a program echoed in many small pieces: put it back together
            add(f"\\x escapes, {len(pieces)} pieces joined", runs[0].start(), total, joined)
        else:
            for m, piece in zip(runs, pieces):
                if len(out) >= MAX_BLOBS:
                    break
                if _meaningful(piece):
                    add("\\x escapes", m.start(), m.end() - m.start(), piece)
    return out[:MAX_BLOBS]


# ------------------------------------------------------------------ ELF structure
# Functions a program asks the system for, and what each suggests. A hint about capability, never a verdict.
NOTABLE_IMPORTS = {
    "socket": "opens network connections", "connect": "opens network connections", "sendto": "sends network packets",
    "recvfrom": "receives network packets", "bind": "listens for connections", "listen": "listens for connections",
    "accept": "listens for connections", "gethostbyname": "looks up host names", "getaddrinfo": "looks up host names",
    "execve": "runs other programs", "execl": "runs other programs", "execvp": "runs other programs",
    "system": "runs shell commands", "popen": "runs shell commands", "fork": "starts copies of itself",
    "vfork": "starts copies of itself", "daemon": "runs in the background", "setsid": "runs in the background",
    "ptrace": "inspects or blocks debuggers", "prctl": "can rename its own process", "kill": "stops other processes",
    "chmod": "changes file permissions", "unlink": "deletes files", "mprotect": "changes memory protection",
    "dlopen": "loads code at run time", "getifaddrs": "reads the network interfaces",
}
_ELF_TYPES = {1: "relocatable object", 2: "executable", 3: "position-independent executable or shared library", 4: "core dump"}


# ------------------------------------------------------------------ strings hidden with a one-byte XOR
# Mirai and its many descendants keep their C2 name, scanner passwords and killer paths in a "table" of strings XORed
# with one byte (0x22 in the leaked source; every fork picks its own). Words such bots must carry, looked for under
# each of the 255 keys. Four different ones under the same key is not chance.
TABLE_WORDS = (b"/proc/", b"/exe", b"/maps", b"/cmdline", b"/status", b"/proc/net/tcp", b"/dev/watchdog", b"watchdog",
               b"busybox", b"enable", b"system", b"shell", b"admin", b"password", b"default", b"support", b"changeme",
               b"guest", b"root", b"ncorrect", b"assword", b"ogin", b"tsource engine query", b"/etc/resolv.conf",
               b"nameserver", b"killattk", b"bogomips", b"dvrhelper", b"/bin/sh", b"user", b"service", b"12345")
_RUNS = re.compile(rb"[\x20-\x7e]{4,}")
_PLAIN = re.compile(rb"[A-Za-z0-9 ._:/@#=,+?&%-]{3,}")
MAX_XOR_SCAN = 2_000_000       # bytes of a program searched for XOR tables
MAX_XOR_KEYS = 3               # tables reported (Mirai forks often have two, e.g. the main table and the scanner's)


def _sig(w: bytes) -> bytes:
    """What XORing neighbouring bytes of a word gives: the same under every one-byte key (and for upper case)."""
    return bytes(a ^ b for a, b in zip(w, w[1:]))


_SIGS: dict[bytes, list[bytes]] = {}
for _w in TABLE_WORDS:
    _SIGS.setdefault(_sig(_w), []).append(_w)
_SIG_RX = re.compile(b"|".join(re.escape(k) for k in sorted(_SIGS, key=len, reverse=True)))


def xor_tables(data: bytes) -> list[dict]:
    """One-byte XOR string tables in a program, decoded: [{key, words, strings}] with the readable strings found
    between the first and last table word under that key. Reading only; nothing is run.

    All 255 keys are tried at once: XORing each byte with the next cancels the key, so the table words are searched
    for once, in that key-free form, and the key is read off where one is found."""
    d = data[:MAX_XOR_SCAN]
    if len(d) < 16:
        return []
    diff = (int.from_bytes(d[:-1], "big") ^ int.from_bytes(d[1:], "big")).to_bytes(len(d) - 1, "big")
    found: dict[int, dict[bytes, list[int]]] = {}
    for m in _SIG_RX.finditer(diff):
        for w in _SIGS[m.group()]:
            if len(w) - 1 != len(m.group()):
                continue
            key = d[m.start()] ^ w[0]
            if key in (0, 0x20):                       # plain text, or plain text in upper case
                continue
            found.setdefault(key, {}).setdefault(w.lower(), []).append(m.start())
    out = []
    for key, words in found.items():
        if len(words) < 4:
            continue
        strings = _strings_near(d, [o for v in words.values() for o in v], bytes(b ^ key for b in range(256)))
        out.append({"key": key, "words": sorted(w.decode() for w in words), "strings": strings})
    # Keys that differ only in 0x20 flip the case of letters and find the same words: keep the reading with more
    # lower-case letters, which is how these tables are written.
    lower = {t["key"]: sum(c.islower() for x in t["strings"] for c in x) for t in out}
    out = [t for t in out if not (t["key"] ^ 0x20 in lower and lower[t["key"] ^ 0x20] > lower[t["key"]])]
    out.sort(key=lambda t: -len(t["words"]))
    return out[:MAX_XOR_KEYS]


def _strings_near(d: bytes, offs: list[int], table: bytes) -> list[str]:
    """Readable strings within 512 bytes of the hits once the region is decoded with a byte table."""
    lo, hi = max(0, min(offs) - 512), min(len(d), max(offs) + 512)
    out = []
    for seg in d[lo:hi].split(b"\x00"):            # a NUL left as it was ends a string too, whatever it decodes to
        out.extend(r.decode("ascii") for r in _RUNS.findall(seg.translate(table))
                   if _PLAIN.fullmatch(r) and re.search(rb"[A-Za-z]{2}", r))
        if len(out) >= 200:
            break
    return out[:200]


# ------------------------------------------------------------------ other ways bots hide the same strings
def _sub_sig(w: bytes) -> bytes:
    """Differences of neighbouring bytes: the same under every added (or subtracted) one-byte key."""
    return bytes((b - a) & 0xFF for a, b in zip(w, w[1:]))


_ADD_SIGS: dict[bytes, list[bytes]] = {}
for _w in TABLE_WORDS:
    _ADD_SIGS.setdefault(_sub_sig(_w), []).append(_w)
_ADD_RX = re.compile(b"|".join(re.escape(k) for k in sorted(_ADD_SIGS, key=len, reverse=True)))
_NEG = bytes(255 - x for x in range(256))


def add_tables(data: bytes) -> list[dict]:
    """String tables stored with a one-byte key added to every byte (some Mirai forks swap the XOR for an ADD).
    Same idea as xor_tables: neighbouring differences cancel the key. The differences of all bytes are worked out
    at once by spreading the bytes into 16-bit lanes, so no carry crosses from one byte to the next."""
    d = data[:MAX_XOR_SCAN]
    n = len(d) - 1
    if n < 16:
        return []
    diff = _lane_diff(d)
    found: dict[int, dict[bytes, list[int]]] = {}
    for m in _ADD_RX.finditer(diff):
        for w in _ADD_SIGS[m.group()]:
            if len(w) - 1 != len(m.group()):
                continue
            key = (d[m.start()] - w[0]) & 0xFF
            if key in (0, 0x80, 0x20, 0xE0):           # plain text, XOR 0x80's twin, or plain text in the other case
                continue
            found.setdefault(key, {}).setdefault(w, []).append(m.start())
    out = []
    for key, words in found.items():
        if len(words) >= 4:
            table = bytes((b - key) & 0xFF for b in range(256))
            out.append({"key": key, "method": "add", "how": f"a one-byte key 0x{key:02x} added to every byte",
                        "words": sorted(w.decode() for w in words),
                        "strings": _strings_near(d, [o for v in words.values() for o in v], table)})
    out.sort(key=lambda t: -len(t["words"]))
    return out[:MAX_XOR_KEYS]


MAX_ROT_SCAN = MAX_XOR_SCAN   # bytes searched for letter-shifted (Caesar) tables


def _rot(w: bytes, n: int) -> bytes:
    return bytes((c - 97 + n) % 26 + 97 if 97 <= c <= 122 else (c - 65 + n) % 26 + 65 if 65 <= c <= 90 else c for c in w)


_ROT_WORDS = tuple(sorted({w for t in TABLE_WORDS for w in re.findall(rb"[a-z]{4,}", t)}))
# letters to their place in the alphabet, anything else to 100, so neighbouring differences of letters can be taken
# mod 26 (the same under every shift) and anything that touches a non-letter falls outside 0..25
_ALPHA = bytes(c - 97 if 97 <= c <= 122 else 100 for c in range(256))
_MOD26 = bytes(v if v < 26 else v - 230 if v >= 231 else 200 for v in range(256))


def _rot_sig(w: bytes) -> bytes:
    return bytes((b - a) % 26 for a, b in zip(w, w[1:]))


_ROT_SIGS: dict[bytes, list[bytes]] = {}
for _w in _ROT_WORDS:
    _ROT_SIGS.setdefault(_rot_sig(_w), []).append(_w)
_ROT_RX = re.compile(b"|".join(re.escape(k) for k in sorted(_ROT_SIGS, key=len, reverse=True)))


def _lane_diff(d: bytes) -> bytes:
    """(d[i+1] - d[i]) mod 256 for every i at once: bytes spread into 16-bit lanes so no borrow crosses bytes."""
    n = len(d) - 1
    hi, lo = bytearray(2 * n), bytearray(2 * n)
    hi[1::2], lo[1::2] = d[1:], d[:-1].translate(_NEG)
    total = int.from_bytes(hi, "big") + int.from_bytes(lo, "big") + int.from_bytes(b"\x00\x01" * n, "big")
    return total.to_bytes(2 * n + 1, "big")[2::2]


def rot_tables(data: bytes) -> list[dict]:
    """Strings whose lower-case letters are shifted along the alphabet (a Caesar cipher; Gorilla-style Mirai forks
    shift by 3). Neighbouring letter differences mod 26 are the same under every shift, so one pass finds all 25."""
    d = data[:MAX_ROT_SCAN]
    if len(d) < 16:
        return []
    diff = _lane_diff(d.translate(_ALPHA)).translate(_MOD26)
    found: dict[int, dict[bytes, list[int]]] = {}
    for m in _ROT_RX.finditer(diff):
        for w in _ROT_SIGS[m.group()]:
            if len(w) - 1 != len(m.group()):
                continue
            n = (d[m.start()] - w[0]) % 26
            if n and d[m.start():m.start() + len(w)] == _rot(w, n):
                found.setdefault(n, {}).setdefault(w, []).append(m.start())
    out = []
    for n, words in found.items():
        if len(words) >= 4:
            table = bytes(_rot(bytes([b]), 26 - n)[0] for b in range(256))
            out.append({"key": n, "method": "rot", "how": f"letters shifted {n} places along the alphabet (Caesar cipher)",
                        "words": sorted(w.decode() for w in words),
                        "strings": _strings_near(d, [o for v in words.values() for o in v], table)})
    out.sort(key=lambda t: -len(t["words"]))
    return out[:MAX_XOR_KEYS]


# Multi-byte keys published for families that use the same one in every build. Kitty's key is published as hex digits,
# so it is tried both as that text and as the bytes the digits stand for.
KNOWN_KEYS = {b"BB2FA36AAA9541F0": "XorDDoS", b"DEADBEEFCAFEBABE1234567890ABCDEF": "Kitty",
              bytes.fromhex("DEADBEEFCAFEBABE1234567890ABCDEF"): "Kitty"}
KEY_WORDS = (b"/var/run/", b"/etc/init.d", b"/proc/self/exe", b"/etc/cron.hourly", b"/lib/", b"gcc.sh", b"/bin/sh",
             b"/usr/bin/", b"/proc/", b"/etc/")


def known_key_strings(data: bytes) -> list[dict]:
    """Strings XORed with a family's published multi-byte key, each string from the key's first byte."""
    d = data[:MAX_XOR_SCAN]
    out = []
    for key, family in KNOWN_KEYS.items():
        enc = lambda b: bytes(c ^ key[i % len(key)] for i, c in enumerate(b))
        offs = sorted({o for w in KEY_WORDS for o in [d.find(enc(w))] if o >= 0})
        if len(offs) < 2:
            continue
        lo, hi = max(0, offs[0] - 1024), min(len(d), offs[-1] + 1024)
        strings = []
        for seg in d[lo:hi].split(b"\x00"):
            if 4 <= len(seg) <= 200:
                dec = enc(seg)
                if _PLAIN.fullmatch(dec) and re.search(rb"[A-Za-z]{2}", dec):
                    strings.append(dec.decode("ascii"))
        shown = key.decode() if key.isalnum() else "0x" + key.hex()
        out.append({"key": 0, "method": "key", "family": family, "how": f"the {len(key)}-byte key {shown} published for {family}",
                    "words": [w.decode() for w in KEY_WORDS if d.find(enc(w)) >= 0], "strings": strings[:200]})
    return out


def hidden_tables(data: bytes) -> list[dict]:
    """Every hidden string table found: one-byte XOR (method "xor"), one-byte ADD, Caesar letter shift and a
    family's published multi-byte XOR key."""
    xs = [dict(t, method="xor", how=f"a one-byte XOR with 0x{t['key']:02x}") for t in xor_tables(data)]
    rots = rot_tables(data)
    # lower-case words shifted by n without wrapping past z also read as an ADD of n: keep the Caesar reading
    adds = [t for t in add_tables(data) if t["key"] not in {r["key"] for r in rots}]
    return xs + adds + rots + known_key_strings(data)


# ------------------------------------------------------------------ strings built on the stack
# RapperBot and other bots write a string one piece at a time with instructions ("put '/' at sp+0, 'b' at sp+1, ...")
# instead of storing it, so it never shows as text. The instructions that do it are few and simple: put a constant in a
# register, store a register or a constant at a fixed offset. Those are read straight from the bytes of the file.
MAX_STACK_SCAN = 2_000_000     # bytes of a program searched for them
MAX_STACK_STRINGS = 200
_STACK_GAP = 24                # RISC instructions (x86: 96 bytes) without a store that end one string

# x86 and x86-64: mov byte/word/dword [esp|ebp + offset], constant, and movabs reg, constant
_X86_STORE = re.compile(
    rb"\xc6(?:\x04\x24()(.)|\x44\x24(.)(.)|\x45(.)(.)|\x84\x24(.{4})(.)|\x85(.{4})(.))|"
    rb"\x66\xc7(?:\x04\x24()(..)|\x44\x24(.)(..)|\x45(.)(..)|\x84\x24(.{4})(..)|\x85(.{4})(..))|"
    rb"\xc7(?:\x04\x24()(.{4})|\x44\x24(.)(.{4})|\x45(.)(.{4})|\x84\x24(.{4})(.{4})|\x85(.{4})(.{4}))|"
    rb"\x48([\xb8-\xbf])(.{8})|"
    rb"\x48\x89(?:([\x04\x0c\x14\x1c\x24\x2c\x34\x3c])\x24()|([\x44\x4c\x54\x5c\x64\x6c\x74\x7c])\x24(.)|"
    rb"([\x45\x4d\x55\x5d\x65\x6d\x75\x7d])(.)|([\x84\x8c\x94\x9c\xa4\xac\xb4\xbc])\x24(.{4})|"
    rb"([\x85\x8d\x95\x9d\xa5\xad\xb5\xbd])(.{4}))", re.S)


class _StackWriter:
    """Collects stores of constants to (base register, offset) and cuts them into the strings they build."""

    def __init__(self):
        self.runs: list[bytes] = []
        self.mem: dict[int, dict[int, int]] = {}
        self.size = 0

    def store(self, base: int, off: int, data: bytes):
        cells = self.mem.setdefault(base, {})
        clash = [i for i in range(len(data)) if off + i in cells]
        # Compilers write the end of a string with one 8-byte store that overlaps the one before it; that is the same
        # string. Any other store to a place already written is the next string reusing the stack. The bytes just before
        # it, if they were the last ones written, are that next string's beginning.
        if clash and not (len(data) > 1 and len(clash) < len(data) and all(cells[off + i] == data[i] for i in clash)):
            begun: dict[int, int] = {}
            at = off - 1
            while cells and next(reversed(cells)) == at:
                begun[at] = cells.popitem()[1]
                at -= 1
            self._cut(cells)
            cells.clear()
            cells.update(reversed(begun.items()))
        for i, c in enumerate(data):
            cells[off + i] = c

    def _cut(self, cells: dict[int, int]):
        run, last = bytearray(), None
        for off in sorted(cells):
            if last is not None and off != last + 1:
                self._keep(run)
                run = bytearray()
            run.append(cells[off])
            last = off
        self._keep(run)

    def _keep(self, run: bytearray):
        if len(run) >= 5 and any(run) and self.size < 200_000:
            self.runs.append(bytes(run))
            self.size += len(run)

    def flush(self):
        for cells in self.mem.values():
            self._cut(cells)
        self.mem.clear()


def _x86_stack(d: bytes, w: _StackWriter):
    regs, last = {}, 0
    for m in _X86_STORE.finditer(d):
        if m.start() - last > _STACK_GAP * 4:
            w.flush()
            regs.clear()
        last = m.end()
        g, i = m.groups(), m.lastindex
        if i == 32:                                        # movabs reg, 8 bytes
            regs[g[30][0] - 0xB8] = g[31]
            continue
        a, b = g[i - 2], g[i - 1]
        if i > 32:                                         # mov [sp|bp + offset], reg
            reg = (a[0] >> 3) & 7
            if reg not in regs:
                continue
            off, val, slot = b, regs[reg], (i - 33) // 2
            base = 5 if slot in (2, 4) else 4
        else:
            off, val = a, b
            base = 5 if ((i - 1) // 2) % 5 in (2, 4) else 4
        w.store(base, int.from_bytes(off, "little", signed=True), val)


def _risc_stack(d: bytes, big: bool, machine: int, w: _StackWriter):
    order = "big" if big else "little"
    words = array.array("I", d[:len(d) // 4 * 4])
    if sys.byteorder != order:
        words.byteswap()
    regs: dict[int, tuple[int, int]] = {}                  # register: (constant, instruction it was set at)
    last = 0

    def put(n: int, base: int, off: int, reg: int, size: int):
        nonlocal last
        val, at = regs.get(reg, (0, -999))
        if n - at > 64:
            return
        if n - last > _STACK_GAP:
            w.flush()
        last = n
        w.store(base, off, (val & ((1 << (8 * size)) - 1)).to_bytes(size, order))

    if machine == 40:                                      # ARM: mov rd, #imm8 / strb rt, [rn, #+-off]
        for n, x in enumerate(words):
            top = x >> 20
            if top == 0xE3A:
                rot = (x >> 7) & 0x1E
                imm = x & 0xFF
                regs[(x >> 12) & 15] = ((imm >> rot | imm << (32 - rot)) & 0xFFFFFFFF if rot else imm, n)
            elif top in (0xE5C, 0xE54):
                put(n, (x >> 16) & 15, (x & 0xFFF) if top == 0xE5C else -(x & 0xFFF), (x >> 12) & 15, 1)
    elif machine in (8, 10):                               # MIPS: addiu|ori rt, $zero, imm / sb rt, off(rs)
        for n, x in enumerate(words):
            top = x >> 21
            if top in (0x120, 0x1A0):                      # addiu / ori from $zero
                regs[(x >> 16) & 31] = (x & 0xFFFF, n)
            elif x >> 26 == 0x28:
                regs[0] = (0, n)
                off = x & 0xFFFF
                put(n, (x >> 21) & 31, off - 0x10000 if off & 0x8000 else off, (x >> 16) & 31, 1)
    elif machine == 20:                                    # PowerPC: li rt, imm / stb rs, off(ra)
        for n, x in enumerate(words):
            if (x >> 26 == 14) and not (x >> 16) & 31:
                regs[(x >> 21) & 31] = (x & 0xFFFF, n)
            elif x >> 26 == 38:
                off = x & 0xFFFF
                put(n, (x >> 16) & 31, off - 0x10000 if off & 0x8000 else off, (x >> 21) & 31, 1)
    elif machine == 183:                                   # AArch64: movz / movk / strb, strh, str [rn, #off]
        for n, x in enumerate(words):
            top = (x >> 23) & 0xFF
            if top == 0xA5:                                # movz
                regs[x & 31] = (((x >> 5) & 0xFFFF) << (((x >> 21) & 3) * 16), n)
            elif top == 0xE5 and (x & 31) in regs:         # movk
                sh = ((x >> 21) & 3) * 16
                regs[x & 31] = (regs[x & 31][0] & ~(0xFFFF << sh) | ((x >> 5) & 0xFFFF) << sh, n)
            elif (x >> 22) & 0xFF == 0xE4:                 # store, unsigned offset scaled by its size
                size = 1 << (x >> 30)
                regs[31] = (0, n)
                put(n, (x >> 5) & 31, ((x >> 10) & 0xFFF) * size, x & 31, size)


def stack_strings(data: bytes) -> dict:
    """Strings a program builds on the stack with constant stores: {strings, raw}. `strings` are the readable ones;
    `raw` is every run of stored bytes, NUL-separated, so the hidden-table search can try its keys on them too.
    Covers x86, x86-64, ARM, AArch64, MIPS and PowerPC. Reads instructions only; nothing is run."""
    none = {"strings": [], "raw": b""}
    if data[:4] != b"\x7fELF" or len(data) < 64 or data[5] not in (1, 2):
        return none
    big = data[5] == 2
    machine = int.from_bytes(data[18:20], "big" if big else "little")
    d, w = data[:MAX_STACK_SCAN], _StackWriter()
    if machine in (3, 62):
        _x86_stack(d, w)
    elif machine in (8, 10, 20, 40, 183):
        _risc_stack(d, big, machine, w)
    else:
        return none
    w.flush()
    strings: dict[str, None] = {}
    for run in w.runs:
        for r in _RUNS.findall(run):
            if len(r) >= 6 and _PLAIN.fullmatch(r) and re.search(rb"[A-Za-z0-9]{3}", r) and len(set(r)) > 3:
                strings.setdefault(r.decode("ascii"))
    return {"strings": list(strings)[:MAX_STACK_STRINGS], "raw": b"\x00".join(w.runs)}


def upx_tampered(data: bytes) -> bool:
    """UPX's own text is in the file but its "UPX!" marks are gone: the header was altered so `upx -d` refuses it,
    a common trick in IoT bots. Ordinary UPX-packed programs keep the marks."""
    return (b"UPX!" not in data[:4096] and b"UPX!" not in data[-4096:]
            and (b"packed with the UPX executable packer" in data or b"the UPX Team. All Rights Reserved" in data))


def _name(data: bytes, off: int, limit: int = 120) -> str:
    """A NUL-terminated name from the file, reduced to plain printable ASCII."""
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, off + limit)
    raw = data[off:end if end != -1 else off + limit]
    return "".join(chr(c) for c in raw if 32 < c < 127)


def elf_details(data: bytes) -> dict | None:
    """The structure of a Linux program, read from its headers: segments, libraries it needs, functions it imports and
    anything appended after the program. Returns None when the data is not an ELF file."""
    if data[:4] != b"\x7fELF" or len(data) < 52 or data[4] not in (1, 2) or data[5] not in (1, 2):
        return None
    is64, e = data[4] == 2, "<" if data[5] == 1 else ">"
    out = {"bits": 64 if is64 else 32, "type": "", "entry": "", "interp": "", "segments": [], "rwx": False,
           "sections": [], "needed": [], "imports": [], "notable": [], "overlay": 0, "stripped": True, "notes": []}
    try:
        (e_type, _m, _v, entry, phoff, shoff, _f, _eh, phentsize, phnum, shentsize, shnum,
         shstrndx) = struct.unpack_from(e + ("HHIQQQIHHHHHH" if is64 else "HHIIIIIHHHHHH"), data, 16)
        out["type"], out["entry"] = _ELF_TYPES.get(e_type, f"type {e_type}"), hex(entry)
        end_of_file, loads, dyn = 0, [], None
        for i in range(min(phnum, 64)):
            o = phoff + i * phentsize
            if is64:
                p_type, flags, off, vaddr, _p, filesz, memsz, _a = struct.unpack_from(e + "IIQQQQQQ", data, o)
            else:
                p_type, off, vaddr, _p, filesz, memsz, flags, _a = struct.unpack_from(e + "IIIIIIII", data, o)
            end_of_file = max(end_of_file, off + filesz)
            if p_type == 1:                                   # PT_LOAD
                perm = ("r" if flags & 4 else "-") + ("w" if flags & 2 else "-") + ("x" if flags & 1 else "-")
                out["segments"].append({"perm": perm, "file_size": filesz, "mem_size": memsz})
                out["rwx"] = out["rwx"] or perm.endswith("wx")
                loads.append((vaddr, off, filesz))
            elif p_type == 3:                                 # PT_INTERP
                out["interp"] = _name(data, off)
            elif p_type == 2:                                 # PT_DYNAMIC
                dyn = (off, filesz)

        def at(vaddr: int) -> int:                            # a memory address back to its place in the file
            for v, off, size in loads:
                if v <= vaddr < v + size:
                    return off + (vaddr - v)
            return -1

        secs = []
        if shoff and shnum:
            end_of_file = max(end_of_file, shoff + min(shnum, 4096) * shentsize)
            for i in range(min(shnum, 128)):
                o = shoff + i * shentsize
                if is64:
                    nm, typ, _fl, _ad, off, size, link, _in, _al, entsize = struct.unpack_from(e + "IIQQQQIIQQ", data, o)
                else:
                    nm, typ, _fl, _ad, off, size, link, _in, _al, entsize = struct.unpack_from(e + "IIIIIIIIII", data, o)
                secs.append((nm, typ, off, size, link, entsize))
                if typ != 8:                                  # SHT_NOBITS takes no room in the file
                    end_of_file = max(end_of_file, off + size)
            if shstrndx < len(secs):
                base = secs[shstrndx][2]
                out["sections"] = [n for n in (_name(data, base + s[0], 40) for s in secs) if n][:60]
            out["stripped"] = not any(s[1] == 2 for s in secs)                       # SHT_SYMTAB
            for nm, typ, off, size, link, entsize in secs:
                if typ == 11 and link < len(secs):                                    # SHT_DYNSYM: what it imports
                    strtab, step = secs[link][2], (24 if is64 else 16)
                    for j in range(1, min(size // step, 2000)):
                        if is64:
                            s_name, _i, _o, shndx = struct.unpack_from(e + "IBBH", data, off + j * step)
                        else:
                            s_name, _v2, _s2, _i, _o, shndx = struct.unpack_from(e + "IIIBBH", data, off + j * step)
                        if shndx == 0 and s_name:
                            n = _name(data, strtab + s_name, 60)
                            if n and n not in out["imports"]:
                                out["imports"].append(n)
        if dyn:                                               # libraries it needs, from the dynamic table
            off, size = dyn
            step, fmt = (16, "qQ") if is64 else (8, "iI")
            entries = [struct.unpack_from(e + fmt, data, off + j * step) for j in range(min(size // step, 512))
                       if off + (j + 1) * step <= len(data)]
            strtab = next((at(v) for t, v in entries if t == 5), -1)                  # DT_STRTAB
            if strtab >= 0:
                out["needed"] = [n for n in (_name(data, strtab + v, 80) for t, v in entries if t == 1) if n][:40]
        out["overlay"] = max(0, len(data) - end_of_file) if end_of_file else 0
    except (struct.error, IndexError, ValueError, OverflowError):
        out["notes"].append("The program's headers are damaged or cut short, so this is incomplete.")
    out["imports"] = out["imports"][:300]
    seen = {}
    for n in out["imports"]:
        why = NOTABLE_IMPORTS.get(n.split("@")[0])
        if why:
            seen.setdefault(why, []).append(n)
    out["notable"] = [{"why": w, "names": names[:8]} for w, names in seen.items()]
    if out["rwx"]:
        out["notes"].append("Has a memory segment that is both writable and executable, which packers and self-modifying code use.")
    if out["overlay"] > 64:
        out["notes"].append(f"{out['overlay']} bytes follow the end of the program. Droppers store a second payload or settings there.")
    if not out["sections"] and out["segments"]:
        out["notes"].append("No section table: it was stripped or packed, so imported functions can't be listed.")
    return out

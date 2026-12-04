# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""Optional deep analysis of captured honeypot programs with Ghidra (off by default).

The web process never runs Ghidra or Java itself. It copies a captured file into data/ghidra/job and writes a request;
a root-owned systemd path unit (lanpulse-ghidra-run) runs Ghidra's headless analyzer inside a sandbox with no network,
a memory cap and a time limit, and writes a JSON report back. Installing or removing Ghidra goes through a second
helper (lanpulse-ghidra) in the same way as the YARA setup helper.

Nothing is executed: Ghidra only reads the file and disassembles and decompiles it. The report is written by a script
that ran over attacker-controlled input, so everything read back is bounded and treated as plain text.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import pathlib
import re
import threading
import time
import xml.etree.ElementTree as ET

log = logging.getLogger("lanpulse.ghidra")

HEX64 = re.compile(r"^[0-9a-f]{64}$")
INSTALL_DIR = pathlib.Path("/opt/lanpulse/ghidra")
SETUP_UNIT = pathlib.Path("/etc/systemd/system/lanpulse-ghidra.path")
RUN_UNIT = pathlib.Path("/etc/systemd/system/lanpulse-ghidra-run.path")
MIN_RAM_MB = 3400             # a "4 GB" machine reports about 3.7 GB; Ghidra's headless analyzer uses up to 2 GB of heap
MAX_REPORT = 8 * 1024 * 1024  # largest report read back
MAX_INDEX = 24 * 1024 * 1024  # largest investigation index read back
MAX_ANALYZED = 64 * 1024 * 1024  # largest unpacked file kept for the investigator
MAX_QUEUE = 50
JOB_TIMEOUT = 30 * 60         # the run helper stops Ghidra after 20 minutes; this is the web side's own backstop
KINDS = ("elf", "pe")         # what Ghidra can load from a captured file

# Caps applied to a report after it is read, whatever the script wrote.
CAPS = {"functions": 400, "strings": 600, "decompiled": 8, "imports": 500}


# ---- Which CPUs this Ghidra can read. Ghidra picks the processor for an ELF file from its e_machine number, using
# the "opinion" files each processor module ships. A number no module claims (ELF machine 93, ARCompact, in a Mirai
# "arc" build, say) gets no language: Ghidra starts, imports nothing, exits with code 0 and writes no report. The
# check reads the opinion files of the Ghidra that is installed, so a newer Ghidra or an added extension counts.
ELF_LOADER_MARK = "(ELF)"
_opinion_cache: dict = {}


def elf_machine(data: bytes) -> int | None:
    """The e_machine number of an ELF file, or None if this isn't one."""
    if len(data) < 20 or data[:4] != b"\x7fELF" or data[5] not in (1, 2):
        return None
    return int.from_bytes(data[18:20], "little" if data[5] == 1 else "big")


def elf_machines_supported(install_dir: pathlib.Path | None = None) -> set[int] | None:
    """Every ELF e_machine number the installed Ghidra has a processor for, or None when that can't be read
    (then nothing is refused, and Ghidra itself decides)."""
    root = pathlib.Path(install_dir or INSTALL_DIR) / "app" / "Ghidra"
    try:
        files = sorted(list(root.glob("Processors/*/data/languages/*.opinion"))
                       + list(root.glob("Extensions/*/data/languages/*.opinion")))
        key = tuple((str(f), f.stat().st_mtime) for f in files)
    except OSError:
        return None
    if not files:
        return None
    hit = _opinion_cache.get(str(root))
    if hit and hit[0] == key:
        return hit[1]
    found: set[int] = set()

    def walk(e, loader):
        loader = e.get("loader", loader)
        if loader and ELF_LOADER_MARK in loader and e.get("primary"):
            for v in e.get("primary").split(","):
                try:
                    found.add(int(v.strip(), 0))
                except ValueError:
                    pass
        for c in e:
            walk(c, loader)
    for f in files:
        try:
            walk(ET.parse(f).getroot(), None)       # files from the Ghidra release, installed by root
        except (OSError, ET.ParseError):
            continue
    result = found or None
    _opinion_cache[str(root)] = (key, result)
    return result


def machine_name(machine: int) -> str:
    try:
        from honeyanalysis import ELF_MACHINES
    except Exception:
        ELF_MACHINES = {}
    return ELF_MACHINES.get(machine, "")


def unsupported_cpu(data: bytes, install_dir: pathlib.Path | None = None) -> str:
    """A plain explanation when the installed Ghidra has no processor for this ELF file's CPU, else ""."""
    machine = elf_machine(data)
    if machine is None:
        return ""
    known = elf_machines_supported(install_dir)
    if known is None or machine in known:
        return ""
    name = machine_name(machine)
    cpu = f"{name}, ELF machine {machine}" if name else f"ELF machine {machine}"
    return (f"Ghidra has no support for this CPU: {cpu}. It can't disassemble code for it, so it wasn't started. "
            "The File report's static analysis (strings, addresses, YARA) still applies, and the AI analyst can work from it.")


# What Ghidra's headless analyzer writes when it stops without a report, and what that means in plain words.
_LOG_REASONS = (
    (re.compile(r"could not successfully load|REPORT: Import failed"),
     "Ghidra could not import the file: none of its loaders and processors accepted it."),
    (re.compile(r"No memory blocks were defined"), "Ghidra found no code or data to load in the file."),
    (re.compile(r"OutOfMemoryError"), "Java ran out of memory while Ghidra was working."),
    (re.compile(r"Analysis timed out"), "Ghidra's analysis of the file ran past its 15-minute limit."),
    (re.compile(r"REPORT SCRIPT ERROR"), "LanPulse's report script failed inside Ghidra."),
)


def explain_failure(log_text: str) -> str:
    """The reason a run stopped without a report, read from its log: a known cause, else the first error line."""
    text = str(log_text or "")
    for pat, why in _LOG_REASONS:
        m = pat.search(text)
        if m:
            line = text[text.rfind("\n", 0, m.start()) + 1:].split("\n", 1)[0]
            return f"{why} Ghidra said: \u201c{_quote(line)}\u201d"
    for line in text.splitlines():
        if line.startswith(("ERROR", "SEVERE")) or "Exception" in line:
            return f"Ghidra reported: \u201c{_quote(line)}\u201d"
    if "Starting cache cleanup" in text or "Class search complete" in text:
        return "Ghidra started but stopped before importing the file, and wrote no error line."
    return ""


def _quote(line: str) -> str:
    """One log line, without its level and logger name, cut to its first sentence."""
    line = re.sub(r"^(?:ERROR|WARN|INFO|SEVERE)\s+", "", line.strip())
    line = re.sub(r"\s*\([A-Za-z]+\)$", "", line)
    first = re.split(r"(?<=\.)\s+(?=[A-Z])", line, maxsplit=1)[0]
    return _text(first, 240)


GENERIC_FAIL = ("could not analyze this file", "without writing a report")


def _with_exit_code(reason: str, generic) -> str:
    m = re.search(r"exit code (\d+)", str(generic or ""))
    return f"{reason} (Ghidra's exit code: {m.group(1)}.)" if m else reason


def tidy_log(text: str, cap: int = 16000) -> str:
    """The end of a run log, cut at a line start so the first line isn't half a line."""
    text = str(text or "")
    if len(text) <= cap:
        return text
    tail = text[-cap:]
    nl = tail.find("\n")
    return "[… earlier lines cut]\n" + (tail[nl + 1:] if 0 <= nl < 400 else tail)


def ram_mb() -> int:
    try:
        for line in pathlib.Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    return 0


def _text(v, n: int = 300) -> str:
    """Plain printable text, capped. Report values come from an attacker's file."""
    s = str(v if v is not None else "")
    return "".join(c if c.isprintable() or c in "\n\t" else "�" for c in s[:n])


def _int(v) -> int:
    try:
        return max(0, min(int(v), 10**12))
    except (TypeError, ValueError):
        return 0


def _list(v) -> list:
    return v if isinstance(v, list) else []


def clean_report(raw) -> dict:
    """Bounded copy of a report written by tools/ghidra/LanPulseReport.java."""
    if not isinstance(raw, dict):
        raise ValueError("report is not a JSON object")
    prog = raw.get("program") if isinstance(raw.get("program"), dict) else {}
    program = {
        "big_endian": bool(prog.get("big_endian")),
        "format": _text(prog.get("format"), 80), "language": _text(prog.get("language"), 80),
        "compiler": _text(prog.get("compiler"), 40), "image_base": _text(prog.get("image_base"), 40),
        "entry_points": [_text(x, 40) for x in _list(prog.get("entry_points"))[:20]],
        "blocks": [{"name": _text(b.get("name"), 40), "start": _text(b.get("start"), 40), "size": _int(b.get("size")),
                    "perm": _text(b.get("perm"), 3)} for b in _list(prog.get("blocks"))[:40] if isinstance(b, dict)],
    }
    functions = [{"name": _text(f.get("name"), 120), "address": _text(f.get("address"), 40), "size": _int(f.get("size")),
                  "score": _int(f.get("score")), "why": [_text(w, 200) for w in _list(f.get("why"))[:6]],
                  "callers": _int(f.get("callers")), "syscalls": _int(f.get("syscalls")),
                  "syscall_numbers": [_int(n) for n in _list(f.get("syscall_numbers"))[:20]],
                  "wrapper_for": _text(f.get("wrapper_for"), 40)}
                 for f in _list(raw.get("functions"))[:CAPS["functions"]] if isinstance(f, dict)]
    strings = [{"address": _text(s.get("address"), 40), "value": _text(s.get("value"), 300),
                "used_by": [_text(u, 120) for u in _list(s.get("used_by"))[:8]]}
               for s in _list(raw.get("strings"))[:CAPS["strings"]] if isinstance(s, dict)]
    decompiled = [{"name": _text(d.get("name"), 120), "address": _text(d.get("address"), 40), "score": _int(d.get("score")),
                   "why": [_text(w, 200) for w in _list(d.get("why"))[:6]], "truncated": bool(d.get("truncated")),
                   "c": _text(d.get("c"), 8000)}
                  for d in _list(raw.get("decompiled"))[:CAPS["decompiled"]] if isinstance(d, dict)]
    kc = raw.get("kernel_calls") if isinstance(raw.get("kernel_calls"), dict) else {}
    kernel_calls = {_text(k, 40): _int(v) for k, v in list(kc.items())[:120]}
    go = raw.get("go") if isinstance(raw.get("go"), dict) else None
    if go is not None:
        go = {"named": _int(go.get("named")),
              "main_functions": [_text(n, 120) for n in _list(go.get("main_functions"))[:100]]}
    unpacked = raw.get("unpacked") if raw.get("unpacked") in ("upx", "upx-failed") else ""
    language = raw.get("language") if raw.get("language") in ("go", "rust") else ""
    return {"schema": _int(raw.get("schema")), "ghidra_version": _text(raw.get("ghidra_version"), 40), "program": program,
            "go": go, "unpacked": unpacked, "language": language,
            "go_notes": [_text(n, 300) for n in _list(raw.get("go_notes"))[:4]],
            "function_count": _int(raw.get("function_count")), "syscall_table": _text(raw.get("syscall_table"), 20),
            "kernel_calls": kernel_calls, "wrappers_named": _int(raw.get("wrappers_named")),
            "string_table": _clean_table(raw.get("string_table")), "string_table_search": _clean_search(raw.get("string_table_search")),
            "imports": [_text(i, 120) for i in _list(raw.get("imports"))[:CAPS["imports"]]],
            "functions": functions, "strings": strings, "decompiled": decompiled}


def clean_index(raw) -> dict:
    """Bounded copy of the investigation index the report script writes beside the report."""
    if not isinstance(raw, dict):
        raise ValueError("index is not a JSON object")
    fns = []
    for f in _list(raw.get("functions"))[:5000]:
        if not isinstance(f, dict):
            continue
        row = {"name": _text(f.get("name"), 160), "address": _text(f.get("address"), 40), "size": _int(f.get("size")),
               "score": _int(f.get("score")), "why": [_text(w, 200) for w in _list(f.get("why"))[:6]],
               "calls": [_text(n, 160) for n in _list(f.get("calls"))[:30]],
               "called_by": [_text(n, 160) for n in _list(f.get("called_by"))[:20]],
               "strings": [_text(n, 200) for n in _list(f.get("strings"))[:25]],
               "kernel_calls": [_text(n, 40) for n in _list(f.get("kernel_calls"))[:30]]}
        if f.get("library"):
            row["library"] = _text(f.get("library"), 40)
        fns.append(row)
    dec = raw.get("decompiled") if isinstance(raw.get("decompiled"), dict) else {}
    decompiled = {_text(a, 40): _text(c, 8000) for a, c in list(dec.items())[:60] if isinstance(c, str)}
    strings = [{"address": _text(x.get("address"), 40), "value": _text(x.get("value"), 300),
                "used_by": [_text(u, 160) for u in _list(x.get("used_by"))[:8]]}
               for x in _list(raw.get("strings"))[:CAPS["strings"]] if isinstance(x, dict)]
    return {"schema": _int(raw.get("schema")), "functions": fns, "decompiled": decompiled, "strings": strings}


_HEX = re.compile(r"^(?:[0-9a-f]{2})*$")


def _clean_search(t) -> dict | None:
    if not isinstance(t, dict):
        return None                    # not searched (Go programs: the table is a C bot technique)
    return {"supported": bool(t.get("supported")), "candidates": _int(t.get("candidates")),
            "tried": [_text(x, 200) for x in _list(t.get("tried"))[:6]]}


def _clean_table(t) -> dict | None:
    """The encrypted string table the report script found, if any: entries as raw bytes in hex, plus key material."""
    if not isinstance(t, dict):
        return None
    entries = []
    for e in _list(t.get("entries"))[:256]:
        h = str(e.get("hex") or "").lower() if isinstance(e, dict) else ""
        if _HEX.match(h) and 2 <= len(h) <= 4096:
            entries.append({"id": _int(e.get("id")), "address": _text(e.get("address"), 40), "hex": h})
    keys = []
    for k in _list(t.get("key_candidates"))[:64]:
        h = str(k.get("hex") or "").lower() if isinstance(k, dict) else ""
        if _HEX.match(h) and len(h) == 32:
            keys.append({"address": _text(k.get("address"), 40), "hex": h})
    if not entries:
        return None
    return {"init": _text(t.get("init"), 40), "init_name": _text(t.get("init_name"), 120), "adder": _text(t.get("adder"), 40),
            "entries": entries, "key_candidates": keys}


# ---- Mirai string tables. Mirai stores its strings (C2 domain, ports, shell commands, process names to kill)
# encrypted, and decrypts them at run time. Two schemes are known here:
#   xor:   classic Mirai XORs every byte with the four bytes of a 32-bit key, which is one XOR byte in effect.
#   arm5:  the variant decrypted by hand from the cozykoala.st sample (2026-12): an RC4-like generator keyed from
#          16 seed bytes, ported from MiraiTableDecrypt.py. The seed is found among the table builder's constants.
ARM5_LCG_SEED = 0xE0A4CBD6
ARM5_LFSR_POLY = 0x00D800A4
_TABLE_WORDS = (b"/proc/", b"watchdog", b"busybox", b"shell", b"enable", b"/dev/", b"/bin/", b"/tmp/",
                b"system", b"ncorrect", b"assword", b"ogin", b".", b"/")


def arm5_build_key(seed16: bytes) -> list[int]:
    w = [int.from_bytes(seed16[4 * k:4 * k + 4], "little") for k in range(4)]
    s = [(0x0D - 0x59 * k) & 0xFF for k in range(256)]
    j = 0
    for i in range(256):
        b = s[i]
        j = (j + b + (w[i & 3] >> (i & 31))) & 0xFF
        s[i] = s[j]
        s[j] = b
    lcg = ARM5_LCG_SEED
    for rnd in range(5):
        k = rnd
        for p in range(256):
            b = s[p]
            lcg = (lcg * 0x41C64E6D + 0x3039) & 0xFFFFFFFF
            v = b ^ lcg ^ w[k & 3]
            b3 = v & 0xFF
            s[p] = b3
            j = (j + (((lcg * b) & 0xFFFFFFFF) >> 24) + (v & 0xFF)) & 0xFF
            s[p] = s[j]
            s[j] = b3
            k += 1
    return s


def arm5_decrypt(key: list[int], data: bytes) -> bytes:
    s = list(key)
    i = j = u11 = 0
    lfsr = 1
    out = bytearray()
    for c in data:
        i = (i + 1) & 0xFF
        b = s[i]
        j = (j + b) & 0xFF
        t = (i + j) & 0xFF
        u11 = (u11 + s[t]) & 0xFF
        v5 = (j + u11) & 0xFF
        s[i] = s[j]
        s[j] = b
        top = lfsr >> 31
        lfsr = ((lfsr << 1) | top) & 0xFFFFFFFF
        if top:
            lfsr ^= ARM5_LFSR_POLY
        v = (s[(s[t] + s[v5]) & 0xFF] ^ lfsr) & 0xFF
        out.append(c ^ (((((v >> 5) | (v << 3)) & 0xFF) ^ ((v >> 4) & 0xFF))))
    return bytes(out)


def _readable(b: bytes) -> bool:
    body = b.rstrip(b"\0")
    if len(body) < 2:
        return False
    good = sum(1 for c in body if 32 <= c < 127 or c in (9, 10, 13) or c == 0)
    return good / len(body) >= 0.9 and sum(1 for c in body if c == 0) <= len(body) // 4


def _show(b: bytes) -> str:
    return "".join(chr(c) if 32 <= c < 127 else "\\0" if c == 0 else "\\x%02x" % c for c in b)


def _score(plain: list[bytes]) -> float:
    texts = [p for p in plain if len(p) > 4] or plain
    readable = sum(1 for p in texts if _readable(p))
    words = sum(1 for p in texts for w in _TABLE_WORDS if w in p.lower())
    return readable / len(texts) + min(words, 50) / 1000


_TABLE_DOMAIN = re.compile(r"\b(?:[a-z0-9][a-z0-9-]{0,62}\.)+[a-z]{2,24}\b", re.I)
_NOT_TLD = {"sh", "so", "txt", "log", "pid", "conf", "bin", "exe", "elf", "tmp", "lock", "out", "arm", "mips", "x86",
            "arm5", "arm6", "arm7", "mpsl", "ppc", "sh4", "spc", "m68k", "dbg", "py", "pl", "js", "html", "php"}


def decrypt_table(table: dict | None) -> dict | None:
    """Tries the known schemes on an exported string table. Reports the one under which most strings read as text,
    only when that is most of them; otherwise says the scheme is unknown."""
    if not table or not table.get("entries"):
        return None
    enc = [bytes.fromhex(e["hex"]) for e in table["entries"]]
    trials = [("xor", f"single-byte XOR 0x{k:02x}" + (" (classic Mirai)" if k == 0x22 else ""), None, k) for k in range(256)]
    trials += [("arm5", f"seeded generator, seed at {c['address']}", c, None) for c in table.get("key_candidates", [])]
    best, best_score, best_plain = None, -1.0, None
    for method, label, cand, k in trials:
        if method == "xor":
            plain = [bytes(c ^ k for c in e) for e in enc]
        else:
            key = arm5_build_key(bytes.fromhex(cand["hex"]))
            plain = [arm5_decrypt(key, e) for e in enc]
        sc = _score(plain)
        if sc > best_score:
            best, best_score, best_plain = (method, label), sc, plain
    base = {"init": table.get("init"), "init_name": table.get("init_name"), "adder": table.get("adder"),
            "total": len(enc), "tried": len(trials)}
    if best_score < 0.6:
        return {**base, "decrypted": False,
                "note": "A Mirai-style string table was found, but none of the known schemes turned it into text."}
    entries, text = [], []
    for e, p in zip(table["entries"], best_plain):
        row = {"id": e["id"], "address": e["address"], "len": len(p), "text": _show(p)[:600]}
        if len(p) == 2:
            row["as_port"] = int.from_bytes(p, "big")
        if len(p) == 4:
            row["as_ipv4"] = ".".join(str(c) for c in p)
        entries.append(row)
        if _readable(p):
            text.append(p.rstrip(b"\0").replace(b"\0", b" ").decode("latin-1"))
    blob = "\n".join(text)
    domains = sorted({m.group().lower() for m in _TABLE_DOMAIN.finditer(blob)
                      if m.group().rsplit(".", 1)[-1].lower() not in _NOT_TLD and not re.fullmatch(r"[\d.]+", m.group())})
    return {**base, "decrypted": True, "method": best[0], "key": best[1],
            "readable": sum(1 for p in best_plain if _readable(p)), "entries": entries, "domains": domains[:40]}


def report_iocs(report: dict) -> dict:
    """Indicators in the strings Ghidra found, through the same finder the rest of the sample view uses."""
    from honeyanalysis import defang, find_iocs   # late import: honeyanalysis imports this module
    text = "\n".join(s["value"] for s in report.get("strings", []))
    table = report.get("mirai_table") or {}
    if table.get("decrypted"):
        text += "\n" + "\n".join(e["text"].replace("\\0", " ") for e in table.get("entries", []))
    found = find_iocs(text)
    out = {k: found.get(k, []) for k in ("urls", "ips", "domains")}
    known = {d["value"] for d in out["domains"]} | {re.sub(r"^\w+://([^/:]+).*", r"\1", u["value"]) for u in out["urls"]}
    for d in table.get("domains", []) if table.get("decrypted") else []:
        if d not in known:
            out["domains"].append({"value": d, "defanged": defang(d), "source": "decrypted string table"})
    return out


class Ghidra:
    """Settings, the job queue and stored reports. One analysis runs at a time."""

    def __init__(self, nm, samples_dir: pathlib.Path):
        self.nm = nm
        self.samples_dir = pathlib.Path(samples_dir)
        self.base = pathlib.Path(nm.data_dir) / "ghidra"
        self.job = self.base / "job"
        self.reports = self.base / "reports"
        self.demo = bool(getattr(getattr(nm, "args", None), "demo", False))
        self.lock = threading.Lock()
        self.queue: list[str] = []
        self.current = ""
        self.started = 0.0
        self.poll = 2.0               # seconds between checks of the run helper's status
        self._wake = threading.Event()
        self._thread = None
        for d in (self.base, self.job, self.reports):
            try:
                d.mkdir(mode=0o700, parents=True, exist_ok=True)
            except OSError:
                log.debug("could not create %s", d, exc_info=True)

    # ---- settings
    def settings(self) -> dict:
        s = getattr(self.nm, "settings", {}) or {}
        g = s.get("ghidra") if isinstance(s, dict) else None
        return g if isinstance(g, dict) else {}

    def set_auto(self, on: bool):
        s = self.nm.settings
        g = s.get("ghidra") if isinstance(s.get("ghidra"), dict) else {}
        g["auto"] = bool(on)
        s["ghidra"] = g
        self.nm.save_settings()

    def installed(self) -> dict:
        try:
            d = json.loads((INSTALL_DIR / "lanpulse-installed.json").read_text(encoding="utf-8"))
            if isinstance(d, dict) and (INSTALL_DIR / "app" / "support" / "analyzeHeadless").exists():
                return {"version": _text(d.get("version"), 40), "java": _text(d.get("java"), 120),
                        "installed_at": d.get("installed_at")}
        except (OSError, ValueError):
            pass
        return {}

    def _read_json(self, path: pathlib.Path) -> dict:
        try:
            d = json.loads(path.read_text(encoding="utf-8"))
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    def status(self) -> dict:
        task = self._read_json(self.base / "status.json")
        try:
            task["log"] = (self.base / "log.txt").read_text(encoding="utf-8", errors="replace")[-12000:]
        except OSError:
            task["log"] = ""
        ram = ram_mb()
        inst = self.installed()
        with self.lock:
            queue, current = list(self.queue), self.current
        return {"installed": bool(inst), **inst, "ram_mb": ram, "ram_ok": ram >= MIN_RAM_MB, "min_ram_mb": MIN_RAM_MB,
                "helper_installed": SETUP_UNIT.exists() and RUN_UNIT.exists() and not self.demo,
                "auto": bool(self.settings().get("auto")), "queue": len(queue), "running": current,
                "task": task, "login": bool(getattr(getattr(self.nm, "auth", None), "enabled", False))}

    def request_setup(self, action: str) -> tuple[bool, str]:
        """Hand install/remove to the root helper. The caller has already checked the login."""
        if action not in ("install", "remove"):
            return False, "Unknown Ghidra action."
        if action == "install" and ram_mb() < MIN_RAM_MB:
            return False, (f"This machine has {ram_mb() // 1024 or '<1'} GB of memory. Ghidra needs about 4 GB, "
                           "so deep analysis is not offered here.")
        status = self.base / "status.json"
        if self._read_json(status).get("state") in ("queued", "installing") or (self.base / "request").exists():
            return False, "A Ghidra setup task is already in progress."
        self._publish(status, {"state": "queued", "message": "Starting Ghidra task…", "t": time.time()})
        self._publish(self.base / "request", {"action": action, "t": time.time()})   # watched file last
        log.info("Ghidra %s requested from the dashboard", action)
        return True, ""

    @staticmethod
    def _publish(path: pathlib.Path, data: dict):
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)

    # ---- reports
    def result(self, sha: str) -> dict:
        sha = str(sha or "").lower()
        if not HEX64.match(sha):
            return {"status": "invalid"}
        with self.lock:
            if self.current == sha:
                return {"status": "running", "started": self.started}
            if sha in self.queue:
                return {"status": "queued", "position": self.queue.index(sha) + 1}
        path = self.reports / (sha + ".json")
        d = self._read_json(path)
        if d.get("status") == "failed" and not d.get("explained") and any(g in str(d.get("error")) for g in GENERIC_FAIL):
            d = self._explain_old(sha, d)
        return d if d.get("status") in ("done", "failed") else {"status": "none"}

    def _unsupported(self, sha: str) -> str:
        try:
            with open(self.samples_dir / sha, "rb") as f:
                return unsupported_cpu(f.read(64))
        except OSError:
            return ""

    def _explain_old(self, sha: str, d: dict) -> dict:
        """A failure stored before LanPulse explained them ("…could not analyze this file (exit code 0). See the log."):
        say why now, and keep the answer."""
        why = self._unsupported(sha)
        if why:
            d = {**d, "unsupported": True, "explained": True, "error": why}
        else:
            reason = explain_failure(d.get("log", ""))
            if not reason:
                return d
            d = {**d, "explained": True, "error": _with_exit_code(reason, d.get("error"))}
        try:
            self._publish(self.reports / (sha + ".json"), d)
        except OSError:
            pass
        return d

    def listing(self) -> list[dict]:
        """Every program Ghidra has finished, failed, is running or has queued, newest first, for the Deep analysis list.
        A short summary of each report is cached by file time, so the list doesn't re-read large reports."""
        cache = self.__dict__.setdefault("_list_cache", {})
        out, seen = [], set()
        try:
            paths = [p for p in self.reports.glob("*.json") if HEX64.match(p.stem)]
        except OSError:
            paths = []
        for path in paths:
            sha = path.stem
            try:
                mtime = path.stat().st_mtime
            except OSError:
                continue
            hit = cache.get(sha)
            if not hit or hit[0] != mtime:
                d = self._read_json(path)
                if d.get("status") == "failed" and not d.get("explained") and any(g in str(d.get("error")) for g in GENERIC_FAIL):
                    d = self._explain_old(sha, d)
                rep = d.get("report") if isinstance(d.get("report"), dict) else {}
                hit = (mtime, {"sha256": sha, "status": d.get("status") if d.get("status") in ("done", "failed") else "failed",
                               "analyzed_at": d.get("analyzed_at"), "seconds": d.get("seconds"),
                               "processor": _text((rep.get("program") or {}).get("language"), 60),
                               "functions": _int(rep.get("function_count")),
                               "flagged": sum(1 for f in _list(rep.get("functions")) if isinstance(f, dict) and f.get("score")),
                               "language": _text(rep.get("language"), 20), "unpacked": _text(rep.get("unpacked"), 20),
                               "string_table": bool((rep.get("mirai_table") or {}).get("decrypted")),
                               "error": _text(d.get("error"), 200), "unsupported": bool(d.get("unsupported"))})
                cache[sha] = hit
            inv = self.reports / (sha + ".investigation.json")
            out.append({**hit[1], "ai": inv.is_file()})
            seen.add(sha)
        for sha in list(cache):
            if sha not in seen:
                cache.pop(sha, None)
        with self.lock:
            queue, current = list(self.queue), self.current
        live = ([{"sha256": current, "status": "running", "started": self.started}] if current else []) + \
               [{"sha256": q, "status": "queued", "position": i + 1} for i, q in enumerate(queue)]
        live_shas = {x["sha256"] for x in live}
        done = sorted((x for x in out if x["sha256"] not in live_shas), key=lambda x: -(x.get("analyzed_at") or 0))
        return live + done

    def evidence(self, sha: str) -> dict | None:
        """A shorter copy of a finished report for the AI analyst and the sample record."""
        r = self.result(sha)
        if r.get("status") != "done":
            return {"status": r.get("status")} if r.get("status") in ("queued", "running", "failed") else None
        rep = r.get("report", {})
        return {"status": "done", "analyzed_at": r.get("analyzed_at"), "ghidra_version": rep.get("ghidra_version"),
                "program": {k: rep.get("program", {}).get(k) for k in ("format", "language", "compiler", "entry_points")},
                "function_count": rep.get("function_count"), "imports": rep.get("imports", [])[:80],
                "language": rep.get("language") or None, "unpacked": rep.get("unpacked") or None,
                "go_main_functions": (rep.get("go") or {}).get("main_functions", [])[:60] or None,
                "suspicious_functions": [f for f in rep.get("functions", []) if f.get("score")][:25],
                "strings_used_by_code": [s for s in rep.get("strings", []) if s.get("used_by")][:150],
                "kernel_calls": rep.get("kernel_calls", {}),
                "decrypted_string_table": {k: v for k, v in (rep.get("mirai_table") or {}).items() if k != "tried"} or None,
                "decompiled": rep.get("decompiled", [])[:4], "iocs": r.get("iocs", {})}

    # ---- queue
    def enqueue(self, sha: str, kind: str = "") -> tuple[bool, str]:
        sha = str(sha or "").lower()
        if not HEX64.match(sha):
            return False, "Not a valid SHA-256."
        if not self.installed():
            return False, "Ghidra is not installed. Turn it on in Settings > Ghidra."
        if not RUN_UNIT.exists() or self.demo:
            return False, "The Ghidra run helper isn't installed. Re-run install.sh --upgrade once."
        if kind and kind not in KINDS:
            return False, "Ghidra deep analysis is for programs (Linux ELF or Windows PE), not scripts or data."
        if not (self.samples_dir / sha).is_file():
            return False, "The file itself is no longer stored, so it can't be analyzed."
        why = self._unsupported(sha)
        if why:
            self._save(sha, {"status": "failed", "unsupported": True, "explained": True, "error": why})
            return True, ""
        with self.lock:
            if sha == self.current or sha in self.queue:
                return True, ""
            if len(self.queue) >= MAX_QUEUE:
                return False, "The Ghidra queue is full. Try again later."
            self.queue.append(sha)
            if not self._thread or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._worker, name="ghidra", daemon=True)
                self._thread.start()
        self._wake.set()
        return True, ""

    def maybe_auto(self, sha: str, kind: str):
        """Called for each newly captured file. Queues programs when the owner turned on automatic analysis."""
        try:
            if kind in KINDS and self.settings().get("auto") and self.installed():
                self.enqueue(sha, kind)
        except Exception:
            log.debug("automatic Ghidra queueing failed", exc_info=True)

    def _worker(self):
        while True:
            with self.lock:
                if not self.queue:
                    self.current = ""
                    self._wake.clear()
                    if not self.queue:
                        self._thread = None
                        return
                sha = self.queue.pop(0)
                self.current, self.started = sha, time.time()
            try:
                self._save(sha, self._run(sha))
            except Exception as exc:
                log.warning("Ghidra analysis of %s failed: %s", sha[:16], exc)
                self._save(sha, {"status": "failed", "error": _text(exc, 300)})
            finally:
                with self.lock:
                    self.current = ""

    @staticmethod
    def _read_capped(path: pathlib.Path, cap: int) -> bytes | None:
        try:
            fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            return None
        with os.fdopen(fd, "rb") as f:
            data = f.read(cap + 1)
        return data if len(data) <= cap else None

    def _keep_for_investigation(self, sha: str):
        """Store the function index and, for an unpacked file, the bytes Ghidra read, for the AI investigator."""
        for suffix in (".index.json", ".analyzed"):
            try:
                (self.reports / (sha + suffix)).unlink()
            except FileNotFoundError:
                pass
        raw = self._read_capped(self.job / "index.json", MAX_INDEX)
        if raw:
            try:
                self._publish(self.reports / (sha + ".index.json"), clean_index(json.loads(raw.decode("utf-8", "replace"))))
            except (ValueError, TypeError):
                log.warning("Ghidra index for %s was unreadable", sha[:16])
        data = self._read_capped(self.job / "analyzed.bin", MAX_ANALYZED)
        if data:
            tmp = self.reports / (sha + ".analyzed.tmp")
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            os.replace(tmp, self.reports / (sha + ".analyzed"))

    def index(self, sha: str) -> dict | None:
        sha = str(sha or "").lower()
        if not HEX64.match(sha):
            return None
        d = self._read_json(self.reports / (sha + ".index.json"))
        return d if d.get("functions") is not None else None

    def analyzed_bytes(self, sha: str) -> bytes:
        """The file Ghidra read: the unpacked copy when it unpacked one, else the captured file."""
        sha = str(sha or "").lower()
        if not HEX64.match(sha):
            return b""
        return (self._read_capped(self.reports / (sha + ".analyzed"), MAX_ANALYZED)
                or self._read_capped(self.samples_dir / sha, MAX_ANALYZED) or b"")

    def _save(self, sha: str, d: dict):
        d.setdefault("analyzed_at", time.time())
        self._publish(self.reports / (sha + ".json"), d)

    def _run(self, sha: str) -> dict:
        data = (self.samples_dir / sha).read_bytes()
        if hashlib.sha256(data).hexdigest() != sha:
            raise ValueError("the stored file no longer matches its hash")
        for name in ("report.json", "sample.bin", "status.json", "log.txt", "index.json", "analyzed.bin"):
            try:
                (self.job / name).unlink()
            except FileNotFoundError:
                pass
        tmp = self.job / "sample.bin.tmp"
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, self.job / "sample.bin")
        self._publish(self.job / "request", {"sha256": sha, "t": time.time()})
        deadline = time.time() + JOB_TIMEOUT
        while time.time() < deadline:
            time.sleep(self.poll)
            st = self._read_json(self.job / "status.json")
            if st.get("sha256") != sha or st.get("state") not in ("done", "failed"):
                continue
            log_tail = ""
            try:
                log_tail = tidy_log((self.job / "log.txt").read_text(encoding="utf-8", errors="replace"))
            except OSError:
                pass
            if st["state"] == "failed":
                msg = _text(st.get("message"), 300)
                if any(g in msg for g in GENERIC_FAIL):
                    reason = explain_failure(log_tail)
                    msg = _with_exit_code(reason, msg) if reason else msg
                return {"status": "failed", "error": _text(msg, 600), "log": log_tail, "explained": True}
            path = self.job / "report.json"
            if path.is_symlink() or path.stat().st_size > MAX_REPORT:
                raise ValueError("the report is missing or too large")
            report = clean_report(json.loads(path.read_text(encoding="utf-8", errors="replace")))
            try:
                report["mirai_table"] = decrypt_table(report.get("string_table"))
            except Exception:
                log.warning("string table decryption failed", exc_info=True)
                report["mirai_table"] = None
            self._keep_for_investigation(sha)
            return {"status": "done", "report": report, "iocs": report_iocs(report),
                    "seconds": round(time.time() - self.started, 1)}
        return {"status": "failed", "error": "Ghidra did not finish in time."}

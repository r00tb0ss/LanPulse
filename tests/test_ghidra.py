# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""Optional Ghidra deep analysis. Ghidra itself is not installed in tests: the root run helper is stood in for by a
thread that answers the job request the way ghidra-run.sh does."""
import hashlib
import io
import json
import os
import pathlib
import struct
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace as NS
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import ghidralook

sys.path.insert(0, str(ROOT / "tools" / "ghidra"))
import gonames

ELF = b"\x7fELF" + b"\x01\x01\x01" + b"\x00" * 200
SHA = hashlib.sha256(ELF).hexdigest()

REPORT = {
    "schema": 1, "ghidra_version": "12.1.4",
    "program": {"format": "Executable and Linking Format (ELF)", "language": "ARM:LE:32:v5", "compiler": "default",
                "image_base": "00008000", "entry_points": ["00008190"], "blocks": [{"name": ".text", "start": "00008000", "size": 4096, "perm": "r-x"}]},
    "function_count": 3, "imports": [],
    "functions": [{"name": "FUN_00012088", "address": "00012088", "size": 400, "score": 14,
                   "why": ["calls socket, connect", "2 direct kernel call(s)"], "callers": 1, "syscalls": 2}],
    "strings": [{"address": "0001b000", "value": "http://203.0.113.9/bins/arm5", "used_by": ["FUN_00012088"]},
                {"address": "0001b100", "value": "8.8.4.4 \x1b[31mred", "used_by": []}],
    "decompiled": [{"name": "FUN_00012088", "address": "00012088", "score": 14, "why": ["calls socket"], "truncated": False,
                    "c": "void FUN_00012088(void) { connect(); }"}],
}


class Box:
    """A data folder, a sample folder, and an installed-looking Ghidra."""

    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = pathlib.Path(self.tmp.name)
        self.samples = t / "samples"
        self.samples.mkdir()
        (self.samples / SHA).write_bytes(ELF)
        self.install = t / "ghidra"
        (self.install / "app" / "support").mkdir(parents=True)
        (self.install / "app" / "support" / "analyzeHeadless").write_text("#!/bin/sh\n")
        (self.install / "lanpulse-installed.json").write_text(json.dumps({"version": "12.1.4", "java": "/usr/lib/jvm/x"}))
        self.unit = t / "unit.path"
        self.unit.write_text("")
        self.nm = NS(data_dir=t / "data", args=NS(demo=False), settings={}, auth=NS(enabled=True), saved=0)
        self.nm.save_settings = lambda: setattr(self.nm, "saved", self.nm.saved + 1)
        self.patches = [mock.patch.object(ghidralook, "INSTALL_DIR", self.install),
                        mock.patch.object(ghidralook, "RUN_UNIT", self.unit),
                        mock.patch.object(ghidralook, "SETUP_UNIT", self.unit)]
        for p in self.patches:
            p.start()
        self.g = ghidralook.Ghidra(self.nm, self.samples)

    def close(self):
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()


def fake_helper(job: pathlib.Path, state="done", report=REPORT, timeout=10):
    """Answers one job request like ghidra-run.sh: checks the copied file, writes the report and the status."""
    def run():
        end = time.time() + timeout
        while time.time() < end:
            req = job / "request"
            if req.exists():
                sha = json.loads(req.read_text())["sha256"]
                req.unlink()
                assert hashlib.sha256((job / "sample.bin").read_bytes()).hexdigest() == sha
                if state == "done":
                    (job / "report.json").write_text(json.dumps(report))
                (job / "log.txt").write_text("INFO  analysis done")
                (job / "status.json").write_text(json.dumps({"state": state, "message": "Ghidra ran out of time (20 minutes)." if state == "failed" else "ok", "sha256": sha}))
                return
            time.sleep(0.02)
    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


class CleanReport(unittest.TestCase):
    def test_rejects_non_objects(self):
        with self.assertRaises(ValueError):
            ghidralook.clean_report([1, 2])

    def test_strips_control_characters_and_caps_lists(self):
        raw = dict(REPORT, strings=[{"address": "1", "value": "a\x1b[2Jb" * 200, "used_by": ["f"] * 50}] * 2000,
                   decompiled=[{"name": "f", "c": "x" * 50000}] * 30)
        out = ghidralook.clean_report(raw)
        self.assertEqual(len(out["strings"]), ghidralook.CAPS["strings"])
        self.assertNotIn("\x1b", out["strings"][0]["value"])
        self.assertLessEqual(len(out["strings"][0]["value"]), 300)
        self.assertEqual(len(out["strings"][0]["used_by"]), 8)
        self.assertEqual(len(out["decompiled"]), ghidralook.CAPS["decompiled"])
        self.assertEqual(len(out["decompiled"][0]["c"]), 8000)

    def test_bad_field_types_do_not_crash(self):
        out = ghidralook.clean_report({"program": "x", "functions": [None, {"score": "lots"}], "strings": {}})
        self.assertEqual(out["functions"], [{"name": "", "address": "", "size": 0, "score": 0, "why": [], "callers": 0, "syscalls": 0,
                                             "syscall_numbers": [], "wrapper_for": ""}])
        self.assertEqual(out["strings"], [])

    def test_iocs_come_from_strings(self):
        iocs = ghidralook.report_iocs(ghidralook.clean_report(REPORT))
        self.assertEqual([u["value"] for u in iocs["urls"]], ["http://203.0.113.9/bins/arm5"])
        self.assertIn("8.8.4.4", [i["value"] for i in iocs["ips"]])


MIRAI_STRINGS = [b"cnc.example-bot.st\0", b"\x00\x17", b"/proc/\0", b"/exe\0", b"/dev/watchdog\0", b"/bin/busybox ECCHI\0",
                 b"shell\0", b"enable\0", b"system\0", b"ncorrect\0", b"/proc/net/tcp\0", b"assword\0"]


def table_of(plain, encrypt, keys=()):
    return {"init": "00012088", "init_name": "FUN_00012088", "adder": "00012028",
            "entries": [{"id": i + 1, "address": f"{0x1af88 + 16 * i:08x}", "hex": encrypt(p).hex()} for i, p in enumerate(plain)],
            "key_candidates": list(keys)}


class StringTable(unittest.TestCase):
    def test_classic_mirai_xor(self):
        out = ghidralook.decrypt_table(table_of(MIRAI_STRINGS, lambda p: bytes(c ^ 0x22 for c in p),
                                                [{"address": "0001b524", "hex": "00" * 16}]))
        self.assertTrue(out["decrypted"])
        self.assertEqual(out["method"], "xor")
        self.assertIn("0x22", out["key"])
        self.assertEqual(out["entries"][0]["text"], "cnc.example-bot.st\\0")
        self.assertEqual(out["entries"][1]["as_port"], 23)
        self.assertEqual(out["domains"], ["cnc.example-bot.st"])

    def test_arm5_scheme_finds_its_seed_among_decoys(self):
        seed = bytes(range(7, 23))
        key = ghidralook.arm5_build_key(seed)
        decoys = [{"address": f"0001b{n:03x}", "hex": bytes((n * 37 + i) & 0xFF for i in range(16)).hex()} for n in range(10)]
        out = ghidralook.decrypt_table(table_of(MIRAI_STRINGS, lambda p: ghidralook.arm5_decrypt(key, p),
                                                decoys + [{"address": "0001b524", "hex": seed.hex()}]))
        self.assertTrue(out["decrypted"], out)
        self.assertEqual(out["method"], "arm5")
        self.assertIn("0001b524", out["key"])
        self.assertIn("cnc.example-bot.st", out["domains"])

    def test_unknown_scheme_is_not_dressed_up(self):
        import random
        rnd = random.Random(5)
        noise = [bytes(rnd.randrange(256) for _ in range(len(p))) for p in MIRAI_STRINGS]
        out = ghidralook.decrypt_table(table_of(noise, lambda p: p))
        self.assertFalse(out["decrypted"])
        self.assertNotIn("entries", out)

    def test_file_names_are_not_domains(self):
        plain = [b"dvrHelper.arm7\0", b"/tmp/.x.sh\0", b"bot.example.st\0"] + MIRAI_STRINGS[2:]
        out = ghidralook.decrypt_table(table_of(plain, lambda p: bytes(c ^ 0x22 for c in p)))
        self.assertEqual(out["domains"], ["bot.example.st"])

    def test_cleaning_drops_bad_entries(self):
        t = ghidralook._clean_table({"entries": [{"id": 1, "hex": "zz"}, {"id": 2, "hex": "414243"}, "x"],
                                     "key_candidates": [{"hex": "00"}, {"address": "1", "hex": "ab" * 16}]})
        self.assertEqual([e["id"] for e in t["entries"]], [2])
        self.assertEqual(len(t["key_candidates"]), 1)
        self.assertIsNone(ghidralook._clean_table({"entries": []}))

    def test_table_domains_become_iocs(self):
        rep = ghidralook.clean_report(REPORT)
        rep["mirai_table"] = ghidralook.decrypt_table(table_of(MIRAI_STRINGS, lambda p: bytes(c ^ 0x22 for c in p)))
        doms = ghidralook.report_iocs(rep)["domains"]
        self.assertIn("cnc.example-bot.st", [d["value"] for d in doms])
        self.assertEqual([d for d in doms if d["value"] == "cnc.example-bot.st"][0]["source"], "decrypted string table")

    def test_syscall_table_file(self):
        rows = [ln.split() for ln in (ROOT / "tools" / "ghidra" / "syscalls.txt").read_text().splitlines()
                if ln and not ln.startswith("#")]
        table = {(a, int(n)): name for a, n, name in rows}
        self.assertEqual(len(table), len(rows))                      # no number listed twice for one table
        self.assertEqual(table[("arm", 283)], "connect")
        self.assertEqual(table[("mips", 4183)], "socket")
        self.assertEqual(table[("x86_64", 42)], "connect")
        self.assertEqual(table[("aarch64", 203)], "connect")
        self.assertEqual(table[("i386", 102)], "socketcall")
        # numbers seen unnamed on a real MIPS bot (1.39.37)
        for n, name in ((4015, "chmod"), (4024, "getuid"), (4106, "stat"), (4162, "sched_yield"), (4201, "pwrite64")):
            self.assertEqual(table[("mips", n)], name)

    def test_search_notes_are_kept_and_capped(self):
        rep = ghidralook.clean_report(dict(REPORT, string_table_search={"supported": True, "candidates": 3,
                                                                         "tried": ["FUN_1 calls 00401000 9x, 0 with readable arguments"] * 20}))
        self.assertEqual(rep["string_table_search"]["candidates"], 3)
        self.assertEqual(len(rep["string_table_search"]["tried"]), 6)
        self.assertIsNone(rep["string_table"])



def _pclntab(version: str, names: list, ptr: int = 8, little: bool = True, text: int = 0x401000) -> bytes:
    """A minimal Go pclntab in one of the layouts gonames.py reads (Go 1.2, 1.16 and 1.18/1.20)."""
    e = "<" if little else ">"
    P = "Q" if ptr == 8 else "I"
    magic = {"1.2": 0xFFFFFFFB, "1.16": 0xFFFFFFFA, "1.20": 0xFFFFFFF1}[version]
    head = struct.pack(e + "I", magic) + b"\0\0" + bytes([1, ptr])
    n = len(names)
    if version == "1.20":
        hdr_len = 8 + 8 * ptr
        nametab = b"".join(x.encode() + b"\0" for x in names)
        offs = [sum(len(x.encode()) + 1 for x in names[:i]) for i in range(n)]
        pcln_off = hdr_len + len(nametab)
        funcs_rel = 8 * n                                   # func structs right after the (entry, func) pairs
        pairs = b"".join(struct.pack(e + "II", 0x10 * i, funcs_rel + 8 * i) for i in range(n))
        funcs = b"".join(struct.pack(e + "Ii", 0x10 * i, offs[i]) for i in range(n))
        words = [n, 0, text, hdr_len, 0, 0, 0, pcln_off]
        return head + b"".join(struct.pack(e + P, w) for w in words) + nametab + pairs + funcs
    if version == "1.16":
        hdr_len = 8 + 7 * ptr
        nametab = b"".join(x.encode() + b"\0" for x in names)
        offs = [sum(len(x.encode()) + 1 for x in names[:i]) for i in range(n)]
        pcln_off = hdr_len + len(nametab)
        funcs_rel = 2 * ptr * n
        pairs = b"".join(struct.pack(e + P + P, text + 0x10 * i, funcs_rel + (ptr + 4) * i) for i in range(n))
        funcs = b"".join(struct.pack(e + P + "i", text + 0x10 * i, offs[i]) for i in range(n))
        words = [n, 0, hdr_len, 0, 0, 0, pcln_off]
        return head + b"".join(struct.pack(e + P, w) for w in words) + nametab + pairs + funcs
    tab = 8 + ptr
    func_start = tab + 2 * ptr * n
    name_start = func_start + (ptr + 4) * n
    nametab = b"".join(x.encode() + b"\0" for x in names)
    offs = [name_start + sum(len(x.encode()) + 1 for x in names[:i]) for i in range(n)]
    pairs = b"".join(struct.pack(e + P + P, text + 0x10 * i, func_start + (ptr + 4) * i) for i in range(n))
    funcs = b"".join(struct.pack(e + P + "i", text + 0x10 * i, offs[i]) for i in range(n))
    return head + struct.pack(e + P, n) + pairs + funcs + nametab


GO_NAMES = ["runtime.main", "runtime.mallocgc", "main.attack", "main.main", "net.Dial", "type:.eq.[2]string",
            "sync.(*Mutex).Lock", "internal/abi.Name.Name"]


class GoNames(unittest.TestCase):
    def test_every_layout_and_byte_order(self):
        for version, ptr, little in (("1.20", 8, True), ("1.20", 4, False), ("1.16", 8, True), ("1.16", 4, True),
                                     ("1.2", 4, True), ("1.2", 8, False)):
            with self.subTest(version=version, ptr=ptr, little=little):
                blob = b"\x7fELF" + os.urandom(300) + _pclntab(version, GO_NAMES, ptr, little) + os.urandom(64)
                got = gonames.find(blob)
                self.assertEqual([n for _, n in got], GO_NAMES)
                self.assertEqual(got[2][0], 0x401000 + 0x20)        # main.attack's entry address

    def test_middle_dot_names_become_symbol_safe(self):
        got = gonames.find(_pclntab("1.20", GO_NAMES[:4] + ["main.main.func1·f", "a b"]))
        self.assertEqual([n for _, n in got][-2:], ["main.main.func1_f", "a_b"])

    def test_not_go_and_hostile_tables(self):
        self.assertEqual(gonames.find(ELF), [])
        good = _pclntab("1.20", GO_NAMES)
        self.assertEqual(gonames.find(good[:len(good) - 20]), [])           # cut short
        huge = bytearray(good)
        struct.pack_into("<Q", huge, 8, 10 ** 9)                            # absurd function count
        self.assertEqual(gonames.find(bytes(huge)), [])
        no_runtime = _pclntab("1.20", ["a.a", "b.b", "c.c", "d.d"])        # parses, but isn't a Go runtime
        self.assertEqual(gonames.find(no_runtime), [])

    def test_a_damaged_header_is_still_read(self):
        table = bytearray(_pclntab("1.20", GO_NAMES))
        table[0:4] = b"\0\0\0\0"                                      # magic wiped, as some bots do
        blob = b"\x7fELF" + bytes(300) + bytes(table)
        self.assertEqual(gonames.find(blob), [])
        self.assertEqual([n for _, n in gonames.find_damaged(blob)], GO_NAMES)
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "bot"
            p.write_bytes(blob)
            out = io.StringIO()
            with mock.patch("sys.stdout", out):
                gonames.main(["gonames.py", str(p)])
            lines = out.getvalue().splitlines()
            self.assertTrue(lines[0].startswith("# note: the Go function table's header had been altered"))
            self.assertIn("401020 main.attack", lines)

    def test_a_go_program_without_a_readable_table_says_so(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "bot"
            p.write_bytes(b"\x7fELF" + bytes(64) + b"runtime.morestack\0runtime.goexit\0")
            out = io.StringIO()
            with mock.patch("sys.stdout", out):
                gonames.main(["gonames.py", str(p)])
            self.assertTrue(out.getvalue().startswith("# note: this looks like a Go program"))
            p.write_bytes(ELF)
            out = io.StringIO()
            with mock.patch("sys.stdout", out):
                gonames.main(["gonames.py", str(p)])
            self.assertEqual(out.getvalue(), "")
        rep = ghidralook.clean_report(dict(REPORT, go_notes=["n" * 500] * 9))
        self.assertEqual(len(rep["go_notes"]), 4)
        self.assertLessEqual(len(rep["go_notes"][0]), 300)

    def test_a_skipped_table_search_stays_skipped(self):
        rep = ghidralook.clean_report(dict(REPORT, string_table_search=None, language="go"))
        self.assertIsNone(rep["string_table_search"])          # no "not checked for this processor" note on Go
        java = (ROOT / "tools" / "ghidra" / "LanPulseReport.java").read_text()
        self.assertIn('return n.contains(".") ? n : f.getName(true)', java)   # no main.main.botID

    def test_command_line(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "bot"
            p.write_bytes(_pclntab("1.20", GO_NAMES))
            out = io.StringIO()
            with mock.patch("sys.stdout", out):
                self.assertEqual(gonames.main(["gonames.py", str(p)]), 0)
            self.assertIn("401020 main.attack", out.getvalue().splitlines())


class Languages(unittest.TestCase):
    def test_go_and_packing_fields_are_cleaned(self):
        rep = ghidralook.clean_report(dict(REPORT, language="go", unpacked="upx",
                                           go={"named": 2466, "main_functions": ["main.attack", "main.\x1bmain"] + ["x"] * 300}))
        self.assertEqual(rep["language"], "go")
        self.assertEqual(rep["unpacked"], "upx")
        self.assertEqual(rep["go"]["named"], 2466)
        self.assertNotIn("\x1b", rep["go"]["main_functions"][1])
        self.assertEqual(len(rep["go"]["main_functions"]), 100)
        odd = ghidralook.clean_report(dict(REPORT, language="<script>", unpacked=7, go="yes"))
        self.assertEqual((odd["language"], odd["unpacked"], odd["go"]), ("", "", None))

    def test_syscall_tables_for_every_linux_processor(self):
        rows = [ln.split() for ln in (ROOT / "tools" / "ghidra" / "syscalls.txt").read_text().splitlines()
                if ln and not ln.startswith("#")]
        table = {(a, int(n)): name for a, n, name in rows}
        for arch, n, name in (("powerpc", 328, "connect"), ("powerpc64", 326, "socket"), ("sparc", 97, "socket"),
                              ("sparc64", 98, "connect"), ("riscv64", 203, "connect"), ("x86_64", 59, "execve")):
            self.assertEqual(table.get((arch, n)), name, (arch, n))
        java = (ROOT / "tools" / "ghidra" / "LanPulseReport.java").read_text()
        for arch in ("powerpc", "sparc", "riscv64"):
            self.assertIn(f'arch = "{arch}"' if arch == "riscv64" else f'"{arch}64" : "{arch}"', java)

    def test_runner_unpacks_upx_and_reads_go_names(self):
        run = (ROOT / "ghidra-run.sh").read_text()
        self.assertIn("upx -q -d", run)
        self.assertIn("gonames.py", run)
        self.assertIn('"$W/gonames.txt" "$UNPACKED"', run)
        self.assertIn("upx", (ROOT / "install.sh").read_text())


class Queue(unittest.TestCase):
    def setUp(self):
        self.box = Box()
        self.g = self.box.g
        self.g.poll = 0.02

    def tearDown(self):
        self.box.close()

    def wait(self, sha=SHA, timeout=10):
        end = time.time() + timeout
        while time.time() < end:
            r = self.g.result(sha)
            if r["status"] in ("done", "failed"):
                return r
            time.sleep(0.05)
        self.fail("analysis did not finish")

    def test_refuses_scripts_bad_hashes_and_missing_files(self):
        self.assertFalse(self.g.enqueue("nothex")[0])
        ok, err = self.g.enqueue(SHA, "script")
        self.assertFalse(ok)
        self.assertIn("programs", err)
        ok, err = self.g.enqueue("0" * 64, "elf")
        self.assertFalse(ok)
        self.assertIn("no longer stored", err)

    def test_refuses_when_not_installed(self):
        (self.box.install / "lanpulse-installed.json").unlink()
        ok, err = self.g.enqueue(SHA, "elf")
        self.assertFalse(ok)
        self.assertIn("not installed", err)

    def test_full_run_stores_a_clean_report(self):
        fake_helper(self.g.job)
        self.assertEqual(self.g.enqueue(SHA, "elf"), (True, ""))
        r = self.wait()
        self.assertEqual(r["status"], "done", r)
        self.assertEqual(r["report"]["program"]["language"], "ARM:LE:32:v5")
        self.assertEqual(r["iocs"]["urls"][0]["value"], "http://203.0.113.9/bins/arm5")
        self.assertTrue((self.g.reports / (SHA + ".json")).exists())
        ev = self.g.evidence(SHA)
        self.assertEqual(ev["suspicious_functions"][0]["address"], "00012088")
        self.assertEqual(len(ev["strings_used_by_code"]), 1)

    def test_helper_failure_is_reported_with_its_log(self):
        fake_helper(self.g.job, state="failed")
        self.g.enqueue(SHA, "elf")
        r = self.wait()
        self.assertEqual(r["status"], "failed")
        self.assertIn("out of time", r["error"])
        self.assertIn("analysis done", r["log"])

    def test_a_changed_file_is_not_analyzed(self):
        (self.box.samples / SHA).write_bytes(ELF + b"tampered")
        self.g.enqueue(SHA, "elf")
        r = self.wait()
        self.assertEqual(r["status"], "failed")
        self.assertIn("no longer matches", r["error"])
        self.assertFalse((self.g.job / "request").exists())

    def test_auto_queues_only_programs_when_turned_on(self):
        with mock.patch.object(self.g, "enqueue") as enq:
            self.g.maybe_auto(SHA, "elf")
            enq.assert_not_called()
            self.g.set_auto(True)
            self.assertEqual(self.box.nm.saved, 1)
            self.g.maybe_auto(SHA, "script")
            enq.assert_not_called()
            self.g.maybe_auto(SHA, "elf")
            enq.assert_called_once_with(SHA, "elf")

    def test_setup_request_checks_memory_and_does_not_stack(self):
        with mock.patch.object(ghidralook, "ram_mb", return_value=1800):
            ok, err = self.g.request_setup("install")
        self.assertFalse(ok)
        self.assertIn("4 GB", err)
        with mock.patch.object(ghidralook, "ram_mb", return_value=8000):
            self.assertEqual(self.g.request_setup("install"), (True, ""))
            self.assertEqual(json.loads((self.g.base / "request").read_text())["action"], "install")
            ok, err = self.g.request_setup("remove")
        self.assertFalse(ok)
        self.assertIn("in progress", err)
        self.assertFalse(self.g.request_setup("rm -rf /")[0])

    def test_status_reports_install_and_memory(self):
        with mock.patch.object(ghidralook, "ram_mb", return_value=3000):
            st = self.g.status()
        self.assertTrue(st["installed"])
        self.assertEqual(st["version"], "12.1.4")
        self.assertFalse(st["ram_ok"])
        self.assertTrue(st["helper_installed"])


class Install(unittest.TestCase):
    def test_run_service_is_sandboxed(self):
        text = (ROOT / "install.sh").read_text()
        unit = text.split("lanpulse-ghidra-run.service <<UNIT", 1)[1].split("\nUNIT\n", 1)[0]
        for line in ("PrivateNetwork=yes", "IPAddressDeny=any", "CapabilityBoundingSet=\n", "NoNewPrivileges=yes",
                     "ProtectSystem=strict", "MemoryMax=", "TemporaryFileSystem=$DEST/data:ro", "BindPaths=$DEST/data/ghidra/job"):
            self.assertIn(line, unit)
        self.assertNotIn("ReadWritePaths=$DEST/data\n", unit)

    def test_download_is_checked_against_a_pinned_hash(self):
        text = (ROOT / "ghidra-helper.sh").read_text()
        self.assertRegex(text, r"GHIDRA_SHA256=[0-9a-f]{64}\n")
        self.assertIn('sha256sum -c - || fail', text)
        self.assertIn("MIN_RAM_MB=3400", text)

    def test_runner_never_follows_links_and_has_a_time_limit(self):
        text = (ROOT / "ghidra-run.sh").read_text()
        self.assertIn("O_NOFOLLOW", text)
        self.assertIn("timeout --kill-after=30 20m", text)
        self.assertIn("-postScript LanPulseReport.java", text)
        # The launcher saves the JDK path under the user's config folder; /root is read-only in the sandbox.
        self.assertIn('XDG_CONFIG_HOME="$W/home/.config"', text)
        self.assertIn("-Duser.home=$W/home", text)
        self.assertTrue((ROOT / "tools" / "ghidra" / "LanPulseReport.java").exists())

    def test_ghidra_box_does_not_reopen_the_sample_on_click(self):
        # The sample view reloads the sample for any click inside an element with data-sha, which made the
        # Log expander jump instead of opening.
        js = (ROOT / "static" / "malwareview.js").read_text()
        box = js.split("function potGhidraBox", 1)[1].split("\n}", 1)[0]
        self.assertNotIn("data-sha=", box)
        self.assertIn("data-ghidra-sha=", box)


ARC_ELF = b"\x7fELF\x01\x01\x01" + b"\x00" * 11 + (93).to_bytes(2, "little") + b"\x00" * 200
ARC_SHA = hashlib.sha256(ARC_ELF).hexdigest()
ARM_ELF = b"\x7fELF\x01\x01\x01" + b"\x00" * 11 + (40).to_bytes(2, "little") + b"\x00" * 200
ARM_SHA = hashlib.sha256(ARM_ELF).hexdigest()
OPINIONS = {
    "ARM": '<opinions><constraint loader="Portable Executable (PE)"><constraint primary="448" processor="ARM"/></constraint>'
           '<constraint loader="Executable and Linking Format (ELF)" compilerSpecID="default">'
           '<constraint primary="40" processor="ARM"/></constraint></opinions>',
    "MIPS": '<opinions><constraint loader="Executable and Linking Format (ELF)"><constraint compilerSpecID="default">'
            '<constraint primary="8,10" processor="MIPS"/></constraint></constraint></opinions>',
    "Broken": '<opinions><constraint',
}


class CpuSupport(unittest.TestCase):
    """Ghidra has no processor for some CPUs bots are built for (ARCompact, ELF machine 93). It used to start anyway,
    import nothing, exit with code 0 and leave "could not analyze this file (exit code 0). See the log."."""

    def setUp(self):
        self.box = Box()
        self.g = self.box.g
        self.g.poll = 0.02
        (self.box.samples / ARC_SHA).write_bytes(ARC_ELF)
        (self.box.samples / ARM_SHA).write_bytes(ARM_ELF)
        for name, xml in OPINIONS.items():
            d = self.box.install / "app" / "Ghidra" / "Processors" / name / "data" / "languages"
            d.mkdir(parents=True)
            (d / (name + ".opinion")).write_text(xml)
        ghidralook._opinion_cache.clear()

    def tearDown(self):
        self.box.close()

    def test_reads_elf_machines_from_the_installed_opinion_files(self):
        self.assertEqual(ghidralook.elf_machines_supported(self.box.install), {8, 10, 40})
        self.assertEqual(ghidralook.elf_machine(ARC_ELF), 93)
        self.assertEqual(ghidralook.elf_machine(b"MZ" + b"\x00" * 60), None)
        big = b"\x7fELF\x01\x02\x01" + b"\x00" * 11 + (8).to_bytes(2, "big")
        self.assertEqual(ghidralook.elf_machine(big), 8)
        self.assertEqual(ghidralook.unsupported_cpu(big, self.box.install), "")

    def test_no_opinion_files_means_no_refusal(self):
        empty = pathlib.Path(self.box.tmp.name) / "nothing"
        self.assertIsNone(ghidralook.elf_machines_supported(empty))
        self.assertEqual(ghidralook.unsupported_cpu(ARC_ELF, empty), "")

    def test_unsupported_cpu_is_explained_and_ghidra_is_not_started(self):
        self.assertEqual(self.g.enqueue(ARC_SHA, "elf"), (True, ""))
        r = self.g.result(ARC_SHA)
        self.assertEqual(r["status"], "failed")
        self.assertTrue(r["unsupported"])
        self.assertIn("no support for this CPU: ARCompact", r["error"])
        self.assertIn("ELF machine 93", r["error"])
        self.assertFalse((self.g.job / "request").exists())
        self.assertEqual(self.g.queue, [])
        row = [x for x in self.g.listing() if x["sha256"] == ARC_SHA][0]
        self.assertTrue(row["unsupported"])

    def test_an_old_generic_failure_is_explained_when_read(self):
        old = {"status": "failed", "error": "Ghidra could not analyze this file (exit code 0). See the log.",
               "log": "INFO  Starting cache cleanup", "analyzed_at": 1}
        (self.g.reports / (ARC_SHA + ".json")).write_text(json.dumps(old))
        r = self.g.result(ARC_SHA)
        self.assertTrue(r["unsupported"])
        self.assertIn("ARCompact", r["error"])
        self.assertIn("ARCompact", json.loads((self.g.reports / (ARC_SHA + ".json")).read_text())["error"])

    def test_a_supported_cpu_with_a_generic_failure_gets_the_reason_from_the_log(self):
        old = {"status": "failed", "error": "Ghidra could not analyze this file (exit code 0). See the log.",
               "log": "INFO  Class search complete\nERROR REPORT: Import failed for file: file:///tmp/x (HeadlessAnalyzer)\n"}
        (self.g.reports / (ARM_SHA + ".json")).write_text(json.dumps(old))
        r = self.g.result(ARM_SHA)
        self.assertNotIn("unsupported", r)
        self.assertIn("could not import the file", r["error"])
        self.assertIn("Import failed for file", r["error"])

    def test_runner_failure_message_gets_the_reason(self):
        job = self.g.job

        def helper():
            end = time.time() + 10
            while time.time() < end:
                if (job / "request").exists():
                    sha = json.loads((job / "request").read_text())["sha256"]
                    (job / "request").unlink()
                    (job / "log.txt").write_text("x" * 30000 + "\nINFO  start\nERROR The ProgramLoader could not successfully load file:///w/a with the provided import parameters.\n!! Ghidra stopped without writing a report (exit code 0).\n")
                    (job / "status.json").write_text(json.dumps({"state": "failed", "sha256": sha,
                                                                 "message": "Ghidra stopped without writing a report (exit code 0)."}))
                    return
                time.sleep(0.02)
        threading.Thread(target=helper, daemon=True).start()
        self.g.enqueue(ARM_SHA, "elf")
        end = time.time() + 10
        while self.g.result(ARM_SHA)["status"] not in ("done", "failed") and time.time() < end:
            time.sleep(0.05)
        r = self.g.result(ARM_SHA)
        self.assertIn("could not import the file", r["error"])
        self.assertIn("exit code: 0", r["error"])
        self.assertTrue(r["log"].startswith("[… earlier lines cut]\n"))
        self.assertIn("!! Ghidra stopped", r["log"])
        self.assertLess(len(r["log"]), 17000)


class FailureText(unittest.TestCase):
    def test_known_reasons_and_fallbacks(self):
        self.assertIn("ran out of memory", ghidralook.explain_failure("x\njava.lang.OutOfMemoryError: Java heap space\n"))
        self.assertIn("Ghidra reported: \u201cboom", ghidralook.explain_failure("INFO a\nERROR boom\n"))
        self.assertIn("before importing", ghidralook.explain_failure("INFO  Starting cache cleanup: /tmp (X)"))
        self.assertEqual(ghidralook.explain_failure(""), "")

    def test_log_is_cut_at_a_line_start(self):
        text = "".join(f"line {i}\n" for i in range(5000))
        out = ghidralook.tidy_log(text, 1000)
        self.assertTrue(out.split("\n")[1].startswith("line "))
        self.assertTrue(out.endswith("line 4999\n"))
        self.assertEqual(ghidralook.tidy_log("short"), "short")

    def test_file_type_names_arc(self):
        import honeyanalysis
        self.assertIn("ARCompact", honeyanalysis.identify(ARC_ELF + b"\x00" * 64)["detail"])


if __name__ == "__main__":
    unittest.main()

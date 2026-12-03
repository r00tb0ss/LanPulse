# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""AI investigate mode: read-only Ghidra-backed tools, fixed decryptors, and the capped step loop."""
import base64
import json
import pathlib
import struct
import sys
import time
import unittest
from types import SimpleNamespace as NS
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import analyst
import ghidralook
import ghidratools

SECRET = b"cnc.example.test\0"
XORED = bytes(c ^ 0x22 for c in SECRET)


def elf32(payload: bytes, vaddr: int = 0x8000, big: bool = False) -> bytes:
    """A minimal 32-bit ELF with one loadable segment holding the whole file."""
    e = ">" if big else "<"
    head = b"\x7fELF" + bytes([1, 2 if big else 1, 1]) + b"\0" * 9
    head += struct.pack(e + "HHIIIIIHHHHHH", 2, 40, 1, vaddr + 0x54, 0x34, 0, 0, 0x34, 0x20, 1, 0, 0, 0)
    size = 0x54 + len(payload)
    phdr = struct.pack(e + "IIIIIIII", 1, 0, vaddr, vaddr, size, size, 5, 0x1000)
    return head + phdr + payload


def pe64(payload: bytes, base: int = 0x140000000, va: int = 0x1000) -> bytes:
    """A minimal PE32+ with one section holding the payload at file offset 0x200."""
    pe = 0x40
    opt = struct.pack("<H", 0x20B) + b"\0" * 22 + struct.pack("<Q", base) + b"\0" * (240 - 32)
    sec = b".data\0\0\0" + struct.pack("<IIII", len(payload), va, len(payload), 0x200) + b"\0" * 16
    head = b"MZ" + b"\0" * 58 + struct.pack("<I", pe) + b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, len(opt), 0)
    head += opt + sec
    return head + b"\0" * (0x200 - len(head)) + payload


INDEX = {"schema": 1, "functions": [
    {"name": "FUN_00008100", "address": "00008100", "size": 64, "score": 12, "why": ["calls connect"],
     "calls": ["sys_connect"], "called_by": ["main"], "strings": ["/bin/busybox"], "kernel_calls": ["connect"]},
    {"name": "main", "address": "00008054", "size": 32, "score": 2, "why": [], "calls": ["FUN_00008100"], "called_by": []},
    {"name": "runtime.mallocgc", "address": "00009000", "size": 900, "score": 0, "library": "Go standard library",
     "calls": [], "called_by": ["main"]},
], "decompiled": {"00008100": "void FUN_00008100(void) { sys_connect(); }"},
    "strings": [{"address": "00008060", "value": "/bin/busybox", "used_by": ["FUN_00008100"]}]}


class Tools(unittest.TestCase):
    def setUp(self):
        self.data = elf32(XORED + b"\0" * 32)
        self.ws = ghidratools.Workspace({"program": {"format": "ELF", "language": "ARM:LE:32:v5"}, "function_count": 3},
                                        ghidralook.clean_index(INDEX), self.data)

    def test_addresses_map_to_file_bytes(self):
        self.assertEqual(ghidratools.segments(self.data), [(0x8000, 0, len(self.data))])
        out = self.ws.call("read_bytes", {"address": "0x8054", "length": 16})
        self.assertTrue(out.startswith("00008054  " + XORED[:16].hex(" ")))
        big = elf32(b"ABCD", big=True)
        self.assertEqual(ghidratools.segments(big)[0][0], 0x8000)
        exe = pe64(b"hello world")
        ws = ghidratools.Workspace({}, None, exe)
        self.assertIn("hello world", ws.call("read_bytes", {"address": "ram:140001000", "length": 11}))

    def test_fixed_decryptors(self):
        out = self.ws.call("decrypt", {"address": "8054", "length": 16, "method": "xor", "key": "22"})
        self.assertIn("cnc.example.test", out)
        self.assertIn("key 22", self.ws.call("decrypt", {"address": "8054", "length": 16, "method": "xor_brute"}).splitlines()[0])
        enc = ghidratools.rc4(b"k3y", b"secret text here")
        ws = ghidratools.Workspace({}, None, elf32(enc))
        self.assertIn("secret text here", ws.call("decrypt", {"address": "8054", "length": 16, "method": "rc4", "key": "6b3379"}))
        self.assertEqual(ghidratools.rc4(b"Key", b"Plaintext").hex(), "bbf316e8d940af0ad3")      # published test vector
        seed = bytes(range(16))
        enc = ghidralook.arm5_decrypt(ghidralook.arm5_build_key(seed), b"/bin/busybox")
        ws = ghidratools.Workspace({}, None, elf32(enc))
        self.assertIn("/bin/busybox", ws.call("decrypt", {"address": "8054", "length": 12, "method": "mirai_arm5", "key": seed.hex()}))
        ws = ghidratools.Workspace({}, None, elf32(base64.b64encode(b"wget http://x")))
        self.assertIn("wget http://x", ws.call("decrypt", {"address": "8054", "length": 20, "method": "base64"}))

    def test_model_arguments_are_checked(self):
        for name, args in (("read_bytes", {"address": "zz"}), ("read_bytes", {"address": "0x1"}),
                           ("read_bytes", {"address": True}), ("decrypt", {"address": "8054", "method": "exec"}),
                           ("decrypt", {"address": "8054", "method": "xor", "key": "nothex"}),
                           ("decrypt", {"address": "8054", "method": "mirai_arm5", "key": "00"}),
                           ("function", {"name_or_address": "nope"}), ("shell", {})):
            with self.subTest(name=name, args=args), self.assertRaises(ghidratools.ToolError):
                self.ws.call(name, args)
        self.assertLessEqual(len(self.ws.call("read_bytes", {"address": "8054", "length": 10 ** 9}).splitlines()), 512 // 16)
        self.assertIn("functions match", self.ws.call("list_functions", "not a dict"))

    def test_browsing_functions_and_strings(self):
        own = self.ws.call("list_functions", {})
        self.assertIn("FUN_00008100", own)
        self.assertNotIn("runtime.mallocgc", own)
        self.assertIn("runtime.mallocgc", self.ws.call("list_functions", {"own_code_only": False}))
        f = self.ws.call("function", {"name_or_address": "0x8110"})        # an address inside the function
        self.assertIn("sys_connect();", f)
        self.assertIn("called by: main", f)
        self.assertIn("not available", self.ws.call("function", {"name_or_address": "main"}))
        self.assertIn("FUN_00008100", self.ws.call("callers", {"name_or_address": "FUN_00008100"}))
        self.assertIn("<- FUN_00008100", self.ws.call("search_strings", {"query": "busy"}))
        self.assertIn("No encrypted string table", self.ws.call("string_table", {}))
        self.assertIn("Highest-scoring functions", self.ws.overview())

    def test_overview_points_at_the_string_table(self):
        table = {"total": 60, "init": "0001a000", "init_name": "FUN_0001a000", "decrypted": True,
                 "key": "single-byte XOR 0x22 (classic Mirai)", "domains": ["c2.example.test"], "entries": []}
        ws = ghidratools.Workspace({"mirai_table": table}, None, b"")
        self.assertIn("call string_table", ws.overview())
        self.assertIn("c2.example.test", ws.overview())
        ws = ghidratools.Workspace({"string_table_search": {"supported": True}}, None, b"")
        self.assertIn("plain strings", ws.overview())
        self.assertIn("string_table early", analyst.INVESTIGATOR_SYSTEM_PROMPT)
        self.assertIn("self-label", analyst.INVESTIGATOR_SYSTEM_PROMPT)

    def test_character_constants_are_pointed_out(self):
        idx = ghidralook.clean_index({"functions": [{"name": "main.main", "address": "4ed5c0"}],
                                      "decompiled": {"4ed5c0": "s = concat(ip, 0x3a, port); x = 0x3a; n = 0x1f90;"}})
        out = ghidratools.Workspace({}, idx, b"").call("function", {"name_or_address": "main.main"})
        self.assertIn("0x3a=':'", out)
        self.assertNotIn("0x1f90", out.split("note:")[1])
        self.assertEqual(out.count("0x3a=':'"), 1)
        self.assertIn("0x3a is ':'", analyst.INVESTIGATOR_SYSTEM_PROMPT)

    def test_output_is_capped(self):
        idx = ghidralook.clean_index({"functions": [{"name": "FUN_%05x" % i, "address": "%x" % i, "why": ["x" * 150]}
                                                    for i in range(80)]})
        ws = ghidratools.Workspace({}, idx, b"")
        self.assertLessEqual(len(ws.call("list_functions", {"limit": 60})), ghidratools.MAX_OUT + 40)

    def test_old_reports_without_an_index_still_work(self):
        rep = {"functions": [{"name": "FUN_1", "address": "1000", "score": 3, "why": []}],
               "decompiled": [{"address": "1000", "c": "int FUN_1(void);"}]}
        ws = ghidratools.Workspace(rep, None, b"")
        self.assertIn("int FUN_1", ws.call("function", {"name_or_address": "FUN_1"}))


class Storage(unittest.TestCase):
    def test_index_and_unpacked_bytes_are_kept(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            t = pathlib.Path(d)
            (t / "samples").mkdir()
            nm = NS(data_dir=t / "data", args=NS(demo=False), settings={})
            g = ghidralook.Ghidra(nm, t / "samples")
            sha = "a" * 64
            big = dict(INDEX, functions=INDEX["functions"] * 3000, decompiled={str(i): "c" * 9000 for i in range(100)})
            (g.job / "index.json").write_text(json.dumps(big))
            (g.job / "analyzed.bin").write_bytes(b"\x7fELF unpacked")
            g._keep_for_investigation(sha)
            idx = g.index(sha)
            self.assertEqual(len(idx["functions"]), 5000)
            self.assertEqual(len(idx["decompiled"]), 60)
            self.assertTrue(all(len(c) <= 8000 for c in idx["decompiled"].values()))
            self.assertEqual(g.analyzed_bytes(sha), b"\x7fELF unpacked")
            (t / "samples" / ("b" * 64)).write_bytes(b"original")
            self.assertEqual(g.analyzed_bytes("b" * 64), b"original")
            self.assertIsNone(g.index("../etc"))
            self.assertEqual(g.analyzed_bytes("../etc/passwd"), b"")
            (g.job / "index.json").unlink()
            (g.job / "analyzed.bin").unlink()
            g._keep_for_investigation(sha)                                 # a rerun without them clears the old ones
            self.assertIsNone(g.index(sha))


class Loop(unittest.TestCase):
    SHA = "c" * 64

    def setUp(self):
        analyst._jobs.clear()
        data = elf32(XORED + b"\0" * 32)
        idx = ghidralook.clean_index(INDEX)
        self.nm = NS(settings={"ai": {"enabled": True, "provider": "ollama", "model": "m"}},
                     ghidra=NS(result=lambda sha: {"status": "done", "report": {"function_count": 3}},
                               index=lambda sha: idx, analyzed_bytes=lambda sha: data),
                     honeyan=NS(sample_evidence=lambda sha, scan_yara=False: {"sample": {"sha256": sha}, "sessions": ["secret"]}))
        self.calls, self.kw = [], []

    def run_with(self, replies, **kw):
        it = iter(replies)

        def chat(cfg, system, messages, timeout=120, max_tokens=1024, **kw):
            self.calls.append((system, json.loads(json.dumps(messages)), max_tokens))
            self.kw.append(kw)
            return next(it)
        with mock.patch.object(analyst, "call_chat", chat), mock.patch.object(analyst, "list_models", lambda c: []):
            r = analyst.start_investigation(self.nm, self.SHA, kw.get("question", ""))
            self.assertFalse(r.get("error"))
            end = time.time() + 5
            while analyst.investigation(self.SHA)["state"] == "running" and time.time() < end:
                time.sleep(0.01)
        return analyst.investigation(self.SHA)

    def test_steps_are_recorded_and_the_report_returned(self):
        j = self.run_with([
            '{"thought": "look at the flagged function", "tool": "function", "args": {"name_or_address": "FUN_00008100"}}',
            'Sure! ```json\n{"thought": "decode the bytes", "tool": "decrypt", "args": {"address": "8054", "length": 16, "method": "xor", "key": "22"}}\n```',
            '{"tool": "rm -rf", "args": {}}',
            '{"final": {"claims": [{"text": "It decrypts the host cnc.example.test from its data.", "kind": "indicator", '
            '"confidence": "confirmed", "evidence": ["FUN_00008100", "0x00008060"]}], '
            '"not_enough_evidence": ["The port is unknown."], "defensive_actions": ["Block cnc.example.test."]}}',
            '{"results": [{"n": 1, "verdict": "supported", "reason": "shown"}]}'])
        self.assertEqual(j["state"], "done")
        self.assertIn("**Confirmed** (indicator): It decrypts the host cnc.example.test", j["answer"])
        self.assertIn("The port is unknown.", j["answer"])
        self.assertEqual(j["checked"]["model_check"], "done")
        self.assertEqual(self.kw[0]["temperature"], 0.0)                 # analysis runs near-deterministic
        self.assertIn("evidence check", self.calls[-1][0])              # the last call is the verifier pass
        self.calls.pop()
        self.assertEqual([s["tool"] for s in j["steps"]], ["function", "decrypt", "rm -rf"])
        self.assertIn("cnc.example.test", j["steps"][1]["result"])
        self.assertFalse(j["steps"][2]["ok"])
        system, messages, _ = self.calls[-1]
        self.assertIn("read-only", system)
        self.assertNotIn("secret", messages[0]["content"])              # honeypot sessions are not sent here
        roles = [m["role"] for m in messages]
        self.assertTrue(all(a != b for a, b in zip(roles, roles[1:])))    # turns alternate for every provider

    def test_the_step_cap_forces_a_final_answer(self):
        tool = '{"thought": "more", "tool": "list_functions", "args": {}}'
        j = self.run_with([tool] * analyst.INVESTIGATE_MAX_STEPS + ["Final: a downloader.", "Still a downloader."])
        self.assertEqual(len(j["steps"]), analyst.INVESTIGATE_MAX_STEPS)
        self.assertTrue(j["answer"].startswith("**Unchecked:**"))      # prose twice: shown, but marked unchecked
        self.assertIn("Still a downloader.", j["answer"])
        self.assertIn("citing the function and string addresses", self.calls[-1][1][-1]["content"])
        _, messages, max_tokens = self.calls[-1]
        self.assertEqual(max_tokens, 4096)
        self.assertIn("Stop using tools now", messages[-1]["content"])
        self.assertEqual(messages[-1]["role"], "user")

    def test_prose_after_a_reminder_is_taken_as_the_answer(self):
        j = self.run_with(["I think", "It is a Mirai variant, low confidence.", "Mirai."])
        self.assertEqual(j["state"], "done")
        j = self.run_with(['{"tool": "list_functions"}', "no json", "Plain answer.", "Plain answer."])
        self.assertIn("Plain answer.", j["answer"])
        self.assertIn("Unchecked", j["answer"])

    def test_a_finished_investigation_survives_a_restart(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            self.nm.ghidra.reports = pathlib.Path(d)
            self.run_with(['{"final": "Done."}', '{"final": {"claims": [], "not_enough_evidence": ["Everything."], '
                                                  '"defensive_actions": []}}'])
            analyst._jobs.clear()                                      # as after a restart
            j = analyst.investigation(self.SHA, self.nm)
            self.assertEqual(j["state"], "done")
            self.assertTrue(j["answer"].startswith("Not enough evidence"))
            self.assertNotIn("stop", j)
            self.assertEqual(analyst.investigation("../x", self.nm)["state"], "none")

    def test_refusals(self):
        self.nm.ghidra.result = lambda sha: {"status": "none"}
        with mock.patch.object(analyst, "list_models", lambda c: []):
            self.assertIn("Ghidra", analyst.start_investigation(self.nm, self.SHA)["error"])
            self.assertIn("SHA-256", analyst.start_investigation(self.nm, "x")["error"])
            self.nm.settings["ai"] = {"enabled": True, "provider": "anthropic", "base_url": "https://api.anthropic.com"}
            self.assertTrue(analyst.start_investigation(self.nm, self.SHA)["consent_required"])
            self.nm.settings["ai"] = {"enabled": False}
            self.assertIn("turned off", analyst.start_investigation(self.nm, self.SHA)["error"])
        self.assertEqual(analyst.investigation("d" * 64)["state"], "none")

    def test_errors_from_the_provider_end_the_run(self):
        def boom(*a, **k):
            raise analyst.urllib.error.URLError("refused")
        with mock.patch.object(analyst, "call_chat", boom), mock.patch.object(analyst, "list_models", lambda c: []):
            analyst.start_investigation(self.nm, self.SHA)
            end = time.time() + 5
            while analyst.investigation(self.SHA)["state"] == "running" and time.time() < end:
                time.sleep(0.01)
        j = analyst.investigation(self.SHA)
        self.assertEqual(j["state"], "failed")
        self.assertIn("Couldn't reach", j["error"])


class Wiring(unittest.TestCase):
    def test_runner_and_script_write_the_index(self):
        run = (ROOT / "ghidra-run.sh").read_text()
        self.assertIn('"$W/index.json"', run)
        self.assertIn('"$J/analyzed.bin"', run)
        self.assertIn("writeIndex", (ROOT / "tools" / "ghidra" / "LanPulseReport.java").read_text())
        app = (ROOT / "app.py").read_text()
        self.assertIn('"/api/honeypot/sample/ai/investigate"', app)
        self.assertIn("potInvestigateShow", (ROOT / "static" / "malwareview.js").read_text())


if __name__ == "__main__":
    unittest.main()

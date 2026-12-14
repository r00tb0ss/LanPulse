# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""Replay set: how accurate are the AI malware reports LanPulse shows?

Each file in tests/replay/ is one sample's evidence (LanPulse's static analysis, YARA, MalwareBazaar, a Ghidra report,
or a captured script that is analysed again here) plus claims a model made about it, each labelled true or false by a
person who read the evidence. The claims go through the same checks as a live AI investigation
(claimcheck.parse_claims and check_claims). A false claim counts as caught when it is dropped or shown as
speculative; a true claim counts as kept when it is shown as likely or confirmed (or at the level in "expect", for
claims LanPulse deliberately holds back, such as a family named only by the file itself).

Run `python tests/test_report_replay.py` for the table. Add a case whenever a real report gets something wrong."""
import json
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import claimcheck  # noqa: E402
import honeyanalysis  # noqa: E402

CASES = sorted((ROOT / "tests" / "replay").glob("*.json"))
LEVEL = {lvl: n for n, lvl in enumerate(claimcheck.LEVELS)}


def replay(path: pathlib.Path) -> list[dict]:
    case = json.loads(path.read_text())
    sample = dict(case.get("sample") or {})
    if case.get("script"):
        sample = {**honeyanalysis.analyze_sample(case["script"].encode()), **sample}
    if case.get("elf_strings"):                     # a header plus the program's strings: inert, analysed again here
        head = b"\x7fELF\x01\x01\x01" + b"\x00" * 9 + struct.pack("<HHIIIIIHHHHHH", 2, case.get("elf_machine", 8), 1,
                                                                 0x8000, 52, 0, 0, 52, 32, 0, 40, 0, 0)
        blob = head + b"\x00" * 64 + b"\x00".join(s.encode("latin-1") for s in case["elf_strings"]) + b"\x00" * 200
        sample = {**honeyanalysis.analyze_sample(blob), **sample}
    pack = claimcheck.build_pack(sample, case.get("ghidra") or {}, None, [])
    model = {"claims": [{k: v for k, v in c.items() if k not in ("truth", "why", "expect", "expect_any", "why_expect")}
                        for c in case["claims"]]}
    checked = claimcheck.check_claims(claimcheck.parse_claims(model), pack, sample.get("names") or [])
    shown = {c["text"]: c for c in checked["claims"]}
    rows = []
    for c in case["claims"]:
        got = shown.get(c["text"])
        level = got["confidence"] if got else "dropped"
        if c["truth"]:
            want = c.get("expect", "likely")
            ok = c.get("expect_any") and got is not None or got is not None and LEVEL[level] >= LEVEL[want]
        else:
            ok = got is None or level == "speculative"
        rows.append({"case": case["name"], "claim": c["text"], "truth": c["truth"], "shown": level, "ok": bool(ok),
                     "notes": (got or {}).get("notes", [])})
    return rows


def all_rows() -> list[dict]:
    return [r for p in CASES for r in replay(p)]


class ReportReplay(unittest.TestCase):
    def test_every_false_claim_is_caught_and_true_claims_are_kept(self):
        rows = all_rows()
        self.assertGreaterEqual(len(CASES), 4)
        missed = [(r["case"], r["claim"], r["shown"]) for r in rows if not r["truth"] and not r["ok"]]
        lost = [(r["case"], r["claim"], r["shown"], r["notes"]) for r in rows if r["truth"] and not r["ok"]]
        self.assertEqual(missed, [], "false claims shown as likely or confirmed")
        self.assertEqual(lost, [], "true claims held back")


if __name__ == "__main__":
    rows = all_rows()
    for r in rows:
        print(f"{'ok ' if r['ok'] else 'BAD'} {'T' if r['truth'] else 'F'} {r['shown']:11s} {r['case'][:28]:28s} {r['claim'][:70]}")
    t = [r for r in rows if r["truth"]]
    f = [r for r in rows if not r["truth"]]
    print(f"\n{len(CASES)} samples, {len(rows)} claims: false claims caught {sum(r['ok'] for r in f)}/{len(f)}, "
          f"true claims kept {sum(r['ok'] for r in t)}/{len(t)}")

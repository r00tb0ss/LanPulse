# SPDX-License-Identifier: GPL-2.0-or-later
"""Demo-mode sample data goes through the same checks and decryptors as a real capture."""
import json
import pathlib
import sys
import tempfile
import types
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

import demo_samples  # noqa: E402
import ghidralook  # noqa: E402


class DemoSamples(unittest.TestCase):
    def test_report_passes_the_real_checks_and_its_table_decrypts(self):
        report = ghidralook.clean_report(demo_samples.ghidra_report("0" * 64))
        table = ghidralook.decrypt_table(report["string_table"])
        self.assertTrue(table["decrypted"])
        self.assertEqual(table["domains"], ["cnc.example.net", "report.example.net"])
        self.assertEqual(table["entries"][1]["as_port"], 23)
        self.assertEqual(len(report["decompiled"]), 3)

    def test_index_passes_the_real_checks(self):
        report = ghidralook.clean_report(demo_samples.ghidra_report("0" * 64))
        index = ghidralook.clean_index(demo_samples.ghidra_index(report))
        connect = next(f for f in index["functions"] if f["name"] == "FUN_00008218")
        self.assertIn("sys_connect", connect["calls"])
        self.assertIn("00008218", index["decompiled"])

    def test_only_reserved_names_and_addresses(self):
        blob = json.dumps(demo_samples.ghidra_report("0" * 64)) + demo_samples.DROPPER.decode() + demo_samples._ANSWER
        for host in ("example.net", "203.0.113.50"):
            self.assertIn(host, blob + demo_samples._INNER.decode())
        self.assertNotRegex(blob, r"\b(?!example\.net)[a-z0-9-]+\.(com|org|ru|cn|xyz|top)\b")

    def test_seed_writes_report_index_and_investigation(self):
        with tempfile.TemporaryDirectory() as d:
            nm = types.SimpleNamespace(data_dir=d, args=types.SimpleNamespace(demo=True), settings={}, honeyan=None)
            nm.ghidra = ghidralook.Ghidra(nm, pathlib.Path(d) / "samples")
            nm.honeyan = types.SimpleNamespace(add_sample=lambda *a, **k: (True, "x"))
            sha = "a" * 64
            demo_samples.seed(nm, sha)
            res = nm.ghidra.result(sha)
            self.assertEqual(res["status"], "done")
            self.assertTrue(res["report"]["mirai_table"]["decrypted"])
            self.assertTrue(nm.ghidra.index(sha))
            import analyst
            inv = analyst.investigation(sha, nm)
            self.assertEqual(inv["state"], "done")
            self.assertEqual([s["tool"] for s in inv["steps"]][0], "string_table")
            self.assertIn("cnc.example.net", inv["steps"][0]["result"])
            demo_samples.seed(nm, sha)            # a second call leaves the stored result alone
            self.assertEqual(nm.ghidra.result(sha)["analyzed_at"], res["analyzed_at"])


if __name__ == "__main__":
    unittest.main()

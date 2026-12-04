# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""AI investigations against a stand-in Ollama: progress while the model works, Stop that stops, clear timeouts."""
import json
import pathlib
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace as NS

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import analyst
import ghidralook
from test_investigate import INDEX, XORED, elf32

TOOL = '{"thought": "look", "tool": "list_functions", "args": {}}'
FINAL = '{"final": {"claims": [], "not_enough_evidence": ["stand-in model"], "defensive_actions": []}}'


class FakeOllama:
    """Waits `delay` seconds (a big model loading and reading the prompt), then streams thinking and the reply."""

    def __init__(self, replies, delay=0.0, thinking=3):
        self.replies, self.delay, self.thinking = list(replies), delay, thinking
        self.requests, self.went_away = [], threading.Event()
        fake = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                fake.requests.append(body)
                end = time.time() + fake.delay
                try:
                    while time.time() < end:          # like Ollama: notice a client that left and stop working
                        time.sleep(0.05)
                        self.connection.settimeout(0.001)
                        try:
                            if self.connection.recv(1) == b"":
                                fake.went_away.set()
                                return
                        except (BlockingIOError, TimeoutError, OSError):
                            pass
                        finally:
                            self.connection.settimeout(None)
                    reply = fake.replies.pop(0) if fake.replies else FINAL
                    self.send_response(200)
                    self.send_header("Content-Type", "application/x-ndjson")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()

                    def chunk(obj):
                        d = (json.dumps(obj) + "\n").encode()
                        self.wfile.write(b"%x\r\n%s\r\n" % (len(d), d))
                        self.wfile.flush()
                    for _ in range(fake.thinking):
                        chunk({"message": {"role": "assistant", "content": "", "thinking": "hmm"}, "done": False})
                    for i in range(0, len(reply), 16):
                        chunk({"message": {"role": "assistant", "content": reply[i:i + 16]}, "done": False})
                    chunk({"message": {"role": "assistant", "content": ""}, "done": True, "prompt_eval_count": 100})
                    self.wfile.write(b"0\r\n\r\n")
                except (BrokenPipeError, ConnectionResetError):
                    fake.went_away.set()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class LiveCalls(unittest.TestCase):
    SHA = "e" * 64

    def setUp(self):
        analyst._jobs.clear()
        analyst._calls.clear()
        idx = ghidralook.clean_index(INDEX)
        self.nm = NS(settings={"ai": {"enabled": True, "provider": "ollama", "model": "big:35b"}},
                     ghidra=NS(result=lambda sha: {"status": "done", "report": {"function_count": 3}},
                               index=lambda sha: idx, analyzed_bytes=lambda sha: elf32(XORED + b"\0" * 32)),
                     honeyan=NS(sample_evidence=lambda sha, scan_yara=False: {"sample": {"sha256": sha}}))

    def serve(self, *a, **k):
        fake = FakeOllama(*a, **k)
        self.addCleanup(fake.close)
        self.nm.settings["ai"]["base_url"] = fake.url
        return fake

    def wait(self, until, limit=10.0):
        end = time.time() + limit
        while time.time() < end:
            j = analyst.investigation(self.SHA)
            if until(j):
                return j
            time.sleep(0.02)
        self.fail(f"timed out; last state {analyst.investigation(self.SHA)}")

    def test_streamed_reply_and_its_progress(self):
        fake = self.serve([TOOL, FINAL])
        seen = []
        out = analyst.call_chat({"provider": "ollama", "base_url": fake.url, "model": "m"}, "sys",
                                [{"role": "user", "content": "hi"}], handle=analyst.CallHandle(),
                                progress=lambda kind, n: seen.append((kind, n)))
        self.assertEqual(out, TOOL)
        self.assertTrue(fake.requests[0]["stream"])
        self.assertEqual(seen[:3], [("thinking", 1), ("thinking", 2), ("thinking", 3)])
        self.assertEqual(seen[-1][0], "writing")

    def test_the_wait_for_the_model_is_shown(self):
        self.serve([TOOL, FINAL], delay=0.6)
        analyst.start_investigation(self.nm, self.SHA)
        j = self.wait(lambda j: j.get("phase") == "waiting")
        self.assertEqual(len(j["steps"]), 0)
        self.assertGreater(j["prompt_tokens"], 1000)                   # the evidence size is shown while it waits
        self.assertEqual(j["context"], analyst.NUM_CTX)
        self.assertIn("elapsed_s", j)
        self.assertIn("phase_s", j)
        j = self.wait(lambda j: j["state"] != "running")
        self.assertEqual(j["state"], "done")
        self.assertEqual(len(j["steps"]), 1)
        self.assertNotIn("elapsed_s", analyst.investigation(self.SHA))

    def test_stop_before_the_first_step_ends_the_wait_at_once(self):
        fake = self.serve([TOOL], delay=30)
        analyst.start_investigation(self.nm, self.SHA)
        self.wait(lambda j: j.get("phase") == "waiting" and len(fake.requests) == 1)
        t0 = time.time()
        analyst.stop_investigation(self.SHA)
        j = self.wait(lambda j: j["state"] != "running", limit=5)
        self.assertLess(time.time() - t0, 3)
        self.assertEqual(j["state"], "stopped")
        self.assertIn("Stopped before the AI wrote a report", j["answer"])
        self.assertTrue(fake.went_away.wait(3))                         # the AI server is told, so it stops working too
        self.assertEqual(len(fake.requests), 1)                         # and no summary call with nothing to summarise

    def test_stop_after_steps_asks_once_for_a_summary_and_stop_again_ends_it(self):
        fake = self.serve([TOOL, TOOL], delay=0.3)
        analyst.start_investigation(self.nm, self.SHA)
        self.wait(lambda j: len(j["steps"]) == 1 and j.get("phase") == "waiting")
        fake.delay = 30
        analyst.stop_investigation(self.SHA)
        j = self.wait(lambda j: j.get("summarising") and len(fake.requests) == 3)
        self.assertEqual(j["state"], "running")
        self.assertIn("Stop using tools now", fake.requests[2]["messages"][-1]["content"])
        analyst.stop_investigation(self.SHA)
        j = self.wait(lambda j: j["state"] != "running", limit=5)
        self.assertEqual(j["state"], "stopped")
        self.assertIn("steps it took are listed", j["answer"])

    def test_a_model_that_never_answers_fails_with_a_clear_reason(self):
        self.serve([TOOL], delay=30)
        old = analyst.INVESTIGATE_FIRST_REPLY_SECONDS
        analyst.INVESTIGATE_FIRST_REPLY_SECONDS = 0.5
        self.addCleanup(setattr, analyst, "INVESTIGATE_FIRST_REPLY_SECONDS", old)
        analyst.start_investigation(self.nm, self.SHA)
        j = self.wait(lambda j: j["state"] != "running", limit=5)
        self.assertEqual(j["state"], "failed")
        self.assertIn("sent nothing", j["error"])
        self.assertIn("big:35b", j["error"])
        self.assertIn("ollama ps", j["error"])
        self.assertIn("tokens of evidence", j["error"])

    def test_unreachable_server_still_reads_as_before(self):
        self.nm.settings["ai"]["base_url"] = "http://127.0.0.1:9"
        analyst.start_investigation(self.nm, self.SHA)
        j = self.wait(lambda j: j["state"] != "running")
        self.assertIn("Couldn't reach the AI server", j["error"])


if __name__ == "__main__":
    unittest.main()

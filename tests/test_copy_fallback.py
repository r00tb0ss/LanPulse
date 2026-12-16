# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""Copy buttons must work over plain http://<lan-ip>, where navigator.clipboard does not exist.

Every copy goes through copyToClipboard() in static/app.js, which falls back to execCommand("copy").
"""
import glob
import os
import unittest

STATIC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static")


class CopyFallbackTest(unittest.TestCase):
    def test_only_the_shared_helper_touches_navigator_clipboard(self):
        offenders = []
        for path in glob.glob(os.path.join(STATIC, "*.js")):
            if os.path.basename(path) == "app.js":
                continue
            with open(path, encoding="utf-8") as f:
                if "navigator.clipboard" in f.read():
                    offenders.append(os.path.basename(path))
        self.assertEqual(offenders, [], "use copyToClipboard() so copying works without HTTPS")

    def test_helper_has_http_fallback(self):
        with open(os.path.join(STATIC, "app.js"), encoding="utf-8") as f:
            src = f.read()
        self.assertIn("function copyToClipboard(", src)
        self.assertIn('document.execCommand("copy")', src)
        self.assertIn("window.isSecureContext", src)


if __name__ == "__main__":
    unittest.main()

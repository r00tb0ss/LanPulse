# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""Grouped rows in the Threats live feed ("+" rows) must stay full height and open the IP panel.

A <details> row has overflow:hidden, so inside the height-limited feed grid its auto row shrank to nothing: only a
sliver of the IP and time showed and the + did nothing visible. tests/browser_check.py checks this in a real browser."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "static"
CSS = (ROOT / "app.css").read_text()
T = (ROOT / "threats.js").read_text()


class FeedGroups(unittest.TestCase):
    def test_feed_rows_keep_content_height(self):
        self.assertRegex(CSS, r"\.feed\{[^}]*grid-auto-rows:max-content")

    def test_group_row_carries_ip_and_opens_panel(self):
        self.assertIn('<details class="fi-group', T)
        self.assertRegex(T, r'<details class="fi-group[^`]*data-ip="\$\{esc\(e\.src\)\}"')
        self.assertIn('e.target.closest(".fi-group > summary")', T)


if __name__ == "__main__":
    unittest.main()

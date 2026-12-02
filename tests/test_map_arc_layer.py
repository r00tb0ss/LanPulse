# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 The LanPulse authors
"""The Threats map draws its arcs on its own canvas, cleared every frame, in screen space.

ECharts' "lines" series with a trail never clears its canvas; it fades the previous frame instead. Any change of map
position (zoom or region buttons, a resize) then left copies of an arc behind, below the land or ending mid-ocean.
These checks keep that design from coming back. tests/browser_check.py checks the drawn pixels in a real browser."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "static"
T = (ROOT / "threats.js").read_text()
F = (ROOT / "traffic.js").read_text()
A = (ROOT / "maparcs.js").read_text()
HTML = (ROOT / "index.html").read_text()


class MapArcLayer(unittest.TestCase):
    def test_no_echarts_lines_series_or_trails(self):
        for js in (T, F):
            self.assertNotIn('type: "lines"', js)
            self.assertNotIn("trailLength", js)

    def test_arc_layer_clears_every_frame_and_projects_both_ends(self):
        self.assertIn("ctx.clearRect(0, 0, w, h)", A)
        self.assertEqual(A.count("tChart.convertToPixel({geoIndex: 0}, arc.coords["), 2)

    def test_arcs_bulge_up_the_screen_only(self):
        # the control point sits off the route on the side toward the top of the screen, never toward the bottom
        self.assertIn("if (ny > 0) { nx = -nx; ny = -ny; }", A)
        self.assertIn("return [mid[0] + 2 * nx * lift, mid[1] + 2 * ny * lift];", A)

    def test_arc_layer_is_loaded_after_threats_and_before_traffic(self):
        self.assertLess(HTML.index("/static/threats.js"), HTML.index("/static/maparcs.js"))
        self.assertLess(HTML.index("/static/maparcs.js"), HTML.index("/static/traffic.js"))


if __name__ == "__main__":
    unittest.main()

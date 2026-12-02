// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The LanPulse authors
"use strict";
/* LanPulse map arcs: the attack (red) and device-traffic (blue) routes on the Threats world map.

   Why this is not an ECharts "lines" series any more: its travelling-dot trail works by never clearing its canvas, only
   fading the previous frame. Whenever the map moved (zoom buttons, region buttons, a country fly-to, a resize) the old
   frames stayed behind as copies of the arc in the wrong place, for example below the land at the bottom of the map,
   or an arc that seemed to stop in the middle of the ocean. No change to the arc's shape could fix that.

   This layer works the way dedicated threat maps do: on every frame, clear the canvas, turn both ends of each route into
   screen pixels with the map's current projection, and draw a curve between those two pixels. Nothing from an earlier
   frame survives, so an arc can only ever be drawn where its two ends are now. */

const ARC_STYLE = {
  attack: {period: 1600, trail: 0.4, head: "arrow", ttl: 7000},
  flow: {period: 2200, trail: 0.3, head: "dot", ttl: 6000},
};
const ARC_FADE_MS = 700;      // an expiring arc fades out over this long instead of vanishing
const ARC_STEPS = 40;         // straight pieces per curve: smooth at any zoom, cheap for ~70 arcs

// The curve's control point, in screen pixels. Each arc bulges sideways from its route toward the top of the screen
// (north, like a flight path) and never toward the bottom, so no curve can dip below the lower of its two ends, let
// alone below the map. Long routes bulge a little less, and the top of the arc is kept on the map.
function arcControl(a, b) {
  const dx = b[0] - a[0], dy = b[1] - a[1], len = Math.hypot(dx, dy);
  const mid = [(a[0] + b[0]) / 2, (a[1] + b[1]) / 2];
  if (len < 1) return mid;
  let nx = -dy / len, ny = dx / len;                       // at right angles to the route...
  if (ny > 0) { nx = -nx; ny = -ny; }                      // ...on the side toward the top of the screen
  let lift = len * Math.max(0.14, 0.24 - len / 6000);      // how far the middle of the arc rises
  if (ny < 0 && mid[1] + ny * lift < 6) lift = Math.max(0, (mid[1] - 6) / -ny);   // keep the top of the arc on the map
  return [mid[0] + 2 * nx * lift, mid[1] + 2 * ny * lift];  // a quadratic's middle sits halfway to its control point
}
const arcPoint = (a, c, b, t) => {
  const u = 1 - t;
  return [u * u * a[0] + 2 * u * t * c[0] + t * t * b[0], u * u * a[1] + 2 * u * t * c[1] + t * t * b[1]];
};

let arcCanvas = null, arcRaf = 0;

// The canvas lives inside ECharts' own stack of canvases, above the countries and below the dots and country names.
// ECharts adds its canvases lazily and can rebuild the whole chart, so check the spot every frame.
function arcCanvasFor(chart) {
  const zr = chart.getZr(), root = zr.painter.getViewportRoot && zr.painter.getViewportRoot();
  if (!root) return null;
  if (!arcCanvas || arcCanvas.parentNode !== root) {
    arcCanvas = document.createElement("canvas");
    arcCanvas.className = "map-arcs";
    arcCanvas.setAttribute("aria-hidden", "true");
    arcCanvas.style.cssText = "position:absolute;left:0;top:0;pointer-events:none";
    root.appendChild(arcCanvas);
  }
  const above = [...root.children].find((el) => el.tagName === "CANVAS" && el !== arcCanvas && Number(el.getAttribute("data-zr-dom-id")
    ?.replace(/^zr_/, "")) > 2);
  if (above && arcCanvas.nextSibling !== above) root.insertBefore(arcCanvas, above);
  const w = chart.getWidth(), h = chart.getHeight(), dpr = window.devicePixelRatio || 1;
  if (arcCanvas.width !== Math.round(w * dpr) || arcCanvas.height !== Math.round(h * dpr)) {
    arcCanvas.width = Math.round(w * dpr);
    arcCanvas.height = Math.round(h * dpr);
    arcCanvas.style.width = w + "px";
    arcCanvas.style.height = h + "px";
  }
  return {ctx: arcCanvas.getContext("2d"), w, h, dpr};
}

function drawOneArc(ctx, arc, style, now) {
  const a = tChart.convertToPixel({geoIndex: 0}, arc.coords[0]);
  const b = tChart.convertToPixel({geoIndex: 0}, arc.coords[1]);
  if (!a || !b || ![...a, ...b].every(Number.isFinite)) return;
  const c = arcControl(a, b), ls = arc.lineStyle || {}, color = ls.color || ATTACK_COLOR;
  const age = Math.max(0, now - (arc.born || arc.at || now));
  const fade = Math.max(0, Math.min(1, (style.ttl - (now - (arc.at || now))) / ARC_FADE_MS));
  const alpha = (ls.opacity ?? 0.8) * fade, width = ls.width || 1.5;
  if (alpha <= 0) return;
  // The line draws itself from source to target on the first trip, then stays.
  const drawn = Math.min(1, age / style.period);
  ctx.lineCap = "round";
  ctx.strokeStyle = color;
  ctx.globalAlpha = alpha * 0.55;
  ctx.lineWidth = width;
  ctx.beginPath();
  for (let i = 0; i <= ARC_STEPS * drawn; i++) {
    const p = arcPoint(a, c, b, i / ARC_STEPS);
    i ? ctx.lineTo(p[0], p[1]) : ctx.moveTo(p[0], p[1]);
  }
  ctx.stroke();
  // A bright comet travels the route: a tail that thickens and brightens toward its head.
  const t = (age % style.period) / style.period, t0 = Math.max(0, t - style.trail), n = 24;
  for (let i = 0; i < n; i++) {
    const s0 = t0 + (t - t0) * i / n, s1 = t0 + (t - t0) * (i + 1) / n, k = (i + 1) / n;
    const p0 = arcPoint(a, c, b, s0), p1 = arcPoint(a, c, b, s1);
    ctx.globalAlpha = alpha * k;
    ctx.lineWidth = width * (0.6 + 1.2 * k);
    ctx.beginPath(); ctx.moveTo(p0[0], p0[1]); ctx.lineTo(p1[0], p1[1]); ctx.stroke();
  }
  const head = arcPoint(a, c, b, t), next = arcPoint(a, c, b, Math.min(1, t + 0.01));
  ctx.globalAlpha = alpha;
  ctx.fillStyle = color;
  if (style.head === "arrow") {
    const ang = Math.atan2(next[1] - head[1], next[0] - head[0]), s = 3 + width;
    ctx.beginPath();
    ctx.moveTo(head[0] + Math.cos(ang) * s, head[1] + Math.sin(ang) * s);
    ctx.lineTo(head[0] + Math.cos(ang + 2.5) * s, head[1] + Math.sin(ang + 2.5) * s);
    ctx.lineTo(head[0] + Math.cos(ang - 2.5) * s, head[1] + Math.sin(ang - 2.5) * s);
    ctx.fill();
  } else {
    ctx.beginPath(); ctx.arc(head[0], head[1], 1.2 + width, 0, 2 * Math.PI); ctx.fill();
  }
}

function arcFrame() {
  arcRaf = 0;
  if (!tChart) return;
  let layer;
  try { layer = arcCanvasFor(tChart); } catch (_) { return; }
  if (!layer) return;
  const {ctx, w, h, dpr} = layer, now = Date.now();   // the same clock as each arc's `at` and `born`
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.globalAlpha = 1;
  ctx.clearRect(0, 0, w, h);
  // While the map is being dragged or zoomed by hand, every overlay is hidden and comes back at the new position.
  const showing = view === "threats" && !roamActive && !document.hidden;
  const lists = [[typeof arcs !== "undefined" ? arcs : [], ARC_STYLE.attack],
    [typeof flowArcs !== "undefined" ? flowArcs : [], ARC_STYLE.flow]];
  if (showing) {
    for (const [list, style] of lists) for (const arc of list) {
      try { drawOneArc(ctx, arc, style, now); } catch (_) {}
    }
  }
  ctx.globalAlpha = 1;
  // Keep running while any route is live, even when hidden, so the arcs are there the moment the map shows again.
  // With no live routes the loop stops; the next new arc starts it.
  if (lists.some(([list]) => list.length)) arcRaf = requestAnimationFrame(arcFrame);
}

// Ask for a redraw. Cheap to call often: frames are already running while any arc is on the map.
function kickArcs() {
  if (!arcRaf) arcRaf = requestAnimationFrame(arcFrame);
}
document.addEventListener("visibilitychange", kickArcs);

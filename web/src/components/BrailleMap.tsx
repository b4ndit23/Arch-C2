"use client";

// BrailleMap — a world map painted as Unicode braille dots on a canvas.
//
// Land comes from the generated 1° landmask in @/data/landmask (360 × 142
// cells, 2×4 braille dots per character cell). Peers are plotted with an
// equirectangular projection, linked to the EXIT marker by glowing quadratic
// arcs with travelling pulses, and expose an HTML hover tooltip + click
// selection.
//
//   x = (lon - lonLeft) / (lonRight - lonLeft) * W
//   y = (latTop - lat) / (latTop - latBottom) * H   (clamped to the grid)
//
// Canvas sizing is container-driven (ResizeObserver) and devicePixelRatio
// aware; the static braille layer is cached in an offscreen canvas and only
// arcs / pulses / markers / exit marker are repainted (~20 fps).

import { useEffect, useMemo, useRef, useState } from "react";
import type { MouseEvent as ReactMouseEvent } from "react";

import { LANDMASK } from "@/data/landmask";
import type { HomePoint, Peer } from "@/lib/types";

export interface BrailleMapProps {
  peers: Peer[];
  /** Geo where traffic exits (anchor of the arcs); null hides the marker and arcs. */
  exit?: HomePoint | null;
  className?: string;
  onSelectPeer?: (peer: Peer | null) => void;
  /** Canvas height in CSS px. Omit to derive it from the container width (220–460). */
  height?: number;
}

const MONO =
  '"Fira Code", "FiraCode Nerd Font", ui-monospace, SFMono-Regular, Menlo, monospace';
const TAU = Math.PI * 2;

const LAND_COLOR = "#2a3b45";
const EXIT_COLOR = "#f2f5f9";
const EXIT_GLOW = "#c9d1dc";
const KIND_COLORS: Record<Peer["kind"], string> = {
  in: "#22d3ee",
  out: "#ff2e88",
  listen: "#ffb000",
  local: "#7dffcf",
};
const FALLBACK_COLOR = "#22d3ee";

const ARC_CURVATURE = 0.18;
const HIT_RADIUS = 14;
const FRAME_MS = 50; // ~20 fps pulse animation

const COLS = LANDMASK.cols; // 360
const ROWS = LANDMASK.rows; // 142
const LAT_TOP = LANDMASK.latTop; // 84
const LAT_BOTTOM = LANDMASK.latBottom; // -58
const LON_LEFT = LANDMASK.lonLeft; // -180
const LON_RIGHT = LANDMASK.lonRight; // 180
const LAT_SPAN = LAT_TOP - LAT_BOTTOM;
const LON_SPAN = LON_RIGHT - LON_LEFT;

const BRAILLE_COLS = Math.ceil(COLS / 2); // 180 glyph columns
const BRAILLE_ROWS = Math.ceil(ROWS / 4); // 36 glyph rows

// ── Landmask decoding ────────────────────────────────────────────────────────

function decodeBase64(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

// Bit order matches scripts/build-landmask.mjs: bit index = row * cols + col,
// MSB-first inside each byte (0x80 >> (index & 7)).
const LAND_BYTES = decodeBase64(LANDMASK.bits);

/** 1 = land, 0 = ocean for landmask cell (row, col); out of range is ocean. */
function landAt(row: number, col: number): number {
  if (row < 0 || row >= ROWS || col < 0 || col >= COLS) return 0;
  const index = row * COLS + col;
  return (LAND_BYTES[index >> 3] >> (7 - (index & 7))) & 1;
}

// Braille dot bit → offset inside a 2×4 glyph cell (Unicode U+2800..U+28FF):
//   dot 1 (0x01) = (col 0, row 0)   dot 4 (0x08) = (col 1, row 0)
//   dot 2 (0x02) = (col 0, row 1)   dot 5 (0x10) = (col 1, row 1)
//   dot 3 (0x04) = (col 0, row 2)   dot 6 (0x20) = (col 1, row 2)
//   dot 7 (0x40) = (col 0, row 3)   dot 8 (0x80) = (col 1, row 3)
const DOT_BITS: ReadonlyArray<readonly [dc: number, dr: number, bit: number]> = [
  [0, 0, 0x01],
  [0, 1, 0x02],
  [0, 2, 0x04],
  [1, 0, 0x08],
  [1, 1, 0x10],
  [1, 2, 0x20],
  [0, 3, 0x40],
  [1, 3, 0x80],
];

function buildBrailleLines(): string[] {
  const lines: string[] = [];
  for (let br = 0; br < BRAILLE_ROWS; br++) {
    let line = "";
    const row0 = br * 4;
    for (let bc = 0; bc < BRAILLE_COLS; bc++) {
      const col0 = bc * 2;
      let mask = 0;
      for (let d = 0; d < DOT_BITS.length; d++) {
        const [dc, dr, bit] = DOT_BITS[d];
        if (landAt(row0 + dr, col0 + dc)) mask |= bit;
      }
      line += String.fromCharCode(0x2800 + mask);
    }
    lines.push(line);
  }
  return lines;
}

// 180 × 36 chars = 6,480 glyphs; built once at module load.
const BRAILLE_LINES = buildBrailleLines();

// ── Geometry ─────────────────────────────────────────────────────────────────

interface Point {
  x: number;
  y: number;
}

interface Arc {
  peer: Peer;
  /** Position in the arcs array (also the hot-index sentinel value). */
  index: number;
  color: string;
  p0: Point; // arc origin (EXIT)
  p1: Point; // bezier control point
  p2: Point; // peer
  duration: number; // ms per pulse loop
  phase: number; // 0..1 offset so peers don't pulse in lockstep
  radius: number; // marker radius (3–6 px, from peer.count)
}

function clamp(value: number, lo: number, hi: number): number {
  return value < lo ? lo : value > hi ? hi : value;
}

function project(lon: number, lat: number, w: number, h: number): Point {
  return {
    x: ((clamp(lon, LON_LEFT, LON_RIGHT) - LON_LEFT) / LON_SPAN) * w,
    y: ((LAT_TOP - clamp(lat, LAT_BOTTOM, LAT_TOP)) / LAT_SPAN) * h,
  };
}

function peerRadius(count: number): number {
  const c = Number.isFinite(count) ? Math.max(0, count) : 0;
  return clamp(3 + 0.65 * Math.sqrt(c), 3, 6);
}

function buildArcs(peers: Peer[], origin: HomePoint, w: number, h: number): Arc[] {
  const arcs: Arc[] = [];
  if (!(w > 0 && h > 0)) return arcs;
  const p0 = project(
    Number.isFinite(origin.lon) ? origin.lon : 0,
    Number.isFinite(origin.lat) ? origin.lat : 0,
    w,
    h,
  );
  for (let i = 0; i < peers.length; i++) {
    const peer = peers[i];
    if (!peer || !Number.isFinite(peer.lat) || !Number.isFinite(peer.lon)) continue;
    const p2 = project(peer.lon, peer.lat, w, h);
    const dx = p2.x - p0.x;
    const dy = p2.y - p0.y;
    const len = Math.hypot(dx, dy);
    let nx: number;
    let ny: number;
    if (len > 0.5) {
      // unit normal of the chord, flipped so arcs bow towards the map's top
      nx = dy / len;
      ny = -dx / len;
      if (ny > 0) {
        nx = -nx;
        ny = -ny;
      }
    } else {
      nx = 0;
      ny = -1;
    }
    const bend = len * ARC_CURVATURE;
    const p1: Point = {
      x: (p0.x + p2.x) / 2 + nx * bend,
      y: (p0.y + p2.y) / 2 + ny * bend,
    };
    const index = arcs.length;
    arcs.push({
      peer,
      index,
      color: KIND_COLORS[peer.kind] ?? FALLBACK_COLOR,
      p0,
      p1,
      p2,
      duration: 1300 + (index % 6) * 130, // 1.3 – 1.95 s
      phase: (index * 0.381966) % 1,
      radius: peerRadius(peer.count),
    });
  }
  return arcs;
}

// ── Static layer: graticule + braille landmask ───────────────────────────────

function drawBase(ctx: CanvasRenderingContext2D, w: number, h: number): void {
  ctx.clearRect(0, 0, w, h);

  // faint graticule every 30°
  ctx.save();
  ctx.strokeStyle = "rgba(230, 237, 243, 0.055)";
  ctx.lineWidth = 1;
  ctx.beginPath();
  for (let lon = LON_LEFT + 30; lon < LON_RIGHT; lon += 30) {
    const x = Math.round(((lon - LON_LEFT) / LON_SPAN) * w) + 0.5;
    ctx.moveTo(x, 0);
    ctx.lineTo(x, h);
  }
  for (let lat = Math.ceil(LAT_BOTTOM / 30) * 30; lat <= LAT_TOP; lat += 30) {
    const y = Math.round(((LAT_TOP - lat) / LAT_SPAN) * h) + 0.5;
    ctx.moveTo(0, y);
    ctx.lineTo(w, y);
  }
  ctx.stroke();
  ctx.restore();

  if (w <= 0 || h <= 0) return;

  // Braille land: size the probe font so one glyph advance == one glyph cell
  // width, then scale each text row vertically so a 2×4 glyph ink box fills
  // its cell exactly. That maps every dot onto its landmask cell centre
  // regardless of the font's natural braille proportions.
  const cellW = w / BRAILLE_COLS;
  const cellH = h / BRAILLE_ROWS;
  const PROBE = 100;

  ctx.save();
  ctx.font = `${PROBE}px ${MONO}`;
  ctx.textAlign = "left";
  ctx.textBaseline = "alphabetic";
  const probe = ctx.measureText("⣿"); // U+28FF: all eight dots, full ink box
  const advance = probe.width > 0 ? probe.width : PROBE * 0.6;
  const ascent = probe.actualBoundingBoxAscent;
  const descent = probe.actualBoundingBoxDescent;
  const ink = ascent + descent;
  const hasInk = Number.isFinite(ink) && ink > 0 && Number.isFinite(ascent);

  const fontPx = (cellW / advance) * PROBE;
  const scaleY = hasInk ? cellH / ((ink / PROBE) * fontPx) : 1;
  const baseline = hasInk ? (ascent / PROBE) * fontPx : fontPx * 0.86;

  ctx.font = `${fontPx}px ${MONO}`;
  ctx.fillStyle = LAND_COLOR;
  for (let r = 0; r < BRAILLE_ROWS; r++) {
    ctx.save();
    ctx.translate(0, r * cellH);
    ctx.scale(1, scaleY);
    ctx.fillText(BRAILLE_LINES[r], 0, baseline);
    ctx.restore();
  }
  ctx.restore();
}

// ── Dynamic layer: arcs, pulses, markers, exit ───────────────────────────────

function strokeArc(
  ctx: CanvasRenderingContext2D,
  arc: Arc,
  width: number,
  alpha: number,
  glow: number,
): void {
  ctx.save();
  ctx.globalAlpha = alpha;
  ctx.strokeStyle = arc.color;
  ctx.lineWidth = width;
  ctx.lineCap = "round";
  ctx.shadowColor = arc.color;
  ctx.shadowBlur = glow;
  ctx.beginPath();
  ctx.moveTo(arc.p0.x, arc.p0.y);
  ctx.quadraticCurveTo(arc.p1.x, arc.p1.y, arc.p2.x, arc.p2.y);
  ctx.stroke();
  ctx.restore();
}

function drawArcPulse(
  ctx: CanvasRenderingContext2D,
  arc: Arc,
  time: number,
  hot: boolean,
): void {
  let t = (time / arc.duration + arc.phase) % 1;
  if (t < 0) t += 1;
  for (let k = 0; k < 3; k++) {
    const tt = t - k * 0.045; // head + two fading trail dots
    if (tt <= 0) continue;
    const u = 1 - tt;
    const uu = u * u;
    const x = uu * arc.p0.x + 2 * u * tt * arc.p1.x + tt * tt * arc.p2.x;
    const y = uu * arc.p0.y + 2 * u * tt * arc.p1.y + tt * tt * arc.p2.y;
    ctx.save();
    if (k === 0) {
      ctx.globalAlpha = 0.9;
      ctx.fillStyle = arc.color;
      ctx.shadowColor = arc.color;
      ctx.shadowBlur = hot ? 12 : 8;
      ctx.beginPath();
      ctx.arc(x, y, hot ? 2.6 : 2.1, 0, TAU);
      ctx.fill();
      ctx.shadowBlur = 0;
      ctx.globalAlpha = 0.85;
      ctx.fillStyle = "#ffffff";
      ctx.beginPath();
      ctx.arc(x, y, 0.9, 0, TAU);
      ctx.fill();
    } else {
      ctx.globalAlpha = k === 1 ? 0.45 : 0.2;
      ctx.fillStyle = arc.color;
      ctx.beginPath();
      ctx.arc(x, y, k === 1 ? 1.5 : 1.1, 0, TAU);
      ctx.fill();
    }
    ctx.restore();
  }
}

function drawPeerMarker(ctx: CanvasRenderingContext2D, arc: Arc, hot: boolean): void {
  const { x, y } = arc.p2;
  const ringR = arc.radius + (hot ? 1.8 : 0);
  ctx.save();
  ctx.shadowColor = arc.color;
  ctx.shadowBlur = hot ? 9 : 4;
  ctx.strokeStyle = arc.color;
  ctx.globalAlpha = hot ? 1 : 0.9;
  ctx.lineWidth = hot ? 1.9 : 1.3;
  ctx.beginPath();
  ctx.arc(x, y, ringR, 0, TAU);
  ctx.stroke();
  ctx.fillStyle = arc.color;
  ctx.beginPath();
  ctx.arc(x, y, (hot ? 2.1 : 1.7) + arc.radius * 0.12, 0, TAU);
  ctx.fill();
  if (hot) {
    ctx.shadowBlur = 0;
    ctx.globalAlpha = 0.35;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.arc(x, y, ringR + 4.5, 0, TAU);
    ctx.stroke();
  }
  ctx.restore();
}

function drawExit(
  ctx: CanvasRenderingContext2D,
  exit: HomePoint,
  pt: Point,
  w: number,
  h: number,
  time: number,
): void {
  const { x, y } = pt;

  // slow expanding halo
  const cycle = 2600;
  const p = (time % cycle) / cycle;
  ctx.save();
  ctx.strokeStyle = EXIT_COLOR;
  ctx.globalAlpha = (1 - p) * 0.4;
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.arc(x, y, 8 + p * 16, 0, TAU);
  ctx.stroke();
  ctx.restore();

  // target reticle: ring + crosshair ticks + centre dot (same glyph as the old HOME)
  ctx.save();
  ctx.strokeStyle = EXIT_COLOR;
  ctx.shadowColor = EXIT_GLOW;
  ctx.shadowBlur = 6;
  ctx.lineWidth = 1.3;
  ctx.beginPath();
  ctx.arc(x, y, 7.5, 0, TAU);
  ctx.stroke();
  ctx.shadowBlur = 0;
  const r1 = 10.5;
  const r2 = 15;
  ctx.beginPath();
  ctx.moveTo(x + r1, y);
  ctx.lineTo(x + r2, y);
  ctx.moveTo(x - r1, y);
  ctx.lineTo(x - r2, y);
  ctx.moveTo(x, y + r1);
  ctx.lineTo(x, y + r2);
  ctx.moveTo(x, y - r1);
  ctx.lineTo(x, y - r2);
  ctx.stroke();
  ctx.fillStyle = EXIT_COLOR;
  ctx.beginPath();
  ctx.arc(x, y, 2.2, 0, TAU);
  ctx.fill();
  ctx.restore();

  // label block: "EXIT" over exit.label, placed to the side of the reticle
  const label = typeof exit.label === "string" ? exit.label.trim() : "";
  const short = label.length > 26 ? `${label.slice(0, 25)}…` : label;
  const flip = x > w - 110;
  const textX = flip ? x - 20 : x + 20;
  const baseY = y + 12 > h - 20 ? y - 14 : y + 12;
  ctx.save();
  ctx.textAlign = flip ? "right" : "left";
  ctx.textBaseline = "alphabetic";
  ctx.font = `600 10px ${MONO}`;
  ctx.fillStyle = EXIT_COLOR;
  ctx.fillText("EXIT", textX, baseY - 11);
  if (short) {
    ctx.font = `9px ${MONO}`;
    ctx.fillStyle = "rgba(125, 133, 144, 0.95)";
    ctx.fillText(short, textX, baseY);
  }
  ctx.restore();
}

function drawScene(
  ctx: CanvasRenderingContext2D,
  base: HTMLCanvasElement | null,
  arcs: Arc[],
  exit: HomePoint | null,
  exitPt: Point | null,
  w: number,
  h: number,
  time: number,
  hot: number,
): void {
  ctx.clearRect(0, 0, w, h);
  if (base) ctx.drawImage(base, 0, 0, w, h);

  ctx.save();
  ctx.lineCap = "round";

  // arcs: dim pass first, hovered arc on top
  for (let i = 0; i < arcs.length; i++) {
    const arc = arcs[i];
    if (arc.index !== hot) strokeArc(ctx, arc, 1.1, 0.7, 5);
  }
  for (let i = 0; i < arcs.length; i++) {
    const arc = arcs[i];
    if (arc.index === hot) strokeArc(ctx, arc, 1.9, 1, 9);
  }

  for (let i = 0; i < arcs.length; i++) {
    const arc = arcs[i];
    drawArcPulse(ctx, arc, time, arc.index === hot);
  }

  for (let i = 0; i < arcs.length; i++) {
    const arc = arcs[i];
    drawPeerMarker(ctx, arc, arc.index === hot);
  }

  if (exit && exitPt) drawExit(ctx, exit, exitPt, w, h, time);
  ctx.restore();
}

// ── Component ────────────────────────────────────────────────────────────────

interface HoverState {
  key: string; // peer.key
  x: number; // wrapper-relative CSS px
  y: number;
}

export function BrailleMap({
  peers,
  exit = null,
  className,
  onSelectPeer,
  height,
}: BrailleMapProps) {
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [size, setSize] = useState({ w: 0, h: 0 });
  const [hover, setHover] = useState<HoverState | null>(null);
  const hotRef = useRef(-1);

  // Container width via ResizeObserver → canvas CSS size.
  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    const measure = () => {
      const w = Math.round(el.clientWidth);
      if (w <= 0) return;
      const auto = clamp(Math.round((w * ROWS) / COLS), 220, 460);
      const h =
        typeof height === "number" && Number.isFinite(height)
          ? Math.max(120, Math.round(height))
          : auto;
      setSize((prev) => (prev.w === w && prev.h === h ? prev : { w, h }));
    };
    measure();
    if (typeof ResizeObserver === "undefined") {
      window.addEventListener("resize", measure);
      return () => window.removeEventListener("resize", measure);
    }
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [height]);

  // Arcs originate at the EXIT point when known/finite; no EXIT → no arcs.
  const arcOrigin = useMemo<HomePoint | null>(
    () => (exit && Number.isFinite(exit.lat) && Number.isFinite(exit.lon) ? exit : null),
    [exit],
  );
  const arcs = useMemo(
    () => (arcOrigin ? buildArcs(peers, arcOrigin, size.w, size.h) : []),
    [peers, arcOrigin, size.w, size.h],
  );
  const exitPt = useMemo(
    () =>
      exit
        ? project(
            Number.isFinite(exit.lon) ? exit.lon : 0,
            Number.isFinite(exit.lat) ? exit.lat : 0,
            size.w,
            size.h,
          )
        : null,
    [exit, size.w, size.h],
  );
  const hoverArc = useMemo(
    () => (hover ? (arcs.find((arc) => arc.peer.key === hover.key) ?? null) : null),
    [arcs, hover],
  );

  useEffect(() => {
    hotRef.current = hoverArc ? hoverArc.index : -1;
  }, [hoverArc]);

  // Repaint loop: static base cached offscreen, dynamic layer throttled to ~20 fps.
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas || size.w <= 0 || size.h <= 0) return;
    const dpr = Math.max(1, Math.min(3, window.devicePixelRatio || 1));
    const pw = Math.round(size.w * dpr);
    const ph = Math.round(size.h * dpr);
    if (canvas.width !== pw) canvas.width = pw;
    if (canvas.height !== ph) canvas.height = ph;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const base = document.createElement("canvas");
    base.width = pw;
    base.height = ph;
    const bctx = base.getContext("2d");
    if (bctx) {
      bctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      drawBase(bctx, size.w, size.h);
    }

    let raf = 0;
    let last = -Infinity;
    let disposed = false;

    const paint = (now: number) => {
      drawScene(
        ctx,
        bctx ? base : null,
        arcs,
        exit,
        exitPt,
        size.w,
        size.h,
        now,
        hotRef.current,
      );
    };

    const loop = (now: number) => {
      if (disposed) return;
      if (now - last >= FRAME_MS) {
        last = now;
        paint(now);
      }
      raf = requestAnimationFrame(loop);
    };

    const startLoop = () => {
      if (raf || disposed) return;
      last = -Infinity;
      raf = requestAnimationFrame(loop);
    };
    const stopLoop = () => {
      if (raf) {
        cancelAnimationFrame(raf);
        raf = 0;
      }
    };

    // Always paint one frame (even if mounted in a background tab).
    paint(performance.now());

    const reduced =
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (!reduced && !document.hidden) startLoop();

    const onVisibility = () => {
      if (document.hidden) stopLoop();
      else if (!reduced) startLoop();
    };
    document.addEventListener("visibilitychange", onVisibility);

    return () => {
      disposed = true;
      stopLoop();
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [arcs, exit, exitPt, size.w, size.h]);

  // ── Pointer interaction ────────────────────────────────────────────────────

  const hitTest = (clientX: number, clientY: number): Arc | null => {
    const canvas = canvasRef.current;
    if (!canvas || arcs.length === 0 || size.w <= 0 || size.h <= 0) return null;
    const rect = canvas.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return null;
    // map client coords into the CSS-px space arcs were built in
    const mx = ((clientX - rect.left) / rect.width) * size.w;
    const my = ((clientY - rect.top) / rect.height) * size.h;
    let best: Arc | null = null;
    let bestD = HIT_RADIUS * HIT_RADIUS;
    for (let i = 0; i < arcs.length; i++) {
      const arc = arcs[i];
      const dx = arc.p2.x - mx;
      const dy = arc.p2.y - my;
      const d = dx * dx + dy * dy;
      if (d <= bestD) {
        bestD = d;
        best = arc;
      }
    }
    return best;
  };

  const handleMove = (event: ReactMouseEvent<HTMLCanvasElement>) => {
    const canvas = canvasRef.current;
    const wrap = wrapRef.current;
    if (!canvas || !wrap) return;
    const hit = hitTest(event.clientX, event.clientY);
    canvas.style.cursor = hit ? "pointer" : "default";
    if (!hit) {
      if (hover) setHover(null);
      hotRef.current = -1;
      return;
    }
    const rect = wrap.getBoundingClientRect();
    const x = event.clientX - rect.left;
    const y = event.clientY - rect.top;
    hotRef.current = hit.index;
    setHover((prev) => {
      if (
        prev &&
        prev.key === hit.peer.key &&
        Math.abs(prev.x - x) < 0.25 &&
        Math.abs(prev.y - y) < 0.25
      ) {
        return prev;
      }
      return { key: hit.peer.key, x, y };
    });
  };

  const handleLeave = () => {
    setHover(null);
    hotRef.current = -1;
    if (canvasRef.current) canvasRef.current.style.cursor = "default";
  };

  const handleClick = (event: ReactMouseEvent<HTMLCanvasElement>) => {
    const hit = hitTest(event.clientX, event.clientY);
    onSelectPeer?.(hit ? hit.peer : null);
  };

  // ── Render ─────────────────────────────────────────────────────────────────

  const canvasHeight =
    size.h > 0
      ? size.h
      : typeof height === "number" && Number.isFinite(height)
        ? Math.max(120, Math.round(height))
        : 340;

  const hoverColor = hoverArc ? hoverArc.color : FALLBACK_COLOR;
  const hoverCount =
    hoverArc && Number.isFinite(hoverArc.peer.count) ? Math.max(0, hoverArc.peer.count) : 0;
  const hoverPorts = hoverArc && Array.isArray(hoverArc.peer.ports) ? hoverArc.peer.ports : [];
  const shownPorts = hoverPorts.slice(0, 8);
  const morePorts = hoverPorts.length - shownPorts.length;
  const flipX = hover ? hover.x + 12 + 260 > size.w : false;
  const flipY = hover ? hover.y + 12 + 104 > size.h : false;

  return (
    <div
      ref={wrapRef}
      className={className}
      style={{ position: "relative", width: "100%", overflow: "hidden" }}
    >
      <canvas
        ref={canvasRef}
        role="img"
        aria-label="Connection world map"
        style={{
          display: "block",
          width: "100%",
          height: `${canvasHeight}px`,
          background: "transparent",
        }}
        onMouseMove={handleMove}
        onMouseLeave={handleLeave}
        onClick={handleClick}
      />

      <div
        aria-hidden="true"
        style={{
          position: "absolute",
          left: 8,
          bottom: 6,
          zIndex: 2,
          fontFamily: MONO,
          fontSize: 10,
          lineHeight: 1.2,
          letterSpacing: "0.08em",
          color: "rgba(125, 133, 144, 0.72)",
          pointerEvents: "none",
          userSelect: "none",
          whiteSpace: "nowrap",
        }}
      >
        {`BRAILLE · 2×4 DOTS/CELL · ${arcs.length} ARCS`}
      </div>

      {hoverArc && hover ? (
        <div
          role="tooltip"
          style={{
            position: "absolute",
            left: flipX ? hover.x - 12 : hover.x + 12,
            top: flipY ? hover.y - 12 : hover.y + 12,
            transform: `translate(${flipX ? "-100%" : "0"}, ${flipY ? "-100%" : "0"})`,
            zIndex: 3,
            pointerEvents: "none",
            minWidth: 132,
            maxWidth: 260,
            padding: "6px 8px 7px",
            background: "rgba(8, 9, 10, 0.94)",
            border: "1px solid #1f2328",
            borderLeft: `2px solid ${hoverColor}`,
            borderRadius: 3,
            boxShadow: "0 8px 24px rgba(0, 0, 0, 0.55)",
            fontFamily: MONO,
            fontSize: 11,
            lineHeight: 1.45,
            color: "#e6edf3",
            whiteSpace: "nowrap",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <span
              style={{
                flex: "none",
                width: 6,
                height: 6,
                borderRadius: 999,
                background: hoverColor,
                boxShadow: `0 0 6px ${hoverColor}`,
              }}
            />
            <span style={{ fontWeight: 600, overflow: "hidden", textOverflow: "ellipsis" }}>
              {hoverArc.peer.label || hoverArc.peer.key}
            </span>
          </div>
          <div style={{ color: "#7d8590", fontSize: 10 }}>
            <span style={{ color: hoverColor }}>{hoverArc.peer.kind}</span>
            {" · "}
            {hoverCount} {hoverCount === 1 ? "conn" : "conns"}
          </div>
          {hoverPorts.length > 0 ? (
            <div
              style={{
                color: "#7d8590",
                fontSize: 10,
                whiteSpace: "normal",
                overflowWrap: "anywhere",
              }}
            >
              <span style={{ color: "#5a636d" }}>ports </span>
              {shownPorts.join(" · ")}
              {morePorts > 0 ? ` +${morePorts}` : ""}
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

export default BrailleMap;

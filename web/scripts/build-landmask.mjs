#!/usr/bin/env node
// Generates src/data/landmask.ts — a 1° equirectangular land/ocean bitmask
// used by BrailleMap.tsx to paint the world as Unicode braille dots.
//
// Run from web/:  node scripts/build-landmask.mjs
//
// Grid:        lon [-180, 180) -> 360 cols (cell center = -180 + col + 0.5)
//              lat [-58, 84]   -> 142 rows (row 0 center = 83.5, last = -57.5)
// Packing:     row-major, 1 bit per cell, bit index = row * 360 + col,
//              MSB-first inside each byte (0x80 >> (index & 7)).
// Land test:   d3-geo geoContains on cell centers, source world-atlas land-110m.
// Output size: 51,120 bits = 6,390 bytes -> 8,520 base64 chars.

import { mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { geoContains } from "d3-geo";
import { feature } from "topojson-client";

const COLS = 360;
const ROWS = 142;
const LAT_TOP = 84;
const LAT_BOTTOM = -58;
const LON_LEFT = -180;
const LON_RIGHT = 180;
const TOTAL = COLS * ROWS;

const here = dirname(fileURLToPath(import.meta.url));
const webRoot = resolve(here, "..");
const topoPath = resolve(webRoot, "node_modules/world-atlas/land-110m.json");
const outPath = resolve(webRoot, "src/data/landmask.ts");

const started = performance.now();

// ── 1. Load world-atlas topojson → GeoJSON land feature(s) ──────────────────
const topo = JSON.parse(readFileSync(topoPath, "utf8"));
const land = feature(topo, topo.objects.land);
const landFeatures = land.type === "FeatureCollection" ? land.features : [land];
if (landFeatures.length === 0) throw new Error("no land features in topojson");

// ── 2. Rasterize: geoContains on each 1° cell center ────────────────────────
// land is one MultiPolygon (125 polygons at 110m). Testing every cell against
// the whole feature streams every ring per cell (~40 s); splitting into
// polygons with cached planar bounding boxes skips polygons that cannot
// contain the cell center — same geoContains verdict, a fraction of the work.
// Bounds are computed on unwrapped longitudes (a few rings, e.g. Fiji, cross
// the antimeridian), so each polygon carries 1–2 candidate lon intervals.
// (Planar, not d3.geoBounds: d3's spherical bounds wrap oddly on some rings.)
const polygons = [];
for (const item of landFeatures) {
  const geometry = item && item.type === "Feature" ? item.geometry : item;
  if (!geometry) continue;
  const parts =
    geometry.type === "MultiPolygon"
      ? geometry.coordinates
      : geometry.type === "Polygon"
        ? [geometry.coordinates]
        : [];
  for (const coordinates of parts) {
    const ref = coordinates[0] && coordinates[0][0] ? coordinates[0][0][0] : 0;
    let west = Infinity;
    let south = Infinity;
    let east = -Infinity;
    let north = -Infinity;
    for (const ring of coordinates) {
      for (const [rawLon, lat] of ring) {
        let lon = rawLon;
        while (lon - ref > 180) lon -= 360;
        while (lon - ref < -180) lon += 360;
        if (lon < west) west = lon;
        if (lon > east) east = lon;
        if (lat < south) south = lat;
        if (lat > north) north = lat;
      }
    }
    if (![west, south, east, north].every(Number.isFinite)) continue;
    const lonRanges = [];
    if (east - west >= 360) {
      lonRanges.push([-180, 180]);
    } else if (west < -180) {
      lonRanges.push([west + 360, 180], [-180, east]);
    } else if (east > 180) {
      lonRanges.push([west, 180], [-180, east - 360]);
    } else {
      lonRanges.push([west, east]);
    }
    const polygon = { type: "Feature", properties: {}, geometry: { type: "Polygon", coordinates } };
    polygons.push({ geometry: polygon, south, north, lonRanges });
  }
}
if (polygons.length === 0) throw new Error("no polygons in land feature");
const EPS = 1e-9;
const lonInRanges = (lon, ranges) => {
  for (let i = 0; i < ranges.length; i++) {
    if (lon >= ranges[i][0] - EPS && lon <= ranges[i][1] + EPS) return true;
  }
  return false;
};

const mask = new Uint8Array(TOTAL);
let landCells = 0;
let candidateTests = 0;
for (let row = 0; row < ROWS; row++) {
  const lat = LAT_TOP - row - 0.5;
  for (let col = 0; col < COLS; col++) {
    const lon = LON_LEFT + col + 0.5;
    for (let p = 0; p < polygons.length; p++) {
      const poly = polygons[p];
      if (lat < poly.south - EPS || lat > poly.north + EPS) continue;
      if (!lonInRanges(lon, poly.lonRanges)) continue;
      candidateTests++;
      if (geoContains(poly.geometry, [lon, lat])) {
        mask[row * COLS + col] = 1;
        landCells++;
        break;
      }
    }
  }
}

// ── 3. Pack bits (MSB-first per byte) → base64 ──────────────────────────────
const byteLen = Math.ceil(TOTAL / 8);
const bytes = new Uint8Array(byteLen);
for (let i = 0; i < TOTAL; i++) {
  if (mask[i]) bytes[i >> 3] |= 0x80 >> (i & 7);
}
const bits = Buffer.from(bytes).toString("base64");

// ── 4. Emit TypeScript module ───────────────────────────────────────────────
const ts = `// Generated by scripts/build-landmask.mjs — do not edit by hand.
// Source: world-atlas land-110m.json (Natural Earth 1:110m land polygons).
// Grid: equirectangular 1° cells; lon [-180, 180) -> ${COLS} cols, lat [-58, 84] -> ${ROWS} rows.
// Bit packing: row-major, 1 = land, bit index = row * cols + col, MSB-first within each byte.
export const LANDMASK = {
  cols: ${COLS},
  rows: ${ROWS},
  latTop: ${LAT_TOP},
  latBottom: ${LAT_BOTTOM},
  lonLeft: ${LON_LEFT},
  lonRight: ${LON_RIGHT},
  bits: "${bits}",
} as const;
`;
mkdirSync(dirname(outPath), { recursive: true });
writeFileSync(outPath, ts, "utf8");
const outBytes = statSync(outPath).size;

// ── 5. ASCII preview (90 × 30 downsample; '#' = mostly land, ' ' = ocean) ───
const PV_W = 90;
const PV_H = 30;
const PV_THRESHOLD = 0.3;
const previewLines = [];
for (let py = 0; py < PV_H; py++) {
  const r0 = Math.floor((py * ROWS) / PV_H);
  const r1 = Math.max(r0 + 1, Math.floor(((py + 1) * ROWS) / PV_H));
  let line = "";
  for (let px = 0; px < PV_W; px++) {
    const c0 = Math.floor((px * COLS) / PV_W);
    const c1 = Math.max(c0 + 1, Math.floor(((px + 1) * COLS) / PV_W));
    let on = 0;
    let total = 0;
    for (let r = r0; r < r1; r++) {
      for (let c = c0; c < c1; c++) {
        total++;
        on += mask[r * COLS + c];
      }
    }
    line += on / total >= PV_THRESHOLD ? "#" : " ";
  }
  previewLines.push(line.replace(/\s+$/, ""));
}

// ── 6. Report ───────────────────────────────────────────────────────────────
const elapsed = Math.round(performance.now() - started);
const pct = ((landCells / TOTAL) * 100).toFixed(1);
console.log(`[landmask] source      ${topoPath}`);
console.log(`[landmask] polygons    ${polygons.length} (bbox prefilter, ${candidateTests.toLocaleString("en-US")} geoContains calls)`);
console.log(`[landmask] grid        ${COLS} × ${ROWS} = ${TOTAL.toLocaleString("en-US")} cells @ 1° (lon ${LON_LEFT}..${LON_RIGHT}, lat ${LAT_BOTTOM}..${LAT_TOP})`);
console.log(`[landmask] land cells  ${landCells.toLocaleString("en-US")} (${pct}%)`);
console.log(`[landmask] bits        ${TOTAL.toLocaleString("en-US")} bits -> ${byteLen.toLocaleString("en-US")} bytes`);
console.log(`[landmask] base64      ${bits.length.toLocaleString("en-US")} chars`);
console.log(`[landmask] output      ${outPath} (${outBytes.toLocaleString("en-US")} bytes)`);
console.log(`[landmask] elapsed     ${elapsed} ms`);
console.log("");
console.log(`[landmask] ASCII preview ${PV_W}×${PV_H} (threshold ${PV_THRESHOLD}):`);
console.log("+" + "-".repeat(PV_W) + "+");
for (const line of previewLines) console.log("|" + line.padEnd(PV_W, " ") + "|");
console.log("+" + "-".repeat(PV_W) + "+");

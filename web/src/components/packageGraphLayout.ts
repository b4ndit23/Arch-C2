// Deterministic Obsidian-style layout for the dependency map.
//
// 1. Louvain community detection (graphology-communities-louvain, fixed RNG)
//    groups topologically related packages. Very small communities are folded
//    into their strongest neighbour so the map reads as a handful of visible
//    communities instead of dozens of specks.
// 2. Community centres are placed with a small force pass: pairwise separation
//    proportional to each community's footprint plus light attraction along
//    cross-community dependency edges, so related blobs sit near each other
//    with visible empty space between them.
// 3. Each community is laid out independently with ForceAtlas2 (Barnes-Hut,
//    deterministic seeds, hubs at the centre) and scaled into its footprint.
//    Running communities independently is what keeps the empty space between
//    them; a single global force pass collapses every blob into one hairball.
// 4. Isolated packages are scattered outside the connected extent at
//    deterministic, irregular periphery spots so they never form a noisy ring.
//
// Coordinates are deterministic for a given graph and cached by the caller.

import Graph from "graphology";
import forceAtlas2 from "graphology-layout-forceatlas2";
import louvain from "graphology-communities-louvain";

import type { PackageGraphData, PackageGraphNode } from "@/lib/types";

const GOLDEN_ANGLE = 2.399963229728653;
const MIN_COMMUNITY_SIZE = 6;
const COMMUNITY_GAP = 88;
const COMMUNITY_ITERATIONS = 180;
const TARGET_ASPECT = 2.45;
const NODE_SPIRAL_STEP = 4.6;
const LOCAL_FA2_ITERATIONS = 130;

export interface ObsidianLayout {
  positions: Map<string, { x: number; y: number }>;
  communities: Map<string, number>;
}

interface CommunityInfo {
  id: number;
  nodes: number[];
  size: number;
  radius: number;
  cx: number;
  cy: number;
}

export function graphSignature(data: PackageGraphData): string {
  let hash = 2166136261;
  const add = (value: string) => {
    for (let i = 0; i < value.length; i += 1) {
      hash ^= value.charCodeAt(i);
      hash = Math.imul(hash, 16777619);
    }
    hash ^= 31;
    hash = Math.imul(hash, 16777619);
  };
  for (const node of data.nodes) {
    add(node.name);
    add(node.cluster);
  }
  for (const edge of data.edges) {
    add(edge.source);
    add(edge.target);
  }
  return `${data.nodes.length}:${data.edges.length}:${(hash >>> 0).toString(36)}`;
}

function degreeOf(node: PackageGraphNode): number {
  return Math.max(0, node.depends) + Math.max(0, node.required_by);
}

function uniqueNodes(data: PackageGraphData): PackageGraphNode[] {
  const result: PackageGraphNode[] = [];
  const seen = new Set<string>();
  for (const node of data.nodes) {
    if (seen.has(node.name)) continue;
    seen.add(node.name);
    result.push(node);
  }
  return result;
}

function hashString(value: string): number {
  let hash = 2166136261;
  for (let i = 0; i < value.length; i += 1) {
    hash ^= value.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return hash >>> 0;
}

function communityRadius(size: number): number {
  return 8 + 9.5 * Math.sqrt(size);
}

function detectCommunities(
  nodes: PackageGraphNode[],
  edgePairs: Array<[number, number]>,
): number[] {
  const graph = new Graph({ type: "undirected", multi: false });
  for (const node of nodes) graph.addNode(node.name);
  for (const [a, b] of edgePairs) {
    const source = nodes[a].name;
    const target = nodes[b].name;
    if (graph.hasEdge(source, target)) continue;
    graph.addEdge(source, target);
  }

  // Fixed LCG keeps Louvain's tie-breaking deterministic across runs.
  let seed = 0x1a2b3c4d;
  const rng = () => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return seed / 4294967296;
  };
  const result = louvain.detailed(graph, {
    resolution: 1,
    rng,
    randomWalk: false,
  });

  const compact = new Map<number, number>();
  let next = 0;
  return nodes.map((node) => {
    const raw = result.communities[node.name] ?? 0;
    let id = compact.get(raw);
    if (id === undefined) {
      id = next;
      compact.set(raw, next);
      next += 1;
    }
    return id;
  });
}

// Fold tiny Louvain communities (size < MIN_COMMUNITY_SIZE) into the neighbour
// community they share the most edges with. Isolated communities stay on their
// own so the periphery scatter can place them later.
function mergeSmallCommunities(
  membershipInput: number[],
  edgePairs: Array<[number, number]>,
): number[] {
  let membership = membershipInput.slice();

  for (let round = 0; round < 6; round += 1) {
    const sizes = new Map<number, number>();
    for (const id of membership) sizes.set(id, (sizes.get(id) ?? 0) + 1);
    const neighbours = new Map<number, Map<number, number>>();
    for (const [a, b] of edgePairs) {
      const ca = membership[a];
      const cb = membership[b];
      if (ca === cb) continue;
      const forward = neighbours.get(ca) ?? new Map<number, number>();
      forward.set(cb, (forward.get(cb) ?? 0) + 1);
      neighbours.set(ca, forward);
      const backward = neighbours.get(cb) ?? new Map<number, number>();
      backward.set(ca, (backward.get(ca) ?? 0) + 1);
      neighbours.set(cb, backward);
    }

    const small = Array.from(sizes.entries())
      .filter(([id, size]) => size < MIN_COMMUNITY_SIZE && (neighbours.get(id)?.size ?? 0) > 0)
      .sort((a, b) => a[1] - b[1] || a[0] - b[0]);

    let merged = false;
    const remap = new Map<number, number>();
    for (const [id] of small) {
      if (remap.has(id)) continue;
      const edges = neighbours.get(id);
      if (!edges || edges.size === 0) continue;
      let target = -1;
      let bestWeight = -1;
      let bestSize = -1;
      for (const [candidate, weight] of edges) {
        const candidateSize = sizes.get(candidate) ?? 0;
        if (
          weight > bestWeight ||
          (weight === bestWeight &&
            (candidateSize > bestSize || (candidateSize === bestSize && candidate < target)))
        ) {
          target = candidate;
          bestWeight = weight;
          bestSize = candidateSize;
        }
      }
      if (target < 0 || target === id) continue;
      remap.set(id, target);
      const size = sizes.get(id) ?? 0;
      sizes.set(target, (sizes.get(target) ?? 0) + size);
      sizes.delete(id);
      merged = true;
    }
    if (!merged) break;
    membership = membership.map((id) => {
      let current = id;
      let guard = 0;
      while (remap.has(current) && guard < 10) {
        current = remap.get(current) ?? current;
        guard += 1;
      }
      return current;
    });
  }

  const compact = new Map<number, number>();
  let next = 0;
  return membership.map((value) => {
    let id = compact.get(value);
    if (id === undefined) {
      id = next;
      compact.set(value, next);
      next += 1;
    }
    return id;
  });
}

function seedCommunityCenters(
  communities: CommunityInfo[],
  crossWeights: Map<string, number>,
): void {
  // Initial seeds on a deterministic phyllotaxis spiral (only a seed for the
  // force pass below; final placement is governed by separation + edge springs).
  const ordered = communities.slice().sort((a, b) => b.size - a.size || a.id - b.id);
  for (let i = 0; i < ordered.length; i += 1) {
    const radius = 130 * Math.sqrt(i + 0.7);
    const angle = i * GOLDEN_ANGLE;
    ordered[i].cx = Math.cos(angle) * radius;
    ordered[i].cy = Math.sin(angle) * radius;
  }
  const byId = new Map(communities.map((community) => [community.id, community]));
  const springs = Array.from(crossWeights.entries())
    .map(([key, weight]) => {
      const [aText, bText] = key.split(":");
      return { a: byId.get(Number(aText)), b: byId.get(Number(bText)), weight };
    })
    .filter((entry): entry is { a: CommunityInfo; b: CommunityInfo; weight: number } =>
      Boolean(entry.a && entry.b),
    );

  for (let iteration = 0; iteration < COMMUNITY_ITERATIONS; iteration += 1) {
    // Strong separation proportional to each community's footprint.
    for (let i = 0; i < communities.length; i += 1) {
      const a = communities[i];
      for (let j = i + 1; j < communities.length; j += 1) {
        const b = communities[j];
        let dx = b.cx - a.cx;
        let dy = b.cy - a.cy;
        let distance = Math.hypot(dx, dy);
        if (distance < 1e-4) {
          dx = ((i % 7) - 3) * 0.5;
          dy = ((j % 11) - 5) * 0.5;
          distance = Math.max(1e-3, Math.hypot(dx, dy));
        }
        const minDistance = a.radius + b.radius + COMMUNITY_GAP;
        if (distance < minDistance) {
          const push = ((minDistance - distance) / distance) * 0.52;
          const px = dx * push;
          const py = dy * push;
          a.cx -= px;
          a.cy -= py;
          b.cx += px;
          b.cy += py;
        }
      }
    }

    // Light springs keep topologically related communities near each other.
    for (const spring of springs) {
      const { a, b, weight } = spring;
      const dx = b.cx - a.cx;
      const dy = b.cy - a.cy;
      const distance = Math.hypot(dx, dy);
      const gapFactor = Math.min(2.6, 1.7 + Math.log1p(weight) * 0.24);
      const ideal = a.radius + b.radius + COMMUNITY_GAP * gapFactor;
      if (distance > ideal && distance > 1e-3) {
        const pull =
          ((distance - ideal) / distance) * Math.min(0.045, 0.012 + Math.sqrt(weight) * 0.0035);
        a.cx += dx * pull;
        a.cy += dy * pull;
        b.cx -= dx * pull;
        b.cy -= dy * pull;
      }
    }

    // Soft centring keeps the cluster constellation compact.
    for (const community of communities) {
      community.cx *= 0.997;
      community.cy *= 0.997;
    }
  }

  // Final separation cleanup so no community footprint overlaps another.
  for (let pass = 0; pass < 24; pass += 1) {
    for (let i = 0; i < communities.length; i += 1) {
      const a = communities[i];
      for (let j = i + 1; j < communities.length; j += 1) {
        const b = communities[j];
        const dx = b.cx - a.cx;
        const dy = b.cy - a.cy;
        const distance = Math.hypot(dx, dy) || 1e-3;
        const minDistance = a.radius + b.radius + COMMUNITY_GAP;
        if (distance < minDistance) {
          const push = ((minDistance - distance) / distance) * 0.55;
          a.cx -= dx * push;
          a.cy -= dy * push;
          b.cx += dx * push;
          b.cy += dy * push;
        }
      }
    }
  }
}

// The deck's map frame is wide (roughly 2:1). Stretch community centres along
// X until the whole constellation matches that aspect so Sigma's square
// normalisation fills the frame instead of shrinking a tall graph to a postage
// stamp in the middle. Local blob shapes are untouched; only their spacing is
// widened.
function stretchCommunityCenters(communities: CommunityInfo[], targetAspect: number): void {
  if (communities.length === 0) return;
  let minCx = Infinity;
  let maxCx = -Infinity;
  let minCy = Infinity;
  let maxCy = -Infinity;
  let minBoundX = Infinity;
  let maxBoundX = -Infinity;
  let minBoundY = Infinity;
  let maxBoundY = -Infinity;
  for (const community of communities) {
    minCx = Math.min(minCx, community.cx);
    maxCx = Math.max(maxCx, community.cx);
    minCy = Math.min(minCy, community.cy);
    maxCy = Math.max(maxCy, community.cy);
    minBoundX = Math.min(minBoundX, community.cx - community.radius);
    maxBoundX = Math.max(maxBoundX, community.cx + community.radius);
    minBoundY = Math.min(minBoundY, community.cy - community.radius);
    maxBoundY = Math.max(maxBoundY, community.cy + community.radius);
  }
  const boundWidth = maxBoundX - minBoundX;
  const boundHeight = maxBoundY - minBoundY;
  const centerSpanX = maxCx - minCx;
  if (centerSpanX < 1e-3 || boundHeight < 1e-3) return;
  const currentAspect = boundWidth / boundHeight;
  if (currentAspect >= targetAspect) return;
  const desiredWidth = targetAspect * boundHeight;
  const factor = 1 + (desiredWidth - boundWidth) / centerSpanX;
  for (const community of communities) community.cx *= factor;
}

export function buildObsidianLayout(data: PackageGraphData): ObsidianLayout {
  const nodes = uniqueNodes(data);
  const nodeCount = nodes.length;
  if (nodeCount === 0) return { positions: new Map(), communities: new Map() };

  const indexByName = new Map<string, number>();
  nodes.forEach((node, index) => indexByName.set(node.name, index));

  const adjacency: Array<Set<number>> = Array.from({ length: nodeCount }, () => new Set());
  const edgePairs: Array<[number, number]> = [];
  const seenPairs = new Set<number>();
  for (const edge of data.edges) {
    const a = indexByName.get(edge.source);
    const b = indexByName.get(edge.target);
    if (a === undefined || b === undefined || a === b) continue;
    const lo = Math.min(a, b);
    const hi = Math.max(a, b);
    const key = lo * nodeCount + hi;
    if (seenPairs.has(key)) continue;
    seenPairs.add(key);
    edgePairs.push([lo, hi]);
    adjacency[lo].add(hi);
    adjacency[hi].add(lo);
  }

  const rawMembership = detectCommunities(nodes, edgePairs);
  const membership = mergeSmallCommunities(rawMembership, edgePairs);

  const communitiesById = new Map<number, number[]>();
  for (let index = 0; index < nodeCount; index += 1) {
    const id = membership[index];
    const bucket = communitiesById.get(id);
    if (bucket) bucket.push(index);
    else communitiesById.set(id, [index]);
  }

  // Isolated packages (no resolved edges) are scattered separately later; keep
  // them out of the community force constellation so they cannot stretch its
  // bounds or force the real communities into a tiny centre.
  const isolatedIndexes = new Set<number>();
  for (let index = 0; index < nodeCount; index += 1) {
    if (adjacency[index].size === 0) isolatedIndexes.add(index);
  }

  const communities: CommunityInfo[] = Array.from(communitiesById.entries())
    .filter(([, members]) => members.some((index) => !isolatedIndexes.has(index)))
    .map(([id, members]) => ({
      id,
      nodes: members,
      size: members.length,
      radius: communityRadius(members.length),
      cx: 0,
      cy: 0,
    }));

  const intraEdges = new Map<number, Array<[number, number]>>();
  const crossWeights = new Map<string, number>();
  for (const [a, b] of edgePairs) {
    const ca = membership[a];
    const cb = membership[b];
    if (ca === cb) {
      const list = intraEdges.get(ca) ?? [];
      list.push([a, b]);
      intraEdges.set(ca, list);
      continue;
    }
    const lo = Math.min(ca, cb);
    const hi = Math.max(ca, cb);
    const key = `${lo}:${hi}`;
    crossWeights.set(key, (crossWeights.get(key) ?? 0) + 1);
  }

  seedCommunityCenters(communities, crossWeights);
  stretchCommunityCenters(communities, TARGET_ASPECT);

  const positions = new Map<string, { x: number; y: number }>();

  for (const community of communities) {
    const members = community.nodes.slice().sort(
      (a, b) =>
        degreeOf(nodes[b]) - degreeOf(nodes[a]) ||
        (nodes[a].name < nodes[b].name ? -1 : nodes[a].name > nodes[b].name ? 1 : 0),
    );
    const local = new Graph<{ x: number; y: number; size: number }>({
      type: "undirected",
      multi: false,
    });
    members.forEach((nodeIndex, rank) => {
      const radial = NODE_SPIRAL_STEP * Math.sqrt(rank * 1.15);
      const angle = rank * GOLDEN_ANGLE + (community.id % 13) * 0.37;
      local.addNode(nodes[nodeIndex].name, {
        x: Math.cos(angle) * radial,
        y: Math.sin(angle) * radial,
        size: Math.min(11, Math.max(2, 2 + Math.sqrt(degreeOf(nodes[nodeIndex])))),
      });
    });
    for (const [a, b] of intraEdges.get(community.id) ?? []) {
      if (local.hasEdge(nodes[a].name, nodes[b].name)) continue;
      local.addEdge(nodes[a].name, nodes[b].name);
    }

    if (local.order > 1 && local.size > 0) {
      const iterations = Math.min(
        LOCAL_FA2_ITERATIONS,
        Math.max(45, Math.round(40 + local.order * 0.55)),
      );
      forceAtlas2.assign(local, {
        iterations,
        settings: {
          barnesHutOptimize: local.order > 60,
          barnesHutTheta: 0.6,
          linLogMode: false,
          adjustSizes: true,
          scalingRatio: 12,
          gravity: 0.45,
          strongGravityMode: false,
          slowDown: 1,
          edgeWeightInfluence: 1,
          outboundAttractionDistribution: false,
        },
      });
    }

    let minX = Infinity;
    let maxX = -Infinity;
    let minY = Infinity;
    let maxY = -Infinity;
    local.forEachNode((_name, attrs) => {
      minX = Math.min(minX, attrs.x);
      maxX = Math.max(maxX, attrs.x);
      minY = Math.min(minY, attrs.y);
      maxY = Math.max(maxY, attrs.y);
    });
    if (!Number.isFinite(minX)) {
      minX = 0;
      maxX = 0;
      minY = 0;
      maxY = 0;
    }
    const midX = (minX + maxX) / 2;
    const midY = (minY + maxY) / 2;
    const maxHalfExtent = Math.max(maxX - minX, maxY - minY) / 2;
    const scale = maxHalfExtent > 1e-4 ? community.radius / maxHalfExtent : 1;

    local.forEachNode((name, attrs) => {
      positions.set(name, {
        x: community.cx + (attrs.x - midX) * scale,
        y: community.cy + (attrs.y - midY) * scale,
      });
    });
  }

  // Scatter isolated packages around the outside at deterministic pseudo-random
  // spots (not a ring) so they never dominate the map's silhouette.
  const isolated = nodes
    .map((node, index) => ({ node, index }))
    .filter((entry) => isolatedIndexes.has(entry.index));
  if (isolated.length > 0) {
    let minX = Infinity;
    let maxX = -Infinity;
    let minY = Infinity;
    let maxY = -Infinity;
    for (const community of communities) {
      const reach = community.radius;
      minX = Math.min(minX, community.cx - reach);
      maxX = Math.max(maxX, community.cx + reach);
      minY = Math.min(minY, community.cy - reach);
      maxY = Math.max(maxY, community.cy + reach);
    }
    if (!Number.isFinite(minX)) {
      minX = -100;
      maxX = 100;
      minY = -100;
      maxY = 100;
    }
    const cx = (minX + maxX) / 2;
    const cy = (minY + maxY) / 2;
    const halfW = Math.max(120, (maxX - minX) / 2);
    const halfH = Math.max(120, (maxY - minY) / 2);
    isolated.sort((a, b) => (a.node.name < b.node.name ? -1 : 1));
    for (const { node } of isolated) {
      let seed = hashString(node.name);
      const baseAngle = ((seed % 1000) / 1000) * Math.PI * 2;
      seed = Math.imul(seed ^ (seed >>> 13), 1274126177) >>> 0;
      const baseSpread = 1.0 + ((seed % 100) / 100) * 0.14;
      const eccentricity = 0.9 + (((seed >>> 8) % 100) / 100) * 0.24;
      let placedX = cx;
      let placedY = cy;
      let placed = false;
      for (let attempt = 0; attempt < 8 && !placed; attempt += 1) {
        const angle = baseAngle + attempt * 0.47;
        const spread = baseSpread + attempt * 0.075;
        const cos = Math.cos(angle);
        const sin = Math.sin(angle);
        const candidateX = cx + cos * halfW * spread * (cos >= 0 ? 1 : eccentricity);
        const candidateY = cy + sin * halfH * spread * (sin >= 0 ? 1 : eccentricity);
        const overlapsCommunity = communities.some(
          (community) =>
            Math.hypot(candidateX - community.cx, candidateY - community.cy) <
            community.radius + 10,
        );
        if (!overlapsCommunity) {
          placedX = candidateX;
          placedY = candidateY;
          placed = true;
        }
      }
      positions.set(node.name, { x: placedX, y: placedY });
    }
  }

  const communityMap = new Map<string, number>();
  nodes.forEach((node, index) => communityMap.set(node.name, membership[index]));
  return { positions, communities: communityMap };
}

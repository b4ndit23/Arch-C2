// PACKAGES — interactive dependency map (sigma.js + graphology).
//
// Reads GET /api/packages/graph (archctl packages graph) and renders the installed
// package dependency graph as a WebGL map in the Obsidian style: deterministic
// Louvain communities + ForceAtlas2/LinLog coordinates precomputed before Sigma
// mounts, one muted colour per community/family (hubs stay in their own colour
// family, differentiated by size and a slight same-hue highlight), hair-thin
// low-opacity edges (cross-island edges nearly silent until hover/selection),
// matte dark canvas (#1a1b1c) and collision-checked HTML labels.
//
// All surfaces inside this panel are opaque tokens (bg-bg / bg-panel / bg-panel-2)
// so the noisy app backdrop never reads through the graph frame.

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Graph from "graphology";
import Sigma from "sigma";
import type { EdgeDisplayData, NodeDisplayData } from "sigma/types";

import { useApi } from "@/lib/api";
import { humanBytes } from "@/lib/format";
import type {
  PackageGraphData,
  PackageGraphNode,
  PackagesSearchResponse,
  PkgResult,
} from "@/lib/types";
import { cn } from "@/lib/utils";
import { buildObsidianLayout, type ObsidianLayout } from "./packageGraphLayout";

const FULL_GRAPH_URL = "/api/packages/graph";

const SELECTED_NODE = "#ffffff";
const HUB_DEGREE = 45;
const LABEL_HUB_DEGREE = 80;
const LABEL_COLOR = "#c7ccd2";
const HOVER_LABEL_COLOR = "#ffffff";
const FOCUS_LABEL_COLOR = "#ffc24d";
const FOCUS_RING_COLOR = "rgba(255, 176, 0, 0.78)";
const DIM_NODE = "#2a3036";
const ISOLATED_COLOR = "#56616b";
const ISOLATED_COMMUNITY_LABEL = "isolated";
const BASE_EDGE = "rgba(150, 158, 167, 0.10)";
const CROSS_CLUSTER_EDGE = "rgba(140, 148, 158, 0.022)";
const DIM_EDGE = "rgba(120, 126, 134, 0.015)";
const QUERY_EDGE = "rgba(190, 198, 208, 0.36)";
const MATTE_BG: [number, number, number] = [0.102, 0.106, 0.11]; // #1a1b1c
const ZOOM_LABEL_RATIO = 0.5;
const MAX_ACTIVE_NEIGHBOR_LABELS = 36;
const LABEL_FONT = "600 10px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace";

// Muted palette tuned for the dark matte canvas. Colours are assigned to real
// Louvain communities (not backend prefix buckets), so every node — hubs
// included — uses its community colour.
const CLUSTER_COLORS = [
  "#3aa8b8", // muted cyan
  "#d29a33", // muted amber
  "#8b78d1", // muted violet
  "#cf5d86", // muted pink
  "#5fbfa0", // muted mint
  "#5c8ccf", // muted blue
  "#c96868", // muted red
  "#6fb7c0", // cyan tint
  "#d6b36a", // amber tint
  "#aa9ede", // violet tint
  "#dc89a8", // pink tint
  "#8ad3bc", // mint tint
  "#8fb4e0", // blue tint
  "#dfa0a0", // red tint
  "#c79fd6", // violet-pink tint
  "#5ab796", // mint shade
];

type NodeAttrs = {
  x: number;
  y: number;
  size: number;
  baseSize: number;
  label: string;
  cluster: string;
  community: string;
  color: string;
  degree: number;
};

type EdgeAttrs = {
  from: string;
  to: string;
  size: number;
  color: string;
  crossCluster: boolean;
};

type Phase = "idle" | "layout" | "ready" | "no-webgl" | "error";
type Interaction = { selected: string | null; neighborSet: Set<string>; query: string };
type HoverState = { id: string; x: number; y: number };
type ReducerNodeState = { isHovered: boolean };
type PackageSigma = Sigma<NodeAttrs, EdgeAttrs, NodeAttrs, ReducerNodeState>;

const EMPTY_NEIGHBORS: Set<string> = new Set();
const EMPTY_INTERACTION: Interaction = { selected: null, neighborSet: EMPTY_NEIGHBORS, query: "" };

interface PaletteCluster {
  name: string;
  color: string;
  count: number;
  bytes: number;
  isolated?: boolean;
}

interface ClusterPalette {
  colorByNode: Map<string, string>;
  labelByNode: Map<string, string>;
  named: PaletteCluster[];
}

const EMPTY_PALETTE: ClusterPalette = {
  colorByNode: new Map(),
  labelByNode: new Map(),
  named: [],
};

// Code-point comparison matches the backend's count-desc/name-asc order
// regardless of browser locale, keeping palette + layout placement deterministic.
function compareText(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function nodeDegree(node: PackageGraphNode): number {
  return Math.max(0, node.depends) + Math.max(0, node.required_by);
}

function nodeVisualSize(node: PackageGraphNode): number {
  const degree = nodeDegree(node);
  const root = Math.sqrt(degree) * 0.55;
  const hubBoost =
    degree >= HUB_DEGREE ? Math.min(10, Math.log2(1 + degree / HUB_DEGREE) * 5.2) : 0;
  return Math.max(2.4, Math.min(20, 2.6 + root + hubBoost));
}

// Build one palette entry per real Louvain community. The handful of tiny
// disconnected components (isolated packages and 2-node islands) share one
// neutral "isolated" entry instead of a 1,153-package grey catch-all.
function buildCommunityPalette(
  data: PackageGraphData | null | undefined,
  layout: ObsidianLayout,
): ClusterPalette {
  const nodes = data?.nodes ?? [];
  const byCommunity = new Map<number, PackageGraphNode[]>();
  for (const node of nodes) {
    const communityId = layout.communities.get(node.name);
    if (communityId === undefined) continue;
    const members = byCommunity.get(communityId);
    if (members) members.push(node);
    else byCommunity.set(communityId, [node]);
  }

  type CommunityEntry = {
    name: string;
    nodes: PackageGraphNode[];
    count: number;
    bytes: number;
  };
  const entries: CommunityEntry[] = [];
  const isolatedNodes: PackageGraphNode[] = [];

  for (const members of byCommunity.values()) {
    if (members.length < 6) {
      isolatedNodes.push(...members);
      continue;
    }
    let hub = members[0];
    let hubDegree = nodeDegree(hub);
    let bytes = 0;
    for (const member of members) {
      bytes += member.bytes ?? 0;
      const degree = nodeDegree(member);
      if (degree > hubDegree || (degree === hubDegree && compareText(member.name, hub.name) < 0)) {
        hub = member;
        hubDegree = degree;
      }
    }
    entries.push({ name: hub.name, nodes: members, count: members.length, bytes });
  }

  entries.sort((a, b) => b.count - a.count || compareText(a.name, b.name));

  const colorByNode = new Map<string, string>();
  const labelByNode = new Map<string, string>();
  const named: PaletteCluster[] = [];

  entries.forEach((entry, index) => {
    const color = CLUSTER_COLORS[index % CLUSTER_COLORS.length] ?? ISOLATED_COLOR;
    named.push({ name: entry.name, color, count: entry.count, bytes: entry.bytes });
    for (const node of entry.nodes) {
      colorByNode.set(node.name, color);
      labelByNode.set(node.name, entry.name);
    }
  });

  if (isolatedNodes.length > 0) {
    let isolatedBytes = 0;
    for (const node of isolatedNodes) {
      isolatedBytes += node.bytes ?? 0;
      colorByNode.set(node.name, ISOLATED_COLOR);
      labelByNode.set(node.name, ISOLATED_COMMUNITY_LABEL);
    }
    named.push({
      name: ISOLATED_COMMUNITY_LABEL,
      color: ISOLATED_COLOR,
      count: isolatedNodes.length,
      bytes: isolatedBytes,
      isolated: true,
    });
  }

  return { colorByNode, labelByNode, named };
}

function communityColorFor(palette: ClusterPalette, nodeName: string): string {
  return palette.colorByNode.get(nodeName) ?? ISOLATED_COLOR;
}

function communityLabelFor(palette: ClusterPalette, node: PackageGraphNode): string {
  return palette.labelByNode.get(node.name) ?? node.cluster;
}

function lightenHex(hex: string, amount: number): string {
  const clean = hex.replace("#", "");
  if (clean.length !== 6) return hex;
  const r = Number.parseInt(clean.slice(0, 2), 16);
  const g = Number.parseInt(clean.slice(2, 4), 16);
  const b = Number.parseInt(clean.slice(4, 6), 16);
  if (!Number.isFinite(r) || !Number.isFinite(g) || !Number.isFinite(b)) return hex;
  const mix = (channel: number) => Math.round(channel + (255 - channel) * amount);
  return `rgb(${mix(r)}, ${mix(g)}, ${mix(b)})`;
}

function withAlpha(hex: string, alpha: number): string {
  const clean = hex.replace("#", "");
  if (clean.length !== 6) return hex;
  const r = Number.parseInt(clean.slice(0, 2), 16);
  const g = Number.parseInt(clean.slice(2, 4), 16);
  const b = Number.parseInt(clean.slice(4, 6), 16);
  if (!Number.isFinite(r) || !Number.isFinite(g) || !Number.isFinite(b)) return hex;
  return `rgba(${r}, ${g}, ${b}, ${alpha})`;
}

function buildGraphologyGraph(
  data: PackageGraphData,
  palette: ClusterPalette,
  layout: ObsidianLayout,
): Graph<NodeAttrs, EdgeAttrs, NodeAttrs> {
  const graph = new Graph<NodeAttrs, EdgeAttrs, NodeAttrs>({ type: "directed", multi: false });
  const communityByNode = new Map<string, string>();

  for (const node of data.nodes) {
    if (graph.hasNode(node.name)) continue;
    const position = layout.positions.get(node.name);
    if (!position) continue;
    const degree = nodeDegree(node);
    const size = nodeVisualSize(node);
    const community = palette.labelByNode.get(node.name) ?? node.cluster;
    graph.addNode(node.name, {
      x: position.x,
      y: position.y,
      size,
      baseSize: size,
      label: node.name,
      cluster: node.cluster,
      community,
      color: communityColorFor(palette, node.name),
      degree,
    });
    communityByNode.set(node.name, community);
  }

  for (const edge of data.edges) {
    if (edge.source === edge.target) continue;
    if (!graph.hasNode(edge.source) || !graph.hasNode(edge.target)) continue;
    if (graph.hasEdge(edge.source, edge.target)) continue;
    const crossCluster = communityByNode.get(edge.source) !== communityByNode.get(edge.target);
    graph.addEdge(edge.source, edge.target, {
      from: edge.source,
      to: edge.target,
      size: crossCluster ? 0.16 : 0.3,
      color: crossCluster ? CROSS_CLUSTER_EDGE : BASE_EDGE,
      crossCluster,
    });
  }

  return graph;
}

function hasWebGL2(): boolean {
  try {
    const canvas = document.createElement("canvas");
    const context = canvas.getContext("webgl2");
    if (!context) return false;
    const lose = context.getExtension("WEBGL_lose_context");
    lose?.loseContext();
    return true;
  } catch {
    return false;
  }
}

function graphErrorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function matchRank(node: PackageGraphNode, query: string): number {
  const name = node.name.toLowerCase();
  if (name === query) return 0;
  if (name.startsWith(query)) return 1;
  return 2;
}

const EMPTY_PKG_RESULTS: PkgResult[] = [];

function useDebounced(value: string, ms: number): string {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const timer = window.setTimeout(() => setDebounced(value), ms);
    return () => window.clearTimeout(timer);
  }, [value, ms]);
  return debounced;
}

export interface PackageGraphProps {
  selected?: string | null;
  onSelect?: (name: string | null) => void;
  onRemoteSelect?: (name: string) => void;
  source?: "official" | "aur";
}

export function PackageGraph({
  selected: selectedProp,
  onSelect,
  onRemoteSelect,
  source = "official",
}: PackageGraphProps = {}) {
  const [path, setPath] = useState(FULL_GRAPH_URL);
  const graphApi = useApi<PackageGraphData>(path);
  const data = graphApi.data;

  const [phase, setPhase] = useState<Phase>("idle");
  const [renderError, setRenderError] = useState<string | null>(null);
  const [internalSelected, setInternalSelected] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [searchOpen, setSearchOpen] = useState(false);
  const [activeMatch, setActiveMatch] = useState(0);
  const [hover, setHover] = useState<HoverState | null>(null);

  const containerRef = useRef<HTMLDivElement | null>(null);
  const labelLayerRef = useRef<HTMLDivElement | null>(null);
  const focusRingRef = useRef<HTMLDivElement | null>(null);
  const sigmaRef = useRef<PackageSigma | null>(null);
  const adjacencyRef = useRef<Map<string, Set<string>>>(new Map());
  const nodesByIdRef = useRef<Map<string, PackageGraphNode>>(new Map());
  const interactionRef = useRef<Interaction>(EMPTY_INTERACTION);
  const zoomedInRef = useRef(false);
  const hoverIdRef = useRef<string | null>(null);
  const hoverNeighborsRef = useRef<Set<string>>(EMPTY_NEIGHBORS);
  const onSelectRef = useRef(onSelect);
  onSelectRef.current = onSelect;
  const onRemoteSelectRef = useRef(onRemoteSelect);
  onRemoteSelectRef.current = onRemoteSelect;
  const controlledRef = useRef(selectedProp !== undefined);
  controlledRef.current = selectedProp !== undefined;
  const selectedName = selectedProp !== undefined ? selectedProp : internalSelected;

  const layoutBundle = useMemo(() => {
    if (!data || data.nodes.length === 0) return null;
    const layout = buildObsidianLayout(data);
    return { layout, palette: buildCommunityPalette(data, layout) };
  }, [data]);
  const layout = layoutBundle?.layout ?? null;
  const palette = layoutBundle?.palette ?? EMPTY_PALETTE;

  const nodesById = useMemo(() => {
    const map = new Map<string, PackageGraphNode>();
    for (const node of data?.nodes ?? []) map.set(node.name, node);
    return map;
  }, [data]);

  const adjacency = useMemo(() => {
    const map = new Map<string, Set<string>>();
    for (const node of data?.nodes ?? []) map.set(node.name, new Set<string>());
    for (const edge of data?.edges ?? []) {
      if (edge.source === edge.target) continue;
      map.get(edge.source)?.add(edge.target);
      map.get(edge.target)?.add(edge.source);
    }
    return map;
  }, [data]);

  const setSelectedName = useCallback((name: string | null) => {
    onSelectRef.current?.(name);
    if (!controlledRef.current) setInternalSelected(name);
  }, []);

  const graphSelected =
    selectedName !== null && nodesById.has(selectedName) ? selectedName : null;
  const selectedRef = useRef<string | null>(null);
  selectedRef.current = graphSelected;

  const selectedNode = selectedName ? (nodesById.get(selectedName) ?? null) : null;
  const hoverNode = hover ? (nodesById.get(hover.id) ?? null) : null;

  const queryNorm = query.trim().toLowerCase();
  const matches = useMemo(() => {
    if (!queryNorm || !data) return [] as PackageGraphNode[];
    return data.nodes
      .filter((node) => node.name.toLowerCase().includes(queryNorm))
      .sort(
        (a, b) =>
          matchRank(a, queryNorm) - matchRank(b, queryNorm) || a.name.localeCompare(b.name),
      )
      .slice(0, 8);
  }, [data, queryNorm]);

  const remoteDebounced = useDebounced(query.trim(), 250);
  const remoteQuery = remoteDebounced.slice(0, 80);
  const remoteSearchPath =
    remoteQuery.length > 0
      ? `/api/packages/search?q=${encodeURIComponent(remoteQuery)}&aur=${source === "aur" ? "1" : "0"}`
      : null;
  const remoteSearch = useApi<PackagesSearchResponse>(remoteSearchPath);
  const remoteResults = remoteSearch.data?.results ?? EMPTY_PKG_RESULTS;
  const remoteNotInstalled = useMemo(
    () => remoteResults.filter((pkg) => !pkg.installed),
    [remoteResults],
  );
  const remotePending =
    queryNorm.length > 0 && (remoteQuery.length === 0 || remoteSearch.loading);
  const remoteMeta = remoteSearch.data
    ? [
        remoteSearch.data.source,
        ...(remoteSearch.data.truncated ? ["truncated"] : []),
      ].join(" · ")
    : null;
  const remoteWarnings = remoteSearch.data?.warnings ?? [];

  const activeIndex = matches.length === 0 ? 0 : Math.min(activeMatch, matches.length - 1);

  const syncSigma = useCallback((next: Partial<{ selected: string | null; query: string }>) => {
    const current = interactionRef.current;
    const selected = next.selected !== undefined ? next.selected : current.selected;
    const nextQuery = next.query !== undefined ? next.query : current.query;
    const neighborSet =
      selected !== null ? (adjacencyRef.current.get(selected) ?? EMPTY_NEIGHBORS) : EMPTY_NEIGHBORS;
    interactionRef.current = { selected, neighborSet, query: nextQuery };
    sigmaRef.current?.scheduleRefresh();
  }, []);

  const clearSelection = useCallback(() => {
    setSelectedName(null);
    syncSigma({ selected: null });
  }, [setSelectedName, syncSigma]);

  const selectNode = useCallback(
    (id: string, center = false) => {
      if (!nodesByIdRef.current.has(id)) return;
      setSelectedName(id);
      setQuery("");
      setSearchOpen(false);
      setHover(null);
      syncSigma({ selected: id, query: "" });

      if (center) {
        const sigma = sigmaRef.current;
        const display = sigma?.getNodeDisplayData(id);
        if (sigma && display) {
          const camera = sigma.getCamera();
          const ratio = Math.min(camera.getState().ratio, 0.34);
          // Camera state lives in Sigma's framed-graph space (~[0,1]); node display
          // coordinates are raw graph coordinates, so convert before animating.
          const framed = sigma.graphToFramedGraph({ x: display.x, y: display.y });
          void camera.animate({ x: framed.x, y: framed.y, ratio }, { duration: 320 });
        }
      }
    },
    [setSelectedName, syncSigma],
  );

  const pickRemote = useCallback(
    (pkg: PkgResult) => {
      setSearchOpen(false);
      setQuery("");
      setHover(null);
      if (pkg.installed || nodesByIdRef.current.has(pkg.name)) {
        selectNode(pkg.name, true);
      } else {
        setSelectedName(pkg.name);
        syncSigma({ selected: null, query: "" });
      }
      onRemoteSelectRef.current?.(pkg.name);
    },
    [selectNode, setSelectedName, syncSigma],
  );

  const focusNode = useCallback(
    (node: PackageGraphNode) => {
      setSelectedName(null);
      setQuery("");
      setSearchOpen(false);
      setHover(null);
      interactionRef.current = EMPTY_INTERACTION;
      setPath(`${FULL_GRAPH_URL}?focus=${encodeURIComponent(node.name)}&depth=1`);
    },
    [setSelectedName],
  );

  const resetGraph = useCallback(() => {
    setSelectedName(null);
    setQuery("");
    setSearchOpen(false);
    setHover(null);
    syncSigma({ selected: null, query: "" });
    if (path !== FULL_GRAPH_URL || data?.focus) {
      setPath(FULL_GRAPH_URL);
    } else {
      void sigmaRef.current?.getCamera().reset({ duration: 280 });
    }
  }, [data?.focus, path, setSelectedName, syncSigma]);

  const fitView = useCallback(() => {
    void sigmaRef.current?.getCamera().reset({ duration: 280 });
  }, []);

  const handleQueryChange = useCallback(
    (value: string) => {
      setQuery(value);
      setActiveMatch(0);
      setSearchOpen(true);
      if (graphSelected !== null) setSelectedName(null);
      syncSigma({ selected: null, query: value.trim().toLowerCase() });
    },
    [graphSelected, setSelectedName, syncSigma],
  );

  const clearQuery = useCallback(() => {
    setQuery("");
    setSearchOpen(false);
    setActiveMatch(0);
    syncSigma({ query: "" });
  }, [syncSigma]);

  // Build the single Obsidian-style layout (memoized per data change), then mount
  // sigma on the precomputed coordinates and drive collision-checked HTML labels.
  useEffect(() => {
    adjacencyRef.current = adjacency;
    nodesByIdRef.current = nodesById;
    const initialSelected = selectedRef.current;
    const initialNeighbors =
      initialSelected !== null
        ? (adjacency.get(initialSelected) ?? EMPTY_NEIGHBORS)
        : EMPTY_NEIGHBORS;
    interactionRef.current = {
      selected: initialSelected,
      neighborSet: initialNeighbors,
      query: "",
    };
    zoomedInRef.current = false;
    hoverIdRef.current = null;
    hoverNeighborsRef.current = EMPTY_NEIGHBORS;

    if (!data) {
      setPhase("idle");
      setRenderError(null);
      return;
    }
    if (data.nodes.length === 0) {
      setPhase("ready");
      setRenderError(null);
      return;
    }
    if (!layout) return;

    const container = containerRef.current;
    if (!container) return;

    if (!hasWebGL2()) {
      setPhase("no-webgl");
      return;
    }

    setRenderError(null);
    setPhase("layout");

    let cancelled = false;
    let finished = false;
    let sigmaInstance: PackageSigma | null = null;
    let resizeObserver: ResizeObserver | null = null;
    let timer: number | undefined;

    const graph = buildGraphologyGraph(data, palette, layout);
    const labelLayer = labelLayerRef.current;
    const labelEls = new Map<string, HTMLDivElement>();
    const labelWidthCache = new Map<string, number>();
    const measureCanvas = document.createElement("canvas");
    const measureContext = measureCanvas.getContext("2d");

    const measureLabelWidth = (text: string): number => {
      const cached = labelWidthCache.get(text);
      if (cached !== undefined) return cached;
      let width = text.length * 6;
      if (measureContext) {
        measureContext.font = LABEL_FONT;
        width = measureContext.measureText(text).width;
      }
      const boxWidth = Math.ceil(width) + 10; // 4px horizontal padding + 1px border each side
      labelWidthCache.set(text, boxWidth);
      return boxWidth;
    };

    const ensureLabelEl = (id: string): HTMLDivElement | null => {
      if (!labelLayer) return null;
      const existing = labelEls.get(id);
      if (existing) return existing;
      const el = document.createElement("div");
      el.textContent = id;
      el.dataset.graphLabel = id;
      el.style.position = "absolute";
      el.style.left = "0";
      el.style.top = "0";
      el.style.display = "none";
      el.style.whiteSpace = "nowrap";
      el.style.font = LABEL_FONT;
      el.style.lineHeight = "1";
      el.style.padding = "2px 4px";
      el.style.border = "1px solid transparent";
      el.style.borderRadius = "2px";
      el.style.pointerEvents = "none";
      el.style.willChange = "transform";
      el.style.textShadow = "0 1px 2px rgba(0, 0, 0, 0.95)";
      el.style.background = "transparent";
      labelLayer.appendChild(el);
      labelEls.set(id, el);
      return el;
    };

    const hubNodes = data.nodes
      .filter((node) => nodeDegree(node) >= LABEL_HUB_DEGREE)
      .slice()
      .sort((a, b) => nodeDegree(b) - nodeDegree(a) || compareText(a.name, b.name));
    const nodesByDegree = data.nodes
      .slice()
      .sort((a, b) => nodeDegree(b) - nodeDegree(a) || compareText(a.name, b.name));

    const updateLabels = () => {
      if (cancelled || !sigmaInstance || !labelLayer) return;
      const frameWidth = container.clientWidth;
      const frameHeight = container.clientHeight;
      if (frameWidth <= 0 || frameHeight <= 0) return;

      const interaction = interactionRef.current;
      const hoverId = hoverIdRef.current;
      const query = interaction.query;
      const zoomedIn = zoomedInRef.current;
      const focusName = data.focus?.name ?? null;

      const offered = new Map<string, { priority: number; active: boolean }>();
      const offer = (id: string, priority: number, active = false) => {
        if (!graph.hasNode(id)) return;
        const previous = offered.get(id);
        if (!previous || priority > previous.priority) {
          offered.set(id, { priority, active: active || Boolean(previous?.active) });
        }
      };
      const offerNeighbors = (centerId: string | null, basePriority: number) => {
        if (!centerId) return;
        const neighbors = adjacencyRef.current.get(centerId);
        if (!neighbors || neighbors.size === 0) return;
        const ranked = Array.from(neighbors).sort(
          (a, b) =>
            (graph.getNodeAttribute(b, "degree") as number) -
              (graph.getNodeAttribute(a, "degree") as number) || compareText(a, b),
        );
        const limit = neighbors.size <= MAX_ACTIVE_NEIGHBOR_LABELS ? neighbors.size : MAX_ACTIVE_NEIGHBOR_LABELS;
        for (let i = 0; i < limit; i += 1) {
          const id = ranked[i];
          const degree = graph.getNodeAttribute(id, "degree") as number;
          offer(id, basePriority + Math.min(500, degree) - i * 0.01);
        }
      };

      if (focusName !== null && graph.hasNode(focusName)) {
        offer(focusName, 20000, true);
        offerNeighbors(focusName, 7000);
      }
      if (interaction.selected !== null) {
        offer(interaction.selected, 10000, true);
        offerNeighbors(interaction.selected, 8000);
      }
      if (hoverId !== null) {
        offer(hoverId, 9500, true);
        offerNeighbors(hoverId, 7500);
      }
      if (query.length > 0) {
        const matches = data.nodes
          .filter((node) => node.name.toLowerCase().includes(query))
          .slice(0, 40);
        for (const node of matches) offer(node.name, 8500, true);
      }
      for (const node of hubNodes) {
        offer(node.name, 5000 + Math.min(1000, nodeDegree(node)) * 0.01);
      }
      if (zoomedIn) {
        for (const node of nodesByDegree) {
          offer(node.name, 2000 + Math.min(1000, nodeDegree(node)) * 0.001);
        }
      }

      const screenCandidates: {
        id: string;
        priority: number;
        active: boolean;
        degree: number;
        px: number;
        py: number;
        radius: number;
        width: number;
      }[] = [];

      for (const [id, meta] of offered) {
        const display = sigmaInstance.getNodeDisplayData(id);
        const position = layout.positions.get(id);
        if (!display || display.visibility === "hidden" || !position) continue;
        const point = sigmaInstance.graphToViewport(position);
        if (point.x < -24 || point.x > frameWidth + 24 || point.y < -24 || point.y > frameHeight + 24) {
          continue;
        }
        screenCandidates.push({
          id,
          priority: meta.priority,
          active: meta.active,
          degree: (graph.getNodeAttribute(id, "degree") as number) ?? 0,
          px: point.x,
          py: point.y,
          radius: display.size ?? 3,
          width: measureLabelWidth(id),
        });
      }

      screenCandidates.sort(
        (a, b) =>
          b.priority - a.priority || b.degree - a.degree || compareText(a.id, b.id),
      );

      const LABEL_HEIGHT = 16;
      const placed: { left: number; top: number; right: number; bottom: number }[] = [];
      const visible = new Map<
        string,
        { left: number; top: number; active: boolean }
      >();
      const clamp = (value: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, value));
      const collides = (
        box: { left: number; top: number; right: number; bottom: number },
        other: { left: number; top: number; right: number; bottom: number },
      ) =>
        box.left < other.right + 3 &&
        box.right + 3 > other.left &&
        box.top < other.bottom + 3 &&
        box.bottom + 3 > other.top;

      for (const candidate of screenCandidates) {
        if (placed.length >= 110) break;
        const width = candidate.width;
        const attempts = [
          { x: candidate.px + candidate.radius + 5, y: candidate.py - LABEL_HEIGHT / 2 },
          { x: candidate.px - candidate.radius - 5 - width, y: candidate.py - LABEL_HEIGHT / 2 },
          { x: candidate.px - width / 2, y: candidate.py - candidate.radius - LABEL_HEIGHT - 4 },
          { x: candidate.px - width / 2, y: candidate.py + candidate.radius + 4 },
        ];
        let chosen: { left: number; top: number } | null = null;
        for (const attempt of attempts) {
          const left = clamp(attempt.x, 4, Math.max(4, frameWidth - width - 4));
          const top = clamp(attempt.y, 4, Math.max(4, frameHeight - LABEL_HEIGHT - 4));
          const box = {
            left,
            top,
            right: left + width,
            bottom: top + LABEL_HEIGHT,
          };
          if (!placed.some((other) => collides(box, other))) {
            chosen = { left, top };
            placed.push(box);
            break;
          }
        }
        if (chosen) visible.set(candidate.id, { ...chosen, active: candidate.active });
      }

      for (const [id, el] of labelEls) {
        if (!visible.has(id)) el.style.display = "none";
      }
      for (const [id, entry] of visible) {
        const el = ensureLabelEl(id);
        if (!el) continue;
        const baseColor = communityColorFor(palette, id);
        const isFocusLabel = focusName !== null && id === focusName;
        el.style.display = "block";
        el.style.color = isFocusLabel
          ? FOCUS_LABEL_COLOR
          : entry.active
            ? HOVER_LABEL_COLOR
            : LABEL_COLOR;
        el.style.backgroundColor =
          isFocusLabel || entry.active ? "rgba(17, 19, 21, 0.92)" : "transparent";
        el.style.borderColor = isFocusLabel
          ? FOCUS_RING_COLOR
          : entry.active
            ? withAlpha(baseColor, 0.85)
            : "transparent";
        el.style.zIndex = isFocusLabel ? "4" : entry.active ? "3" : "2";
        el.style.transform = `translate3d(${Math.round(entry.left)}px, ${Math.round(entry.top)}px, 0)`;
      }

      const focusRing = focusRingRef.current;
      if (focusRing) {
        if (focusName !== null && graph.hasNode(focusName)) {
          const display = sigmaInstance.getNodeDisplayData(focusName);
          const position = layout.positions.get(focusName);
          if (display && display.visibility !== "hidden" && position) {
            const point = sigmaInstance.graphToViewport(position);
            const radius = (display.size ?? 3) + 5;
            if (
              point.x < -radius ||
              point.x > frameWidth + radius ||
              point.y < -radius ||
              point.y > frameHeight + radius
            ) {
              focusRing.style.display = "none";
            } else {
              focusRing.style.display = "block";
              focusRing.style.width = `${Math.round(radius * 2)}px`;
              focusRing.style.height = `${Math.round(radius * 2)}px`;
              focusRing.style.transform = `translate3d(${Math.round(point.x - radius)}px, ${Math.round(point.y - radius)}px, 0)`;
            }
          } else {
            focusRing.style.display = "none";
          }
        } else {
          focusRing.style.display = "none";
        }
      }
    };

    const nodeReducer = (
      key: string,
      _display: NodeDisplayData,
      attrs: NodeAttrs,
      state: ReducerNodeState,
    ): Partial<NodeDisplayData> => {
      const interaction = interactionRef.current;
      const isHub = attrs.degree >= HUB_DEGREE;
      const baseColor = isHub ? lightenHex(attrs.color, 0.22) : attrs.color;
      const baseSize = attrs.baseSize;
      const hovered = Boolean(state?.isHovered);
      const isSelected = interaction.selected === key;
      const query = interaction.query;
      const isQueryMatch = query.length > 0 && key.toLowerCase().includes(query);
      const hoverId = hoverIdRef.current;
      const isHoverNeighbor =
        hoverId !== null && hoverId !== key && hoverNeighborsRef.current.has(key);

      let color = baseColor;
      let size = baseSize;
      let zIndex = 0;

      if (interaction.selected !== null) {
        if (isSelected) {
          color = SELECTED_NODE;
          size = baseSize + 4;
          zIndex = 5;
        } else if (interaction.neighborSet.has(key)) {
          size = baseSize + 1.4;
          zIndex = 3;
        } else {
          color = DIM_NODE;
          size = Math.max(1.8, baseSize - 1);
        }
      } else if (query.length > 0) {
        if (isQueryMatch) {
          size = baseSize + 0.8;
          zIndex = 2;
        } else {
          color = DIM_NODE;
          size = Math.max(1.8, baseSize - 1);
        }
      }

      if (isHoverNeighbor) {
        color = baseColor;
        size = Math.max(baseSize + 0.6, 3.2);
        zIndex = Math.max(zIndex, 4);
      }

      if (hovered) {
        // Hover must always read, even when the node is dimmed by a selection/query.
        if (!isSelected) {
          color = baseColor;
          size = Math.max(baseSize + 2.2, 4.5);
        } else {
          size = baseSize + 4;
        }
        zIndex = Math.max(zIndex, 6);
      }

      const focusName = data.focus?.name ?? null;
      if (focusName !== null && key === focusName) {
        // Focused node stays unmistakable without hover: keep it bright and on top.
        if (!isSelected && !hovered) {
          color = lightenHex(baseColor, 0.18);
          size = Math.max(size, baseSize + 2.4);
        }
        zIndex = Math.max(zIndex, 8);
      }

      return {
        color,
        size,
        zIndex,
        visibility: "visible",
        labelVisibility: "hidden",
      };
    };

    const edgeReducer = (
      _key: string,
      _display: EdgeDisplayData,
      attrs: EdgeAttrs,
    ): Partial<EdgeDisplayData> => {
      const interaction = interactionRef.current;
      let color = attrs.color;
      let size = attrs.size;
      let zIndex = 0;

      const activeId = interaction.selected ?? hoverIdRef.current;
      if (activeId !== null) {
        if (attrs.from === activeId || attrs.to === activeId) {
          color = withAlpha(communityColorFor(palette, activeId), 0.72);
          size = 1.05;
          zIndex = 3;
        } else {
          color = DIM_EDGE;
          size = 0.12;
        }
      } else if (interaction.query.length > 0) {
        const query = interaction.query;
        const touches =
          attrs.from.toLowerCase().includes(query) || attrs.to.toLowerCase().includes(query);
        if (touches) {
          color = QUERY_EDGE;
          size = 0.7;
          zIndex = 1;
        } else {
          color = DIM_EDGE;
          size = 0.12;
        }
      }

      return { color, size, zIndex, labelVisibility: "hidden" };
    };

    const finish = () => {
      if (cancelled || finished) return;
      finished = true;
      let instance: PackageSigma;
      try {
        instance = new Sigma(graph, container, {
          settings: {
            autoRescale: true,
            autoRescaleContent: "positions",
            itemSizesReference: "screen",
            renderEdgeLabels: false,
            renderLabels: false,
            labelDensity: 0.32,
            labelGridCellSize: 112,
            labelRenderedSizeThreshold: 7,
            minEdgeThickness: 0.18,
            stagePadding: 44,
            hideEdgesOnMove: true,
            hideLabelsOnMove: false,
            minCameraRatio: 0.03,
            maxCameraRatio: 6,
            enableCameraRotation: false,
            enableCameraMouseRotation: false,
            enableEdgeEvents: false,
            enableNodeDrag: false,
          },
          nodeReducer,
          edgeReducer,
        });
      } catch (err) {
        sigmaInstance = null;
        sigmaRef.current = null;
        setRenderError(graphErrorMessage(err));
        setPhase("error");
        return;
      }

      sigmaInstance = instance;
      sigmaRef.current = instance;

      // Matte dark canvas (#1a1b1c) instead of WebGL's default pure black.
      try {
        instance
          .getWebGLContext()
          .clearColor(MATTE_BG[0], MATTE_BG[1], MATTE_BG[2], 1);
      } catch {
        // context may be unavailable in exotic environments; CSS background still applies
      }

      const camera = instance.getCamera();
      const syncZoomLabels = () => {
        if (cancelled) return;
        const zoomed = camera.getState().ratio <= ZOOM_LABEL_RATIO;
        if (zoomed !== zoomedInRef.current) {
          zoomedInRef.current = zoomed;
          instance.scheduleRefresh();
        }
      };
      camera.on("updated", syncZoomLabels);
      syncZoomLabels();

      instance.on("enterNode", ({ node, event }) => {
        hoverIdRef.current = node;
        hoverNeighborsRef.current = adjacencyRef.current.get(node) ?? EMPTY_NEIGHBORS;
        instance.scheduleRefresh();
        const rect = containerRef.current?.getBoundingClientRect();
        const maxX = Math.max(8, (rect?.width ?? 640) - 224);
        const maxY = Math.max(8, (rect?.height ?? 440) - 86);
        setHover({
          id: node,
          x: Math.max(8, Math.min(event.x + 12, maxX)),
          y: Math.max(8, Math.min(event.y + 12, maxY)),
        });
      });
      instance.on("leaveNode", () => {
        hoverIdRef.current = null;
        hoverNeighborsRef.current = EMPTY_NEIGHBORS;
        instance.scheduleRefresh();
        setHover(null);
      });
      instance.on("clickNode", ({ node }) => {
        selectNode(node, false);
      });
      instance.on("clickStage", () => {
        hoverIdRef.current = null;
        hoverNeighborsRef.current = EMPTY_NEIGHBORS;
        setHover(null);
        clearSelection();
      });
      instance.on("afterRender", updateLabels);

      if (typeof ResizeObserver !== "undefined") {
        resizeObserver = new ResizeObserver(() => {
          if (cancelled) return;
          instance.resize();
          instance.scheduleRefresh();
          window.requestAnimationFrame(() => {
            if (!cancelled) updateLabels();
          });
        });
        resizeObserver.observe(container);
      }

      setPhase("ready");
      window.requestAnimationFrame(() => {
        if (!cancelled) updateLabels();
      });
    };

    timer = window.setTimeout(() => {
      timer = undefined;
      if (cancelled) return;
      finish();
    }, 0);

    return () => {
      cancelled = true;
      if (timer !== undefined) window.clearTimeout(timer);
      resizeObserver?.disconnect();
      resizeObserver = null;
      for (const el of labelEls.values()) el.remove();
      labelEls.clear();
      if (focusRingRef.current) focusRingRef.current.style.display = "none";
      try {
        sigmaInstance?.kill();
      } catch {
        // ignore sigma teardown races
      }
      if (sigmaRef.current === sigmaInstance) sigmaRef.current = null;
      sigmaInstance = null;
    };
  }, [adjacency, clearSelection, data, layout, nodesById, palette, selectNode]);

  // Keep sigma's interaction state in sync when selection is driven from outside
  // the map (installed browser, remote results, audit findings).
  useEffect(() => {
    const current = interactionRef.current;
    if (current.selected === graphSelected) return;
    const neighborSet =
      graphSelected !== null
        ? (adjacencyRef.current.get(graphSelected) ?? EMPTY_NEIGHBORS)
        : EMPTY_NEIGHBORS;
    interactionRef.current = { ...current, selected: graphSelected, neighborSet };
    sigmaRef.current?.scheduleRefresh();
  }, [graphSelected]);

  const warnings = data?.warnings ?? [];
  const focusName = data?.focus?.name ?? null;
  const showLoadingOverlay = !data && !graphApi.error;
  const showErrorOverlay = !data && Boolean(graphApi.error);
  const noNodes = Boolean(data && data.nodes.length === 0);
  const graphInteractive = phase === "ready" && Boolean(data) && !noNodes;
  const canReset =
    path !== FULL_GRAPH_URL || Boolean(data?.focus) || Boolean(selectedName) || query.length > 0;

  const dismissSearch = useCallback(() => {
    setSearchOpen(false);
  }, []);

  const onSearchKeyDown = (event: React.KeyboardEvent<HTMLInputElement>) => {
    if (event.key === "Escape") {
      event.preventDefault();
      clearQuery();
      return;
    }
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setSearchOpen(true);
      setActiveMatch((current) => Math.min(current + 1, Math.max(0, matches.length - 1)));
      return;
    }
    if (event.key === "ArrowUp") {
      event.preventDefault();
      setSearchOpen(true);
      setActiveMatch((current) => Math.max(0, current - 1));
      return;
    }
    if (event.key === "Enter") {
      event.preventDefault();
      const pick = matches[activeIndex];
      if (pick) selectNode(pick.name, true);
    }
  };

  const zoomButtonClass =
    "flex h-6 min-w-6 items-center justify-center rounded-[2px] border border-edge bg-panel px-1.5 text-[10px] uppercase leading-none tracking-[0.08em] text-muted-foreground transition-colors hover:border-amber hover:text-amber disabled:cursor-not-allowed disabled:border-edge disabled:text-edge-bright";

  return (
    <div className="overflow-hidden rounded-[2px] border border-edge bg-panel-2">
      {/* Toolbar */}
      <div className="relative z-30 flex flex-wrap items-center gap-x-2.5 gap-y-1.5 border-b border-edge bg-panel-2 px-2.5 py-1.5">
        <span className="text-[10px] uppercase tracking-[0.16em] text-muted-foreground">
          dependency map
        </span>
        <span aria-hidden className="h-3 w-px bg-edge" />
        {data ? (
          <span className="text-[10px] tabular-nums text-fg">
            {data.counts.nodes} <span className="text-muted-foreground">nodes</span> ·{" "}
            {data.counts.edges} <span className="text-muted-foreground">edges</span>
            {data.counts.unresolved_deps > 0 ? (
              <span className="text-amber"> · {data.counts.unresolved_deps} unresolved</span>
            ) : null}
            {data.counts.truncated ? <span className="text-amber"> · truncated</span> : null}
          </span>
        ) : (
          <span className="text-[10px] text-muted-foreground">loading…</span>
        )}
        {data?.focus && focusName ? (
          <button
            type="button"
            onClick={() => selectNode(focusName, true)}
            disabled={!graphInteractive || !nodesById.has(focusName)}
            title={`Recenter and select focused package ${data.focus.name} (depth ${data.focus.depth})`}
            className="flex items-center gap-1 rounded-[2px] border border-amber bg-amber-soft px-1.5 py-0.5 text-[10px] leading-none tracking-[0.08em] text-amber transition-colors hover:bg-amber/20 disabled:cursor-not-allowed disabled:opacity-60"
          >
            <span aria-hidden>◎</span>
            <span className="uppercase">focus</span>
            <span aria-hidden>·</span>
            <span>{focusName}</span>
            <span className="text-amber/70">depth {data.focus.depth}</span>
          </button>
        ) : null}
        <span className="min-w-2 flex-1" />
        <div className="relative">
          <div className="flex h-6 w-[212px] items-center gap-1.5 rounded-[2px] border border-edge bg-bg px-2 focus-within:border-amber">
            <span aria-hidden className="text-[10px] text-amber">
              ›
            </span>
            <input
              aria-label="Search packages in the dependency map"
              value={query}
              onChange={(event) => handleQueryChange(event.target.value)}
              onKeyDown={onSearchKeyDown}
              onFocus={() => setSearchOpen(true)}
              onBlur={dismissSearch}
              disabled={!graphInteractive}
              spellCheck={false}
              autoComplete="off"
              maxLength={80}
              placeholder="search package…"
              className="h-full w-full bg-transparent text-[10px] text-fg outline-none placeholder:text-muted-foreground disabled:cursor-not-allowed disabled:text-edge-bright"
            />
            {query ? (
              <button
                type="button"
                aria-label="Clear package search"
                onMouseDown={(event) => {
                  event.preventDefault();
                  clearQuery();
                }}
                className="text-[10px] leading-none text-muted-foreground hover:text-fg"
              >
                ×
              </button>
            ) : null}
          </div>
          {searchOpen && graphInteractive && queryNorm.length > 0 ? (
            <div className="absolute left-0 top-full z-40 mt-1 w-[320px] rounded-[2px] border border-edge-bright bg-bg py-1">
              <div className="px-2 pb-0.5 text-[9px] uppercase tracking-[0.12em] text-muted-foreground/70">
                installed
              </div>
              {matches.length === 0 ? (
                <div className="px-2 py-1 text-[10px] text-muted-foreground">
                  no installed package matches “{query.trim()}”
                </div>
              ) : (
                matches.map((node, index) => (
                  <button
                    key={node.name}
                    type="button"
                    onMouseDown={(event) => {
                      event.preventDefault();
                      selectNode(node.name, true);
                    }}
                    onMouseEnter={() => setActiveMatch(index)}
                    className={
                      "flex w-full items-center gap-2 px-2 py-1 text-left text-[10px] " +
                      (index === activeIndex ? "bg-panel-2 text-amber" : "text-fg hover:bg-panel-2")
                    }
                  >
                    <span className="min-w-0 flex-1 truncate">{node.name}</span>
                    <span className="shrink-0 text-[9.5px] text-muted-foreground">
                      {communityLabelFor(palette, node)}
                    </span>
                    <span className="shrink-0 text-[9.5px] tabular-nums text-muted-foreground">
                      ←{node.required_by}
                    </span>
                  </button>
                ))
              )}
              <div className="mt-1 flex flex-wrap items-center gap-x-1.5 border-t border-edge px-2 pt-1 text-[9px] uppercase tracking-[0.12em] text-muted-foreground/70">
                <span>not installed</span>
                {remoteSearch.data ? (
                  <span className="normal-case tracking-[0.04em] text-muted-foreground/60">
                    · {remoteNotInstalled.length} result
                    {remoteNotInstalled.length === 1 ? "" : "s"}
                  </span>
                ) : null}
                {remoteMeta ? (
                  <span className="normal-case tracking-[0.04em] text-muted-foreground/60">
                    · {remoteMeta}
                  </span>
                ) : null}
              </div>
              {remoteSearch.error ? (
                <div className="px-2 py-1 text-[10px] leading-snug text-danger">
                  search failed: {remoteSearch.error}
                </div>
              ) : remotePending ? (
                <div className="px-2 py-1 text-[10px] text-muted-foreground">
                  searching {source}…
                </div>
              ) : remoteNotInstalled.length === 0 ? (
                <div className="px-2 py-1 text-[10px] text-muted-foreground">
                  {remoteSearch.data
                    ? `no non-installed matches in ${remoteSearch.data.source}`
                    : "—"}
                </div>
              ) : (
                <div className="no-scrollbar max-h-56 overflow-auto">
                  {remoteNotInstalled.map((pkg) => (
                    <button
                      key={`${pkg.name}-${pkg.version}-${pkg.repo ?? ""}`}
                      type="button"
                      onMouseDown={(event) => {
                        event.preventDefault();
                        pickRemote(pkg);
                      }}
                      title={pkg.description || pkg.name}
                      className="flex w-full items-center gap-2 px-2 py-1 text-left text-[10px] text-fg hover:bg-panel-2"
                    >
                      <span className="min-w-0 flex-1 truncate">{pkg.name}</span>
                      <span className="shrink-0 text-[9.5px] tabular-nums text-muted-foreground">
                        {pkg.version}
                      </span>
                      <span className="shrink-0 text-[9.5px] text-muted-foreground">
                        {pkg.repo ?? "—"}
                      </span>
                    </button>
                  ))}
                </div>
              )}
              {remoteWarnings.length > 0 ? (
                <div className="border-t border-edge px-2 py-1 text-[9.5px] leading-snug text-amber">
                  {remoteWarnings.join(" · ")}
                </div>
              ) : null}
              <div className="mt-0.5 border-t border-edge px-2 pt-1 text-[9px] uppercase tracking-[0.1em] text-muted-foreground">
                enter selects first installed match · click centres
              </div>
            </div>
          ) : null}
        </div>
        <div className="flex items-center gap-1">
          <button
            type="button"
            aria-label="Zoom out"
            title="Zoom out"
            disabled={!graphInteractive}
            onClick={() => void sigmaRef.current?.getCamera().zoomOut({ factor: 1.5, duration: 160 })}
            className={zoomButtonClass}
          >
            −
          </button>
          <button
            type="button"
            aria-label="Zoom in"
            title="Zoom in"
            disabled={!graphInteractive}
            onClick={() => void sigmaRef.current?.getCamera().zoomIn({ factor: 1.5, duration: 160 })}
            className={zoomButtonClass}
          >
            +
          </button>
          <button
            type="button"
            title="Fit graph to frame"
            disabled={!graphInteractive}
            onClick={fitView}
            className={zoomButtonClass}
          >
            fit
          </button>
          <button
            type="button"
            title="Clear selection, exit focus and reset the view"
            disabled={!canReset}
            onClick={resetGraph}
            className={
              "flex h-6 items-center justify-center rounded-[2px] border border-edge bg-panel px-2 text-[10px] uppercase leading-none tracking-[0.08em] text-muted-foreground transition-colors hover:border-amber hover:text-amber disabled:cursor-not-allowed disabled:border-edge disabled:text-edge-bright"
            }
          >
            reset
          </button>
        </div>
      </div>

      {/* Warnings / stale error strips */}
      {warnings.length > 0 ? (
        <div className="border-b border-amber bg-amber-soft px-2.5 py-1 text-[10px] leading-snug text-amber">
          {warnings.join(" · ")}
        </div>
      ) : null}
      {data && graphApi.error ? (
        <div className="border-b border-danger bg-danger-soft px-2.5 py-1 text-[10px] leading-snug text-danger">
          refresh failed: {graphApi.error}
        </div>
      ) : null}

      {/* Graph frame — opaque matte canvas */}
      <div className="relative h-[460px] w-full bg-[#1a1b1c]">
        <div
          ref={containerRef}
          className="absolute inset-0"
          style={{ backgroundColor: "#1a1b1c" }}
        />

        {/* Collision-checked HTML label overlay, anchored to graph coordinates;
            pointer-events-none so the map stays interactive. Positions are
            recomputed on zoom/pan/hover/selection/resize. */}
        <div
          ref={labelLayerRef}
          data-graph-labels="true"
          className="pointer-events-none absolute inset-0 z-10 overflow-hidden"
        />

        {/* Persistent focus halo — positioned from sigma's live viewport projection. */}
        <div
          ref={focusRingRef}
          aria-hidden
          className="pointer-events-none absolute left-0 top-0 z-[5] rounded-full"
          style={{
            display: "none",
            border: `1px solid ${FOCUS_RING_COLOR}`,
            boxShadow: "0 0 0 3px rgba(255, 176, 0, 0.12), 0 0 12px rgba(255, 176, 0, 0.2)",
          }}
        />

        {showLoadingOverlay ? (
          <div className="absolute inset-0 z-10 flex flex-col items-center justify-center gap-2 bg-bg px-4 text-center">
            <span className="flex gap-1" aria-hidden>
              <span className="h-1.5 w-4 animate-pulse bg-amber" />
              <span className="h-1.5 w-4 animate-pulse bg-amber [animation-delay:160ms]" />
              <span className="h-1.5 w-4 animate-pulse bg-amber [animation-delay:320ms]" />
            </span>
            <span className="text-[11px] uppercase tracking-[0.18em] text-amber">loading dependency map</span>
            <span className="text-[10px] text-muted-foreground">archctl packages graph</span>
          </div>
        ) : null}

        {showErrorOverlay ? (
          <div className="absolute inset-0 z-10 flex flex-col items-center justify-center gap-2 bg-bg px-4 text-center">
            <span className="text-[11px] uppercase tracking-[0.18em] text-danger">
              dependency map unavailable
            </span>
            <span className="max-w-[520px] text-[10px] leading-snug text-muted-foreground">
              {graphApi.error}
            </span>
            <span className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => graphApi.refresh()}
                className="rounded-[2px] border border-amber bg-amber-soft px-2 py-1 text-[10px] uppercase tracking-[0.1em] text-amber hover:border-amber"
              >
                retry
              </button>
              <button
                type="button"
                onClick={resetGraph}
                className="rounded-[2px] border border-edge bg-panel px-2 py-1 text-[10px] uppercase tracking-[0.1em] text-muted-foreground hover:border-amber hover:text-amber"
              >
                reset
              </button>
            </span>
          </div>
        ) : null}

        {noNodes ? (
          <div className="absolute inset-0 z-10 flex flex-col items-center justify-center gap-2 bg-bg px-4 text-center">
            <span className="text-[11px] uppercase tracking-[0.18em] text-muted-foreground">
              {data?.focus ? "no package in focus" : "no installed packages"}
            </span>
            <span className="text-[10px] text-muted-foreground">
              {data?.focus
                ? `nothing installed matches ${data.focus.name}`
                : "pacman local database reported no packages"}
            </span>
            {data?.focus ? (
              <button
                type="button"
                onClick={resetGraph}
                className="rounded-[2px] border border-amber bg-amber-soft px-2 py-1 text-[10px] uppercase tracking-[0.1em] text-amber"
              >
                reset view
              </button>
            ) : null}
          </div>
        ) : null}

        {data && !noNodes && phase === "layout" ? (
          <div className="absolute inset-0 z-10 flex flex-col items-center justify-center gap-2 bg-bg px-4 text-center">
            <span className="flex gap-1" aria-hidden>
              <span className="h-1.5 w-4 animate-pulse bg-amber" />
              <span className="h-1.5 w-4 animate-pulse bg-amber [animation-delay:160ms]" />
              <span className="h-1.5 w-4 animate-pulse bg-amber [animation-delay:320ms]" />
            </span>
            <span className="text-[11px] uppercase tracking-[0.18em] text-amber">
              laying out graph
            </span>
            <span className="text-[10px] text-muted-foreground">
              {data.counts.nodes} nodes · {data.counts.edges} edges · force layout
            </span>
          </div>
        ) : null}

        {data && !noNodes && phase === "no-webgl" ? (
          <div className="absolute inset-0 z-10 flex flex-col items-center justify-center gap-2 bg-bg px-4 text-center">
            <span className="text-[11px] uppercase tracking-[0.18em] text-amber">
              webgl2 unavailable
            </span>
            <span className="max-w-[520px] text-[10px] leading-snug text-muted-foreground">
              The dependency map needs WebGL2 to render {data.counts.nodes} nodes and{" "}
              {data.counts.edges} edges. Enable hardware acceleration or open this panel in a
              WebGL2-capable browser.
            </span>
          </div>
        ) : null}

        {data && !noNodes && phase === "error" ? (
          <div className="absolute inset-0 z-10 flex flex-col items-center justify-center gap-2 bg-bg px-4 text-center">
            <span className="text-[11px] uppercase tracking-[0.18em] text-danger">
              could not render dependency map
            </span>
            <span className="max-w-[520px] text-[10px] leading-snug text-muted-foreground">
              {renderError ?? "unknown renderer error"}
            </span>
            <button
              type="button"
              onClick={() => graphApi.refresh()}
              className="rounded-[2px] border border-amber bg-amber-soft px-2 py-1 text-[10px] uppercase tracking-[0.1em] text-amber"
            >
              retry
            </button>
          </div>
        ) : null}

        {hover && hoverNode && phase === "ready" ? (
          <div
            className="pointer-events-none absolute z-20 w-[212px] rounded-[2px] border border-edge-bright bg-panel-2 px-2 py-1.5"
            style={{ left: hover.x, top: hover.y }}
          >
            <div className="truncate text-[11px] font-semibold text-fg">{hoverNode.name}</div>
            <div className="truncate text-[10px] text-muted-foreground">
              {hoverNode.version} · {communityLabelFor(palette, hoverNode)}
            </div>
            <div className="mt-0.5 text-[10px] tabular-nums text-muted-foreground">
              {hoverNode.depends} depends → · ← {hoverNode.required_by} required by
            </div>
          </div>
        ) : null}
      </div>

      {/* Community legend — real Louvain communities, no generic "other" bucket. */}
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-edge bg-panel px-2.5 py-1.5 text-[10px]">
        <span className="uppercase tracking-[0.14em] text-muted-foreground">communities</span>
        {palette.named.length === 0 ? (
          <span className="text-muted-foreground">—</span>
        ) : null}
        {palette.named.map((cluster) => (
          <span
            key={cluster.name}
            className="flex items-center gap-1.5 text-fg"
            title={`${cluster.name} community · ${cluster.count} packages · ${humanBytes(cluster.bytes)}`}
          >
            <span
              aria-hidden
              className="inline-block h-2 w-2 shrink-0 rounded-full"
              style={{ backgroundColor: cluster.color }}
            />
            <span className="max-w-[140px] truncate">{cluster.name}</span>
            <span className="tabular-nums text-muted-foreground">{cluster.count}</span>
          </span>
        ))}
        <span className="min-w-2 flex-1" />
        <span className="text-[9.5px] text-muted-foreground">
          colour = community · size = degree · hover for details · click to trace edges
        </span>
      </div>

      {/* Detail strip */}
      {selectedNode ? (
        <div className="border-t border-edge bg-panel-2 px-2.5 py-2">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
            <span className="flex items-center gap-1.5">
              <span
                aria-hidden
                className="inline-block h-2.5 w-2.5 shrink-0 rounded-full"
                style={{ backgroundColor: communityColorFor(palette, selectedNode.name) }}
              />
              <span className="text-[12px] font-semibold text-fg">{selectedNode.name}</span>
            </span>
            <span className="text-[10px] tabular-nums text-muted-foreground">{selectedNode.version}</span>
            <span className="border border-edge-bright bg-bg px-1.5 py-0.5 text-[10px] leading-none text-fg">
              {selectedNode.repo}
            </span>
            <span className="border border-edge bg-panel px-1.5 py-0.5 text-[10px] leading-none text-muted-foreground">
              community {communityLabelFor(palette, selectedNode)}
            </span>
            <span className="border border-edge bg-panel px-1.5 py-0.5 text-[10px] leading-none text-muted-foreground">
              {selectedNode.explicit ? "explicit" : "installed as dep"}
            </span>
            <span className="text-[10px] tabular-nums text-fg">{humanBytes(selectedNode.bytes)}</span>
            <span className="min-w-2 flex-1" />
            <span className="flex items-center gap-1.5">
              <button
                type="button"
                disabled={data?.focus?.name === selectedNode.name}
                onClick={() => focusNode(selectedNode)}
                title={
                  data?.focus?.name === selectedNode.name
                    ? "already focused on this package"
                    : "Re-fetch the graph focused on this package (depth 1)"
                }
                className="rounded-[2px] border border-amber bg-amber-soft px-2 py-1 text-[10px] uppercase leading-none tracking-[0.1em] text-amber transition-colors hover:border-amber disabled:cursor-not-allowed disabled:border-edge disabled:bg-panel disabled:text-edge-bright"
              >
                {data?.focus?.name === selectedNode.name ? "focused" : "focus"}
              </button>
              <button
                type="button"
                onClick={clearSelection}
                className="rounded-[2px] border border-edge bg-panel px-2 py-1 text-[10px] uppercase leading-none tracking-[0.1em] text-muted-foreground transition-colors hover:border-amber hover:text-amber"
              >
                clear
              </button>
            </span>
          </div>
        </div>
      ) : selectedName ? (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 border-t border-edge bg-panel-2 px-2.5 py-1.5 text-[10px] text-muted-foreground">
          <span className="text-fg">{selectedName}</span>
          <span>not shown in this map view</span>
          <span className="min-w-2 flex-1" />
          <button
            type="button"
            onClick={clearSelection}
            className="rounded-[2px] border border-edge bg-panel px-2 py-1 text-[10px] uppercase leading-none tracking-[0.1em] text-muted-foreground transition-colors hover:border-amber hover:text-amber"
          >
            clear
          </button>
        </div>
      ) : (
        <div className="border-t border-edge bg-panel-2 px-2.5 py-1.5 text-[10px] leading-snug text-muted-foreground">
          Click a node to highlight its direct dependencies and dependants. Use the search box to
          find a package, or focus a node to open its depth-1 ego network.
        </div>
      )}
    </div>
  );
}

export default PackageGraph;
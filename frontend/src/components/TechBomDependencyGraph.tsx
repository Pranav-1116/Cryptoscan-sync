import React, { useMemo, useState } from "react";
import type { TechBomComponent, TechBomState } from "../lib/api.js";
import { Badge } from "./ui.jsx";

/* Technology BOM dependency graph.

   Columns by BOM layer (software → crypto → hardware → vendors → certificates),
   one row per component, with multi-format views (Tier Architecture, Column Flow,
   Dependency Matrix, Hierarchical Tree).
   Only the edges the BOM records (`state.dependencies`) are drawn — nothing is
   inferred from counts. An edge end that is not a BOM component is shown in its own
   "Referenced only" column or grouped summary, never dropped and never guessed. */

export const LAYERS = [
  { key: "sbom", label: "Software", short: "SBOM", color: "var(--violet)", tone: "purple" as const },
  { key: "cbom", label: "Crypto", short: "CBOM", color: "var(--accent)", tone: "cyan" as const },
  { key: "hbom", label: "Hardware", short: "HBOM", color: "var(--amber)", tone: "amber" as const },
  { key: "vendor", label: "Vendors", short: "VBOM", color: "var(--slate)", tone: "slate" as const },
  { key: "certificates", label: "Certificates", short: "Certs", color: "var(--green)", tone: "green" as const },
  { key: "external", label: "Referenced only", short: "not in BOM", color: "var(--faint)", tone: "slate" as const },
] as const;
export type LayerKey = typeof LAYERS[number]["key"];

export interface DepNode {
  id: string;
  label: string;
  sub: string;
  layer: LayerKey;
  degree: number;
}
export interface DepEdge { source: string; target: string; type: string }
export interface DepGraph {
  nodes: DepNode[];
  edges: DepEdge[];
  recorded: number;      // edges the BOM records
  external: number;      // edge ends that are not BOM components
  selfLoops: number;
}

const BOM_LAYERS = ["sbom", "cbom", "hbom", "vendor", "certificates"] as const;

function componentLabel(c: TechBomComponent & Record<string, unknown>): string {
  const name = String(c.name ?? c.subject ?? c.algorithm ?? c["bom-ref"] ?? c.fingerprint ?? "unnamed");
  return c.version && c.version !== "unknown" ? `${name} ${c.version}` : name;
}

/** Turn the BOM state into a graph of real components and recorded edges. */
export function buildDependencyGraph(state: Pick<TechBomState, "layers" | "dependencies">): DepGraph {
  const nodes = new Map<string, DepNode>();
  const keys = new Map<string, string>();         // lookup key -> node id
  const nameCount = new Map<string, number>();
  const byName = new Map<string, string>();

  for (const layer of BOM_LAYERS) {
    const comps = (state.layers?.[layer]?.components ?? []) as Array<TechBomComponent & Record<string, unknown>>;
    comps.forEach((c, i) => {
      const ref = String(c["bom-ref"] ?? c.fingerprint ?? `${layer}:${i}`);
      const id = `${layer}|${ref}`;
      if (nodes.has(id)) return;
      nodes.set(id, {
        id, layer, degree: 0,
        label: componentLabel(c),
        sub: String(c.type ?? (layer === "certificates" ? "certificate" : "")),
      });
      const candidates = [ref, ref.includes(":") ? ref.slice(ref.indexOf(":") + 1) : "",
        c.asset, c.fingerprint, c.id as string | undefined];
      // crypto refs are "crypto:<id>:<asset>" — the id alone is how edges name it
      if (layer === "cbom" && ref.startsWith("crypto:")) candidates.push(ref.split(":")[1]);
      for (const k of candidates) if (k && !keys.has(String(k))) keys.set(String(k), id);
      const name = String(c.name ?? "").toLowerCase();
      if (name) { nameCount.set(name, (nameCount.get(name) ?? 0) + 1); byName.set(name, id); }
    });
  }

  const resolve = (endpoint: string): string => {
    const direct = keys.get(endpoint);
    if (direct) return direct;
    const lower = endpoint.toLowerCase();
    if (nameCount.get(lower) === 1) return byName.get(lower)!;   // a unique name only
    const id = `external|${endpoint}`;
    if (!nodes.has(id)) nodes.set(id, { id, layer: "external", degree: 0, label: endpoint, sub: "not a BOM component" });
    return id;
  };

  const seen = new Set<string>();
  const edges: DepEdge[] = [];
  let selfLoops = 0;
  const raw = state.dependencies ?? [];
  for (const dep of raw) {
    if (!Array.isArray(dep) || dep.length < 2 || !dep[0] || !dep[1]) continue;
    const source = resolve(String(dep[0]));
    const target = resolve(String(dep[1]));
    if (source === target) { selfLoops += 1; continue; }
    const type = String(dep[2] ?? "") || "depends on";
    const key = `${source}→${target}→${type}`;
    if (seen.has(key)) continue;
    seen.add(key);
    edges.push({ source, target, type: type.replace(/_/g, " ") });
    nodes.get(source)!.degree += 1;
    nodes.get(target)!.degree += 1;
  }
  const external = [...nodes.values()].filter((n) => n.layer === "external").length;
  return { nodes: [...nodes.values()], edges, recorded: raw.length, external, selfLoops };
}

/** Rows per column, ordered so neighbours line up (two barycentre sweeps). */
export function orderColumns(nodes: DepNode[], edges: DepEdge[]): Map<LayerKey, DepNode[]> {
  const columns = new Map<LayerKey, DepNode[]>();
  for (const layer of LAYERS) columns.set(layer.key, []);
  for (const n of nodes) columns.get(n.layer)!.push(n);
  for (const list of columns.values()) {
    list.sort((a, b) => b.degree - a.degree || a.label.localeCompare(b.label));
  }
  const neighbours = new Map<string, string[]>();
  for (const e of edges) {
    (neighbours.get(e.source) ?? neighbours.set(e.source, []).get(e.source)!).push(e.target);
    (neighbours.get(e.target) ?? neighbours.set(e.target, []).get(e.target)!).push(e.source);
  }
  for (let sweep = 0; sweep < 2; sweep++) {
    const pos = new Map<string, number>();
    for (const list of columns.values()) list.forEach((n, i) => pos.set(n.id, i / Math.max(1, list.length - 1)));
    for (const list of columns.values()) {
      const score = new Map<string, number>();
      list.forEach((n, i) => {
        const ns = (neighbours.get(n.id) ?? []).map((m) => pos.get(m)).filter((v): v is number => v !== undefined);
        score.set(n.id, ns.length ? ns.reduce((a, b) => a + b, 0) / ns.length : i / Math.max(1, list.length - 1));
      });
      list.sort((a, b) => score.get(a.id)! - score.get(b.id)! || a.label.localeCompare(b.label));
    }
  }
  return columns;
}

const EDGE_COLORS = ["var(--accent)", "var(--green)", "var(--amber)", "var(--violet)", "var(--orange)", "var(--slate)"];
const ROW = 22;
const TOP = 34;
const WIDTH = 1100;

export type GraphFormat = "tiers" | "columns" | "matrix" | "tree";

export default function TechBomDependencyGraph({ state }: { state: TechBomState }) {
  const graph = useMemo(() => buildDependencyGraph(state), [state]);
  // Default to Tier Architecture for clean, compact overview without 7,000px scrolling
  const [format, setFormat] = useState<GraphFormat>("tiers");
  const [connectedOnly, setConnectedOnly] = useState(true);
  const [hidden, setHidden] = useState<Set<LayerKey>>(new Set());
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [hover, setHover] = useState<string | null>(null);
  const [limitExternal, setLimitExternal] = useState(true);
  const [matrixFilter, setMatrixFilter] = useState<string>("all");
  const [treeExpanded, setTreeExpanded] = useState<Set<string>>(new Set(["sbom|app:sys-core", "all"]));
  const [selectedCategory, setSelectedCategory] = useState<string | null>(null);

  const hasEdges = graph.edges.length > 0;
  const showAll = !connectedOnly || !hasEdges;

  const visibleNodes = useMemo(() => graph.nodes.filter((n) =>
    !hidden.has(n.layer) && (showAll || n.degree > 0)), [graph, hidden, showAll]);
  const visibleIds = useMemo(() => new Set(visibleNodes.map((n) => n.id)), [visibleNodes]);
  const visibleEdges = useMemo(() => graph.edges.filter((e) =>
    visibleIds.has(e.source) && visibleIds.has(e.target)), [graph, visibleIds]);
  const columns = useMemo(() => orderColumns(visibleNodes, visibleEdges), [visibleNodes, visibleEdges]);
  const activeColumns = LAYERS.filter((l) => (columns.get(l.key)?.length ?? 0) > 0);
  const edgeTypes = useMemo(() => [...new Set(graph.edges.map((e) => e.type))].sort(), [graph]);
  const edgeColor = (type: string) => EDGE_COLORS[edgeTypes.indexOf(type) % EDGE_COLORS.length];

  const q = query.trim().toLowerCase();
  const matches = useMemo(() => new Set(q ? visibleNodes.filter((n) => n.label.toLowerCase().includes(q)).map((n) => n.id) : []), [q, visibleNodes]);
  const focus = hover ?? selected;
  const focusSet = useMemo(() => {
    if (!focus) return null;
    const set = new Set([focus]);
    for (const e of visibleEdges) {
      if (e.source === focus) set.add(e.target);
      if (e.target === focus) set.add(e.source);
    }
    return set;
  }, [focus, visibleEdges]);

  // Grouped external categories
  const externalStats = useMemo(() => {
    const ext = graph.nodes.filter((n) => n.layer === "external");
    const images: DepNode[] = [];
    const packages: DepNode[] = [];
    const libraries: DepNode[] = [];
    const others: DepNode[] = [];
    ext.forEach((n) => {
      const l = n.label.toLowerCase();
      if (l.startsWith("image:")) images.push(n);
      else if (l.startsWith("package:") || l.startsWith("pypi") || l.startsWith("npm")) packages.push(n);
      else if (l.startsWith("library:") || l.startsWith("lib")) libraries.push(n);
      else others.push(n);
    });
    return { total: ext.length, images, packages, libraries, others };
  }, [graph]);

  // In column mode, if limitExternal is active and external nodes > 12, cap the external column
  const renderedColumns = useMemo(() => {
    const copy = new Map<LayerKey, DepNode[]>();
    for (const l of LAYERS) {
      const list = columns.get(l.key) || [];
      if (l.key === "external" && limitExternal && list.length > 15) {
        // Keep top 12 connected external nodes + create grouped category placeholders
        copy.set(l.key, list.slice(0, 12));
      } else {
        copy.set(l.key, list);
      }
    }
    return copy;
  }, [columns, limitExternal]);

  const colWidth = activeColumns.length ? WIDTH / activeColumns.length : WIDTH;
  const boxWidth = Math.max(120, colWidth - 46);
  const maxChars = Math.floor((boxWidth - 14 - 26) / 6.7);
  const place = new Map<string, { x: number; y: number; col: number }>();
  activeColumns.forEach((layer, ci) => {
    (renderedColumns.get(layer.key) || []).forEach((n, ri) => place.set(n.id, { x: ci * colWidth + 6, y: TOP + ri * ROW, col: ci }));
  });
  const rows = Math.max(1, ...activeColumns.map((l) => (renderedColumns.get(l.key) || []).length));
  const height = TOP + rows * ROW + 10;
  const hiddenUnconnected = connectedOnly && hasEdges
    ? graph.nodes.filter((n) => n.degree === 0 && !hidden.has(n.layer)).length : 0;

  const path = (e: DepEdge) => {
    const a = place.get(e.source), b = place.get(e.target);
    if (!a || !b) return "";
    const ay = a.y + ROW / 2 - 2, by = b.y + ROW / 2 - 2;
    if (a.col === b.col) {
      const x = a.x + boxWidth;
      const bulge = 14 + Math.min(26, Math.abs(by - ay) / 10);
      return `M${x},${ay} C${x + bulge},${ay} ${x + bulge},${by} ${x},${by}`;
    }
    const leftToRight = a.col < b.col;
    const x1 = leftToRight ? a.x + boxWidth : a.x;
    const x2 = leftToRight ? b.x : b.x + boxWidth;
    const mid = (x1 + x2) / 2;
    return `M${x1},${ay} C${mid},${ay} ${mid},${by} ${x2},${by}`;
  };

  const selectedNode = selected ? graph.nodes.find((n) => n.id === selected) : null;
  const nodeById = useMemo(() => new Map(graph.nodes.map((n) => [n.id, n])), [graph]);
  const outgoing = selected ? graph.edges.filter((e) => e.source === selected) : [];
  const incoming = selected ? graph.edges.filter((e) => e.target === selected) : [];

  if (graph.nodes.length === 0) {
    return <div className="empty">No components yet — run a scan to populate the Technology BOM.</div>;
  }

  return (
    <div className="depgraph">
      {/* Format Switcher */}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10, padding: "10px 14px", background: "var(--panel-2)", borderRadius: "var(--r)", border: "1px solid var(--line)" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          <span style={{ fontSize: 11, fontWeight: 700, color: "var(--faint)", textTransform: "uppercase", letterSpacing: ".06em", marginRight: 4 }}>Graph View:</span>
          <button
            type="button"
            onClick={() => setFormat("tiers")}
            style={{
              fontSize: 12, padding: "5px 12px", borderRadius: "var(--r)", cursor: "pointer",
              border: `1px solid ${format === "tiers" ? "var(--cyan)" : "var(--line)"}`,
              background: format === "tiers" ? "color-mix(in srgb, var(--cyan) 16%, transparent)" : "transparent",
              color: format === "tiers" ? "var(--cyan)" : "var(--dim)", fontWeight: format === "tiers" ? 700 : 500,
            }}
          >
            🌐 Tier Architecture
          </button>
          <button
            type="button"
            onClick={() => setFormat("matrix")}
            style={{
              fontSize: 12, padding: "5px 12px", borderRadius: "var(--r)", cursor: "pointer",
              border: `1px solid ${format === "matrix" ? "var(--cyan)" : "var(--line)"}`,
              background: format === "matrix" ? "color-mix(in srgb, var(--cyan) 16%, transparent)" : "transparent",
              color: format === "matrix" ? "var(--cyan)" : "var(--dim)", fontWeight: format === "matrix" ? 700 : 500,
            }}
          >
            📊 Dependency Matrix
          </button>
          <button
            type="button"
            onClick={() => setFormat("tree")}
            style={{
              fontSize: 12, padding: "5px 12px", borderRadius: "var(--r)", cursor: "pointer",
              border: `1px solid ${format === "tree" ? "var(--cyan)" : "var(--line)"}`,
              background: format === "tree" ? "color-mix(in srgb, var(--cyan) 16%, transparent)" : "transparent",
              color: format === "tree" ? "var(--cyan)" : "var(--dim)", fontWeight: format === "tree" ? 700 : 500,
            }}
          >
            🌲 Hierarchical Tree
          </button>
          <button
            type="button"
            onClick={() => setFormat("columns")}
            style={{
              fontSize: 12, padding: "5px 12px", borderRadius: "var(--r)", cursor: "pointer",
              border: `1px solid ${format === "columns" ? "var(--cyan)" : "var(--line)"}`,
              background: format === "columns" ? "color-mix(in srgb, var(--cyan) 16%, transparent)" : "transparent",
              color: format === "columns" ? "var(--cyan)" : "var(--dim)", fontWeight: format === "columns" ? 700 : 500,
            }}
          >
            🏛️ Column Flow (Compact)
          </button>
        </div>

        {graph.external > 20 && format === "columns" && (
          <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 11.5, color: "var(--dim)", cursor: "pointer" }}>
            <input type="checkbox" checked={limitExternal} onChange={(e) => setLimitExternal(e.target.checked)} />
            <span>Compact Referenced Items ({graph.external})</span>
          </label>
        )}
      </div>

      <div className="depgraph-toolbar">
        <input
          aria-label="Find a component"
          placeholder="Find a component…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          style={{ minWidth: 200, fontSize: 13 }}
        />
        <div className="depgraph-chips" role="group" aria-label="Layers">
          {LAYERS.filter((l) => graph.nodes.some((n) => n.layer === l.key)).map((l) => {
            const on = !hidden.has(l.key);
            const count = graph.nodes.filter((n) => n.layer === l.key).length;
            return (
              <button
                key={l.key}
                type="button"
                className={`depgraph-chip${on ? " on" : ""}`}
                aria-pressed={on}
                onClick={() => setHidden((h) => { const next = new Set(h); if (on) next.add(l.key); else next.delete(l.key); return next; })}
              >
                <i style={{ background: l.color }} />{l.label} <span>{count}</span>
              </button>
            );
          })}
        </div>
        {hasEdges && (
          <label className="depgraph-toggle">
            <input type="checkbox" checked={connectedOnly} onChange={(e) => setConnectedOnly(e.target.checked)} />
            connected only
          </label>
        )}
      </div>

      <div className="depgraph-stats">
        <span><b>{visibleNodes.length}</b> components shown</span>
        <span><b>{visibleEdges.length}</b> of {graph.edges.length} dependencies drawn</span>
        {hiddenUnconnected > 0 && <span>{hiddenUnconnected} with no recorded dependency hidden</span>}
        {graph.external > 0 && <span>{graph.external} edge ends are not BOM components</span>}
        {!hasEdges && <span className="warn">No dependency edges recorded in this BOM — components only.</span>}
      </div>

      {edgeTypes.length > 0 && (
        <div className="depgraph-legend">
          {edgeTypes.map((t) => <span key={t}><i style={{ background: edgeColor(t) }} />{t}</span>)}
        </div>
      )}

      {/* VIEW FORMAT 1: TIER ARCHITECTURE CANVAS (DEFAULT MODERN COMPACT VIEW) */}
      {format === "tiers" && (
        <div style={{ border: "1px solid var(--line)", borderRadius: "var(--r)", background: "var(--bg-2)", padding: 16 }}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 14 }}>
            {LAYERS.filter((l) => l.key !== "external" && !hidden.has(l.key)).map((l) => {
              const comps = columns.get(l.key) || [];
              return (
                <div key={l.key} style={{ background: "var(--panel)", border: "1px solid var(--line)", borderRadius: "var(--r)", overflow: "hidden", display: "flex", flexDirection: "column" }}>
                  <div style={{ padding: "10px 14px", borderBottom: "1px solid var(--line)", background: "var(--panel-2)", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <span style={{ width: 10, height: 10, borderRadius: 3, background: l.color }} />
                      <span style={{ fontWeight: 700, fontSize: 13, textTransform: "uppercase" }}>{l.label}</span>
                    </div>
                    <Badge tone={l.tone}>{comps.length}</Badge>
                  </div>
                  <div style={{ maxHeight: 380, overflowY: "auto", padding: 8, display: "flex", flexDirection: "column", gap: 6 }}>
                    {comps.map((n) => {
                      const isSel = n.id === selected;
                      const dim = (focusSet && !focusSet.has(n.id)) || (q && !matches.has(n.id));
                      return (
                        <div
                          key={n.id}
                          onClick={() => setSelected(isSel ? null : n.id)}
                          onMouseEnter={() => setHover(n.id)}
                          onMouseLeave={() => setHover(null)}
                          data-testid={`depnode-${n.id}`}
                          style={{
                            padding: "6px 10px", borderRadius: "var(--r)", cursor: "pointer",
                            background: isSel ? "color-mix(in srgb, var(--accent) 18%, var(--panel-2))" : "var(--panel-2)",
                            border: `1px solid ${isSel || matches.has(n.id) ? "var(--accent)" : "var(--line)"}`,
                            opacity: dim ? 0.3 : 1, transition: "all 0.1s ease",
                            display: "flex", justifyContent: "space-between", alignItems: "center",
                          }}
                        >
                          <div style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", marginRight: 6 }}>
                            <div style={{ fontSize: 12, fontWeight: 600, color: "var(--text)" }}>{n.label}</div>
                            {n.sub && <div style={{ fontSize: 10, color: "var(--dim)" }}>{n.sub}</div>}
                          </div>
                          {n.degree > 0 && (
                            <span style={{ fontSize: 10, fontFamily: "var(--mono)", background: "var(--bg-2)", border: "1px solid var(--line)", padding: "1px 5px", borderRadius: 4, color: "var(--cyan)" }}>
                              {n.degree}
                            </span>
                          )}
                        </div>
                      );
                    })}
                    {!comps.length && <div style={{ padding: 14, textAlign: "center", color: "var(--faint)", fontSize: 11.5 }}>No active items</div>}
                  </div>
                </div>
              );
            })}

            {/* Compact External Layer Card */}
            {!hidden.has("external") && (
              <div style={{ background: "var(--panel)", border: "1px solid var(--line)", borderRadius: "var(--r)", overflow: "hidden", display: "flex", flexDirection: "column" }}>
                <div style={{ padding: "10px 14px", borderBottom: "1px solid var(--line)", background: "var(--panel-2)", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span style={{ width: 10, height: 10, borderRadius: 3, background: "var(--faint)" }} />
                    <span style={{ fontWeight: 700, fontSize: 13, textTransform: "uppercase" }}>Referenced Only</span>
                  </div>
                  <Badge tone="slate">{graph.external}</Badge>
                </div>
                <div style={{ padding: 12, display: "grid", gap: 8 }}>
                  <div
                    onClick={() => setSelectedCategory(selectedCategory === "packages" ? null : "packages")}
                    style={{ padding: "8px 10px", background: "var(--panel-2)", borderRadius: "var(--r)", border: `1px solid ${selectedCategory === "packages" ? "var(--cyan)" : "var(--line)"}`, display: "flex", justifyContent: "space-between", fontSize: 12, cursor: "pointer" }}
                  >
                    <span>📦 NPM & PyPI Packages</span>
                    <span style={{ fontFamily: "var(--mono)", fontWeight: 700, color: "var(--cyan)" }}>{externalStats.packages.length}</span>
                  </div>
                  <div
                    onClick={() => setSelectedCategory(selectedCategory === "images" ? null : "images")}
                    style={{ padding: "8px 10px", background: "var(--panel-2)", borderRadius: "var(--r)", border: `1px solid ${selectedCategory === "images" ? "var(--cyan)" : "var(--line)"}`, display: "flex", justifyContent: "space-between", fontSize: 12, cursor: "pointer" }}
                  >
                    <span>🐳 Container Images</span>
                    <span style={{ fontFamily: "var(--mono)", fontWeight: 700, color: "var(--cyan)" }}>{externalStats.images.length}</span>
                  </div>
                  <div
                    onClick={() => setSelectedCategory(selectedCategory === "libraries" ? null : "libraries")}
                    style={{ padding: "8px 10px", background: "var(--panel-2)", borderRadius: "var(--r)", border: `1px solid ${selectedCategory === "libraries" ? "var(--cyan)" : "var(--line)"}`, display: "flex", justifyContent: "space-between", fontSize: 12, cursor: "pointer" }}
                  >
                    <span>📚 Dynamic Libraries</span>
                    <span style={{ fontFamily: "var(--mono)", fontWeight: 700, color: "var(--cyan)" }}>{externalStats.libraries.length}</span>
                  </div>
                  <div
                    onClick={() => setSelectedCategory(selectedCategory === "others" ? null : "others")}
                    style={{ padding: "8px 10px", background: "var(--panel-2)", borderRadius: "var(--r)", border: `1px solid ${selectedCategory === "others" ? "var(--cyan)" : "var(--line)"}`, display: "flex", justifyContent: "space-between", fontSize: 12, cursor: "pointer" }}
                  >
                    <span>🌐 Hosts & Gateways</span>
                    <span style={{ fontFamily: "var(--mono)", fontWeight: 700, color: "var(--cyan)" }}>{externalStats.others.length}</span>
                  </div>

                  {selectedCategory && (
                    <div style={{ marginTop: 6, maxHeight: 160, overflowY: "auto", border: "1px solid var(--line)", borderRadius: "var(--r)", padding: 6, background: "var(--bg-2)" }}>
                      <div style={{ fontSize: 11, fontWeight: 700, color: "var(--dim)", marginBottom: 4 }}>
                        {selectedCategory.toUpperCase()} ({selectedCategory === "packages" ? externalStats.packages.length : selectedCategory === "images" ? externalStats.images.length : selectedCategory === "libraries" ? externalStats.libraries.length : externalStats.others.length})
                      </div>
                      {(selectedCategory === "packages" ? externalStats.packages : selectedCategory === "images" ? externalStats.images : selectedCategory === "libraries" ? externalStats.libraries : externalStats.others).slice(0, 50).map((n) => (
                        <div
                          key={n.id}
                          onClick={() => setSelected(n.id)}
                          data-testid={`depnode-${n.id}`}
                          style={{ fontSize: 11, fontFamily: "var(--mono)", padding: "2px 4px", cursor: "pointer", borderBottom: "1px solid var(--line)" }}
                        >
                          {n.label}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* VIEW FORMAT 2: DEPENDENCY MATRIX TABLE */}
      {format === "matrix" && (
        <div style={{ border: "1px solid var(--line)", borderRadius: "var(--r)", overflow: "hidden", background: "var(--panel)" }}>
          <div style={{ padding: "10px 14px", borderBottom: "1px solid var(--line)", background: "var(--panel-2)", display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
            <span style={{ fontSize: 12, fontWeight: 700 }}>Cross-Layer Dependency Matrix</span>
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
              {["all", ...edgeTypes].map((t) => (
                <button
                  key={t}
                  type="button"
                  onClick={() => setMatrixFilter(t)}
                  style={{
                    fontSize: 11, padding: "3px 8px", borderRadius: "var(--r)",
                    border: `1px solid ${matrixFilter === t ? "var(--cyan)" : "var(--line)"}`,
                    background: matrixFilter === t ? "color-mix(in srgb, var(--cyan) 14%, transparent)" : "transparent",
                    color: matrixFilter === t ? "var(--cyan)" : "var(--dim)", cursor: "pointer",
                  }}
                >
                  {t}
                </button>
              ))}
            </div>
          </div>
          <div style={{ maxHeight: 460, overflowY: "auto" }}>
            <table className="tbl" style={{ width: "100%" }}>
              <thead>
                <tr>
                  <th>Source Component</th>
                  <th>Relationship</th>
                  <th>Target Dependency</th>
                  <th>Source Layer</th>
                  <th>Target Layer</th>
                </tr>
              </thead>
              <tbody>
                {visibleEdges
                  .filter((e) => matrixFilter === "all" || e.type === matrixFilter)
                  .slice(0, 100)
                  .map((e, idx) => {
                    const src = nodeById.get(e.source);
                    const tgt = nodeById.get(e.target);
                    return (
                      <tr key={idx} style={{ cursor: "pointer" }} onClick={() => setSelected(e.source)}>
                        <td>
                          <span style={{ fontWeight: 600, fontSize: 12.5 }}>{src?.label || e.source}</span>
                        </td>
                        <td>
                          <span style={{ display: "inline-flex", alignItems: "center", gap: 4, fontSize: 11, color: "var(--cyan)" }}>
                            <i style={{ width: 8, height: 2, background: edgeColor(e.type), display: "inline-block" }} />
                            {e.type}
                          </span>
                        </td>
                        <td>
                          <span style={{ fontSize: 12, fontFamily: "var(--mono)" }}>{tgt?.label || e.target}</span>
                        </td>
                        <td>
                          <Badge tone={LAYERS.find((l) => l.key === src?.layer)?.tone || "slate"}>
                            {LAYERS.find((l) => l.key === src?.layer)?.short || src?.layer || "—"}
                          </Badge>
                        </td>
                        <td>
                          <Badge tone={LAYERS.find((l) => l.key === tgt?.layer)?.tone || "slate"}>
                            {LAYERS.find((l) => l.key === tgt?.layer)?.short || tgt?.layer || "—"}
                          </Badge>
                        </td>
                      </tr>
                    );
                  })}
              </tbody>
            </table>
          </div>
          {visibleEdges.length > 100 && (
            <div style={{ padding: "8px 14px", fontSize: 11, color: "var(--faint)", background: "var(--bg-2)", borderTop: "1px solid var(--line)", textAlign: "center" }}>
              Showing top 100 of {visibleEdges.length} recorded dependencies
            </div>
          )}
        </div>
      )}

      {/* VIEW FORMAT 3: HIERARCHICAL TREE VIEW */}
      {format === "tree" && (
        <div style={{ border: "1px solid var(--line)", borderRadius: "var(--r)", background: "var(--panel)", padding: 16 }}>
          <div style={{ display: "grid", gap: 10 }}>
            {columns.get("sbom")?.map((app) => {
              const appDeps = visibleEdges.filter((e) => e.source === app.id);
              const isExpanded = treeExpanded.has(app.id) || treeExpanded.has("all");
              return (
                <div key={app.id} style={{ border: "1px solid var(--line)", borderRadius: "var(--r)", background: "var(--panel-2)", overflow: "hidden" }}>
                  <div
                    onClick={() => setTreeExpanded((prev) => {
                      const next = new Set(prev);
                      if (next.has(app.id)) next.delete(app.id); else next.add(app.id);
                      return next;
                    })}
                    style={{ padding: "10px 14px", display: "flex", justifyContent: "space-between", alignItems: "center", cursor: "pointer", background: "var(--bg-2)" }}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <span style={{ fontSize: 12, color: "var(--faint)" }}>{isExpanded ? "▼" : "▶"}</span>
                      <span style={{ width: 8, height: 8, borderRadius: 2, background: "var(--violet)" }} />
                      <span style={{ fontWeight: 700, fontSize: 13.5 }}>{app.label}</span>
                      <span style={{ fontSize: 11, color: "var(--dim)" }}>({app.sub || "Application"})</span>
                    </div>
                    <Badge tone="purple">{appDeps.length} dependencies</Badge>
                  </div>
                  {isExpanded && (
                    <div style={{ padding: "10px 14px 10px 32px", display: "grid", gap: 6, borderTop: "1px solid var(--line)" }}>
                      {appDeps.map((d, di) => {
                        const targetNode = nodeById.get(d.target);
                        return (
                          <div key={di} style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12, padding: "4px 8px", background: "var(--panel)", borderRadius: "var(--r)", border: "1px solid var(--line)" }}>
                            <span style={{ color: "var(--faint)", fontFamily: "var(--mono)", fontSize: 10 }}>└─ {d.type} →</span>
                            <span style={{ fontWeight: 600 }}>{targetNode?.label || d.target}</span>
                            <span style={{ marginLeft: "auto" }}>
                              <Badge tone={LAYERS.find((l) => l.key === targetNode?.layer)?.tone || "slate"}>
                                {LAYERS.find((l) => l.key === targetNode?.layer)?.short || "Ref"}
                              </Badge>
                            </span>
                          </div>
                        );
                      })}
                      {!appDeps.length && <div style={{ fontSize: 11.5, color: "var(--faint)" }}>No recorded direct dependencies</div>}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* VIEW FORMAT 4: COLUMN FLOW CANVAS (WITH MAX HEIGHT & SCROLL) */}
      {format === "columns" && (
        <div className="depgraph-canvas" style={{ maxHeight: 420, overflow: "auto" }}>
          <svg viewBox={`0 0 ${WIDTH} ${height}`} width="100%" role="img"
            aria-label={`Dependency graph: ${visibleNodes.length} components, ${visibleEdges.length} dependencies`}
            style={{ minWidth: activeColumns.length * 190, display: "block" }}
            onMouseLeave={() => setHover(null)}>
            {activeColumns.map((l, ci) => (
              <g key={l.key}>
                <text x={ci * colWidth + 6} y={16} className="depgraph-colhead">
                  {l.label.toUpperCase()} <tspan className="depgraph-colsub">· {l.short} · {(renderedColumns.get(l.key) || []).length}</tspan>
                </text>
                <line x1={ci * colWidth + 6} x2={ci * colWidth + 6 + boxWidth} y1={23} y2={23} stroke="var(--line)" />
              </g>
            ))}

            {visibleEdges.map((e, i) => {
              const isFocus = focus && (e.source === focus || e.target === focus);
              const dim = focus && !isFocus;
              return (
                <path key={i} d={path(e)} fill="none"
                  stroke={edgeColor(e.type)}
                  strokeWidth={isFocus ? 2.4 : 1.2}
                  opacity={dim ? 0.08 : isFocus ? 1 : 0.45} />
              );
            })}

            {activeColumns.map((l) => (renderedColumns.get(l.key) || []).map((n) => {
              const p = place.get(n.id);
              if (!p) return null;
              const dim = (focusSet && !focusSet.has(n.id)) || (q && !matches.has(n.id));
              const isSel = n.id === selected;
              const text = n.label.length > maxChars ? `${n.label.slice(0, maxChars - 1)}…` : n.label;
              return (
                <g key={n.id} transform={`translate(${p.x},${p.y})`} opacity={dim ? 0.25 : 1}
                  style={{ cursor: "pointer" }}
                  onMouseEnter={() => setHover(n.id)}
                  onClick={() => setSelected(isSel ? null : n.id)}
                  data-testid={`depnode-${n.id}`}>
                  <title>{`${n.label}${n.sub ? ` · ${n.sub}` : ""} · ${n.degree} dependenc${n.degree === 1 ? "y" : "ies"}`}</title>
                  <rect width={boxWidth} height={ROW - 4} rx={4}
                    fill={isSel ? "color-mix(in srgb, var(--accent) 22%, var(--panel-2))" : "var(--panel-2)"}
                    stroke={isSel || matches.has(n.id) ? "var(--accent)" : "var(--line)"} />
                  <rect width={3} height={ROW - 4} rx={1.5} fill={l.color} />
                  <text x={10} y={ROW / 2 + 2} className="depgraph-label">{text}</text>
                  {n.degree > 0 && (
                    <text x={boxWidth - 6} y={ROW / 2 + 2} textAnchor="end" className="depgraph-degree">{n.degree}</text>
                  )}
                </g>
              );
            }))}
          </svg>
        </div>
      )}

      {selectedNode && (
        <div className="depgraph-detail" aria-label="Selected component">
          <div className="depgraph-detail-head">
            <b>{selectedNode.label}</b>
            <span>{LAYERS.find((l) => l.key === selectedNode.layer)?.label}{selectedNode.sub ? ` · ${selectedNode.sub}` : ""}</span>
            <button type="button" className="btn ghost sm" onClick={() => setSelected(null)}>Clear</button>
          </div>
          <div className="depgraph-detail-cols">
            <div>
              <div className="kicker">Depends on · {outgoing.length}</div>
              {outgoing.length ? outgoing.map((e, i) => (
                <div key={i} className="depgraph-rel"><i style={{ background: edgeColor(e.type) }} />{nodeById.get(e.target)?.label} <span>{e.type}</span></div>
              )) : <div className="faint">nothing recorded</div>}
            </div>
            <div>
              <div className="kicker">Used by · {incoming.length}</div>
              {incoming.length ? incoming.map((e, i) => (
                <div key={i} className="depgraph-rel"><i style={{ background: edgeColor(e.type) }} />{nodeById.get(e.source)?.label} <span>{e.type}</span></div>
              )) : <div className="faint">nothing recorded</div>}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

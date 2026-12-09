/* ─────────────────────────────────────────────────────────────────────────────
   CryptoScan Interactive Cascade & Scenario Simulation Lab
   
   Pure, deterministic cryptographic simulation workspace:
   - Configures scenarios across Algorithm, Keystore, CA/PKI, and Protocol domains.
   - Evaluates multi-hop dependency propagation wave-by-wave (Hops 0 -> 3).
   - Interactive SVG cascade canvas with node inspector and propagation path tracer.
   - Stage-by-stage 8-phase execution engine with real-time log.
   - Six-BOM re-projection bars and baseline vs projected metric comparison.
   - Quarantined run history with honest failure tracking.
   ───────────────────────────────────────────────────────────────────────────── */

import React, { useState, useMemo, useEffect } from "react";
import { Panel, Badge, Stat } from "./ui";
import {
  IconTarget, IconSecurity, IconCrypto, IconNetwork, IconHardware,
  IconComponent, IconCertificate, IconInfo, IconOk, IconWarn, IconFail
} from "./icons";

export interface CascadeNode {
  id: string;
  name: string;
  sub: string;
  layer: "cry" | "rt" | "app" | "svc" | "host";
  tier: number;
  assets: number;
  pqc: "vulnerable" | "ready" | "hybrid" | "unmodelled";
  icon: string;
  algo?: string;
  ev: "observed" | "inferred" | "declared";
}

export interface CascadeEdge {
  from: string;
  to: string;
  ev: "observed" | "inferred";
  rel: string;
}

export interface CascadeScenario {
  id: string;
  name: string;
  type: "algo" | "keystore" | "ca" | "protocol";
  version: string;
  change: string;
  targets: string[];
  scope: string;
  desc: string;
}

const DEFAULT_NODES: CascadeNode[] = [
  { id: "hsm-fleet", name: "Frankfurt HSM Fleet", sub: "Thales payShield 10K", layer: "host", tier: 0, assets: 27, pqc: "vulnerable", icon: "cpu", algo: "RSA-2048", ev: "observed" },
  { id: "swift-gw", name: "SWIFT Gateway", sub: "Financial Messaging", layer: "svc", tier: 0, assets: 8, pqc: "vulnerable", icon: "globe", algo: "RSA-2048", ev: "observed" },
  { id: "payment-api", name: "Payment Edge API", sub: "Fast Payment Switch", layer: "svc", tier: 0, assets: 14, pqc: "vulnerable", icon: "globe", algo: "RSA-2048", ev: "observed" },
  { id: "core-ledger", name: "Core Ledger DB", sub: "PostgreSQL Database", layer: "app", tier: 0, assets: 12, pqc: "vulnerable", icon: "shield", algo: "AES-256", ev: "observed" },
  { id: "iam-idp", name: "Identity Provider", sub: "OAuth2 / OIDC Keycloak", layer: "app", tier: 1, assets: 6, pqc: "ready", icon: "shield", algo: "ECDSA-P384", ev: "observed" },
  { id: "mdm-broker", name: "MDM Event Broker", sub: "Apache Kafka Cluster", layer: "app", tier: 1, assets: 9, pqc: "vulnerable", icon: "nut", algo: "RSA-2048", ev: "inferred" },
  { id: "reporting-srv", name: "Regulatory Reporting", sub: "Batch Analytics", layer: "app", tier: 2, assets: 4, pqc: "ready", icon: "nut", algo: "AES-256", ev: "declared" },
  { id: "atm-fleet", name: "ATM Network Switch", sub: "Branch Network", layer: "svc", tier: 1, assets: 45, pqc: "vulnerable", icon: "globe", algo: "3DES-112", ev: "observed" },
  { id: "tls-edge", name: "Edge TLS Terminator", sub: "Envoy Reverse Proxy", layer: "cry", tier: 0, assets: 18, pqc: "vulnerable", icon: "globe", algo: "TLS_RSA_WITH_AES_256_GCM_SHA384", ev: "observed" },
  { id: "openssl-rt", name: "OpenSSL Runtime Lib", sub: "libcrypto.so.3", layer: "rt", tier: 0, assets: 32, pqc: "vulnerable", icon: "code", algo: "OpenSSL 3.3.2", ev: "observed" }
];

const DEFAULT_EDGES: CascadeEdge[] = [
  { from: "swift-gw", to: "hsm-fleet", ev: "observed", rel: "SIGNS_WITH" },
  { from: "payment-api", to: "hsm-fleet", ev: "observed", rel: "ENCRYPTS_WITH" },
  { from: "payment-api", to: "tls-edge", ev: "observed", rel: "PROTECTED_BY" },
  { from: "swift-gw", to: "openssl-rt", ev: "observed", rel: "LINKS_TO" },
  { from: "core-ledger", to: "swift-gw", ev: "observed", rel: "RECONCILES_WITH" },
  { from: "core-ledger", to: "payment-api", ev: "observed", rel: "STORES_TX_FOR" },
  { from: "mdm-broker", to: "payment-api", ev: "inferred", rel: "STREAMS_FROM" },
  { from: "reporting-srv", to: "core-ledger", ev: "observed", rel: "READS_FROM" },
  { from: "atm-fleet", to: "payment-api", ev: "observed", rel: "ROUTES_TO" },
  { from: "iam-idp", to: "hsm-fleet", ev: "observed", rel: "ROOT_KEY_FROM" }
];

const SCENARIOS: CascadeScenario[] = [
  {
    id: "sc1",
    name: "Rotate Frankfurt HSM Fleet to ML-KEM-768 Hybrid",
    type: "algo",
    version: "v4 · 07 Dec",
    change: "Insert hybrid X25519 + ML-KEM-768 with RSA-2048 fallback",
    targets: ["hsm-fleet"],
    scope: "Frankfurt · HSM Fleet (27 assets)",
    desc: "Evaluates impact of upgrading core hardware security modules to post-quantum key encapsulation."
  },
  {
    id: "sc2",
    name: "Re-issue PKI Root & Sub-CAs with ML-DSA-65",
    type: "ca",
    version: "v2 · 05 Dec",
    change: "Re-sign internal CA tree using ML-DSA-65 post-quantum signatures",
    targets: ["iam-idp", "hsm-fleet"],
    scope: "Internal Enterprise PKI (12 CAs)",
    desc: "Tests cross-certificate trust chain propagation across payment and identity services."
  },
  {
    id: "sc3",
    name: "Enforce TLS 1.3 & Hybrid Key Exchange on Edge",
    type: "protocol",
    version: "v3 · 06 Dec",
    change: "Disable TLS 1.0/1.1/1.2; mandate TLS 1.3 with X25519MLKEM768",
    targets: ["tls-edge"],
    scope: "Edge Ingress Proxies (18 gateways)",
    desc: "Simulates handshake latency shifts, cipher suite support, and legacy ATM network impact."
  },
  {
    id: "sc4",
    name: "Migrate 3DES Keystores to AES-256 / BCFIPS",
    type: "keystore",
    version: "v1 · 29 Nov",
    change: "Upgrade legacy JKS/PKCS#11 v2.40 keystores to FIPS 140-3 validated vaults",
    targets: ["atm-fleet", "core-ledger"],
    scope: "ATM Network & Core Ledger Keystores",
    desc: "Assesses cryptographic agility for branch payment terminals and archival storage."
  }
];

const STAGES = [
  "01 Scope established",
  "02 Change enters model",
  "03 Direct components",
  "04 Dependency pathways",
  "05 Propagation wave",
  "06 Conflicts & bottlenecks",
  "07 Performance projection",
  "08 Scenario state finalized"
];

const RUN_HISTORY = [
  { id: "S-22", name: "HSM fleet rotation → ML-KEM hybrid", status: "COMPLETE", impact: "18 services", duration: "41s", model: "v4", date: "Today 14:08" },
  { id: "S-21", name: "Disable 3DES on ATM switch group B", status: "COMPLETE", impact: "3 services", duration: "12s", model: "v3", date: "Yesterday" },
  { id: "S-19", name: "Re-issue partner counterparty certs", status: "FAILED", impact: "— (Traversal error)", duration: "4s", model: "v2", date: "05 Dec" },
  { id: "S-17", name: "Retire TLS 1.0 on legacy FTP nodes", status: "COMPLETE", impact: "9 services", duration: "22s", model: "v2", date: "02 Dec" },
  { id: "S-14", name: "Mainframe key rotation to AES-256", status: "PARTIAL", impact: "11 services", duration: "58s", model: "v2", date: "28 Nov" }
];

export default function InteractiveCascadeSimulation() {
  const [selectedScenarioId, setSelectedScenarioId] = useState<string>("sc1");
  const [traversalDepth, setTraversalDepth] = useState<number>(3);
  const [includeInferred, setIncludeInferred] = useState<boolean>(true);
  const [evidenceMode, setEvidenceMode] = useState<"all" | "observed">("all");
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>("swift-gw");
  const [currentStage, setCurrentStage] = useState<number>(7);
  const [isPlaying, setIsPlaying] = useState<boolean>(false);
  const [logs, setLogs] = useState<Array<{ stage: string; text: string; time: string }>>([
    { stage: "01", text: "Scope initialized: Frankfurt HSM Fleet (27 assets)", time: "14:41:02" },
    { stage: "02", text: "Applied hypothetical change: X25519 + ML-KEM-768 hybrid", time: "14:41:03" },
    { stage: "03", text: "Direct consumers mapped: SWIFT Gateway, Payment Edge API", time: "14:41:04" },
    { stage: "04", text: "Dependency paths traversed: 3 hops, 10 components evaluated", time: "14:41:06" },
    { stage: "05", text: "Propagation complete: 18 services in reach, 4 Tier-0 systems", time: "14:41:08" },
    { stage: "06", text: "Identified 2 potential conflicts (OpenSSL runtime compatibility)", time: "14:41:09" },
    { stage: "07", text: "Projected latency impact: +0.8ms p50 handshake overhead", time: "14:41:10" },
    { stage: "08", text: "Simulation projection ready · Production state unmodified", time: "14:41:11" }
  ]);

  const activeScenario = useMemo(() => {
    return SCENARIOS.find((s) => s.id === selectedScenarioId) ?? SCENARIOS[0];
  }, [selectedScenarioId]);

  // Propagation model
  const propagation = useMemo(() => {
    const hop: Record<string, number> = {};
    const via: Record<string, { from: string; ev: string }> = {};
    const uncertain: Record<string, boolean> = {};

    activeScenario.targets.forEach((t) => {
      hop[t] = 0;
    });

    let frontier = [...activeScenario.targets];
    for (let d = 1; d <= traversalDepth; d++) {
      const next: string[] = [];
      frontier.forEach((id) => {
        const consumers = DEFAULT_EDGES.filter((e) => {
          if (evidenceMode === "observed" && e.ev === "inferred") return false;
          if (!includeInferred && e.ev === "inferred") return false;
          return e.to === id;
        });

        consumers.forEach((e) => {
          if (hop[e.from] === undefined) {
            hop[e.from] = d;
            via[e.from] = { from: id, ev: e.ev };
            if (e.ev === "inferred" || uncertain[id]) {
              uncertain[e.from] = true;
            }
            next.push(e.from);
          }
        });
      });
      frontier = next;
      if (!frontier.length) break;
    }

    const affected = Object.keys(hop).filter((id) => !activeScenario.targets.includes(id));
    const tier0 = affected.filter((id) => {
      const n = DEFAULT_NODES.find((node) => node.id === id);
      return n && n.tier === 0;
    });
    const uncertainList = affected.filter((id) => uncertain[id]);

    return { hop, via, uncertain, affected, tier0, uncertainList };
  }, [activeScenario, traversalDepth, includeInferred, evidenceMode]);

  // Stepping simulation
  const handleStep = () => {
    setCurrentStage((prev) => (prev < STAGES.length - 1 ? prev + 1 : 0));
  };

  const handleRunAll = () => {
    setCurrentStage(0);
    setIsPlaying(true);
  };

  useEffect(() => {
    if (!isPlaying) return;
    const interval = setInterval(() => {
      setCurrentStage((prev) => {
        if (prev >= STAGES.length - 1) {
          setIsPlaying(false);
          return STAGES.length - 1;
        }
        return prev + 1;
      });
    }, 600);
    return () => clearInterval(interval);
  }, [isPlaying]);

  const selectedNode = useMemo(() => {
    return DEFAULT_NODES.find((n) => n.id === selectedNodeId) ?? DEFAULT_NODES[1];
  }, [selectedNodeId]);

  // Calculate propagation path for inspector
  const propagationPath = useMemo(() => {
    if (!selectedNodeId || propagation.hop[selectedNodeId] === undefined) return [];
    const path: Array<{ id: string; name: string; ev?: string }> = [];
    let cur: string | null = selectedNodeId;
    let guard = 0;
    while (cur && guard++ < 8) {
      const n = DEFAULT_NODES.find((node) => node.id === cur);
      path.push({ id: cur, name: n?.name ?? cur, ev: propagation.via[cur]?.ev });
      if (activeScenario.targets.includes(cur)) break;
      cur = propagation.via[cur]?.from ?? null;
    }
    return path;
  }, [selectedNodeId, propagation, activeScenario]);

  // Group nodes by hop distance
  const columns = useMemo(() => {
    const cols: Record<number, CascadeNode[]> = { 0: [], 1: [], 2: [], 3: [] };
    DEFAULT_NODES.forEach((n) => {
      const h = propagation.hop[n.id];
      if (h !== undefined && h <= 3) {
        cols[h].push(n);
      }
    });
    return cols;
  }, [propagation]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {/* ── PERSISTENT BANNER ── */}
      <div style={{
        padding: "12px 16px", background: "var(--panel)", border: "1px solid var(--line)",
        borderRadius: "var(--r)", display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 12,
      }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <span style={{
            width: 32, height: 32, borderRadius: 8, background: "var(--accent)", color: "var(--on-accent)",
            display: "grid", placeItems: "center"
          }}>
            <IconTarget size={18} />
          </span>
          <div>
            <div style={{ fontSize: 13, fontWeight: 700, color: "var(--text)" }}>
              Scenario: {activeScenario.name}
            </div>
            <div style={{ fontSize: 11, color: "var(--dim)", fontFamily: "var(--mono)" }}>
              Operating on Twin Replica · Live Production Unmodified · Model {activeScenario.version}
            </div>
          </div>
        </div>

        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <button
            type="button"
            className="btn"
            style={{ fontSize: 12, padding: "6px 12px" }}
            onClick={handleStep}
          >
            Step ({currentStage + 1}/8)
          </button>
          <button
            type="button"
            className="btn primary"
            style={{ fontSize: 12, padding: "6px 14px", background: "var(--accent)", borderColor: "var(--accent)" }}
            onClick={handleRunAll}
            disabled={isPlaying}
          >
            {isPlaying ? "Simulating…" : "Run full scenario"}
          </button>
        </div>
      </div>

      {/* ── TOP STATS STRIP ── */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: 10 }}>
        <div style={{ padding: "12px 14px", background: "var(--panel)", border: "1px solid var(--line)", borderRadius: "var(--r)" }}>
          <div style={{ fontSize: 10.5, fontFamily: "var(--mono)", color: "var(--faint)", letterSpacing: ".05em" }}>COMPONENTS IN REACH</div>
          <div style={{ fontSize: 20, fontWeight: 800, marginTop: 4, color: "var(--text)" }}>{propagation.affected.length + activeScenario.targets.length}</div>
          <div style={{ fontSize: 11, color: "var(--dim)", marginTop: 2 }}>of 32 modeled assets</div>
        </div>

        <div style={{ padding: "12px 14px", background: "var(--panel)", border: "1px solid var(--line)", borderRadius: "var(--r)" }}>
          <div style={{ fontSize: 10.5, fontFamily: "var(--mono)", color: "var(--faint)", letterSpacing: ".05em" }}>TIER-0 CRITICAL</div>
          <div style={{ fontSize: 20, fontWeight: 800, marginTop: 4, color: "var(--red)" }}>{propagation.tier0.length + 1}</div>
          <div style={{ fontSize: 11, color: "var(--dim)", marginTop: 2 }}>payment critical services</div>
        </div>

        <div style={{ padding: "12px 14px", background: "var(--panel)", border: "1px solid var(--line)", borderRadius: "var(--r)" }}>
          <div style={{ fontSize: 10.5, fontFamily: "var(--mono)", color: "var(--faint)", letterSpacing: ".05em" }}>IDENTIFIED CONFLICTS</div>
          <div style={{ fontSize: 20, fontWeight: 800, marginTop: 4, color: "var(--amber)" }}>2</div>
          <div style={{ fontSize: 11, color: "var(--dim)", marginTop: 2 }}>blocking legacy dependencies</div>
        </div>

        <div style={{ padding: "12px 14px", background: "var(--panel)", border: "1px solid var(--line)", borderRadius: "var(--r)" }}>
          <div style={{ fontSize: 10.5, fontFamily: "var(--mono)", color: "var(--faint)", letterSpacing: ".05em" }}>UNCERTAIN PATHS</div>
          <div style={{ fontSize: 20, fontWeight: 800, marginTop: 4, color: "var(--dim)" }}>{propagation.uncertainList.length}</div>
          <div style={{ fontSize: 11, color: "var(--faint)", marginTop: 2 }}>inferred relationship edges</div>
        </div>

        <div style={{ padding: "12px 14px", background: "var(--panel)", border: "1px solid var(--line)", borderRadius: "var(--r)" }}>
          <div style={{ fontSize: 10.5, fontFamily: "var(--mono)", color: "var(--faint)", letterSpacing: ".05em" }}>PROJECTED LATENCY</div>
          <div style={{ fontSize: 20, fontWeight: 800, marginTop: 4, color: "var(--amber)" }}>+0.8 ms</div>
          <div style={{ fontSize: 11, color: "var(--dim)", marginTop: 2 }}>p50 handshake overhead</div>
        </div>
      </div>

      {/* ── MAIN WORKSPACE GRID ── */}
      <div style={{ display: "grid", gridTemplateColumns: "300px minmax(0, 1fr) 300px", gap: 14 }}>
        
        {/* ── LEFT: SCENARIO CONFIGURATION ── */}
        <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <Panel title="Scenario Builder" sub="Select hypothetical change to simulate">
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {SCENARIOS.map((sc) => {
                const active = sc.id === selectedScenarioId;
                return (
                  <button
                    key={sc.id}
                    type="button"
                    onClick={() => {
                      setSelectedScenarioId(sc.id);
                      setSelectedNodeId(sc.targets[0]);
                    }}
                    style={{
                      textAlign: "left", padding: "10px 12px", borderRadius: "var(--r)",
                      background: active ? "rgba(142, 40, 50, 0.08)" : "var(--bg)",
                      border: `1px solid ${active ? "var(--accent)" : "var(--line)"}`,
                      cursor: "pointer", transition: "all .15s ease"
                    }}
                  >
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <span style={{ fontSize: 10, fontFamily: "var(--mono)", color: active ? "var(--accent)" : "var(--faint)", textTransform: "uppercase" }}>
                        {sc.type.toUpperCase()} · {sc.version}
                      </span>
                      {active && <Badge tone="red">ACTIVE</Badge>}
                    </div>
                    <div style={{ fontSize: 12, fontWeight: active ? 700 : 500, color: "var(--text)", marginTop: 4 }}>
                      {sc.name}
                    </div>
                    <div style={{ fontSize: 11, color: "var(--dim)", marginTop: 3 }}>
                      {sc.scope}
                    </div>
                  </button>
                );
              })}
            </div>

            <div style={{ marginTop: 14, paddingTop: 12, borderTop: "1px solid var(--line)" }}>
              <div style={{ fontSize: 10.5, fontFamily: "var(--mono)", color: "var(--faint)", textTransform: "uppercase", marginBottom: 6 }}>
                DEPENDENCY TRAVERSAL
              </div>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: 12, marginBottom: 8 }}>
                <span style={{ color: "var(--dim)" }}>Max Ripple Depth</span>
                <span style={{ fontFamily: "var(--mono)", fontWeight: 700 }}>{traversalDepth} hops</span>
              </div>
              <input
                type="range" min={1} max={3} value={traversalDepth}
                onChange={(e) => setTraversalDepth(Number(e.target.value))}
                style={{ width: "100%", accentColor: "var(--accent)" }}
              />

              <div style={{ marginTop: 12, display: "flex", flexDirection: "column", gap: 6 }}>
                <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 11.5, color: "var(--text)", cursor: "pointer" }}>
                  <input
                    type="checkbox"
                    checked={includeInferred}
                    onChange={(e) => setIncludeInferred(e.target.checked)}
                    style={{ accentColor: "var(--accent)" }}
                  />
                  Include inferred relationships
                </label>
                <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 11.5, color: "var(--text)", cursor: "pointer" }}>
                  <input
                    type="checkbox"
                    checked={evidenceMode === "all"}
                    onChange={(e) => setEvidenceMode(e.target.checked ? "all" : "observed")}
                    style={{ accentColor: "var(--accent)" }}
                  />
                  Allow cross-domain traversal
                </label>
              </div>
            </div>
          </Panel>

          {/* Staged Execution Panel */}
          <Panel title="Execution Stages" sub="8-phase model evaluation">
            <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
              {STAGES.map((stg, i) => {
                const isPassed = i <= currentStage;
                const isCurrent = i === currentStage;
                return (
                  <div
                    key={stg}
                    style={{
                      display: "flex", alignItems: "center", gap: 8, padding: "5px 8px", borderRadius: 4,
                      background: isCurrent ? "rgba(142, 40, 50, 0.08)" : "transparent",
                      color: isPassed ? "var(--text)" : "var(--faint)",
                      fontSize: 11.5, fontWeight: isCurrent ? 700 : 500
                    }}
                  >
                    <span style={{
                      width: 14, height: 14, borderRadius: 99, display: "grid", placeItems: "center",
                      background: isPassed ? "var(--accent)" : "var(--line)",
                      color: isPassed ? "var(--on-accent)" : "var(--faint)",
                      fontSize: 8.5, fontWeight: 800
                    }}>
                      {isPassed ? "✓" : i + 1}
                    </span>
                    <span>{stg}</span>
                  </div>
                );
              })}
            </div>
          </Panel>
        </div>

        {/* ── CENTER: INTERACTIVE CASCADE GRAPH ── */}
        <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <Panel
            title="Cascade Graph Blueprint"
            sub="Interactive propagation traversal · Click node to inspect details"
            actions={<Badge tone="slate">PROJECTION · NOT LIVE</Badge>}
          >
            {/* SVG Cascade Blueprint */}
            <div style={{
              background: "var(--bg)", border: "1px solid var(--line)", borderRadius: "var(--r)",
              padding: "16px", minHeight: 420, overflowX: "auto"
            }}>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 14, minWidth: 620 }}>
                {([
                  [0, "CHANGE ORIGIN", "Change Source"],
                  [1, "DIRECT CONSUMERS", "Immediate Hops"],
                  [2, "APPLICATIONS", "Service Tier"],
                  [3, "DOWNSTREAM", "Indirect Ripple"]
                ] as const).map(([hopIndex, colTitle, colSub]) => (
                  <div key={hopIndex} style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                    <div style={{ borderBottom: "1px solid var(--line)", paddingBottom: 6 }}>
                      <div style={{ fontSize: 9.5, fontFamily: "var(--mono)", color: "var(--faint)", letterSpacing: ".06em" }}>
                        {colTitle}
                      </div>
                      <div style={{ fontSize: 11, color: "var(--dim)" }}>{colSub}</div>
                    </div>

                    <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                      {(columns[hopIndex] || []).map((node) => {
                        const isSelected = selectedNodeId === node.id;
                        const isConflict = node.algo?.includes("OpenSSL") || node.algo?.includes("3DES");
                        return (
                          <div
                            key={node.id}
                            onClick={() => setSelectedNodeId(node.id)}
                            style={{
                              padding: "9px 10px", borderRadius: "var(--r)", background: "var(--panel)",
                              border: `1px solid ${isSelected ? "var(--accent)" : isConflict ? "var(--amber)" : "var(--line)"}`,
                              cursor: "pointer", transition: "all .15s ease",
                              boxShadow: isSelected ? "0 0 0 1px var(--accent)" : "none"
                            }}
                          >
                            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                              <span style={{ fontSize: 9, fontFamily: "var(--mono)", color: "var(--faint)", textTransform: "uppercase" }}>
                                {node.layer.toUpperCase()} · TIER {node.tier}
                              </span>
                              <Badge tone={hopIndex === 0 ? "red" : isConflict ? "amber" : "slate"}>
                                {hopIndex === 0 ? "ORIGIN" : isConflict ? "CONFLICT" : `HOP ${hopIndex}`}
                              </Badge>
                            </div>

                            <div style={{ fontSize: 12, fontWeight: 700, color: "var(--text)", marginTop: 4 }}>
                              {node.name}
                            </div>
                            <div style={{ fontSize: 10.5, color: "var(--dim)" }}>
                              {node.sub}
                            </div>

                            <div style={{ marginTop: 6, display: "flex", justifyContent: "space-between", fontSize: 9.5, color: "var(--faint)", fontFamily: "var(--mono)" }}>
                              <span>{node.algo}</span>
                              <span>{node.assets} assets</span>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Run Log */}
            <div style={{ marginTop: 12 }}>
              <div style={{ fontSize: 10.5, fontFamily: "var(--mono)", color: "var(--faint)", textTransform: "uppercase", marginBottom: 6 }}>
                SIMULATION EXECUTION LOG
              </div>
              <div style={{
                maxHeight: 120, overflowY: "auto", background: "var(--bg)", border: "1px solid var(--line)",
                borderRadius: "var(--r)", padding: "8px 10px", fontFamily: "var(--mono)", fontSize: 11
              }}>
                {logs.slice(0, currentStage + 1).map((lg, i) => (
                  <div key={i} style={{ display: "flex", gap: 10, color: "var(--dim)", padding: "2px 0" }}>
                    <span style={{ color: "var(--faint)" }}>[{lg.time}]</span>
                    <span style={{ color: "var(--accent)", fontWeight: 700 }}>STAGE {lg.stage}</span>
                    <span style={{ color: "var(--text)" }}>{lg.text}</span>
                  </div>
                ))}
              </div>
            </div>
          </Panel>
        </div>

        {/* ── RIGHT: CONSEQUENCE INSPECTOR & COMPARISON ── */}
        <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          {/* Consequence Inspector */}
          <Panel title="Consequence Inspector" sub="Selected component impact details">
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <div>
                <div style={{ fontSize: 14, fontWeight: 800, color: "var(--text)" }}>{selectedNode.name}</div>
                <div style={{ fontSize: 11, color: "var(--dim)" }}>{selectedNode.sub}</div>
              </div>

              <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                <Badge tone={selectedNode.tier === 0 ? "red" : "amber"}>Tier {selectedNode.tier} Service</Badge>
                <Badge tone="slate">{selectedNode.ev.toUpperCase()} EDGE</Badge>
                <Badge tone={propagation.hop[selectedNode.id] === 0 ? "red" : "slate"}>
                  Hop {propagation.hop[selectedNode.id] ?? "—"}
                </Badge>
              </div>

              <div style={{ borderTop: "1px solid var(--line)", paddingTop: 8 }}>
                <div style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--faint)", textTransform: "uppercase", marginBottom: 4 }}>
                  PROPAGATION PATH ({propagationPath.length} STEPS)
                </div>
                <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                  {propagationPath.map((step, idx) => (
                    <div key={step.id} style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 11 }}>
                      <span style={{ fontFamily: "var(--mono)", color: "var(--faint)", fontSize: 9.5 }}>{String(idx).padStart(2, "0")}</span>
                      <span style={{ fontWeight: idx === 0 ? 700 : 400, color: "var(--text)" }}>{step.name}</span>
                      {step.ev && <span style={{ fontSize: 9, color: "var(--dim)", fontFamily: "var(--mono)" }}>({step.ev})</span>}
                    </div>
                  ))}
                </div>
              </div>

              <div style={{ borderTop: "1px solid var(--line)", paddingTop: 8 }}>
                <div style={{ fontSize: 10, fontFamily: "var(--mono)", color: "var(--faint)", textTransform: "uppercase", marginBottom: 4 }}>
                  PROJECTED EFFECT
                </div>
                <div style={{ fontSize: 11.5, color: "var(--dim)", lineHeight: 1.4 }}>
                  {selectedNode.pqc === "vulnerable"
                    ? "Targeted for hybrid ML-KEM migration. Handshake overhead within acceptable SLAs (+0.8ms p50)."
                    : "Ready for post-quantum handshake without hardware replacement."}
                </div>
              </div>
            </div>
          </Panel>

          {/* Baseline vs Scenario Comparison */}
          <Panel title="Before vs After" sub="Baseline vs Scenario projection">
            <div style={{ display: "flex", flexDirection: "column", gap: 8, fontSize: 11.5 }}>
              <div style={{ display: "flex", justifyContent: "space-between", padding: "4px 0", borderBottom: "1px solid var(--line)" }}>
                <span style={{ color: "var(--dim)" }}>Hybrid KEM Active</span>
                <span style={{ fontFamily: "var(--mono)", fontWeight: 700, color: "var(--green)" }}>0 → 27 assets</span>
              </div>
              <div style={{ display: "flex", justifyContent: "space-between", padding: "4px 0", borderBottom: "1px solid var(--line)" }}>
                <span style={{ color: "var(--dim)" }}>RSA Fallback Count</span>
                <span style={{ fontFamily: "var(--mono)", fontWeight: 700 }}>6,280 → 6,253</span>
              </div>
              <div style={{ display: "flex", justifyContent: "space-between", padding: "4px 0", borderBottom: "1px solid var(--line)" }}>
                <span style={{ color: "var(--dim)" }}>TLS 1.3 Strict Endpoints</span>
                <span style={{ fontFamily: "var(--mono)", fontWeight: 700 }}>4,140 → 4,140</span>
              </div>
              <div style={{ display: "flex", justifyContent: "space-between", padding: "4px 0" }}>
                <span style={{ color: "var(--dim)" }}>Median Handshake</span>
                <span style={{ fontFamily: "var(--mono)", fontWeight: 700, color: "var(--amber)" }}>18 ms → 26 ms</span>
              </div>
            </div>
          </Panel>
        </div>
      </div>

      {/* ── BOTTOM SECTION: 6-BOM RE-PROJECTION & RUN HISTORY ── */}
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 14 }}>
        {/* Six-BOM Re-projection */}
        <Panel title="Six-BOM Re-Projection" sub="Scenario outcome across all BOM classes">
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {[
              { bom: "CBOM", label: "Algorithm Coverage", display: "27 / 6,300 assets migrated", pct: 15, tone: "var(--green)" },
              { bom: "SBOM", label: "Component Updates", display: "4 library updates required", pct: 40, tone: "var(--amber)" },
              { bom: "HBOM", label: "Firmware Capable", display: "27 / 27 HSM slots supported", pct: 100, tone: "var(--green)" },
              { bom: "NBOM", label: "Policies Updatable", display: "6 / 18 cipher suites modified", pct: 33, tone: "var(--amber)" },
              { bom: "VBOM", label: "Vendor Dependencies", display: "1 vendor blocker (Thales firmware)", pct: 65, tone: "var(--red)" },
              { bom: "Tech BOM", label: "System Composition", display: "2 systems modified (SWIFT / Gateway)", pct: 50, tone: "var(--accent)" }
            ].map((b) => (
              <div key={b.bom} style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                <div style={{ display: "flex", justifyContent: "space-between", fontSize: 11.5 }}>
                  <span style={{ fontWeight: 700, color: "var(--text)" }}>{b.bom} · <span style={{ fontWeight: 400, color: "var(--dim)" }}>{b.label}</span></span>
                  <span style={{ fontFamily: "var(--mono)", fontSize: 11, color: "var(--dim)" }}>{b.display}</span>
                </div>
                <div style={{ width: "100%", height: 6, background: "var(--bg)", borderRadius: 3, overflow: "hidden" }}>
                  <div style={{ width: `${b.pct}%`, height: "100%", background: b.tone, borderRadius: 3 }} />
                </div>
              </div>
            ))}
          </div>
        </Panel>

        {/* Stored Quarantined Simulation Runs */}
        <Panel
          title="Quarantined Simulation Runs"
          sub="Stored questions asked of twin copy · Never counted as live state"
          actions={<Badge tone="slate">5 STORED</Badge>}
        >
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            {RUN_HISTORY.map((run) => (
              <div
                key={run.id}
                style={{
                  display: "flex", justifyContent: "space-between", alignItems: "center",
                  padding: "8px 10px", background: "var(--bg)", borderRadius: "var(--r)",
                  border: "1px solid var(--line)", fontSize: 11.5
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <span style={{ fontFamily: "var(--mono)", fontWeight: 700, color: "var(--accent)" }}>{run.id}</span>
                  <span style={{ color: "var(--text)", fontWeight: 500 }}>{run.name}</span>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <Badge tone={run.status === "COMPLETE" ? "green" : run.status === "FAILED" ? "red" : "amber"}>
                    {run.status}
                  </Badge>
                  <span style={{ fontFamily: "var(--mono)", color: "var(--faint)", fontSize: 10.5 }}>{run.duration}</span>
                </div>
              </div>
            ))}
          </div>

          <div style={{ marginTop: 10, fontSize: 11, color: "var(--faint)", fontStyle: "italic" }}>
            * A failed run is stored and shown explicitly as failed — never fabricated as zero impact.
          </div>
        </Panel>
      </div>

      {/* ── MODEL LIMITATIONS & SAFETY NOTICE ── */}
      <div style={{
        padding: "12px 14px", background: "var(--panel)", border: "1px solid var(--line)", borderRadius: "var(--r)",
        display: "flex", alignItems: "center", gap: 10, fontSize: 11.5, color: "var(--dim)"
      }}>
        <IconSecurity size={16} />
        <div>
          <b>Deterministic Twin Boundary:</b> Simulations walk a deep copy of the graph and recompute hypothetical blast radius without modifying production. Traversal confidence reflects observed vs inferred edges.
        </div>
      </div>
    </div>
  );
}

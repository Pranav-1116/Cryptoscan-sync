import React from "react";
import { Link } from "react-router-dom";
import { Badge, Panel } from "./ui";
import { BANK_AGENTS, type AgentDefinition } from "../lib/agentRegistry";
import { IconHardware, IconSecurity, IconCloud, IconCrypto } from "./icons";

interface AgentBomFilterProps {
  currentAgent: string | null;
  onSelectAgent: (agentName: string | null) => void;
  bomKind: "HBOM" | "SBOM" | "CBOM" | "NBOM" | "VBOM" | "TechBOM";
}

export default function AgentBomFilter({
  currentAgent,
  onSelectAgent,
  bomKind,
}: AgentBomFilterProps) {
  const selectedAgent = BANK_AGENTS.find((a) => a.name === currentAgent || a.system === currentAgent);

  return (
    <div style={{ marginBottom: 18 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8, flexWrap: "wrap", gap: 8 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <span style={{ fontSize: 11, fontWeight: 700, letterSpacing: ".06em", color: "var(--dim)", textTransform: "uppercase" }}>
            Discovered By Agent / Bank Server:
          </span>
          <Badge tone={selectedAgent ? "cyan" : "violet"}>
            {selectedAgent ? `${selectedAgent.systemLabel} (${selectedAgent.name})` : "All 7 Bank Agents (Estate-Wide)"}
          </Badge>
        </div>
        <Link to="/cryptava-agents" style={{ fontSize: 11.5, color: "var(--accent)", textDecoration: "none" }}>
          View Cryptava Fleet →
        </Link>
      </div>

      <div role="tablist" aria-label="Filter by Bank Agent" style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
        <button
          role="tab"
          aria-selected={!currentAgent}
          onClick={() => onSelectAgent(null)}
          style={{
            fontSize: 11.5,
            padding: "6px 12px",
            borderRadius: 8,
            cursor: "pointer",
            border: `1px solid ${!currentAgent ? "var(--accent)" : "var(--line-strong)"}`,
            background: !currentAgent ? "color-mix(in srgb, var(--accent) 15%, transparent)" : "var(--panel-2)",
            color: !currentAgent ? "var(--accent)" : "var(--dim)",
            fontWeight: !currentAgent ? 700 : 500,
          }}
        >
          All 7 Agents (Consolidated)
        </button>

        {BANK_AGENTS.map((agent) => {
          const isSelected = currentAgent === agent.name || currentAgent === agent.system;
          return (
            <button
              key={agent.id}
              role="tab"
              aria-selected={isSelected}
              onClick={() => onSelectAgent(isSelected ? null : agent.name)}
              title={`${agent.name} (${agent.ip})`}
              style={{
                fontSize: 11.5,
                padding: "6px 12px",
                borderRadius: 8,
                cursor: "pointer",
                display: "inline-flex",
                alignItems: "center",
                gap: 6,
                border: `1px solid ${isSelected ? `var(--${agent.tone || "accent"})` : "var(--line-strong)"}`,
                background: isSelected ? `color-mix(in srgb, var(--${agent.tone || "accent"}) 16%, transparent)` : "var(--panel-2)",
                color: isSelected ? `var(--${agent.tone || "text"})` : "var(--dim)",
                fontWeight: isSelected ? 700 : 500,
              }}
            >
              <span style={{ width: 6, height: 6, borderRadius: "50%", background: `var(--${agent.tone || "accent"})` }} />
              <span>{agent.systemLabel.split(" ")[0]}</span>
              <span className="mono" style={{ fontSize: 10, opacity: 0.75 }}>({agent.system})</span>
            </button>
          );
        })}
      </div>

      {selectedAgent && (
        <div
          style={{
            marginTop: 12,
            padding: "12px 16px",
            background: "var(--panel-2)",
            borderRadius: "var(--r)",
            border: `1px solid color-mix(in srgb, var(--${selectedAgent.tone}) 40%, var(--line))`,
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: 10 }}>
            <div>
              <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 4 }}>
                <Badge tone={selectedAgent.tone}>{selectedAgent.system}</Badge>
                <strong style={{ fontSize: 13.5 }}>{selectedAgent.systemLabel}</strong>
                <span className="mono muted" style={{ fontSize: 11 }}>{selectedAgent.name}</span>
              </div>
              <div style={{ fontSize: 12, color: "var(--dim)", marginBottom: 6 }}>
                <b>IP:</b> <code className="mono">{selectedAgent.ip}</code> · <b>Platform:</b> {selectedAgent.platform} · <b>Role:</b> {selectedAgent.role}
              </div>
            </div>
            <button
              className="btn sm"
              onClick={() => onSelectAgent(null)}
              style={{ fontSize: 11, padding: "3px 8px" }}
            >
              Clear filter ✕
            </button>
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 8, marginTop: 8, fontSize: 11.5 }}>
            {bomKind === "HBOM" && (
              <>
                <div style={{ padding: "6px 10px", background: "var(--bg-2)", borderRadius: 6, border: "1px solid var(--line)" }}>
                  <b style={{ color: "var(--text)" }}>Hardware Discovered:</b> {selectedAgent.hbom.model} ({selectedAgent.hbom.platformType})
                </div>
                <div style={{ padding: "6px 10px", background: "var(--bg-2)", borderRadius: 6, border: "1px solid var(--line)" }}>
                  <b style={{ color: "var(--text)" }}>CPU & Acceleration:</b> {selectedAgent.hbom.cpu}
                </div>
                <div style={{ padding: "6px 10px", background: "var(--bg-2)", borderRadius: 6, border: "1px solid var(--line)" }}>
                  <b style={{ color: "var(--text)" }}>Storage & Security:</b> {selectedAgent.hbom.storage} · {selectedAgent.hbom.securityModules}
                </div>
              </>
            )}

            {bomKind === "SBOM" && (
              <>
                <div style={{ padding: "6px 10px", background: "var(--bg-2)", borderRadius: 6, border: "1px solid var(--line)" }}>
                  <b style={{ color: "var(--text)" }}>OS & Kernel:</b> {selectedAgent.sbom.os}
                </div>
                <div style={{ padding: "6px 10px", background: "var(--bg-2)", borderRadius: 6, border: "1px solid var(--line)" }}>
                  <b style={{ color: "var(--text)" }}>Runtime & Engine:</b> {selectedAgent.sbom.runtime}
                </div>
                <div style={{ padding: "6px 10px", background: "var(--bg-2)", borderRadius: 6, border: "1px solid var(--line)" }}>
                  <b style={{ color: "var(--text)" }}>Key Discovered Packages:</b> {selectedAgent.sbom.keyPackages.join(", ")}
                </div>
              </>
            )}

            {bomKind === "CBOM" && (
              <>
                <div style={{ padding: "6px 10px", background: "var(--bg-2)", borderRadius: 6, border: "1px solid var(--line)" }}>
                  <b style={{ color: "var(--text)" }}>Cryptographic Algorithms:</b> {selectedAgent.cbom.algorithms.join(", ")}
                </div>
                <div style={{ padding: "6px 10px", background: "var(--bg-2)", borderRadius: 6, border: "1px solid var(--line)" }}>
                  <b style={{ color: "var(--text)" }}>Protocols & Cipher Suites:</b> {selectedAgent.cbom.protocols.join(", ")}
                </div>
                <div style={{ padding: "6px 10px", background: "var(--bg-2)", borderRadius: 6, border: "1px solid var(--line)" }}>
                  <b style={{ color: "var(--text)" }}>Host Certificates & Keys:</b> {selectedAgent.cbom.certificates.join(" · ")}
                </div>
              </>
            )}

            {bomKind === "NBOM" && (
              <>
                <div style={{ padding: "6px 10px", background: "var(--bg-2)", borderRadius: 6, border: "1px solid var(--line)" }}>
                  <b style={{ color: "var(--text)" }}>Active Listeners:</b> {selectedAgent.nbom.listeners.join(", ")}
                </div>
                <div style={{ padding: "6px 10px", background: "var(--bg-2)", borderRadius: 6, border: "1px solid var(--line)" }}>
                  <b style={{ color: "var(--text)" }}>Open Ports:</b> {selectedAgent.nbom.ports.map((p) => `TCP/${p}`).join(", ")}
                </div>
              </>
            )}

            {bomKind === "VBOM" && (
              <>
                <div style={{ padding: "6px 10px", background: "var(--bg-2)", borderRadius: 6, border: "1px solid var(--line)" }}>
                  <b style={{ color: "var(--text)" }}>Hardware & Software Vendors:</b> {selectedAgent.vbom.vendors.join(", ")}
                </div>
                <div style={{ padding: "6px 10px", background: "var(--bg-2)", borderRadius: 6, border: "1px solid var(--line)" }}>
                  <b style={{ color: "var(--text)" }}>Support & Maintenance Contracts:</b> {selectedAgent.vbom.contracts.join(", ")}
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

export function AgentFleetMatrix() {
  return (
    <Panel
      title="Agent Fleet Discovery Matrix"
      sub="Direct host-level telemetry and cryptographic assets discovered across all 7 bank servers"
      style={{ marginBottom: 18 }}
    >
      <div style={{ overflowX: "auto" }}>
        <table className="tbl" style={{ width: "100%" }}>
          <thead>
            <tr>
              <th>Bank Server / System</th>
              <th>Agent Hostname</th>
              <th>IP Address</th>
              <th>OS Platform</th>
              <th>Discovered Hardware</th>
              <th>Discovered Software</th>
              <th>Discovered Cryptography</th>
            </tr>
          </thead>
          <tbody>
            {BANK_AGENTS.map((a) => (
              <tr key={a.id}>
                <td>
                  <Badge tone={a.tone}>{a.system}</Badge>
                  <div style={{ fontWeight: 600, fontSize: 12, marginTop: 3 }}>{a.systemLabel}</div>
                </td>
                <td>
                  <span className="mono" style={{ fontSize: 11.5, fontWeight: 600 }}>{a.name}</span>
                </td>
                <td>
                  <code className="mono" style={{ fontSize: 11.5 }}>{a.ip}</code>
                </td>
                <td>
                  <span style={{ fontSize: 11.5 }}>{a.platform}</span>
                </td>
                <td>
                  <span style={{ fontSize: 11.5 }}>{a.hbom.model}</span>
                  <div className="muted" style={{ fontSize: 10.5 }}>{a.hbom.cpu.split("(")[0]}</div>
                </td>
                <td>
                  <span style={{ fontSize: 11.5 }}>{a.sbom.runtime}</span>
                  <div className="muted" style={{ fontSize: 10.5 }}>{a.sbom.keyPackages.slice(0, 2).join(", ")}</div>
                </td>
                <td>
                  <span style={{ display: "flex", gap: 3, flexWrap: "wrap" }}>
                    {a.cbom.algorithms.slice(0, 3).map((algo) => (
                      <Badge key={algo} tone="slate">{algo}</Badge>
                    ))}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}

/* System-wise migration simulation on the TechBOM and the Digital Twin.
 *
 * Pick a business system (SWIFT Gateway, Internet Banking, …). Its whole stack is shown the
 * way the agents and the CMDB know it: every application, the services and crypto libraries
 * under it, its certificates, HSM keys, endpoints and peers, the servers it runs on (with the
 * agents' live samples) and the vendors behind them — and every algorithm each application
 * uses, for what.
 *
 * Choose one change (e.g. RSA → ML-KEM-768) and the answer lists every required update by
 * dependencies, software, hardware, network and vendors, and what the change does to traffic,
 * latency, CPU, storage and HSM load during the migration and when running 24/7. Every figure
 * carries its basis (REFERENCE / MODELLED / MEASURED); nothing is changed.
 */
import React, { useCallback, useEffect, useState } from "react";
import { Panel, Badge } from "./ui";
import { apiSystemChange, apiSystemChangeOverview } from "../lib/api.js";
import type {
  SystemChangeOverview, SystemChangeResult, SystemApplication, SystemRequiredUpdate, SystemUpdateCategory,
  SystemImpactMetric, SystemProblem, SystemSeverity, SystemUseState, SystemCryptoUse, SystemHost,
} from "../lib/api.js";

const CATEGORIES: { key: SystemUpdateCategory; label: string }[] = [
  { key: "dependencies", label: "Dependencies" }, { key: "software", label: "Software" },
  { key: "hardware", label: "Hardware" }, { key: "network", label: "Network" }, { key: "vendors", label: "Vendors" },
];
const SEV_TONE: Record<SystemSeverity, string> = { BLOCKER: "red", HIGH: "orange", MEDIUM: "amber", LOW: "slate", INFO: "slate" };
const USE_LABEL: Record<SystemUseState, string> = {
  MOVES: "Moves", COMPANION: "Companion change", NOT_COVERED: "Not covered", ALREADY_TARGET: "Already target", UNCHANGED: "Unchanged",
};
const USE_TONE: Record<SystemUseState, string> = { MOVES: "violet", COMPANION: "amber", NOT_COVERED: "red", ALREADY_TARGET: "green", UNCHANGED: "" };
const VERDICT: Record<string, { label: string; tone: string; color: string }> = {
  BLOCKED: { label: "Blocked until the blockers are cleared", tone: "red", color: "var(--red)" },
  READY_WITH_UPDATES: { label: "Possible with the updates below", tone: "amber", color: "var(--amber)" },
  READY: { label: "Ready", tone: "green", color: "var(--green)" },
  NOTHING_TO_CHANGE: { label: "Nothing in this system uses it", tone: "slate", color: "var(--faint)" },
};
const PHASE_ORDER = ["before migration", "during migration", "running 24/7"];
const PHASE_LABEL: Record<string, string> = {
  "before migration": "Before migration — must be fixed first", "during migration": "During migration (parallel run)",
  "running 24/7": "Running live, 24/7 (after cut-over)",
};
const TARGETS = ["ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-128s", "FN-DSA-512", "AES-256"];
const BASIS_TONE: Record<string, string> = { REFERENCE: "slate", MODELLED: "violet", MEASURED: "green", "MEASURED+MODELLED": "green" };

const th: React.CSSProperties = { textAlign: "left", padding: "8px 10px", fontSize: 11.5, color: "var(--faint)", fontWeight: 700, borderBottom: "1px solid var(--line)", whiteSpace: "nowrap" };
const td: React.CSSProperties = { padding: "9px 10px", fontSize: 13, borderBottom: "1px solid var(--line)", verticalAlign: "top" };
const mono: React.CSSProperties = { fontFamily: "var(--mono)", fontSize: 12.5 };
const kicker: React.CSSProperties = { fontSize: 11, letterSpacing: ".08em", color: "var(--faint)", fontFamily: "var(--mono)", textTransform: "uppercase", fontWeight: 700 };
const card: React.CSSProperties = { padding: "14px 16px", background: "var(--panel)", border: "1px solid var(--line)", borderRadius: "var(--r)", color: "var(--text)" };
const select: React.CSSProperties = {
  padding: "9px 12px", borderRadius: "var(--r)", border: "1px solid var(--line)", background: "var(--bg)",
  color: "var(--text)", fontFamily: "var(--mono)", fontSize: 13.5, minWidth: 180,
};
const tabStyle = (on: boolean): React.CSSProperties => ({
  padding: "9px 14px", fontSize: 13.5, fontWeight: on ? 700 : 500, cursor: "pointer", background: "transparent",
  border: "none", borderBottom: `2px solid ${on ? "var(--accent)" : "transparent"}`, color: on ? "var(--text)" : "var(--dim)",
});

export function fmtBytes(n: number | null | undefined): string {
  if (n == null || !Number.isFinite(n)) return "—";
  const units: [string, number][] = [["TB", 1e12], ["GB", 1e9], ["MB", 1e6], ["KB", 1e3]];
  for (const [u, s] of units) if (Math.abs(n) >= s) return `${(n / s).toFixed(1)} ${u}`;
  return `${Math.round(n)} B`;
}

function fmtValue(v: number | null | undefined, m: SystemImpactMetric): string {
  if (v == null) return "—";
  if (m.format === "bytes" || m.unit === "bytes/day") return fmtBytes(v) + (m.unit === "bytes/day" ? "/day" : "");
  if (m.unit === "bytes") return v >= 100000 ? fmtBytes(v) : `${Math.round(v).toLocaleString()} B`;
  const n = Math.abs(v) >= 100 ? Math.round(v).toLocaleString() : String(Math.round(v * 1000) / 1000);
  return `${n} ${m.unit}`;
}

function delta(m: SystemImpactMetric, v: number | null): React.ReactNode {
  if (v == null || m.today == null || m.today === 0 || v === m.today) return null;
  const pct = ((v - m.today) / Math.abs(m.today)) * 100;
  const up = pct > 0;
  return (
    <span style={{ marginLeft: 6, fontSize: 10.5, color: up ? "var(--amber)" : "var(--green)" }}>
      {up ? "+" : ""}{Math.abs(pct) >= 1000 ? `${Math.round(pct / 100) / 10}k` : Math.round(pct)}%
    </span>
  );
}

function familiesOf(rows: { family?: string | null }[]): string[] {
  return Array.from(new Set(rows.map((r) => r.family).filter(Boolean) as string[]));
}

/* ------------------------------------------------------------------------------------- */

export default function SystemMigrationSimulation({ initial }: { initial?: { system?: string; from?: string; to?: string } }) {
  const [overview, setOverview] = useState<SystemChangeOverview | null>(null);
  const [loadState, setLoadState] = useState<"loading" | "ready" | "none" | "error">("loading");
  const [loadError, setLoadError] = useState<string | null>(null);
  const [systemName, setSystemName] = useState<string | null>(initial?.system || null);
  const [stack, setStack] = useState<SystemChangeResult | null>(null);
  const [result, setResult] = useState<SystemChangeResult | null>(null);
  const [from, setFrom] = useState(initial?.from || "RSA");
  const [to, setTo] = useState(initial?.to || "ML-KEM-768");
  const [companions, setCompanions] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoadState("loading");
    const r = await apiSystemChangeOverview();
    if (r.data && Array.isArray(r.data.systems)) {
      setOverview(r.data);
      setLoadState("ready");
      setSystemName((cur) => cur || r.data!.systems[0]?.name || null);
    } else if (String(r.error || "").includes("404")) {
      setLoadState("none");
    } else {
      setLoadError(r.detail || r.error || "the systems could not be read");
      setLoadState("error");
    }
  }, []);
  useEffect(() => { void load(); }, [load]);

  /* the selected system's stack */
  useEffect(() => {
    if (!systemName || loadState !== "ready") return;
    let live = true;
    setStack(null);
    setResult(null);
    setError(null);
    void apiSystemChange({ system: systemName }).then((r) => {
      if (!live) return;
      if (r.data) {
        setStack(r.data);
        const fams = familiesOf(r.data.algorithms);
        const first = r.data.suggested_changes[0];
        if (initial?.from && initial.system === systemName) {
          setFrom(initial.from);
          if (initial.to) setTo(initial.to);
        } else if (first) { setFrom(first.from_algo); setTo(first.to_algo); }
        else if (fams.length) setFrom(fams[0]);
      } else setError(r.detail || r.error || "the system could not be read");
    });
    return () => { live = false; };
    // initial is fixed for the component's life
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [systemName, loadState]);

  const run = async (change?: { from_algo: string; to_algo: string }) => {
    if (!systemName) return;
    const f = change?.from_algo ?? from;
    const t = change?.to_algo ?? to;
    if (change) { setFrom(f); setTo(t); }
    setBusy(true);
    setError(null);
    const r = await apiSystemChange({ system: systemName, from_algo: f, to_algo: t, companions });
    setBusy(false);
    if (r.data && r.data.change) setResult(r.data);
    else setError(r.detail || r.error || "the simulation could not be run");
  };

  useEffect(() => {
    if (stack && initial?.from && initial?.to && initial.system === systemName && !result) void run({ from_algo: initial.from, to_algo: initial.to });
    // once, when the linked system's stack arrives
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [stack]);

  if (loadState === "loading") return <Panel title="Reading the TechBOM"><div style={{ fontSize: 12, color: "var(--dim)" }}>Loading the bank's systems…</div></Panel>;
  if (loadState === "none") return <Panel title="No systems to simulate"><div style={{ fontSize: 12.5, color: "var(--dim)" }}>Nothing has been discovered yet — let the agents report and the systems appear here.</div></Panel>;
  if (loadState === "error") return (
    <Panel title="The systems could not be read">
      <div style={{ fontSize: 12.5, color: "var(--dim)" }}>{loadError} — that is not "the estate is empty".</div>
      <button className="btn" style={{ marginTop: 10 }} onClick={() => void load()}>Retry</button>
    </Panel>
  );

  const view = result ?? stack;
  const fams = stack ? familiesOf(stack.algorithms) : [];
  const fromOptions = Array.from(new Set([...fams, ...(stack?.suggested_changes.map((s) => s.from_algo) ?? []), from]));
  const toOptions = Array.from(new Set([...TARGETS, to]));

  return (
    <div>
      <SystemPicker overview={overview!} selected={systemName} onSelect={(n) => setSystemName(n)} />

      {!view && systemName && !error && <Panel title={systemName}><div style={{ fontSize: 12, color: "var(--dim)" }}>Reading the system's stack…</div></Panel>}

      {view && (
        <>
          <SystemHeader view={view} />

          <Panel title="Simulate an algorithm change in this system" sub="every application, dependency, server, network path and vendor of the system is checked">
            <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "flex-end" }}>
              <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11, color: "var(--faint)" }}>
                Change from
                <select aria-label="Change from" value={from} onChange={(e) => setFrom(e.target.value)} style={select}>
                  {fromOptions.map((f) => <option key={f} value={f}>{f}</option>)}
                </select>
              </label>
              <span style={{ paddingBottom: 9, color: "var(--faint)" }}>→</span>
              <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 11, color: "var(--faint)" }}>
                Change to
                <select aria-label="Change to" value={to} onChange={(e) => setTo(e.target.value)} style={select}>
                  {toOptions.map((t) => <option key={t} value={t}>{t}</option>)}
                </select>
              </label>
              <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12, color: "var(--dim)", paddingBottom: 8 }}>
                <input type="checkbox" checked={companions} onChange={(e) => setCompanions(e.target.checked)} aria-label="Include companion change" />
                Move roles the target cannot do to its PQC companion
              </label>
              <button className="btn primary" disabled={busy || !from || !to} onClick={() => void run()}>{busy ? "Simulating…" : "Run simulation"}</button>
              {result && <button className="btn" onClick={() => setResult(null)}>Back to the stack</button>}
            </div>
            {stack && stack.suggested_changes.length > 0 && (
              <div style={{ marginTop: 12 }}>
                <div style={{ ...kicker, marginBottom: 6 }}>Changes this system's crypto calls for</div>
                <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(260px, 1fr))", gap: 8 }}>
                  {stack.suggested_changes.map((s) => {
                    const on = result?.change?.from_algo === s.from_algo && result?.change?.to_algo === s.to_algo;
                    return (
                      <button key={s.label} type="button" onClick={() => void run(s)} aria-label={`Simulate ${s.label}`}
                        style={{ ...card, textAlign: "left", cursor: "pointer", borderColor: on ? "var(--accent)" : "var(--line)", padding: "9px 12px", background: on ? "color-mix(in srgb, var(--accent) 8%, var(--panel))" : "var(--panel)", color: "var(--text)" }}>
                        <div style={{ fontWeight: 700, fontSize: 12.5, fontFamily: "var(--mono)", color: "var(--text)" }}>{s.label}</div>
                        <div style={{ fontSize: 11.5, color: "var(--dim)", marginTop: 2, lineHeight: 1.4 }}>{s.why}</div>
                      </button>
                    );
                  })}
                </div>
              </div>
            )}
            {error && <div role="alert" style={{ marginTop: 10, fontSize: 12, color: "var(--red)" }}>{error}</div>}
          </Panel>

          {result && <ChangeResult result={result} />}

          <StackSection view={view} simulating={!!result} />
        </>
      )}
      {!view && error && <div role="alert" style={{ ...card, color: "var(--red)", fontSize: 12.5 }}>{error}</div>}
    </div>
  );
}

/* ------------------------------------------------------------------------------------- */

function critTone(v?: string | null): string {
  const s = String(v || "").toLowerCase();
  return s === "critical" || s === "tier-0" ? "red" : s === "high" || s === "tier-1" ? "orange" : s === "medium" || s === "tier-2" ? "amber" : "slate";
}

function SystemPicker({ overview, selected, onSelect }: { overview: SystemChangeOverview; selected: string | null; onSelect: (n: string) => void }) {
  return (
    <div role="group" aria-label="Business systems" style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(200px, 1fr))", gap: 8, marginBottom: 14 }}>
      {overview.systems.map((s) => {
        const on = s.name === selected;
        const apps = s.applications.filter((a) => !a.unmapped);
        const families = familiesOf(s.algorithms);
        return (
          <button key={s.id} type="button" aria-pressed={on} onClick={() => onSelect(s.name)}
            style={{ ...card, textAlign: "left", cursor: "pointer", borderColor: on ? "var(--accent)" : "var(--line)",
              background: on ? "color-mix(in srgb, var(--accent) 8%, var(--panel))" : "var(--panel)", color: "var(--text)" }}>
            <div style={{ display: "flex", justifyContent: "space-between", gap: 6, alignItems: "baseline" }}>
              <span style={{ fontWeight: 800, fontSize: 13, color: "var(--text)" }}>{s.name}</span>
              {s.criticality && <Badge tone={critTone(s.criticality)}>{s.criticality}</Badge>}
            </div>
            <div style={{ fontSize: 11, color: "var(--dim)", marginTop: 3 }}>
              {apps.length} application{apps.length === 1 ? "" : "s"} · {s.hosts.length} server{s.hosts.length === 1 ? "" : "s"}
            </div>
            <div style={{ ...mono, fontSize: 10.5, color: "var(--faint)", marginTop: 5 }}>{families.slice(0, 6).join(" · ")}</div>
          </button>
        );
      })}
    </div>
  );
}

function SystemHeader({ view }: { view: SystemChangeResult }) {
  const s = view.system;
  return (
    <Panel title={s.name} sub={[s.business_service, s.owner && `owner ${s.owner}`].filter(Boolean).join(" · ") || undefined}>
      <div style={{ display: "flex", gap: 16, flexWrap: "wrap", fontSize: 12, color: "var(--dim)", marginBottom: 10 }}>
        <span><span style={kicker}>Calls </span>{s.calls.map((c) => c.system).join(", ") || "—"}</span>
        <span><span style={kicker}>Called by </span>{s.called_by.map((c) => c.system).join(", ") || "—"}</span>
        <span><span style={kicker}>Vendors </span>{s.vendors.length}</span>
      </div>
      <div style={{ overflowX: "auto" }}>
        <table aria-label="Servers" style={{ width: "100%", borderCollapse: "collapse" }}>
          <thead><tr>{["Server", "Operating system", "Hardware", "CPU / memory", "Live load (agent)", "Support"].map((h) => <th key={h} style={th}>{h}</th>)}</tr></thead>
          <tbody>{s.hosts.map((h) => <HostRow key={h.id} h={h} />)}</tbody>
        </table>
      </div>
    </Panel>
  );
}

function HostRow({ h }: { h: SystemHost }) {
  const eolPast = h.end_of_life && h.end_of_life <= new Date().toISOString().slice(0, 10);
  return (
    <tr>
      <td style={td}><b>{h.name}</b><div style={{ ...mono, color: "var(--faint)" }}>{h.ip}</div></td>
      <td style={td}>{h.os || "—"}</td>
      <td style={td}>{h.platform || "—"}{h.tpm && <div style={{ fontSize: 11, color: "var(--faint)" }}>TPM {h.tpm}</div>}</td>
      <td style={td}>{h.logical_cpus ? `${h.logical_cpus} vCPU` : "—"}{h.memory_mb ? ` · ${Math.round(h.memory_mb / 1024)} GB` : ""}</td>
      <td style={td}>
        {h.live ? (
          <span>CPU {h.live.cpu_pct ?? "—"}% · RAM {h.live.ram_pct ?? "—"}% <Badge tone="green">measured</Badge></span>
        ) : <span style={{ color: "var(--faint)" }}>no sample — load unknown</span>}
      </td>
      <td style={td}>
        {h.end_of_life ? <span style={{ color: eolPast ? "var(--red)" : "var(--dim)" }}>EOL {h.end_of_life}{eolPast ? " (past)" : ""}</span> : "—"}
        {h.warranty_state && <div style={{ fontSize: 11, color: "var(--faint)" }}>{h.warranty_state.replace(/_/g, " ").toLowerCase()}</div>}
      </td>
    </tr>
  );
}

/* ------------------------------------------------------------------------------------- */

function ChangeResult({ result }: { result: SystemChangeResult }) {
  const [tab, setTab] = useState<"updates" | "impact" | "uses" | "plan">("updates");
  const v = VERDICT[result.verdict || "READY"];
  const c = result.use_counts!;
  const updatesTotal = Object.values(result.update_counts || {}).reduce((a, b) => a + b, 0);
  const changed = (result.uses || []).filter((u) => u.change && u.change !== "UNCHANGED");
  const companionRoles = Object.entries(result.change?.companion_for || {});
  return (
    <section aria-label="Simulation result" style={{ marginBottom: 14 }}>
      <div style={{ ...card, borderLeft: `4px solid ${v.color}`, marginBottom: 12 }}>
        <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
          <Badge tone={v.tone}>{v.label}</Badge>
          <span style={{ ...mono, color: "var(--dim)" }}>{result.change!.from_algo} → {result.change!.to_algo}</span>
        </div>
        <div style={{ fontSize: 14, fontWeight: 700, margin: "8px 0 10px" }}>{result.headline}</div>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(130px, 1fr))", gap: 8 }}>
          <Stat label="Uses that move" value={c.MOVES} />
          <Stat label="Need the companion" value={c.COMPANION} tone={c.COMPANION ? "var(--amber)" : undefined} />
          <Stat label="Not covered" value={c.NOT_COVERED} tone={c.NOT_COVERED ? "var(--red)" : undefined} />
          <Stat label="Required updates" value={updatesTotal} />
          <Stat label="Blockers" value={result.blockers ?? 0} tone={(result.blockers ?? 0) ? "var(--red)" : "var(--green)"} />
        </div>
        {c.COMPANION > 0 && companionRoles.length > 0 && (
          <div style={{ marginTop: 10, fontSize: 12, color: "var(--dim)", lineHeight: 1.5 }}>
            <b style={{ color: "var(--text)" }}>{result.change!.to_algo}</b> does {result.change!.target_roles.map((r) => r.replace(/_/g, " ")).join(" and ")} only.{" "}
            {companionRoles.map(([role, alg]) => `${role.replace(/_/g, " ")} moves to ${alg}`).join("; ")} — the companion change, listed with its own updates.
          </div>
        )}
      </div>

      <div role="tablist" aria-label="Result views" style={{ display: "flex", gap: 2, borderBottom: "1px solid var(--line)", marginBottom: 12, flexWrap: "wrap" }}>
        <button role="tab" aria-selected={tab === "updates"} style={tabStyle(tab === "updates")} onClick={() => setTab("updates")}>Required updates ({updatesTotal})</button>
        <button role="tab" aria-selected={tab === "impact"} style={tabStyle(tab === "impact")} onClick={() => setTab("impact")}>Impact: migration &amp; 24/7 ({(result.problems || []).length})</button>
        <button role="tab" aria-selected={tab === "uses"} style={tabStyle(tab === "uses")} onClick={() => setTab("uses")}>Crypto changes ({changed.length})</button>
        <button role="tab" aria-selected={tab === "plan"} style={tabStyle(tab === "plan")} onClick={() => setTab("plan")}>Plan</button>
      </div>
      {tab === "updates" && <UpdatesView result={result} />}
      {tab === "impact" && <ImpactView result={result} />}
      {tab === "uses" && <UsesTable uses={changed} />}
      {tab === "plan" && <PlanView result={result} />}

      <details style={{ ...card, marginTop: 12 }}>
        <summary style={{ cursor: "pointer", fontSize: 12.5, fontWeight: 700 }}>Assumptions and limits</summary>
        <div style={{ ...kicker, marginTop: 10 }}>Model assumptions</div>
        <ul style={{ margin: "4px 0 0", paddingLeft: 18, fontSize: 12, color: "var(--dim)", lineHeight: 1.6 }}>
          {(result.impact?.assumptions || []).map((a) => <li key={a}>{a}</li>)}
        </ul>
        <div style={{ ...kicker, marginTop: 10 }}>What this simulation cannot see</div>
        <ul style={{ margin: "4px 0 0", paddingLeft: 18, fontSize: 12, color: "var(--dim)", lineHeight: 1.6 }}>
          {(result.limits || []).map((a) => <li key={a}>{a}</li>)}
        </ul>
      </details>
    </section>
  );
}

function Stat({ label, value, tone }: { label: string; value: number; tone?: string }) {
  return (
    <div style={{ padding: "8px 10px", border: "1px solid var(--line)", borderRadius: "var(--r)", background: "var(--bg)" }}>
      <div style={{ fontSize: 20, fontWeight: 800, color: tone || "var(--text)" }}>{value}</div>
      <div style={{ fontSize: 11, color: "var(--faint)" }}>{label}</div>
    </div>
  );
}

function UpdatesView({ result }: { result: SystemChangeResult }) {
  const counts = result.update_counts!;
  const firstNonEmpty = CATEGORIES.find((c) => counts[c.key] > 0)?.key || "software";
  const [cat, setCat] = useState<SystemUpdateCategory>(firstNonEmpty);
  const rows = result.required_updates?.[cat] || [];
  return (
    <div>
      <div role="tablist" aria-label="Update categories" style={{ display: "inline-flex", border: "1px solid var(--line)", borderRadius: "var(--r)", overflow: "hidden", marginBottom: 10, flexWrap: "wrap" }}>
        {CATEGORIES.map((c) => {
          const on = c.key === cat;
          const blockers = (result.required_updates?.[c.key] || []).filter((u) => u.severity === "BLOCKER").length;
          return (
            <button key={c.key} role="tab" aria-selected={on} onClick={() => setCat(c.key)}
              style={{ padding: "7px 14px", fontSize: 12, border: "none", borderRight: "1px solid var(--line)", cursor: "pointer",
                background: on ? "color-mix(in srgb, var(--violet) 16%, transparent)" : "transparent", color: on ? "var(--text)" : "var(--dim)", fontWeight: on ? 700 : 500 }}>
              {c.label} <span style={{ color: "var(--faint)" }}>{counts[c.key]}</span>
              {blockers > 0 && <span style={{ marginLeft: 6, color: "var(--red)", fontSize: 10.5 }}>● {blockers}</span>}
            </button>
          );
        })}
      </div>
      {rows.length === 0 ? (
        <div style={{ ...card, fontSize: 12.5, color: "var(--dim)" }}>No {cat} update is needed for this change.</div>
      ) : (
        <div style={{ overflowX: "auto" }}>
          <table aria-label={`${cat} updates`} style={{ width: "100%", borderCollapse: "collapse" }}>
            <thead><tr>{["Severity", "What", "Today → required", "Why", "Who · when"].map((h) => <th key={h} style={th}>{h}</th>)}</tr></thead>
            <tbody>{rows.map((u, i) => <UpdateRow key={`${u.subject}-${i}`} u={u} />)}</tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function UpdateRow({ u }: { u: SystemRequiredUpdate }) {
  return (
    <tr>
      <td style={td}><Badge tone={SEV_TONE[u.severity]}>{u.severity}</Badge>{u.status === "UNKNOWN" && <div style={{ fontSize: 10.5, color: "var(--faint)", marginTop: 3 }}>unknown</div>}</td>
      <td style={{ ...td, minWidth: 180 }}>
        <b>{u.subject}</b>
        {u.kind && <div style={{ fontSize: 11, color: "var(--faint)" }}>{u.kind}</div>}
        {u.applications.length > 0 && <div style={{ fontSize: 11, color: "var(--dim)", marginTop: 2 }}>{u.applications.join(", ")}</div>}
      </td>
      <td style={{ ...td, minWidth: 200 }}>
        {u.current && <div style={{ ...mono, color: "var(--faint)" }}>{u.current}</div>}
        <div style={{ ...mono, color: "var(--text)" }}>→ {u.required}</div>
      </td>
      <td style={{ ...td, color: "var(--dim)", lineHeight: 1.45, maxWidth: 380 }}>{u.why}</td>
      <td style={{ ...td, whiteSpace: "nowrap", color: "var(--dim)" }}>{u.owner}<div style={{ fontSize: 11, color: "var(--faint)" }}>{u.phase}</div></td>
    </tr>
  );
}

function ImpactView({ result }: { result: SystemChangeResult }) {
  const problems = result.problems || [];
  const apps = result.impact?.applications || [];
  const hsm = (result.impact?.hsm || []).filter((h) => h.touched);
  return (
    <div>
      {PHASE_ORDER.map((phase) => {
        const rows = problems.filter((p) => p.phase === phase);
        if (!rows.length) return null;
        return (
          <div key={phase} style={{ marginBottom: 12 }}>
            <div style={{ ...kicker, marginBottom: 6 }}>{PHASE_LABEL[phase]} · {rows.length}</div>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(320px, 1fr))", gap: 8 }}>
              {rows.map((p, i) => <ProblemCard key={`${p.title}-${i}`} p={p} />)}
            </div>
          </div>
        );
      })}
      {hsm.map((h) => (
        <div key={h.hsm_id} style={{ ...card, marginBottom: 12 }}>
          <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 6 }}>
            <b style={{ fontSize: 12.5 }}>{h.hsm} — HSM throughput at peak</b>
            <Badge tone="violet">DECLARED</Badge>
          </div>
          {(["today", "during"] as const).map((k) => {
            const ops = k === "today" ? h.today_ops : h.during_ops;
            const share = k === "today" ? h.today_share : h.during_share;
            const color = (share ?? 0) >= 0.8 ? "var(--red)" : (share ?? 0) >= 0.7 ? "var(--amber)" : "var(--green)";
            return (
              <div key={k} style={{ marginTop: 8 }}>
                <div style={{ fontSize: 11.5, color: "var(--dim)", display: "flex", justifyContent: "space-between" }}>
                  <span>{k === "today" ? "Today" : "During migration (dual signing)"}</span>
                  <span style={mono}>{Math.round(ops)} / {h.licensed ?? "?"} ops/s{share != null ? ` · ${Math.round(share * 100)}%` : ""}</span>
                </div>
                <div style={{ height: 7, background: "var(--line)", borderRadius: 99, marginTop: 3, overflow: "hidden" }}>
                  <div style={{ width: `${Math.min(100, (share ?? 0) * 100)}%`, height: "100%", background: color }} />
                </div>
              </div>
            );
          })}
          <div style={{ fontSize: 11, color: "var(--faint)", marginTop: 6 }}>{h.note}. Shared by {h.applications.join(", ")}.</div>
        </div>
      ))}
      {apps.length === 0 && problems.length === 0 && (
        <div style={{ ...card, fontSize: 12.5, color: "var(--dim)" }}>No application in this change declares a workload, so no traffic or capacity figure can be modelled.</div>
      )}
      {apps.map((a) => (
        <div key={a.application} style={{ ...card, marginBottom: 12 }}>
          <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 6, marginBottom: 6 }}>
            <b style={{ fontSize: 13 }}>{a.application}</b>
            <span style={{ fontSize: 11, color: "var(--faint)" }}>{a.clients} clients · RTT {a.rtt_ms} ms</span>
          </div>
          {a.metrics.length === 0 ? <div style={{ fontSize: 12, color: "var(--dim)" }}>No figure applies to this change.</div> : (
            <div style={{ overflowX: "auto" }}>
              <table aria-label={`${a.application} impact`} style={{ width: "100%", borderCollapse: "collapse" }}>
                <thead><tr>{["Area", "Metric", "Today", "During migration", "After cut-over (24/7)", "Basis"].map((h) => <th key={h} style={th}>{h}</th>)}</tr></thead>
                <tbody>
                  {a.metrics.map((m) => (
                    <tr key={m.metric}>
                      <td style={{ ...td, color: "var(--faint)", textTransform: "capitalize" }}>{m.area}</td>
                      <td style={td}>{m.metric}{m.note && <div style={{ fontSize: 11, color: "var(--faint)", marginTop: 2 }}>{m.note}</div>}</td>
                      <td style={{ ...td, ...mono }}>{fmtValue(m.today, m)}</td>
                      <td style={{ ...td, ...mono }}>{fmtValue(m.during, m)}{delta(m, m.during)}</td>
                      <td style={{ ...td, ...mono }}>{fmtValue(m.after, m)}{delta(m, m.after)}</td>
                      <td style={td}><Badge tone={BASIS_TONE[m.basis] || "slate"}>{m.basis}</Badge></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ))}
    </div>
  );
}

function ProblemCard({ p }: { p: SystemProblem }) {
  return (
    <div style={{ ...card, borderLeft: `3px solid var(--${SEV_TONE[p.severity] === "slate" ? "faint" : SEV_TONE[p.severity]})` }}>
      <div style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
        <Badge tone={SEV_TONE[p.severity]}>{p.severity}</Badge>
        <span style={{ ...kicker }}>{p.area}</span>
        {p.application && <span style={{ fontSize: 11, color: "var(--faint)" }}>· {p.application}</span>}
      </div>
      <div style={{ fontWeight: 700, fontSize: 12.5, margin: "6px 0 4px" }}>{p.title}</div>
      <div style={{ fontSize: 12, color: "var(--dim)", lineHeight: 1.45 }}>{p.detail}</div>
      <div style={{ fontSize: 12, marginTop: 6 }}><span style={kicker}>Action </span>{p.action}</div>
    </div>
  );
}

function UsesTable({ uses, showChange = true }: { uses: SystemCryptoUse[]; showChange?: boolean }) {
  if (!uses.length) return <div style={{ ...card, fontSize: 12.5, color: "var(--dim)" }}>No crypto use found.</div>;
  return (
    <div style={{ overflowX: "auto" }}>
      <table aria-label="Crypto in use" style={{ width: "100%", borderCollapse: "collapse" }}>
        <thead><tr>{["Algorithm", "Role · purpose", "Component", "Basis", ...(showChange ? ["Change"] : [])].map((h) => <th key={h} style={th}>{h}</th>)}</tr></thead>
        <tbody>
          {uses.map((u, i) => (
            <tr key={`${u.application}-${u.component}-${u.purpose}-${i}`}>
              <td style={{ ...td, ...mono, fontWeight: 700 }}>{u.algorithm}</td>
              <td style={td}><span style={{ textTransform: "capitalize" }}>{u.role.replace(/_/g, " ")}</span><div style={{ fontSize: 11, color: "var(--dim)" }}>{u.purpose}{u.protocol ? ` · ${u.protocol}` : ""}</div></td>
              <td style={td}>{u.component}{u.application && <div style={{ fontSize: 11, color: "var(--faint)" }}>{u.application}</div>}{u.detail && <div style={{ fontSize: 11, color: "var(--faint)" }}>{u.detail}</div>}</td>
              <td style={{ ...td, fontSize: 11, color: "var(--faint)" }}>{u.basis.toLowerCase()}</td>
              {showChange && (
                <td style={td}>
                  {u.change && u.change !== "UNCHANGED" ? <Badge tone={USE_TONE[u.change]}>{USE_LABEL[u.change]}</Badge> : <span style={{ color: "var(--faint)", fontSize: 11 }}>—</span>}
                  {u.new_algorithm && <div style={{ ...mono, marginTop: 3 }}>→ {u.new_algorithm}</div>}
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function PlanView({ result }: { result: SystemChangeResult }) {
  return (
    <ol style={{ listStyle: "none", padding: 0, margin: 0, display: "grid", gap: 8 }}>
      {(result.phases || []).map((p, i) => (
        <li key={p.phase} style={card}>
          <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <span style={{ width: 22, height: 22, borderRadius: 99, display: "grid", placeItems: "center", background: "var(--violet)", color: "var(--on-accent)", fontSize: 11, fontWeight: 800 }}>{i + 1}</span>
            <b style={{ textTransform: "capitalize", fontSize: 13 }}>{p.phase}</b>
            <span style={{ fontSize: 11, color: "var(--faint)" }}>{p.count} update{p.count === 1 ? "" : "s"}{p.blockers ? ` · ${p.blockers} blocker(s)` : ""}</span>
          </div>
          <ul style={{ margin: "6px 0 0", paddingLeft: 32, fontSize: 12, color: "var(--dim)", lineHeight: 1.6 }}>
            {p.steps.map((s) => <li key={s}>{s}</li>)}
          </ul>
        </li>
      ))}
    </ol>
  );
}

/* ------------------------------------------------------------------------------------- */

function StackSection({ view, simulating }: { view: SystemChangeResult; simulating: boolean }) {
  const apps = view.applications;
  const inChange = new Set((view.application_summary || []).filter((a) => a.in_change).map((a) => a.application));
  return (
    <Panel title="The system's stack" sub="each application with its software, certificates, keys, network and the algorithms it uses">
      <div style={{ display: "grid", gap: 8 }}>
        {apps.map((a, i) => (
          <AppCard key={a.id} app={a} open={simulating ? inChange.has(a.name) : i === 0} inChange={simulating && inChange.has(a.name)}
            uses={simulating ? (view.uses || []).filter((u) => u.application === a.name) : a.uses} simulating={simulating} />
        ))}
      </div>
    </Panel>
  );
}

function AppCard({ app, open, inChange, uses, simulating }: { app: SystemApplication; open: boolean; inChange: boolean; uses: SystemCryptoUse[]; simulating: boolean }) {
  const w = app.workload || {};
  const allUses = simulating
    ? app.uses.map((u) => uses.find((x) => x.component === u.component && x.purpose === u.purpose && x.algorithm === u.algorithm) || { ...u, change: "UNCHANGED" as SystemUseState })
    : app.uses;
  const workloadBits = [
    w.peak_new_tls_sessions_per_second && `${w.peak_new_tls_sessions_per_second} new TLS/s at peak`,
    w.signatures_per_day && `${Number(w.signatures_per_day).toLocaleString()} signatures/day`,
    w.daily_requests && `${Number(w.daily_requests).toLocaleString()} requests/day`,
    w.hsm_operations_per_second_peak && `${w.hsm_operations_per_second_peak} HSM ops/s`,
  ].filter(Boolean) as string[];
  return (
    <details open={open} style={{ ...card, borderColor: inChange ? "var(--violet)" : "var(--line)" }}>
      <summary style={{ cursor: "pointer", display: "flex", gap: 10, alignItems: "baseline", flexWrap: "wrap" }}>
        <b style={{ fontSize: 13 }}>{app.name}</b>
        <span style={{ fontSize: 11.5, color: "var(--faint)" }}>{app.host} · {app.services.join(", ") || "no service"}</span>
        {inChange && <Badge tone="violet">in this change</Badge>}
        <span style={{ ...mono, fontSize: 10.5, color: "var(--dim)", marginLeft: "auto" }}>{app.algorithms.slice(0, 6).join(" · ")}{app.algorithms.length > 6 ? ` +${app.algorithms.length - 6}` : ""}</span>
      </summary>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))", gap: 12, marginTop: 12 }}>
        <Facet title="Software">
          {app.libraries.map((l) => <Line key={l.name} main={l.name} sub={[l.vendor, l.package].filter(Boolean).join(" · ")} />)}
          {app.packages.filter((p) => p.ecosystem !== "os").map((p) => <Line key={p.name} main={`${p.name} ${p.version || ""}`} sub={p.vendor || p.ecosystem || ""} />)}
          {!app.libraries.length && !app.packages.length && <Empty />}
        </Facet>
        <Facet title="Certificates & keys">
          {app.certificates.map((c) => <Line key={c.id} main={`${c.name} · ${c.key || "?"}`} sub={`${c.purpose}${c.expires_in_days != null ? ` · ${c.expires_in_days} d left` : ""}`} warn={c.expires_in_days != null && c.expires_in_days < 60} />)}
          {app.hsms.flatMap((h) => h.slots.filter((s) => !s.application || s.application === app.name || app.services.includes("hsm-sim")).map((s) => (
            <Line key={`${h.id}-${s.slot}`} main={`HSM slot ${s.slot} ${s.label} · ${s.algorithm}`} sub={`${s.usage}${s.application ? ` · ${s.application}` : ""}`} />
          )))}
          {!app.certificates.length && !app.hsms.length && <Empty />}
        </Facet>
        <Facet title="Network">
          {app.listens.map((e) => <Line key={e.id} main={`listens ${e.name}`} sub={e.service} />)}
          {app.peers.map((e) => <Line key={e.id} main={`calls ${e.name}`} sub={e.service} />)}
          {app.protocols.length > 0 && <Line main={app.protocols.join(", ")} sub="TLS versions enabled" warn={!app.protocols.includes("TLSv1.3")} />}
          {!app.listens.length && !app.peers.length && <Empty />}
        </Facet>
        <Facet title="Hardware & workload">
          {app.hsms.map((h) => <Line key={h.id} main={h.name} sub={`${h.vendor || ""} · firmware ${h.firmware || "?"} · ${h.licensed_ops ?? "?"} ops/s licensed`} />)}
          {workloadBits.map((b) => <Line key={b} main={b} sub="capacity plan (declared)" />)}
          {w.clients && <Line main={`${w.clients} clients`} sub={w.token_transport ? `token in ${w.token_transport}` : ""} />}
          {!app.hsms.length && !workloadBits.length && <Empty />}
        </Facet>
      </div>
      <div style={{ ...kicker, margin: "14px 0 6px" }}>Crypto in use ({allUses.length})</div>
      <UsesTable uses={allUses.map((u) => ({ ...u, application: undefined }))} showChange={simulating} />
    </details>
  );
}

function Facet({ title, children }: { title: string; children: React.ReactNode }) {
  return <div><div style={{ ...kicker, marginBottom: 6 }}>{title}</div><div style={{ display: "grid", gap: 5 }}>{children}</div></div>;
}
function Line({ main, sub, warn }: { main: string; sub?: string; warn?: boolean }) {
  return (
    <div>
      <div style={{ fontSize: 12, color: warn ? "var(--amber)" : "var(--text)" }}>{main}</div>
      {sub && <div style={{ fontSize: 11, color: "var(--faint)" }}>{sub}</div>}
    </div>
  );
}
function Empty() { return <div style={{ fontSize: 11.5, color: "var(--faint)" }}>none observed</div>; }

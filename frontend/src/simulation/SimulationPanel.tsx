import { useState } from "react";
import { api, errorMessage } from "../api/client";
import type { Project } from "../editor/types";
import { deviceDef } from "../editor/deviceTypes";
import {
  COMMON_PORTS, CONTROL_LABELS, DECISION_LABELS, FLOW_VERDICT_LABELS, PATH_VERDICT_LABELS, pathElements,
  type AttackPathReport, type FlowQuery, type FlowSimulation, type SimulatedPath,
} from "./labels";

interface Props {
  project: Project;
  saved: Project | null;
  onFocus: (nodeIds: string[], edgeIds: string[]) => void;
}

function nodeOptions(project: Project) {
  return [...project.nodes].sort((a, b) => a.name.localeCompare(b.name, "fr"))
    .map((n) => <option key={n.id} value={n.id}>{n.name} ({deviceDef(n.device_type).label})</option>);
}

export function SimulationPanel({ project, saved, onFocus }: Props) {
  const [mode, setMode] = useState<"flow" | "attack">("flow");
  return (
    <div className="simulation-panel">
      <p className="sim-banner" role="note">
        SIMULATION sur le modèle : aucun paquet n'est envoyé, aucun équipement réel n'est contacté.
      </p>
      <div className="segmented" role="radiogroup" aria-label="Type de simulation">
        <label><input type="radio" name="sim-mode" checked={mode === "flow"} onChange={() => setMode("flow")} /> Flux</label>
        <label><input type="radio" name="sim-mode" checked={mode === "attack"} onChange={() => setMode("attack")} /> Chemins d'attaque</label>
      </div>
      {mode === "flow"
        ? <FlowForm project={project} saved={saved} onFocus={onFocus} />
        : <AttackForm project={project} onFocus={onFocus} />}
    </div>
  );
}

function FlowForm({ project, saved, onFocus }: Props) {
  const [source, setSource] = useState("");
  const [target, setTarget] = useState("");
  const [protocol, setProtocol] = useState<FlowQuery["protocol"]>("tcp");
  const [port, setPort] = useState("80");
  const [sourceIp, setSourceIp] = useState("");
  const [compare, setCompare] = useState(false);
  const [result, setResult] = useState<FlowSimulation | null>(null);
  const [before, setBefore] = useState<FlowSimulation | string | null>(null);
  const [error, setError] = useState("");
  const [running, setRunning] = useState(false);

  const run = async () => {
    setError(""); setRunning(true); setBefore(null);
    const query: FlowQuery = {
      source_node_id: source, target_node_id: target, protocol,
      port: protocol === "icmp" ? null : Number(port), source_ip: sourceIp.trim() || null, max_paths: 3,
    };
    try {
      const { data, error: err } = await api.POST("/api/simulation/flow", { body: { project, query } });
      if (err || !data) { setResult(null); setError(errorMessage(err)); return; }
      setResult(data);
      const first = data.paths.find((p) => p.verdict === data.verdict) ?? data.paths[0];
      if (first) { const el = pathElements([first]); onFocus(el.nodeIds, el.edgeIds); }
      if (compare && saved) {
        const ok = saved.nodes.some((n) => n.id === source) && saved.nodes.some((n) => n.id === target);
        if (!ok) setBefore("la source ou la cible n'existe pas dans la version enregistrée");
        else {
          const prev = await api.POST("/api/simulation/flow", { body: { project: saved, query } });
          setBefore(prev.data ?? errorMessage(prev.error));
        }
      }
    } catch {
      setError("serveur injoignable");
    } finally {
      setRunning(false);
    }
  };

  const ready = source && target && source !== target && (protocol === "icmp" || /^\d+$/.test(port));
  return (
    <>
      <form className="sim-form" onSubmit={(e) => { e.preventDefault(); if (ready) void run(); }}>
        <label>Source<select aria-label="Source" value={source} onChange={(e) => setSource(e.target.value)}>
          <option value="">— choisir —</option>{nodeOptions(project)}</select></label>
        <label>Cible<select aria-label="Cible" value={target} onChange={(e) => setTarget(e.target.value)}>
          <option value="">— choisir —</option>{nodeOptions(project)}</select></label>
        <div className="sim-row">
          <label>Protocole<select aria-label="Protocole" value={protocol} onChange={(e) => setProtocol(e.target.value as FlowQuery["protocol"])}>
            <option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP (ping)</option>
          </select></label>
          {protocol !== "icmp" && (
            <label>Port<input aria-label="Port" value={port} inputMode="numeric" list="common-ports" onChange={(e) => setPort(e.target.value)} /></label>
          )}
          <datalist id="common-ports">
            {COMMON_PORTS.filter((p) => p.protocol === protocol).map((p) => <option key={p.port} value={p.port}>{p.label}</option>)}
          </datalist>
        </div>
        <label>Adresse source (facultatif)<input value={sourceIp} placeholder="déduite de la source"
               onChange={(e) => setSourceIp(e.target.value)} /></label>
        <label className="inline"><input type="checkbox" checked={compare} disabled={!saved}
               onChange={(e) => setCompare(e.target.checked)} /> Comparer avec la version enregistrée</label>
        <button type="submit" className="primary" disabled={!ready || running}>{running ? "Simulation…" : "Simuler le flux"}</button>
      </form>
      {error && <p role="alert" className="error">Simulation impossible : {error}</p>}
      {result && <FlowResult result={result} onFocus={onFocus} />}
      {before && (
        <div className="compare">
          <h3>Version enregistrée</h3>
          {typeof before === "string" ? <p>Comparaison impossible : {before}.</p> : (
            <p>
              Avant : <strong>{FLOW_VERDICT_LABELS[before.verdict]}</strong> → maintenant :{" "}
              <strong>{result ? FLOW_VERDICT_LABELS[result.verdict] : "—"}</strong>
              {result && before.verdict === result.verdict ? " (inchangé)" : ""}
            </p>
          )}
        </div>
      )}
    </>
  );
}

function FlowResult({ result, onFocus }: { result: FlowSimulation; onFocus: Props["onFocus"] }) {
  return (
    <section className="sim-result" aria-label="Résultat de la simulation">
      <p className={`verdict verdict-${result.verdict}`}>{FLOW_VERDICT_LABELS[result.verdict]}</p>
      <p>{result.summary}</p>
      {result.paths.map((p, i) => <PathView key={i} path={p} index={i} onFocus={onFocus} />)}
      <details>
        <summary>Hypothèses et limites</summary>
        <ul>{result.assumptions.map((a) => <li key={a}>{a}</li>)}</ul>
        <ul className="hint">{result.limitations.map((a) => <li key={a}>{a}</li>)}</ul>
      </details>
    </section>
  );
}

function PathView({ path, index, onFocus }: { path: SimulatedPath; index: number; onFocus: Props["onFocus"] }) {
  const { nodeIds, edgeIds } = pathElements([path]);
  return (
    <div className="sim-path">
      <p>
        <strong>Chemin {index + 1}</strong> ({PATH_VERDICT_LABELS[path.verdict]}) :{" "}
        {path.nodes.map((n) => n.label).join(" → ")}{" "}
        <button type="button" className="link-button" onClick={() => onFocus(nodeIds, edgeIds)}>Montrer</button>
      </p>
      <p className="hint">De {path.source_address} vers {path.target_address}</p>
      {path.decisions.length === 0
        ? <p className="hint">Aucun contrôle déclaré sur ce chemin.</p>
        : (
          <ol className="decisions">
            {path.decisions.map((d, i) => (
              <li key={i} className={`decision decision-${d.verdict}`}>
                <strong>{d.node.label}</strong> · {CONTROL_LABELS[d.control]} : {DECISION_LABELS[d.verdict]}
                {d.rule && <><br /><code>{d.rule}</code></>}
                <br /><span className="hint">{d.reason}</span>
              </li>
            ))}
          </ol>
        )}
    </div>
  );
}

function AttackForm({ project, onFocus }: Omit<Props, "saved">) {
  const [entry, setEntry] = useState("");
  const [target, setTarget] = useState("");
  const [report, setReport] = useState<AttackPathReport | null>(null);
  const [error, setError] = useState("");
  const [running, setRunning] = useState(false);

  const run = async () => {
    setError(""); setRunning(true);
    try {
      const { data, error: err } = await api.POST("/api/simulation/attack-paths", {
        body: { project, query: { entry_node_ids: entry ? [entry] : [], target_node_ids: target ? [target] : [], max_paths: 5, max_depth: 4 } },
      });
      if (err || !data) { setReport(null); setError(errorMessage(err)); return; }
      setReport(data);
    } catch {
      setError("serveur injoignable");
    } finally {
      setRunning(false);
    }
  };

  return (
    <>
      <form className="sim-form" onSubmit={(e) => { e.preventDefault(); void run(); }}>
        <label>Point d'entrée supposé<select aria-label="Point d'entrée supposé" value={entry} onChange={(e) => setEntry(e.target.value)}>
          <option value="">Automatique (Internet et zones non fiables)</option>{nodeOptions(project)}</select></label>
        <label>Cible<select aria-label="Cible du scénario" value={target} onChange={(e) => setTarget(e.target.value)}>
          <option value="">Automatique (actifs sensibles)</option>{nodeOptions(project)}</select></label>
        <button type="submit" className="primary" disabled={running}>{running ? "Exploration…" : "Explorer"}</button>
      </form>
      {error && <p role="alert" className="error">Exploration impossible : {error}</p>}
      {report && (
        <section className="sim-result" aria-label="Chemins d'attaque hypothétiques">
          <p className="disclaimer">{report.disclaimer}</p>
          <p>{report.message}</p>
          <ol className="attack-paths">
            {report.paths.map((ap) => {
              const { nodeIds, edgeIds } = pathElements(ap.steps.map((s) => ({ nodes: s.network_path, edge_ids: s.edge_ids })));
              return (
                <li key={ap.id}>
                  <details className="finding">
                    <summary>
                      <span className="finding-title">{ap.entry.label} → {ap.target.label}</span>
                      <span className="finding-meta">{ap.steps.length} étape(s){ap.unknown_steps ? `, ${ap.unknown_steps} non tranchée(s)` : ""}</span>
                    </summary>
                    <p><button type="button" className="link-button" onClick={() => onFocus(nodeIds, edgeIds)}>Montrer sur le schéma</button></p>
                    <ol className="attack-steps">
                      {ap.steps.map((s, i) => (
                        <li key={i}>
                          <strong>{s.source.label} → {s.target.label}</strong> · {s.service.name} ({s.service.protocol.toUpperCase()} {s.service.port})
                          {" "}· flux {s.flow_verdict === "allowed" ? "autorisé" : "indéterminé"}
                          <p>{s.hypothesis}</p>
                          <p className="hint">Par : {s.network_path.map((n) => n.label).join(" → ")}</p>
                          {s.aggravating.length > 0 && (
                            <><h4>Facteurs aggravants (analyse)</h4><ul>{s.aggravating.map((a) => <li key={a}>{a}</li>)}</ul></>
                          )}
                          <h4>Pour couper cette étape</h4>
                          <p>{s.mitigation}</p>
                        </li>
                      ))}
                    </ol>
                  </details>
                </li>
              );
            })}
          </ol>
          <details>
            <summary>Limites</summary>
            <ul className="hint">{report.limitations.map((l) => <li key={l}>{l}</li>)}</ul>
          </details>
          <p className="hint">{report.flow_evaluations} flux évalués.</p>
        </section>
      )}
    </>
  );
}

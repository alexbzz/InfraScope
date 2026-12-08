import { useState } from "react";
import { api, errorMessage } from "../api/client";
import type { Project } from "../editor/types";
import { affectedNodeIds, KIND_LABELS, SEVERITIES, SEVERITY_LABELS, type AnalysisReport, type Finding, type Severity } from "./labels";

const SOURCE_LABELS: Record<string, string> = { manual: "saisie manuelle", import: "import", simulation: "simulation" };

export interface AnalysisState {
  report: AnalysisReport;
  snapshot: string;  // JSON du projet analysé, pour signaler un résultat périmé
}

interface Props {
  project: Project;
  saved: Project | null;
  state: AnalysisState | null;
  onState: (s: AnalysisState) => void;
  onFocus: (nodeIds: string[]) => void;
}

export function AnalysisPanel({ project, saved, state, onState, onFocus }: Props) {
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const [hidden, setHidden] = useState<Set<Severity>>(new Set());
  const [diff, setDiff] = useState<{ added: Finding[]; resolved: Finding[] } | string | null>(null);
  const stale = state !== null && state.snapshot !== JSON.stringify(project);

  const run = async () => {
    setRunning(true);
    setError("");
    const snapshot = JSON.stringify(project);
    try {
      const { data, error: err } = await api.POST("/api/analysis", { body: project });
      if (err || !data) setError(errorMessage(err));
      else { onState({ report: data, snapshot }); setDiff(null); }
    } catch {
      setError("serveur injoignable");
    } finally {
      setRunning(false);
    }
  };

  // Avant/après : compare les résultats du projet affiché à ceux de la version enregistrée.
  const compare = async () => {
    if (!saved || !state) return;
    try {
      const { data, error: err } = await api.POST("/api/analysis", { body: saved });
      if (err || !data) return setDiff(errorMessage(err));
      const before = new Set(data.findings.map((f) => f.id));
      const now = new Set(state.report.findings.map((f) => f.id));
      setDiff({ added: state.report.findings.filter((f) => !before.has(f.id)),
                resolved: data.findings.filter((f) => !now.has(f.id)) });
    } catch {
      setDiff("serveur injoignable");
    }
  };

  const toggle = (s: Severity) => setHidden((h) => {
    const next = new Set(h);
    if (next.has(s)) next.delete(s); else next.add(s);
    return next;
  });

  const report = state?.report;
  const shown = report?.findings.filter((f) => !hidden.has(f.severity)) ?? [];

  return (
    <div className="analysis-panel">
      <div className="analysis-actions">
        <button type="button" className="primary" onClick={() => void run()} disabled={running}>
          {running ? "Analyse…" : report ? "Relancer l'analyse" : "Lancer l'analyse"}
        </button>
        {report && saved && !stale && (
          <button type="button" onClick={() => void compare()}>Comparer avec la version enregistrée</button>
        )}
        {stale && <span className="stale" role="status">Le projet a changé depuis cette analyse.</span>}
      </div>
      {error && <p role="alert" className="error">Analyse impossible : {error}</p>}
      {!report && !error && (
        <p className="hint">Analyse déterministe du projet tel qu'il est affiché, enregistré ou non.
          Rien n'est modifié ni envoyé ailleurs que vers le serveur InfraScope local.</p>
      )}
      {report && (
        <>
          <p className="disclaimer">{report.disclaimer}</p>
          {diff && (
            <div className="compare" role="status">
              <h3>Par rapport à la version enregistrée</h3>
              {typeof diff === "string" ? <p>Comparaison impossible : {diff}.</p> : (
                <>
                  <p>{diff.added.length} nouveau(x) résultat(s), {diff.resolved.length} résolu(s).</p>
                  {diff.added.length > 0 && <><h4>Nouveaux</h4><ul>{diff.added.map((f) => <li key={f.id}>{f.title}</li>)}</ul></>}
                  {diff.resolved.length > 0 && <><h4>Résolus</h4><ul>{diff.resolved.map((f) => <li key={f.id}>{f.title}</li>)}</ul></>}
                </>
              )}
            </div>
          )}
          <fieldset className="severity-filter">
            <legend>Gravité</legend>
            {SEVERITIES.map((s) => (
              <label key={s} className={`sev sev-${s}`}>
                <input type="checkbox" checked={!hidden.has(s)} onChange={() => toggle(s)} />
                {SEVERITY_LABELS[s]} ({report.counts_by_severity[s] ?? 0})
              </label>
            ))}
          </fieldset>
          {report.errors.length > 0 && (
            <p role="alert" className="error">
              {report.errors.length} règle(s) n'ont pas pu s'exécuter : {report.errors.map((e) => e.rule_id).join(", ")}.
            </p>
          )}
          {report.findings.length === 0 && <p>Aucun résultat pour ce projet.</p>}
          <ul className="findings">
            {shown.map((f) => <FindingItem key={f.id} finding={f} project={project} onFocus={onFocus} />)}
          </ul>
          <p className="hint">Moteur {report.engine_version}, {report.rules.length} règles.</p>
        </>
      )}
    </div>
  );
}

function FindingItem({ finding: f, project, onFocus }: { finding: Finding; project: Project; onFocus: (ids: string[]) => void }) {
  const nodeIds = affectedNodeIds(f, project);
  return (
    <li>
      <details className="finding">
        <summary>
          <span className={`sev-badge sev-${f.severity}`}>{SEVERITY_LABELS[f.severity]}</span>
          <span className="finding-title">{f.title}</span>
          <span className="finding-meta">
            {f.affected[0] && f.affected[0].kind !== "project" ? `${f.affected[0].label}${f.affected.length > 1 ? ` +${f.affected.length - 1}` : ""} · ` : ""}
            {f.rule_id} · {KIND_LABELS[f.kind]}
          </span>
        </summary>
        <p>{f.description}</p>
        {nodeIds.length > 0 && (
          <p>
            <button type="button" className="link-button" onClick={() => onFocus(nodeIds)}>
              Montrer sur le schéma ({nodeIds.length} équipement{nodeIds.length > 1 ? "s" : ""})
            </button>
          </p>
        )}
        <h4>Données utilisées</h4>
        <ul className="evidence">
          {f.evidence.map((e, i) => (
            <li key={i}>
              {e.element && <strong>{e.element.label} · </strong>}
              <code>{e.value}</code>
              {e.source && <span className="hint"> ({SOURCE_LABELS[e.source.origin] ?? e.source.origin}
                {e.source.file_name ? ` : ${e.source.file_name}` : ""})</span>}
            </li>
          ))}
        </ul>
        <h4>Raisonnement</h4>
        <p>{f.reasoning}</p>
        <h4>Recommandation</h4>
        <p>{f.recommendation}</p>
        <h4>Limites</h4>
        <p className="hint">{f.limitations}</p>
      </details>
    </li>
  );
}

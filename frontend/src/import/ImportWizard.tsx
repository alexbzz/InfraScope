import { Background, ReactFlow, ReactFlowProvider, useReactFlow, type Edge } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useEffect, useMemo, useRef, useState } from "react";
import { api, errorMessage, fileBody } from "../api/client";
import type { components } from "../api/schema";
import { DeviceNode, type DeviceFlowNode } from "../editor/DeviceNode";
import { DEVICE_TYPES, connectionLabel, deviceDef } from "../editor/deviceTypes";
import { withPositions } from "../editor/model";
import type { DeviceType, Project } from "../editor/types";
import { validateProject } from "../editor/validateProject";
import {
  finalizeImport, groupIssues, issueNodeId, removeNode, renameInterface, setDeviceType,
  unnamedInterfaces, untypedNodes, type ImportResult,
} from "./corrections";
import { ISSUE_TITLES } from "./issueTitles";

type ImporterInfo = components["schemas"]["ImporterInfo"];
const MAX_BYTES = 50 * 1024 * 1024;
const nodeTypes = { device: DeviceNode };

type State =
  | { step: "choose"; error?: string }
  | { step: "reading"; fileName: string }
  | { step: "review"; result: ImportResult; project: Project };

export function ImportWizard({ onDone, onCancel }: { onDone: (id: string) => void; onCancel: () => void }) {
  const [state, setState] = useState<State>({ step: "choose" });
  const [info, setInfo] = useState<ImporterInfo | null>(null);

  useEffect(() => {
    api.GET("/api/imports").then(({ data }) => setInfo(data?.find((i) => i.format_id === "pkt") ?? null))
      .catch(() => setInfo(null));
  }, []);

  async function read(file: File) {
    if (file.size > MAX_BYTES) return setState({ step: "choose", error: "Fichier trop volumineux (50 Mo maximum)." });
    setState({ step: "reading", fileName: file.name });
    try {
      const { data, error } = await api.POST("/api/imports/{format_id}", {
        params: { path: { format_id: "pkt" } }, ...fileBody(file),
      });
      if (error || !data) return setState({ step: "choose", error: errorMessage(error) });
      setState({ step: "review", result: data, project: withPositions(data.project).project });
    } catch {
      setState({ step: "choose", error: "Serveur injoignable." });
    }
  }

  return (
    <div className="import-page">
      <header className="toolbar">
        <button type="button" onClick={onCancel}>← Projets</button>
        <h1 className="toolbar-title">Importer un fichier Cisco Packet Tracer</h1>
      </header>
      {state.step === "choose" && <ChooseFile info={info} error={state.error} onFile={(f) => void read(f)} />}
      {state.step === "reading" && (
        <div className="import-center" role="status" aria-live="polite">
          <p>Lecture de « {state.fileName} »…</p>
          <p className="field-help">Le décodage peut prendre jusqu'à une vingtaine de secondes pour un gros fichier.</p>
        </div>
      )}
      {state.step === "review" && (
        <ReactFlowProvider>
          <Review result={state.result} project={state.project}
                  onChange={(project) => setState({ ...state, project })}
                  onRestart={() => setState({ step: "choose" })} onDone={onDone} />
        </ReactFlowProvider>
      )}
    </div>
  );
}

function ChooseFile({ info, error, onFile }: { info: ImporterInfo | null; error?: string; onFile: (f: File) => void }) {
  const input = useRef<HTMLInputElement>(null);
  const [over, setOver] = useState(false);
  return (
    <div className="import-center">
      <div className={`dropzone${over ? " over" : ""}`}
           onDragOver={(e) => { e.preventDefault(); setOver(true); }}
           onDragLeave={() => setOver(false)}
           onDrop={(e) => { e.preventDefault(); setOver(false); const f = e.dataTransfer.files[0]; if (f) onFile(f); }}>
        <p><strong>Déposez un fichier .pkt ou .pka ici</strong></p>
        <button type="button" className="primary" onClick={() => input.current?.click()}>Choisir un fichier</button>
        <input ref={input} type="file" accept=".pkt,.pka" hidden data-testid="pkt-input"
               onChange={(e) => { const f = e.target.files?.[0]; if (f) onFile(f); e.target.value = ""; }} />
      </div>
      {error && <p className="import-error" role="alert">{error}</p>}
      <ul className="field-help import-notes">
        <li>Versions validées : {info?.validated_versions ?? "…"}. Taille maximale : 50 Mo.</li>
        <li>Lecture seule : le fichier n'est ni modifié ni conservé. Seul le projet que vous validerez est enregistré.</li>
        <li>Les secrets des configurations IOS sont masqués. Pour une activité (.pka), seul le réseau de travail est lu, jamais le corrigé.</li>
        <li>Rien n'est inventé : ce qui n'a pas pu être déterminé est signalé, et vous pourrez le corriger avant de valider.</li>
      </ul>
    </div>
  );
}

function Review({ result, project, onChange, onRestart, onDone }: {
  result: ImportResult; project: Project; onChange: (p: Project) => void; onRestart: () => void; onDone: (id: string) => void;
}) {
  const [focus, setFocus] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const flow = useReactFlow();
  const meta = (project.metadata.import ?? {}) as Record<string, string>;
  const groups = useMemo(() => groupIssues(result.issues), [result.issues]);
  // Listes figées sur l'aperçu d'origine : une ligne corrigée reste affichée (et modifiable).
  const unnamed = useMemo(() => unnamedInterfaces(result.project), [result.project]);
  const untypedIds = useMemo(() => untypedNodes(result.project).map((n) => n.id), [result.project]);
  const untyped = project.nodes.filter((n) => untypedIds.includes(n.id));
  const currentName = (nodeId: string, interfaceId: string) =>
    project.nodes.find((n) => n.id === nodeId)?.interfaces.find((i) => i.id === interfaceId)?.name ?? "";
  const problems = useMemo(() => validateProject(project), [project]);
  const problemList = Object.values(problems).flat();

  const nodes: DeviceFlowNode[] = project.nodes.map((n) => ({
    id: n.id, type: "device", position: n.position ?? { x: 0, y: 0 }, selected: n.id === focus,
    data: { node: n, problem: Boolean(problems[n.id] || n.interfaces.some((i) => problems[i.id] || i.confidence === "unknown")) },
  }));
  const edges: Edge[] = project.edges.map((e) => ({
    id: e.id, source: e.source_node_id, target: e.target_node_id, className: `edge-${e.connection_type}`,
    label: e.connection_type === "ethernet" ? undefined : connectionLabel(e.connection_type),
  }));

  function show(nodeId: string | null) {
    if (!nodeId) return;
    setFocus(nodeId);
    const n = project.nodes.find((x) => x.id === nodeId);
    if (n?.position) void flow.setCenter(n.position.x + 90, n.position.y + 25, { zoom: 1.2, duration: 300 });
  }

  async function create() {
    setSaving(true);
    setError("");
    const { data, error: err } = await api.POST("/api/projects", { body: finalizeImport(project, result.issues) });
    setSaving(false);
    if (err || !data?.id) return setError(`Création refusée : ${errorMessage(err)}`);
    onDone(data.id);
  }

  const name = (id: string) => project.nodes.find((n) => n.id === id)?.name ?? id;

  return (
    <div className="review">
      <section className="review-side" aria-label="Résumé de l'import">
        <div className="field">
          <label htmlFor="import-name">Nom du projet</label>
          <input id="import-name" value={project.name} onChange={(e) => onChange({ ...project, name: e.target.value })} />
        </div>
        <dl className="import-summary">
          <dt>Fichier</dt><dd>{meta.file_name}</dd>
          <dt>Version Packet Tracer</dt><dd>{meta.pt_version ?? "non indiquée"}</dd>
          <dt>Équipements / liens</dt><dd>{project.nodes.length} / {project.edges.length}</dd>
          <dt>Interfaces</dt><dd>{result.stats.interfaces ?? 0}</dd>
          {(result.stats.masked_secrets ?? 0) > 0 && <><dt>Secrets masqués</dt><dd>{result.stats.masked_secrets}</dd></>}
        </dl>

        {unnamed.length > 0 && (
          <fieldset className="corrections">
            <legend>Interfaces à nommer ({unnamed.length})</legend>
            <p className="field-help">Le nom de ces ports n'existe pas dans le fichier. Indiquez-le si vous le connaissez (ex. Wireless0), sinon laissez tel quel.</p>
            {unnamed.filter((u) => project.nodes.some((n) => n.id === u.node.id)).slice(0, 50).map((u) => (
              <div className="field" key={u.interfaceId}>
                <label htmlFor={`if-${u.interfaceId}`}>
                  <button type="button" className="link-button" onClick={() => show(u.node.id)}>{u.node.name}</button>
                </label>
                <input id={`if-${u.interfaceId}`} value={currentName(u.node.id, u.interfaceId)}
                       onChange={(e) => onChange(renameInterface(project, u.node.id, u.interfaceId, e.target.value))} />
              </div>
            ))}
            {unnamed.length > 50 && <p className="field-help">… et {unnamed.length - 50} autre(s), modifiables ensuite dans l'éditeur.</p>}
          </fieldset>
        )}

        {untyped.length > 0 && (
          <fieldset className="corrections">
            <legend>Types sans équivalent ({untyped.length})</legend>
            <p className="field-help">Choisissez un type InfraScope ou retirez l'équipement du projet.</p>
            {untyped.map((n) => (
              <div className="row-correction" key={n.id}>
                <button type="button" className="link-button" onClick={() => show(n.id)}>
                  {n.name} <span className="field-help">({String(n.properties.pt_type ?? "?")})</span>
                </button>
                <select aria-label={`Type de ${n.name}`} value={n.device_type}
                        onChange={(e) => onChange(setDeviceType(project, n.id, e.target.value as DeviceType))}>
                  <option value="other">Autre</option>
                  {DEVICE_TYPES.map((d) => <option key={d.type} value={d.type}>{d.label}</option>)}
                </select>
                <button type="button" className="icon-button" aria-label={`Retirer ${n.name}`}
                        onClick={() => onChange(removeNode(project, n.id))}>×</button>
              </div>
            ))}
          </fieldset>
        )}

        <section aria-label="Signalements">
          <h2>Signalements ({result.issues.length})</h2>
          {groups.map((g) => (
            <details key={g.code} className={`issue-group sev-${g.severity}`} open={g.severity !== "info" && g.items.length <= 10}>
              <summary>
                <span className="sev">{g.severity === "error" ? "Erreur" : g.severity === "warning" ? "À vérifier" : "Info"}</span>
                {ISSUE_TITLES[g.code] ?? g.code} ({g.items.length})
              </summary>
              <ul>
                {g.items.slice(0, 100).map((i, k) => {
                  const nodeId = issueNodeId(project, i);
                  return (
                    <li key={k}>
                      {nodeId ? <button type="button" className="link-button" onClick={() => show(nodeId)}>{name(nodeId)}</button> : null}
                      {nodeId ? " : " : ""}{i.message}
                    </li>
                  );
                })}
                {g.items.length > 100 && <li>… {g.items.length - 100} de plus.</li>}
              </ul>
            </details>
          ))}
        </section>

        <div className="review-actions">
          {problemList.length > 0 && (
            <ul className="problems" role="alert">{problemList.slice(0, 10).map((m, k) => <li key={k}>{m}</li>)}</ul>
          )}
          {error && <p className="import-error" role="alert">{error}</p>}
          <button type="button" onClick={onRestart}>Choisir un autre fichier</button>
          <button type="button" className="primary" disabled={saving || problemList.length > 0} onClick={() => void create()}>
            {saving ? "Création…" : "Créer le projet"}
          </button>
        </div>
      </section>

      <div className="review-canvas" aria-label="Aperçu de la topologie">
        <ReactFlow<DeviceFlowNode, Edge> nodes={nodes} edges={edges} nodeTypes={nodeTypes}
                   nodesDraggable={false} nodesConnectable={false} elementsSelectable={false}
                   deleteKeyCode={null} fitView fitViewOptions={{ maxZoom: 1.2 }} minZoom={0.05}>
          <Background gap={24} />
        </ReactFlow>
        {focus && <FocusCard project={project} nodeId={focus} onClose={() => setFocus(null)} />}
      </div>
    </div>
  );
}

function FocusCard({ project, nodeId, onClose }: { project: Project; nodeId: string; onClose: () => void }) {
  const n = project.nodes.find((x) => x.id === nodeId);
  if (!n) return null;
  return (
    <div className="focus-card" role="dialog" aria-label={`Détails de ${n.name}`}>
      <div className="panel-head">
        <strong>{n.name}</strong>
        <button type="button" className="icon-button" aria-label="Fermer" onClick={onClose}>×</button>
      </div>
      <p className="field-help">{deviceDef(n.device_type).label}{n.model ? ` · ${n.model}` : ""} · source : {n.source.locator}</p>
      <ul>
        {n.interfaces.slice(0, 12).map((i) => (
          <li key={i.id}>{i.name}{i.ip_addresses.length ? ` — ${i.ip_addresses.join(", ")}` : ""}
            {i.confidence !== "extracted" ? ` (${i.confidence === "inferred" ? "déduite" : i.confidence === "unknown" ? "nom inconnu" : "déclarée"})` : ""}</li>
        ))}
        {n.interfaces.length > 12 && <li>… {n.interfaces.length - 12} autre(s)</li>}
      </ul>
    </div>
  );
}

import {
  Background, ConnectionMode, Controls, MiniMap, ReactFlow, ReactFlowProvider, useEdgesState,
  useNodesState, useReactFlow, type Edge, type OnConnect, type OnDelete, type OnNodeDrag,
  type OnSelectionChangeFunc,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useCallback, useEffect, useMemo, useRef, useState, type DragEvent } from "react";
import { api, errorMessage } from "../api/client";
import { DeviceNode, type DeviceFlowNode } from "./DeviceNode";
import { connectionLabel } from "./deviceTypes";
import { DRAG_MIME, Palette } from "./Palette";
import { PropertiesPanel } from "./PropertiesPanel";
import { AnalysisPanel, type AnalysisState } from "../analysis/AnalysisPanel";
import { SimulationPanel } from "../simulation/SimulationPanel";
import { addNode, connect, createNode, freePosition, moveNodes, removeElements, withPositions } from "./model";
import type { DeviceType, Project } from "./types";
import { validateProject } from "./validateProject";

const nodeTypes = { device: DeviceNode };

type Props = { projectId: string; onClose: () => void };

export function Editor(props: Props) {
  return (
    <ReactFlowProvider>
      <EditorInner {...props} />
    </ReactFlowProvider>
  );
}

function EditorInner({ projectId, onClose }: Props) {
  const [project, setProject] = useState<Project | null>(null);
  const [saved, setSaved] = useState<string>("");
  const [status, setStatus] = useState("");
  const [loadError, setLoadError] = useState("");
  const [selection, setSelection] = useState<{ nodeId?: string; edgeId?: string }>({});
  const [nodes, setNodes, onNodesChange] = useNodesState<DeviceFlowNode>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);
  const flow = useReactFlow();
  const wrapper = useRef<HTMLDivElement>(null);
  const selectNext = useRef<string | null>(null);
  // Cadrage automatique seulement à l'ouverture d'un projet non vide : sinon le premier
  // équipement déposé ferait « sauter » la vue.
  const [fitOnOpen, setFitOnOpen] = useState(false);
  const [tab, setTab] = useState<"properties" | "analysis" | "simulation">("properties");
  const [analysis, setAnalysis] = useState<AnalysisState | null>(null);

  const dirty = project !== null && JSON.stringify(project) !== saved;
  const problems = useMemo(() => (project ? validateProject(project) : {}), [project]);
  const problemCount = Object.values(problems).reduce((n, l) => n + l.length, 0);

  // Chargement
  useEffect(() => {
    let cancelled = false;
    api.GET("/api/projects/{project_id}", { params: { path: { project_id: projectId } } })
      .then(({ data, error }) => {
        if (cancelled) return;
        if (error || !data) return setLoadError(errorMessage(error));
        const { project: p, placed } = withPositions(data);
        setFitOnOpen(p.nodes.length > 0);
        setProject(p);
        setSaved(JSON.stringify(data));
        if (placed) setStatus(`${placed} équipement(s) sans position : placés sur une grille.`);
      })
      .catch(() => !cancelled && setLoadError("serveur injoignable"));
    return () => { cancelled = true; };
  }, [projectId]);

  // Projet -> vue React Flow (en conservant sélection et dimensions mesurées).
  useEffect(() => {
    if (!project) return;
    const focus = selectNext.current;
    selectNext.current = null;
    setNodes((prev) => {
      const byId = new Map(prev.map((n) => [n.id, n]));
      return project.nodes.map((n) => ({
        ...byId.get(n.id),
        ...(focus ? { selected: n.id === focus } : {}),
        id: n.id, type: "device" as const, position: n.position ?? { x: 0, y: 0 },
        data: { node: n, problem: Boolean(problems[n.id] || n.interfaces.some((i) => problems[i.id])) },
      }));
    });
    setEdges((prev) => {
      const byId = new Map(prev.map((e) => [e.id, e]));
      return project.edges.map((e) => ({
        ...byId.get(e.id),
        id: e.id, source: e.source_node_id, target: e.target_node_id,
        label: e.connection_type === "ethernet" ? undefined : connectionLabel(e.connection_type),
        className: `edge-${e.connection_type}`,
      }));
    });
  }, [project, problems, setNodes, setEdges]);

  const save = useCallback(async () => {
    if (!project) return;
    if (problemCount) return setStatus(`Enregistrement impossible : ${problemCount} problème(s) à corriger.`);
    setStatus("Enregistrement…");
    const { data, error } = await api.PUT("/api/projects/{project_id}", {
      params: { path: { project_id: projectId } }, body: project,
    });
    if (error || !data) return setStatus(`Refusé par le serveur : ${errorMessage(error)}`);
    setProject(data);
    setSaved(JSON.stringify(data));
    setStatus(`Enregistré à ${new Date().toLocaleTimeString("fr-FR")}.`);
  }, [project, projectId, problemCount]);

  // Ctrl+S et avertissement avant de quitter avec des modifications.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") { e.preventDefault(); void save(); }
    };
    const onUnload = (e: BeforeUnloadEvent) => { if (dirty) e.preventDefault(); };
    window.addEventListener("keydown", onKey);
    window.addEventListener("beforeunload", onUnload);
    return () => { window.removeEventListener("keydown", onKey); window.removeEventListener("beforeunload", onUnload); };
  }, [save, dirty]);

  const add = useCallback((type: DeviceType, position?: { x: number; y: number }) => {
    if (!project) return;
    let pos = position;
    if (!pos) {
      const box = wrapper.current?.getBoundingClientRect();
      pos = freePosition(project, flow.screenToFlowPosition({
        x: (box?.left ?? 0) + (box?.width ?? 600) / 2 - 100, y: (box?.top ?? 0) + (box?.height ?? 400) / 3 }));
    }
    const node = createNode(project, type, pos);
    selectNext.current = node.id;  // sélectionné dans React Flow au prochain rendu
    setEdges((prev) => prev.map((e) => (e.selected ? { ...e, selected: false } : e)));
    setProject(addNode(project, node));
  }, [project, flow, setEdges]);

  const onDrop = (e: DragEvent) => {
    const type = e.dataTransfer.getData(DRAG_MIME) as DeviceType;
    if (!type) return;
    e.preventDefault();
    add(type, flow.screenToFlowPosition({ x: e.clientX, y: e.clientY }));
  };

  const onNodeDragStop: OnNodeDrag<DeviceFlowNode> = (_e, _node, dragged) => {
    setProject((p) => p && moveNodes(p, Object.fromEntries(dragged.map((n) => [n.id, n.position]))));
  };
  // Un clic simple sélectionne uniquement l'équipement cliqué, même s'il faisait partie d'une
  // sélection multiple (par exemple après « Montrer sur le schéma »).
  const onNodeClick = (e: { shiftKey: boolean; ctrlKey: boolean; metaKey: boolean }, clicked: DeviceFlowNode) => {
    if (e.shiftKey || e.ctrlKey || e.metaKey) return;
    setNodes((prev) => prev.map((n) => (n.selected === (n.id === clicked.id) ? n : { ...n, selected: n.id === clicked.id })));
    setEdges((prev) => prev.map((x) => (x.selected ? { ...x, selected: false } : x)));
  };
  const onConnect: OnConnect = (c) => setProject((p) => p && connect(p, c.source, c.target));
  const onDelete: OnDelete<DeviceFlowNode, Edge> = ({ nodes: ns, edges: es }) => {
    setProject((p) => p && removeElements(p, ns.map((n) => n.id), es.map((e) => e.id)));
    setSelection({});
  };
  // Le panneau suit la sélection de React Flow : un seul élément sélectionné = éditable.
  const onSelectionChange: OnSelectionChangeFunc<DeviceFlowNode, Edge> = useCallback(({ nodes: ns, edges: es }) => {
    if (ns.length === 1 && es.length === 0) setSelection({ nodeId: ns[0].id });
    else if (es.length === 1 && ns.length === 0) setSelection({ edgeId: es[0].id });
    else setSelection({});
  }, []);

  const deleteSelected = () => {
    if (!project) return;
    setProject(removeElements(project, selection.nodeId ? [selection.nodeId] : [],
                              selection.edgeId ? [selection.edgeId] : []));
    setSelection({});
  };

  // Résultat d'analyse -> sélection et cadrage des équipements concernés.
  const focusNodes = (ids: string[], edgeIds: string[] = []) => {
    const wanted = new Set(ids);
    const wantedEdges = new Set(edgeIds);
    setNodes((prev) => prev.map((n) => ({ ...n, selected: wanted.has(n.id) })));
    setEdges((prev) => prev.map((e) => ({ ...e, selected: wantedEdges.has(e.id) })));
    void flow.fitView({ nodes: ids.map((id) => ({ id })), maxZoom: 1.2, duration: 300, padding: 0.4 });
  };
  const savedProject = useMemo<Project | null>(() => (saved ? JSON.parse(saved) as Project : null), [saved]);

  if (loadError) return <p role="alert">Impossible d'ouvrir le projet : {loadError}</p>;
  if (!project) return <p>Chargement du projet…</p>;

  return (
    <div className="editor">
      <div className="toolbar">
        <button type="button" onClick={() => {
          if (!dirty || window.confirm("Des modifications ne sont pas enregistrées. Quitter quand même ?")) onClose();
        }}>← Projets</button>
        <label className="project-name">
          <span className="sr-only">Nom du projet</span>
          <input value={project.name} onChange={(e) => setProject({ ...project, name: e.target.value })} />
        </label>
        <span className="counts">{project.nodes.length} équipement(s), {project.edges.length} lien(s)</span>
        <span className="status" role="status" aria-live="polite">
          {problemCount > 0 ? `${problemCount} problème(s) à corriger. ` : ""}{status}
        </span>
        <span className="report-links" title={dirty ? "Le rapport porte sur la version enregistrée" : undefined}>
          Rapport :{" "}
          <a href={`/api/projects/${encodeURIComponent(projectId)}/report`} target="_blank" rel="noopener noreferrer">HTML</a>
          {" · "}
          <a href={`/api/projects/${encodeURIComponent(projectId)}/report?format=markdown`}>Markdown</a>
          {dirty && <span className="hint"> (version enregistrée)</span>}
        </span>
        <button type="button" className="primary" onClick={() => void save()} disabled={!dirty}>
          {dirty ? "Enregistrer" : "Enregistré"}
        </button>
      </div>
      <div className="editor-body">
        <Palette onAdd={(t) => add(t)} />
        <div className="canvas" ref={wrapper} onDragOver={(e) => {
          if (e.dataTransfer.types.includes(DRAG_MIME)) { e.preventDefault(); e.dataTransfer.dropEffect = "copy"; }
        }} onDrop={onDrop}>
          <ReactFlow<DeviceFlowNode, Edge>
            nodes={nodes} edges={edges} nodeTypes={nodeTypes}
            onNodesChange={onNodesChange} onEdgesChange={onEdgesChange}
            onNodeDragStop={onNodeDragStop} onNodeClick={onNodeClick} onConnect={onConnect} onDelete={onDelete}
            onSelectionChange={onSelectionChange}
            connectionMode={ConnectionMode.Loose} deleteKeyCode={["Delete", "Backspace"]}
            fitView={fitOnOpen} fitViewOptions={{ maxZoom: 1.2 }} minZoom={0.1}
          >
            <Background gap={24} />
            <Controls showInteractive={false} />
            <MiniMap pannable zoomable />
          </ReactFlow>
        </div>
        <div className="side">
          <div className="tabs" role="tablist" aria-label="Panneau latéral">
            <button type="button" role="tab" id="tab-properties" aria-selected={tab === "properties"}
                    onClick={() => setTab("properties")}>Propriétés</button>
            <button type="button" role="tab" id="tab-analysis" aria-selected={tab === "analysis"}
                    onClick={() => setTab("analysis")}>
              Analyse{analysis ? ` (${analysis.report.findings.length})` : ""}
            </button>
            <button type="button" role="tab" id="tab-simulation" aria-selected={tab === "simulation"}
                    onClick={() => setTab("simulation")}>Simulation</button>
          </div>
          {tab === "properties" && <PropertiesPanel project={project} selection={selection} problems={problems}
                                                    onChange={setProject} onDelete={deleteSelected} />}
          {tab === "analysis" && (
            <aside className="properties" role="tabpanel" aria-labelledby="tab-analysis">
              <AnalysisPanel project={project} saved={savedProject} state={analysis} onState={setAnalysis} onFocus={focusNodes} />
            </aside>)}
          {tab === "simulation" && (
            <aside className="properties" role="tabpanel" aria-labelledby="tab-simulation">
              <SimulationPanel project={project} saved={savedProject} onFocus={focusNodes} />
            </aside>)}
        </div>
      </div>
    </div>
  );
}

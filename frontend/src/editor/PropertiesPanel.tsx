import { CONFIDENCE_LABELS, CONNECTION_TYPES, deviceDef } from "./deviceTypes";
import { DraftField, optionalText, RowsField, SelectField, text } from "./fields";
import { newInterface, removeInterface, updateEdge, updateNode } from "./model";
import type { Problems } from "./validateProject";
import type { JsonValue, NetEdge, NetInterface, NetNode, Project } from "./types";
import { splitList } from "./validation";

type Props = {
  project: Project;
  selection: { nodeId?: string; edgeId?: string };
  problems: Problems;
  onChange: (p: Project) => void;
  onDelete: () => void;
};

const STATUS = [
  { value: "unknown", label: "Inconnu" }, { value: "up", label: "Actif" },
  { value: "down", label: "Inactif" }, { value: "admin_down", label: "Désactivé (shutdown)" },
];
const CRITICALITY = [
  { value: "", label: "Non renseignée" }, { value: "low", label: "Faible" }, { value: "medium", label: "Moyenne" },
  { value: "high", label: "Élevée" }, { value: "critical", label: "Critique" },
];
const ipList = { format: (v: string[]) => v.join(", "), parse: splitList };
const vlan = {
  format: (v: number | null | undefined) => (v == null ? "" : String(v)),
  parse: (s: string) => (s.trim() === "" ? null : Number(s)),
};

export function PropertiesPanel({ project, selection, problems, onChange, onDelete }: Props) {
  const node = project.nodes.find((n) => n.id === selection.nodeId);
  const edge = project.edges.find((e) => e.id === selection.edgeId);
  return (
    <aside className="properties" aria-label="Propriétés">
      {node ? (
        <NodeForm key={node.id} node={node} project={project} problems={problems} onChange={onChange} onDelete={onDelete} />
      ) : edge ? (
        <EdgeForm key={edge.id} edge={edge} project={project} onChange={onChange} onDelete={onDelete} />
      ) : (
        <div className="empty-panel">
          <h2>Propriétés</h2>
          <p>Sélectionnez un équipement ou un lien pour modifier ses propriétés.</p>
          <p className="field-help">Pour relier deux équipements, tirez depuis le point bas de l'un vers l'autre.</p>
        </div>
      )}
    </aside>
  );
}

function NodeForm({ node, project, problems, onChange, onDelete }: {
  node: NetNode; project: Project; problems: Problems; onChange: (p: Project) => void; onDelete: () => void;
}) {
  const def = deviceDef(node.device_type);
  const patch = (p: Partial<NetNode>) => onChange(updateNode(project, node.id, p));
  const setProp = (key: string, value: JsonValue | undefined) => {
    const properties = { ...node.properties };
    if (value === undefined || value === null || value === "") delete properties[key];
    else properties[key] = value;
    patch({ properties });
  };
  const setIface = (id: string, p: Partial<NetInterface>) =>
    patch({ interfaces: node.interfaces.map((i) => (i.id === id ? { ...i, ...p } : i)) });
  const nodeProblems = problems[node.id] ?? [];
  const imported = node.source.origin === "import";

  return (
    <div>
      <div className="panel-head">
        <h2>{def.label}</h2>
        <button type="button" className="danger" onClick={onDelete}>Supprimer</button>
      </div>
      {imported && (
        <p className="field-help">
          Importé ({node.source.format_id}, confiance : {CONFIDENCE_LABELS[node.confidence] ?? node.confidence}).
          {node.properties.pt_type ? ` Type d'origine : ${String(node.properties.pt_type)}.` : ""}
        </p>
      )}
      {nodeProblems.length > 0 && (
        <ul className="problems" role="alert">{nodeProblems.map((m) => <li key={m}>{m}</li>)}</ul>
      )}
      <DraftField label="Nom" value={node.name} {...text} onCommit={(name) => patch({ name })}
                  error={node.name.trim() ? null : "Nom obligatoire."} />
      <div className="field-pair">
        <DraftField label="Fabricant" value={node.vendor} {...optionalText} onCommit={(vendor) => patch({ vendor })} />
        <DraftField label="Modèle" value={node.model} {...optionalText} onCommit={(model) => patch({ model })} />
      </div>
      <SelectField label="Criticité" value={node.criticality ?? ""} options={CRITICALITY}
                   onChange={(v) => patch({ criticality: (v || null) as NetNode["criticality"] })} />

      {def.fields.map((f) => {
        const v = node.properties[f.key];
        switch (f.kind) {
          case "text":
          case "ip":
            return <DraftField key={f.key} label={f.label} value={typeof v === "string" ? v : ""} {...text}
                               placeholder={f.placeholder} onCommit={(s) => setProp(f.key, s.trim())} />;
          case "textarea":
            return <DraftField key={f.key} label={f.label} value={typeof v === "string" ? v : ""} {...text}
                               multiline help={f.help} onCommit={(s) => setProp(f.key, s)} />;
          case "select":
            return <SelectField key={f.key} label={f.label} value={typeof v === "string" ? v : ""}
                                options={f.options} onChange={(s) => setProp(f.key, s)} />;
          case "rows":
            return <RowsField key={f.key} label={f.label} columns={f.columns} addLabel={f.addLabel}
                              rows={Array.isArray(v) ? (v as Record<string, JsonValue>[]) : []}
                              onChange={(rows) => setProp(f.key, rows.length ? rows : undefined)} />;
        }
      })}
      <DraftField label="Notes" value={typeof node.properties.description === "string" ? node.properties.description : ""}
                  {...text} multiline onCommit={(s) => setProp("description", s)} />

      <section className="interfaces" aria-label="Interfaces">
        <div className="panel-head">
          <h3>Interfaces ({node.interfaces.length})</h3>
          <button type="button" className="link-button"
                  onClick={() => patch({ interfaces: [...node.interfaces, newInterface(node)] })}>
            Ajouter une interface
          </button>
        </div>
        {node.interfaces.map((itf) => (
          <fieldset key={itf.id} className="interface">
            <legend>{itf.name || "(sans nom)"}{itf.confidence === "unknown" ? " — nom à vérifier" : ""}</legend>
            {(problems[itf.id] ?? []).length > 0 && (
              <ul className="problems" role="alert">{problems[itf.id].map((m) => <li key={m}>{m}</li>)}</ul>
            )}
            <DraftField label="Nom" value={itf.name} {...text} onCommit={(name) => setIface(itf.id, { name })} />
            <DraftField label="Adresses IP (CIDR, séparées par des virgules)" value={itf.ip_addresses} {...ipList}
                        placeholder="192.168.1.1/24" onCommit={(ip_addresses) => setIface(itf.id, { ip_addresses })} />
            <div className="field-pair">
              <DraftField label="MAC" value={itf.mac_address} {...optionalText}
                          onCommit={(mac_address) => setIface(itf.id, { mac_address })} />
              <DraftField label="VLAN" value={itf.vlan_id} {...vlan}
                          onCommit={(vlan_id) => setIface(itf.id, { vlan_id })} />
            </div>
            <SelectField label="État" value={itf.status} options={STATUS}
                         onChange={(s) => setIface(itf.id, { status: s as NetInterface["status"] })} />
            <button type="button" className="link-button danger-text"
                    onClick={() => onChange(removeInterface(project, node.id, itf.id))}>
              Supprimer l'interface
            </button>
          </fieldset>
        ))}
      </section>
    </div>
  );
}

function EdgeForm({ edge, project, onChange, onDelete }: {
  edge: NetEdge; project: Project; onChange: (p: Project) => void; onDelete: () => void;
}) {
  const src = project.nodes.find((n) => n.id === edge.source_node_id);
  const dst = project.nodes.find((n) => n.id === edge.target_node_id);
  const patch = (p: Partial<NetEdge>) => onChange(updateEdge(project, edge.id, p));
  const ifaceOptions = (n?: NetNode) => [
    { value: "", label: "Non précisée" },
    ...(n?.interfaces ?? []).map((i) => ({ value: i.id, label: i.name })),
  ];
  return (
    <div>
      <div className="panel-head">
        <h2>Lien</h2>
        <button type="button" className="danger" onClick={onDelete}>Supprimer</button>
      </div>
      <p>{src?.name ?? "?"} ↔ {dst?.name ?? "?"}</p>
      <SelectField label="Type de connexion" value={edge.connection_type} options={CONNECTION_TYPES}
                   onChange={(v) => patch({ connection_type: v as NetEdge["connection_type"] })} />
      <SelectField label={`Interface côté ${src?.name ?? "source"}`} value={edge.source_interface_id ?? ""}
                   options={ifaceOptions(src)} onChange={(v) => patch({ source_interface_id: v || null })} />
      <SelectField label={`Interface côté ${dst?.name ?? "destination"}`} value={edge.target_interface_id ?? ""}
                   options={ifaceOptions(dst)} onChange={(v) => patch({ target_interface_id: v || null })} />
      {(src?.interfaces.length ?? 0) + (dst?.interfaces.length ?? 0) === 0 && (
        <p className="field-help">Ajoutez des interfaces aux équipements pour pouvoir les choisir ici.</p>
      )}
    </div>
  );
}

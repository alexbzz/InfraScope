import type { components } from "../api/schema";

export type AnalysisReport = components["schemas"]["AnalysisReport"];
export type Finding = components["schemas"]["Finding"];
export type Severity = Finding["severity"];
export type FindingKind = Finding["kind"];

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export const SEVERITY_LABELS: Record<Severity, string> = {
  critical: "Critique", high: "Élevée", medium: "Moyenne", low: "Faible", info: "Information",
};

export const KIND_LABELS: Record<FindingKind, string> = {
  confirmed: "Constat confirmé",
  suspicious_config: "Configuration suspecte",
  potential_risk: "Risque potentiel",
  missing_data: "Données manquantes",
};

/** Nœuds du canvas concernés par un résultat (nœuds directs, extrémités des liens, propriétaires d'interfaces). */
export function affectedNodeIds(finding: Finding, project: { nodes: { id: string; interfaces: { id: string }[] }[];
  edges: { id: string; source_node_id: string; target_node_id: string }[] }): string[] {
  const ids = new Set<string>();
  for (const ref of finding.affected) {
    if (ref.kind === "node") ids.add(ref.id);
    else if (ref.kind === "edge") {
      const e = project.edges.find((x) => x.id === ref.id);
      if (e) { ids.add(e.source_node_id); ids.add(e.target_node_id); }
    } else if (ref.kind === "interface") {
      const n = project.nodes.find((x) => x.interfaces.some((i) => i.id === ref.id));
      if (n) ids.add(n.id);
    }
  }
  return [...ids].filter((id) => project.nodes.some((n) => n.id === id));
}

/**
 * Corrections apportées par l'utilisateur à un aperçu d'import, avant création du projet.
 * Fonctions pures. Chaque correction est tracée dans `properties.user_corrections` de
 * l'élément : on garde ainsi la trace de ce qui vient de la source et de ce qui a été déclaré.
 */
import type { components } from "../api/schema";
import type { DeviceType, JsonValue, NetNode, Project } from "../editor/types";

export type ImportIssue = components["schemas"]["ImportIssue"];
export type ImportResult = components["schemas"]["ImportResult"];

function traced(props: Record<string, JsonValue>, field: string): Record<string, JsonValue> {
  const prev = Array.isArray(props.user_corrections) ? (props.user_corrections as string[]) : [];
  return { ...props, user_corrections: prev.includes(field) ? prev : [...prev, field] };
}

/** Nœud concerné par un signalement (element_id = nœud, « nœud:interface » ou lien). */
export function issueNodeId(project: Project, issue: ImportIssue): string | null {
  const id = issue.element_id;
  if (!id) return null;
  if (project.nodes.some((n) => n.id === id)) return id;
  const owner = project.nodes.find((n) => n.interfaces.some((i) => i.id === id));
  if (owner) return owner.id;
  const edge = project.edges.find((e) => e.id === id);
  return edge ? edge.source_node_id : null;
}

/** Interfaces dont le nom n'a pas pu être déterminé à l'import. */
export function unnamedInterfaces(project: Project): { node: NetNode; interfaceId: string; name: string }[] {
  return project.nodes.flatMap((node) =>
    node.interfaces
      .filter((i) => i.confidence === "unknown")
      .map((i) => ({ node, interfaceId: i.id, name: i.name })));
}

export function renameInterface(project: Project, nodeId: string, interfaceId: string, name: string): Project {
  return {
    ...project,
    nodes: project.nodes.map((n) => n.id !== nodeId ? n : {
      ...n,
      interfaces: n.interfaces.map((i) => i.id !== interfaceId ? i : {
        ...i, name, confidence: "declared" as const, properties: traced(i.properties, "name"),
      }),
    }),
  };
}

/** Équipements sans type InfraScope équivalent (importés en « other »). */
export function untypedNodes(project: Project): NetNode[] {
  return project.nodes.filter((n) => n.device_type === "other");
}

export function setDeviceType(project: Project, nodeId: string, type: DeviceType): Project {
  return {
    ...project,
    nodes: project.nodes.map((n) => n.id !== nodeId ? n : {
      ...n, device_type: type, properties: traced(n.properties, "device_type"),
    }),
  };
}

export function removeNode(project: Project, nodeId: string): Project {
  return {
    ...project,
    nodes: project.nodes.filter((n) => n.id !== nodeId),
    edges: project.edges.filter((e) => e.source_node_id !== nodeId && e.target_node_id !== nodeId),
  };
}

const SEVERITY_ORDER = { error: 0, warning: 1, info: 2 } as const;

/** Regroupe les signalements par code, les plus graves d'abord. */
export function groupIssues(issues: ImportIssue[]): { code: string; severity: ImportIssue["severity"]; items: ImportIssue[] }[] {
  const groups = new Map<string, ImportIssue[]>();
  for (const i of issues) groups.set(i.code, [...(groups.get(i.code) ?? []), i]);
  return [...groups.entries()]
    .map(([code, items]) => ({ code, severity: items[0].severity, items }))
    .sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || b.items.length - a.items.length);
}

/** Projet final : trace de l'import (méthode, signalements) conservée dans les métadonnées. */
export function finalizeImport(project: Project, issues: ImportIssue[]): Project {
  const counts: Record<string, number> = {};
  for (const i of issues) counts[i.code] = (counts[i.code] ?? 0) + 1;
  const prev = (project.metadata.import ?? {}) as Record<string, JsonValue>;
  return {
    ...project,
    metadata: {
      ...project.metadata,
      import: { ...prev, issue_counts: counts, validated_at: new Date().toISOString() },
    },
  };
}

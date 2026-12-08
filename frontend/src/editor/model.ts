/**
 * Opérations pures sur le projet : chaque fonction renvoie un NOUVEAU projet.
 * Le projet est la seule source de vérité ; React Flow n'en est qu'une vue.
 */
import { deviceDef } from "./deviceTypes";
import type { ConnectionType, DeviceType, NetEdge, NetInterface, NetNode, Project } from "./types";

const MANUAL = { origin: "manual" as const };

export function newId(prefix: string): string {
  return `${prefix}-${crypto.randomUUID().slice(0, 8)}`;
}

export function emptyProject(name: string): Project {
  return {
    schema_version: 1, name, description: "", nodes: [], edges: [], flows: [], zones: [], metadata: {},
  };
}

export function createNode(project: Project, type: DeviceType, position: { x: number; y: number }): NetNode {
  const base = deviceDef(type).label;
  const taken = new Set(project.nodes.map((n) => n.name));
  let i = 1;
  while (taken.has(`${base} ${i}`)) i++;
  return {
    id: newId("node"), name: `${base} ${i}`, device_type: type, position: roundPos(position),
    interfaces: [], properties: {}, source: MANUAL, confidence: "declared",
  };
}

export function addNode(project: Project, node: NetNode): Project {
  return { ...project, nodes: [...project.nodes, node] };
}

export function moveNodes(project: Project, moves: Record<string, { x: number; y: number }>): Project {
  if (!Object.keys(moves).length) return project;
  return {
    ...project,
    nodes: project.nodes.map((n) => (moves[n.id] ? { ...n, position: roundPos(moves[n.id]) } : n)),
  };
}

/** Supprime des nœuds et des liens ; les liens d'un nœud supprimé partent avec lui. */
export function removeElements(project: Project, nodeIds: string[], edgeIds: string[]): Project {
  const nodes = new Set(nodeIds);
  const edges = new Set(edgeIds);
  return {
    ...project,
    nodes: project.nodes.filter((n) => !nodes.has(n.id)),
    edges: project.edges.filter(
      (e) => !edges.has(e.id) && !nodes.has(e.source_node_id) && !nodes.has(e.target_node_id)),
  };
}

export function connect(project: Project, sourceId: string, targetId: string,
                        type: ConnectionType = "ethernet"): Project {
  if (sourceId === targetId) return project;
  const ids = new Set(project.nodes.map((n) => n.id));
  if (!ids.has(sourceId) || !ids.has(targetId)) return project;
  const edge: NetEdge = {
    id: newId("link"), source_node_id: sourceId, target_node_id: targetId,
    source_interface_id: null, target_interface_id: null, connection_type: type,
    properties: {}, source: MANUAL, confidence: "declared",
  };
  return { ...project, edges: [...project.edges, edge] };
}

export function updateNode(project: Project, id: string, patch: Partial<Omit<NetNode, "id">>): Project {
  return { ...project, nodes: project.nodes.map((n) => (n.id === id ? { ...n, ...patch } : n)) };
}

export function updateEdge(project: Project, id: string, patch: Partial<Omit<NetEdge, "id">>): Project {
  return { ...project, edges: project.edges.map((e) => (e.id === id ? { ...e, ...patch } : e)) };
}

export function newInterface(node: NetNode): NetInterface {
  const taken = new Set(node.interfaces.map((i) => i.name));
  let k = node.interfaces.length;
  while (taken.has(`eth${k}`)) k++;
  return {
    id: `${node.id}:${newId("if")}`, name: `eth${k}`, ip_addresses: [], mac_address: null,
    vlan_id: null, subnet: null, status: "unknown", properties: {}, source: MANUAL,
    confidence: "declared",
  };
}

/** Supprime une interface et détache les liens qui la référençaient (le lien est conservé). */
export function removeInterface(project: Project, nodeId: string, interfaceId: string): Project {
  return {
    ...project,
    nodes: project.nodes.map((n) =>
      n.id === nodeId ? { ...n, interfaces: n.interfaces.filter((i) => i.id !== interfaceId) } : n),
    edges: project.edges.map((e) => ({
      ...e,
      source_interface_id: e.source_interface_id === interfaceId ? null : e.source_interface_id,
      target_interface_id: e.target_interface_id === interfaceId ? null : e.target_interface_id,
    })),
  };
}

/** Positions manquantes (imports partiels) : grille déterministe, signalée par l'appelant. */
export function withPositions(project: Project): { project: Project; placed: number } {
  let placed = 0;
  const nodes = project.nodes.map((n, i) => {
    if (n.position) return n;
    placed++;
    return { ...n, position: { x: (i % 8) * 160, y: Math.floor(i / 8) * 120 } };
  });
  return { project: placed ? { ...project, nodes } : project, placed };
}

/** Première position libre à partir de `start`, en cascade (évite d'empiler les ajouts au clic). */
export function freePosition(project: Project, start: { x: number; y: number }): { x: number; y: number } {
  const step = { x: 40, y: 70 };
  let pos = roundPos(start);
  for (let i = 0; i < 50; i++) {
    const busy = project.nodes.some((n) =>
      n.position && Math.abs(n.position.x - pos.x) < 200 && Math.abs(n.position.y - pos.y) < 60);
    if (!busy) return pos;
    pos = { x: pos.x + step.x, y: pos.y + step.y };
  }
  return pos;
}

function roundPos(p: { x: number; y: number }) {
  return { x: Math.round(p.x), y: Math.round(p.y) };
}

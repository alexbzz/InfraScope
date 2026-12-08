import type { components } from "../api/schema";

export type FlowSimulation = components["schemas"]["FlowSimulation"];
export type FlowQuery = components["schemas"]["FlowQuery"];
export type SimulatedPath = components["schemas"]["SimulatedPath"];
export type HopDecision = components["schemas"]["HopDecision"];
export type AttackPathReport = components["schemas"]["AttackPathReport"];
export type AttackPath = components["schemas"]["AttackPath"];

export const FLOW_VERDICT_LABELS: Record<FlowSimulation["verdict"], string> = {
  allowed: "Autorisé", blocked: "Bloqué", unknown: "Indéterminé", no_path: "Aucun chemin",
};
export const PATH_VERDICT_LABELS: Record<SimulatedPath["verdict"], string> = {
  allowed: "autorisé", blocked: "bloqué", unknown: "indéterminé",
};
export const DECISION_LABELS: Record<HopDecision["verdict"], string> = {
  allow: "autorise", deny: "bloque", unknown: "indéterminé",
};
export const CONTROL_LABELS: Record<HopDecision["control"], string> = {
  firewall: "Firewall", acl_in: "ACL entrante", acl_out: "ACL sortante", interface: "Interface",
  vty: "Lignes VTY", service: "Service", transit: "Transit",
};

/** Éléments à mettre en évidence pour un ensemble de chemins réseau. */
export function pathElements(paths: { nodes: { id: string }[]; edge_ids: string[] }[]) {
  return {
    nodeIds: [...new Set(paths.flatMap((p) => p.nodes.map((n) => n.id)))],
    edgeIds: [...new Set(paths.flatMap((p) => p.edge_ids))],
  };
}

export const COMMON_PORTS: { port: number; protocol: "tcp" | "udp"; label: string }[] = [
  { port: 22, protocol: "tcp", label: "SSH" }, { port: 23, protocol: "tcp", label: "Telnet" },
  { port: 53, protocol: "udp", label: "DNS" }, { port: 80, protocol: "tcp", label: "HTTP" },
  { port: 443, protocol: "tcp", label: "HTTPS" }, { port: 445, protocol: "tcp", label: "SMB" },
  { port: 3306, protocol: "tcp", label: "MySQL" }, { port: 3389, protocol: "tcp", label: "RDP" },
  { port: 5432, protocol: "tcp", label: "PostgreSQL" },
];

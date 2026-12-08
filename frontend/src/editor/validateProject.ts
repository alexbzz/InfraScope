import { deviceDef, type ColumnDef } from "./deviceTypes";
import type { Project } from "./types";
import { isCidr, isInterfaceAddress, isIP, isMac, isPort, isVlan } from "./validation";

/** Erreurs bloquantes, par identifiant d'élément (nœud, interface ou lien). */
export type Problems = Record<string, string[]>;

function push(p: Problems, id: string, msg: string) {
  (p[id] ??= []).push(msg);
}

export function cellError(col: ColumnDef, value: unknown): string | null {
  if (value === undefined || value === null || value === "") return null;
  if (col.kind === "number") {
    const n = Number(value);
    if (col.validate === "port" && !isPort(n)) return `${col.label} : port entre 0 et 65535`;
    if (col.validate === "vlan" && !isVlan(n)) return `${col.label} : VLAN entre 1 et 4094`;
  }
  if (col.kind === "text" && typeof value === "string") {
    if (col.validate === "cidr" && !isCidr(value)) return `${col.label} : CIDR attendu (10.0.0.0/24)`;
    if (col.validate === "ip" && !isIP(value)) return `${col.label} : adresse IP invalide`;
    if (col.validate === "endpoint" && !(value === "any" || isIP(value) || isCidr(value)))
      return `${col.label} : « any », une IP ou un CIDR`;
  }
  return null;
}

export function validateProject(project: Project): Problems {
  const problems: Problems = {};
  if (!project.name.trim()) push(problems, "project", "Le projet doit avoir un nom.");
  for (const node of project.nodes) {
    if (!node.name.trim()) push(problems, node.id, "Nom obligatoire.");
    const names = new Set<string>();
    for (const itf of node.interfaces) {
      if (!itf.name.trim()) push(problems, itf.id, "Nom d'interface obligatoire.");
      else if (names.has(itf.name)) push(problems, itf.id, `Interface « ${itf.name} » en double.`);
      names.add(itf.name);
      for (const a of itf.ip_addresses)
        if (!isInterfaceAddress(a)) push(problems, itf.id, `Adresse invalide : ${a} (format 10.0.0.1/24)`);
      if (itf.mac_address && !isMac(itf.mac_address)) push(problems, itf.id, `MAC invalide : ${itf.mac_address}`);
      if (itf.vlan_id != null && !isVlan(itf.vlan_id)) push(problems, itf.id, "VLAN entre 1 et 4094.");
    }
    for (const field of deviceDef(node.device_type).fields) {
      const value = node.properties[field.key];
      if (field.kind === "ip" && typeof value === "string" && value && !isIP(value))
        push(problems, node.id, `${field.label} : adresse IP invalide.`);
      if (field.kind === "rows" && Array.isArray(value)) {
        value.forEach((row, r) => {
          for (const col of field.columns) {
            const err = cellError(col, (row as Record<string, unknown>)?.[col.key]);
            if (err) push(problems, node.id, `${field.label}, ligne ${r + 1} : ${err}`);
          }
        });
      }
    }
  }
  return problems;
}

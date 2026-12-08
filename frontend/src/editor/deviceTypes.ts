import type { DeviceType } from "./types";

export type FieldDef =
  | { key: string; label: string; kind: "text"; placeholder?: string }
  | { key: string; label: string; kind: "textarea"; help?: string }
  | { key: string; label: string; kind: "ip"; placeholder?: string }
  | { key: string; label: string; kind: "select"; options: { value: string; label: string }[] }
  | { key: string; label: string; kind: "rows"; columns: ColumnDef[]; addLabel: string };

export type ColumnDef =
  | { key: string; label: string; kind: "text"; validate?: "cidr" | "ip" | "endpoint" }
  | { key: string; label: string; kind: "number"; validate?: "port" | "vlan" }
  | { key: string; label: string; kind: "select"; options: { value: string; label: string }[] };

export type DeviceTypeDef = {
  type: DeviceType;
  label: string;
  short: string;
  color: string;
  fields: FieldDef[];
};

const PROTOCOLS = ["tcp", "udp", "icmp", "ip", "any"].map((p) => ({ value: p, label: p.toUpperCase() }));

const services: FieldDef = {
  key: "services", label: "Services exposés", kind: "rows", addLabel: "Ajouter un service",
  columns: [
    { key: "port", label: "Port", kind: "number", validate: "port" },
    { key: "protocol", label: "Protocole", kind: "select", options: PROTOCOLS.slice(0, 2) },
    { key: "name", label: "Nom", kind: "text" },
  ],
};
const gateway: FieldDef = { key: "default_gateway", label: "Passerelle par défaut", kind: "ip", placeholder: "192.168.1.1" };
const os: FieldDef = { key: "os", label: "Système", kind: "text", placeholder: "Debian 12" };
const config: FieldDef = {
  key: "running_config", label: "Configuration (texte)", kind: "textarea",
  help: "Ne collez pas de secrets : ils seraient enregistrés en clair.",
};

export const DEVICE_TYPES: DeviceTypeDef[] = [
  {
    type: "router", label: "Routeur", short: "RTR", color: "#2f6fb5",
    fields: [
      { key: "static_routes", label: "Routes statiques", kind: "rows", addLabel: "Ajouter une route",
        columns: [
          { key: "network", label: "Réseau (CIDR)", kind: "text", validate: "cidr" },
          { key: "next_hop", label: "Passerelle ou interface", kind: "text" },
        ] },
      config,
    ],
  },
  {
    type: "switch", label: "Switch", short: "SW", color: "#3c8c6e",
    fields: [
      { key: "vlans", label: "VLAN déclarés", kind: "rows", addLabel: "Ajouter un VLAN",
        columns: [
          { key: "id", label: "Numéro", kind: "number", validate: "vlan" },
          { key: "name", label: "Nom", kind: "text" },
        ] },
      config,
    ],
  },
  {
    type: "firewall", label: "Firewall", short: "FW", color: "#b5452f",
    fields: [
      { key: "firewall_rules", label: "Règles (dans l'ordre d'évaluation)", kind: "rows", addLabel: "Ajouter une règle",
        columns: [
          { key: "action", label: "Action", kind: "select",
            options: [{ value: "allow", label: "Autoriser" }, { value: "deny", label: "Refuser" }] },
          { key: "source", label: "Source", kind: "text", validate: "endpoint" },
          { key: "destination", label: "Destination", kind: "text", validate: "endpoint" },
          { key: "protocol", label: "Protocole", kind: "select", options: PROTOCOLS },
          { key: "port", label: "Port", kind: "text" },
        ] },
      config,
    ],
  },
  { type: "server", label: "Serveur", short: "SRV", color: "#6b4fa8", fields: [os, gateway, services] },
  { type: "workstation", label: "Poste de travail", short: "PC", color: "#5b6b7d", fields: [os, gateway] },
  {
    type: "database", label: "Base de données", short: "DB", color: "#a8742f",
    fields: [{ key: "engine", label: "Moteur", kind: "text", placeholder: "PostgreSQL 16" }, gateway, services],
  },
  {
    type: "wifi_ap", label: "Point d'accès Wi-Fi", short: "AP", color: "#2f97a8",
    fields: [
      { key: "ssid", label: "SSID", kind: "text" },
      { key: "wifi_security", label: "Sécurité", kind: "select",
        options: ["", "open", "wep", "wpa2-personal", "wpa2-enterprise", "wpa3"].map((v) => ({ value: v, label: v || "Non renseignée" })) },
    ],
  },
  { type: "cloud", label: "Équipement cloud", short: "CLD", color: "#4a7fc1", fields: [{ key: "provider", label: "Fournisseur", kind: "text" }] },
  { type: "internet", label: "Internet", short: "WAN", color: "#7d3c5b", fields: [] },
  {
    type: "zone", label: "Zone réseau / DMZ", short: "ZN", color: "#8a8f3c",
    fields: [
      { key: "trust_level", label: "Niveau de confiance", kind: "select",
        options: [{ value: "", label: "Non renseigné" }, { value: "untrusted", label: "Non fiable" },
                  { value: "dmz", label: "DMZ" }, { value: "internal", label: "Interne" },
                  { value: "restricted", label: "Restreinte" }] },
      { key: "cidr", label: "Plage d'adresses (CIDR)", kind: "text", placeholder: "10.0.10.0/24" },
    ],
  },
];

/** Type hors palette : produit par les imports (imprimante, modem...). */
const OTHER: DeviceTypeDef = { type: "other", label: "Autre", short: "?", color: "#7d7d7d", fields: [] };

export function deviceDef(type: DeviceType): DeviceTypeDef {
  return DEVICE_TYPES.find((d) => d.type === type) ?? OTHER;
}

export const CONNECTION_TYPES: { value: string; label: string }[] = [
  { value: "ethernet", label: "Ethernet" }, { value: "fiber", label: "Fibre" },
  { value: "serial", label: "Série" }, { value: "wireless", label: "Sans fil" },
  { value: "logical", label: "Logique (VPN, tunnel…)" }, { value: "coaxial", label: "Coaxial" },
  { value: "phone", label: "Téléphonique" }, { value: "unknown", label: "Inconnu" },
];

export function connectionLabel(type: string): string {
  return CONNECTION_TYPES.find((c) => c.value === type)?.label ?? type;
}

export const CONFIDENCE_LABELS: Record<string, string> = {
  declared: "déclarée", extracted: "extraite de la source", inferred: "déduite", unknown: "inconnue",
};

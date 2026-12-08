/** Libellés des codes de signalement émis par les importeurs (backend). */
export const ISSUE_TITLES: Record<string, string> = {
  "pkt.decode.warning": "Anomalie de décodage",
  "pkt.xml.sanitized": "Caractères de contrôle remplacés",
  "pkt.activity.working_network_only": "Activité : réseau de travail seul",
  "pkt.device.type_unmapped": "Type d'équipement sans équivalent",
  "pkt.device.no_position": "Position absente",
  "pkt.device.physical_only_skipped": "Objets physiques non importés",
  "pkt.config.secrets_masked": "Secrets masqués",
  "pkt.config.missing": "Configuration absente",
  "pkt.port.bad_address": "Adresse illisible",
  "pkt.interface.port_attached_by_inference": "Adresse rattachée par déduction",
  "pkt.interface.name_unknown": "Nom d'interface inconnu",
  "pkt.interface.wireless_unlinked": "Interface sans fil non reliée",
  "pkt.link.no_cable": "Lien sans câble",
  "pkt.link.unresolved_endpoint": "Lien ignoré : extrémité introuvable",
  "pkt.link.missing_port": "Lien sans nom de port",
};

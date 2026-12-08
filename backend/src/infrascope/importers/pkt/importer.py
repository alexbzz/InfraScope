"""Importeur Cisco Packet Tracer (.pkt / .pka) -> modèle InfraScope.

Ce qui est extrait (règles établies sur le corpus de 950 fichiers, docs/PKT_FEASIBILITY.md) :
- équipements : NETWORK/DEVICES/DEVICE, avec ENGINE/NAME, ENGINE/TYPE (+ @model) et
  WORKSPACE/LOGICAL/X,Y ;
- liens : NETWORK/LINKS/LINK, avec CABLE/FROM et CABLE/TO, qui désignent l'équipement par
  `save-ref-id:N` (= ENGINE/SAVE_REF_ID) ou par sa position dans DEVICES ; les deux
  CABLE/PORT donnent les noms d'interface (origine, puis destination) ;
- interfaces : noms trouvés sur les câbles et dans ENGINE/RUNNINGCONFIG ; adresses IP,
  masques et MAC des éléments PORT.

Les éléments PORT n'ont pas de nom dans le XML. Un PORT n'est rattaché à un nom que
par une règle explicite (même IP que dans la configuration, ou interface unique),
sinon il est importé avec un nom provisoire et un signalement.

Pour un .pka (activité), seul le réseau de travail (premier réseau) est lu ; le réseau
« réponse » de l'activité n'est jamais extrait.
"""

from __future__ import annotations

import re
from collections import Counter
from ipaddress import ip_interface
from xml.etree.ElementTree import Element

from infrascope.model import (
    Confidence, DeviceType, NetworkEdge, NetworkInterface, NetworkNode, NetworkProject,
    Position, Provenance,
)

from ..base import ImportIssue, ImportResult, UnsupportedFormatError
from ..common.ios import IosConfig, mask_secrets, parse_ios
from .codec import PktDecodeError, decode_pkt
from .xmlsafe import parse_pt_xml

IMPORTER_VERSION = "0.2.0"
# Les icônes Packet Tracer (~50 px) sont plus petites que les cartes InfraScope (~200 px) :
# les coordonnées du canvas sont multipliées pour garder la disposition lisible.
# Facteur enregistré dans metadata.import.position_scale (donnée d'affichage, pas réseau).
POSITION_SCALE = 2.0
FORMAT_ID = "pkt"

# Correspondance type Packet Tracer -> type InfraScope. Table fixe : tout type absent
# devient OTHER et est signalé. Le type PT d'origine est toujours conservé.
DEVICE_TYPES: dict[str, DeviceType] = {
    "Router": DeviceType.ROUTER,
    "Switch": DeviceType.SWITCH,
    "MultiLayerSwitch": DeviceType.SWITCH,
    "Hub": DeviceType.SWITCH,
    "ASA": DeviceType.FIREWALL,
    "SecurityAppliance": DeviceType.FIREWALL,
    "Server": DeviceType.SERVER,
    "CentralOfficeServer": DeviceType.SERVER,
    "MerakiServer": DeviceType.SERVER,
    "Pc": DeviceType.WORKSTATION,
    "Laptop": DeviceType.WORKSTATION,
    "TabletPC": DeviceType.WORKSTATION,
    "Pda": DeviceType.WORKSTATION,
    "AccessPoint": DeviceType.WIFI_AP,
    "LightWeightAccessPoint": DeviceType.WIFI_AP,
    "WirelessRouter": DeviceType.WIFI_AP,
    "WirelessRouterNewGeneration": DeviceType.WIFI_AP,
    "HomeGateway": DeviceType.WIFI_AP,
    "Cloud": DeviceType.CLOUD,
}
# Objets du plan physique sans rôle réseau : écartés s'ils ne sont reliés à rien.
PHYSICAL_ONLY = {"Power Distribution Device", "Wall Mount"}
CONFIGURABLE = {"Router", "Switch", "MultiLayerSwitch", "ASA"}

CONNECTION_TYPES = {
    "eCopper": "ethernet", "eFiber": "fiber", "eSerial": "serial",
    "eCoaxial": "coaxial", "ePhoneLine": "phone",
}

_PORT_MEDIA = re.compile(r"^e(?:Copper|Fiber|Host|Serial|Coaxial)?")


class PktImporter:
    format_id = FORMAT_ID

    def parse(self, data: bytes, filename: str) -> ImportResult:
        try:
            decoded = decode_pkt(data)
        except PktDecodeError as exc:
            raise UnsupportedFormatError(f"fichier Packet Tracer non pris en charge : {exc}") from exc
        try:
            parsed = parse_pt_xml(decoded.xml)
        except Exception as exc:  # noqa: BLE001 - XML non fiable
            raise UnsupportedFormatError(f"XML Packet Tracer illisible : {exc}") from exc
        return _Mapper(filename).run(parsed.root, decoded.scheme, parsed.replaced_chars,
                                     decoded.warnings)


class _Mapper:
    def __init__(self, filename: str) -> None:
        self.filename = filename
        self.issues: list[ImportIssue] = []
        self.stats: Counter[str] = Counter()
        self._ctx: dict[str, tuple[dict, list, str]] = {}   # nœud -> (interfaces, ports, locator)
        self._cable_ports: dict[str, list[str]] = {}

    # -- utilitaires --------------------------------------------------------
    def prov(self, locator: str) -> Provenance:
        return Provenance(origin="import", format_id=FORMAT_ID, file_name=self.filename,
                          locator=locator, importer_version=IMPORTER_VERSION)

    def issue(self, severity: str, code: str, message: str, locator: str | None = None,
              element_id: str | None = None) -> None:
        self.issues.append(ImportIssue(severity=severity, code=code, message=message,
                                       locator=locator, element_id=element_id))

    # -- point d'entrée -----------------------------------------------------
    def run(self, root: Element, scheme: str, replaced: int, warnings: list[str]) -> ImportResult:
        for w in warnings:
            self.issue("warning", "pkt.decode.warning", w)
        if replaced:
            self.issue("info", "pkt.xml.sanitized",
                       f"{replaced} caractère(s) de contrôle remplacé(s) par « � » "
                       "(souvent les délimiteurs de bannière IOS).")
        lab, base = self._select_lab(root)
        version = root.findtext("VERSION") or lab.findtext("VERSION")
        net = lab.find("NETWORK")
        if net is None:
            raise UnsupportedFormatError("aucun élément NETWORK dans le fichier")
        base += "/NETWORK"

        nodes, by_ref, by_index = [], {}, {}
        for i, dev in enumerate(net.findall("./DEVICES/DEVICE")):
            node, ref = self._device(dev, i, f"{base}/DEVICES/DEVICE[{i + 1}]")
            nodes.append(node)
            by_index[str(i)] = node
            if ref:
                by_ref[ref] = node
        edges = []
        for i, link in enumerate(net.findall("./LINKS/LINK")):
            edge = self._link(link, i, f"{base}/LINKS/LINK[{i + 1}]", by_ref, by_index)
            if edge:
                edges.append(edge)
        linked = {e.source_node_id for e in edges} | {e.target_node_id for e in edges}
        kept = []
        for node in nodes:
            if node.properties.get("pt_type") in PHYSICAL_ONLY and node.id not in linked:
                self.issue("info", "pkt.device.physical_only_skipped",
                           f"« {node.name} » ({node.properties['pt_type']}) : objet physique "
                           "non relié, non importé.", node.source.locator, node.id)
                self.stats["skipped_devices"] += 1
                continue
            kept.append(node)
        nodes = kept
        for node in nodes:
            ifaces, addr_ports, loc = self._ctx[node.id]
            self._attach_ports(node, ifaces, addr_ports, loc, self._cable_ports.get(node.id, []))

        self.stats.update(devices=len(nodes), links=len(edges),
                          interfaces=sum(len(n.interfaces) for n in nodes))
        project = NetworkProject(
            name=self._project_name(),
            description=(net.findtext("DESCRIPTION") or "").strip()[:2000],
            nodes=nodes, edges=edges,
            metadata={"import": {"format": FORMAT_ID, "file_name": self.filename,
                                 "pt_version": version, "container": scheme,
                                 "root": root.tag, "importer_version": IMPORTER_VERSION,
                                 "position_scale": POSITION_SCALE}},
        )
        return ImportResult(format_id=FORMAT_ID, project=project, issues=self.issues,
                            stats=dict(self.stats))

    def _project_name(self) -> str:
        stem = self.filename.rsplit("/", 1)[-1]
        return stem.rsplit(".", 1)[0] or "Import Packet Tracer"

    def _select_lab(self, root: Element) -> tuple[Element, str]:
        if root.tag == "PACKETTRACER5":
            return root, "/PACKETTRACER5"
        if root.tag in ("PACKETTRACER5_ACTIVITY", "PACKETTRACER_ACTIVITY"):
            inner = "PACKETTRACER5" if root.tag == "PACKETTRACER5_ACTIVITY" else "PACKETTRACER"
            labs = root.findall(inner)
            if not labs:
                raise UnsupportedFormatError("activité sans réseau embarqué")
            self.issue("info", "pkt.activity.working_network_only",
                       f"Fichier d'activité : seul le réseau de travail est importé "
                       f"({len(labs)} réseau(x) embarqué(s) ; le réseau réponse est ignoré).")
            return labs[0], f"/{root.tag}/{inner}[1]"
        raise UnsupportedFormatError(f"racine XML inattendue : {root.tag}")

    # -- équipements ----------------------------------------------------------
    def _device(self, dev: Element, i: int, loc: str) -> tuple[NetworkNode, str | None]:
        node_id = f"dev-{i}"
        engine = dev.find("ENGINE")
        if engine is None:
            engine = Element("ENGINE")
        pt_type = (engine.findtext("TYPE") or "").strip()
        type_el = engine.find("TYPE")
        model = type_el.get("model") if type_el is not None else None
        name = (engine.findtext("NAME") or "").strip() or f"{pt_type or 'Équipement'} {i}"
        device_type = DEVICE_TYPES.get(pt_type, DeviceType.OTHER)
        if device_type is DeviceType.OTHER and pt_type not in PHYSICAL_ONLY:
            self.issue("info", "pkt.device.type_unmapped",
                       f"Type Packet Tracer « {pt_type} » sans équivalent : importé comme « other ».",
                       loc, node_id)

        position = None
        x, y = dev.findtext("./WORKSPACE/LOGICAL/X"), dev.findtext("./WORKSPACE/LOGICAL/Y")
        try:
            if x is not None and y is not None:
                position = Position(x=float(x) * POSITION_SCALE, y=float(y) * POSITION_SCALE)
        except ValueError:
            pass
        if position is None:
            self.issue("warning", "pkt.device.no_position", "Position absente ou illisible.",
                       loc, node_id)

        props: dict = {"pt_type": pt_type}
        gateway = (engine.findtext("GATEWAY") or "").strip()
        if gateway:
            props["default_gateway"] = gateway

        cfg_lines = [(l.text or "") for l in engine.findall("./RUNNINGCONFIG/LINE")]
        ios: IosConfig | None = None
        if cfg_lines:
            masked, masked_idx = mask_secrets(cfg_lines)
            props["running_config"] = "\n".join(masked)
            if masked_idx:
                self.stats["masked_secrets"] += len(masked_idx)
                self.issue("info", "pkt.config.secrets_masked",
                           f"{len(masked_idx)} secret(s) masqué(s) dans la configuration.",
                           f"{loc}/ENGINE/RUNNINGCONFIG", node_id)
            ios = parse_ios(masked)
            if ios.static_routes:
                props["static_routes"] = [
                    {"network": r.network, "next_hop": r.next_hop} for r in ios.static_routes]
        elif pt_type in CONFIGURABLE:
            self.issue("warning", "pkt.config.missing",
                       "Aucune configuration courante trouvée pour cet équipement.", loc, node_id)

        vlans = [{"id": int(v.get("number")), "name": v.get("name")}
                 for v in engine.findall("./VTP/VLANS/VLAN")
                 if (v.get("number") or "").isdigit()]
        if vlans:
            props["vlans"] = vlans

        node = NetworkNode(
            id=node_id, name=name, device_type=device_type,
            vendor="Cisco" if pt_type in CONFIGURABLE else None, model=model or None,
            position=position, properties=props, source=self.prov(loc),
            confidence=Confidence.EXTRACTED,
        )
        self._collect_interfaces(node, engine, ios, loc)
        ref = (engine.findtext("SAVE_REF_ID") or "").strip() or None
        return node, ref

    def _collect_interfaces(self, node: NetworkNode, engine: Element, ios: IosConfig | None,
                    loc: str) -> None:
        ifaces: dict[str, NetworkInterface] = {}
        cfg_loc = f"{loc}/ENGINE/RUNNINGCONFIG"
        if ios:
            for c in ios.interfaces:
                props = {}
                if c.description:
                    props["description"] = c.description
                if c.switchport_mode:
                    props["switchport_mode"] = c.switchport_mode
                if c.dhcp_client:
                    props["ip_mode"] = "dhcp"
                ifaces[c.name] = NetworkInterface(
                    id=f"{node.id}:{c.name}", name=c.name, ip_addresses=c.ip_addresses,
                    vlan_id=c.access_vlan or c.dot1q_vlan,
                    subnet=c.ip_addresses[0].network if c.ip_addresses else None,
                    status="admin_down" if c.shutdown else "unknown",
                    properties=props, source=self.prov(f"{cfg_loc}/LINE[{c.line + 1}]"),
                    confidence=Confidence.EXTRACTED)

        # Ports physiques portant une adresse IP.
        addr_ports = []
        for k, port in enumerate(engine.iter("PORT")):
            ip, mask = (port.findtext("IP") or "").strip(), (port.findtext("SUBNET") or "").strip()
            if not ip or ip == "0.0.0.0":
                continue
            try:
                addr = ip_interface(f"{ip}/{mask}") if mask else ip_interface(ip)
            except ValueError:
                self.issue("warning", "pkt.port.bad_address", f"Adresse illisible : {ip}/{mask}",
                           loc, node.id)
                continue
            addr_ports.append((k, port, addr))

        self._ctx[node.id] = (ifaces, addr_ports, loc)

    def _attach_ports(self, node: NetworkNode, ifaces: dict[str, NetworkInterface],
                      addr_ports: list, loc: str, cable_names: list[str]) -> None:
        for name in cable_names:
            if name not in ifaces:
                ifaces[name] = NetworkInterface(
                    id=f"{node.id}:{name}", name=name, source=self.prov(loc),
                    confidence=Confidence.EXTRACTED,
                    properties={"named_by": "cable"})
        unmatched = []
        for k, port, addr in addr_ports:
            mac = (port.findtext("MACADDRESS") or "").strip() or None
            target = next((i for i in ifaces.values() if addr in i.ip_addresses), None)
            how = "ip_match"
            if target is None and len(addr_ports) == 1 and len(ifaces) == 1:
                target, how = next(iter(ifaces.values())), "single_interface"
            if target is None:
                unmatched.append((k, port, addr, mac))
                continue
            updates: dict = {}
            if addr not in target.ip_addresses:
                updates["ip_addresses"] = [*target.ip_addresses, addr]
                updates["subnet"] = target.subnet or addr.network
            if mac and target.mac_address is None:
                updates["mac_address"] = mac
            if how == "single_interface":
                updates["confidence"] = Confidence.INFERRED
                self.issue("info", "pkt.interface.port_attached_by_inference",
                           f"Adresse {addr} rattachée à « {target.name} » : seule interface "
                           "et seul port adressé de l'équipement.", loc, target.id)
            if updates:  # reconstruction validée (model_copy ne valide pas)
                ifaces[target.name] = NetworkInterface.model_validate(
                    {**target.model_dump(), **updates})
        for k, port, addr, mac in unmatched:
            kind = _PORT_MEDIA.sub("", (port.findtext("TYPE") or "").strip()) or "port"
            name = f"{kind} (port n°{k}, nom inconnu)"
            ifaces[name] = NetworkInterface(
                id=f"{node.id}:port{k}", name=name, ip_addresses=[addr], mac_address=mac,
                subnet=addr.network, source=self.prov(f"{loc}/ENGINE//PORT[{k + 1}]"),
                confidence=Confidence.UNKNOWN, properties={"name_known": False})
            if kind.startswith("Wireless"):
                self.issue("warning", "pkt.interface.wireless_unlinked",
                           f"Interface sans fil {addr} : nom non déterminable et association "
                           "Wi-Fi non importée (l'équipement peut apparaître isolé).",
                           loc, f"{node.id}:port{k}")
            else:
                self.issue("warning", "pkt.interface.name_unknown",
                           f"Port adressé {addr} : nom d'interface non déterminable, "
                           "à corriger avant validation.", loc, f"{node.id}:port{k}")
        node.interfaces = list(ifaces.values())

    # -- liens ------------------------------------------------------------------
    def _link(self, link: Element, i: int, loc: str, by_ref: dict, by_index: dict
              ) -> NetworkEdge | None:
        edge_id = f"link-{i}"
        cable = link.find("CABLE")
        if cable is None:
            self.issue("warning", "pkt.link.no_cable", "Lien sans câble : ignoré.", loc, edge_id)
            return None
        ends = []
        for tag in ("FROM", "TO"):
            ref = (cable.findtext(tag) or "").strip()
            node = by_ref.get(ref) if ref.startswith("save-ref-id") else by_index.get(ref)
            if node is None:
                self.issue("warning", "pkt.link.unresolved_endpoint",
                           f"Extrémité {tag} « {ref} » introuvable : lien ignoré "
                           "(aucune connexion n'est supposée).", loc, edge_id)
                self.stats["skipped_links"] += 1
                return None
            ends.append(node)
        ports = [(p.text or "").strip() for p in cable.findall("PORT")]
        if len(ports) != 2 or not all(ports):
            self.issue("warning", "pkt.link.missing_port",
                       "Noms de ports absents : lien importé sans interface.", loc, edge_id)
            ports = [None, None]
        else:
            self._register_cable_port(ends[0], ports[0], loc)
            self._register_cable_port(ends[1], ports[1], loc)
        raw = (link.findtext("TYPE") or "").strip()
        return NetworkEdge(
            id=edge_id, source_node_id=ends[0].id, target_node_id=ends[1].id,
            source_interface_id=f"{ends[0].id}:{ports[0]}" if ports[0] else None,
            target_interface_id=f"{ends[1].id}:{ports[1]}" if ports[1] else None,
            connection_type=CONNECTION_TYPES.get(raw, "unknown"),
            properties={"pt_link_type": raw, "pt_cable_type": (cable.findtext("TYPE") or "").strip()},
            source=self.prov(loc), confidence=Confidence.EXTRACTED)

    def _register_cable_port(self, node: NetworkNode, port: str, loc: str) -> None:
        names = self._cable_ports.setdefault(node.id, [])
        if port not in names:
            names.append(port)

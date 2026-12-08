"""Modèle normalisé InfraScope : le contrat unique entre importeurs, analyse et interface."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from ipaddress import IPv4Interface, IPv4Network, IPv6Interface, IPv6Network
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator, model_validator

MAC_PATTERN = r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)


class Confidence(str, Enum):
    DECLARED = "declared"    # saisi par l'utilisateur
    EXTRACTED = "extracted"  # lu tel quel dans la source
    INFERRED = "inferred"    # déduit par une règle documentée
    UNKNOWN = "unknown"


class DeviceType(str, Enum):
    ROUTER = "router"
    SWITCH = "switch"
    FIREWALL = "firewall"
    SERVER = "server"
    WORKSTATION = "workstation"
    DATABASE = "database"
    WIFI_AP = "wifi_ap"
    CLOUD = "cloud"
    INTERNET = "internet"
    ZONE = "zone"
    OTHER = "other"  # ajout : équipements sans équivalent (imprimante, modem, multiprise...)


class Provenance(_Strict):
    origin: Literal["manual", "import", "simulation"]
    format_id: str | None = None
    file_name: str | None = None
    locator: str | None = None
    importer_version: str | None = None


class Position(_Strict):
    x: float
    y: float


class NetworkInterface(_Strict):
    id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    ip_addresses: list[IPv4Interface | IPv6Interface] = []
    mac_address: str | None = Field(None, pattern=MAC_PATTERN)
    vlan_id: int | None = Field(None, ge=1, le=4094)
    subnet: IPv4Network | IPv6Network | None = None
    status: Literal["up", "down", "admin_down", "unknown"] = "unknown"
    properties: dict[str, JsonValue] = {}
    source: Provenance | None = None
    confidence: Confidence = Confidence.UNKNOWN

    @field_validator("mac_address", mode="before")
    @classmethod
    def _normalize_mac(cls, v: object) -> object:
        if isinstance(v, str):
            hexdigits = "".join(c for c in v.lower() if c in "0123456789abcdef")
            if len(hexdigits) == 12:
                return ":".join(hexdigits[i:i + 2] for i in range(0, 12, 2))
        return v


class NetworkNode(_Strict):
    id: str = Field(min_length=1)
    name: str
    device_type: DeviceType
    vendor: str | None = None
    model: str | None = None
    position: Position | None = None
    interfaces: list[NetworkInterface] = []
    zone_id: str | None = None
    criticality: Literal["low", "medium", "high", "critical"] | None = None
    properties: dict[str, JsonValue] = {}
    source: Provenance
    confidence: Confidence

    @model_validator(mode="after")
    def _unique_interfaces(self) -> NetworkNode:
        ids = [i.id for i in self.interfaces]
        if len(ids) != len(set(ids)):
            raise ValueError(f"interfaces en double sur le nœud {self.id}")
        return self


ConnectionType = Literal["ethernet", "fiber", "serial", "coaxial", "phone",
                         "wireless", "logical", "unknown"]


class NetworkEdge(_Strict):
    id: str = Field(min_length=1)
    source_node_id: str
    source_interface_id: str | None = None
    target_node_id: str
    target_interface_id: str | None = None
    connection_type: ConnectionType = "unknown"
    properties: dict[str, JsonValue] = {}
    source: Provenance
    confidence: Confidence


class FlowEndpoint(_Strict):
    kind: Literal["node", "zone", "subnet", "any"]
    ref: str | None = None  # id de nœud ou de zone, ou CIDR

    @model_validator(mode="after")
    def _ref_required(self) -> FlowEndpoint:
        if (self.kind == "any") != (self.ref is None):
            raise ValueError("ref obligatoire sauf pour kind='any'")
        return self


class PortRange(_Strict):
    start: int = Field(ge=0, le=65535)
    end: int = Field(ge=0, le=65535)

    @model_validator(mode="after")
    def _ordered(self) -> PortRange:
        if self.start > self.end:
            raise ValueError("start > end")
        return self


class NetworkFlow(_Strict):
    id: str = Field(min_length=1)
    source: FlowEndpoint
    destination: FlowEndpoint
    protocol: Literal["tcp", "udp", "icmp", "ip", "any"]
    port: PortRange | None = None
    action: Literal["allow", "deny"]
    source_rule: str | None = None
    provenance: Provenance
    confidence: Confidence


class Zone(_Strict):
    id: str = Field(min_length=1)
    name: str
    trust_level: Literal["untrusted", "dmz", "internal", "restricted"] | None = None


def _now() -> datetime:
    return datetime.now(timezone.utc)


class NetworkProject(_Strict):
    schema_version: Literal[1] = 1
    id: str = Field(default_factory=lambda: str(uuid4()))
    name: str = Field(min_length=1)
    description: str = ""
    nodes: list[NetworkNode] = []
    edges: list[NetworkEdge] = []
    flows: list[NetworkFlow] = []
    zones: list[Zone] = []
    metadata: dict[str, JsonValue] = {}
    created_at: datetime = Field(default_factory=_now)
    updated_at: datetime = Field(default_factory=_now)

    @model_validator(mode="after")
    def _referential_integrity(self) -> NetworkProject:
        node_ids = [n.id for n in self.nodes]
        if len(node_ids) != len(set(node_ids)):
            raise ValueError("identifiants de nœuds en double")
        edge_ids = [e.id for e in self.edges]
        if len(edge_ids) != len(set(edge_ids)):
            raise ValueError("identifiants de liens en double")
        zone_ids = {z.id for z in self.zones}
        ifaces = {n.id: {i.id for i in n.interfaces} for n in self.nodes}
        for n in self.nodes:
            if n.zone_id is not None and n.zone_id not in zone_ids:
                raise ValueError(f"nœud {n.id} : zone inconnue {n.zone_id}")
        for e in self.edges:
            for node_id, iface_id in ((e.source_node_id, e.source_interface_id),
                                      (e.target_node_id, e.target_interface_id)):
                if node_id not in ifaces:
                    raise ValueError(f"lien {e.id} : nœud inconnu {node_id}")
                if iface_id is not None and iface_id not in ifaces[node_id]:
                    raise ValueError(f"lien {e.id} : interface inconnue {iface_id}")
        return self

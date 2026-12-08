"""Adresses et flux simulés."""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Network


@dataclass(frozen=True)
class Addr:
    """Adresse d'une extrémité : réseau connu, « externe quelconque » (Internet) ou inconnue."""
    kind: str                      # net | external | unknown
    net: IPv4Network | None = None
    label: str = ""

    @staticmethod
    def of(net: IPv4Network, label: str = "") -> "Addr":
        return Addr("net", net, label or str(net))

    def __str__(self) -> str:
        if self.kind == "external":
            return "adresse Internet quelconque"
        if self.kind == "unknown":
            return "adresse inconnue"
        return self.label or str(self.net)


EXTERNAL = Addr("external")

# Plages qu'une adresse Internet quelconque ne peut pas avoir (adresses non routées publiquement).
NON_PUBLIC = [IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                       "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8")]


def is_non_public(net: IPv4Network) -> bool:
    return any(net.subnet_of(p) for p in NON_PUBLIC)
UNKNOWN = Addr("unknown")


@dataclass(frozen=True)
class Flow:
    src: Addr
    dst: Addr
    protocol: str          # tcp | udp | icmp
    port: int | None       # port de destination (tcp/udp)

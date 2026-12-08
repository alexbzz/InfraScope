"""Génère des fichiers .pkt SYNTHÉTIQUES pour les tests de bout en bout du frontend.

Usage : python tests/make_pkt_fixture.py <dossier>
Produit lab.pkt (topologie avec cas à corriger) et garbage.pkt (fichier non pris en charge).
"""
import os
import sys
from pathlib import Path

from infrascope.importers.pkt.codec import encode_pkt_for_tests


def device(name, pt_type, model, x, y, ref, config="", ports=""):
    cfg = f"<RUNNINGCONFIG>{config}</RUNNINGCONFIG>" if config else ""
    return (f'<DEVICE><ENGINE><TYPE model="{model}">{pt_type}</TYPE><NAME>{name}</NAME>'
            f"<SAVE_REF_ID>{ref}</SAVE_REF_ID><MODULE><SLOT><MODULE>{ports}</MODULE></SLOT></MODULE>{cfg}"
            f"</ENGINE><WORKSPACE><LOGICAL><X>{x}</X><Y>{y}</Y></LOGICAL></WORKSPACE></DEVICE>")


def port(ptype, ip, mask):
    return f"<PORT><TYPE>{ptype}</TYPE><IP>{ip}</IP><SUBNET>{mask}</SUBNET><MACADDRESS>0001.0203.0405</MACADDRESS></PORT>"


def link(a, b, pa, pb):
    return (f"<LINK><TYPE>eCopper</TYPE><CABLE><FROM>{a}</FROM><PORT>{pa}</PORT>"
            f"<TO>{b}</TO><PORT>{pb}</PORT></CABLE></LINK>")


LINES = "".join(f"<LINE>{l}</LINE>" for l in [
    "hostname R1", "enable secret 5 $1$abcd$SECRETHASH", "!", "interface GigabitEthernet0/0",
    " ip address 192.168.1.1 255.255.255.0", "!", "end"])

XML = ("<PACKETTRACER5><VERSION>8.2.2.0400</VERSION><NETWORK><DESCRIPTION/><DEVICES>"
       + device("R1", "Router", "2911", 300, 100, "save-ref-id:1", LINES,
                port("eCopperGigabitEthernet", "192.168.1.1", "255.255.255.0"))
       + device("PC1", "Pc", "PC-PT", 200, 300, "save-ref-id:2",
                ports=port("eCopperFastEthernet", "192.168.1.10", "255.255.255.0"))
       + device("Laptop1", "Laptop", "Laptop-PT", 450, 300, "save-ref-id:3",
                ports=port("eHostWirelessN", "192.168.1.20", "255.255.255.0"))
       + device("Printer1", "Printer", "Printer-PT", 600, 100, "save-ref-id:4")
       + "</DEVICES><LINKS>"
       + link("save-ref-id:1", "save-ref-id:2", "GigabitEthernet0/0", "FastEthernet0")
       + "</LINKS></NETWORK></PACKETTRACER5>")

if __name__ == "__main__":
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    (out / "lab.pkt").write_bytes(encode_pkt_for_tests(XML.encode()))
    (out / "garbage.pkt").write_bytes(os.urandom(4096))

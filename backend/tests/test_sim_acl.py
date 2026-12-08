from ipaddress import ip_network

import pytest

from infrascope.analysis.context import parse_ios_facts
from infrascope.simulation.acl import evaluate_acl, match_entry
from infrascope.simulation.flows import EXTERNAL, UNKNOWN, Addr, Flow


def host(ip):
    return Addr.of(ip_network(f"{ip}/32"))


def flow(src="192.168.1.10", dst="10.0.0.5", proto="tcp", port=80):
    s = src if isinstance(src, Addr) else host(src)
    d = dst if isinstance(dst, Addr) else host(dst)
    return Flow(s, d, proto, port)


def acl(cfg, name):
    return parse_ios_facts(cfg).acls[name]


def test_standard_numbered_first_match_and_implicit_deny():
    a = acl("access-list 10 deny host 192.168.1.10\naccess-list 10 permit 192.168.1.0 0.0.0.255\n", "10")
    assert evaluate_acl(a, flow()).verdict == "deny"
    assert evaluate_acl(a, flow(src="192.168.1.11")).verdict == "allow"
    v = evaluate_acl(a, flow(src="172.16.0.1"))
    assert v.verdict == "deny" and v.line is None and "implicite" in v.reason


def test_extended_ports_and_protocols():
    cfg = ("access-list 110 permit tcp 192.168.1.0 0.0.0.255 host 10.0.0.5 eq www 443\n"
           "access-list 110 deny udp any any range 1 1024\n"
           "access-list 110 permit icmp any any echo\n")
    a = acl(cfg, "110")
    assert evaluate_acl(a, flow(port=80)).verdict == "allow"
    assert evaluate_acl(a, flow(port=443)).verdict == "allow"
    assert evaluate_acl(a, flow(port=22)).verdict == "deny"
    assert evaluate_acl(a, flow(proto="udp", port=53)).line.text.startswith("access-list 110 deny udp")
    assert evaluate_acl(a, flow(proto="icmp", port=None)).verdict == "allow"


def test_named_extended_with_sequence_numbers_and_remarks():
    cfg = ("ip access-list extended WEB\n remark web seulement\n 10 permit tcp any host 10.0.0.5 eq 80\n"
           " 20 deny ip any any log\n")
    a = acl(cfg, "WEB")
    assert a.kind == "extended" and not a.numbered
    assert evaluate_acl(a, flow(port=80)).verdict == "allow"
    assert evaluate_acl(a, flow(port=81)).line.text.strip() == "20 deny ip any any log"


def test_established_does_not_match_new_connection():
    a = acl("access-list 120 permit tcp any any established\n", "120")
    assert evaluate_acl(a, flow()).verdict == "deny"


def test_unknown_and_external_addresses():
    a = acl("access-list 10 deny 10.0.0.0 0.255.255.255\naccess-list 10 permit any\n", "10")
    # Internet : jamais dans une plage privée -> la première entrée ne correspond pas.
    assert evaluate_acl(a, flow(src=EXTERNAL)).verdict == "allow"
    v = evaluate_acl(a, flow(src=UNKNOWN))
    assert v.verdict == "unknown"
    b = acl("access-list 11 permit 203.0.113.0 0.0.0.255\n", "11")
    assert evaluate_acl(b, flow(src=EXTERNAL)).verdict == "unknown"


def test_partial_overlap_is_unknown():
    a = acl("access-list 10 permit 192.168.1.0 0.0.0.127\n", "10")
    zone = Addr.of(ip_network("192.168.1.0/24"))
    assert evaluate_acl(a, flow(src=zone)).verdict == "unknown"


def test_unparsable_entry_is_unknown_not_allow():
    a = acl("access-list 101 permit tcp object-group X any eq 80\n", "101")
    v = evaluate_acl(a, flow())
    assert v.verdict == "unknown" and "non interprétée" in v.reason


def test_missing_acl_is_unknown():
    assert evaluate_acl(None, flow()).verdict == "unknown"


def test_source_port_condition_is_unknown():
    a = acl("access-list 101 permit tcp any eq 80 any\n", "101")
    assert evaluate_acl(a, flow()).verdict == "unknown"


@pytest.mark.parametrize("text", ["access-list 101 permit gre any any", "access-list 101 permit ospf any any"])
def test_other_protocols_never_match(text):
    a = acl(text + "\n", "101")
    assert evaluate_acl(a, flow()).verdict == "deny"


def test_match_entry_noncontiguous_wildcard_on_host():
    action, m = match_entry("access-list 10 permit 192.168.0.1 0.0.255.0", "standard", True, flow(src="192.168.7.1"))
    assert action == "allow" and m is True

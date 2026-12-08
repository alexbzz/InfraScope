import pytest

from infrascope.importers.common.ios import MASK, mask_secrets, parse_ios

SECRETS = [
    ("enable secret 5 $1$mERr$abc", "enable secret 5 "),
    ("enable password cisco", "enable password "),
    ("enable password 7 0822455D0A16", "enable password 7 "),
    ("username admin privilege 15 secret 0 cisco", "username admin privilege 15 secret 0 "),
    ("username bob password 7 0822", "username bob password 7 "),
    (" password 7 0822455D0A16", " password 7 "),
    (" password cisco", " password "),
    ("snmp-server community public RO", "snmp-server community "),
    (" key-string 7 06070D", " key-string 7 "),
    ("crypto isakmp key vpnkey address 10.0.0.2", "crypto isakmp key "),
    ("tacacs-server key s3cr3t", "tacacs-server key "),
    ("radius-server host 10.1.1.1 key s3cr3t", "radius-server host 10.1.1.1 key "),
    (" ip ospf authentication-key abc", " ip ospf authentication-key "),
    (" ip ospf message-digest-key 1 md5 abc", " ip ospf message-digest-key 1 md5 "),
    ("ntp authentication-key 1 md5 abc", "ntp authentication-key 1 md5 "),
    (" ppp chap password 0 abc", " ppp chap password 0 "),
    (" ppp pap sent-username R1 password 0 abc", " ppp pap sent-username R1 password 0 "),
    (" standby 1 authentication abc", " standby 1 authentication "),
    (" neighbor 10.0.0.1 password abc", " neighbor 10.0.0.1 password "),
    (" pre-shared-key address 10.0.0.1 key abc", " pre-shared-key address 10.0.0.1 key "),
]


@pytest.mark.parametrize("line,prefix", SECRETS)
def test_secret_masked(line, prefix):
    out, idx = mask_secrets([line])
    assert idx == [0]
    assert out[0].startswith(prefix + MASK)
    secret = line[len(prefix):].split()[0]
    assert secret not in out[0][len(prefix):].split()[:1]


@pytest.mark.parametrize("line", ["service password-encryption", "key chain RIPKEYS",
                                  " login", "no enable password", "hostname R1",
                                  " ip address 10.0.0.1 255.255.255.0"])
def test_non_secret_unchanged(line):
    assert mask_secrets([line]) == ([line], [])


def test_parse_interfaces_and_routes():
    cfg = parse_ios("""hostname R1
!
interface GigabitEthernet0/0
 description vers LAN
 ip address 192.168.1.1 255.255.255.0
 ip address 192.168.2.1 255.255.255.0 secondary
!
interface GigabitEthernet0/0.10
 encapsulation dot1Q 10
 ip address 10.10.0.1 255.255.255.0
!
interface FastEthernet0/1
 switchport access vlan 20
 switchport mode access
 shutdown
!
interface Vlan1
 no ip address
!
ip route 0.0.0.0 0.0.0.0 203.0.113.1
""".splitlines())
    assert cfg.hostname == "R1"
    g0, sub, fa, vlan1 = cfg.interfaces
    assert [str(a) for a in g0.ip_addresses] == ["192.168.1.1/24", "192.168.2.1/24"]
    assert g0.description == "vers LAN" and not g0.shutdown
    assert sub.dot1q_vlan == 10
    assert fa.access_vlan == 20 and fa.shutdown and fa.switchport_mode == "access"
    assert vlan1.ip_addresses == []
    assert cfg.static_routes[0].network == "0.0.0.0/0"

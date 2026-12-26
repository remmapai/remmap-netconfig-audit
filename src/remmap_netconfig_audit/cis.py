"""CIS Benchmark control mapping, PQC standards mapping, and vendor-specific remediation diffs."""

from __future__ import annotations

import difflib
from typing import Any

# Accurate CIS Benchmark mappings by rule ID and vendor.
CIS_CONTROLS: dict[str, dict[str, list[str]]] = {
    "NET001": {
        "cisco-ios": ["CIS Cisco IOS 17 v1.1.0 - 1.1.7 (Set transport input ssh for line vty)"],
        "cisco-nxos": ["CIS Cisco NX-OS v1.1.0 - 1.1.4 (Disable Telnet feature)"],
        "cisco-asa": ["CIS Cisco Firewall / ASA v1.1.0 - 1.1.1 (Disable Telnet management access)"],
        "arista-eos": ["CIS Arista EOS - Management Plane: Disable Telnet"],
        "juniper-junos": ["CIS Juniper JunOS v1.0.0 - 1.1.1 (Disable Telnet service)"],
        "paloalto-panos": ["CIS Palo Alto Firewall 11 v1.0.0 - 1.2.1 (Disable Telnet on management interface)"],
    },
    "NET002": {
        "cisco-ios": ["CIS Cisco IOS 17 v1.1.0 - 2.1.1.1.2 (Set no ip http server)"],
        "arista-eos": ["CIS Arista EOS - Management Plane: Disable HTTP eAPI"],
        "juniper-junos": ["CIS Juniper JunOS v1.0.0 - 1.1.2 (Disable HTTP web-management)"],
        "paloalto-panos": ["CIS Palo Alto Firewall 11 v1.0.0 - 1.2.2 (Disable HTTP on management interface)"],
    },
    "NET003": {
        "cisco-ios": ["CIS Cisco IOS 17 v1.1.0 - 1.5.1 / 1.5.7 (Disable SNMPv1/v2c; use SNMPv3 authPriv)"],
        "cisco-nxos": ["CIS Cisco NX-OS v1.1.0 - 1.5.1 (Use SNMPv3 with authentication and privacy)"],
        "cisco-asa": ["CIS Cisco ASA v1.1.0 - 1.4.1 (Use SNMPv3; remove SNMPv1/v2c communities)"],
        "arista-eos": ["CIS Arista EOS - SNMP: Use SNMPv3 authPriv"],
        "juniper-junos": ["CIS Juniper JunOS v1.0.0 - 1.4.1 (Use SNMPv3; remove v1/v2c communities)"],
        "paloalto-panos": ["CIS Palo Alto Firewall 11 v1.0.0 - 1.3.1 (Use SNMPv3 instead of v2c)"],
    },
    "NET004": {
        "cisco-ios": ["CIS Cisco IOS 17 v1.1.0 - 1.1.1 / 1.1.2 / 1.1.3 (Use enable secret & service password-encryption)"],
        "cisco-nxos": ["CIS Cisco NX-OS v1.1.0 - 1.1.1 (Use strong password hashing)"],
        "cisco-asa": ["CIS Cisco ASA v1.1.0 - 1.1.3 (Use PBKDF2 / encrypted enable and user passwords)"],
        "arista-eos": ["CIS Arista EOS - Credentials: Use hashed secrets"],
        "juniper-junos": ["CIS Juniper JunOS v1.0.0 - 1.2.1 (Use encrypted-password)"],
        "paloalto-panos": ["CIS Palo Alto Firewall 11 v1.0.0 - 1.4.1 (Use strong hashed administrator passwords)"],
    },
    "NET005": {
        "cisco-ios": ["CIS Cisco IOS 17 v1.1.0 - 3.3.3.1 (Enable OSPF cryptographic authentication)"],
        "cisco-nxos": ["CIS Cisco NX-OS v1.1.0 - 3.2.1 (Enable OSPF authentication)"],
        "arista-eos": ["CIS Arista EOS - Routing: Enable OSPF authentication"],
        "juniper-junos": ["CIS Juniper JunOS v1.0.0 - 3.2.1 (Enable OSPF authentication)"],
        "frr": ["RFC 5709 / Routing Security: Enable OSPF cryptographic authentication"],
    },
    "NET006": {
        "cisco-ios": ["CIS Cisco IOS 17 v1.1.0 - 3.3.3.2 (Set passive-interface default for OSPF)"],
        "cisco-nxos": ["CIS Cisco NX-OS v1.1.0 - 3.2.2 (Set OSPF passive-interface on non-peer links)"],
        "arista-eos": ["CIS Arista EOS - Routing: Set OSPF passive-interface default"],
        "juniper-junos": ["CIS Juniper JunOS v1.0.0 - 3.2.2 (Set OSPF passive on host-facing interfaces)"],
        "frr": ["Routing Security: Set OSPF passive-interface default"],
    },
    "NET007": {
        "cisco-ios": ["CIS Cisco IOS 17 v1.1.0 - 3.3.4.1 (Enable BGP neighbor authentication)"],
        "cisco-nxos": ["CIS Cisco NX-OS v1.1.0 - 3.3.1 (Enable BGP neighbor authentication)"],
        "arista-eos": ["CIS Arista EOS - Routing: Enable BGP MD5/TCP-AO authentication"],
        "juniper-junos": ["CIS Juniper JunOS v1.0.0 - 3.3.1 (Enable BGP authentication-key)"],
        "frr": ["RFC 7454 - 5.1 (BGP session authentication)"],
    },
    "NET008": {
        "cisco-ios": ["CIS Cisco IOS 17 v1.1.0 - 3.3.4.2 (Configure BGP maximum-prefix)"],
        "cisco-nxos": ["CIS Cisco NX-OS v1.1.0 - 3.3.2 (Configure BGP maximum-prefix)"],
        "arista-eos": ["CIS Arista EOS - Routing: Configure BGP maximum-prefix"],
        "juniper-junos": ["CIS Juniper JunOS v1.0.0 - 3.3.2 (Configure BGP prefix-limit)"],
        "frr": ["RFC 7454 - 8.2 (BGP maximum-prefix limits)"],
    },
    "NET009": {
        "cisco-ios": ["CIS Cisco IOS 17 v1.1.0 - 3.3.4.3 (Apply inbound/outbound BGP prefix filters)"],
        "cisco-nxos": ["CIS Cisco NX-OS v1.1.0 - 3.3.3 (Apply inbound/outbound BGP filters)"],
        "arista-eos": ["CIS Arista EOS - Routing: Apply inbound/outbound BGP filters"],
        "juniper-junos": ["CIS Juniper JunOS v1.0.0 - 3.3.3 (Apply BGP import/export policies)"],
        "frr": ["RFC 7454 - 6.1 (BGP inbound/outbound prefix filtering)"],
    },
    "NET010": {
        "cisco-ios": ["RFC 5082 / CIS Cisco IOS 17 - Prefer BGP TTL Security (GTSM) over ebgp-multihop"],
        "cisco-nxos": ["RFC 5082 - Prefer BGP GTSM over ebgp-multihop"],
        "arista-eos": ["RFC 5082 - Prefer BGP GTSM over ebgp-multihop"],
        "juniper-junos": ["RFC 5082 - Prefer BGP GTSM (ttl) over multihop"],
        "frr": ["RFC 5082 - Prefer BGP ttl-security over ebgp-multihop"],
    },
    "NET011": {
        "cisco-ios": ["CIS Cisco IOS 17 v1.1.0 - 1.2.1 (Enable aaa new-model)"],
        "cisco-nxos": ["CIS Cisco NX-OS v1.1.0 - 1.2.1 (Configure AAA login authentication)"],
        "cisco-asa": ["CIS Cisco ASA v1.1.0 - 1.2.1 (Configure AAA authentication for console/SSH)"],
        "arista-eos": ["CIS Arista EOS - AAA: Configure central AAA login authentication"],
        "juniper-junos": ["CIS Juniper JunOS v1.0.0 - 1.2.2 (Configure central TACACS+/RADIUS authentication)"],
        "paloalto-panos": ["CIS Palo Alto Firewall 11 v1.0.0 - 1.4.2 (Configure central AAA authentication profile)"],
    },
    "NET012": {
        "cisco-ios": ["CIS Cisco IOS 17 v1.1.0 - 2.2.3 (Configure remote logging host)"],
        "cisco-nxos": ["CIS Cisco NX-OS v1.1.0 - 2.2.1 (Configure remote logging server)"],
        "cisco-asa": ["CIS Cisco ASA v1.1.0 - 2.1.2 (Configure remote syslog host)"],
        "arista-eos": ["CIS Arista EOS - Logging: Configure remote syslog host"],
        "juniper-junos": ["CIS Juniper JunOS v1.0.0 - 2.1.1 (Configure remote syslog host)"],
        "paloalto-panos": ["CIS Palo Alto Firewall 11 v1.0.0 - 2.1.1 (Configure remote syslog server profile)"],
        "frr": ["Logging Best Practice: Configure remote syslog destination"],
    },
    "NET013": {
        "cisco-ios": ["CIS Cisco IOS 17 v1.1.0 - 2.3.1.1 / 2.3.1.2 (Configure authenticated NTP)"],
        "cisco-nxos": ["CIS Cisco NX-OS v1.1.0 - 2.3.1 (Configure authenticated NTP)"],
        "cisco-asa": ["CIS Cisco ASA v1.1.0 - 2.2.1 (Configure authenticated NTP)"],
        "arista-eos": ["CIS Arista EOS - Time: Configure authenticated NTP"],
        "juniper-junos": ["CIS Juniper JunOS v1.0.0 - 2.2.1 (Configure authenticated NTP)"],
        "paloalto-panos": ["CIS Palo Alto Firewall 11 v1.0.0 - 1.6.1 (Configure authenticated NTP servers)"],
    },
    "NET014": {
        "cisco-ios": ["CIS Cisco IOS 17 v1.1.0 - 2.1.2 / 2.1.5 / 2.1.6 (Disable source-route, small servers, finger, PAD, BOOTP)"],
        "cisco-nxos": ["CIS Cisco NX-OS v1.1.0 - 2.1.1 (Disable unused legacy services)"],
        "arista-eos": ["CIS Arista EOS - Control Plane: Disable unused legacy services"],
    },
    "NET015": {
        "cisco-ios": ["CIS Cisco IOS 17 v1.1.0 - 2.1.3 (Disable CDP/LLDP where not required)"],
        "cisco-nxos": ["CIS Cisco NX-OS v1.1.0 - 2.1.2 (Disable CDP/LLDP where not required)"],
        "arista-eos": ["CIS Arista EOS - Control Plane: Disable LLDP on untrusted interfaces"],
        "juniper-junos": ["CIS Juniper JunOS v1.0.0 - 2.3.1 (Disable LLDP where not required)"],
    },
    "NET016": {
        "cisco-ios": ["CIS Cisco IOS 17 v1.1.0 - 1.1.5 (Restrict VTY access-class to management subnets)"],
        "cisco-nxos": ["CIS Cisco NX-OS v1.1.0 - 1.1.5 (Restrict VTY access-class to management subnets)"],
        "cisco-asa": ["CIS Cisco ASA v1.1.0 - 1.1.2 (Restrict SSH/HTTP management to management subnets)"],
        "arista-eos": ["CIS Arista EOS - Management Plane: Restrict management ACLs"],
        "juniper-junos": ["CIS Juniper JunOS v1.0.0 - 1.1.4 (Restrict loopback management filter)"],
        "paloalto-panos": ["CIS Palo Alto Firewall 11 v1.0.0 - 1.1.1 (Restrict management permitted-ip addresses)"],
    },
    "NET017": {
        "cisco-ios": ["CIS Cisco IOS 17 v1.1.0 - 2.1.1.2.2 (Set ip ssh version 2)"],
        "cisco-asa": ["CIS Cisco ASA v1.1.0 - 1.1.4 (Set ssh version 2)"],
        "juniper-junos": ["CIS Juniper JunOS v1.0.0 - 1.1.3 (Set SSH protocol-version v2)"],
    },
    "NET018": {
        "cisco-ios": ["CIS Cisco IOS 17 v1.1.0 - 1.1.5 (Apply access-class inbound to VTY lines)"],
        "cisco-nxos": ["CIS Cisco NX-OS v1.1.0 - 1.1.5 (Apply access-class inbound to VTY lines)"],
        "cisco-asa": ["CIS Cisco ASA v1.1.0 - 1.1.2 (Restrict management access to explicit subnets)"],
        "arista-eos": ["CIS Arista EOS - Management Plane: Apply inbound management ACL"],
        "juniper-junos": ["CIS Juniper JunOS v1.0.0 - 1.1.4 (Apply firewall filter to lo0)"],
        "paloalto-panos": ["CIS Palo Alto Firewall 11 v1.0.0 - 1.1.1 (Configure management permitted-ip list)"],
    },
    "NET019": {
        "cisco-ios": ["CIS Cisco IOS 17 v1.1.0 - 3.3.3 (Scope OSPF network statements to specific subnets)"],
        "arista-eos": ["CIS Arista EOS - Routing: Scope OSPF network statements"],
        "frr": ["Routing Security: Scope OSPF network statements to specific prefixes"],
    },
    "NET020": {
        "cisco-ios": ["CIS Cisco IOS 17 v1.1.0 - 3.3.3.1 (Authenticate OSPF virtual-links)"],
        "arista-eos": ["CIS Arista EOS - Routing: Authenticate OSPF virtual-links"],
        "frr": ["Routing Security: Authenticate OSPF virtual-links"],
    },
    "NET021": {
        "cisco-ios": ["CIS Cisco IOS 17 v1.1.0 - 3.1 (Maintain clean, ordered access control lists)"],
        "cisco-nxos": ["CIS Cisco NX-OS v1.1.0 - 3.1 (Eliminate shadowed ACL entries)"],
        "cisco-asa": ["CIS Cisco ASA v1.1.0 - 3.1 (Eliminate shadowed firewall rules)"],
        "arista-eos": ["CIS Arista EOS - Access Control: Eliminate shadowed ACL entries"],
        "juniper-junos": ["CIS Juniper JunOS v1.0.0 - 3.1 (Eliminate shadowed firewall filter terms)"],
        "paloalto-panos": ["CIS Palo Alto Firewall 11 v1.0.0 - 6.1 (Eliminate shadowed security policy rules)"],
    },
    "NET022": {
        "cisco-ios": ["CIS Cisco IOS 17 v1.1.0 - 3.1 (Remove redundant ACL entries)"],
        "cisco-nxos": ["CIS Cisco NX-OS v1.1.0 - 3.1 (Remove redundant ACL entries)"],
        "cisco-asa": ["CIS Cisco ASA v1.1.0 - 3.1 (Remove redundant firewall rules)"],
        "arista-eos": ["CIS Arista EOS - Access Control: Remove redundant ACL entries"],
        "juniper-junos": ["CIS Juniper JunOS v1.0.0 - 3.1 (Remove redundant firewall filter terms)"],
        "paloalto-panos": ["CIS Palo Alto Firewall 11 v1.0.0 - 6.1 (Remove redundant security policy rules)"],
    },
    "NET023": {
        "cisco-ios": ["CIS Cisco IOS 17 v1.1.0 - 3.1 (Remove unused/unbound ACLs)"],
        "cisco-nxos": ["CIS Cisco NX-OS v1.1.0 - 3.1 (Remove unused/unbound ACLs)"],
        "cisco-asa": ["CIS Cisco ASA v1.1.0 - 3.1 (Remove unused/unbound ACLs)"],
        "arista-eos": ["CIS Arista EOS - Access Control: Remove unused ACLs"],
        "juniper-junos": ["CIS Juniper JunOS v1.0.0 - 3.1 (Remove unused firewall filters)"],
    },
    "NET024": {
        "cisco-ios": ["CIS Cisco IOS 17 v1.1.0 - 3.1.1 (Restrict inbound traffic on external interfaces)"],
        "cisco-nxos": ["CIS Cisco NX-OS v1.1.0 - 3.1.1 (Restrict inbound traffic on external interfaces)"],
        "cisco-asa": ["CIS Cisco ASA v1.1.0 - 3.1.1 (Deny-by-default on outside interface)"],
        "arista-eos": ["CIS Arista EOS - Access Control: Restrict inbound traffic on external interfaces"],
        "juniper-junos": ["CIS Juniper JunOS v1.0.0 - 3.1.1 (Restrict inbound external firewall filters)"],
        "paloalto-panos": ["CIS Palo Alto Firewall 11 v1.0.0 - 6.2 (Restrict untrust-to-trust rules; avoid any/any allow)"],
    },
    "NET025": {
        "cisco-ios": ["CIS Cisco IOS 17 v1.1.0 - 2.1.1.2 (Disable weak SSH KEX algorithms)"],
        "cisco-asa": ["CIS Cisco ASA v1.1.0 - 1.1.4 (Disable weak SSH KEX algorithms)"],
        "juniper-junos": ["CIS Juniper JunOS v1.0.0 - 1.1.3 (Disable weak SSH KEX algorithms)"],
        "paloalto-panos": ["CIS Palo Alto Firewall 11 v1.0.0 - 1.2 (Disable weak SSH KEX algorithms)"],
    },
    "NET026": {
        "cisco-ios": ["NIST FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA) / CNSA 2.0 - SSH PQC Readiness"],
        "cisco-asa": ["NIST FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA) / CNSA 2.0 - SSH PQC Readiness"],
        "juniper-junos": ["NIST FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA) / CNSA 2.0 - SSH PQC Readiness"],
        "paloalto-panos": ["NIST FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA) / CNSA 2.0 - SSH PQC Readiness"],
    },
    "NET027": {
        "cisco-ios": ["CIS Cisco IOS / NIST SP 800-77 Rev. 1 - Migrate from IKEv1 & weak DH groups to IKEv2 DH >= 19"],
        "cisco-asa": ["CIS Cisco ASA / NIST SP 800-77 Rev. 1 - Migrate from IKEv1 & weak DH groups to IKEv2 DH >= 19"],
        "juniper-junos": ["CIS Juniper JunOS / NIST SP 800-77 Rev. 1 - Migrate from IKEv1 & weak DH groups"],
        "paloalto-panos": ["CIS Palo Alto Firewall / NIST SP 800-77 Rev. 1 - Migrate from IKEv1 & weak DH groups"],
    },
    "NET028": {
        "cisco-ios": ["RFC 8784 (IKEv2 PPK) / NIST FIPS 203 / CNSA 2.0 - IPsec VPN PQC Readiness"],
        "cisco-asa": ["RFC 8784 (IKEv2 PPK) / NIST FIPS 203 / CNSA 2.0 - IPsec VPN PQC Readiness"],
        "juniper-junos": ["RFC 8784 (IKEv2 PPK) / NIST FIPS 203 / CNSA 2.0 - IPsec VPN PQC Readiness"],
        "paloalto-panos": ["RFC 8784 (IKEv2 PPK) / NIST FIPS 203 / CNSA 2.0 - IPsec VPN PQC Readiness"],
    },
}

PQC_STANDARDS: dict[str, list[str]] = {
    "NET025": ["NIST FIPS 203", "CNSA 2.0", "NIST SP 800-131A"],
    "NET026": ["NIST FIPS 203", "NIST FIPS 204", "NIST FIPS 205", "CNSA 2.0"],
    "NET027": ["RFC 8784", "NIST FIPS 203", "CNSA 2.0", "NIST SP 800-77r1"],
    "NET028": ["RFC 8784", "NIST FIPS 203", "CNSA 2.0"],
}


def get_cis_controls(rule_id: str, vendor: str) -> list[str]:
    vmap = CIS_CONTROLS.get(rule_id, {})
    if vendor in vmap:
        return list(vmap[vendor])
    # Fallback to first available control description if vendor is generic/custom.
    if vmap:
        return list(next(iter(vmap.values())))
    return []


def get_pqc_standards(rule_id: str) -> list[str]:
    return list(PQC_STANDARDS.get(rule_id, []))


# Safe, vendor-specific remediation CLI snippets keyed by (rule_id, vendor).
_REMEDIATIONS: dict[tuple[str, str], str] = {
    ("NET001", "cisco-ios"): "line vty 0 4\n transport input ssh",
    ("NET001", "cisco-nxos"): "no feature telnet",
    ("NET001", "cisco-asa"): "clear configure telnet",
    ("NET001", "arista-eos"): "management telnet\n shutdown",
    ("NET001", "juniper-junos"): "delete system services telnet",
    ("NET001", "paloalto-panos"): "set deviceconfig system service disable-telnet yes",

    ("NET002", "cisco-ios"): "no ip http server\nip http secure-server",
    ("NET002", "arista-eos"): "management api http-commands\n no protocol http\n protocol https",
    ("NET002", "juniper-junos"): "delete system services web-management http",
    ("NET002", "paloalto-panos"): "set deviceconfig system service disable-http yes",

    ("NET003", "cisco-ios"): "no snmp-server community <community>\nsnmp-server group MONITOR v3 priv",
    ("NET003", "cisco-nxos"): "no snmp-server community <community>\nsnmp-server user monitor network-operator auth sha <auth-pass> priv aes-128 <priv-pass>",
    ("NET003", "cisco-asa"): "no snmp-server community <community>\nsnmp-server group MONITOR v3 priv",
    ("NET003", "juniper-junos"): "delete snmp community <community>",
    ("NET003", "paloalto-panos"): "set deviceconfig system snmp-setting access-setting version v3",

    ("NET004", "cisco-ios"): "service password-encryption\nenable secret <strong-secret>",
    ("NET004", "cisco-asa"): "enable password <strong-secret> pbkdf2",
    ("NET004", "juniper-junos"): "set system login user <user> authentication encrypted-password <hash>",

    ("NET006", "cisco-ios"): "router ospf 1\n passive-interface default",
    ("NET006", "arista-eos"): "router ospf 1\n passive-interface default",
    ("NET006", "frr"): "router ospf\n passive-interface default",

    ("NET011", "cisco-ios"): "aaa new-model\naaa authentication login default group tacacs+ local",
    ("NET011", "cisco-nxos"): "aaa authentication login default group tacacs+ local",
    ("NET011", "cisco-asa"): "aaa authentication ssh console <AAA-GROUP> LOCAL",
    ("NET011", "arista-eos"): "aaa authentication login default group tacacs+ local",
    ("NET011", "juniper-junos"): "set system authentication-order [ tacplus password ]",
    ("NET011", "paloalto-panos"): "set deviceconfig system authentication-profile <AAA-PROFILE>",

    ("NET012", "cisco-ios"): "logging host <syslog-ip>",
    ("NET012", "cisco-nxos"): "logging server <syslog-ip> 5",
    ("NET012", "cisco-asa"): "logging enable\nlogging host inside <syslog-ip>",
    ("NET012", "arista-eos"): "logging host <syslog-ip>",
    ("NET012", "juniper-junos"): "set system syslog host <syslog-ip> any info",
    ("NET012", "paloalto-panos"): "set shared log-settings syslog <profile> server <name> server <syslog-ip>",
    ("NET012", "frr"): "log syslog informational",

    ("NET013", "cisco-ios"): "ntp authenticate\nntp authentication-key 1 sha256 <key>\nntp trusted-key 1\nntp server <ntp-ip> key 1",
    ("NET013", "cisco-nxos"): "ntp authenticate\nntp authentication-key 1 md5 <key>\nntp trusted-key 1\nntp server <ntp-ip> key 1",
    ("NET013", "cisco-asa"): "ntp authenticate\nntp authentication-key 1 md5 <key>\nntp trusted-key 1\nntp server <ntp-ip> key 1",
    ("NET013", "juniper-junos"): "set system ntp authentication-key 1 type sha256 value <key>\nset system ntp server <ntp-ip> key 1",
    ("NET013", "paloalto-panos"): "set deviceconfig system ntp-servers primary-ntp-server ntp-server-address <ntp-ip>\nset deviceconfig system ntp-servers primary-ntp-server authentication-type symmetric-key",

    ("NET014", "cisco-ios"): "no ip source-route\nno service tcp-small-servers\nno service udp-small-servers\nno ip finger\nno service pad\nno ip bootp server",
    ("NET015", "cisco-ios"): "no cdp run\nno lldp run",
    ("NET015", "cisco-nxos"): "no cdp enable",
    ("NET015", "arista-eos"): "no lldp run",
    ("NET015", "juniper-junos"): "set protocols lldp interface all disable",

    ("NET017", "cisco-ios"): "ip ssh version 2",
    ("NET017", "cisco-asa"): "ssh version 2",
    ("NET017", "juniper-junos"): "set system services ssh protocol-version v2",

    ("NET018", "cisco-ios"): "line vty 0 4\n access-class MGMT-ACCESS in",
    ("NET018", "cisco-nxos"): "line vty\n access-class MGMT-ACCESS in",
    ("NET018", "cisco-asa"): "ssh <mgmt-subnet> <mgmt-mask> inside",
    ("NET018", "juniper-junos"): "set interfaces lo0 unit 0 family inet filter input MGMT-IN",
    ("NET018", "paloalto-panos"): "set deviceconfig system permitted-ip <mgmt-subnet/prefix>",

    ("NET025", "cisco-ios"): "ip ssh server algorithm kex mlkem768x25519-sha256 ecdh-sha2-nistp384 ecdh-sha2-nistp256",
    ("NET025", "cisco-asa"): "ssh key-exchange group dh-group14-sha256",
    ("NET025", "juniper-junos"): "set system services ssh key-exchange [ mlkem768x25519-sha256 ecdh-sha2-nistp384 ]",
    ("NET025", "paloalto-panos"): "set deviceconfig system ssh ciphers mgmt aes256-gcm",

    ("NET026", "cisco-ios"): "ip ssh server algorithm kex mlkem768x25519-sha256 ecdh-sha2-nistp384\ncrypto key generate rsa modulus 4096",
    ("NET026", "cisco-asa"): "ssh key-exchange group dh-group14-sha256\ncrypto key generate rsa modulus 4096",
    ("NET026", "juniper-junos"): "set system services ssh key-exchange [ mlkem768x25519-sha256 sntrup761x25519-sha512 ecdh-sha2-nistp384 ]\nset system services ssh hostkey-algorithm ssh-ed25519",
    ("NET026", "paloalto-panos"): "set deviceconfig system ssh default-hostkey key-type ecdsa 384",

    ("NET027", "cisco-ios"): "crypto ikev2 proposal PQC-PROP\n encryption aes-gcm-256\n prf sha384\n group 20",
    ("NET027", "cisco-asa"): "no crypto ikev1 enable outside\ncrypto ikev2 policy 10\n encryption aes-gcm-256\n prf sha384\n group 20",
    ("NET027", "juniper-junos"): "set security ike proposal PQC-PROP dh-group group20 encryption-algorithm aes-256-gcm\nset security ike policy IKE-POL version v2-only",
    ("NET027", "paloalto-panos"): "set network ike crypto-profiles ike-crypto-profiles PQC-IKE dh-group group20 encryption aes-256-gcm hash sha384\nset network ike gateway <gw> protocol version ikev2",

    ("NET028", "cisco-ios"): "crypto ikev2 profile PQC-PROF\n ppk id <ppk-id> key <ppk-secret>",
    ("NET028", "cisco-asa"): "crypto ikev2 policy 10\n encryption aes-gcm-256\n prf sha384\n group 20",
    ("NET028", "juniper-junos"): "set security ike gateway <gw> version v2-only\nset security ike proposal PQC-PROP encryption-algorithm aes-256-gcm",
    ("NET028", "paloalto-panos"): "set network ike gateway <gw> protocol ikev2 pq-ppk enabled yes\nset network ike crypto-profiles ipsec-crypto-profiles PQC-IPSEC esp encryption aes-256-gcm",
}


def get_remediation(rule_id: str, vendor: str) -> str | None:
    return _REMEDIATIONS.get((rule_id, vendor))


def build_remediation_diff(path: str, original_text: str, findings: list[dict[str, Any]]) -> str:
    """Generate a unified diff preview appending deduplicated vendor remediation snippets."""
    snippets: list[str] = []
    seen: set[str] = set()
    for f in findings:
        rem = f.get("remediation")
        if not rem:
            continue
        for ln in rem.splitlines():
            if ln not in seen:
                seen.add(ln)
                snippets.append(ln)
    if not snippets:
        return ""
    orig_lines = original_text.splitlines(keepends=True)
    if orig_lines and not orig_lines[-1].endswith("\n"):
        orig_lines[-1] += "\n"
    patched = list(orig_lines) + [s + "\n" for s in snippets]
    diff = difflib.unified_diff(
        orig_lines,
        patched,
        fromfile=f"a/{path}",
        tofile=f"b/{path}",
        n=2,
    )
    return "".join(diff)

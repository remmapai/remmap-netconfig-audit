"""Rule catalog and finding model for remmap-netconfig-audit."""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ["error", "warning", "info"]
_RANK = {"error": 3, "warning": 2, "info": 1}

RULES: dict[str, dict[str, str]] = {
    "NET000": {
        "severity": "error",
        "title": "Input rejected",
        "help": "The input could not be read, was not a text configuration, or no configuration files were found.",
    },
    "NET001": {
        "severity": "error",
        "title": "Telnet enabled for remote management",
        "help": "Telnet sends credentials in clear text. Allow only SSH on VTY lines (transport input ssh), "
                "disable the Telnet feature or service, and remove Telnet from JunOS/ASA/PAN-OS management services.",
    },
    "NET002": {
        "severity": "warning",
        "title": "Unencrypted HTTP management server enabled",
        "help": "Plain HTTP management exposes credentials and sessions. Disable the HTTP server "
                "(no ip http server / disable-http yes) and use HTTPS or SSH instead.",
    },
    "NET003": {
        "severity": "warning",
        "title": "SNMPv1/v2c community configured",
        "help": "SNMPv1 and SNMPv2c communities are sent in clear text. Use SNMPv3 with authentication and privacy. "
                "Default communities such as public or private are reported as errors.",
    },
    "NET004": {
        "severity": "warning",
        "title": "Plaintext or weakly obfuscated password",
        "help": "Use hashed secrets (enable secret, username secret, PBKDF2/scrypt hashes) instead of enable password, "
                "type 0 plaintext or reversible type 7 passwords, and enable service password-encryption.",
    },
    "NET005": {
        "severity": "warning",
        "title": "OSPF authentication missing",
        "help": "Without authentication, OSPF accepts adjacencies and LSAs from any device on the segment. "
                "Configure cryptographic authentication (message-digest/MD5 or stronger) per area or interface.",
    },
    "NET006": {
        "severity": "warning",
        "title": "OSPF passive-interface default missing",
        "help": "Make all OSPF interfaces passive by default and enable OSPF only on interfaces that face OSPF peers, "
                "so host-facing segments do not form adjacencies.",
    },
    "NET007": {
        "severity": "warning",
        "title": "BGP neighbor without MD5 or TCP-AO authentication",
        "help": "Protect BGP sessions with a TCP MD5 password or TCP-AO key so off-path attackers cannot reset or inject sessions.",
    },
    "NET008": {
        "severity": "warning",
        "title": "BGP neighbor without maximum-prefix limit",
        "help": "Set maximum-prefix (JunOS prefix-limit) per neighbor so a route leak or full-table leak cannot exhaust memory.",
    },
    "NET009": {
        "severity": "warning",
        "title": "BGP neighbor missing inbound or outbound route filter",
        "help": "Apply inbound and outbound prefix-list, route-map, filter-list or policy filters to every BGP neighbor "
                "to prevent accepting or leaking unexpected routes.",
    },
    "NET010": {
        "severity": "warning",
        "title": "BGP ebgp-multihop without TTL security (GTSM)",
        "help": "ebgp-multihop accepts sessions with a reduced TTL, which widens exposure to remote attacks. "
                "Prefer TTL security (neighbor ttl-security hops, JunOS ttl) where the peer supports it.",
    },
    "NET011": {
        "severity": "warning",
        "title": "AAA not enabled",
        "help": "Enable AAA (aaa new-model, or AAA authentication on NX-OS, EOS, ASA, JunOS, PAN-OS) with a central "
                "TACACS+/RADIUS server and a local fallback so logins are authenticated and accounted for.",
    },
    "NET012": {
        "severity": "warning",
        "title": "No remote syslog server configured",
        "help": "Send logs to a remote syslog collector so security events survive device reboots or compromise.",
    },
    "NET013": {
        "severity": "warning",
        "title": "NTP missing or not authenticated",
        "help": "Configure at least one NTP server and authenticate NTP so logs have trustworthy timestamps.",
    },
    "NET014": {
        "severity": "warning",
        "title": "Insecure or unused service enabled",
        "help": "Disable IP source routing (no ip source-route), finger, TCP/UDP small servers and similar legacy services.",
    },
    "NET015": {
        "severity": "info",
        "title": "CDP or LLDP enabled",
        "help": "CDP and LLDP reveal device details to neighbors. Disable them globally or on untrusted interfaces if not needed.",
    },
    "NET016": {
        "severity": "error",
        "title": "Overly permissive ACL applied to management access",
        "help": "An access list or management rule permits any source (permit ip any any / 0.0.0.0/0). "
                "Restrict management access to trusted management networks.",
    },
    "NET017": {
        "severity": "warning",
        "title": "SSH version 1 permitted",
        "help": "SSHv1 has known weaknesses. Require SSH version 2 (ip ssh version 2 / ssh version 2).",
    },
    "NET018": {
        "severity": "warning",
        "title": "Management lines without an access filter",
        "help": "Apply an inbound access-class to VTY lines, a loopback firewall filter on JunOS, or permitted-ip "
                "restrictions so management protocols are only reachable from dedicated management subnets.",
    },
    "NET019": {
        "severity": "warning",
        "title": "OSPF overly broad wildcard network statement",
        "help": "Avoid 'network 0.0.0.0 255.255.255.255' or 'network 0.0.0.0/0' inside OSPF, which activates OSPF "
                "on every interface including management and untrusted segments. Match specific prefixes or enable OSPF per interface.",
    },
    "NET020": {
        "severity": "warning",
        "title": "OSPF virtual-link without authentication",
        "help": "OSPF virtual-links traverse transit areas as unicast packets and can be spoofed if unauthenticated. "
                "Configure cryptographic authentication (message-digest/MD5 or key-chain) on every virtual-link.",
    },
    "NET021": {
        "severity": "warning",
        "title": "Shadowed ACL or firewall rule (unreachable entry)",
        "help": "An earlier ACE or firewall rule completely subsumes this entry with a different action, making this rule "
                "unreachable. Reorder more specific rules ahead of broader matches or remove dead rules.",
    },
    "NET022": {
        "severity": "info",
        "title": "Redundant ACL or firewall rule",
        "help": "An earlier ACE or firewall rule completely subsumes this entry with the same action. "
                "Remove redundant entries to keep policies auditable and minimize TCAM usage.",
    },
    "NET023": {
        "severity": "info",
        "title": "Unused or unbound ACL",
        "help": "An access list or firewall filter is defined but never applied to an interface, VTY, zone, "
                "management service, NAT, route-map, or crypto map. Remove stale ACLs or bind them where intended.",
    },
    "NET024": {
        "severity": "error",
        "title": "Overly permissive rule on outside or untrusted interface",
        "help": "An inbound ACL on an outside/untrusted interface or a firewall rule from an untrusted zone permits "
                "all traffic (permit ip any any / allow any). Restrict inbound rules to explicit destinations and ports.",
    },
    "NET025": {
        "severity": "warning",
        "title": "Legacy or weak SSH key exchange (KEX) algorithm configured",
        "help": "SHA-1 and small-group Diffie-Hellman KEX algorithms (diffie-hellman-group1-sha1, group14-sha1, "
                "group-exchange-sha1) are cryptographically weak. Migrate to ECDH or hybrid PQC KEX "
                "(mlkem768x25519-sha256, sntrup761x25519-sha512) per NIST FIPS 203 and CNSA 2.0.",
    },
    "NET026": {
        "severity": "info",
        "title": "SSH configuration not Post-Quantum Cryptography (PQC) ready",
        "help": "Modern SSH configurations should adopt hybrid PQC key exchange (mlkem768x25519-sha256 or "
                "sntrup761x25519-sha512) and avoid quantum-vulnerable RSA <= 2048-bit or legacy ssh-rsa host keys "
                "(NIST FIPS 203/204 & CNSA 2.0).",
    },
    "NET027": {
        "severity": "warning",
        "title": "IKEv1 or weak Diffie-Hellman group in IPsec/VPN configuration",
        "help": "IKEv1 cannot support Post-Quantum Preshared Keys (RFC 8784) or modern hybrid KEX, and DH groups "
                "below group 19/20 (e.g., group 1, 2, 5, 14) are weak against classical and quantum attacks. "
                "Migrate to IKEv2 with DH group 19/20/21 or ML-KEM hybrid KEX.",
    },
    "NET028": {
        "severity": "info",
        "title": "IKEv2/IPsec VPN missing PQC PPK (RFC 8784) or CNSA 2.0 cipher suite",
        "help": "To protect VPN traffic against harvest-now-decrypt-later attacks, enable IKEv2 Post-Quantum Preshared "
                "Keys (PPK, RFC 8784) and CNSA 2.0 algorithms (AES-256-GCM with SHA-384 or SHA-512).",
    },
}


def finding_fingerprint(rule_id: str, path: str, vendor: str, message: str) -> str:
    """Stable, line-number-independent fingerprint for baselines and ignores."""
    norm_path = os.path.normpath(path).replace("\\", "/") if path else ""
    raw = f"{rule_id}|{norm_path}|{vendor}|{message}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


@dataclass
class Finding:
    rule_id: str
    path: str
    message: str
    severity: str = ""
    line: int | None = None
    vendor: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.severity:
            self.severity = RULES.get(self.rule_id, {}).get("severity", "warning")

    @property
    def fingerprint(self) -> str:
        return finding_fingerprint(self.rule_id, self.path, self.vendor, self.message)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "path": self.path,
            "message": self.message,
            "fingerprint": self.fingerprint,
        }
        if self.line is not None:
            d["line"] = self.line
        if self.vendor:
            d["vendor"] = self.vendor
        d.update(self.extra)
        return d


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            f.path,
            f.line if f.line is not None else 0,
            f.rule_id,
            -_RANK.get(f.severity, 0),
            f.message,
        ),
    )


def meets_threshold(findings: list[Finding], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    if fail_on == "warning":
        return any(f.severity in ("error", "warning") for f in findings)
    return any(f.severity == "error" for f in findings)


def rules_list() -> list[dict[str, str]]:
    return [{"id": k, **v} for k, v in RULES.items()]

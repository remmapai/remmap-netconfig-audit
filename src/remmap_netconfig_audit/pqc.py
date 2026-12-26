"""Post-Quantum Cryptography (PQC) readiness checks for SSH and IKEv2/IPsec VPNs.

Mapped to NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA),
RFC 8784 (IKEv2 PPK), and CNSA 2.0.
"""

from __future__ import annotations

import re
from typing import Any

from .parser import Line

_WEAK_SSH_KEX = (
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
    "dh-group1-sha1",
    "dh-group14-sha1",
    "dh-group-exchange-sha1",
)

_HYBRID_PQC_KEX = (
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "mlkem1024nistp384-sha384",
)

_WEAK_DH_GROUPS = {"1", "2", "5", "14", "group1", "group2", "group5", "group14"}


def check_cisco_pqc(c: Any, is_asa: bool = False) -> None:
    """SSH and IKEv2/IPsec PQC checks for Cisco IOS/XE, NX-OS, ASA, and Arista EOS."""
    kex_lines = c.find(r"^(?:ip ssh server algorithm kex|ssh key-exchange group)\s+(.+)$")
    for ln in kex_lines:
        low = ln.text.lower()
        weak = [alg for alg in _WEAK_SSH_KEX if alg in low]
        if weak:
            c.add(
                "NET025",
                f"Legacy/weak SSH KEX algorithm configured ({', '.join(weak)}); migrate away from SHA-1/small-group DH.",
                ln.no,
            )
        if not any(pqc in low for pqc in _HYBRID_PQC_KEX):
            c.add(
                "NET026",
                "SSH KEX configuration lacks hybrid Post-Quantum KEX (mlkem768x25519-sha256 or sntrup761x25519-sha512; NIST FIPS 203 / CNSA 2.0).",
                ln.no,
            )

    for ln in c.lines:
        m = re.search(r"^(?:crypto key generate rsa.*modulus|ip ssh rsa keypair-name.*modulus|ssh key-size)\s+(\d+)", ln.text, re.I)
        if m and int(m.group(1)) <= 2048:
            c.add(
                "NET026",
                f"SSH RSA host key modulus is {m.group(1)} bits (quantum-vulnerable <= 2048-bit RSA; plan migration to >= 3072/4096-bit or FIPS 204/Ed25519).",
                ln.no,
            )
        if re.match(r"^ip ssh server algorithm hostkey\b", ln.text, re.I) and re.search(r"\bssh-rsa\b", ln.text, re.I):
            c.add(
                "NET026",
                "Legacy 'ssh-rsa' (SHA-1) host-key algorithm is enabled in SSH server configuration.",
                ln.no,
            )

    for ln in c.find(r"^crypto (?:isakmp policy|ikev1 policy|ikev1 enable)\b"):
        c.add(
            "NET027",
            f"IKEv1 VPN configuration detected ({ln.text}); IKEv1 cannot support RFC 8784 PPK or hybrid PQC key exchange.",
            ln.no,
        )

    ike_blocks = c.blocks_matching(r"^crypto (?:isakmp policy|ikev1 policy|ikev2 proposal|ikev2 policy)\b")
    for b in ike_blocks:
        for ch in b.children:
            mg = re.match(r"^group\s+(.+)$", ch.text, re.I)
            if mg:
                groups = mg.group(1).split()
                weak_g = [g for g in groups if g.lower() in _WEAK_DH_GROUPS]
                if weak_g:
                    c.add(
                        "NET027",
                        f"Weak Diffie-Hellman group(s) ({', '.join(weak_g)}) in '{b.head.text}'; use DH group 19, 20, or 21+.",
                        ch.no,
                    )

    ikev2_blocks = c.blocks_matching(r"^crypto ikev2 (?:proposal|policy|profile)\b")
    if ikev2_blocks:
        has_ppk = c.has(r"(?i)\bppk\b|post-quantum")
        if not has_ppk:
            c.add(
                "NET028",
                "IKEv2 VPN configuration does not enable Post-Quantum Preshared Keys (PPK / RFC 8784).",
                ikev2_blocks[0].head.no,
            )
        prop_blocks = c.blocks_matching(r"^crypto ikev2 (?:proposal|policy)\b")
        for b in prop_blocks:
            body = " ".join(ch.text.lower() for ch in b.children)
            has_aes256_gcm = bool(re.search(r"aes-gcm-256|aes256-gcm", body))
            has_strong_hash = bool(re.search(r"sha384|sha512|sha-384|sha-512", body))
            if not (has_aes256_gcm and has_strong_hash):
                c.add(
                    "NET028",
                    f"'{b.head.text}' is not configured with CNSA 2.0 algorithms (AES-256-GCM + SHA-384/SHA-512).",
                    b.head.no,
                )


def check_junos_pqc(c: Any, stmts: list[Line]) -> None:
    """SSH and IKEv2/IPsec PQC checks for Juniper JunOS."""
    kex_lines = [ln for ln in stmts if ln.text.startswith("system services ssh key-exchange ")]
    if kex_lines:
        combined = " ".join(ln.text.lower() for ln in kex_lines)
        weak = [alg for alg in _WEAK_SSH_KEX if alg in combined]
        if weak:
            c.add(
                "NET025",
                f"Legacy/weak SSH KEX algorithm configured ({', '.join(weak)}); migrate away from SHA-1/small-group DH.",
                kex_lines[0].no,
            )
        if not any(pqc in combined for pqc in _HYBRID_PQC_KEX):
            c.add(
                "NET026",
                "JunOS SSH key-exchange configuration lacks hybrid Post-Quantum KEX (mlkem768x25519-sha256 or sntrup761x25519-sha512; NIST FIPS 203 / CNSA 2.0).",
                kex_lines[0].no,
            )

    for ln in stmts:
        if re.search(r"^system services ssh hostkey-algorithm\b.*\bssh-rsa\b", ln.text):
            c.add(
                "NET026",
                "JunOS SSH enables legacy 'ssh-rsa' host-key algorithm; prefer Ed25519 or PQC-ready host keys.",
                ln.no,
            )

    ike_stmts = [ln for ln in stmts if ln.text.startswith("security ike ")]
    if not ike_stmts:
        return
    for ln in ike_stmts:
        if re.search(r"\bversion v1-only\b|\bmode (main|aggressive)\b", ln.text):
            c.add(
                "NET027",
                f"JunOS IKEv1 configuration detected ({ln.text}); migrate to IKEv2 (version v2-only) for RFC 8784 PPK support.",
                ln.no,
            )
        mdh = re.search(r"\bdh-group\s+(\S+)", ln.text)
        if mdh and mdh.group(1).lower() in _WEAK_DH_GROUPS:
            c.add(
                "NET027",
                f"Weak Diffie-Hellman group '{mdh.group(1)}' in JunOS IKE proposal; use group19, group20, or group21.",
                ln.no,
            )
    combined_ike = " ".join(ln.text.lower() for ln in ike_stmts)
    if "ppk" not in combined_ike and "post-quantum" not in combined_ike:
        c.add(
            "NET028",
            "JunOS IKEv2/IPsec configuration does not configure Post-Quantum Preshared Keys (PPK / RFC 8784).",
            ike_stmts[0].no,
        )
    if not ("aes-256-gcm" in combined_ike and ("sha-384" in combined_ike or "sha-512" in combined_ike or "sha384" in combined_ike or "sha512" in combined_ike)):
        c.add(
            "NET028",
            "JunOS IKE proposal lacks CNSA 2.0 cipher suite (aes-256-gcm with sha-384/sha-512).",
            ike_stmts[0].no,
        )


def check_panos_pqc(c: Any, stmts: list[Line]) -> None:
    """SSH and IKEv2/IPsec PQC checks for Palo Alto PAN-OS set-format configs."""
    ssh_kex = [ln for ln in stmts if re.match(r"^deviceconfig system ssh.*(kex|key-exchange)", ln.text, re.I)]
    if ssh_kex:
        combined = " ".join(ln.text.lower() for ln in ssh_kex)
        weak = [alg for alg in _WEAK_SSH_KEX if alg in combined]
        if weak:
            c.add(
                "NET025",
                f"PAN-OS SSH configuration permits legacy/weak KEX ({', '.join(weak)}).",
                ssh_kex[0].no,
            )
        if not any(pqc in combined for pqc in _HYBRID_PQC_KEX):
            c.add(
                "NET026",
                "PAN-OS SSH KEX configuration lacks hybrid Post-Quantum KEX (mlkem768x25519-sha256 or sntrup761x25519-sha512; NIST FIPS 203 / CNSA 2.0).",
                ssh_kex[0].no,
            )
    for ln in stmts:
        m = re.search(r"^deviceconfig system ssh default-hostkey key-type rsa\s+(\d+)", ln.text, re.I)
        if m and int(m.group(1)) <= 2048:
            c.add(
                "NET026",
                f"PAN-OS SSH default host key uses {m.group(1)}-bit RSA (quantum-vulnerable <= 2048 bits).",
                ln.no,
            )

    ike_stmts = [ln for ln in stmts if ln.text.startswith("network ike ")]
    if not ike_stmts:
        return
    for ln in ike_stmts:
        if re.search(r"protocol version ikev1\b", ln.text, re.I):
            c.add(
                "NET027",
                "PAN-OS IKE gateway uses IKEv1; migrate to IKEv2 to support RFC 8784 Post-Quantum Preshared Keys (pq-ppk).",
                ln.no,
            )
        mdh = re.search(r"\bdh-group\s+(.+)$", ln.text, re.I)
        if mdh:
            toks = [t.strip("[]") for t in mdh.group(1).split()]
            weak_g = [g for g in toks if g.lower() in _WEAK_DH_GROUPS]
            if weak_g:
                c.add(
                    "NET027",
                    f"PAN-OS IKE crypto profile uses weak Diffie-Hellman group(s) ({', '.join(weak_g)}); use group19 or group20+.",
                    ln.no,
                )
    combined_ike = " ".join(ln.text.lower() for ln in ike_stmts)
    if "pq-ppk enabled yes" not in combined_ike and "ppk" not in combined_ike:
        c.add(
            "NET028",
            "PAN-OS IKEv2 gateway does not enable Post-Quantum Preshared Keys (pq-ppk / RFC 8784).",
            ike_stmts[0].no,
        )
    if not ("aes-256-gcm" in combined_ike and ("sha384" in combined_ike or "sha512" in combined_ike)):
        c.add(
            "NET028",
            "PAN-OS IKE/IPsec crypto profile lacks CNSA 2.0 cipher suite (aes-256-gcm + sha384/sha512).",
            ike_stmts[0].no,
        )

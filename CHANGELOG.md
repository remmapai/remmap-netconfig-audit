# Changelog

## 0.2.0

### Added
- **Full ACL & Firewall Rulebase Analyzer** (`NET021`–`NET024`) using Python `ipaddress` CIDR/wildcard math:
  - `NET021`: Shadowed ACL/firewall entries (earlier rule subsumes later rule with different action)
  - `NET022`: Redundant ACL/firewall entries (earlier rule subsumes later rule with same action)
  - `NET023`: Unused or unbound ACLs / firewall filters
  - `NET024`: Overly permissive inbound ACL on outside/untrusted interfaces or zones (`permit ip any any`)
- **Cisco ASA (`cisco-asa`) and Palo Alto PAN-OS (`paloalto-panos`, `set` format)** parsers, auto-detection, and safe/vulnerable example configurations.
- **CIS Benchmark control mapping** on findings (JSON `cis_controls` and SARIF `properties.cisControls`).
- **Vendor-specific remediation diffs (`--fix`)** and **SARIF 2.1.0 `fixes`** with safe vendor CLI snippets.
- **Post-Quantum Cryptography (PQC) readiness checks** (`NET025`–`NET028`) mapped to NIST FIPS 203/204/205, RFC 8784 (IKEv2 PPK), and CNSA 2.0:
  - `NET025`: Legacy/weak SSH KEX algorithms (`diffie-hellman-group1-sha1`, `group14-sha1`, `group-exchange-sha1`)
  - `NET026`: SSH PQC readiness (missing hybrid `mlkem768x25519-sha256`/`sntrup761x25519-sha512` KEX, RSA <= 2048 host keys, or `ssh-rsa`)
  - `NET027`: IKEv1 or weak Diffie-Hellman groups (< group 19/20) in IPsec/VPN configs
  - `NET028`: IKEv2/IPsec VPN missing RFC 8784 PPK or CNSA 2.0 cipher suite (AES-256-GCM + SHA-384/512)
- **Baselines, ignore files, and PR diff mode**: `--baseline`, `--write-baseline`, `--ignore-file`, and `--changed-since <git-ref>`.

## 0.1.1

- Added `NET019` (OSPF overly broad wildcard network statement) and `NET020` (unauthenticated OSPF virtual-link).

## 0.1.0

- Initial release with Cisco IOS/IOS XE, Cisco NX-OS, Arista EOS, Juniper JunOS, and FRRouting auditing, SARIF 2.1.0 output, GitHub Action, and stdio MCP server.

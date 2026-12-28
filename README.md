> **Consolidated into flagship RemMap (`v0.11.0+`)**
>
> All rules (`NET001-NET030`) and detection logic from `remmap-netconfig-audit` now live in the unified flagship CLI: **[remmapai/remmap](https://github.com/remmapai/remmap)** (`network` module).
>
> Install & run:
> ```bash
> pip install remmap
> remmap network <path>
> ```
> This standalone repository is archived for historical reference.

# remmap-netconfig-audit

[![CI](https://github.com/remmapai/remmap-netconfig-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/remmapai/remmap-netconfig-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![RemMap](https://img.shields.io/badge/RemMap-remmap.com%2Ftools-0b7285.svg)](https://remmap.com/tools)

**Offline security audit of router, switch, and firewall configurations, as a zero-dependency CLI, GitHub Action, and stdio MCP server.**

`remmap-netconfig-audit` reads saved configuration files from Cisco IOS / IOS XE, Cisco NX-OS, Cisco ASA, Arista EOS, Juniper JunOS (set and hierarchical formats), Palo Alto PAN-OS (`set` format), and FRRouting. It reports management-plane, ACL/firewall policy, routing-security, CIS Benchmark, and Post-Quantum Cryptography (PQC) readiness findings with rule IDs, severities, line numbers, and vendor remediation diffs. It never connects to a device and makes no network calls, so configurations that contain secrets can be checked locally.

- **`audit <path>...`**: audits configuration files (`.cfg`, `.conf`, `.txt`, ...), directories, or `-` for stdin. Vendor syntax is detected automatically or set with `--vendor`.
- **Full ACL & rulebase analyzer**: CIDR/wildcard math using Python `ipaddress` detects shadowed rules, redundant rules, unused/unbound ACLs, and overly permissive outside/untrusted inbound rules.
- **CIS Benchmark & PQC readiness**: maps findings to CIS Benchmark controls and NIST FIPS 203/204/205, RFC 8784 (IKEv2 PPK), and CNSA 2.0 standards.
- **Remediation diffs & SARIF 2.1.0 fixes**: `--fix` generates safe vendor-specific CLI remediation diffs, and SARIF output includes `fixes` and `properties.cisControls`.
- **Baselines, ignores & PR diff mode**: `--baseline`, `--write-baseline`, `--ignore-file`, and `--changed-since <git-ref>`.
- **`list-rules`**: prints the rule catalog.
- **`mcp-server`**: stdio JSON-RPC 2.0 MCP server exposing `audit_config`, `audit_file`, and `list_rules` for AI agents.

The tool uses only the Python standard library and sends no telemetry.

**More from RemMap:** [RemMap tools](https://remmap.com/tools) · [Agent skills](https://remmap.com/skills)

## Install

```bash
pip install remmap-netconfig-audit
```

Or from source:

```bash
pip install git+https://github.com/remmapai/remmap-netconfig-audit@v0.2.0
```

Requires Python 3.10 or newer.

## Quickstart

```bash
# Audit one configuration (vendor auto-detected)
remmap-netconfig-audit audit examples/cisco-ios-vulnerable.cfg

# Include vendor-specific remediation CLI diffs
remmap-netconfig-audit audit examples/cisco-asa-vulnerable.cfg --fix

# Audit a directory of backups and fail CI on errors
remmap-netconfig-audit audit backups/ --fail-on error

# Audit only configs changed since main in a PR
remmap-netconfig-audit audit configs/ --changed-since origin/main --fail-on warning

# Write and apply a baseline for incremental adoption
remmap-netconfig-audit audit configs/ --write-baseline .netconfig-baseline.json
remmap-netconfig-audit audit configs/ --baseline .netconfig-baseline.json --fail-on warning

# Apply an ignore file (global rules, path globs, or fp:<fingerprint>)
remmap-netconfig-audit audit configs/ --ignore-file .remmap-netconfig-ignore

# Force the syntax and write SARIF 2.1.0 (with CIS controls and SARIF fixes)
remmap-netconfig-audit audit edge.conf --vendor paloalto-panos --format sarif --output netconfig.sarif

# Read from stdin
show-running-config-export | remmap-netconfig-audit audit - --format json

# Rule catalog
remmap-netconfig-audit list-rules
```

## Supported configurations

| `--vendor` | Syntax | Notes |
|---|---|---|
| `cisco-ios` | Cisco IOS and IOS XE | `line vty`, OSPF/BGP, standard/extended ACLs, SSH & IKEv2 PQC checks |
| `cisco-nxos` | Cisco NX-OS | `feature` lines, nested `neighbor` blocks, per-interface OSPF passive mode, ACLs |
| `cisco-asa` | Cisco ASA | `nameif`/`security-level`, `object network`, ASA subnet-mask ACLs, SSH & IKEv1/IKEv2 PQC |
| `arista-eos` | Arista EOS | `management api http-commands`, `management telnet`, OSPF/BGP, ACLs |
| `juniper-junos` | Juniper JunOS | `set` and hierarchical brace formats; BGP groups, firewall filters, SSH & IKE PQC |
| `paloalto-panos` | Palo Alto PAN-OS | `set` format; management hardening, security rulebase analyzer, SSH & IKEv2 `pq-ppk` PQC |
| `frr` | FRRouting | `frr version` / `frr defaults`; OSPF, BGP, and `log syslog` checks |
| `auto` | Detected per file | Default |

## Rules

| Rule | Severity | Meaning |
|---|---|---|
| NET000 | error | Input could not be read, was not text, or no configuration files were found |
| NET001 | error | Telnet enabled for remote management |
| NET002 | warning | Unencrypted HTTP management server enabled |
| NET003 | warning / error | SNMPv1/v2c community configured; default communities `public`/`private` are errors |
| NET004 | warning / error | Plaintext or weakly obfuscated password (`enable password`, type 0/7, unhashed admin password) |
| NET005 | warning | OSPF configured without authentication |
| NET006 | warning | OSPF `passive-interface default` missing (NX-OS and JunOS: no passive interface) |
| NET007 | warning | BGP neighbor without MD5 password or TCP-AO authentication |
| NET008 | warning | BGP neighbor without `maximum-prefix` (JunOS `prefix-limit`) |
| NET009 | warning | BGP neighbor missing inbound or outbound prefix-list, route-map, filter-list, or policy filter |
| NET010 | warning | BGP `ebgp-multihop` without TTL security (GTSM) |
| NET011 | warning | AAA not enabled |
| NET012 | warning | No remote syslog server configured |
| NET013 | warning | No NTP server, or NTP without authentication |
| NET014 | warning | Insecure or unused services (`ip source-route`, finger, TCP/UDP small servers, PAD, BOOTP) |
| NET015 | info | CDP or LLDP enabled |
| NET016 | error | Overly permissive ACL or permitted-ip applied to management access |
| NET017 | warning | SSH version 1 permitted |
| NET018 | warning | Management lines without an access filter (`access-class`, `lo0` filter, `permitted-ip`) |
| NET019 | warning | OSPF overly broad wildcard network statement (`0.0.0.0 255.255.255.255` or `0.0.0.0/0`) |
| NET020 | warning | OSPF virtual-link without cryptographic authentication |
| NET021 | warning | Shadowed ACL or firewall rule (earlier rule subsumes later rule with different action) |
| NET022 | info | Redundant ACL or firewall rule (earlier rule subsumes later rule with same action) |
| NET023 | info | Unused or unbound ACL / firewall filter |
| NET024 | error | Overly permissive inbound ACL on outside/untrusted interface or zone (`permit ip any any`) |
| NET025 | warning | Legacy or weak SSH KEX algorithm (`diffie-hellman-group1-sha1`, `group14-sha1`, `group-exchange-sha1`) |
| NET026 | info | SSH config not PQC-ready (missing hybrid `mlkem768x25519-sha256`/`sntrup761x25519-sha512` KEX or RSA <= 2048 / `ssh-rsa` host key; NIST FIPS 203/204 & CNSA 2.0) |
| NET027 | warning | IKEv1 or weak Diffie-Hellman group (< group 19/20) in IPsec/VPN configuration |
| NET028 | info | IKEv2/IPsec VPN missing Post-Quantum Preshared Keys (PPK / RFC 8784) or CNSA 2.0 cipher suite (AES-256-GCM + SHA-384/512) |

BGP neighbor settings inherited from a peer group or peer template are taken into account. Password values are redacted in messages. Device-level checks that do not apply to FRRouting are only run for device operating systems.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Completed; no finding reached the `--fail-on` threshold |
| 1 | Usage or input error (unreadable file, no configuration files, unknown vendor, invalid baseline/git ref) |
| 2 | At least one finding at or above `--fail-on` (`error`, `warning`; `none` never returns 2) |

## GitHub Action

```yaml
- uses: remmapai/remmap-netconfig-audit@v0.2.0
  with:
    path: configs/
    vendor: auto
    fail-on: error
    sarif-file: netconfig.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: netconfig.sarif
```

Outputs: `exit-code`, `findings`, `errors`, `warnings`, `infos`, and `sarif-file`.

## MCP server

```json
{
  "mcpServers": {
    "remmap-netconfig-audit": {
      "command": "remmap-netconfig-audit",
      "args": ["mcp-server"]
    }
  }
}
```

| Tool | Input | Result |
|---|---|---|
| `audit_config` | `config` (configuration text), optional `vendor`, `name`, `format`, `fix` | Offline audit of configuration text. |
| `audit_file` | `paths` (files or directories), optional `vendor`, `format`, `fix` | Offline audit of local files. |
| `list_rules` | none | Rule catalog with severities and guidance. |

All tools are annotated `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true` and never access the network.

See [SKILL.md](SKILL.md) for agent usage guidance.

## Examples

The [`examples/`](examples/) directory contains a hardened and a vulnerable sample for Cisco IOS, Cisco NX-OS, Cisco ASA, Arista EOS, Juniper JunOS, Palo Alto PAN-OS, and FRRouting. The hardened samples produce no findings. Addresses and AS numbers are from the documentation ranges (RFC 5737, RFC 5398), and secrets are placeholders.

## Limitations

- Static analysis of configuration text. Runtime state (for example active sessions or negotiated authentication) is not visible.
- Checks are intentionally high-signal; platform defaults differ by release, so review findings against your device version and policy.
- Only audit configurations you are authorized to inspect. Reports can reveal network structure, so handle them as sensitive.

## Development

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

## License

MIT © 2026 RemMap.

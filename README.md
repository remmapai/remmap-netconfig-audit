# remmap-netconfig-audit

[![CI](https://github.com/remmapai/remmap-netconfig-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/remmapai/remmap-netconfig-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![RemMap](https://img.shields.io/badge/RemMap-remmap.com%2Ftools-0b7285.svg)](https://remmap.com/tools)

**Offline security audit of router and switch configurations, as a zero-dependency CLI, GitHub Action and stdio MCP server.**

`remmap-netconfig-audit` reads saved configuration files from Cisco IOS / IOS XE, Cisco NX-OS, Arista EOS, Juniper JunOS (set and hierarchical formats) and FRRouting, and reports management-plane, routing-security and hardening problems with rule ids, severities and line numbers. It never connects to a device and makes no network calls, so configurations that contain secrets can be checked locally.

- **`audit <path>...`**: audits configuration files (`.cfg`, `.conf`, `.txt`, ...), directories, or `-` for stdin. The vendor is detected automatically or set with `--vendor`.
- **`list-rules`**: prints the rule catalog.
- **`mcp-server`**: stdio JSON-RPC 2.0 MCP server exposing `audit_config`, `audit_file` and `list_rules` for AI agents.
- Output as text, JSON or SARIF 2.1.0 for GitHub code scanning.

The tool uses only the Python standard library and sends no telemetry.

**More from RemMap:** [RemMap tools](https://remmap.com/tools) · [Agent skills](https://remmap.com/skills)

## Install

```bash
pip install remmap-netconfig-audit
```

Or from source:

```bash
pip install git+https://github.com/remmapai/remmap-netconfig-audit@v0.1.0
```

Requires Python 3.10 or newer.

## Quickstart

```bash
# Audit one configuration (vendor auto-detected)
remmap-netconfig-audit audit examples/cisco-ios-vulnerable.cfg

# Audit a directory of backups and fail CI on errors
remmap-netconfig-audit audit backups/ --fail-on error

# Force the syntax and write SARIF
remmap-netconfig-audit audit edge.conf --vendor juniper-junos --format sarif --output netconfig.sarif

# Read from stdin
show-running-config-export | remmap-netconfig-audit audit - --format json

# Rule catalog
remmap-netconfig-audit list-rules
```

Example output:

```text
$ remmap-netconfig-audit audit examples/cisco-ios-vulnerable.cfg
remmap-netconfig-audit 0.1.0: files=1, findings=22, error=5, warning=16, info=1
  examples/cisco-ios-vulnerable.cfg: vendor=cisco-ios, findings=22
examples/cisco-ios-vulnerable.cfg:6: ERROR   NET004 'enable password' is configured; use 'enable secret' instead.
examples/cisco-ios-vulnerable.cfg:27: ERROR   NET003 Default SNMP community string 'public' is configured.
examples/cisco-ios-vulnerable.cfg:36: ERROR   NET001 Telnet is allowed on 'line vty 0 4' (transport input telnet ssh).
...
```

## Supported configurations

| `--vendor` | Syntax | Notes |
|---|---|---|
| `cisco-ios` | Cisco IOS and IOS XE | `line vty`, `router ospf`, `router bgp` with flat neighbor lines and peer groups |
| `cisco-nxos` | Cisco NX-OS | `feature` lines, nested `neighbor` blocks, per-interface OSPF passive mode |
| `arista-eos` | Arista EOS | `management api http-commands`, `management telnet`, EOS-style OSPF and BGP |
| `juniper-junos` | Juniper JunOS | `set` format and hierarchical brace format; BGP groups, loopback firewall filters |
| `frr` | FRRouting | `frr version` / `frr defaults`; OSPF, BGP and `log syslog` checks |
| `auto` | Detected per file | Default |

## Rules

| Rule | Severity | Meaning |
|---|---|---|
| NET000 | error | Input could not be read, was not text, or no configuration files were found |
| NET001 | error | Telnet enabled for remote management (VTY `transport input telnet`/`all`, `feature telnet`, `management telnet`, JunOS `system services telnet`) |
| NET002 | warning | Unencrypted HTTP management server enabled (`ip http server`, EOS eAPI `protocol http`, JunOS `web-management http`) |
| NET003 | warning / error | SNMPv1/v2c community configured; default communities `public`/`private` are errors |
| NET004 | warning / error | `enable password`, plaintext type 0 or reversible type 7 passwords, missing `service password-encryption`, JunOS plain-text passwords |
| NET005 | warning | OSPF configured without authentication |
| NET006 | warning | OSPF `passive-interface default` missing (NX-OS and JunOS: no passive interface) |
| NET007 | warning | BGP neighbor without MD5 password or TCP-AO authentication |
| NET008 | warning | BGP neighbor without `maximum-prefix` (JunOS `prefix-limit`) |
| NET009 | warning | BGP neighbor missing inbound or outbound prefix-list, route-map, filter-list or policy filter |
| NET010 | warning | BGP `ebgp-multihop` without TTL security (GTSM) |
| NET011 | warning | AAA not enabled |
| NET012 | warning | No remote syslog server configured |
| NET013 | warning | No NTP server, or NTP without authentication |
| NET014 | warning | Insecure or unused services (`ip source-route`, finger, TCP/UDP small servers, PAD, BOOTP) |
| NET015 | info | CDP or LLDP enabled |
| NET016 | error | Access list applied to VTY or management access permits any source |
| NET017 | warning | SSH version 1 permitted |
| NET018 | warning | VTY lines without an `access-class` (JunOS: no loopback firewall filter) |

BGP neighbor settings inherited from a peer group or peer template are taken into account. Password values are redacted in messages. Device-level checks that do not apply to FRRouting (Telnet, HTTP, SNMP, AAA, NTP) are only run for device operating systems.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Completed; no finding reached the `--fail-on` threshold |
| 1 | Usage or input error (unreadable file, no configuration files, unknown vendor) |
| 2 | At least one finding at or above `--fail-on` (`error`, `warning`; `none` never returns 2) |

## GitHub Action

```yaml
- uses: remmapai/remmap-netconfig-audit@v0.1.0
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

Outputs: `exit-code`, `findings`, `errors`, `warnings`, `infos` and `sarif-file`.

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
| `audit_config` | `config` (configuration text), optional `vendor`, `name`, `format` | Offline audit of configuration text. |
| `audit_file` | `paths` (files or directories), optional `vendor`, `format` | Offline audit of local files. |
| `list_rules` | none | Rule catalog with severities and guidance. |

All tools are annotated `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true` and never access the network.

See [SKILL.md](SKILL.md) for agent usage guidance.

## Examples

The [`examples/`](examples/) directory contains a hardened and a vulnerable sample for Cisco IOS, Cisco NX-OS, Arista EOS, Juniper JunOS and FRRouting. The hardened samples produce no findings. Addresses and AS numbers are from the documentation ranges (RFC 5737, RFC 5398), and secrets are placeholders.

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

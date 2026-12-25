---
name: remmap-netconfig-audit
description: Offline security audit of router and switch configurations (Cisco IOS/IOS XE, Cisco NX-OS, Arista EOS, Juniper JunOS, FRRouting) covering Telnet, HTTP, SNMP, passwords, OSPF and BGP security and hardening, with text, JSON or SARIF output.
license: MIT
---

# remmap-netconfig-audit

Use this skill to review saved router, switch or FRRouting configurations for security weaknesses before or after a change, or to triage a suspected network compromise from configuration backups.

## Install

```bash
pip install remmap-netconfig-audit
```

## When to use

- Reviewing device configuration backups for clear-text management (Telnet, HTTP), default SNMP communities or weak passwords.
- Checking OSPF authentication and passive interfaces, and BGP session authentication, prefix limits and route filters.
- Adding a configuration-security gate to CI with SARIF output.
- Giving an agent a read-only way to assess network configurations without connecting to devices.

## Commands

```bash
remmap-netconfig-audit audit configs/ --fail-on error
remmap-netconfig-audit audit edge.conf --vendor juniper-junos --format json
remmap-netconfig-audit audit backup.cfg --format sarif --output netconfig.sarif
remmap-netconfig-audit list-rules
```

## MCP

Run `remmap-netconfig-audit mcp-server` over stdio. Tools:

- `audit_config` (`config`, optional `vendor`, `name`, `format`): audit configuration text.
- `audit_file` (`paths`, optional `vendor`, `format`): audit local files or directories.
- `list_rules`: rule catalog.

## Reading results

- **error**: clear exposure, such as Telnet enabled, default SNMP communities, plaintext enable passwords, or a management ACL that permits any source.
- **warning**: missing hardening, such as OSPF or BGP authentication, BGP prefix limits and filters, AAA, remote logging, NTP or VTY access classes.
- **info** (NET015): CDP or LLDP enabled; review if discovery is needed.
- NET000 means the input could not be read.

Findings are guidance based on configuration text. Confirm against the device release and local policy before changing production devices. Only audit configurations you are authorized to inspect, and treat reports as sensitive. The tool never sends data anywhere.

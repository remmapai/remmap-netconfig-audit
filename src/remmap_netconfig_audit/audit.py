"""Offline configuration audit rules for remmap-netconfig-audit."""

from __future__ import annotations

import ipaddress
import re

from .acl import analyze_cisco_acls, analyze_junos_filters, analyze_panos_rulebase
from .cis import get_cis_controls, get_pqc_standards, get_remediation
from .parser import Block, Line, junos_statements, panos_statements, parse_lines, top_blocks
from .pqc import check_cisco_pqc, check_junos_pqc, check_panos_pqc
from .rules import Finding

CISCO_LIKE = ("cisco-ios", "cisco-nxos", "arista-eos")
DEFAULT_COMMUNITIES = {"public", "private"}


def _is_ip(tok: str) -> bool:
    try:
        ipaddress.ip_address(tok)
        return True
    except ValueError:
        return False


def _unquote(tok: str) -> str:
    if len(tok) >= 2 and tok[0] == tok[-1] == '"':
        return tok[1:-1]
    return tok


class Ctx:
    def __init__(self, path: str, vendor: str, lines: list[Line]):
        self.path = path
        self.vendor = vendor
        self.lines = lines
        self.blocks = top_blocks(lines)
        self.findings: list[Finding] = []

    def add(self, rule: str, message: str, line: int | None = None, severity: str = "") -> None:
        extra: dict = {}
        cis = get_cis_controls(rule, self.vendor)
        if cis:
            extra["cis_controls"] = cis
        stds = get_pqc_standards(rule)
        if stds:
            extra["standards"] = stds
        rem = get_remediation(rule, self.vendor)
        if rem:
            extra["remediation"] = rem
        self.findings.append(Finding(rule, self.path, message, severity, line, self.vendor, extra))

    def find(self, pattern: str) -> list[Line]:
        rx = re.compile(pattern)
        return [ln for ln in self.lines if rx.search(ln.text)]

    def has(self, pattern: str) -> bool:
        return bool(self.find(pattern))

    def blocks_matching(self, pattern: str) -> list[Block]:
        rx = re.compile(pattern)
        return [b for b in self.blocks if rx.search(b.head.text)]


# --------------------------------------------------------------------------
# Cisco IOS / NX-OS / Arista EOS
# --------------------------------------------------------------------------

def _vty_blocks(c: Ctx) -> list[Block]:
    return c.blocks_matching(r"^line vty\b")


def cisco_telnet(c: Ctx) -> None:
    for b in _vty_blocks(c):
        transports = [ln for ln in b.children if ln.text.startswith("transport input")]
        for ln in transports:
            toks = ln.text.split()[2:]
            if "telnet" in toks or "all" in toks:
                c.add("NET001", "Telnet is allowed on '%s' (%s)." % (b.head.text, ln.text), ln.no)
        if not transports and c.vendor == "cisco-ios":
            c.add("NET001", "'%s' has no 'transport input ssh'; IOS accepts Telnet by default." % b.head.text,
                  b.head.no, "warning")
    for ln in c.find(r"^feature telnet$"):
        c.add("NET001", "The Telnet server feature is enabled (feature telnet).", ln.no)
    for ln in c.find(r"^management telnet$"):
        if not any(ch.text.startswith("shutdown") or ch.text.startswith("no enable") for ch in
                   next(b for b in c.blocks if b.head is ln).children):
            c.add("NET001", "The Telnet management service is enabled (management telnet).", ln.no)


def _last_state(c: Ctx, enable: str, disable: str) -> tuple[bool, Line | None]:
    state, where = False, None
    for ln in c.lines:
        if re.search(disable, ln.text):
            state, where = False, ln
        elif re.search(enable, ln.text):
            state, where = True, ln
    return state, where


def cisco_http(c: Ctx) -> None:
    state, where = _last_state(c, r"^ip http server\b", r"^no ip http server\b")
    if state:
        c.add("NET002", "The unencrypted HTTP server is enabled (ip http server).", where.no if where else None)
    for b in c.blocks_matching(r"^management api http-commands\b"):
        kids = [k.text for k in b.children]
        if "protocol http" in kids and "no shutdown" in kids:
            ln = next(k for k in b.children if k.text == "protocol http")
            c.add("NET002", "The eAPI HTTP protocol is enabled (management api http-commands / protocol http).", ln.no)
    for b in c.blocks_matching(r"^management http-server\b|^management telnet\b"):
        pass


def cisco_snmp(c: Ctx) -> None:
    for ln in c.find(r"^snmp-server community\s+\S+"):
        toks = ln.text.split()
        name = _unquote(toks[2])
        if re.fullmatch(r"[0-9]", name) and len(toks) > 3:
            name = _unquote(toks[3])
        if name.lower() in DEFAULT_COMMUNITIES:
            c.add("NET003", "Default SNMP community string '%s' is configured." % name, ln.no, "error")
        else:
            c.add("NET003", "SNMPv1/v2c community '%s' is configured; prefer SNMPv3." % name, ln.no)
    for ln in c.find(r"^snmp-server group\s+\S+\s+v[12]c\b"):
        c.add("NET003", "SNMP group uses v1/v2c (%s)." % ln.text, ln.no)


def cisco_passwords(c: Ctx) -> None:
    enc = c.has(r"^service password-encryption\b")
    for ln in c.lines:
        t = ln.text
        m = re.match(r"^enable password\s+(?:(0|7)\s+)?\S+", t)
        if m:
            if m.group(1) == "7":
                c.add("NET004", "'enable password' uses reversible type 7 encoding; use 'enable secret'.", ln.no)
            else:
                c.add("NET004", "'enable password' is configured; use 'enable secret' instead.", ln.no, "error")
            continue
        m = re.search(r"(?:^|\s)password\s+(0|7)\s+\S+", t)
        if m and not t.startswith(("snmp-server", "neighbor")):
            if m.group(1) == "0":
                c.add("NET004", "Plaintext type 0 password (%s)." % _redact(t), ln.no, "error")
            else:
                c.add("NET004", "Reversible type 7 password (%s)." % _redact(t), ln.no)
            continue
        m = re.match(r"^(username\s+\S+(?:\s+privilege\s+\d+)?)\s+password\s+(?:([0-9])\s+)?\S+", t)
        if m and m.group(2) not in ("5", "8", "9"):
            if m.group(2) == "7":
                c.add("NET004", "User password stored with reversible type 7 encoding; use 'username ... secret'.", ln.no)
            else:
                c.add("NET004", "User password stored in plaintext; use 'username ... secret'.", ln.no, "error")
            continue
        m = re.match(r"^line \S+", t)
    if not enc and c.vendor in ("cisco-ios", "arista-eos"):
        plain = [ln for ln in c.lines if re.search(r"(^|\s)password\s+\S", ln.text)
                 and not re.search(r"password\s+(5|7|8|9)\s", ln.text)
                 and not ln.text.startswith(("snmp-server", "neighbor", "enable secret"))
                 and "secret" not in ln.text.split()]
        if plain:
            c.add("NET004", "'service password-encryption' is not configured and plaintext passwords are present.",
                  plain[0].no)


def _redact(t: str) -> str:
    return re.sub(r"(password\s+(?:[0-9]\s+)?)\S+", r"\1<redacted>", t)


def _ospf_present(c: Ctx) -> bool:
    return c.has(r"^router ospf\b") or c.has(r"^\s*ip ospf \d+ area\b") or c.has(r"^ipv6 router ospf\b")


def cisco_ospf(c: Ctx) -> None:
    if not _ospf_present(c):
        return
    procs = c.blocks_matching(r"^router ospf\b|^ipv6 router ospf\b")
    area_auth = any(re.match(r"^area \S+ authentication\b", k.text) for b in procs for k in b.children)
    # Interfaces that run OSPF.
    ospf_ifaces: list[Block] = []
    for b in c.blocks_matching(r"^interface \S+"):
        if any(re.match(r"^(ip|ipv6) ospf\b|^ip router ospf\b", k.text) for k in b.children):
            ospf_ifaces.append(b)
    if c.vendor == "cisco-nxos" or (ospf_ifaces and not procs):
        for b in ospf_ifaces:
            passive = any(re.match(r"^(ip|ipv6) ospf passive-interface\b", k.text) and
                          not k.text.endswith("disable") for k in b.children)
            authed = any(re.match(r"^(ip|ipv6) ospf authentication\b", k.text) and
                         not k.text.endswith(("null", "disable")) for k in b.children)
            if not authed and not area_auth and not passive:
                c.add("NET005", "OSPF interface %s has no authentication." % b.head.text.split()[1], b.head.no)
        if not ospf_ifaces and not area_auth:
            c.add("NET005", "OSPF is configured without authentication.", procs[0].head.no if procs else None)
    else:
        iface_auth = any(re.match(r"^ip ospf authentication( message-digest| key-chain.*)?$", k.text)
                         for b in ospf_ifaces for k in b.children)
        null_auth = [k for b in ospf_ifaces for k in b.children if k.text == "ip ospf authentication null"]
        if (not area_auth and not iface_auth) or null_auth:
            ln = null_auth[0] if null_auth else (procs[0].head if procs else None)
            c.add("NET005", "OSPF is configured without area or interface authentication.", ln.no if ln else None)
    # passive-interface default
    if c.vendor == "cisco-nxos" and ospf_ifaces:
        # NX-OS configures passive mode per interface.
        if not any(k.text.startswith(("ip ospf passive-interface", "ipv6 ospf passive-interface"))
                   for b in ospf_ifaces for k in b.children):
            c.add("NET006", "No OSPF interface is set as passive (ip ospf passive-interface).", ospf_ifaces[0].head.no)
    elif procs:
        for b in procs:
            if not any(k.text == "passive-interface default" for k in b.children):
                c.add("NET006", "'%s' does not set 'passive-interface default'." % b.head.text, b.head.no)
    elif ospf_ifaces:
        # NX-OS style: passive per interface; require every non-routing? Just check that at least the knob exists
        if not any(k.text.startswith(("ip ospf passive-interface", "ipv6 ospf passive-interface"))
                   for b in ospf_ifaces for k in b.children) and not c.has(r"^passive-interface default$"):
            c.add("NET006", "No OSPF interface is set as passive (ip ospf passive-interface).", ospf_ifaces[0].head.no)


    # NET019: overly broad OSPF wildcard network statement
    for b in procs:
        for k in b.children:
            if re.match(r"^network\s+0\.0\.0\.0(?:\s+255\.255\.255\.255|/0)\s+area\s+\S+", k.text):
                c.add("NET019", "Overly broad OSPF network statement '%s' enables OSPF on all interfaces." % k.text, k.no)
        # NET020: unauthenticated OSPF virtual-links
        vlinks: dict[tuple[str, str], tuple[int, bool]] = {}
        for k in b.children:
            m = re.match(r"^area\s+(\S+)\s+virtual-link\s+(\S+)(?:\s+(.*))?$", k.text)
            if not m:
                continue
            key = (m.group(1), m.group(2))
            rest = m.group(3) or ""
            prev_line, prev_auth = vlinks.get(key, (k.no, False))
            authed = prev_auth or bool(
                re.search(r"\b(authentication(\s+message-digest|\s+key-chain)?|message-digest-key)\b", rest)
                and not re.search(r"\bauthentication\s+null\b", rest)
            )
            vlinks[key] = (prev_line, authed)
        for (area_id, peer_ip), (ln_no, authed) in vlinks.items():
            if not authed:
                c.add("NET020", "OSPF virtual-link in area %s to %s has no cryptographic authentication." % (area_id, peer_ip), ln_no)

# ---- BGP -----------------------------------------------------------------

class Peer:
    def __init__(self, name: str, line: int):
        self.name = name
        self.line = line
        self.group: str | None = None
        self.is_group = False
        self.remote_as: str | None = None
        self.password = False
        self.max_prefix = False
        self.filt_in = False
        self.filt_out = False
        self.multihop = False
        self.ttl_sec = False
        self.shutdown = False


_FILTERS = ("prefix-list", "route-map", "filter-list", "distribute-list")


def _peer_attr(p: Peer, rest: list[str]) -> bool:
    """Apply a neighbor attribute. Returns True if recognized."""
    if not rest:
        return False
    k = rest[0]
    if k == "remote-as" and len(rest) > 1:
        p.remote_as = rest[1]
    elif k == "password":
        p.password = len(rest) > 1
    elif k == "ao":
        p.password = True
    elif k == "maximum-prefix":
        p.max_prefix = True
    elif k in _FILTERS and len(rest) >= 3:
        if rest[-1] == "in":
            p.filt_in = True
        elif rest[-1] == "out":
            p.filt_out = True
    elif k == "ebgp-multihop":
        p.multihop = True
    elif k == "disable-connected-check":
        p.multihop = True
    elif k == "ttl-security":
        p.ttl_sec = True
    elif k == "shutdown":
        p.shutdown = True
    elif k == "peer-group" or k == "peer":
        if len(rest) == 1:
            p.is_group = True
        elif rest[1] == "peer-group" and len(rest) == 2:
            p.is_group = True
        else:
            p.group = rest[1]
    elif k == "inherit" and len(rest) > 2 and rest[1] == "peer":
        p.group = rest[2]
    else:
        return False
    return True


def cisco_bgp_peers(c: Ctx) -> tuple[list[Peer], dict[str, Peer]]:
    peers: dict[str, Peer] = {}
    groups: dict[str, Peer] = {}
    blocks = c.blocks_matching(r"^router bgp\b")
    if not blocks:
        return [], {}

    def get(name: str, line: int, group: bool = False) -> Peer:
        table = groups if group else peers
        if name not in table:
            table[name] = Peer(name, line)
        return table[name]

    for b in blocks:
        cur: Peer | None = None
        cur_indent = 0
        cur_template = False
        for ln in b.children:
            t = ln.text
            if cur is not None and ln.indent <= cur_indent:
                cur = None
            m = re.match(r"^(neighbor|template peer|template peer-policy|template peer-session)\s+(\S+)\s*(.*)$", t)
            if m and cur is None:
                kind, name, rest = m.group(1), m.group(2), m.group(3).split()
                if kind != "neighbor":
                    cur = get(name, ln.no, group=True)
                    cur.is_group = True
                    cur_indent = ln.indent
                    cur_template = True
                    for i in range(len(rest)):
                        _peer_attr(cur, rest[i:])
                    continue
                if rest[:1] == ["peer-group"] and len(rest) == 1:
                    p = get(name, ln.no, group=True)
                    p.is_group = True
                    continue
                target_group = name in groups
                p = get(name, ln.no, group=target_group)
                if not rest:
                    cur, cur_indent, cur_template = p, ln.indent, False
                    continue
                if rest[:2] == ["peer-group", ] and len(rest) >= 2 and rest[0] == "peer-group":
                    p.group = rest[1]
                    continue
                if rest[0] == "inherit" and len(rest) > 2:
                    p.group = rest[2]
                    continue
                for i in range(len(rest)):
                    _peer_attr(p, rest[i:])
                continue
            if cur is not None:
                toks = t.split()
                if toks[0] == "neighbor" and cur_template:
                    toks = toks[1:]
                for i in range(len(toks)):
                    if _peer_attr(cur, toks[i:]):
                        break
    return list(peers.values()), groups


def _inherit(p: Peer, groups: dict[str, Peer], attr: str) -> bool:
    if getattr(p, attr):
        return True
    seen = set()
    g = p.group
    while g and g in groups and g not in seen:
        seen.add(g)
        if getattr(groups[g], attr):
            return True
        g = groups[g].group
    return False


def check_bgp(c: Ctx, peers: list[Peer], groups: dict[str, Peer] | None = None, label: str = "neighbor") -> None:
    groups = groups or {}
    for p in peers:
        if p.is_group or p.shutdown:
            continue
        if p.remote_as is None and not _inherit_remote(p, groups):
            continue
        who = "%s %s" % (label, p.name)
        if not _inherit(p, groups, "password"):
            c.add("NET007", "BGP %s has no MD5 password or TCP-AO authentication." % who, p.line)
        if not _inherit(p, groups, "max_prefix"):
            c.add("NET008", "BGP %s has no maximum-prefix limit." % who, p.line)
        missing = []
        if not _inherit(p, groups, "filt_in"):
            missing.append("inbound")
        if not _inherit(p, groups, "filt_out"):
            missing.append("outbound")
        if missing:
            c.add("NET009", "BGP %s is missing %s route filter(s)." % (who, " and ".join(missing)), p.line)
        if _inherit(p, groups, "multihop") and not _inherit(p, groups, "ttl_sec"):
            c.add("NET010", "BGP %s uses ebgp-multihop without TTL security (GTSM)." % who, p.line)


def _inherit_remote(p: Peer, groups: dict[str, Peer]) -> bool:
    g = p.group
    seen = set()
    while g and g in groups and g not in seen:
        seen.add(g)
        if groups[g].remote_as is not None:
            return True
        g = groups[g].group
    return False


def cisco_aaa(c: Ctx) -> None:
    if c.vendor == "cisco-ios":
        if not c.has(r"^aaa new-model\b"):
            c.add("NET011", "AAA is not enabled (aaa new-model missing).")
    else:
        if not c.has(r"^aaa authentication login\b"):
            c.add("NET011", "AAA login authentication is not configured (aaa authentication login missing).")


def cisco_logging(c: Ctx) -> None:
    if c.vendor == "cisco-nxos":
        ok = c.has(r"^logging server \S+")
    else:
        ok = c.has(r"^logging (host )?\S+") and any(
            re.match(r"^logging (host \S+|\d+\.\d+\.\d+\.\d+|[0-9a-fA-F:]*:[0-9a-fA-F:]+)$", ln.text)
            or re.match(r"^logging host \S+", ln.text) for ln in c.lines)
    if not ok:
        c.add("NET012", "No remote syslog server is configured.")


def cisco_ntp(c: Ctx) -> None:
    servers = c.find(r"^ntp (server|peer) \S+")
    if not servers:
        c.add("NET013", "No NTP server is configured.")
        return
    if not c.has(r"^ntp authenticate\b"):
        c.add("NET013", "NTP is configured without authentication (ntp authenticate missing).", servers[0].no)


def cisco_services(c: Ctx) -> None:
    # IP source routing: enabled by default on IOS unless 'no ip source-route'.
    state = False if c.vendor == "cisco-ios" else False
    where = None
    seen_no = False
    explicit = False
    for ln in c.lines:
        if ln.text.startswith("no ip source-route"):
            seen_no = True
            explicit = False
        elif re.match(r"^ip source-route\b", ln.text):
            explicit = True
            where = ln
    if c.vendor == "cisco-ios" and not seen_no:
        c.add("NET014", "IP source routing is not disabled (no ip source-route missing).", where.no if where else None)
    elif explicit and not seen_no:
        c.add("NET014", "IP source routing is enabled (ip source-route).", where.no if where else None)
    elif explicit and seen_no:
        # check order: last wins
        last = [ln for ln in c.lines if re.match(r"^(no )?ip source-route\b", ln.text)][-1]
        if not last.text.startswith("no "):
            c.add("NET014", "IP source routing is enabled (ip source-route).", last.no)
    for pat, label in ((r"^service tcp-small-servers\b", "TCP small servers"),
                       (r"^service udp-small-servers\b", "UDP small servers"),
                       (r"^(ip|service) finger\b", "finger"),
                       (r"^service pad\b", "PAD"),
                       (r"^ip bootp server\b", "BOOTP server"),
                       (r"^mop enabled\b", "MOP")):
        for ln in c.find(pat):
            c.add("NET014", "Insecure or unused service enabled: %s (%s)." % (label, ln.text), ln.no)


def cisco_discovery(c: Ctx) -> None:
    if not c.has(r"^no cdp (run|enable)\b"):
        # CDP disabled per-interface everywhere? accept if every interface says no cdp enable and there are interfaces
        ifaces = c.blocks_matching(r"^interface \S+")
        phys = [b for b in ifaces if not re.match(r"^interface (Loopback|Vlan|Null|Port-Channel|Management)", b.head.text)]
        all_off = bool(phys) and all(any(k.text == "no cdp enable" for k in b.children) for b in phys)
        if not all_off and c.vendor in ("cisco-ios", "cisco-nxos"):
            c.add("NET015", "CDP is enabled (no 'no cdp run').")
    lldp_on = c.find(r"^lldp run\b")
    if lldp_on and not c.has(r"^no lldp run\b"):
        c.add("NET015", "LLDP is enabled (lldp run).", lldp_on[0].no)
    elif c.vendor == "arista-eos" and not c.has(r"^(no lldp run|lldp disabled)\b"):
        ifaces = c.blocks_matching(r"^interface \S+")
        phys = [b for b in ifaces if not re.match(r"^interface (Loopback|Vlan|Null|Port-Channel|Management)", b.head.text)]
        all_off = bool(phys) and all(any(k.text.startswith("no lldp transmit") for k in b.children) for b in phys)
        if not all_off:
            c.add("NET015", "LLDP is enabled by default (no 'no lldp run').")


def _acl_definitions(c: Ctx) -> dict[str, list[Line]]:
    acls: dict[str, list[Line]] = {}
    for b in c.blocks:
        m = re.match(r"^ip access-list (?:standard |extended )?(\S+)$", b.head.text)
        if m:
            acls.setdefault(m.group(1), []).extend(b.children)
            continue
        m = re.match(r"^access-list (\S+) (.*)$", b.head.text)
        if m:
            acls.setdefault(m.group(1), []).append(Line(b.head.no, 0, m.group(2)))
    return acls


_PERMIT_ANY = re.compile(r"^(?:\d+ )?permit (?:ip any any(?:\s.*)?|any(?:\s.*)?|ipv6 any any(?:\s.*)?)$")


def _vty_acl_refs(c: Ctx) -> list[tuple[str, int]]:
    refs = []
    for b in _vty_blocks(c):
        for k in b.children:
            m = re.match(r"^(?:ip |ipv6 )?access-class (\S+) in\b", k.text)
            if m:
                refs.append((m.group(1), k.no))
    for b in c.blocks_matching(r"^management (api http-commands|ssh|console)\b"):
        for k in b.children:
            m = re.match(r"^ip access-group (\S+)(?: in)?\b", k.text)
            if m:
                refs.append((m.group(1), k.no))
    return refs


def cisco_acl(c: Ctx) -> None:
    acls = _acl_definitions(c)
    for name, no in _vty_acl_refs(c):
        for ln in acls.get(name, []):
            if _PERMIT_ANY.match(ln.text):
                c.add("NET016", "Management access list '%s' permits any source (%s)." % (name, ln.text), ln.no)


def cisco_ssh(c: Ctx) -> None:
    for ln in c.find(r"^ip ssh version 1\b"):
        c.add("NET017", "SSH version 1 is permitted (ip ssh version 1).", ln.no)


def cisco_vty_filter(c: Ctx) -> None:
    refs = {id(b) for b in _vty_blocks(c)}
    del refs
    for b in _vty_blocks(c):
        if not any(re.match(r"^(ip |ipv6 )?access-class \S+ in\b", k.text) for k in b.children):
            c.add("NET018", "'%s' has no access-class restricting management sources." % b.head.text, b.head.no)


CISCO_CHECKS = [cisco_telnet, cisco_http, cisco_snmp, cisco_passwords, cisco_ospf, cisco_aaa,
                cisco_logging, cisco_ntp, cisco_services, cisco_discovery, cisco_acl, cisco_ssh,
                cisco_vty_filter]


# --------------------------------------------------------------------------
# FRRouting
# --------------------------------------------------------------------------

def frr_ospf(c: Ctx) -> None:
    procs = c.blocks_matching(r"^router ospf\b")
    ifaces = [b for b in c.blocks_matching(r"^interface \S+")
              if any(k.text.startswith("ip ospf") for k in b.children)]
    if not procs and not ifaces:
        return
    area_auth = any(re.match(r"^area \S+ authentication( message-digest)?$", k.text) for b in procs for k in b.children)
    for b in ifaces:
        if any(k.text.startswith("ip ospf passive") for k in b.children):
            continue
        authed = any(re.match(r"^ip ospf authentication( message-digest| key-chain.*)?$", k.text) for k in b.children)
        if not authed and not area_auth:
            c.add("NET005", "OSPF interface %s has no authentication." % b.head.text.split()[1], b.head.no)
    if not ifaces and procs and not area_auth:
        c.add("NET005", "OSPF is configured without authentication.", procs[0].head.no)
    for b in procs:
        if not any(k.text == "passive-interface default" for k in b.children):
            c.add("NET006", "'%s' does not set 'passive-interface default'." % b.head.text, b.head.no)
    # NET019: overly broad OSPF wildcard network statement
    for b in procs:
        for k in b.children:
            if re.match(r"^network\s+0\.0\.0\.0(?:\s+255\.255\.255\.255|/0)\s+area\s+\S+", k.text):
                c.add("NET019", "Overly broad OSPF network statement '%s' enables OSPF on all interfaces." % k.text, k.no)
        # NET020: unauthenticated OSPF virtual-links
        vlinks: dict[tuple[str, str], tuple[int, bool]] = {}
        for k in b.children:
            m = re.match(r"^area\s+(\S+)\s+virtual-link\s+(\S+)(?:\s+(.*))?$", k.text)
            if not m:
                continue
            key = (m.group(1), m.group(2))
            rest = m.group(3) or ""
            prev_line, prev_auth = vlinks.get(key, (k.no, False))
            authed = prev_auth or bool(
                re.search(r"\b(authentication(\s+message-digest|\s+key-chain)?|message-digest-key)\b", rest)
                and not re.search(r"\bauthentication\s+null\b", rest)
            )
            vlinks[key] = (prev_line, authed)
        for (area_id, peer_ip), (ln_no, authed) in vlinks.items():
            if not authed:
                c.add("NET020", "OSPF virtual-link in area %s to %s has no cryptographic authentication." % (area_id, peer_ip), ln_no)


def frr_logging(c: Ctx) -> None:
    if not c.has(r"^log syslog\b"):
        c.add("NET012", "No syslog logging is configured (log syslog missing).")


def audit_frr(c: Ctx) -> None:
    frr_ospf(c)
    peers, groups = cisco_bgp_peers(c)
    check_bgp(c, peers, groups)
    frr_logging(c)


# --------------------------------------------------------------------------
# Juniper JunOS
# --------------------------------------------------------------------------

class JCtx:
    def __init__(self, c: Ctx, stmts: list[Line]):
        self.c = c
        self.s = stmts

    def find(self, pattern: str) -> list[Line]:
        rx = re.compile(pattern)
        return [ln for ln in self.s if rx.search(ln.text)]

    def has(self, pattern: str) -> bool:
        return bool(self.find(pattern))


def audit_junos(c: Ctx) -> None:
    j = JCtx(c, junos_statements(c.lines))
    add = c.add
    for ln in j.find(r"^system services telnet$|^system services telnet "):
        add("NET001", "The Telnet service is enabled (system services telnet).", ln.no)
    for ln in j.find(r"^system services web-management http$|^system services web-management http "):
        add("NET002", "Unencrypted HTTP web management is enabled (web-management http).", ln.no)
    for ln in j.find(r"^snmp community (\S+)"):
        name = _unquote(ln.text.split()[2])
        if name.lower() in DEFAULT_COMMUNITIES:
            add("NET003", "Default SNMP community string '%s' is configured." % name, ln.no, "error")
        else:
            add("NET003", "SNMPv1/v2c community '%s' is configured; prefer SNMPv3." % name, ln.no)
    for ln in j.find(r"plain-text-password-value"):
        add("NET004", "A plain-text password is configured.", ln.no, "error")

    # OSPF
    ospf = j.find(r"^protocols ospf3?\b")
    if ospf:
        ifaces = j.find(r"^protocols ospf3? area \S+ interface \S+")
        active = [ln for ln in ifaces if not re.search(r" interface \S+ passive$", ln.text)]
        authed_all = j.has(r"^protocols ospf3? area \S+ interface \S+ authentication\b")
        if not authed_all:
            add("NET005", "OSPF is configured without authentication.", ospf[0].no)
        if not any(re.search(r" passive$", ln.text) for ln in ifaces):
            add("NET006", "No OSPF interface is passive; JunOS has no passive default, so mark host-facing interfaces passive.",
                ospf[0].no)
        del active
        vl_lines = j.find(r"^protocols ospf3? area \S+ virtual-link neighbor-id \S+")
        vl_map: dict[tuple[str, str], tuple[int, bool]] = {}
        for ln in vl_lines:
            m = re.match(r"^protocols ospf3? area (\S+) virtual-link neighbor-id (\S+)(?: (.*))?$", ln.text)
            if not m:
                continue
            key = (m.group(1), m.group(2))
            rest = m.group(3) or ""
            prev_ln, prev_auth = vl_map.get(key, (ln.no, False))
            vl_map[key] = (prev_ln, prev_auth or ("authentication" in rest))
        for (area_id, nbr), (ln_no, authed) in vl_map.items():
            if not authed:
                add("NET020", "OSPF virtual-link in area %s to %s has no authentication." % (area_id, nbr), ln_no)

    # BGP groups and neighbors
    groups: dict[str, dict] = {}
    neigh: dict[tuple[str, str], dict] = {}
    for ln in j.s:
        m = re.match(r"^protocols bgp group (\S+)(?: (.*))?$", ln.text)
        if not m:
            continue
        g = groups.setdefault(m.group(1), {"line": ln.no, "type": None, "auth": False, "limit": False,
                                           "in": False, "out": False, "multihop": False, "ttl": False,
                                           "peer_as": False})
        rest = (m.group(2) or "").split()
        target = g
        if rest[:1] == ["neighbor"] and len(rest) > 1:
            key = (m.group(1), rest[1])
            target = neigh.setdefault(key, {"line": ln.no, "auth": False, "limit": False, "in": False,
                                            "out": False, "multihop": False, "ttl": False, "peer_as": False})
            rest = rest[2:]
        if not rest:
            continue
        k = rest[0]
        if k == "type" and len(rest) > 1 and target is g:
            g["type"] = rest[1]
        elif k in ("authentication-key", "authentication-key-chain", "authentication-algorithm"):
            target["auth"] = True
        elif k == "peer-as":
            target["peer_as"] = True
        elif k == "family" and "prefix-limit" in rest:
            target["limit"] = True
        elif k == "import":
            target["in"] = True
        elif k == "export":
            target["out"] = True
        elif k == "multihop":
            # 'multihop ttl N' sets the eBGP multihop TTL; it is not GTSM.
            target["multihop"] = True
        elif k == "ttl":
            target["ttl"] = True
    peers: list[Peer] = []
    gp: dict[str, Peer] = {}
    for gname, g in groups.items():
        p = Peer(gname, g["line"])
        p.is_group = True
        p.password, p.max_prefix, p.filt_in, p.filt_out = g["auth"], g["limit"], g["in"], g["out"]
        p.multihop, p.ttl_sec = g["multihop"], g["ttl"]
        gp[gname] = p
    members: dict[str, int] = {}
    for (gname, n), d in neigh.items():
        members[gname] = members.get(gname, 0) + 1
        p = Peer(n, d["line"])
        p.group = gname
        p.remote_as = "x"
        p.password, p.max_prefix, p.filt_in, p.filt_out = d["auth"], d["limit"], d["in"], d["out"]
        p.multihop, p.ttl_sec = d["multihop"], d["ttl"]
        peers.append(p)
    check_bgp(c, peers, gp)

    if not j.has(r"^system radius-server \S+|^system tacplus-server \S+|^system authentication-order\b"):
        add("NET011", "No central AAA (RADIUS/TACACS+) is configured for login authentication.")
    if not j.has(r"^system syslog host \S+"):
        add("NET012", "No remote syslog host is configured (system syslog host missing).")
    ntp = j.find(r"^system ntp (server|peer) \S+")
    if not ntp:
        add("NET013", "No NTP server is configured.")
    elif not j.has(r"^system ntp authentication-key \b|^system ntp authentication-key \S+"):
        add("NET013", "NTP is configured without authentication keys.", ntp[0].no)
    for ln in j.find(r"^system (no-redirects)?$"):
        pass
    for ln in j.find(r"^protocols lldp\b|^protocols lldp "):
        if not j.has(r"^protocols lldp interface \S+ disable"):
            add("NET015", "LLDP is enabled.", ln.no)
            break
    # management filter on loopback
    lo_filters = j.find(r"^interfaces lo0 unit \d+ family inet6? filter input\b")
    if not lo_filters:
        add("NET018", "No loopback firewall filter (lo0 filter input) restricts management access.")
    else:
        names = set()
        for ln in lo_filters:
            toks = ln.text.split()
            names.add(toks[-1])
        for ln in j.s:
            m = re.match(r"^firewall (?:family inet6? )?filter (\S+) term \S+ (then accept|then)$", ln.text)
            if m and m.group(1) in names:
                prefix = "firewall filter %s term %s from" % (m.group(1), ln.text.split()[4] if ln.text.startswith("firewall filter") else "")
                del prefix
    # permissive filter: a term that accepts without a source-address match
    for name in {ln.text.split()[-1] for ln in lo_filters}:
        terms: dict[str, dict] = {}
        for ln in j.s:
            m = re.match(r"^firewall (?:family inet6? )?filter (\S+) term (\S+)(?: (.*))?$", ln.text)
            if not m or m.group(1) != name:
                continue
            t = terms.setdefault(m.group(2), {"from": False, "accept": False, "line": ln.no})
            rest = m.group(3) or ""
            if rest.startswith("from"):
                t["from"] = True
            if rest.startswith("then accept") or rest == "then accept":
                t["accept"] = True
        for tname, t in terms.items():
            if t["accept"] and not t["from"]:
                add("NET016", "Loopback filter '%s' term '%s' accepts traffic from any source." % (name, tname), t["line"])
    ssh = j.find(r"^system services ssh protocol-version v1\b|^system services ssh protocol-version \[\s*v1")
    for ln in ssh:
        add("NET017", "SSH version 1 is permitted.", ln.no)
    analyze_junos_filters(c, j.s)
    check_junos_pqc(c, j.s)


# --------------------------------------------------------------------------
# Cisco ASA
# --------------------------------------------------------------------------

def audit_asa(c: Ctx) -> None:
    add = c.add
    for ln in c.find(r"^telnet\s+\S+"):
        add("NET001", "Telnet management access is enabled (%s)." % ln.text, ln.no)
    for ln in c.find(r"^snmp-server community\s+\S+"):
        toks = ln.text.split()
        name = _unquote(toks[2])
        if name.lower() in DEFAULT_COMMUNITIES:
            add("NET003", "Default SNMP community string '%s' is configured." % name, ln.no, "error")
        else:
            add("NET003", "SNMPv1/v2c community '%s' is configured; prefer SNMPv3." % name, ln.no)
    for ln in c.lines:
        t = ln.text
        if re.match(r"^(enable password|passwd)\s+\S+", t) and not re.search(r"\b(encrypted|pbkdf2)\b", t):
            add("NET004", "ASA password is not stored with strong hashing (use pbkdf2 / encrypted).", ln.no, "error")
        elif re.match(r"^username\s+\S+\s+password\s+\S+", t) and not re.search(r"\b(encrypted|pbkdf2)\b", t):
            add("NET004", "ASA user password is not stored with strong hashing (use pbkdf2 / encrypted).", ln.no, "error")
    if not c.has(r"^aaa authentication (ssh|http|enable|serial) console\b"):
        add("NET011", "AAA authentication is not configured for ASA management access.")
    if not c.has(r"^logging host\s+\S+\s+\S+"):
        add("NET012", "No remote syslog server is configured (logging host missing).")
    ntp_servers = c.find(r"^ntp server\s+\S+")
    if not ntp_servers:
        add("NET013", "No NTP server is configured.")
    elif not c.has(r"^ntp authenticate\b"):
        add("NET013", "NTP is configured without authentication (ntp authenticate missing).", ntp_servers[0].no)
    ssh_lines = c.find(r"^ssh\s+\d+\.\d+\.\d+\.\d+\s+\d+\.\d+\.\d+\.\d+\s+\S+")
    for ln in ssh_lines:
        if re.match(r"^ssh\s+0\.0\.0\.0\s+0\.0\.0\.0\s+", ln.text):
            add("NET016", "SSH management permits any source (%s)." % ln.text, ln.no)
    for ln in c.find(r"^http\s+0\.0\.0\.0\s+0\.0\.0\.0\s+"):
        add("NET016", "ASDM/HTTPS management permits any source (%s)." % ln.text, ln.no)
    if not ssh_lines:
        add("NET018", "No restricted SSH management subnet (ssh <net> <mask> <iface>) is configured.")
    for ln in c.find(r"^ssh version 1\b"):
        add("NET017", "SSH version 1 is permitted (ssh version 1).", ln.no)
    analyze_cisco_acls(c, is_asa=True)
    check_cisco_pqc(c, is_asa=True)


# --------------------------------------------------------------------------
# Palo Alto PAN-OS (set format)
# --------------------------------------------------------------------------

def audit_panos(c: Ctx) -> None:
    stmts = panos_statements(c.lines)
    p = JCtx(c, stmts)
    add = c.add
    for ln in p.find(r"^deviceconfig system service disable-telnet no\b|^network profiles interface-management-profile \S+ telnet yes\b"):
        add("NET001", "Telnet management is enabled (%s)." % ln.text, ln.no)
    for ln in p.find(r"^deviceconfig system service disable-http no\b|^network profiles interface-management-profile \S+ http yes\b"):
        add("NET002", "Unencrypted HTTP management is enabled (%s)." % ln.text, ln.no)
    for ln in p.find(r"^deviceconfig system snmp-setting access-setting version v2c snmp-community-string (\S+)"):
        name = _unquote(ln.text.split()[-1])
        if name.lower() in DEFAULT_COMMUNITIES:
            add("NET003", "Default SNMPv2c community string '%s' is configured." % name, ln.no, "error")
        else:
            add("NET003", "SNMPv2c community '%s' is configured; prefer SNMPv3." % name, ln.no)
    for ln in p.find(r"^mgt-config users \S+ password\s+\S+"):
        add("NET004", "Plaintext administrator password configured; use phash.", ln.no, "error")
    if not p.has(r"^(deviceconfig system authentication-profile|mgt-config users \S+ authentication-profile|shared authentication-profile)\b"):
        add("NET011", "No central AAA authentication-profile is configured for PAN-OS management.")
    if not p.has(r"^shared log-settings syslog\b"):
        add("NET012", "No remote syslog server profile is configured (shared log-settings syslog missing).")
    ntp = p.find(r"^deviceconfig system ntp-servers primary-ntp-server ntp-server-address \S+")
    if not ntp:
        add("NET013", "No NTP server is configured.")
    elif not p.has(r"^deviceconfig system ntp-servers primary-ntp-server authentication-type (symmetric-key|autokey)\b"):
        add("NET013", "NTP is configured without authentication (symmetric-key or autokey missing).", ntp[0].no)
    perm_ips = p.find(r"^deviceconfig system permitted-ip \S+")
    if not perm_ips:
        add("NET018", "No management permitted-ip restriction is configured (deviceconfig system permitted-ip missing).")
    for ln in perm_ips:
        tok = ln.text.split()[-1]
        if tok in ("0.0.0.0/0", "::/0"):
            add("NET016", "Management permitted-ip allows any source (%s)." % tok, ln.no)
    analyze_panos_rulebase(c, stmts)
    check_panos_pqc(c, stmts)


def audit_text(text: str, path: str, vendor: str = "auto") -> tuple[str, list[Finding]]:
    from .parser import detect_vendor
    if vendor == "auto":
        vendor = detect_vendor(text)
    lines = parse_lines(text, vendor)
    c = Ctx(path, vendor, lines)
    if vendor == "juniper-junos":
        audit_junos(c)
    elif vendor == "frr":
        audit_frr(c)
    elif vendor == "cisco-asa":
        audit_asa(c)
    elif vendor == "paloalto-panos":
        audit_panos(c)
    else:
        for fn in CISCO_CHECKS:
            fn(c)
        peers, groups = cisco_bgp_peers(c)
        check_bgp(c, peers, groups)
        analyze_cisco_acls(c, is_asa=False)
        check_cisco_pqc(c, is_asa=False)
    return vendor, c.findings

"""Offline ACL and firewall rulebase analyzer using Python stdlib ipaddress.

Detects:
- NET021: Shadowed ACL / firewall entries (earlier rule subsumes later rule with different action)
- NET022: Redundant ACL / firewall entries (earlier rule subsumes later rule with same action)
- NET023: Unused / unbound ACLs or firewall filters
- NET024: Overly permissive inbound ACL on outside/untrusted interfaces or zones
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any

from .parser import Block, Line

IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network
PortRange = tuple[int, int]  # inclusive (lo, hi)

_NAMED_PORTS: dict[str, int] = {
    "ftp-data": 20, "ftp": 21, "ssh": 22, "telnet": 23, "smtp": 25,
    "domain": 53, "dns": 53, "bootps": 67, "bootpc": 68, "tftp": 69,
    "www": 80, "http": 80, "pop3": 110, "sunrpc": 111, "ntp": 123,
    "netbios-ns": 137, "netbios-dgm": 138, "netbios-ss": 139, "imap": 143,
    "snmp": 161, "snmptrap": 162, "bgp": 179, "ldap": 389, "https": 443,
    "smb": 445, "isakmp": 500, "syslog": 514, "ldaps": 636, "rtsp": 554,
    "rdp": 3389, "sip": 5060, "https-alt": 8443,
}

_ANY_V4 = ipaddress.IPv4Network("0.0.0.0/0")
_ANY_V6 = ipaddress.IPv6Network("::/0")

_UNTRUST_RX = re.compile(r"\b(outside|untrust|external|internet|wan|isp|public|dmz-ext)\b", re.I)


@dataclass
class Ace:
    acl_name: str
    line: int
    action: str  # "permit" or "deny"
    proto: str   # "ip", "tcp", "udp", "icmp", etc.
    src: IPNet | None
    dst: IPNet | None
    src_port: PortRange | None = None
    dst_port: PortRange | None = None
    raw: str = ""
    has_extra: bool = False  # unmodeled narrowing qualifiers (established, dscp, fragments, etc.)
    zones_from: frozenset[str] = field(default_factory=frozenset)
    zones_to: frozenset[str] = field(default_factory=frozenset)
    apps: frozenset[str] = field(default_factory=frozenset)
    services: frozenset[str] = field(default_factory=frozenset)
    rule_name: str = ""


def _parse_port_val(tok: str) -> int | None:
    low = tok.lower()
    if low in _NAMED_PORTS:
        return _NAMED_PORTS[low]
    if low.isdigit():
        v = int(low)
        if 0 <= v <= 65535:
            return v
    return None


def _consume_port(toks: list[str], idx: int) -> tuple[PortRange | None, int, bool]:
    """Parse optional port operator at toks[idx]. Returns (range, new_idx, unmodeled)."""
    if idx >= len(toks):
        return None, idx, False
    op = toks[idx].lower()
    if op == "eq" and idx + 1 < len(toks):
        p = _parse_port_val(toks[idx + 1])
        if p is not None:
            return (p, p), idx + 2, False
        return None, idx + 2, True
    if op == "gt" and idx + 1 < len(toks):
        p = _parse_port_val(toks[idx + 1])
        if p is not None:
            return (min(p + 1, 65535), 65535), idx + 2, False
        return None, idx + 2, True
    if op == "lt" and idx + 1 < len(toks):
        p = _parse_port_val(toks[idx + 1])
        if p is not None:
            return (0, max(p - 1, 0)), idx + 2, False
        return None, idx + 2, True
    if op == "range" and idx + 2 < len(toks):
        lo = _parse_port_val(toks[idx + 1])
        hi = _parse_port_val(toks[idx + 2])
        if lo is not None and hi is not None and lo <= hi:
            return (lo, hi), idx + 3, False
        return None, idx + 3, True
    if op == "neq" and idx + 1 < len(toks):
        return None, idx + 2, True
    return None, idx, False


def _is_contiguous_netmask(mask_int: int) -> int | None:
    """If mask_int is a contiguous 32-bit netmask (leading 1s), return prefixlen, else None."""
    inv = (~mask_int) & 0xFFFFFFFF
    if (inv & (inv + 1)) == 0:
        return 32 - inv.bit_length()
    return None


def _net_from_ip_and_mask(ip_str: str, mask_str: str, is_asa: bool) -> IPNet | None:
    try:
        ip_obj = ipaddress.IPv4Address(ip_str)
        m_obj = ipaddress.IPv4Address(mask_str)
    except ValueError:
        return None
    m_int = int(m_obj)
    if is_asa:
        plen = _is_contiguous_netmask(m_int)
        if plen is None:
            return None
        return ipaddress.IPv4Network((int(ip_obj) & m_int, plen), strict=False)
    # IOS/NX-OS/EOS wildcard mask: invert to netmask
    netmask_int = (~m_int) & 0xFFFFFFFF
    plen = _is_contiguous_netmask(netmask_int)
    if plen is None:
        return None
    return ipaddress.IPv4Network((int(ip_obj) & netmask_int, plen), strict=False)


def _consume_addr(
    toks: list[str],
    idx: int,
    is_asa: bool,
    objects: dict[str, IPNet] | None = None,
) -> tuple[IPNet | None, int, bool]:
    """Parse an ACL address operand. Returns (IPNet|None, new_idx, unmodeled)."""
    if idx >= len(toks):
        return None, idx, True
    t = toks[idx].lower()
    if t in ("any", "any4"):
        return _ANY_V4, idx + 1, False
    if t == "any6":
        return _ANY_V6, idx + 1, False
    if t == "host" and idx + 1 < len(toks):
        try:
            ip = ipaddress.ip_address(toks[idx + 1])
            plen = 32 if ip.version == 4 else 128
            return ipaddress.ip_network(f"{ip}/{plen}", strict=False), idx + 2, False
        except ValueError:
            return None, idx + 2, True
    if t in ("object", "object-group") and idx + 1 < len(toks):
        name = toks[idx + 1]
        if objects and name in objects:
            return objects[name], idx + 2, False
        return None, idx + 2, True
    if "/" in toks[idx]:
        try:
            return ipaddress.ip_network(toks[idx], strict=False), idx + 1, False
        except ValueError:
            return None, idx + 1, True
    # IP + mask or bare host IP
    try:
        ip = ipaddress.ip_address(toks[idx])
    except ValueError:
        return None, idx + 1, True
    if ip.version == 4 and idx + 1 < len(toks):
        net = _net_from_ip_and_mask(toks[idx], toks[idx + 1], is_asa)
        if net is not None:
            return net, idx + 2, False
        try:
            ipaddress.IPv4Address(toks[idx + 1])
            return None, idx + 2, True
        except ValueError:
            pass
    plen = 32 if ip.version == 4 else 128
    return ipaddress.ip_network(f"{ip}/{plen}", strict=False), idx + 1, False


def _proto_subsumes(a: str, b: str) -> bool:
    if a in ("ip", "any"):
        return True
    return a == b


def _port_subsumes(a: PortRange | None, b: PortRange | None) -> bool:
    if a is None:
        return True
    if b is None:
        return False
    return a[0] <= b[0] and a[1] >= b[1]


def _set_subsumes(a: frozenset[str], b: frozenset[str]) -> bool:
    if not a or "any" in a:
        return True
    if not b or "any" in b:
        return False
    return b.issubset(a)


def ace_subsumes(earlier: Ace, later: Ace) -> bool:
    """Return True iff earlier matches every packet that later matches."""
    if earlier.has_extra:
        return False
    if earlier.src is None or later.src is None or earlier.dst is None or later.dst is None:
        return False
    if earlier.src.version != later.src.version or earlier.dst.version != later.dst.version:
        return False
    if not _proto_subsumes(earlier.proto, later.proto):
        return False
    if not later.src.subnet_of(earlier.src):  # type: ignore[arg-type]
        return False
    if not later.dst.subnet_of(earlier.dst):  # type: ignore[arg-type]
        return False
    if not _port_subsumes(earlier.src_port, later.src_port):
        return False
    if not _port_subsumes(earlier.dst_port, later.dst_port):
        return False
    if earlier.zones_from or later.zones_from:
        if not _set_subsumes(earlier.zones_from, later.zones_from):
            return False
    if earlier.zones_to or later.zones_to:
        if not _set_subsumes(earlier.zones_to, later.zones_to):
            return False
    if earlier.apps or later.apps:
        if not _set_subsumes(earlier.apps, later.apps):
            return False
    if earlier.services or later.services:
        if not _set_subsumes(earlier.services, later.services):
            return False
    return True


_NARROWING_KEYWORDS = {
    "established", "dscp", "precedence", "tos", "fragments", "time-range",
    "ttl", "ack", "fin", "psh", "rst", "syn", "urg", "echo", "echo-reply",
    "unreachable", "time-exceeded", "reflect", "evaluate",
}


def _parse_cisco_ace(
    acl_name: str,
    line_no: int,
    text: str,
    is_standard: bool,
    is_asa: bool,
    objects: dict[str, IPNet] | None = None,
) -> Ace | None:
    toks = text.split()
    if not toks:
        return None
    idx = 0
    if toks[idx].isdigit():
        idx += 1
    if idx >= len(toks):
        return None
    if toks[idx].lower() == "remark":
        return None
    if toks[idx].lower() in ("extended", "standard"):
        is_standard = toks[idx].lower() == "standard"
        idx += 1
    if idx >= len(toks):
        return None
    action = toks[idx].lower()
    if action not in ("permit", "deny"):
        return None
    idx += 1

    if is_standard:
        src, idx, unmod = _consume_addr(toks, idx, is_asa, objects)
        rest = {t.lower() for t in toks[idx:]}
        has_extra = unmod or bool(rest & _NARROWING_KEYWORDS)
        return Ace(acl_name, line_no, action, "ip", src, _ANY_V4 if (src is None or src.version == 4) else _ANY_V6,
                   raw=text, has_extra=has_extra)

    if idx >= len(toks):
        return None
    proto = toks[idx].lower()
    idx += 1
    if proto in ("object", "object-group"):
        return None

    src, idx, unmod1 = _consume_addr(toks, idx, is_asa, objects)
    src_port, idx, unmod_p1 = _consume_port(toks, idx)
    dst, idx, unmod2 = _consume_addr(toks, idx, is_asa, objects)
    dst_port, idx, unmod_p2 = _consume_port(toks, idx)
    rest = {t.lower() for t in toks[idx:]}
    has_extra = unmod1 or unmod2 or unmod_p1 or unmod_p2 or bool(rest & _NARROWING_KEYWORDS)
    return Ace(acl_name, line_no, action, proto, src, dst, src_port, dst_port, raw=text, has_extra=has_extra)


def _extract_asa_objects(blocks: list[Block]) -> dict[str, IPNet]:
    objs: dict[str, IPNet] = {}
    for b in blocks:
        m = re.match(r"^object\s+network\s+(\S+)$", b.head.text)
        if not m:
            continue
        name = m.group(1)
        for ch in b.children:
            mh = re.match(r"^host\s+(\S+)$", ch.text)
            if mh:
                try:
                    ip = ipaddress.ip_address(mh.group(1))
                    objs[name] = ipaddress.ip_network(f"{ip}/{32 if ip.version == 4 else 128}", strict=False)
                except ValueError:
                    pass
                break
            ms = re.match(r"^subnet\s+(\S+)\s+(\S+)$", ch.text)
            if ms:
                net = _net_from_ip_and_mask(ms.group(1), ms.group(2), is_asa=True)
                if net is not None:
                    objs[name] = net
                break
    return objs


def _check_ace_list(c: Any, aces: list[Ace], label_prefix: str = "ACL") -> None:
    """Emit NET021 (shadowed) and NET022 (redundant) for an ordered list of ACEs."""
    for i, later in enumerate(aces):
        for earlier in aces[:i]:
            if ace_subsumes(earlier, later):
                if earlier.action != later.action:
                    who = f"rule '{later.rule_name}'" if later.rule_name else f"entry '{later.raw}'"
                    by = f"rule '{earlier.rule_name}'" if earlier.rule_name else f"line {earlier.line}"
                    c.add(
                        "NET021",
                        f"{label_prefix} '{later.acl_name}' {who} is shadowed by earlier {by} ({earlier.action} overrides {later.action}).",
                        later.line,
                    )
                else:
                    who = f"rule '{later.rule_name}'" if later.rule_name else f"entry '{later.raw}'"
                    by = f"rule '{earlier.rule_name}'" if earlier.rule_name else f"line {earlier.line}"
                    c.add(
                        "NET022",
                        f"{label_prefix} '{later.acl_name}' {who} is redundant with earlier {by}.",
                        later.line,
                    )
                break


def _is_permit_any_any(ace: Ace) -> bool:
    if ace.action != "permit" or ace.has_extra:
        return False
    if ace.proto not in ("ip", "any"):
        return False
    if ace.src not in (_ANY_V4, _ANY_V6) or ace.dst not in (_ANY_V4, _ANY_V6):
        return False
    if ace.src_port is not None or ace.dst_port is not None:
        return False
    return True


def analyze_cisco_acls(c: Any, is_asa: bool = False) -> None:
    """Analyze Cisco IOS / NX-OS / EOS / ASA ACLs for shadowing, redundancy, unused, and outside permit-any."""
    objects = _extract_asa_objects(c.blocks) if is_asa else {}
    acls: dict[str, tuple[int, list[Ace]]] = {}

    for b in c.blocks:
        m = re.match(r"^ip access-list\s+(?:(standard|extended)\s+)?(\S+)$", b.head.text)
        if m:
            kind = m.group(1) or "extended"
            name = m.group(2)
            first_line, entries = acls.setdefault(name, (b.head.no, []))
            for ch in b.children:
                ace = _parse_cisco_ace(name, ch.no, ch.text, kind == "standard", is_asa, objects)
                if ace is not None:
                    entries.append(ace)
            continue
        m = re.match(r"^access-list\s+(\S+)\s+(.*)$", b.head.text)
        if m:
            name, rest = m.group(1), m.group(2)
            is_std = False
            if name.isdigit():
                num = int(name)
                is_std = (1 <= num <= 99) or (1300 <= num <= 1999)
            elif rest.lower().startswith("standard "):
                is_std = True
            first_line, entries = acls.setdefault(name, (b.head.no, []))
            ace = _parse_cisco_ace(name, b.head.no, rest, is_std, is_asa, objects)
            if ace is not None:
                entries.append(ace)

    if not acls:
        return

    for name, (_, entries) in acls.items():
        _check_ace_list(c, entries, label_prefix="ACL")

    referenced: set[str] = set()
    outside_inbound_acls: list[tuple[str, str, int]] = []

    asa_outside_nameifs: set[str] = set()
    for b in c.blocks_matching(r"^interface\s+\S+"):
        iface = b.head.text.split()[1]
        desc = ""
        nameif = ""
        sec_level: int | None = None
        for ch in b.children:
            if ch.text.startswith("description "):
                desc = ch.text[12:]
            elif ch.text.startswith("nameif "):
                nameif = ch.text.split()[1]
            elif ch.text.startswith("security-level "):
                try:
                    sec_level = int(ch.text.split()[1])
                except ValueError:
                    pass
        is_untrust = bool(_UNTRUST_RX.search(iface) or _UNTRUST_RX.search(desc) or _UNTRUST_RX.search(nameif))
        if is_asa and sec_level == 0:
            is_untrust = True
        if nameif and is_untrust:
            asa_outside_nameifs.add(nameif.lower())

        for ch in b.children:
            m = re.match(r"^(?:ip access-group|ipv6 traffic-filter)\s+(\S+)(?:\s+(in|out))?", ch.text)
            if m:
                acl_ref = m.group(1)
                direction = m.group(2) or "in"
                referenced.add(acl_ref)
                if is_untrust and direction == "in":
                    outside_inbound_acls.append((acl_ref, nameif or iface, ch.no))

    for ln in c.lines:
        t = ln.text
        for pat in (
            r"^(?:ip |ipv6 )?access-class\s+(\S+)\s+(?:in|out)\b",
            r"^ip access-group\s+(\S+)\b",
            r"^access-group\s+(\S+)\s+(in|out)\s+interface\s+(\S+)",
            r"^snmp-server community\s+\S+(?:\s+view\s+\S+)?(?:\s+(?:ro|rw))?\s+(\S+)$",
            r"^snmp-server group\s+\S+.*\baccess\s+(\S+)",
            r"^ntp access-group\s+\S+\s+(\S+)",
            r"^ip nat\s+.*\blist\s+(\S+)",
            r"^match ip address\s+(\S+)",
            r"^match address\s+(\S+)",
            r"^match access-group(?:\s+name)?\s+(\S+)",
            r"^ip http access-class\s+(\S+)",
            r"^distribute-list\s+(\S+)\s+(?:in|out)",
            r"^neighbor\s+\S+\s+distribute-list\s+(\S+)\s+(?:in|out)",
        ):
            m = re.search(pat, t)
            if m:
                ref = m.group(1)
                if ref.lower() not in ("ro", "rw", "in", "out", "prefix-list", "route-map"):
                    referenced.add(ref)
                if pat.startswith("^access-group"):
                    direction = m.group(2)
                    if_name = m.group(3)
                    if direction == "in" and (if_name.lower() in asa_outside_nameifs or _UNTRUST_RX.search(if_name)):
                        outside_inbound_acls.append((ref, if_name, ln.no))

    for name, (first_line, _) in acls.items():
        if name not in referenced:
            c.add(
                "NET023",
                f"ACL '{name}' is defined but never applied to any interface, VTY, or service.",
                first_line,
            )

    seen_net024: set[tuple[str, int]] = set()
    for acl_name, iface_label, _ in outside_inbound_acls:
        if acl_name not in acls:
            continue
        _, entries = acls[acl_name]
        for ace in entries:
            if _is_permit_any_any(ace):
                key = (acl_name, ace.line)
                if key not in seen_net024:
                    seen_net024.add(key)
                    c.add(
                        "NET024",
                        f"Inbound ACL '{acl_name}' on untrusted interface '{iface_label}' permits all traffic ({ace.raw}).",
                        ace.line,
                    )


def analyze_junos_filters(c: Any, stmts: list[Line]) -> None:
    """Analyze JunOS firewall filters for shadowing, redundancy, unused filters, and untrusted permit-any."""
    filters: dict[str, dict[str, Any]] = {}
    filter_first_line: dict[str, int] = {}

    for ln in stmts:
        m = re.match(r"^firewall (?:family inet6? )?filter (\S+) term (\S+) (.*)$", ln.text)
        if not m:
            continue
        fname, tname, rest = m.group(1), m.group(2), m.group(3)
        filter_first_line.setdefault(fname, ln.no)
        terms = filters.setdefault(fname, {})
        t = terms.setdefault(tname, {
            "line": ln.no, "action": None, "src": [], "dst": [],
            "proto": None, "dst_port": None, "has_extra": False,
        })
        if rest.startswith("then accept"):
            t["action"] = "permit"
        elif rest.startswith(("then discard", "then reject")):
            t["action"] = "deny"
        elif rest.startswith("from source-address "):
            tok = rest.split()[2]
            try:
                t["src"].append(ipaddress.ip_network(tok, strict=False))
            except ValueError:
                t["has_extra"] = True
        elif rest.startswith("from destination-address "):
            tok = rest.split()[2]
            try:
                t["dst"].append(ipaddress.ip_network(tok, strict=False))
            except ValueError:
                t["has_extra"] = True
        elif rest.startswith("from protocol "):
            t["proto"] = rest.split()[2].lower()
        elif rest.startswith("from destination-port "):
            p = _parse_port_val(rest.split()[2])
            if p is not None:
                t["dst_port"] = (p, p)
            else:
                t["has_extra"] = True
        elif rest.startswith("from "):
            t["has_extra"] = True

    if not filters:
        return

    referenced: set[str] = set()
    outside_in: list[tuple[str, str]] = []
    iface_desc: dict[str, str] = {}
    for ln in stmts:
        md = re.match(r"^interfaces (\S+).*description (.*)$", ln.text)
        if md:
            iface_desc[md.group(1)] = md.group(2)
    for ln in stmts:
        mf = re.match(r"^interfaces (\S+) unit \d+ family inet6? filter (input|output)(?:-list)? (\S+)", ln.text)
        if mf:
            iface, direction, fname = mf.group(1), mf.group(2), mf.group(3)
            referenced.add(fname)
            if direction == "input" and (_UNTRUST_RX.search(iface) or _UNTRUST_RX.search(iface_desc.get(iface, ""))):
                outside_in.append((fname, iface))

    for fname, terms in filters.items():
        if fname not in referenced:
            c.add("NET023", f"Firewall filter '{fname}' is defined but never applied to any interface.",
                  filter_first_line[fname])
        aces: list[Ace] = []
        for tname, t in terms.items():
            if t["action"] is None:
                continue
            if len(t["src"]) > 1 or len(t["dst"]) > 1:
                continue
            src = t["src"][0] if t["src"] else _ANY_V4
            dst = t["dst"][0] if t["dst"] else _ANY_V4
            aces.append(Ace(
                acl_name=fname, line=t["line"], action=t["action"],
                proto=t["proto"] or "ip", src=src, dst=dst,
                dst_port=t["dst_port"], raw=f"term {tname}",
                has_extra=t["has_extra"], rule_name=tname,
            ))
        _check_ace_list(c, aces, label_prefix="Firewall filter")
        for bound_name, iface in outside_in:
            if bound_name == fname:
                for ace in aces:
                    if _is_permit_any_any(ace):
                        c.add(
                            "NET024",
                            f"Inbound firewall filter '{fname}' on untrusted interface '{iface}' accepts all traffic (term '{ace.rule_name}').",
                            ace.line,
                        )


def _panos_list(val: str) -> list[str]:
    v = val.strip()
    if v.startswith("[") and v.endswith("]"):
        return [tok.strip('"') for tok in v[1:-1].split() if tok.strip()]
    return [v.strip('"')]


def _panos_net(tok: str) -> IPNet | None:
    if tok.lower() == "any":
        return _ANY_V4
    try:
        if "/" in tok:
            return ipaddress.ip_network(tok, strict=False)
        ip = ipaddress.ip_address(tok)
        return ipaddress.ip_network(f"{ip}/{32 if ip.version == 4 else 128}", strict=False)
    except ValueError:
        return None


def analyze_panos_rulebase(c: Any, stmts: list[Line]) -> None:
    """Analyze Palo Alto PAN-OS set-format security rulebase for shadowing, redundancy, and untrust allow-any."""
    addr_objs: dict[str, IPNet] = {}
    for ln in stmts:
        m = re.match(r"^address\s+(\S+)\s+ip-netmask\s+(\S+)$", ln.text)
        if m:
            net = _panos_net(m.group(2))
            if net is not None:
                addr_objs[m.group(1)] = net

    rules: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for ln in stmts:
        m = re.match(r"^rulebase security rules (\S+) (\S+)\s*(.*)$", ln.text)
        if not m:
            continue
        rname, key, val = m.group(1), m.group(2), m.group(3).strip()
        if rname not in rules:
            order.append(rname)
            rules[rname] = {
                "line": ln.no, "from": set(), "to": set(),
                "source": [], "destination": [],
                "application": set(), "service": set(),
                "action": None, "disabled": False,
            }
        r = rules[rname]
        if key == "from":
            r["from"].update(_panos_list(val))
        elif key == "to":
            r["to"].update(_panos_list(val))
        elif key == "source":
            r["source"].extend(_panos_list(val))
        elif key == "destination":
            r["destination"].extend(_panos_list(val))
        elif key == "application":
            r["application"].update(_panos_list(val))
        elif key == "service":
            r["service"].update(_panos_list(val))
        elif key == "action":
            r["action"] = val.lower()
        elif key == "disabled" and val.lower() == "yes":
            r["disabled"] = True

    aces: list[Ace] = []
    for rname in order:
        r = rules[rname]
        if r["disabled"] or r["action"] not in ("allow", "deny", "drop", "reset-client", "reset-server", "reset-both"):
            continue
        action = "permit" if r["action"] == "allow" else "deny"
        srcs = r["source"] or ["any"]
        dsts = r["destination"] or ["any"]
        src_net = _panos_net(srcs[0]) if len(srcs) == 1 else None
        if src_net is None and len(srcs) == 1 and srcs[0] in addr_objs:
            src_net = addr_objs[srcs[0]]
        dst_net = _panos_net(dsts[0]) if len(dsts) == 1 else None
        if dst_net is None and len(dsts) == 1 and dsts[0] in addr_objs:
            dst_net = addr_objs[dsts[0]]

        ace = Ace(
            acl_name="security-rulebase",
            line=r["line"],
            action=action,
            proto="ip",
            src=src_net,
            dst=dst_net,
            raw=f"security rule {rname}",
            has_extra=(src_net is None or dst_net is None),
            zones_from=frozenset(z.lower() for z in r["from"]) or frozenset({"any"}),
            zones_to=frozenset(z.lower() for z in r["to"]) or frozenset({"any"}),
            apps=frozenset(a.lower() for a in r["application"]) or frozenset({"any"}),
            services=frozenset(s.lower() for s in r["service"]) or frozenset({"any"}),
            rule_name=rname,
        )
        aces.append(ace)

        from_untrust = any(_UNTRUST_RX.search(z) or z == "any" for z in ace.zones_from)
        if (
            action == "permit"
            and from_untrust
            and src_net == _ANY_V4
            and dst_net == _ANY_V4
            and ("any" in ace.apps or "any" in ace.services)
        ):
            c.add(
                "NET024",
                f"PAN-OS security rule '{rname}' permits unrestricted traffic from {sorted(ace.zones_from)} to {sorted(ace.zones_to)} (any/any).",
                r["line"],
            )

    _check_ace_list(c, aces, label_prefix="PAN-OS")

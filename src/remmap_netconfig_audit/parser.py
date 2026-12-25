"""Vendor detection and a small block model for network device configurations.

Everything here is offline and uses only the Python standard library.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

VENDORS = ["cisco-ios", "cisco-nxos", "arista-eos", "juniper-junos", "frr"]
VENDOR_CHOICES = ["auto"] + VENDORS

VENDOR_LABELS = {
    "cisco-ios": "Cisco IOS / IOS XE",
    "cisco-nxos": "Cisco NX-OS",
    "arista-eos": "Arista EOS",
    "juniper-junos": "Juniper JunOS",
    "frr": "FRRouting",
}


@dataclass
class Line:
    no: int
    indent: int
    text: str  # stripped text


@dataclass
class Block:
    head: Line
    children: list[Line] = field(default_factory=list)

    @property
    def lines(self) -> list[Line]:
        return [self.head] + self.children


def _strip_block_comments(text: str) -> str:
    # JunOS /* ... */ comments; keep line numbers stable.
    def repl(m: re.Match) -> str:
        return "\n" * m.group(0).count("\n")
    return re.sub(r"/\*.*?\*/", repl, text, flags=re.S)


def parse_lines(text: str, vendor: str) -> list[Line]:
    text = _strip_block_comments(text.replace("\r\n", "\n").replace("\r", "\n"))
    out: list[Line] = []
    for i, raw in enumerate(text.split("\n"), 1):
        expanded = raw.replace("\t", " ")
        s = expanded.strip()
        if not s:
            continue
        if vendor == "juniper-junos":
            if s.startswith("#"):
                continue
        else:
            if s.startswith("!") or (s.startswith("#") and vendor == "frr"):
                continue
        indent = len(expanded) - len(expanded.lstrip(" "))
        out.append(Line(i, indent, s))
    return out


def top_blocks(lines: list[Line]) -> list[Block]:
    """Group indentation-style configs into top-level blocks with their children."""
    blocks: list[Block] = []
    cur: Block | None = None
    for ln in lines:
        if ln.indent == 0 or cur is None:
            cur = Block(ln)
            blocks.append(cur)
        else:
            cur.children.append(ln)
    return blocks


_SET_PREFIXES = ("set ", "delete ", "deactivate ", "activate ", "edit ", "rename ", "insert ")


def detect_vendor(text: str) -> str:
    """Guess the vendor from configuration syntax. Returns a vendor id."""
    t = text.replace("\r\n", "\n")
    low = t.lower()
    scores = {v: 0 for v in VENDORS}

    set_lines = len(re.findall(r"(?m)^\s*(set|deactivate) \S", t))
    if set_lines >= 2:
        scores["juniper-junos"] += 5
    if re.search(r"(?m)^\s*(system|interfaces|protocols|routing-options|policy-options|firewall)\s*\{\s*$", t):
        scores["juniper-junos"] += 4
    if "junos" in low or re.search(r"(?m)^\s*version \d+\.\d+R\d", t):
        scores["juniper-junos"] += 3

    if re.search(r"(?mi)^\s*frr (version|defaults)\b", t) or "frrouting" in low:
        scores["frr"] += 6
    if re.search(r"(?m)^\s*(zebra|bgpd|ospfd|staticd|watchfrr)_options=", t):
        scores["frr"] += 4

    if re.search(r"(?m)^\s*(no )?feature \S+", t):
        scores["cisco-nxos"] += 4
    if "nx-os" in low or "nexus" in low:
        scores["cisco-nxos"] += 3
    if re.search(r"(?m)^\s*vrf context \S+", t):
        scores["cisco-nxos"] += 2

    if "terminattr" in low or "arista" in low:
        scores["arista-eos"] += 4
    if re.search(r"(?m)^\s*management api \S+", t):
        scores["arista-eos"] += 7
    if re.search(r"\bEOS-\d", t):
        scores["arista-eos"] += 4
    if re.search(r"(?m)^\s*daemon \S+", t):
        scores["arista-eos"] += 2

    if re.search(r"(?m)^\s*line vty\b", t):
        scores["cisco-ios"] += 2
    if re.search(r"(?m)^\s*(enable secret|service password-encryption|aaa new-model)\b", t):
        scores["cisco-ios"] += 2
    if re.search(r"(?m)^\s*version \d+\.\d+\s*$", t):
        scores["cisco-ios"] += 1

    best = max(VENDORS, key=lambda v: (scores[v], -VENDORS.index(v)))
    if scores[best] == 0:
        return "cisco-ios"
    return best


def junos_statements(lines: list[Line]) -> list[Line]:
    """Return JunOS configuration as flat 'set'-style statements with original line numbers.

    Handles both 'set ...' configs and hierarchical brace configs (including
    several statements on one line and ';' separated statements).
    """
    out: list[Line] = []
    stack: list[str] = []
    inactive = 0
    for ln in lines:
        s = ln.text
        if s.startswith(_SET_PREFIXES):
            if s.startswith("set "):
                out.append(Line(ln.no, 0, s[4:].rstrip(";").strip()))
            continue
        # Tokenize hierarchical syntax.
        tokens = re.findall(r'"[^"]*"|[{};]|[^\s{};"]+', s)
        buf: list[str] = []
        for tok in tokens:
            if tok == "{":
                stack.append(" ".join(buf))
                buf = []
            elif tok == "}":
                if buf and stack:
                    stmt = " ".join(stack + buf).strip()
                    if stmt:
                        out.append(Line(ln.no, 0, stmt))
                buf = []
                if stack:
                    stack.pop()
            elif tok == ";":
                stmt = " ".join(stack + buf).strip()
                if stmt:
                    out.append(Line(ln.no, 0, stmt))
                buf = []
            else:
                buf.append(tok)
        if buf and not s.endswith(("{", "}", ";")):
            # statement without trailing ';' (rare)
            stmt = " ".join(stack + buf).strip()
            if stmt:
                out.append(Line(ln.no, 0, stmt))
    del inactive
    return out

"""Render audit reports as text, JSON or SARIF 2.1.0."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from . import __version__
from .rules import RULES, SEVERITIES, Finding, sort_findings

INFO_URI = "https://github.com/remmapai/remmap-netconfig-audit"
_SARIF_LEVEL = {"error": "error", "warning": "warning", "info": "note"}


def build_report(files: list[dict[str, Any]], findings: list[Finding]) -> dict[str, Any]:
    findings = sort_findings(findings)
    sev = Counter(f.severity for f in findings)
    by_rule = Counter(f.rule_id for f in findings)
    summary: dict[str, Any] = {"files": len(files)}
    for s in SEVERITIES:
        summary[s] = sev.get(s, 0)
    summary["findings"] = len(findings)
    return {
        "tool": "remmap-netconfig-audit",
        "version": __version__,
        "offline": True,
        "summary": summary,
        "by_rule": dict(sorted(by_rule.items())),
        "files": files,
        "findings": [f.to_dict() for f in findings],
    }


def render_text(rep: dict[str, Any]) -> str:
    s = rep["summary"]
    lines = ["remmap-netconfig-audit %s: files=%d, findings=%d, error=%d, warning=%d, info=%d" % (
        rep["version"], s["files"], s["findings"], s["error"], s["warning"], s["info"])]
    for f in rep["files"]:
        lines.append("  %s: vendor=%s, findings=%d" % (f["path"], f.get("vendor") or "unknown", f.get("findings", 0)))
    for f in rep["findings"]:
        loc = f["path"] + (":%d" % f["line"] if f.get("line") else "")
        lines.append("%s: %-7s %s %s" % (loc, f["severity"].upper(), f["rule_id"], f["message"]))
    return "\n".join(lines) + "\n"


def to_sarif(rep: dict[str, Any]) -> dict[str, Any]:
    rules = []
    for rid, meta in RULES.items():
        rules.append({
            "id": rid,
            "name": meta["title"].replace(" ", "").replace("/", "").replace("(", "").replace(")", ""),
            "shortDescription": {"text": meta["title"]},
            "fullDescription": {"text": meta["help"]},
            "help": {"text": meta["help"]},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(meta["severity"], "warning")},
        })
    index = {rid: i for i, rid in enumerate(RULES)}
    results = []
    for f in rep["findings"]:
        phys: dict[str, Any] = {"artifactLocation": {"uri": f["path"] or "."}}
        if f.get("line"):
            phys["region"] = {"startLine": f["line"]}
        results.append({
            "ruleId": f["rule_id"],
            "ruleIndex": index.get(f["rule_id"], 0),
            "level": _SARIF_LEVEL.get(f["severity"], "warning"),
            "message": {"text": f["message"]},
            "locations": [{"physicalLocation": phys}],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "remmap-netconfig-audit", "version": __version__,
                                "informationUri": INFO_URI, "rules": rules}},
            "results": results,
            "invocations": [{"executionSuccessful": True}],
        }],
    }


def render(rep: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(rep, indent=2, sort_keys=True) + "\n"
    if fmt == "sarif":
        return json.dumps(to_sarif(rep), indent=2, sort_keys=True) + "\n"
    return render_text(rep)

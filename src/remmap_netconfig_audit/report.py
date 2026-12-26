"""Render audit reports as text, JSON or SARIF 2.1.0."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from . import __version__
from .cis import get_pqc_standards
from .rules import RULES, SEVERITIES, Finding, sort_findings

INFO_URI = "https://github.com/remmapai/remmap-netconfig-audit"
_SARIF_LEVEL = {"error": "error", "warning": "warning", "info": "note"}


def build_report(
    files: list[dict[str, Any]],
    findings: list[Finding],
    *,
    suppressed_baseline: int = 0,
    suppressed_ignore: int = 0,
) -> dict[str, Any]:
    findings = sort_findings(findings)
    sev = Counter(f.severity for f in findings)
    by_rule = Counter(f.rule_id for f in findings)
    summary: dict[str, Any] = {"files": len(files)}
    for s in SEVERITIES:
        summary[s] = sev.get(s, 0)
    summary["findings"] = len(findings)
    if suppressed_baseline:
        summary["suppressed_baseline"] = suppressed_baseline
    if suppressed_ignore:
        summary["suppressed_ignore"] = suppressed_ignore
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
    extra_sup = ""
    if s.get("suppressed_baseline") or s.get("suppressed_ignore"):
        extra_sup = ", suppressed=%d" % (s.get("suppressed_baseline", 0) + s.get("suppressed_ignore", 0))
    lines = ["remmap-netconfig-audit %s: files=%d, findings=%d, error=%d, warning=%d, info=%d%s" % (
        rep["version"], s["files"], s["findings"], s["error"], s["warning"], s["info"], extra_sup)]
    for f in rep["files"]:
        lines.append("  %s: vendor=%s, findings=%d" % (f["path"], f.get("vendor") or "unknown", f.get("findings", 0)))
    for f in rep["findings"]:
        loc = f["path"] + (":%d" % f["line"] if f.get("line") else "")
        lines.append("%s: %-7s %s %s" % (loc, f["severity"].upper(), f["rule_id"], f["message"]))
    diffs = rep.get("remediation_diffs")
    if diffs:
        lines.append("")
        lines.append("--- Proposed Vendor Remediation Diffs ---")
        for _, diff_text in sorted(diffs.items()):
            lines.append(diff_text.rstrip("\n"))
    return "\n".join(lines) + "\n"


def to_sarif(rep: dict[str, Any]) -> dict[str, Any]:
    rules = []
    for rid, meta in RULES.items():
        rule_obj: dict[str, Any] = {
            "id": rid,
            "name": meta["title"].replace(" ", "").replace("/", "").replace("(", "").replace(")", "").replace("-", ""),
            "shortDescription": {"text": meta["title"]},
            "fullDescription": {"text": meta["help"]},
            "help": {"text": meta["help"]},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(meta["severity"], "warning")},
        }
        stds = get_pqc_standards(rid)
        if stds:
            rule_obj["properties"] = {"tags": ["pqc", "cryptography"] + stds}
        rules.append(rule_obj)
    index = {rid: i for i, rid in enumerate(RULES)}
    results = []
    for f in rep["findings"]:
        phys: dict[str, Any] = {"artifactLocation": {"uri": f["path"] or "."}}
        if f.get("line"):
            phys["region"] = {"startLine": f["line"]}
        res: dict[str, Any] = {
            "ruleId": f["rule_id"],
            "ruleIndex": index.get(f["rule_id"], 0),
            "level": _SARIF_LEVEL.get(f["severity"], "warning"),
            "message": {"text": f["message"]},
            "locations": [{"physicalLocation": phys}],
        }
        props: dict[str, Any] = {}
        if f.get("cis_controls"):
            props["cisControls"] = f["cis_controls"]
        if f.get("standards"):
            props["standards"] = f["standards"]
        if f.get("vendor"):
            props["vendor"] = f["vendor"]
        if f.get("fingerprint"):
            res["partialFingerprints"] = {"remmap/v1": f["fingerprint"]}
        if props:
            res["properties"] = props
        if f.get("remediation"):
            start_line = f.get("line") or 1
            res["fixes"] = [{
                "description": {"text": f"Apply vendor remediation snippet for {f['rule_id']}"},
                "artifactChanges": [{
                    "artifactLocation": {"uri": f["path"] or "."},
                    "replacements": [{
                        "deletedRegion": {"startLine": start_line, "startColumn": 1, "endLine": start_line, "endColumn": 1},
                        "insertedContent": {"text": f["remediation"] + "\n"},
                    }],
                }],
            }]
        results.append(res)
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

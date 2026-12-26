"""High-level audit entry points."""

from __future__ import annotations

import os
from typing import Any

from .audit import audit_text
from .baseline import apply_suppressions, changed_files_since, load_baseline, load_ignores, write_baseline
from .cis import build_remediation_diff
from .inputs import load_paths
from .parser import VENDORS
from .report import build_report
from .rules import Finding


class VendorError(ValueError):
    pass


def check_vendor(vendor: str) -> str:
    if vendor != "auto" and vendor not in VENDORS:
        raise VendorError("unknown vendor '%s' (choose from: auto, %s)" % (vendor, ", ".join(VENDORS)))
    return vendor


def audit_paths(
    paths: list[str],
    vendor: str = "auto",
    *,
    baseline: str | None = None,
    write_baseline_path: str | None = None,
    ignore_file: str | None = None,
    changed_since: str | None = None,
    fix: bool = False,
) -> dict[str, Any]:
    check_vendor(vendor)
    loaded = load_paths(paths)
    if changed_since is not None:
        changed = changed_files_since(changed_since)
        loaded = [item for item in loaded if item.path == "<stdin>" or os.path.realpath(item.path) in changed]

    files: list[dict[str, Any]] = []
    findings: list[Finding] = []
    raw_texts: dict[str, str] = {}
    for item in loaded:
        if item.error is not None:
            f = Finding("NET000", item.path, "Input rejected: %s." % item.error)
            findings.append(f)
            files.append({"path": item.path, "vendor": None, "findings": 1, "error": item.error})
            continue
        text = item.text or ""
        raw_texts[item.path] = text
        detected, found = audit_text(text, item.path, vendor)
        findings.extend(found)
        files.append({"path": item.path, "vendor": detected, "findings": len(found)})

    if write_baseline_path is not None:
        write_baseline(write_baseline_path, [f for f in findings if f.rule_id != "NET000"])

    baseline_fps = load_baseline(baseline) if baseline is not None else None
    ignores = load_ignores(ignore_file) if ignore_file is not None else None
    sup_base = 0
    sup_ign = 0
    if baseline_fps is not None or ignores is not None:
        findings, sup_base, sup_ign = apply_suppressions(findings, baseline_fps, ignores)
        counts: dict[str, int] = {}
        for f in findings:
            counts[f.path] = counts.get(f.path, 0) + 1
        for fmeta in files:
            if "error" not in fmeta:
                fmeta["findings"] = counts.get(fmeta["path"], 0)

    rep = build_report(files, findings, suppressed_baseline=sup_base, suppressed_ignore=sup_ign)
    if fix:
        diffs: dict[str, str] = {}
        by_path: dict[str, list[dict[str, Any]]] = {}
        for fd in rep["findings"]:
            by_path.setdefault(fd["path"], []).append(fd)
        for p, text in raw_texts.items():
            d = build_remediation_diff(p, text, by_path.get(p, []))
            if d:
                diffs[p] = d
        rep["remediation_diffs"] = diffs
    return rep


def audit_config_text(
    text: str,
    vendor: str = "auto",
    name: str = "<config>",
    *,
    fix: bool = False,
) -> dict[str, Any]:
    check_vendor(vendor)
    detected, found = audit_text(text, name, vendor)
    rep = build_report([{"path": name, "vendor": detected, "findings": len(found)}], found)
    if fix:
        d = build_remediation_diff(name, text, rep["findings"])
        rep["remediation_diffs"] = {name: d} if d else {}
    return rep

"""High-level audit entry points."""

from __future__ import annotations

from typing import Any

from .audit import audit_text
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


def audit_paths(paths: list[str], vendor: str = "auto") -> dict[str, Any]:
    check_vendor(vendor)
    files: list[dict[str, Any]] = []
    findings: list[Finding] = []
    for item in load_paths(paths):
        if item.error is not None:
            f = Finding("NET000", item.path, "Input rejected: %s." % item.error)
            findings.append(f)
            files.append({"path": item.path, "vendor": None, "findings": 1, "error": item.error})
            continue
        detected, found = audit_text(item.text or "", item.path, vendor)
        findings.extend(found)
        files.append({"path": item.path, "vendor": detected, "findings": len(found)})
    return build_report(files, findings)


def audit_config_text(text: str, vendor: str = "auto", name: str = "<config>") -> dict[str, Any]:
    check_vendor(vendor)
    detected, found = audit_text(text, name, vendor)
    return build_report([{"path": name, "vendor": detected, "findings": len(found)}], found)

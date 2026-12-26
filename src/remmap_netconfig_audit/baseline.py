"""Baselines, ignore files, and git --changed-since filtering for remmap-netconfig-audit."""

from __future__ import annotations

import fnmatch
import json
import os
import subprocess

from .rules import Finding


def write_baseline(path: str, findings: list[Finding]) -> None:
    entries = []
    seen: set[str] = set()
    for f in findings:
        fp = f.fingerprint
        if fp in seen:
            continue
        seen.add(fp)
        entries.append({
            "fingerprint": fp,
            "rule_id": f.rule_id,
            "path": os.path.normpath(f.path).replace("\\", "/"),
            "vendor": f.vendor,
            "message": f.message,
        })
    payload = {
        "version": 1,
        "tool": "remmap-netconfig-audit",
        "entries": entries,
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, sort_keys=True)
        fh.write("\n")


def load_baseline(path: str) -> set[str]:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        raise ValueError(f"invalid baseline file format: {path}")
    return {str(e["fingerprint"]) for e in data["entries"] if isinstance(e, dict) and "fingerprint" in e}


def load_ignores(path: str) -> tuple[set[str], list[tuple[str, str]], set[str]]:
    """Parse an ignore file.

    Supported non-comment lines:
      NET015                   -> ignore rule globally
      NET023:examples/*.cfg    -> ignore rule on matching path/glob
      fp:<16-hex-fingerprint>  -> ignore specific finding fingerprint
    """
    global_rules: set[str] = set()
    scoped_rules: list[tuple[str, str]] = []
    fingerprints: set[str] = set()
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if line.startswith("fp:"):
                fingerprints.add(line[3:].strip())
            elif ":" in line:
                rid, pat = line.split(":", 1)
                scoped_rules.append((rid.strip(), pat.strip().replace("\\", "/")))
            else:
                global_rules.add(line)
    return global_rules, scoped_rules, fingerprints


def apply_suppressions(
    findings: list[Finding],
    baseline_fps: set[str] | None = None,
    ignores: tuple[set[str], list[tuple[str, str]], set[str]] | None = None,
) -> tuple[list[Finding], int, int]:
    """Filter findings against baseline fingerprints and ignore rules.

    Returns (kept_findings, suppressed_by_baseline, suppressed_by_ignore).
    """
    kept: list[Finding] = []
    sup_base = 0
    sup_ign = 0
    g_rules, s_rules, ign_fps = ignores if ignores is not None else (set(), [], set())

    for f in findings:
        fp = f.fingerprint
        if baseline_fps and fp in baseline_fps:
            sup_base += 1
            continue
        if fp in ign_fps or f.rule_id in g_rules:
            sup_ign += 1
            continue
        norm_path = os.path.normpath(f.path).replace("\\", "/")
        if any(
            rid == f.rule_id and (fnmatch.fnmatch(norm_path, pat) or fnmatch.fnmatch(os.path.basename(norm_path), pat))
            for rid, pat in s_rules
        ):
            sup_ign += 1
            continue
        kept.append(f)
    return kept, sup_base, sup_ign


def changed_files_since(git_ref: str, cwd: str | None = None) -> set[str]:
    """Return realpaths of files added, copied, modified, or renamed since git_ref."""
    proc = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise ValueError(f"--changed-since requires a git repository: {proc.stderr.strip() or 'not a git repo'}")
    repo_root = proc.stdout.strip()
    diff = subprocess.run(
        ["git", "diff", "--name-only", "--diff-filter=ACMR", git_ref],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if diff.returncode != 0:
        raise ValueError(f"git diff failed for ref '{git_ref}': {diff.stderr.strip()}")
    out: set[str] = set()
    for rel in diff.stdout.splitlines():
        rel = rel.strip()
        if rel:
            out.add(os.path.realpath(os.path.join(repo_root, rel)))
    return out

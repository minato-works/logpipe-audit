"""SARIF 2.1.0 output for logpipe-audit findings.

Target consumer is GitHub code scanning (upload-sarif) and other SARIF
viewers, so the log is self-contained: rule metadata is emitted for every
rule that fired, each result carries its own level (the same rule can fire
at different severities depending on context, e.g. placeholder downgrades),
and a stable partialFingerprint lets the host deduplicate across runs.

Findings are component-level, not line-level: the parsers do not track line
numbers, so locations point at the audited file (region startLine 1) and
carry the component as a logical location instead of inventing a line.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from urllib.parse import quote

from . import __version__

SARIF_SCHEMA = ("https://json.schemastore.org/sarif-2.1.0.json")

# logpipe-audit severity -> SARIF level. info is "note", not "none": "none"
# means severity does not apply (kind != fail) and hosts may not surface
# it as an alert at all. No security-severity by default: silent log loss
# is a reliability problem, and dressing it as a security score would
# mislead the Security tab (checked against GitHub SARIF docs 2026-12-22).
_LEVEL = {"high": "error", "medium": "warning", "low": "note",
          "info": "note"}
_PROBLEM_SEVERITY = {"high": "error", "medium": "warning",
                     "low": "recommendation", "info": "recommendation"}


def _fingerprint(finding, uri: str) -> str:
    # Title/message/severity deliberately excluded: rewording a finding
    # must not reopen every alert. Component + rule + file identify it.
    raw = "\x1f".join(["logpipe-audit/v1", finding.rule, uri,
                        finding.component or ""])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _repo_root(start: Path):
    for d in (start, *start.parents):
        if (d / ".git").exists():
            return d
    return None


def _normalize_uri(path) -> str:
    # GitHub code scanning reads a relative uri as relative to the
    # repository root, and converts an absolute uri only when a source
    # root is supplied (checkout_path / checkout_uri /
    # invocations[].workingDirectory.uri) with a matching URI scheme.
    # A bare absolute path like /home/runner/work/.../vector.yaml has
    # no scheme and no source root here, so alerts would not map to a
    # committed file. Relativize absolute paths against the repo root
    # (falling back to cwd) when the file is under it; that also keeps
    # the fingerprint stable across machines. Relative paths are left
    # as given, so existing fingerprints do not change. Percent-encode
    # characters a URI cannot carry raw (spaces, #, ...).
    uri = str(path).replace("\\", "/")
    p = Path(uri)
    if p.is_absolute():
        p = Path(os.path.normpath(p))
        cwd = Path.cwd()
        base = _repo_root(cwd) or cwd
        try:
            uri = p.relative_to(base).as_posix()
        except ValueError:
            uri = p.as_posix()
    while uri.startswith("./"):
        uri = uri[2:]
    return quote(uri, safe="/._-~")


def _rule_metadata(findings) -> list[dict]:
    rules: dict[str, dict] = {}
    for f in findings:
        if f.rule in rules:
            continue
        rule: dict = {
            "id": f.rule,
            "name": f.rule,
            # English catalogue title: SARIF viewers (GitHub code
            # scanning) are the English-facing surface.
            "shortDescription": {"text": f.title_en},
            # English why/fix from the catalogue (every rule has
            # one); Japanese detail/fix is only a fallback.
            "fullDescription": {"text": f.why_en or f.detail},
            "help": ({"text": f"{f.why_en}\n\nfix: {f.fix_en}",
                      "markdown": (f"{f.why_en}\n\n**fix:** {f.fix_en}"
                                   + ("\n\nsource: "
                                      + " / ".join(f.source_urls)
                                      if f.source_urls else ""))}
                     if f.why_en else
                     {"text": f"{f.detail}\n\n修正: {f.fix}",
                      "markdown": (f"{f.detail}\n\n**修正:** {f.fix}"
                                   + (f"\n\n出典: {f.source}"
                                      if f.source else ""))}),
            "defaultConfiguration": {"level": _LEVEL[f.severity]},
            "properties": {
                "tags": ["reliability", "correctness", "silent-loss",
                         "log-pipeline"],
                "precision": "high",
                "problem.severity": _PROBLEM_SEVERITY[f.severity],
            },
        }
        if f.source_url:
            # source itself mixes Japanese notes after the URL;
            # helpUri must be the bare URL.
            rule["helpUri"] = f.source_url
        rules[f.rule] = rule
    return [rules[k] for k in sorted(rules)]


def to_sarif(findings, files, kind: str = "") -> dict:
    """Build a SARIF 2.1.0 log dict from audit findings.

    `files` are the audited paths as given on the command line. A
    finding with a known originating file (Finding.file) anchors to
    that file; the rest fall back to the first argument, since a
    merged audit cannot always attribute a component to one file.
    """
    default_uri = _normalize_uri(files[0]) if files else "config"
    rules = _rule_metadata(findings)
    rule_index = {r["id"]: i for i, r in enumerate(rules)}
    seen: dict[str, int] = {}
    results = []
    for f in findings:
        uri = (_normalize_uri(f.file) if getattr(f, "file", "")
               else default_uri)
        message = (f"{f.title_en} — {f.why_en} fix: {f.fix_en}"
                   if f.why_en else
                   f"{f.title} — {f.detail} 修正: {f.fix}")
        if f.component:
            message = f"[{f.component}] {message}"
        location: dict = {
            "physicalLocation": {
                "artifactLocation": {"uri": uri},
                "region": {"startLine": 1},
            },
        }
        if f.component:
            location["logicalLocations"] = [{
                "name": f.component,
                "kind": "resource",
            }]
        fp = _fingerprint(f, uri)
        seen[fp] = seen.get(fp, 0) + 1
        result: dict = {
            "ruleId": f.rule,
            "ruleIndex": rule_index[f.rule],
            "level": _LEVEL[f.severity],
            "kind": "fail",
            "message": {"text": message},
            "locations": [location],
            "partialFingerprints": {
                # GitHub code scanning reads primaryLocationLineHash
                # only; without it, line-1 locations would all hash
                # alike. Occurrence suffix disambiguates same
                # rule+component findings.
                "primaryLocationLineHash": f"{fp}:{seen[fp]}",
                "logpipe-audit/v1": fp,
            },
            "properties": {
                "severity": f.severity,
                "component": f.component,
                # SARIF is the English-facing surface: bare URL
                # and version range, no Japanese notes.
                "source": " / ".join(f.source_urls) or f.source,
                "applies_to": f.applies_to.split("（")[0].strip(),
            },
        }
        results.append(result)
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "logpipe-audit",
                    "semanticVersion": __version__,
                    "informationUri":
                        "https://github.com/minato-works/logpipe-audit",
                    "rules": rules,
                },
            },
            "automationDetails": {"id": "logpipe-audit/"},
            "results": results,
            "properties": {"kind": kind, "files": [str(p) for p in files]},
        }],
    }

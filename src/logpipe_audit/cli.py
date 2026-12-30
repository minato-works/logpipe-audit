"""logpipe-audit CLI.

  logpipe-audit audit <config> [<config> ...] [--json | --sarif]
                  [--format text|json|sarif|errorformat]
                  [--kind vector|fluent-bit]
                  [--fail-on high|medium|low|info]
                  [--config .logpipe-audit.yaml] [--no-config]
                  [--show-suppressed] [--lang ja|en]
  logpipe-audit rules [--lang ja|en]
  logpipe-audit tolerance <config> [<config> ...]
                      (--rate-mib-per-min N |
                       --events-per-sec N --avg-event-bytes N)
                      [--json] [--kind vector|fluent-bit]
                      [--lang ja|en]

<config> may be a directory (all config files under it, recursive).
Several files are audited as one merged configuration, the way
`vector --config a --config b` merges them; Fluent Bit @INCLUDE /
YAML includes: are followed recursively. An include that cannot be
resolved is a high-severity G002 finding, so CI does not pass on an
incomplete audit.

Intentional configurations can be suppressed with a committed
.logpipe-audit.yaml (auto-detected in the current directory, --config to
point elsewhere, --no-config to ignore it): each entry names a rule,
optionally one component, a mandatory reason, and an optional expiry
date. Suppressed findings are excluded from the exit code and from
SARIF, counted in text/JSON output, and listed with
--show-suppressed. A malformed config (unknown rule, missing reason)
is an error (exit 2), never a silent no-op.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import math
import re
import sys
from collections import Counter
from pathlib import Path
from . import __version__
from .audit import (audit_files, expand_config_paths,
                    include_closure_paths, tolerance_files)
from .sarif import to_sarif
from .suppress import (SuppressionError, apply_suppressions,
                       parse_suppressions)

SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def _default_lang(env=None) -> str:
    """Report language when --lang is omitted.

    Follows the POSIX locale environment (LC_ALL, then LC_MESSAGES,
    then LANG, then LANGUAGE): a Japanese locale gets Japanese,
    any other set locale (en_US, C.UTF-8 in CI containers, ...)
    gets English, and no locale at all keeps the historical
    Japanese default so existing Japanese users on locale-less
    shells (e.g. Windows) see no change. An explicit --lang
    always wins over this.
    """
    import os
    env = os.environ if env is None else env
    for key in ("LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"):
        value = (env.get(key) or "").strip()
        if value:
            first = value.split(":")[0].lower()
            return "ja" if first.startswith("ja") else "en"
    return "ja"


def _stdin_bytes(configs):
    # Read stdin once, only when "-" is named, so normal runs never
    # block on a terminal. Duplicate "-" is de-duplicated downstream.
    if "-" not in configs:
        return None
    return sys.stdin.buffer.read()


def _fmt_minutes(minutes, lang: str = "ja") -> str:
    if lang == "en":
        if minutes is None:
            return "not computable"
        if minutes < 1:
            return f"about {minutes * 60:.0f} seconds"
        if minutes < 120:
            return f"about {minutes:.1f} minutes"
        return f"about {minutes / 60:.1f} hours"
    if minutes is None:
        return "計算不可"
    if minutes < 1:
        return f"約{minutes * 60:.0f}秒"
    if minutes < 120:
        return f"約{minutes:.1f}分"
    return f"約{minutes / 60:.1f}時間"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="logpipe-audit",
        description="Silent-loss audit for log pipeline configs",
        epilog="exit codes: 0 = no findings at or above --fail-on, "
               "1 = findings at or above --fail-on (including G002 "
               "incomplete audit), 2 = usage or suppression-config error")
    p.add_argument("--version", action="version",
                   version=f"logpipe-audit {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit", help="audit a Vector / Fluent Bit config file")
    a.add_argument("config", nargs="+",
                   help="config file(s) or directory; - reads stdin "
                   "(e.g. helm template | audit -)")
    a.add_argument("--json", action="store_true",
                   help="emit JSON (shortcut for --format json)")
    a.add_argument("--sarif", action="store_true",
                   help="emit SARIF 2.1.0 (GitHub code scanning)")
    a.add_argument("--format", choices=["text", "json", "sarif", "errorformat"],
                   default=None, dest="format",
                   help="output format (default: text; do not combine "
                        "with --json/--sarif)")
    a.add_argument("--kind", choices=["vector", "fluent-bit"], default=None,
                   help="config kind (default: auto-detect)")
    a.add_argument("--fail-on", choices=["high", "medium", "low", "info"],
                   default="high",
                   help="lowest severity that makes the exit code 1 "
                        "(default: high)")
    a.add_argument("--config", dest="suppress_config", default=None,
                   help="suppression config (default: .logpipe-audit.yaml "
                        "in the current directory, if present)")
    a.add_argument("--no-config", action="store_true",
                   help="do not auto-detect .logpipe-audit.yaml")
    a.add_argument("--show-suppressed", action="store_true",
                   help="list suppressed findings with their reasons")
    a.add_argument("--lang", choices=["ja", "en"], default=None,
                   help="report language (default: from locale "
                        "env; ja locale or unset = ja, "
                        "otherwise en; en prints "
                        "the English rule title, component and "
                        "source URL, plus an English why/fix "
                        "for every rule)")
    a.add_argument("--output", default=None, metavar="PATH",
                   help="write the report to PATH instead of stdout "
                        "(e.g. SARIF for MegaLinter cli_sarif_args); "
                        "exit code is unchanged")
    t = sub.add_parser("tolerance",
                       help="estimate how long buffers absorb inflow during a destination outage")
    t.add_argument("config", nargs="+",
                   help="config file(s) or directory; - reads stdin")
    t.add_argument("--json", action="store_true", help="emit JSON")
    t.add_argument("--kind", choices=["vector", "fluent-bit"], default=None,
                   help="config kind (default: auto-detect)")
    t.add_argument("--rate-mib-per-min", type=float, default=None,
                   help="inflow rate in MiB per minute")
    t.add_argument("--events-per-sec", type=float, default=None,
                   help="inflow rate in events per second "
                        "(with --avg-event-bytes)")
    t.add_argument("--avg-event-bytes", type=float, default=None,
                   help="average event size in bytes "
                        "(with --events-per-sec)")
    t.add_argument("--lang", choices=["ja", "en"], default=None,
                   help="report language (default: from "
                        "locale env, as in audit)")
    r = sub.add_parser("rules",
                       help="list every rule ID with its title")
    r.add_argument("--lang", choices=["ja", "en"], default="en",
                   help="title language (default: en; ja lists "
                        "the English catalogue too, since "
                        "Japanese titles live in README.md)")
    args = p.parse_args(argv)
    if getattr(args, "lang", None) is None:
        args.lang = _default_lang()

    if args.cmd == "rules":
        from .catalog import RULE_TITLES_EN
        for rule in sorted(RULE_TITLES_EN):
            print(f"{rule}  {RULE_TITLES_EN[rule]}")
        return 0

    if args.cmd == "tolerance":
        en = args.lang == "en"
        rate_given = args.rate_mib_per_min is not None
        events_given = (args.events_per_sec is not None
                        or args.avg_event_bytes is not None)
        if rate_given and events_given:
            t.error("do not combine --rate-mib-per-min with "
                    "--events-per-sec / --avg-event-bytes" if en else
                    "--rate-mib-per-min と --events-per-sec / "
                    "--avg-event-bytes は併用できない")
        if rate_given:
            if not math.isfinite(args.rate_mib_per_min) \
                    or args.rate_mib_per_min <= 0:
                t.error("--rate-mib-per-min must be positive" if en
                        else "--rate-mib-per-min は正の値が必要")
            bytes_per_minute = args.rate_mib_per_min * 1024**2
        elif args.events_per_sec is not None \
                and args.avg_event_bytes is not None:
            if not (math.isfinite(args.events_per_sec)
                    and math.isfinite(args.avg_event_bytes)) \
                    or args.events_per_sec <= 0 \
                    or args.avg_event_bytes <= 0:
                t.error("--events-per-sec and --avg-event-bytes "
                        "must be positive" if en else
                        "--events-per-sec と --avg-event-bytes は"
                        "正の値が必要")
            bytes_per_minute = args.events_per_sec * args.avg_event_bytes * 60
        else:
            t.error("one of --rate-mib-per-min or "
                    "--events-per-sec + --avg-event-bytes is "
                    "required" if en else
                    "--rate-mib-per-min か --events-per-sec + "
                    "--avg-event-bytes が必要")
        try:
            kind, rows = tolerance_files(
                args.config, bytes_per_minute, args.kind,
                stdin_bytes=_stdin_bytes(args.config),
                lang=args.lang)
        except (OSError, ValueError) as e:
            print(f"logpipe-audit: tolerance error: {e}" if en else
                  f"logpipe-audit: toleranceエラー: {e}", file=sys.stderr)
            return 2
        if args.json:
            if en:
                rows = [{**r, "note": r.get("note_en", r["note"]),
                         "note_ja": r["note"]} for r in rows]
            print(json.dumps({"kind": kind, "files": args.config,
                              "bytes_per_minute": bytes_per_minute,
                              "buffers": rows}, ensure_ascii=False, indent=2))
        elif en:
            print(f"logpipe-audit tolerance: {', '.join(args.config)} "
                  f"(kind={kind}, inflow "
                  f"{bytes_per_minute / 1024**2:.2f} MiB/min)")
            if not rows:
                print("  no component with a buffer was found")
            for r in rows:
                cap = (f"{r['capacity_bytes'] / 1024**2:.0f}MiB"
                       if r["capacity_bytes"] is not None
                       else "unknown")
                endure = (f"withstands a destination outage for "
                          f"{_fmt_minutes(r['minutes'], 'en')}"
                          if r["minutes"] is not None else
                          "endurance is not computable")
                print(f"  {r['component']} [{r['buffer']}] "
                      f"effective capacity {cap} -> {endure}")
                print(f"      {r.get('note_en', r['note'])}")
        else:
            print(f"logpipe-audit tolerance: {', '.join(args.config)} "
                  f"(kind={kind}, "
                  f"流入 {bytes_per_minute / 1024**2:.2f} MiB/分)")
            if not rows:
                print("  バッファを持つコンポーネントが見つからない")
            for r in rows:
                cap = (f"{r['capacity_bytes'] / 1024**2:.0f}MiB"
                       if r["capacity_bytes"] is not None else "不明")
                endure = (f"送信先障害に{_fmt_minutes(r['minutes'])}耐える"
                          if r["minutes"] is not None else "耐久時間は計算不可")
                print(f"  {r['component']} [{r['buffer']}] 実効容量 {cap} → {endure}")
                print(f"      {r['note']}")
        return 0

    if sum([args.json, args.sarif, args.format is not None]) > 1:
        a.error("do not combine --json / --sarif / --format "
                "(pick one output format)"
                if args.lang == "en" else
                "--json / --sarif / --format は併用できない"
                "（出力形式は1つだけ指定する）")
    kind, findings = audit_files(
        args.config, args.kind,
        stdin_bytes=_stdin_bytes(args.config), lang=args.lang)
    findings.sort(key=lambda f: SEV_ORDER[f.severity])

    suppressions = []
    config_path = args.suppress_config
    if config_path is None and not args.no_config \
            and (Path(".logpipe-audit.yaml").is_file() or Path(".pipewatch.yaml").is_file()):
        config_path = (".logpipe-audit.yaml" if Path(".logpipe-audit.yaml").is_file() else ".pipewatch.yaml")
    if config_path is not None:
        try:
            suppressions = parse_suppressions(
                Path(config_path).read_text(encoding="utf-8-sig"),
                config_path, lang=args.lang)
        except (OSError, SuppressionError) as e:
            print(f"logpipe-audit: suppression config error: {e}"
                  if args.lang == "en" else
                  f"logpipe-audit: 抑制設定エラー: {e}", file=sys.stderr)
            return 2
    findings, suppressed, sup_warnings = apply_suppressions(
        findings, suppressions, lang=args.lang)
    for w in sup_warnings:
        print(f"logpipe-audit: warning: {w}", file=sys.stderr)

    fmt = args.format or ("sarif" if args.sarif
                          else "json" if args.json else "text")
    report = io.StringIO()
    with contextlib.redirect_stdout(report):
        _emit_audit_report(args, kind, findings, suppressed, sup_warnings, fmt)
    if args.output:
        # Refuse to overwrite an input config or the suppression
        # config with the report: that destroys the audited file
        # (and the next run audits the report instead).
        out_resolved = Path(args.output).resolve()
        input_files = expand_config_paths(args.config)[0]
        protected_paths = list(input_files)
        if kind in ("fluent-bit", "mixed"):
            # The audit also read the include closure; overwriting
            # an included file destroys part of the audited config
            # just as surely as overwriting a named input.
            protected_paths += include_closure_paths(input_files)
        if config_path is not None:
            protected_paths.append(Path(config_path))
        # resolve() catches symlink aliases but not hardlinks: a
        # hardlinked --output truncates the input inode itself.
        # Compare (device, inode) whenever both sides exist.
        def _same_inode(a, b):
            try:
                sa, sb = a.stat(), b.stat()
            except OSError:
                return False
            return (sa.st_dev, sa.st_ino) == (sb.st_dev, sb.st_ino)
        if out_resolved in [p.resolve() for p in protected_paths] \
                or any(_same_inode(Path(args.output), p)
                       for p in protected_paths):
            print(f"logpipe-audit: output error: --output points at an "
                  "audited input or the suppression config; "
                  f"refusing to overwrite: {args.output}"
                  if args.lang == "en" else
                  f"logpipe-audit: 出力エラー: --output が監査対象または"
                  "抑制設定と同じパスを指しているため上書きしない: "
                  f"{args.output}", file=sys.stderr)
            return 2
        try:
            Path(args.output).write_text(report.getvalue(),
                                         encoding="utf-8")
        except OSError as e:
            print(f"logpipe-audit: output error: {e}"
                  if args.lang == "en" else
                  f"logpipe-audit: 出力エラー: {e}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(report.getvalue())
    threshold = SEV_ORDER[args.fail_on]
    return 1 if any(SEV_ORDER[f.severity] <= threshold for f in findings) else 0


def _emit_audit_report(args, kind, findings, suppressed, sup_warnings, fmt):
    if fmt == "errorformat":
        # reviewdog / Vim errorformat: %f:%l:%c: %t: %m with
        # %t in e/w/i/n. Findings are component-level, so the line is
        # 1 (not invented precision, same as SARIF) and the component
        # rides in the message. One finding per line, always.
        sev_char = {"high": "e", "medium": "w", "low": "i", "info": "n"}
        # Fallback anchor is the first expanded file, not the
        # directory/glob argument as given: a directory uri maps
        # to no committed file in code scanning / reviewdog.
        expanded = expand_config_paths(args.config)[0]
        default_uri = (str(expanded[0]) if expanded
                       else args.config[0] if args.config
                       else "config")
        for f in findings:
            uri = getattr(f, "file", "") or default_uri
            where = f" ({f.component})" if f.component else ""
            if getattr(args, "lang", "ja") == "en":
                msg = f"[{f.rule}]{where} {f.title_en}"
                if f.fix_en:
                    msg += f" — fix: {f.fix_en}"
            else:
                msg = f"[{f.rule}]{where} {f.title} — 修正: {f.fix}"
            msg = " ".join(msg.split())
            print(f"{uri}:1:1: {sev_char[f.severity]}: {msg}")
    elif fmt == "sarif":
        expanded = [str(p) for p in
                    expand_config_paths(args.config)[0]]
        print(json.dumps(to_sarif(findings,
                                  expanded or args.config, kind),
                         ensure_ascii=False, indent=2))
    elif fmt == "json":
        print(json.dumps({
            "kind": kind, "files": args.config,
            "findings": [f.to_dict(args.lang) for f in findings],
            "suppressed": [
                {**f.to_dict(args.lang),
                 "suppression_reason": sup.reason,
                 "suppression_component": sup.component,
                 "suppression_expires": (sup.expires.isoformat()
                                         if sup.expires else None)}
                for f, sup in suppressed],
            "suppression_warnings": sup_warnings,
        }, ensure_ascii=False, indent=2))
    else:
        print(f"logpipe-audit audit: {', '.join(args.config)} (kind={kind})")
        en = getattr(args, "lang", "ja") == "en"
        if not findings:
            print("  no findings" if en else "  指摘なし")
        for f in findings:
            where = f" ({f.component})" if f.component else ""
            if en:
                print(f"  [{f.severity.upper()}] {f.rule}{where} "
                      f"{f.title_en}")
                if f.why_en:
                    print(f"      {f.why_en}")
                    print(f"      fix: {f.fix_en}")
                if f.source_urls:
                    print("      source: "
                          + " / ".join(f.source_urls))
                continue
            print(f"  [{f.severity.upper()}] {f.rule}{where} {f.title}")
            print(f"      {f.detail}")
            print(f"      修正: {f.fix}")
            if f.source:
                print(f"      出典: {f.source} / 対象: {f.applies_to}")
        if en and any(not f.why_en for f in findings):
            print("  (some findings have no English why/fix; run "
                  "without --lang en for the full report)")
        if suppressed:
            counts = Counter(f.rule for f, _ in suppressed)
            whole = sum(1 for _, sup in suppressed
                        if sup.component is None)
            summary = ", ".join(f"{r}×{n}" for r, n in
                                sorted(counts.items()))
            if en:
                print(f"  suppressed: {len(suppressed)} "
                      f"({summary})"
                      + (f", {whole} whole-rule" if whole else "")
                      + "; reasons with --show-suppressed")
            else:
                print(f"  suppressed: {len(suppressed)}件（{summary}）"
                      + (f"うち全体抑制 {whole}件" if whole else "")
                      + "。理由は --show-suppressed で表示")
            if args.show_suppressed:
                for f, sup in suppressed:
                    where = f" ({f.component})" if f.component else ""
                    if en:
                        exp = (f", expires {sup.expires.isoformat()}"
                               if sup.expires else "")
                        print(f"  [SUPPRESSED] {f.rule}{where} "
                              f"{f.title_en} — reason: "
                              f"{sup.reason}{exp}")
                    else:
                        exp = (f"、期限 {sup.expires.isoformat()}"
                               if sup.expires else "")
                        print(f"  [SUPPRESSED] {f.rule}{where} {f.title}"
                              f" — 理由: {sup.reason}{exp}")


if __name__ == "__main__":
    sys.exit(main())

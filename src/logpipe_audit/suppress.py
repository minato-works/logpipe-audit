"""Finding suppressions from a committed config file (.logpipe-audit.yaml).

Intentional configurations (an explicit discard policy, a stdout side
output, a buffer sized by a documented decision) need a way to say
"we know, and here is why" without weakening the audit for everyone
else. Design follows the established linter practice surveyed
2026-12-22 (hadolint / kube-linter / checkov / trivy / Ruff):

- A config file committed to the repository, auto-detected in the
  current directory, so local runs, pre-commit and CI agree and the
  exception is reviewable. Inline comments do not work here: configs
  come in TOML/YAML/JSON/classic, JSON has no comments, Helm rendering
  drops them, and "setting absent" findings have no line to attach to.
- Each entry names a rule and optionally one component, and MUST give
  a reason. A reasonless suppression is a config error, not a warning:
  the reason is the audit trail.
- `expires` is optional; after that date the finding comes back and a
  warning says the suppression lapsed.
- Unknown rule IDs are a config error (a typo must not look like a
  successful suppression). Entries that matched nothing warn, so stale
  exceptions get cleaned up instead of piling up.
- No wildcard / "all rules" entry. Omitting `component` suppresses the
  rule everywhere, which the summary calls out explicitly.

The file format is a small YAML subset (stdlib only, no PyYAML):

    suppressions:
      - rule: F016
        component: OUTPUT http (Match *)
        reason: "total_limit_size 1G is the documented discard policy"
        expires: 2027-06-30
"""
from __future__ import annotations

import datetime
from dataclasses import dataclass

from .audit import KNOWN_RULES

_KEYS = {"rule", "component", "reason", "expires"}


class SuppressionError(ValueError):
    """Malformed suppression config; the CLI reports it and exits 2."""


@dataclass
class Suppression:
    rule: str
    reason: str
    component: str | None = None  # None = every component for the rule
    expires: datetime.date | None = None

    def matches(self, finding) -> bool:
        if finding.rule != self.rule:
            return False
        if self.component is None:
            return True
        comp = finding.component or ""
        # Exact label, or the label the user copied without its
        # parenthesised hint / duplicate suffix.
        return (comp == self.component
                or comp.startswith(self.component + " ")
                or comp.startswith(self.component + " (")
                or comp.startswith(self.component + " #"))


def _scalar(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def parse_suppressions(text: str, source_name: str = ".logpipe-audit.yaml",
                       lang: str = "ja"):
    """Parse the YAML subset above. Raises SuppressionError on any
    malformed entry; never silently ignores a line it cannot read.
    Error messages follow lang (the CLI passes --lang)."""
    en = lang == "en"
    text = text[1:] if text.startswith("\ufeff") else text
    entries: list[dict] = []
    current: dict | None = None
    seen_header = False
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not line[0].isspace() and not stripped.startswith("-"):
            if stripped in ("suppressions:", "suppressions: []"):
                seen_header = True
                continue
            raise SuppressionError(
                f"{source_name}:{lineno}: unreadable line: "
                f"{stripped!r} (the only top-level key is "
                "suppressions:)" if en else
                f"{source_name}:{lineno}: 読めない行: {stripped!r}"
                "（トップレベルは suppressions: のみ）")
        if not seen_header:
            raise SuppressionError(
                f"{source_name}:{lineno}: entry before "
                "suppressions:" if en else
                f"{source_name}:{lineno}: suppressions: より前に項目がある")
        if stripped.startswith("-"):
            current = {}
            entries.append(current)
            stripped = stripped[1:].strip()
            if not stripped:
                continue
        if current is None or ":" not in stripped:
            raise SuppressionError(
                f"{source_name}:{lineno}: unreadable line: "
                f"{stripped!r}" if en else
                f"{source_name}:{lineno}: 読めない行: {stripped!r}")
        key, _, value = stripped.partition(":")
        key = key.strip()
        if key not in _KEYS:
            raise SuppressionError(
                f"{source_name}:{lineno}: unknown key {key!r} "
                f"(allowed: {sorted(_KEYS)})" if en else
                f"{source_name}:{lineno}: 未知のキー {key!r}"
                f"（使えるのは {sorted(_KEYS)}）")
        if key in current:
            raise SuppressionError(
                f"{source_name}:{lineno}: duplicate key {key!r}"
                if en else
                f"{source_name}:{lineno}: キー {key!r} が重複している")
        current[key] = _scalar(value)

    suppressions = []
    for i, e in enumerate(entries, 1):
        rule = (e.get("rule") or "").strip().upper()
        if not rule:
            raise SuppressionError(
                f"{source_name}: entry {i} has no rule" if en else
                f"{source_name}: 項目{i}に rule がない")
        if rule not in KNOWN_RULES:
            raise SuppressionError(
                f"{source_name}: entry {i} rule {rule!r} does "
                "not exist (an error, so a typo cannot look "
                "like a successful suppression)" if en else
                f"{source_name}: 項目{i}の rule {rule!r} は存在しない"
                "（タイプミスのまま抑制したつもりになるのを防ぐため"
                "エラーにする）")
        reason = (e.get("reason") or "").strip()
        if not reason:
            raise SuppressionError(
                f"{source_name}: entry {i} ({rule}) has no "
                "reason; a reason is mandatory (the audit "
                "trail)" if en else
                f"{source_name}: 項目{i}（{rule}）に reason がない。"
                "抑制には理由が必須（監査証跡）")
        expires = None
        if e.get("expires"):
            try:
                expires = datetime.date.fromisoformat(e["expires"].strip())
            except ValueError:
                raise SuppressionError(
                    f"{source_name}: entry {i} ({rule}) expires "
                    f"{e['expires']!r} must be YYYY-MM-DD" if en else
                    f"{source_name}: 項目{i}（{rule}）の expires "
                    f"{e['expires']!r} は YYYY-MM-DD 形式で書く") from None
        suppressions.append(Suppression(
            rule=rule, reason=reason,
            component=(e.get("component") or "").strip() or None,
            expires=expires))
    return suppressions


def apply_suppressions(findings, suppressions, today=None, lang="ja"):
    """Split findings into (kept, suppressed, warnings).

    suppressed is a list of (finding, suppression). Expired entries do
    not suppress and warn; entries that matched nothing warn so stale
    exceptions surface instead of accumulating.
    """
    today = today or datetime.date.today()
    warnings = []
    active = []
    for s in suppressions:
        if s.expires is not None and s.expires < today:
            if lang == "en":
                warnings.append(
                    f"suppression {s.rule}"
                    + (f" ({s.component})" if s.component
                       else " (all components)")
                    + f" expired (expires: {s.expires.isoformat()}); "
                    "the finding is back. Extend the expiry if "
                    "the reason still holds")
            else:
                warnings.append(
                    f"抑制 {s.rule}"
                    + (f"（{s.component}）" if s.component else "（全体）")
                    + f" は期限切れ（expires: {s.expires.isoformat()}）。"
                    "指摘は復活している。理由がまだ有効なら期限を延ばすこと")
        else:
            active.append(s)
    used = set()
    kept, suppressed = [], []
    for finding in findings:
        hit = next((s for s in active if s.matches(finding)), None)
        if hit is None:
            kept.append(finding)
        else:
            used.add(id(hit))
            suppressed.append((finding, hit))
    for s in active:
        if id(s) not in used:
            if lang == "en":
                warnings.append(
                    f"suppression {s.rule}"
                    + (f" ({s.component})" if s.component
                       else " (all components)")
                    + " matched no finding (stale exception or "
                    "component-name mismatch; delete it if "
                    "unneeded)")
            else:
                warnings.append(
                    f"抑制 {s.rule}"
                    + (f"（{s.component}）" if s.component else "（全体）")
                    + " はどの指摘にも一致しなかった（陳腐化した例外か、"
                    "コンポーネント名の不一致。不要なら削除すること）")
    return kept, suppressed, warnings

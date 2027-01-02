---
name: logpipe-audit
description: Audit Vector and Fluent Bit log pipeline configs for silent log loss (configs that pass vector validate / fluent-bit --dry-run but drop, truncate, or stall logs at runtime). Use when reviewing, writing, or debugging Vector or Fluent Bit configurations, or when logs are missing without errors.
---

# logpipe-audit

`vector validate` and `fluent-bit --dry-run` check that a config
loads. They do not check whether logs silently disappear at
runtime: ack-unsupported sources behind ack-enabled sinks,
`${VAR}` credentials sent literally (env interpolation is off
by default since Vector 0.57), retry limits that discard
chunks after one attempt, tags that match no output, truncation
defaults, and similar semantic loss risks.

logpipe-audit is a deterministic, zero-dependency CLI that
audits Vector (0.64) and Fluent Bit (5.2) configs for these
risks, with a severity, reason, fix, and source per rule.

## Usage

```bash
# No install needed (runs the PyPI release):
uvx logpipe-audit audit --lang en vector.yaml
uvx logpipe-audit audit --lang en fluent-bit.conf
# Or install once: pipx install logpipe-audit
logpipe-audit audit --lang en --json vector.yaml   # machine-readable
logpipe-audit audit --lang en --sarif vector.yaml  # CI / code scanning
```

Always pass `--lang en` for English findings: since v0.2.1 the
report language follows the locale environment when `--lang` is
omitted, so pin it explicitly for deterministic output. Prefer `--json`
when you need to parse findings programmatically.

Exit code 1 means a finding at or above `--fail-on`
(default `high`) exists; exit code 0 means none do. Use
`--fail-on medium` for a stricter gate. In CI, use the bundled
pre-commit hook or GitHub Action from the repository:
https://github.com/minato-works/logpipe-audit

## When reviewing a config

1. Run the audit on every Vector / Fluent Bit config file in
   the change, including included files and Kubernetes
   ConfigMap / Helm-values embedded configs (supported).
2. Report each finding with its rule ID, severity, and fix.
   Do not dismiss a finding as a false positive without
   checking the mechanism it names; several rules are based
   on real-binary reproduction where validate/dry-run pass.
3. Suppressions for intentional configurations go in the
   committed `.logpipe-audit.yaml` at the repository root
   (auto-detected; format in the README), each with a
   mandatory reason and optional expiry; never suppress
   silently.

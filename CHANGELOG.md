# Changelog

All notable changes to logpipe-audit are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Rule additions are grounded in official documentation and, where the
entry says "measured", in runs against the real Vector 0.64.0 /
Fluent Bit 5.2.2 binaries.

## [Unreleased]

### Added

- Vector rules V035–V045: dedupe empty/coarse match keys, sample
  ratio-field fallback, route signal coverage and destination typos,
  wildcard-relaxed unmatched input, tag-cardinality drop, Lua emit
  gaps, aggregate event-time defaults, incremental cache eviction,
  window held events, `windows_event_log` without `include_xml`,
  throttle bare/coarse `key_field` (a bare string is a literal, so
  every event shares one bucket; measured), reduce coarse
  `group_by` folding distinct events into the first message
  (measured).
- Fluent Bit rules F072–F074: `rate_gate` on udp/syslog inputs
  (pause drops datagrams with no sender notification; measured
  18/60 delivered), s3 `retry_exhausted_action delete` permanent
  chunk deletion and invalid-value startup failure (measured),
  throttle filter budget shared across all matched tags (measured
  25 vs 50 delivered).
- Fluent Bit rules F053–F071: routes signal/destination checks,
  OpenTelemetry body attributes, sampling percentage truncation,
  CloudWatch log-group template auto-create, FTS error mode, expect
  exit, allowlist-grep starvation, Lua error drop, nest lift
  overwrite, modify-deleted field starving grep, Kubernetes
  `Buffer_Size` default, multiline buffer limit / `Buffer off` split,
  Kafka input consumer defaults, multiline default-on, `rewrite_tag`
  new tag with no receiver, comma-joined and pattern-style
  record_modifier whitelist (both literal key names, measured),
  tail `truncate_long_lines` silently cutting long lines
  (measured; suppresses the F013/F009 shapes it replaces).
- MegaLinter plugin descriptor enabled (installs the pinned PyPI
  release), README badges, GitHub Action branding.
- This changelog and CONTRIBUTING.md.

### Changed

- Fluent Bit repeated properties are now all read (every
  `rewrite_tag` Rule, whitelist union, first grep Regex), matching
  measured 5.2.2 semantics; previously only the last occurrence was
  seen.
- V019: a dedupe key made only of low-cardinality fields
  (level/service/host) is now medium instead of low.
- README: pinned Action example, pre-commit / MegaLinter usage notes
  and their known limitations.

## [0.1.0] - 2026-12-23

Initial quiet release: 86 rules (V001–V034, F001–F052) plus
G001/G002, SARIF and reviewdog errorformat output, suppression
config, GitHub Action and pre-commit hook, Apache-2.0.

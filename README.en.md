# logpipe-audit

[![PyPI](https://img.shields.io/pypi/v/logpipe-audit)](https://pypi.org/project/logpipe-audit/) [![Python](https://img.shields.io/pypi/pyversions/logpipe-audit)](https://pypi.org/project/logpipe-audit/) [![License](https://img.shields.io/pypi/l/logpipe-audit)](https://github.com/minato-works/logpipe-audit/blob/main/LICENSE) [![CI](https://github.com/minato-works/logpipe-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/minato-works/logpipe-audit/actions/workflows/ci.yml)

A local-only audit CLI that statically analyses Vector / Fluent Bit log
pipeline configurations and reports "silent loss" risks — ways logs can
disappear without any error — with severity, reason, fix, and a source for
every rule. Config files never leave your machine. [Japanese](https://github.com/minato-works/logpipe-audit/blob/main/README.md)

> Status: alpha (v0.2.0, 513 rules + G001/G002). Rules are grounded
> in official documentation and in measurements against the real
> Vector 0.64.0 / Fluent Bit 5.2.2 binaries. When `main` is ahead of
> the PyPI release, [CHANGELOG.md](https://github.com/minato-works/logpipe-audit/blob/main/CHANGELOG.md) lists what is not
> released yet.

## Why

`vector validate` and `fluent-bit --dry-run` are the first line of
defence: they check that a configuration loads and is well-formed
(Vector also checks topology and sink health). They are not
designed to judge whether a valid configuration keeps its logs
during an outage, and they pass configurations that silently
drop logs then:
default-value traps (an unset buffer is a memory buffer, an unset
`Retry_Limit` is 1, an unset `storage.type` is `memory`), routes that
lead nowhere, retry settings whose meaning is not what they look like.
logpipe-audit complements them: it checks those operational semantics
deterministically, locally, with a cited source per rule, and
fails CI (exit code 1) on high-severity findings. It detects
known silent-loss patterns; it cannot prove a configuration
loses nothing.

Measured examples (2026-12-22, real binaries):

- Fluent Bit: an input whose Tag matches no OUTPUT has its data deleted
  at routing time. `--dry-run` exits 0 with no warning. logpipe-audit: high.
- Vector: a `route` transform whose `_unmatched` output is not wired to
  any sink drops every non-matching event. `vector validate` warns but
  exits 0, so CI passes. logpipe-audit: high.
- Fluent Bit 5.2: `Retry-After` is ignored by default even on 5.2.2; it
  is honoured only with the per-output opt-in `throttle On`.
  Upgrading alone does not enable it. logpipe-audit tells you which case
  your config is in.

Platforms such as Cribl / Bindplane replace or manage the pipeline
itself. logpipe-audit audits the Vector / Fluent Bit configuration you
already run, locally, with no migration and no config upload — at the
cost of having no runtime control.

## Symptoms this checks for

If you arrived here from a symptom rather than a tool name, these are
the failure shapes the rules cover:

- Logs missing after a restart or deploy, with no error in the agent log
  (memory buffers, acknowledgements off, checkpoints skipped;
  e.g. V001, V002, F003, F004).
- Fluent Bit dropping logs when the destination is briefly down
  (`Retry_Limit` defaults to 1; F001), or inputs paused for the whole
  outage at `Mem_Buf_Limit` (F258).
- Vector dropping events when a buffer fills (`drop_newest`; V003), a
  `route` `_unmatched` output wired nowhere (V013), or a Fluent Bit Tag
  that matches no OUTPUT `Match` (F011).
- Logs delivered to the wrong place or with the wrong timestamp
  (region defaults, e.g. F167, F182, V116; `Time_Format` without a
  timezone, F091).
- A config that passes `vector validate` / `fluent-bit --dry-run`
  but loses logs during an outage.

Near-miss field-name detection (e.g. `.levle`) works by comparing
references against fields assigned upstream inside the audited config
set. A field that only arrives in the input payload, with no assignment
visible in the config, cannot be told apart from a correct name, so it
is not flagged (to avoid false positives). To get near-miss checks,
pass the whole config set including the remap / modify stage that
assigns the field.

## Install

```sh
pipx install logpipe-audit
# or
uv tool install logpipe-audit
# or
pip install logpipe-audit
```

Zero dependencies (Python 3.11+ standard library only).

Try it without installing (this runs the PyPI release, which may lag
`main` as noted above):

```sh
uvx logpipe-audit audit --lang en path/to/vector.toml
uvx logpipe-audit audit --lang en path/to/fluent-bit.conf
```

Using an AI coding agent? This repository ships an Agent Skill
wrapper at
[skills/logpipe-audit/SKILL.md](https://github.com/minato-works/logpipe-audit/blob/main/skills/logpipe-audit/SKILL.md):
copy or symlink that directory into your agent's skills folder and
it will know when to run the audit and how to report findings.

Sample output (`audit --lang en examples/vector-risky.toml`,
excerpt; in v0.2.0 the report is Japanese unless you pass
`--lang en` — following your locale environment automatically
is on `main`, not yet released):

```text
logpipe-audit audit: examples/vector-risky.toml (kind=vector)
  [HIGH] V001 (sinks.out) acknowledgements disabled
      With acknowledgements disabled, sources treat acceptance as
      completion while in-flight events (about 8,000 per sink plus
      transform stages) vanish on kill/restart.
      fix: Enable acknowledgements per sink (or globally) and keep
      sender timeouts longer than the slowest delivery path.
      source: https://vector.dev/docs/architecture/guarantees/
  [HIGH] V002 (sinks.out) memory buffer
  [HIGH] V006 (sinks.out) ewma_alpha out of range
  [MEDIUM] V003 (sinks.out) when_full=drop_newest
```

## Usage

```sh
logpipe-audit audit <config> [<config> ...] \
    [--json | --sarif] [--format text|json|sarif|errorformat] [--kind vector|fluent-bit]
    [--fail-on high|medium|low|info] [--config .logpipe-audit.yaml] [--no-config]
    [--show-suppressed] [--lang ja|en] [--output PATH]
# How long buffers absorb inflow during a destination outage
logpipe-audit tolerance <config> [<config> ...] --rate-mib-per-min 32 [--lang ja|en]
logpipe-audit tolerance <config> [<config> ...] --events-per-sec 1000 --avg-event-bytes 500
```

`tolerance` refuses (exit 2) rather than estimating from part of a config whose premise is broken: unclassifiable input, no destination, duplicate component names, or an unreadable include.
Duplicate keys are G002 (high), never silently merged: Vector TOML plain/dotted/inline keys, YAML keys and last-wins JSON duplicate keys (validate rejects duplicates, measured on 0.64.0), and Fluent Bit duplicate keys in one section or a repeated `[SERVICE]` block (plugin properties abort the load; `Match`/`Tag` only warn and overwrite, measured on 5.2.2). Vector JSON configs are detected and audited.

GitHub Action:

```yaml
- uses: actions/checkout@v7
- uses: minato-works/logpipe-audit@v0.2.0
  with:
    paths: config/vector.yaml
    fail-on: high
    lang: en
```

The Action needs `python3` 3.11+ on the runner (add
`actions/setup-python` on self-hosted runners without it).
`paths` is space-separated, so paths containing spaces are not
supported. `@v0` also exists and floats to the newest 0.x; pin an
exact tag as above if you do not want rule changes to arrive
unannounced.

pre-commit:

```yaml
repos:
  - repo: https://github.com/minato-works/logpipe-audit
    rev: v0.2.0
    hooks:
      - id: logpipe-audit
```

pre-commit only passes staged files matching the hook's `files`
pattern (file names containing `vector` or `fluent-bit`, or config
files directly under a `vector/` / `fluent-bit/` directory), so
split configs with other names or layouts are silently skipped and
an include-spanning audit can differ from auditing the whole set.
Override `files:` in your `.pre-commit-config.yaml` if your config
names or layout differ, and keep the full-set audit in CI.
Symlinked configs matching the pattern are audited through the
link (a broken link is a G002 high finding, not a clean pass).
Python 3.11+ is required.

MegaLinter: add the plugin descriptor (it installs the pinned PyPI
release and audits the matched files as one merged configuration):

```yaml
PLUGINS:
  - https://raw.githubusercontent.com/minato-works/logpipe-audit/main/mega-linter-plugin-logpipe-audit/logpipe-audit.megalinter-descriptor.yml
```

The URL tracks `main` until a release tag carries the active
descriptor; the descriptor itself pins the package version.

- Exit code: 1 if any finding is at or above `--fail-on` (default
  `high`), else 0; usage or suppression-config errors exit 2.
  `--version` prints the version. Designed for CI.
- `--json` emits machine-readable findings (rule / severity / title /
  detail / fix / source / applies_to / component). Findings are
  per-component (`sinks.risky`, `OUTPUT http (Match risky.*)`, ...), so
  one safe sibling never masks a risky one.
- `--sarif` (or `--format sarif`) emits SARIF 2.1.0, ready for GitHub
  code scanning's upload-sarif. Severity maps to level (high=error,
  medium=warning, low/info=note; no security-severity, this is a
  reliability audit); locations name
  the file and component (logical location) rather than inventing a line
  number, and results carry a stable partialFingerprint for dedup.
  ```yaml
  - run: logpipe-audit audit config/vector.yaml --sarif > logpipe-audit.sarif
    continue-on-error: true  # upload even when findings fail the step
  - uses: github/codeql-action/upload-sarif@v4
    with: { sarif_file: logpipe-audit.sarif }
  ```
- `--format errorformat` emits reviewdog / Vim errorformat lines
  (`file:1:1: e: [V001] (sinks.out) ...`, severity letters e/w/i/n), one
  finding per line. With reviewdog use `-efm='%f:%l:%c: %t: %m'`, or the
  SARIF route (`-f=sarif`); note reviewdog's default `added` filter drops
  findings on unchanged lines. Line is fixed at 1 (component-level
  findings, no invented precision).
- Multiple files or a directory are audited as one merged
  configuration (mixed Vector + Fluent Bit inputs are split by kind
  and both are audited, reported as `kind=mixed`; an unclassifiable
  file in a mixed set is G002, never silently dropped): Vector's multiple `--config` / `--config-dir`
  (`sinks/<id>.yaml`) layouts, Fluent Bit classic `@INCLUDE`
  (wildcards, recursion, cycle detection) and YAML `includes:`.
  An include that cannot be resolved is a high-severity G002 finding,
  so CI never passes on an incomplete audit.
- Directory audits follow symlinked subdirectories (cycles terminate), include extensionless / `.cfg` / `.ini` files whose component structure parses as a config, and report broken config symlinks or unreadable subdirectories as G002 (high) instead of skipping them silently. Non-config manifests sharing the repo (DaemonSet, Chart.yaml, kustomization, docker-compose, workflow files, Ansible playbooks, GitLab CI / Azure / Bitbucket Pipelines, Buildkite / Concourse pipelines, Prometheus / Alertmanager / Grafana provisioning / Loki, OpenAPI, mkdocs, Taskfile, package.json / pyproject.toml / Cargo.toml, Fly.io / Wrangler / Netlify / Render deploy configs, and non-log `.conf` files such as nginx / Redis / PostgreSQL) are skipped by the directory scan; a ConfigMap or Argo CD Application embedding a real config, and the unsupported Fluent Operator CRD, stay in scope, Ansible role layout (defaults/vars/group_vars) and classic non-log `.conf` files (supervisord, logrotate, fail2ban, Samba, BIND, dhcpd, squid, keepalived, chrony, WireGuard, journald) are likewise skipped; unsupported log pipelines (Promtail, Fluentd, rsyslog, Telegraf, the Beats family, syslog-ng, Grafana Alloy `.alloy`) stay G002 rather than passing as audited, a Vector / Fluent Bit config embedded in Terraform / Nomad HCL (template / user_data) is pulled into the scan and audited, while plain IaC without an embedded config stays out, templated configs (`vector.yaml.j2` / `fluent-bit.conf.j2` and similar, when the content is a log config), Vector Remap `.vrl` files, `.lua` files with a Fluent Bit Lua filter signature, Kafka Connect / Log4j2 `.properties`, Logback / Log4j2 `.xml` and Logstash `.pipeline` files are likewise pulled in (generic files without the signature, such as an nginx template or a Neovim `init.lua`, stay out), and naming a manifest explicitly still reports it unaudited (G001/G002). `--output` refuses to overwrite an input, an included file, or the suppression config, hardlinks included. A remap `file:` / Lua filter `script` reference is resolved beside the config (or the working directory) and its content audited (abort / return -1 and similar); a relative reference that resolves nowhere is G002, while absolute container mount paths are not reported missing. Script bodies embedded in the audited file itself (Helm `luaScripts:`, ConfigMap `.lua` / `.vrl` keys) are resolved by name and audited too, and a `/fluent-bit/scripts/` reference to a name the declared `luaScripts` does not contain is G002. When `existingConfigMap` (Fluent Bit) or `existingConfigMaps` (Vector) is set, the config embedded in the values is dead, so the audit reports G002 for the unaudited effective config instead of treating the dead copy as live. The Fluent Bit chart's default absolute `Parsers_File` paths (image-bundled `parsers.conf`, chart-rendered `custom_parsers.conf`) are not reported missing in a partial values override, while a `config.service` override that drops the `custom_parsers.conf` line and leaves `customParsers` dead is G002. The successor fluent-bit-collector chart's structured `config.pipeline` values are audited too, and `config.luaScripts` / `config.extraFiles` (dead keys; top-level `luaScripts` / `extraConfig` are the real ones) are G002, as are an `extraConfig` entry missing from `config.includes` and a `config.parsersFile` pointing at a path the chart does not provide. On the classic chart, switching `args --config` away from `fluent-bit.conf` leaves the `config.*` classic blocks dead (G002), and an unreferenced `config.extraFiles` entry is G002. On the Vector chart, `args` replacing the default `--config-dir /etc/vector/` makes `customConfig` dead (G002); appending `--config` merges and stays clean. On the collector chart, a structured `extraConfig` body that is included (or pointed at by `parsersFile`) is audited merged with the main pipeline, while a string value, a duplicate `service:` body, the colliding key `fluent-bit`, and an includes wildcard matching the main config itself are G002. On the Vector chart, `customConfig` replaces the defaults wholesale, so a map missing sources or sinks, and a probe without `api.enabled: true`, are G002 too. These Helm values checks also apply when the values are nested under a `vector:` / `fluent-bit:` subchart key in an umbrella chart. The official parent-chart pattern, where `global.vectorConfig` is rendered into a ConfigMap and pointed at by `existingConfigMaps`, stays clean because the effective config is in the same file and already audited.
- Formats: Vector TOML / YAML / JSON, Fluent Bit classic / YAML,
  including configs embedded in Kubernetes ConfigMap block strings and
  Helm values (`customConfig:`, `config.inputs:`, ...). The audit target
  is the rendered configuration: passing Helm values directly only covers
  the embedded config that can be read as-is (placeholders such as
  `{{ .Values.x }}` are downgraded to info), so auditing `helm template`
  output is the reliable route. Rendered output can be piped straight in without a file: `helm template ... | logpipe-audit audit -` (`-` reads stdin for both audit and tolerance, can be mixed with files, and Fluent Bit relative includes resolve against the current directory). Fluent Bit YAML `defaults:` anchors/merges
  (`<<: *anchor`, 5.2.1+), input/output `processors:`, and Vector YAML
  anchors/merges/aliases (including whole-component aliases) are expanded
  and recognised (measured on 5.2.2 / 0.64.0, including that `defaults:`
  alone applies nothing).
- Environment-variable / Helm placeholders (`${VAR}`,
  `{{ .Values.x }}`) are downgraded to info: the effective value is
  unknown, so logpipe-audit does not assert a dangerous default.
  The same applies when the sink type / output plugin name itself is a
  placeholder. Conversely, invalid UTF-8 or a raw NUL byte in a Vector
  config is G002 high, because Vector itself refuses to load it
  (measured on 0.64.0; Fluent Bit tolerates both in comments, measured
  on 5.2.2, so it is exempt).
- Intentional discard (Vector `blackhole`, Fluent Bit `null`) is info
  only. `console` / `stdout`, usually debug side-outputs, are downgraded
  to info with a note to treat them as high if the platform collects
  stdout as the production path.
- Findings against intentional configurations can be suppressed with a
  committed `.logpipe-audit.yaml` (auto-detected in the current directory,
  `--config` to point elsewhere, `--no-config` to ignore it). Each entry
  names a rule, optionally one component, a **mandatory reason**, and an
  optional `expires` date after which the finding returns. Unknown
  rules and missing reasons are config errors (exit 2); entries that
  match nothing warn, so stale exceptions do not pile up. Suppressed
  findings leave the exit code and the SARIF, are counted in text/JSON
  output (JSON carries the reasons), and are listed by
  `--show-suppressed`. No inline-comment form: JSON has no comments,
  Helm rendering drops them, and "setting absent" findings have no line
  to attach to.
  ```yaml
  suppressions:
    - rule: F016
      component: OUTPUT http
      reason: "total_limit_size 1G is the documented discard policy"
      expires: 2027-06-30
  ```
- Examples: `examples/vector-risky.toml` / `fluent-bit-risky.conf`
  (findings fire), `vector-route-unmatched.toml` /
  `fluent-bit-unmatched.conf` (routes to nowhere),
  `vector-safe.toml` / `fluent-bit-safe.conf` (no high/medium;
  false-positive check), `vector-mixed.toml` / `fluent-bit-mixed.conf`
  (safe and risky mixed; missed-detection check),
  `vector-template-missing.yaml` (template field with no
  upstream guarantee).

## Supported versions

Official documentation checked as of 2026-12-22: Vector up to 0.64,
Fluent Bit up to 5.2. That is a documentation check, not a claim of
testing every version. Each finding carries `applies_to` (version
range) and `source` (official documentation, or "own measurement" where
no public source was confirmed). No rule is added without a source.

## Rules (513 + G001/G002)

Every rule has an English title: `audit --lang en` prints the
English title, component and source URL per finding, plus a
one-sentence English why/fix for all 515 rules.
Error paths follow `--lang` too: suppression-config parse
errors and `tolerance` failures (missing files, unreadable
includes, no destination) are English under `--lang en`.
JSON findings carry `title_en`, `why_en` and `fix_en`, SARIF
short descriptions and help text are English, and the `rules`
subcommand lists the whole catalogue
(`V001  acknowledgements disabled`, ...).

Vector: V001 acknowledgements disabled / V002 memory buffer /
V003 `when_full=drop_newest` / V004 disk `max_size` too small (below the
official minimum is high) / V005 `decrease_ratio` out of range
(officially 0 < value < 1) / V006 `ewma_alpha` out of range /
V007 `initial_concurrency=0` (0.32+) / V008 `retry_max_duration_secs`
meaning (a cap on the retry interval, default 30s — not a total retry
budget; measured on 0.64.0: a 2s cap still retried 12 times in 14s) /
V009 `reduce` with no count/period flush bound (idle groups flush at
the default `expire_after_ms` of 30s, but a hot group never expires;
explicit expiry over 5 minutes is medium, otherwise low) / V010 disk buffer without
`max_size` / V011 boolean shorthand for acknowledgements/healthcheck/nats jetstream/splunk_hec acknowledgements (both true and false rejected at load on 0.64, measured) / V012 `blackhole` sink
(intentional discard, info) / V013 outputs that lead nowhere
(unwired `route` / `exclusive_route` branches and `_unmatched`, unwired
remap `dropped`, sources that reach no sink are high, transforms
medium; `reroute_unmatched = false` explicit discard is info) /
V014 ES `request_retry_partial` off (bulk partial failures are not
retried and vanish; unset high, explicit false medium, true without
`id_key` low) / V015 long file-discovery interval (`kubernetes_logs`
defaults to 60s; files rotate away before discovery) / V016 remap drop
paths with no DLQ (`drop_on_error = true` is medium; `abort` drops by
default so low, explicit `drop_on_abort = false` is clean; a
`parse_json!` failure forwards the original event by default, so info;
`reroute_dropped` wired to a consumer is clean, unwired is V013) /
V017 finite small `retry_attempts` / `retry_strategy: none` (default is
effectively infinite; an outage longer than the backoff window drops the
batch, measured on 0.64.0; `retry_strategy` under `request` is ignored,
low) /
V018 sink template field with no guarantee (an event missing
`{{ tenant }}` etc. is dropped; there is no fallback syntax.
Unconditional upstream remap assignment, the official
`if !exists` default pattern, and file/kubernetes_logs standard
fields are clean; conditional assignment is medium, payload-derived
fields low, no assignment high. Loki labels are the measured
exception: the label is omitted and the event delivered, so one
notch lower. All measured on 0.64.0; YAML `source: |` block
scalars are read) /
V019 discard-transform extremes (sample keep rate <=1%, throttle
<=1/min, dedupe `fields.match` low because missing==missing
collapses distinct events, medium when the key is only
low-cardinality fields such as level/service/host so distinct
messages/ids collapse too, filter info as `.dropped` cannot be
wired; intentional discard itself is not flagged) /
V020 kafka `librdkafka_options` loss settings (`acks=0` medium —
no delivery confirmation at all; `acks=1` info;
`message.timeout.ms` under 30s low; validate passes, measured
on 0.64.0) / V021 loki `out_of_order_action` (`drop` low; the old
spelling `deny` is rejected at load on 0.64, medium; the default
changed to `accept` in 0.39) /
V022 legacy source-side `acknowledgements` (bool and object forms removed and rejected at load on 0.64, measured; splunk_hec object form exempt) /
V023 buffer topology (stage list) dead stages, last-stage overflow,
empty list, and non-official type/when_full values (a disk stage behind
a non-overflow stage is unreachable, so the sink is effectively
memory-only and draws V002 high; a well-formed memory-to-disk overflow
is low, per the official "not yet suitable for production, no ordering
guarantee" warning; last-stage overflow, empty list, unreachable disk
stage, and non-official values are medium; validate acceptance measured
on 0.64.0) /
V024 Kinesis (streams / firehose) `request_retry_partial` not enabled
(partial failures are not retried and vanish; default false confirmed
via 0.64.0 generate-schema; unset high, explicit false medium) /
V025 `request_retry_partial` on gcp_pubsub / sematext_logs is recognised
but ignored (validate warns only, exit 0, measured on 0.64.0; no partial
retry guarantee, medium).
V026 `filename_append_uuid = false` on aws_s3 / gcp_cloud_storage (without the default UUID the object key is only key_prefix + timestamp granularity, so a later batch in the same bucket overwrites the previous one; no/day granularity high, minute medium, second low; validate passes, measured on 0.64.0) /
V027 short `ignore_older_secs` on file / kubernetes_logs (unread
files whose mtime is older are skipped with no warning; 0 high,
under 5m medium, under 1h low; measured on 0.64.0: 5 unread lines
2h old delivered 0 with =60 and 5 unset; validate passes)
V028 small `max_line_bytes` on file / kubernetes_logs (a line over
the limit is discarded whole, not truncated; 0 is silent total loss,
high, <=1KiB medium, <=8KiB low; default 102400, measured on 0.64.0:
=100 discarded a 209-char line, =0 delivered nothing with no
warning; validate passes)
V029 `remove_after_secs` on file (deletion is timed from EOF, not
from sink delivery; 0 high, <=5m medium, <=1h low; measured on
0.64.0: the source file was deleted while the destination was down
and retrying, also with acknowledgements enabled; validate passes)
V030 small framing `max_length` (an oversized frame is discarded
whole under the default `drop`, or truncated with the remainder
discarded under `truncate`; 0 high, <=1KiB medium, <=8KiB low,
truncate one notch lower; measured on 0.64.0 with max_length=10:
lines over 10 bytes dropped, ERROR rate-suppressed, sender not
notified; validate passes; `decoding.framing` is ignored)
V031 `max_merged_line_bytes` on kubernetes_logs (a merged
line over the cap is discarded whole under the default
`drop`, or loses its tail under `truncate`; 0 high,
<=1KiB medium, <=8KiB low, truncate one notch lower;
below an explicitly raised `max_line_bytes` it caps that
raise, medium; based on the official schema/release
notes, not measured: kubernetes_logs requires a
Kubernetes API). V032 sink `encoding` drops `message`
(`except_fields` containing `message`, or `only_fields` /
`csv.fields` without it, medium; `only_fields=[]`
delivers `{}`, high; measured 0.64.0, exit 0; suppress
with a reason when intentional, e.g. PII stripping).
V033 `codec=text/raw_message` but an upstream remap deletes
`message` (`del(.message)` delivers empty lines, high;
conditional deletion or whole-event replace such as
`. = parse_json!(.message)`, medium; suppressed when
`.message` is reassigned upstream; empty-line delivery,
exit 0, no warning, measured 0.64.0). V034 extreme
`batch.timeout_secs` (realtime sinks >60s low, >600s medium;
object-store sinks >3600s low, >21600s medium; defaults
1s/300s; kill/crash inside the unflushed window loses the
batch; delivery delay measured 0.64.0).
V035 dedupe `fields.match = []` (empty key matches empty key;
1 of 5 distinct events delivered, no warning, measured 0.64.0,
high) / `fields.ignore` containing identifying fields
(message/id etc.) making a coarse key (medium; timestamp-only
low, raised one notch with a huge `cache.num_events`).
V036 sample `ratio_field`/`rate_field` missing or invalid
(percent-style 10, 1/N form, non-numeric, ...) silently falls
back to the static ratio/rate (static keep <=1% medium, <=10%
low, else info; lowered one notch with `exclude`; measured
0.64.0).
V037 `wildcard_matching: relaxed` with a wildcard input matching
no component (consumer starts with zero inputs, destination stays
empty; 0 of 5 delivered, validate passes, measured 0.64.0, high;
low even when all wildcards match, as validation is disabled).
V038 `tag_cardinality_limit` with
`limit_exceeded_action: drop_event` (metrics with tag values first
seen after `value_limit` is reached are dropped whole;
value_limit=3 delivered 3 of 10, measured 0.64.0; <=10 high,
<=100 medium, else low; `drop_tag`/default not flagged).
V039 lua `hooks.process` emit gaps (no `emit` at all drops
everything, high; `emit` only inside a branch drops
non-matching events, medium; 5 info + 5 error delivered 5,
validate passes, measured 0.64.0).
V040 aggregate `event_time` defaults (`event_time: {}` alone enables
`allowed_lateness_ms=0`, `late_events=drop`,
`missing_timestamp=drop` and `max_future_ms=10000`, dropping late,
timestamp-less and far-future metrics; a 2s-late and a 60s-future
counter were dropped while validate passed, measured 0.64.0;
`forward` with `metric_types` still drops unlisted/absolute late
metrics).
V041 `incremental_to_absolute` cache eviction (`time_to_live` defaults
to 300s so series idle 5 minutes reset; `max_events: 2` rollback
measured; unset low, small caps/short TTL medium) /
V042 `window` held events (no time-based flush; without a flush match
nothing is delivered even at shutdown, 0 of 5 INFO measured;
`num_events_before` defaults to 100, small values medium) /
V043 `windows_event_log` without `include_xml` (default false; entity
references silently dropped, upstream issue #27666, a version-bounded
0.62-0.64 rule, low) /
V044 throttle `key_field` (a bare string such as `key_field: level` is a
literal, not a field reference, so every event shares one bucket, medium;
a classification-only template key such as `{{ level }}` without
`exclude` is also flagged for bucket starvation; measured on 0.64.0 at
threshold 2/60s: bare 2, `{{ level }}` 4, `{{ message }}` 10 of 10
delivered) /
V045 reduce with a coarse `group_by` (empty or classification-only, with
no `merge_strategies.message`: distinct events in the window fold into
one carrying only the first message, numbers summed; 10 into 1 measured
on 0.64.0; preserving strategies, identifying keys and explicit
`discard` are not flagged) /
V046 `request.rate_limit_num` / `request.rate_limit_duration_secs` = 0
(passes validate, then panics at startup in the rate limiter assertion
and delivers nothing, measured on 0.64.0; concurrency/batch/backoff
zeros are rejected by validate, so only these slip through, medium) /
V047 `request.timeout_secs = 0` (passes validate; every request times
out immediately, 0 delivered, endless retry stall, immediate discard
with a finite retry budget; the classic "0 means no timeout" mistake,
measured on 0.64.0, high) /
V048 fingerprint `lines` >= 2 (a file is not read at all until it has
enough lines for a checksum fingerprint, so rotation/deletion before
that loses it whole; lines=5 delivered 0 from a 3-line file and all 6
at 6 lines, measured on 0.64.0; medium at >=10, otherwise low;
kubernetes_logs `fingerprint_lines` is unmeasured, one notch lower) /
V049 ack-unsupported source (socket in every mode / syslog / stdin /
statsd / docker_logs / kubernetes_logs / http_client / mqtt /
okta / redis / nats / websocket / exec / dnstap / file_descriptor)
feeding an ack-enabled sink (the sink ack never becomes end-to-end
and the sender cannot retransmit; validate only warns and exits 0,
full source matrix measured on 0.64.0; UDP/dnstap/file_descriptor
info, the rest low; ack-capable sources such as file/http_server/
amqp/gcp_pubsub/pulsar are exempt) /
V050 lua transform breaks acknowledgements (ack-capable source ->
lua -> ack-enabled sink: events count as acknowledged on reaching
lua; measured on 0.64.0, the file checkpoint advanced to EOF
behind a hanging sink while validate stayed silent; medium;
remap/reduce preserve ack state and are exempt) /
V051 `${VAR}` in a string position is not expanded by default
(env interpolation is off by default since 0.57; without the
launch flag credentials/endpoints are sent literally and
401/connect failures persist, measured on 0.64.0; credential
fields high, others medium) /
V052 `read_from: end` (with `ignore_checkpoints: true` downtime
lines are skipped on every restart, medium; alone, a quiet
file keeps an empty checkpoint and keeps skipping downtime
lines, low; measured on 0.64.0) /
V053 elasticsearch/opensearch `id_key` on a low-cardinality field
(default `bulk.action: index` overwrites, high; `create` gets a 409
with no retry, medium; measured on 0.64.0) /
V054 kafka `auto_offset_reset` (unset defaults to `largest`, so a
new group or expired offsets skip the backlog, medium; explicit
`largest` is low; measured via 0.64.0 generate-schema) /
V055 journald `current_boot_only` unset (defaults to true, so
previous-boot entries written after Vector stopped are never read,
low; `false` fails at startup on systemd 250-257) /
V056 routing template without a literal prefix (`file.path`,
`kafka.topic`, aws_s3/gcp `key_prefix`, azure `blob_prefix`,
http `uri`/headers, nats `subject`, mqtt/pulsar `topic`,
clickhouse `database`/`table`, splunk
`index`/`source`/`sourcetype`, ES/OpenSearch `bulk.index`,
redis `key`, amqp `exchange`/`routing_key`, humio `index`,
greptimedb `table`/`dbname`, webhdfs `prefix`, doris
`database`/`table`, gcp_stackdriver `log_id`,
humio_metrics/splunk_hec_metrics `index` etc., axiom `org_id`,
loki `tenant_id`/label keys etc. starting
with `{{ ... }}` fails startup under 0.57+ template
confinement, medium; cloudwatch `stream_name`, loki label
values and ES `data_stream.dataset` are exempt, `file` accepts
`base_dir`; out-of-boundary renders drop at runtime; measured
on 0.64.0) /
V057 `dangerously_allow_unconfined_template_resolution` enabled
(disables both startup and runtime confinement for the whole sink,
low; measured on 0.64.0) /
V058 Parquet `batch_encoding` with `schema_mode` relaxed (the
default; fields outside the schema are silently dropped, low;
official docs + validate measured on 0.64.0) /
V059 top-level `compression` alongside `batch_encoding` (bypassed,
so it does nothing, info; official docs) /
V060 `log_to_metric` with no `metrics` definitions (consumes input,
emits nothing, high; measured on 0.64.0) /
V061 `filter` condition is the literal `false` (everything dropped,
high; measured on 0.64.0) /
V062 exec source `include_stderr: false` (stderr disappears, low;
default true, measured on 0.64.0) /
V063 non-persistent pub/sub destinations (mqtt `atmostonce` / redis
`channel` low, nats without JetStream info; messages vanish with no
subscriber; defaults confirmed via generate-schema) /
V064 `datadog_logs` without `truncate_oversized_logs` (oversized
logs can be truncated by the Datadog intake, low;
`max_payload_bytes` over the API limit is medium; official schema) /
V065 `aws_cloudwatch_logs` batch over the PutLogEvents limits
(`max_bytes` 1,048,576 / `max_events` 10,000, medium; validate
passes silently, measured on 0.64.0) /
V066 route / exclusive_route branch condition is constant
`false` (branch receives nothing, medium; measured on 0.64.0) /
V067 remap wipes the whole event with `del(.)` / `. = {}`
(`{}` is delivered, high; measured on 0.64.0) /
V068 azure_blob key collisions (`blob_append_uuid` off with a
coarse `blob_time_format` overwrites; append with coarse
granularity hits the 50,000-block cap; official docs +
measured on 0.64.0) /
V069 file source `exclude` glob covering `include`
(nothing is collected, high; measured on 0.64.0) /
V070 journald `include_units` overlapping
`exclude_units` (with `.service` completion, medium;
validate passes) /
V071 clickhouse `skip_unknown_fields` discards fields
not in the table (low; official docs + validate) /
V072 loki `remove_label_fields` deletes label source
fields from the body (low; default false, validate) /
V073 mqtt `max_packet_size` too small (default 10,240
bytes; larger events are never published and the sink
loops reconnecting, low/medium; measured on 0.64.0) /
V074 mqtt `retain=true` on a static topic (only the last
message is kept, low; measured on 0.64.0) /
V075 websocket_server without `message_buffering`
(late-connecting clients get no replay, low; official
docs + validate) /
V076 azure_logs_ingestion `batch.max_bytes` above the
Logs Ingestion API 1MB-per-call limit (default
10,000,000 bytes, medium; Microsoft docs + validate) /
V077 pulsar `non-persistent://` topic (not stored while no
subscriber is connected, medium; official docs + validate) /
V078 nats jetstream fixed `message_id` (dedupe drops every
event after the first, high; official docs + validate) /
V079 postgres `on_conflict` (`do_nothing` discards
conflicting rows, low; default `error` fails the whole
batch on one row, low/medium; official docs) /
V080 delay `overflow_strategy=drop_newest` (queue overflow
discard, medium/high; measured on 0.64.0) /
V081 short amqp `properties.expiration_ms` (queued messages
expire in the broker, low/medium; official docs +
validate) /
V082 amqp cannot detect unroutable publishes (no mandatory
equivalent; templated destination or no `routing_key`,
low/medium; official docs) /
V083 doris `headers.max_filter_ratio` (bad rows discarded
while the load succeeds, low-high; official docs +
validate) /
V084 doris `headers.where` (unselected rows never loaded,
medium; official docs + validate) /
V085 greptimedb_logs `extra_params` skip_error /
ignore_errors (failing lines skipped, medium; official
docs) /
V086 fixed aws_sns `message_deduplication_id` (deduped
away, high; official docs + validate) /
V087 small nats source `subscriber_capacity` (overflow
dropped, low-high; official docs) /
V088 small dnstap `max_frame_length` (long frames
discarded, low-high; official docs) /
V089 docker_logs `exclude_containers` prefix match (also
excludes other containers, medium/high; official docs +
validate) /
V090 kubernetes_logs `exclude_paths_glob_patterns` (matched
files never read, medium/high; official docs + validate) /
V091 windows_event_log `ignore_event_ids` /
`max_event_age_secs` (events filtered out, medium; official
docs + validate) /
V092 windows_event_log `max_event_data_length` (values
truncated, low-high; official docs) /
V093 small opentelemetry source `max_concurrent_requests`
(excess requests rejected, low-high; official docs) /
V094 small fluent/logstash `connection_limit` (simultaneous
connections capped, low-high; official docs) /
V095 datadog_agent accepts zero data types (all dropped at
ingress, high; official docs + validate) /
V096 empty prometheus_scrape `endpoints` (no targets, high;
validate) /
V097 empty host_metrics `collectors` (nothing collected,
medium; validate) /
V098 small opentelemetry `batch.max_bytes` (large single
events rejected, low-high; official docs + validate) /
V099 loki `remove_structured_metadata_fields` (fields removed
from body, low; official docs) /
V100 empty splunk_hec_logs/humio_logs `timestamp_key` (no
timestamp, low; official docs + live capture) /
V101 short file `truncate` deadlines (unread data truncated,
low-high; official docs + validate) /
V102 small websocket_server `message_buffering.max_events`
(replay barely retained, low-high; official docs + validate) /
V103 small sample `max_state_bytes` (group state evicted,
low-medium; official docs + validate) /
V104 gcp_stackdriver_logs `severity_key` (field removed from
body, low-medium; official docs) /
V105 aws_s3 `sqs.max_number_of_messages=0` (nothing polled,
high; validate) /
V106 aws_s3 `sqs.delete_failed_message` (failed messages
deleted, low; official docs) /
V107 small syslog `max_length` / unset TCP 100KiB drop (low-high; official docs + validate) /
V108 short aws_cloudwatch_logs `retention` (applied to new groups, low-high; official docs) /
V109 gcp_stackdriver_logs without `severity_key` (all DEFAULT, low; official docs) /
V110 large/unset databricks_zerobus `batch.max_bytes` (Arrow expansion vs SDK limit, low-medium; official docs) /
V111 aws_cloudwatch_logs `create_missing_*=false` with templated names (medium; official docs) /
V112 short databricks_zerobus `stream_options` timeouts (low-medium; official docs) /
V113 datadog_events without `site` defaults to US (low; official docs) /
V114 datadog_traces without `site` defaults to US (low; official docs) /
V115 mezmo without `default_env`/`default_app` mislabels production/vector (low; official docs) /
V116 sematext without `region` defaults to us (low; official docs) /
V117 new_relic without `region` (low; official docs) /
V118 databend `missing_field_as` NULL default hides missing fields (low; official docs) /
V119 honeycomb without `endpoint` defaults to US (low; official docs) /
V120 papertrail without `process` defaults to vector (low; official docs) /
V121 axiom without `region`/`url` uses the default endpoint (low; official docs) /
V122 keep without `endpoint` defaults to localhost:8080 test (medium; official docs) /
V123 `tls.verify_certificate`/`verify_hostname=false` disables verification (medium; official docs) /
V124 webhdfs without `endpoint` defaults to 127.0.0.1:9870 (medium; official docs) /
V125 humio without `endpoint` defaults to cloud.humio.com US (low; official docs) /
V126 elasticsearch without `bulk.index` defaults to vector-%Y.%m.%d (low; official docs) /
V127 elasticsearch without `suppress_type_name` sends doc_type (medium; official docs) /
V128 greptimedb_logs without `dbname` defaults to public (low; official docs) /
V129 pulsar short topic resolves to public/default (low; official docs) /
V130 loki expanded label keys lowercased by default (low; official docs) /
V131 greptimedb_logs without `pipeline_name` defaults to identity (low; official docs) /
V132 doris without `max_retries` retries without limit (low; official docs) /
V133 prometheus_exporter without `address` binds 0.0.0.0:9598 (low; official docs) /
V134 gcp_stackdriver_metrics `default_namespace` literal default (low; official docs) /
V135 clickhouse without `database` uses the server default DB (low; official docs) /
V136 vector sink scheme-less `address` defaults to https (medium; official docs) /
V137 datadog_logs without `site` defaults to US (low; official docs) /
V138 datadog_metrics without `site` defaults to US (low; official docs) /
V139 prometheus_remote_write scheme-less `endpoint` defaults to https (medium; official docs) /
V140 greptimedb_metrics without `dbname` defaults to public (low; official docs) /
V141 socket `mode: udp` has no delivery confirmation (low; official docs) /
V142 aws_cloudwatch_metrics without `region` depends on the AWS default chain (low; official docs) /
V143 datadog_metrics without `default_namespace` sends bare metric names that aggregate (low; official docs) /
V144 mqtt source without `topic` subscribes to the default topic `vector` (medium; official docs) /
V145 amqp source without `queue` consumes the default queue `vector` (medium; official docs) /
V146 eventstoredb_metrics without `endpoint` scrapes localhost:2113 (medium; official docs) /
V147 elasticsearch/opensearch data_stream without dataset/namespace aggregates into generic/default (low; official docs) /
V148 opentelemetry `codec: json` with batching is not a valid OTLP body (medium; official docs) /
V149 splunk_hec indexer acknowledgements disabled counts HTTP success as delivered (low; official docs) /
V150 azure_blob append + blob_append_uuid splits into a new blob per flush (medium; official docs + measured) /
V151 aws_s3 without key_prefix defaults to date=%F with no trailing slash (low; official docs + measured) /
V152 retry_strategy custom without 429/5xx drops batches on transient failures (medium-low; official docs + measured) /
V153 GELF decoding validation defaults to strict, dropping loose GELF at decode (low; official docs + measured) /
V154 opentelemetry source signal_types partial listing leaves unlisted signals in native format (low; official docs + measured) /
V155 console without target defaults to stdout (low; official docs + measured) /
V156 sample exclude events get no sample_rate annotation (low; official docs + measured) /
V157 aggregate without interval_ms flushes every 10s by default (low; official docs + measured) /
V158 gcp_cloud_storage api_key is not used for authentication (medium, low with credentials_path; official docs + measured) /
V159 mqtt source without client_id gets a random id, orphaning the session on restart (medium; official docs + measured) /
V160 nats source without JetStream loses messages while down (low; official docs + measured) /
V161 internal_metrics without emit_incremental into datadog_metrics drops each series' first value (low; official docs + measured) /
V162 exec source streaming never restarts an exited command, that input silently stops (low; official docs + measured) /
V163 aws_sqs delete_message=false redelivers processed messages forever (medium; official docs + measured) /
V164 unauthenticated api bound to a non-loopback address (high; official docs + measured) /
V165 removed api.playground / api.graphql keys reject startup (medium; official docs + measured) /
V166 tiny visibility_timeout_secs redelivers mid-processing (medium/low; official docs + measured) /
V167 memory enrichment flush_interval >= ttl is never readable (medium; official docs + measured) /
V168 datadog_agent multiple_outputs unconsumed ports discarded (medium; official docs + measured) /
V169 memory enrichment ttl=0 / max_byte_size=0 retains nothing (medium; official docs + measured) /
V170 lua hook/timer name reference undefined in source fails real startup (medium; official docs + measured) /
V171 lua timer interval_seconds=0 panics and aborts the task; extremely long intervals effectively never fire (high/medium/low; official docs + measured) /
V172 tag_cardinality_limit max_tracked_keys=0 disables tracking entirely so the protection does nothing (high; 1-2 tracks only the first-seen keys and the rest pass silently, medium; placeholder info; official docs + measured) /
V173 sample ratio>1 (percent spelling) validates and keeps everything; rate=1 / ratio=1 also disable sampling (medium/low; official docs + measured) /
V174 aggregate interval_ms=0 validates but fails real startup; 15+ minutes delays flushing; under 1 second barely aggregates (medium/low; official docs + measured)
V175 sample key_field in template spelling ({{ level }}) loses per-key consistency, and a low-cardinality key_field (level/service) makes buckets all-or-nothing (medium; official docs + measured)
V176 sample group_by as a bare string renders as a constant, collapsing all events into one group (low; official docs + measured) /
V177 sample ratio_field/rate_field in template spelling never resolves and every event falls back to the static rate/ratio (medium; official docs + measured) /
V178 a downstream sample ratio_field named like the upstream rate-mode sample_rate annotation ("10" etc.) is out of range and always falls back (medium; official docs + measured) /
V179 reduce flush_period_ms=0 passes validate but panics at startup and aborts the pipeline; a huge flush_period_ms delays expiry flushing to that period, and expire_after_ms / end_every_period_ms=0 flush immediately so nothing folds (high/medium/low; official docs + measured) /
V180 a merge_strategies key near-miss (mesage etc.) is silently inert and message keeps only the first event (medium/low; official docs + measured)
V181 a huge reduce max_events / end_every_period_ms makes the cap decorative and a hot group stays forever (medium/low; official docs + measured) /
V182 an aws_ec2_metadata fields typo (instance_id etc.) is silently inert and no metadata is attached; fields=[] is a no-op (high/medium/low; official docs + measured) /
V183 a huge delay delay_ms holds events that are lost even on SIGTERM, with no shutdown flush (medium/low; official docs + measured) /
V184 a filter condition contradicting itself with exclusive equalities on one field joined by && drops every event (high; official docs + measured) /
V185 a contradictory route branch condition never matches and everything falls to _unmatched (or vanishes with reroute_unmatched=false) (medium/high; official docs + measured) /
V186 a log_to_metric increment_by_value field that is a near-miss spelling of the upstream-assigned field means the metric series never exists (medium; official docs + measured) /
V187 a downstream reference to aws_ec2_metadata in underscore form (.instance_id) or to a field excluded from fields (.region) is always missing (medium/high; official docs + measured) /
V188 a filter / route / window condition referencing a near-miss spelling of an upstream remap-assigned field, or a del()eted field, never holds (high/medium; official docs + measured) /
V189 a reduce group_by that is a near-miss of the upstream-assigned field collapses every group into one merged event (medium; official docs + measured) /
V190 a dedupe fields.match naming a near-miss of an upstream-assigned field, or a del()eted field, treats distinct events as duplicates and drops them (high/medium; official docs + measured) /
V191 a throttle key_field template referencing a near-miss of an upstream-assigned field, or a del()eted field, renders empty and collapses every event into one bucket (medium/low; official docs + measured) /
V192 an exclusive_route branch condition referencing a near-miss of an upstream-assigned field, or a del()eted field, sends nothing to the branch and everything to _unmatched (high when _unmatched is unwired, medium when wired; official docs + measured) /
V193 a remap del() naming a near-miss of an assigned field silently does nothing, so the field meant to be removed stays in delivered events (medium; official docs + measured) /
V194 a dedupe fields.ignore naming a near-miss of an assigned field excludes nothing, so events differing only in that field pass the duplicate check (medium; official docs + measured) /
V195 a sink encoding.only_fields naming a near-miss of an assigned field silently drops that field from delivery (medium; official docs + measured) /
V196 a sink encoding.except_fields naming a near-miss of an assigned field excludes nothing and the field is delivered as-is (medium; official docs + measured) /
V197 a log_to_metric tags template referencing a near-miss of an assigned field drops the whole tag and merges series (medium; official docs + measured) /
V198 a route branch condition referencing a near-miss of an assigned field sends nothing to the branch and everything to _unmatched (high when _unmatched is unwired, medium when wired; official docs + measured) /
V199 a filter condition referencing a near-miss of an assigned field silently discards every event (high; official docs + measured) /
V200 a reduce group_by naming a near-miss of an assigned field folds every event into one group (medium; official docs + measured) /
V201 a remap branch condition (if / while) referencing a near-miss of an assigned field never runs the branch and always takes the else side (medium; official docs + measured) /
V202 a sink template (path etc.) referencing a near-miss of an assigned field fails to render and the event is dropped (high; official docs + measured) /
V203 a sample / throttle exclude condition referencing a near-miss of an assigned field never excludes, so the events meant to be protected are thinned too (high for sample rate >= 10, otherwise medium; official docs + measured) /
V204 a remap exists() referencing a near-miss of an assigned field is fixed false/true, so a default-fill branch can overwrite the real value (medium; official docs + measured) /
V205 a dedupe fields.match naming a near-miss of an assigned field makes the missing key identical for every event, so distinct events collapse as duplicates (high; official docs + measured) /
V206 a throttle key_field template referencing a near-miss of an assigned field fails to render, so every event shares one bucket (medium; official docs + measured) /
V207 a lua transform event.log reference that is a near-miss of an assigned field is always nil, so an emit guard silently drops every event (medium; official docs + measured) /
V208 a remap assignment whose right-hand side is a near-miss of an assigned field is always null / the default, so the real value never lands (medium; official docs + measured)

Fluent Bit: F001 small `Retry_Limit` (default 1) / F002 no
`Mem_Buf_Limit` / F003 `storage.type=memory` (the default; judged on the effective value, including SERVICE-level `storage.inherit on`) / F004 `tail`
without a DB (high: by default it resumes at EOF on restart and lines
appended while down are skipped; with `Read_From_Head` on it duplicates
instead, medium) / F005 4xx discard and `Retry-After` handling /
F006 `storage.type=memrb` (oldest-chunk discard; explicit discard policy, medium, watch the drop metrics) / F007 filesystem
buffering without `storage.path` / F008 unlimited retries + filesystem
with no total-size cap / F009 `Skip_Long_Lines` enabled / F010 `null`
output (intentional discard, info) / F011 input Tag matching no OUTPUT
(data deleted at routing, high; `fluentbit_metrics` internal input is
info) / F012 long tail `Refresh_Interval` (default 60s; container logs
rotate away) / F013 a long line stops monitoring of the whole file
(`Skip_Long_Lines` off + `Buffer_Max_Size` default 32k) / F014 several
`tail` inputs sharing one DB file (one side's downtime lines are lost on
restart, high) / F015 `Mem_Buf_Limit` where it does nothing (on a
filesystem input it never pauses, low; on an OUTPUT it is an input-only
setting and a startup error, medium) / F016 `storage.total_limit_size`
is an explicit discard policy (info when set, medium when tiny, and
medium on S3 where it does nothing — `store_dir_limit_size` governs) /
F017 emitter-only memory (the re-emit leg of `rewrite_tag` / `multiline`;
the multiline `Buffer` default is undocumented but measured on in 5.2.2,
so unset counts too and only explicit off is exempt; medium when inputs
are filesystem-hardened, else low) /
F018 tiny `Grace` (0-1s medium, 2s with a network output low; `Flush`
longer than `Grace` alone is not flagged — shutdown flush is immediate,
measured on 5.2.2) / F019 `storage.backlog.flush_on_shutdown` off (the
default; info. Measured on 5.2.2: off and on both delivered everything
after a restart with the same `storage.path`, and the reported discard
did not reproduce — it matters only when `storage.path` is ephemeral) /
F020 large `scheduler.cap` (default 2000s; with unlimited or >=9
`Retry_Limit`, redelivery after recovery can lag up to ~33 minutes and
the backlog invites cap-discard / input pause, low).
F021 grep referencing `log` after kubernetes Merge_Log On +
Keep_Log Off (merged records lose `log`; Regex medium, Exclude
low as exclusion silently stops working; measured on 5.2.2) /
F022 `Log_Level` error / off (pause and discard warnings are
warn-level and become invisible; off low, error info;
`FLB_LOG_LEVEL` override is invisible to static audit) /
F023 short `Ignore_Older` (mtime-based skipping can discard
unread files; under 5m medium, under 1h low, raised one notch
with `ignore_active_older_files`; rotation head-skip in
fluent-bit#11406; thresholds stated as judgement calls) /
F024 `storage.pause_on_chunks_overlimit` on (per-input setting;
rotation loss during pause vs bounded disk, info presentation) /
F025 kafka `rdkafka.*` loss settings (`rdkafka.request.required.acks=0`
is medium -- no delivery confirmation; the documented recommended
`1` is info; `message.timeout.ms` under 30s is low; `--dry-run`
passes, measured on 5.2.2) /
F026 inline comments in classic format (classic has no inline
comments; the rest of the line is the value. On `Match` every event
is deleted and on `Retry_Limit` it falls back to the default 1 with
one warning, so high; on `storage.type` it is a startup error, so
medium. Measured on 5.2.2. YAML inline comments are handled
normally and not flagged) /
F027 destructive processor with a negated condition (`neq`/`not_in`/
`not_regex` evaluate true when the field is absent, so content_modifier
delete/hash, sql, or grep exclude can widen to every record; a typo'd
field passes `--dry-run` with no warning, measured on 5.2.2) /
F028 processor condition field without `$` (not record-accessor form, so
the field counts as absent: `eq` never matches, `neq` always does;
measured on 5.2.2) /
F029 processor condition `operator:` (unofficial spelling is ignored and
the combinator defaults to AND, so an intended OR silently becomes AND;
measured on 5.2.2) /
F030 unquoted numeric processor condition value (`value: 200` never matches
`eq`/`regex` on numeric or string fields and always matches
`neq`/`not_regex`; quoted `"200"` matches both; measured on 5.2.2/5.1.5) /
F031 processor condition threshold operators `gt`/`lt`/`gte`/`lte` (for
positive numeric fields `gt`/`gte` are always true and `lt`/`lte` always
false regardless of threshold; 0/absent/non-numeric behave as 0; measured
on 5.2.2/5.1.5) /
F032 shared up-chunk pool with filesystem + multiple destinations +
unlimited retry (`storage.max_chunks_up`, default 128, is shared by all
filesystem inputs with no per-destination reservation; a stalled
destination can stall healthy ones, fluent-bit#11370, info) /
F033 `http_server.max_connections` above the effective
`net.max_connections` cap (default 64 x workers) is unreachable
(official 5.2.2 warning; `--dry-run` passes silently, measured) /
F034 connection/request limit keys written in SERVICE are ignored
with one warning line (the raised cap never applies, measured 5.2.2) /
F035 `parser.max_json_tokens` above the 16Mi effective cap does
nothing (2147483647 turns 413 into 400, official) /
F036 decoded-body cap vs buffer cap contradiction (opentelemetry:
above-buffer part unreachable; others: decoded <= buffer lowers the
effective compressed limit, info) /
F037 idle timeout disabled under a finite connection cap (idle
connections can hold every slot, official warning, low) /
F038 `net.max_connections` on a non-network input aborts the process
(SIGABRT on tail / dummy / cpu, `--dry-run` and runtime, measured
5.2.2) /
F039 non-integer `net.max_connections` (`abc` / `-1` / `1.5`) is
accepted with no warning (effective cap not guaranteed, measured
5.2.2, low) /
F040 syslog / forward `unix_perm` parses (octal prefix) to a mode
with no write bit (`abc` / `8` / `rw-rw----` become 0000; nobody can
send, only senders see EACCES, measured 5.2.2) /
F041 `unix_perm` world-writable (`0666`, `-1` becomes 07777; local
log-spoofing path, info) /
F042 forward output `retain_metadata_in_forward_mode` enabled (default
changed to true in 5.0.4; the extended metadata form makes Fluentd
discard every record, per official docs plus wire-format measurement on
5.2.2; medium because the peer is unknown) /
F043 forward output `require_ack_response` not enabled (default false,
no delivery confirmation; with true a missing ack fails the flush and
retries, measured 5.2.2, low) /
F044 s3 / gcs `static_file_path` enabled with no `$UUID`/`$INDEX` (disables the automatic UUID suffix, so a later upload in the same time-granularity bucket overwrites the same key; day granularity high, minute medium, second low; official docs plus 5.2.2 --dry-run measurement) /
F045 systemd input `systemd_filter_type and` with different values
for the same single-valued key (e.g. `_SYSTEMD_UNIT` can never match
both, so collection is always zero; the default-or multi-unit
enumeration is not flagged; --dry-run passes, measured 5.2.2; high).
F046 a field the parser filter deletes (`kubernetes` without
`Reserve_Data`, the `Key_Name` without `Preserve_Key`) is referenced
by a later grep `Regex` or a second parser (missing field drops the
record; only provable provenance is flagged; measured 5.2.2; medium).
F047 `drop_unrecoverable_records` enabled on es (per-item 4xx
records in a bulk response are permanently dropped while the chunk
counts as success; measured 5.2.2 against a mock _bulk: sent once,
dropped, no retry; medium; opensearch not measured, not flagged).
F048 `tag_key` on the opentelemetry input is silently ignored (the
tag stays `v1_logs` etc., so Match patterns written against the
record value match nothing and routing drops everything; upstream
issue #13174; measured 5.2.2: attribute app.foo still tagged
v1_logs; high).
F049 es index name over 255 bytes (`could not format Index`: the
_bulk request is never sent and the whole chunk is discarded
without retry; measured 5.2.2 with a 300-char index; high).
F050 small es `buffer_size` (the buffer that reads the
`_bulk` response; measured 5.2.2: 8k with a ~27kB
`errors:false` response still gave `http_do=-1`,
full-batch retry, discard at `Retry_Limit`, while 512k
succeeded in one request; <4096 high, <=64KiB medium,
<512KiB low).
F051 throttle filter at an extreme rate (defaults
Rate=1/Interval=1/Window=5, so merely adding the filter caps the
matched stream at ~1 record/sec and drops the excess; a non-numeric
Rate silently falls back to 1; measured 5.2.2: 5 of 20 delivered,
no warning; <=1/min or unset/invalid Rate with Match * is medium,
Print_Status downgrades one step) /
F052 routes without a default route (Direct Routing, 4.2+;
unmatched records are dropped even with a match="*" output, and a
condition-less route delivers nothing; measured 5.2.2, --dry-run
passes, no warning; medium, suppress if selective routing is
intentional). F053 routes.logs on a multi-signal input
(opentelemetry etc.) silently drops metrics/traces
(no signal route medium; routing them to the same output
as logs does not rescue them, high; a separate OUTPUT
instance per signal is required, measured 5.2.2) /
F054 route destination typo / dangling output reference
(accepted silently, records dropped; default-route typo
high, plugin-name reference to an aliased output is also
invalid; --dry-run passes, measured 5.2.2).
F055 opentelemetry output with `logs_body_key` but
`logs_body_key_attributes` unset/false (the default; fields other
than the body -- level/service/request_id etc. -- are not sent as
attributes; body 5/5 arrived, attributes 0/5, measured 5.2.2,
medium).
F056 sampling processor `sampling_percentage` integer truncation
and default (0.1/0.5 truncate to 0% and drop everything, high;
1.0 keeps only 1%, high; 2.5 becomes 2%, medium; omitted defaults
to keeping 10%, medium; over 100 keeps everything, low; measured
with 1000 traces, --dry-run passes).
F057 cloudwatch_logs dynamic `log_group_template` without
`auto_create_group` (default false; newly rendered groups are not
created, stream creation / PutLogEvents keep failing, and template
failures fall back into `log_group_name`; unset medium, explicit
false low, suppress when groups are pre-created by IaC; --dry-run
passes, measured 5.2.2).
F058 fts processor without explicit `error_mode` (default drop;
policy errors discard the affected record; omitted/drop delivered
0 of 3 and keep delivered 3, measured 5.2.2, low; drop is the safe
side for redaction policies).
F059 `expect` filter `action exit` (one non-matching record stops the
service; --dry-run passes, exit 255 measured 5.2.2, medium) /
F060 `record_modifier` `allowlist_key` starving a later grep (missing
field Regex drops everything, 0 of 3 measured 5.2.2, medium) /
F061 Lua filter runtime errors drop the record (nil index, 0 of 3
measured 5.2.2, low) /
F062 `nest` lift without `Add_prefix` overwriting same-name fields
(`namespace_name` replaced by the nested value, measured 5.2.2, low) /
F063 a field deleted by `modify` still required by a later grep
(`Remove` / `Rename` old name / `Remove_wildcard` prefix match drop
everything, measured 5.2.2, high; `Remove_wildcard` is a literal
prefix, so `k_*` removes nothing) /
F064 `kubernetes` filter `Buffer_Size` default 32k (large pod specs
lose their metadata; with a downstream grep reference the records
drop instead; measured with a ~40KB pod response, low-medium) /
F065 small service `multiline_buffer_limit` (default 2MB; <=32KiB
medium, <=256KiB low; a limit of 200 split one 21-line message into
19 records with the truncation flag only in metadata, measured
5.2.2; 0 disables and is not flagged) /
F066 kafka input `group_id` / offset start left at defaults (unset
`group_id` falls back to `fluent-bit`, sharing one consumer group
with unrelated deployments, medium; unset
`rdkafka.auto.offset.reset` inherits librdkafka's largest/latest,
so a new group skips the backlog, low; docs/source-based) /
F067 multiline filter with `Buffer` explicitly off (splits at chunk
boundaries and continuations arrive orphaned, measured on 5.2.2 even
with tail, medium; the unset default is on and not flagged) /
F068 rewrite_tag new tag with no matching OUTPUT (high when
KEEP=false, medium when only the re-emitted copy vanishes with
KEEP=true, info for dynamic tags; every Rule is judged, only the
first matching Rule fires; measured delivered-zero with no warning
on 5.2.2) /
F069 comma-joined record_modifier whitelist (treated as one literal
key name; high when no other effective whitelist_key remains,
medium when only the missing fields are stripped; measured on
5.2.2; use one whitelist_key line per key or a YAML list) /
F070 pattern-style record_modifier whitelist (`lev.*`, `.*`,
`level|message` are literal key names, not regex/glob;
measured delivered-zero with no warning on 5.2.2; high when
nothing else keeps the record, medium when an exact key or a
same-filter Record/UUID_key rescues it) /
F071 tail `truncate_long_lines` enabled (long lines are delivered cut at
`Buffer_Max_Size` with the tail silently gone; measured on 5.2.2: a 20k
JSON line cut to ~15k, tail marker lost, parse failed to a raw `log`
field, no warning; medium with a JSON parser, otherwise low; F013/F009
are suppressed when truncate is on, as truncate wins) /
F072 `rate_gate` on udp/syslog inputs (the 5.1+ per-input rate gate
pauses the input past the limit, but udp has no sender notification or
retransmission; measured on 5.2.2: `max_records 5`, 60 datagrams at
50/s, only 18 delivered. syslog has no pause callback and drops via
chunk-append rejection; udp modes medium, syslog tcp modes low; a gate
without limits and tail/HTTP inputs are exempt) /
F073 s3 `retry_exhausted_action` (5.0.7+; default `quarantine` keeps
the chunk, `delete` permanently removes it on retry exhaustion with no
delete-specific log line, measured on 5.2.2; high with
`no_retries`/0, medium with a small `Retry_Limit`, otherwise low;
invalid values such as `leave` pass `--dry-run` but fail plugin init at
startup, high; a finite `quarantine_dir_limit_size` switches newly
exhausted chunks back to deletion at the limit, low; measured deleting
from the first chunk at a 1-byte limit) /
F074 throttle filter shared budget (the limit is per filter instance,
not per tag, so every matched tag competes for one bucket; measured on
5.2.2: app.a/app.b 40 each behind one `Match *` throttle at Rate 5
delivered 25 total with no warning, per-tag instances delivered 50;
broad match low, info with `Print_Status`; extreme rates are F051) /
F075 systemd `Read_From_Tail` on with no DB (every restart seeks to
the journal tail and downtime entries are skipped for good; official
behaviour plus `--dry-run` passing measured on 5.2.2, medium; DB under
/tmp or /run low) /
F076 `Kube_Tag_Prefix` mismatch with the tail `Tag`/`Path` (a length
difference breaks the pod name, no kubernetes metadata is attached and
`Merge_Log` is not applied, measured on 5.2.2, medium; same length
info; a static Tag is also medium; suppressed with `Regex_Parser` /
`rewrite_tag`) /
F077 tag reaching a `nats` output is not a valid subject
(space / * / > / empty segment: the whole chunk is dropped
with no retry, measured on 5.2.2, medium;
`invalid_subject_action encode` avoids it, any value other
than reject/encode fails plugin init at startup, high; a
tail `*` expansion is exempt) /
F078 syslog output truncation (`syslog_maxsize` unset/0 is the
2048-byte default and the tail is cut, low; <=512 medium;
measured on 5.2.2) /
F079 es/opensearch `id_key` on a low-cardinality field
(`$level` etc. collapses onto one `_id`; create accepts the
409, index overwrites, so records after the first vanish,
high; an update/upsert design is low; measured on 5.2.2) /
F080 unbalanced regex in a `modify` condition (`--dry-run`
passes but the process crashes on the first record, high;
measured on 5.2.2) /
F081 leftover `alter_size` filter (`remove` deterministically
deletes chunk tails, medium (low when Match is scoped);
`add` injects synthetic records, low; measured on 5.2.2) /
F082 `read_newly_discovered_files_from_head Off` (lines written
between creation and discovery of a new file vanish, medium;
default/On reads from the head; measured on 5.2.2) /
F083 `Rotate_Wait` below the 5s default (late flushes after
rotation are lost; <=1 medium, <5 low; 0 fails at startup;
measured on 5.2.2) /
F084 multiline filter `flush_ms` huge (the tail record of each
group is held in memory and permanently lost on crash; >=60s
low, >=300s medium; `flush_ms 0` and a misplaced parser key
`flush_timeout` on the filter fail at startup, low; measured
on 5.2.2) /
F085 `Docker_Mode_Flush` huge (split records are held and
permanently lost after SIGKILL + restart; >=60s low, >=300s
medium; 0 and the 4s default are not flagged; measured on
5.2.2) /
F086 multiline parser `Flush_Timeout` huge (the last group is
held, not delivered even on shutdown flush, and permanently
lost after SIGKILL + restart; >=60s low, >=300s medium;
audits classic `[MULTILINE_PARSER]`, YAML `multiline_parsers:`,
and `Parsers_File` targets; measured on 5.2.2) /
F087 parser `Time_Key` / `Types` naming a field the regex never
captures (a `Time_Key` typo silently keeps collection time on every
record, medium; an absent `Types` field is a silent no-op, low;
measured on 5.2.2) /
F088 parser `Types` integer/float conversion failure (silently
becomes 0 / 0.0, indistinguishable from a real zero, low; bool
failure warns and keeps the string, so it is not flagged; measured
on 5.2.2) /
F089 parser `Skip_Empty_Values` (defaults On, so empty captures
vanish and "empty" vs "absent" is indistinguishable; unset info,
explicit On low, Off clean; measured on 5.2.2) /
F090 parser `Regex` missing anchors (it is a search, not a
full match, so text outside the match is discarded with no
warning; both ends missing medium, one end low; measured
on 5.2.2) /
F091 parser `Time_Format` without a timezone (no `%z` etc.
means the time is read as UTC whatever the process TZ says,
so a JST log lands 9 hours off, low; an explicit
`Time_Offset` etc. is clean; measured on 5.2.2) /
F092 parser `Logfmt_No_Bare_Keys On` (a line with a bare key
fails wholesale and passes through raw, losing every
structured field, low; the default Off keeps bare keys as
true; measured on 5.2.2) /
F093 parser `Time_Key` without `Time_Format` (time extraction is
skipped wholesale and ingest time is used, no warning, low;
measured on 5.2.2) /
F094 parser `Time_Format` without `Time_Key` (the target defaults
to the field literally named `time`, which is deleted when parsed;
a differently named field is never promoted, low; measured on
5.2.2) /
F095 parser `Time_Strict Off` (records whose time does not parse
are dropped wholesale with an encoder error; default and On keep
them at ingest time, medium; measured on 5.2.2) /
F096 parser `Time_Zone` combined with `Time_Offset` or
`Time_System_Timezone` (rejected at startup, stopping the whole
pipeline, medium; measured on 5.2.2) /
F097 parser `Time_Format` without a year (the current year is
filled in, so delayed/redelivered/backfilled logs around New
Year land in the wrong year, low; measured on 5.2.2) /
F098 parser `Decode_Field json` top-level expansion (inner keys
silently overwrite outer keys of the same name, low; measured
on 5.2.2) /
F099 parser `Format json` plus `Decode_Field_As escaped`
(double unescaping turns legitimate backslashes into control
characters or drops them, low; measured on 5.2.2) /
F100 parser dead `Time_Offset` (`%z` in `Time_Format` or
`Time_System_Timezone On` takes precedence and the offset is
ignored, low; measured on 5.2.2) /
F101 SERVICE `storage.type filesystem` not inherited by inputs
(without `storage.inherit on`, inputs with no own `storage.type`
stay on memory, medium; measured on 5.2.2) /
F102 `storage.delete_irrecoverable_chunks` enabled (corrupt
chunks are deleted at startup, removing recovery/forensic
material, low; measured on 5.2.2) /
F103 invalid `storage.max_chunks_up` (0 or non-numeric silently
falls back to the default 128, so the cap does nothing; a negative
value disables the cap, low; measured on 5.2.2) /
F104 no DLQ for retry-exhausted chunks (filesystem + finite
`Retry_Limit` without `storage.keep.rejected` deletes exhausted
chunks with no copy left, info; measured on 5.2.2) /
F105 `storage.backlog.mem_limit` 0 / tiny / non-numeric (0 means
chunks left from the previous run are never delivered, medium;
non-numeric becomes unlimited, low; measured on 5.2.2) /
F106 invalid `storage.checksum` (a typo silently means off, low;
measured on 5.2.2) /
F107 invalid SERVICE `storage.type` (warn only, treated as memory
even with `storage.inherit on`, medium; measured on 5.2.2) /
F108 invalid or tiny `storage.rejected.limit` (DLQ copy is skipped
even with `storage.keep.rejected on`, medium/low; measured on
5.2.2) /
F109 `record_modifier` allowlist without a body key (records are
delivered with the body stripped, low; measured on 5.2.2) /
F110 splunk `event_key` drops the other fields (low, info with
`event_field`; a missing key falls back to the whole record,
measured on 5.2.2) /
F111 `counter` / `flowcounter` output (counts only, delivers
nothing, info; no retry findings; measured on 5.2.2) /
F112 `format template` drops unreferenced fields (a missing key
stays literal `{key}` in the output, low; measured on 5.2.2) /
F113 kinesis `log_key` / `data_keys` whitelist the sent fields
(low; official docs) /
F114 loki `tenant_id_key` drops failed tenants' records
(`tenant_id_key_error_handling` defaults to `partial_success`,
medium; official docs) /
F115 tail `exclude_path` covers `path` (no files collected,
high; measured on 5.2.2) /
F116 syslog UDP `buffer_max_size` does not raise the message
cap (only `buffer_chunk_size`, default 32,768, low; official
docs) /
F117 http `body_key` drops other fields (with `headers_key`,
low; measured on 5.2.2) /
F118 grep `Logical_Op and` with mutually exclusive
`Regex` on one field (zero delivery, medium/high;
measured on 5.2.2) /
F119 forward input `buffer_max_size` too small
(default 6,144,000; chunks dropped, medium; measured
on 5.2.2) /
F120 kafka `message_key` / `message_key_field` narrows
sent fields (low; official docs + dry-run) /
F121 bigquery `skip_invalid_rows` (invalid rows
dropped, medium) / `ignore_unknown_values` (unknown
fields dropped, low) /
F122 loki `remove_keys` deletes the body `log`/`message`
field (medium; measured on 5.2.2) /
F123 exec input `buf_size` too small (default 4,096;
long lines split, low; measured on 5.2.2) /
F124 gelf without `gelf_short_message_key` (every record
dropped, high; measured on 5.2.2) /
F125 gelf `packet_size` too small (128-chunk cap drops
large records, low/medium; measured on 5.2.2) /
F126 udp input receive cap too small (default 32KB;
large datagrams vanish silently, low/medium; measured
on 5.2.2) /
F127 http input `tag_key` with no `Match *` output
(unmatched tags dropped after a 201, medium; measured
on 5.2.2) /
F128 multiple azure_blob / azure_kusto instances sharing
the buffer key/directory (medium; official docs) /
F129 azure_blob / azure_kusto
`delete_on_max_upload_error` (buffer file deleted,
medium; official docs) /
F130 chronicle `api` left on legacy (deprecated, info;
official docs) /
F131 azure_kusto `log_key` (default `log`) / chronicle
`log_key` narrows sent fields (low; official docs +
dry-run) /
F132 http input `buffer_max_size` too small (413
rejections, medium; measured on 5.2.2) /
F133 file `format template` (default `{time} {message}`
drops other fields, low/medium; measured on 5.2.2) /
F134 file `on_missing_field` / `on_limit_reached` drop
(dynamic destinations discarded, medium; official docs +
dry-run) /
F135 small file rotate retention (old logs deleted early,
low/medium; official docs) /
F136 tcp/udp `raw_message_key` (only the literal key name
is sent, high; measured on 5.2.2) /
F137 stackdriver `text_payload_key` (narrowed to the body
field, structured fields lost, low; official docs +
dry-run) /
F138 small http input `parser.max_records` etc. (whole
batch 413, low/medium; measured on 5.2.2) /
F139 multiline `partial_message` pending cap (fragments
pass through unconcatenated, low/medium; official docs +
dry-run) /
F140 long s3/gcs/azure `upload_timeout` (un-uploaded data
lingers locally, low/medium; official docs) /
F141 kubernetes filter namespace_exclude (namespace
annotation can exclude every Pod's logs, medium; official
docs + dry-run) /
F142 pgsql destination indeterminate (legacy keys silently
ignored, missing keys fall back to libpq env, medium/high;
measured on 5.2.2) /
F143 mqtt input `buffer_size` small or unset (payloads over
the 2,048-byte default dropped, medium/high; official docs +
dry-run) /
F144 splunk `splunk_send_raw` (unknown keys reject the batch,
medium; official docs + dry-run) /
F145 cloudwatch_logs `log_key` (other fields dropped, low;
official docs) /
F146 small rewrite_tag `emitter_mem_buf_limit` (re-emit
stalls and records lose their destination, low-high; official
docs + dry-run) /
F147 input `routable=false` (all records discarded, high;
official docs + measured) /
F148 blob `upload_failure_action=delete` (original deleted on
failure, high; official docs + dry-run) /
F149 log_to_metrics `discard_logs` (all logs discarded,
medium; official docs) /
F150 low kmsg `prio_level` (normal logs dropped, low-high;
official docs) /
F151 small head `buf_size` (default 256 bytes, low-medium;
official docs) /
F152 fixed forward `tag` (downstream match misses dropped,
low; official docs) /
F153 kubernetes_events `kube_watch_timeout=0` (hung watch
never recovers, medium; official docs + dry-run) /
F154 short kubernetes_events `kube_retention_time` / small
`kube_request_limit` (events missed, low-high; official docs) /
F155 short docker_events reconnect window (gives up, then
silently stops, low-medium; measured) /
F156 small docker_events `buffer_size` (low-medium;
official docs) /
F157 datadog `dd_message_key` absent means no `message`
remap (low; live capture) /
F158 azure `log_type` charset / `log_type_key` fallback
misdelivery (low-medium; official docs) /
F159 azure_logs_ingestion `table_name` missing `_CL` / stream prefix (medium-high; official docs) /
F160 checklist `record` overwrites existing fields (medium-high; measured) /
F161 winevtlog without `db` loses downtime events (high) / winlog without `db` duplicates (medium; official docs) /
F162 azure `log_type` ending `_CL` misdelivers to `_CL_CL` (medium; official docs) /
F163 winevtlog `ignore_missing_channels` (medium; official docs) /
F164 splunk `splunk_send_raw` ignores `time_key` (medium; official docs) /
F165 oracle_log_analytics `oci_config_in_record` without record injection drops chunks (high; official docs) /
F166 nrlogs without `base_uri` defaults to US (low; official docs) /
F167 td without `Region` defaults to us (medium; official docs) /
F168 chronicle without `region` defaults to us (low; official docs) /
F169 collectd without `typesdb` uses the default types.db (low; official docs) /
F170 kafka-rest without `topic` defaults to fluent-bit (medium; official docs) /
F171 es/opensearch without `suppress_type_name` sends _type (medium; official docs) /
F172 azure_kusto without `ingestion_mapping_reference` (low; official docs) /
F173 azure uses the end-of-support Data Collector API (medium; Microsoft) /
F174 opentelemetry port unset (80) / 4317 without grpc (low-medium; official docs) /
F175 azure_blob `auto_create_container` defaults true (low; official docs) /
F176 gcs without `google_service_credentials` falls back to metadata server (low; official docs) /
F177 kafka without `topics` defaults to fluent-bit topic (medium; official docs) /
F178 loki without `labels` defaults to job=fluent-bit only (low; official docs) /
F179 es without `index` defaults to fluent-bit (low; official docs) /
F180 tcp without `format` defaults to msgpack (low; official docs) /
F181 kinesis_streams without `time_key` adds no timestamp (low; official docs) /
F182 s3 without `region` defaults to us-east-1 (low; official docs) /
F183 kafka `topic_key` value outside `topics` silently falls back to the first topic (medium; official docs) /
F184 s3 `store_dir` defaults to /tmp with no size limit (medium; official docs) /
F185 slack without `webhook` fails plugin init at startup (medium; measured) /
F186 logdna without `api_key` fails plugin init at startup (medium; measured) /
F187 influxdb without `database` writes to the fluentbit DB (low; official docs) /
F188 blob without `database_file` re-sends files on every restart (medium; measured) /
F189 logdna without `app` defaults to Fluent Bit (low; official docs) /
F190 gcs `store_dir` defaults to /tmp with no size limit (medium; official docs) /
F191 splunk without `splunk_token` fails plugin init at startup (medium; measured) /
F192 syslog without `syslog_message_key` sends an empty message (medium; official docs) /
F193 azure_blob without `tls` defaults to plain HTTP (medium; official docs) /
F194 kinesis_firehose without `delivery_stream` / `region` fails plugin init at startup (medium; measured) /
F195 datadog without `tls` sends the API key and log bodies over plain HTTP (high; official docs + measured) /
F196 loki without `host` defaults to 127.0.0.1:3100 (medium; official docs + measured) /
F197 opentelemetry without `host` defaults to 127.0.0.1:80, not the Collector 4318 (medium; official docs + measured) /
F198 http without `host` defaults to 127.0.0.1:80 (medium; measured) /
F199 bigquery without `dataset_id`/`table_id` has no destination (medium; official docs) /
F200 bigquery without credentials: no ADC support, env var is GOOGLE_SERVICE_CREDENTIALS (low; official docs) /
F201 stackdriver without `resource` aggregates under global (low; official docs) /
F202 forward without `host` defaults to 127.0.0.1:24224 (medium; official docs + measured) /
F203 cloudwatch_logs without `region`/`log_group_name` has no destination (medium; official docs + measured) /
F204 azure without `customer_id`/`shared_key` cannot authenticate (medium; official docs + measured) /
F205 azure without `log_type` lands in the default `fluentbit` type (low; official docs + measured) /
F206 gelf without `host` defaults to 127.0.0.1:12201 (medium; official docs + measured) /
F207 gelf `mode udp` has no delivery confirmation (low; official docs) /
F208 es/opensearch without host defaults to 127.0.0.1:9200 (medium; official docs + measured) /
F209 kafka without brokers has no destination (medium; official docs + measured) /
F210 s3 without bucket has no destination (medium; official docs + measured) /
F211 kinesis_streams without stream/region has no destination (medium; official docs + measured) /
F212 datadog without apikey cannot authenticate (medium; official docs + measured) /
F213 azure_blob without account_name/container_name has no destination (medium; official docs + measured) /
F214 td without api/database/table has no destination or credentials (medium; official docs + measured) /
F215 datadog without host defaults to the US intake (low; official docs + measured) /
F216 syslog without host defaults to 127.0.0.1:514 (medium; official docs + measured) /
F217 splunk without host defaults to 127.0.0.1:8088 (medium; official docs + measured) /
F218 chronicle without customer_id/log_type has no destination (medium; official docs + measured) /
F219 oracle_log_analytics without its two required keys has no destination (medium; official docs + measured) /
F220 influxdb without host defaults to 127.0.0.1:8086 (medium; official docs + measured) /
F221 tcp without host defaults to 127.0.0.1:5170 (medium; official docs + measured) /
F222 nats without host defaults to 127.0.0.1:4222 (medium; official docs + measured) /
F223 websocket without host defaults to 127.0.0.1:80 (medium; official docs + measured) /
F224 arvancloud_cloudlogs without apikey cannot authenticate (medium; official docs + measured) /
F225 prometheus_remote_write without host defaults to 127.0.0.1:80 (medium; official docs + measured) /
F226 kafka-rest without host defaults to 127.0.0.1:8082 (medium; official docs + measured) /
F227 udp without host defaults to 127.0.0.1:5170 with no delivery confirmation (medium; official docs + measured) /
F228 gcs without bucket has no destination (medium; official docs + measured) /
F229 azure_kusto without ingestion_endpoint/database_name/table_name has no destination (medium; official docs + measured) /
F230 kubernetes K8S-Logging.Exclude lets pods opt out via annotation (low; official docs + measured) /
F231 kubernetes K8S-Logging.Parser lets pods choose the parser (low; official docs + measured) /
F232 file output without mkdir cannot write when Path is missing (low; official docs + measured) /
F233 s3 without file_delivery_attempt_limit tries file delivery once (low; official docs + measured) /
F234 loki auto_kubernetes_labels turns every k8s label into a stream label (low; official docs + measured) /
F235 file output without Path/File writes ./<tag> in the working directory (low; official docs + measured) /
F236 vivo_exporter is a volatile queue, unwatched data evaporates (medium/low; official docs + measured) /
F237 prometheus_textfile without path collects nothing and looks healthy (medium; official docs + measured) /
F238 health input without host/port passes dry-run then fails init (medium; official docs + measured) /
F239 elasticsearch input without hostname answers sniffing with localhost (low; official docs + measured) /
F240 skywalking default destination/service names misroute and aggregate (low; official docs + measured) /
F241 collectd input without listen binds all interfaces (low; official docs + measured) /
F242 websocket output without format leaves payload format unclear (low; official docs + measured) /
F243 prometheus_remote_write without uri posts to the default path (low; official docs + measured) /
F244 statsd without metrics enabled feeding only metrics-only outputs (medium; official docs + measured) /
F245 log input routed only to metrics-only outputs vanishes entirely (medium; official docs + measured) /
F246 record_modifier allowlist_key plus remove_key drops the whole record (high; official docs + measured) /
F247 lua / wasm filter missing required keys fails startup (medium; official docs + measured) /
F248 health_check on but http_server off opens no health endpoint (low; official docs + measured) /
F249 grep Logical_Op with Regex and Exclude behaves unlike the manual (low; official docs + measured) /
F250 rewrite_tag new tag re-matching its own Match is rejected as a cycle (medium/low; official docs + measured) /
F251 content_modifier unknown action / extract without pattern / context or converted_type value typos / convert without converted_type / otel_scope context-key mismatch fails real startup (medium; --dry-run passes; convert is a valid action; official docs + measured) /
F252 hot_reload thread safety disabled (low; official docs + measured) /
F253 processor signal type differs from the input and never runs (medium; official docs + measured) /
F254 small hot_reload.timeout aborts the process on reload (medium/low; official docs + measured) /
F255 unknown classic section (typo such as [OUTPT], or [STREAM_TASK] in the main config) is warned about and ignored (high; official docs + measured) /
F256 huge SERVICE Flush (delivery delayed up to that long; buffered data lost on abnormal exit; low at 300s+, medium at 3600s+, judged on the adaptive-clamped value; official docs + measured) /
F257 stream-emitted tag with no matching OUTPUT (tag-less stream emits under the stream name; high when the source tag is also unrouted, medium when only the copy vanishes; streams_file is followed so stream-consumed tags are not false F011; official docs + measured)
F258 unlimited Retry_Limit + memory input + Mem_Buf_Limit pauses the input for the whole outage (medium; official docs + measured) /
F259 near-miss SERVICE keys (flush_interval / grace_period etc.) are unknown properties and ignored (low/medium; official docs + measured) /
F260 unknown YAML top-level section (typo such as servce:) is warned about and ignored (medium for near-miss names, low otherwise; list/scalar/empty/nested values and unknown pipeline components abort the load and are G002; YAML stream_processor: tasks are parsed so stream-consumed tags are not false F011 and emitted tags get F257; official docs + measured)
F261 a defaults: anchor referenced nowhere is never applied (high when it carries durability keys such as storage.type, medium otherwise; defaults: is not auto-applied and typos inside an unreferenced anchor pass unchecked; references across includes are tracked; official docs + measured) /
F262 metrics_selector action / context / operation_type value typos (includ, delete_label, regex_match) pass --dry-run but kill the whole input at runtime (high; valid values are include/exclude, metric_name/delete_label_value and prefix/substring; official docs + measured) /
F263 memrb input + unlimited retry silently overwrites the ring buffer (high; default ring ~9.8K, dropped_records stays 0 and no drop metric appears in the metrics API; mirror image of F258; official docs + measured) /
F264 a grep Logical_Op value typo (andd, xor) is not an error: it silently falls back to legacy semantics, so records an intended AND was written to drop pass through (high; official docs + measured) /
F265 a modify Condition name typo (Key_exist) passes --dry-run but fails real startup with Invalid config for condition (medium; rule-name typos are rejected by --dry-run; official docs + measured) /
F266 a sql processor query that is missing or lacks the terminating semicolon passes --dry-run but fails real startup parsing (medium; even with the semicolon, a WHERE/SELECT field typo silently drops every record; official docs + measured) /
F267 a sampling processor type that is missing or mistyped (head, probabilistc; only probabilistic / tail are valid, no default) passes --dry-run but fails real startup (medium; official docs + measured) /
F268 malformed sampling tail conditions (unknown type, HTTP-code status_codes, latency threshold_ms spelling, missing required keys, bad match_type, inverted ranges) pass --dry-run but fail real startup; empty arrays never match (medium; official docs + measured)
F269 malformed sampling_settings contents (keys for the other type, OTel num_traces, empty block, bad booleans) pass --dry-run but fail real startup (medium; official docs + measured)
F270 cumulative_to_delta initial_value outside auto/keep/drop, bad booleans, and negative max_series/max_staleness pass --dry-run but fail real startup; initial_value plus drop_first silently ignores drop_first (medium/low; official docs + measured) /
F271 signal-specific processors (sampling=traces; cumulative_to_delta/metrics_selector/labels=metrics) placed under another signal are silently inert and everything passes through (medium; official docs + measured) /
F272 labels processor insert/update/upsert take a single "key value" string; list/map forms and a lone key pass --dry-run but fail real startup (medium; official docs + measured) /
F273 systemd lowercase / strip_underscores combined with journald_otel breaks exact journal field matching and the body comes out empty (high/medium; official docs + measured) /
F274 Python-style named groups (?P<name>...) in grep / rewrite_tag / content_modifier extract pass --dry-run but fail regex compilation at real startup (medium; official docs + measured) /
F275 after systemd lowercase / strip_underscores, a downstream grep / rewrite_tag referencing the pre-rename uppercase journal keys (_SYSTEMD_UNIT / MESSAGE etc.) drops everything, never excludes, or never fires (high/medium; official docs + measured) /
F276 inserting "yes" etc. via content_modifier and converting to boolean right after silently yields false (only "true" is true) (medium; official docs + measured) /
F277 otel_* attributes set before opentelemetry_envelope are wiped by the envelope initialisation (medium; official docs + measured) /
F278 contradictory modify Conditions (Key_exists plus Key_does_not_exist etc.) mean no rule ever runs (medium; official docs + measured) /
F279 a modify Rename / Copy / Add whose target was already created earlier in the same instance silently never fires (medium; official docs + measured) /
F280 content_modifier hash / convert etc. after delete in one chain is a silent no-op, and a duplicate insert keeps the first value (medium/low; official docs + measured) /
F281 a lua filter mutating record then returning 0 discards the edits, and an unconditional return -1 drops every record (medium/high; official docs + measured) /
F282 record_modifier Record ${field} is environment expansion and comes out empty, and $field stays literal (medium; official docs + measured) /
F283 a multiline key_content naming a key an earlier modify renamed or removed away never merges and records pass through unmerged (medium; official docs + measured) /
F284 otel_* attributes set with neither opentelemetry_envelope nor an opentelemetry output reach nowhere (low; official docs + measured) /
F285 a modify Condition naming a key an earlier modify renamed or removed away never holds, so every rule in that filter is dead (medium; official docs + measured) /
F286 a grep Regex / Exclude key that is a near-miss of a key an earlier modify sets drops everything (Regex) or excludes nothing (high/medium; official docs + measured) /
F287 a modify Condition key that is a near-miss of a key an earlier modify sets never holds, so every rule in that filter is dead (medium; official docs + measured) /
F288 a record_modifier whitelist_key that is a near-miss of a key an earlier modify sets removes the intended key, and alone drops the whole record (high/medium; official docs + measured) /
F289 a modify Remove / Rename key that is a near-miss of a key an earlier modify sets silently does nothing, leaving the original key in delivered records (medium; official docs + measured) /
F290 a lua call naming a function the inline code does not define passes --dry-run but fails filter initialization at startup and stops all delivery (high; official docs + measured) /
F291 a record_modifier Remove_key that is a near-miss of a key an earlier filter sets silently does nothing and the key stays delivered (medium; official docs + measured) /
F292 a parser Key_Name naming a key renamed away upstream, or a near-miss, silently never parses and the record is delivered unparsed (medium; official docs + measured) /
F293 a Fluentd-style Match pattern ({a,b} or space-separated) is treated as a literal and matches no tag (high for outputs, medium for filters; official docs + measured) /
F294 a modify Add for a key an earlier filter already set silently does nothing and the earlier value is delivered (medium; official docs + measured) /
F295 a nest Wildcard that is a near-miss of a key an earlier filter sets silently never nests and the record is delivered flat (medium; official docs + measured) /
F296 a modify Remove_wildcard pattern that is not a literal prefix of a key an earlier filter sets (near-miss or *-suffixed) silently removes nothing (medium; official docs + measured) /
F297 a grep Exclude key that is a near-miss of a key an earlier filter sets excludes nothing and the records pass through (medium; official docs + measured) /
F298 a record_modifier Record for an already-set key does not overwrite and the record is delivered with the key twice (medium; official docs + measured) /
F299 a modify Condition key that is a near-miss of a key an earlier filter sets never matches, so the whole modify silently does nothing (including Key_value_does_not_equal / does_not_match; medium; official docs + measured) /
F300 a grep Regex key that is a near-miss of a key an earlier filter sets matches nothing and every record is dropped (high; official docs + measured) /
F301 a modify Condition Key_does_not_exist key that is a near-miss of a key an earlier filter sets always matches, so the operations apply to every record unconditionally (medium; official docs + measured) /
F302 a rewrite_tag Rule key that is a near-miss of a key an earlier filter sets never retags, so nothing reaches the new tag's output (high; official docs + measured) /
F303 a parser Key_Name that is a near-miss of a key an earlier filter sets never parses, so the string is delivered unparsed (medium; official docs + measured) /
F304 a lua filter record reference that is a near-miss of a key an earlier filter sets is always nil, so a guard condition silently drops the records (medium; official docs + measured) /
F305 a file output dynamic path ($field) that is a near-miss of a key an earlier filter sets fails accessor translation and is never written (high; official docs + measured)

F005 measured 2026-12-22 on 5.2.2 / 5.1.5: 4xx handling differs by
output. `http` (400/403/413) and `opentelemetry` (400/403) discard
after one attempt regardless of `Retry_Limit`, but `es` / `opensearch`
retry 400/403/413 up to `Retry_Limit` and also retry per-item bulk
errors inside an HTTP 200 response (`errors:true`). `Retry-After` is
ignored by default on both versions and, on 5.2+, honoured only with
an explicit per-output `throttle On` (measured on all four outputs).
The finding text changes with the output and with `throttle`.

## Differentiation

- `vector validate` / `fluent-bit --dry-run` are the first line of
  defence: they check that a config loads and is well-formed (Vector
  also checks topology and sink health). Whether a valid config
  protects logs during an outage is outside their design scope, and
  that is the gap this tool fills. It detects known silent-loss
  patterns; it does not prove that nothing will be lost. A route
  with no destination draws no warning at all in Fluent Bit, and
  only a warning with exit code 0 in Vector, so CI passes
  (measured 2026-12-22). logpipe-audit reports it as high and fails CI.
  In short, it audits operational semantics -- whether a correctly
  running config silently discards logs when something fails --
  and its core is surfacing default-value traps (unset does not
  mean safe).
- Platforms such as Cribl / Bindplane replace the pipeline itself.
  logpipe-audit keeps your existing Vector / Fluent Bit and audits only
  the configuration: adoption cost and migration risk are orders
  of magnitude smaller, and in return it does no runtime control.
- It is a local CLI that sends no configuration anywhere, so it
  can be tried on sensitive configs.

## Known limitations (honestly)

- Component-level parsing (Vector TOML via `tomllib`, JSON via `json`,
  YAML and Fluent Bit classic via a small built-in parser). Values
  inherited via YAML anchors/merge keys/aliases are expanded for both
  Vector and Fluent Bit and judged at their effective values (explicit
  keys win; measured on 0.64.0 / 5.2.2). An unresolved anchor reference
  is a load error in both products, so it is reported as G002
  (incomplete audit). Shapes that cannot be expanded, such as an
  inline mapping inside a merge sequence (`<<: [{...}]`), are
  downgraded to info as unknown effective values. Complex nesting and
  environment expansion are not followed (a placeholder include target
  becomes G002). Fragments whose
  structure cannot be recovered fall back to a whole-text scan.
- F011 fires high only when an input Tag pattern is provably disjoint
  from every OUTPUT `Match`; partially overlapping selective routing is
  not flagged. Inputs whose Tag may be rewritten by a `rewrite_tag`
  filter are excluded (the rewritten Tag's destination is not
  evaluated). A config with no destination (sink / OUTPUT) in the
  audited set is reported as V013 / F011 high: as a complete config
  every event has nowhere to go. For fragment-only audits, pass the
  whole config set together or suppress with a recorded reason.
- A Fluent Bit config with no INPUT in the audited set still gets F003:
  `storage.type` cannot be confirmed to be `filesystem`.
- Near-miss field-name checks (V188/V199 etc.) presuppose an upstream
  assignment inside the audited set to compare against. Payload-only
  fields with no visible assignment are not flagged (see "Symptoms
  this checks for" above).
- V006 (`ewma_alpha` out of range panics with exit code 0) and V007
  (`initial_concurrency=0` deadlock) were reproduced against the real
  Vector 0.64.0 binary. The V005 stall symptom did not reproduce in
  that test, so V005 is medium and says so. F005 was reproduced against
  Fluent Bit 5.2.2 / 5.1.5. V008/V009 were also measured on the
  Vector 0.64.0 binary (2026-12-22); V009's earlier "no bound" claim
  was corrected — the default 30s expiry flushes idle groups, and
  only a continuously updated hot group is unbounded. Pending
  groups are lost on SIGKILL and flushed on SIGTERM.

## Tests

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

Apache License 2.0 (see [LICENSE](https://github.com/minato-works/logpipe-audit/blob/main/LICENSE)).

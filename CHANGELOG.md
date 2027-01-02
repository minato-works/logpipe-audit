# Changelog

All notable changes to logpipe-audit are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Rule additions are grounded in official documentation and, where the
entry says "measured", in runs against the real Vector 0.64.0 /
Fluent Bit 5.2.2 binaries.

## [Unreleased]

## [0.2.1] - 2027-01-02

Patch release before the public announcement: no new rules
(513 + G001/G002, as in 0.2.0); fixes silent-skip paths in
the pre-commit hook and other places where findings or
citations could silently point at nothing.

### Fixed

- SARIF and errorformat results now anchor to the config file each
  finding came from. Previously every result pointed at the first
  command-line argument, so a mixed Vector + Fluent Bit audit sent
  GitHub code scanning alerts for the second file to the wrong
  file, and a directory audit anchored all alerts to the directory
  itself (measured 2026-12-30; SARIF output itself validated
  against the official 2.1.0 schema with zero errors). Findings
  now carry their originating file where determinable (single-file
  and mixed-kind audits, Vector/Fluent Bit multi-file component
  prefixes, duplicate-component and unknown-file G002), and the
  fallback anchor is the first expanded file instead of the
  directory/glob argument. JSON findings gain a `file` field when
  attributed.

- The pre-commit hook no longer silently skips symlinked
  configs. identify tags a symlink as only `symlink` (not
  `file`), so the manifest's `types: [file]` made pre-commit
  report `(no files to check)` and exit 0 for a risky
  symlinked `vector.yaml` (measured 2026-12-30 with
  `pre-commit try-repo`). The manifest now uses
  `types: []` with `types_or: [file, symlink]` (`types` is
  ANDed with `types_or`); the CLI follows the link and a
  broken link is a G002 high finding. Pinned by
  `tests/test_precommit_hook.py`.

- The pre-commit hook's `files` pattern now also matches config
  files directly under a `vector/` / `fluent-bit/` directory
  (e.g. `vector/config.toml`, `fluent-bit/main.conf`), not only
  file names containing `vector` / `fluent-bit`. Measured
  2026-12-30 with the README's own `rev: v0.2.0` setup: safe
  configs passed and risky Vector / Fluent Bit configs failed as
  expected, but a risky config in a directory layout was silently
  skipped (`(no files to check)`, exit 0) -- the exact silent
  unaudited state this tool exists to prevent. Deeper paths such
  as Helm templates under `fluent-bit/templates/` still do not
  match. Pinned by `tests/test_precommit_hook.py`.

- README GitHub Action examples now use Node 24 majors
  (`actions/checkout@v7`, `github/codeql-action/upload-sarif@v4`)
  instead of the Node 20 lines (`checkout@v4`, `upload-sarif@v3`),
  so copying the example no longer triggers GitHub's Node 20
  deprecation warning. Verified against the actions' official
  changelogs on 2026-12-30 (checkout v5+ and codeql-action v4 run
  on Node 24; v7 / v4 are the current majors).

- Five cited source URLs that returned 404 now point at the live
  official pages: Fluent Bit TCP output (`tcp-and-tls`),
  `log_to_metrics` filter, kernel-logs (`kmsg`) input,
  `metrics-selector` processor, and the Vector pipeline
  components reference for the memory enrichment table
  (V167/V169). Found by checking all 260 cited URLs on
  2026-12-30; the remaining citations resolved (253 with 200,
  plus two New Relic ingest endpoints that answer 401 without
  credentials and are examples, not citations).

- Fluent Bit findings that cited the manual homepage
  (`https://docs.fluentbit.io`) now cite the manual section
  page for the rule (buffering, tail input, scheduling and
  retries, backpressure, router, and similar; 56 citations).
  English output strips the parenthetical section name, so
  those findings previously pointed at a page with no bearing
  on the rule; Japanese output keeps the section name and now
  links it directly. Each target page was verified to resolve
  to the named section.

- English output (`--lang en` text and JSON, SARIF help and
  properties) now lists every cited source URL instead of
  only the first. G002 cites both vendors' documentation, so
  English readers auditing a Vector config were pointed at
  Fluent Bit docs alone; rules citing an official doc plus
  an issue link likewise lost the issue link. SARIF
  `helpUri` remains a single (first) URL.

- SARIF `artifactLocation.uri` is now repo-relative when an
  absolute config path is passed (the usual CI form), and is
  percent-encoded: GitHub code scanning maps alerts by
  repo-relative URI and converts absolute URIs only with a
  matching source root, so bare absolute paths left alerts
  unmapped to any committed file. Relative paths are unchanged,
  so their alert fingerprints do not move. The SARIF driver
  also carries `informationUri` now that the project is public.

### Documentation

- The English README now carries the Differentiation section the
  Japanese README already had (how this differs from
  `vector validate` / `fluent-bit --dry-run` and from
  pipeline-replacement platforms). README.en.md is the PyPI long
  description, so English visitors previously never saw it; the
  section is on GitHub `main` and reaches PyPI with this
  release.

- English README in-repo links (LICENSE, Japanese
  README, CHANGELOG) are absolute GitHub URLs:
  README.en.md is the PyPI long description and PyPI
  does not rewrite relative links, so they 404ed on
  the project page. The fix reaches PyPI with this
  release; GitHub rendering is unchanged.

- README (Japanese and English) now describes the
  locale-following report language shipped in this release
  (see Changed below), and the Japanese GitHub Action
  example pins `lang: ja` so it stays Japanese on any
  runner locale.

- README (Japanese and English) now states up front, in the
  symptom sections and known limitations, that near-miss
  field-name detection compares against fields assigned
  upstream inside the audited config set: a payload-only
  field with no visible assignment is not flagged, so pass
  the whole config set including the assigning remap /
  modify stage to get those checks.

### Changed

- Report language now follows the locale environment when
  `--lang` is omitted (LC_ALL / LC_MESSAGES / LANG /
  LANGUAGE): a Japanese locale or no locale keeps Japanese,
  any other locale (including `C.UTF-8` in CI containers)
  gets English. The GitHub Action `lang` input likewise
  defaults to the runner locale instead of fixed Japanese;
  set `lang: ja` / `lang: en` to pin it. An explicit
  `--lang` always wins.

### Changed

- README symptom sections (Japanese and English) now name
  representative rule IDs per symptom (e.g. V001/V002/F003/F004
  for logs missing after a restart), so a visitor arriving
  from a symptom can find the covering rule directly.

### Fixed

- Helm values checks for dead/partial `customConfig`, `args`
  replacement, probe-without-API, and `existingConfigMap(s)`
  now also match values nested under a `vector:` /
  `fluent-bit:` subchart key (umbrella charts); previously a
  nested dead `customConfig` audited clean. The official
  parent-chart pattern (`global.vectorConfig` rendered into a
  ConfigMap, referenced via `existingConfigMaps`) is not
  flagged, since the effective config is in the same file.

- English report text for 14 Fluent Bit rules (F073, F075,
  F077, F085, F086, F088, F090, F091, F092, F095, F098,
  F101, F102, F114) now matches the finding: an explicitly
  risky value no longer gets a "placeholder of unknown
  effect" explanation (for F073/F075/F077 that was the
  whole text), and the placeholder (info) firing keeps its
  check-the-expanded-value guidance.

## [0.2.0] - 2026-12-29

First announced-track release: 513 rules (up from 86 in 0.1.0)
plus G001/G002, English report output (`--lang en` with an
English title, why/fix, and source for every rule), symptom-based
README sections, and extensive false-positive hardening against
official example configs, Helm chart defaults/values shapes, and
realistic production-style configurations. Details below.

### Fixed

- Helm values, continued: on the fluent-bit-collector chart,
  a structured `extraConfig` body that is included (or
  pointed at by `config.parsersFile`, which loads it
  directly) is now audited merged with the main pipeline
  instead of passing unaudited; a string `extraConfig`
  value (rendered by `toYaml` as a YAML string document),
  a duplicate `service:` body, the colliding key
  `fluent-bit`, and an includes wildcard matching the main
  `fluent-bit.yaml` itself are G002, and a
  `parsersFile`-only entry is no longer reported dead.
  `upstream_servers:` is a real YAML section and forward
  `upstream:` a real destination, so neither draws a false
  G002/F202. On the Vector chart, `customConfig` replaces
  the defaults wholesale, so a map missing sources or
  sinks, and a probe without `api.enabled: true`, are
  G002.

- Helm values dead configuration, continued: on the
  fluent-bit-collector chart, `config.extraFiles` is
  not a chart key (top-level `extraConfig` is), an
  `extraConfig` entry renders to
  `/fluent-bit/etc/conf/<key>.yaml` but is read only
  when `config.includes` lists it, and
  `config.parsersFile` only substitutes the
  `parsers_file` string -- the chart creates no file
  there (the default is image-bundled), so a
  non-default path without a user mount is G002. On
  the classic Fluent Bit chart, `args --config`
  pointing away from the rendered `fluent-bit.conf`
  (the YAML switch) leaves `config.*` rendered but
  unread, and an unreferenced `config.extraFiles`
  entry is never loaded; both are G002. On the
  Vector chart, `args` replacing the default
  `--config-dir /etc/vector/` makes `customConfig`
  dead (G002), while appending `--config` merges
  and stays clean.

- Helm chart-default shapes: a partial Fluent Bit values
  override copying the chart-default `config.service` no
  longer draws a false G002 for the image-bundled
  `/fluent-bit/etc/parsers.conf` or the chart-rendered
  `custom_parsers.conf` (Helm merges chart defaults), while
  a `config.service` override that drops the
  `custom_parsers.conf` Parsers_File line leaves
  `config.customParsers` dead and is now G002. The
  successor fluent-bit-collector chart's structured
  `config.pipeline` values are audited instead of
  reporting unknown (G001), and `config.luaScripts`
  (dead key; top-level `luaScripts` is rendered) is G002.

- Helm values shapes: script bodies embedded in the audited
  file itself are now audited -- the Fluent Bit chart's
  `luaScripts:` map (mounted at `/fluent-bit/scripts/<name>`),
  `config.extraFiles:` entries, and ConfigMap `.lua` / `.vrl`
  keys are resolved by the referencing filter/transform, so a
  `return -1` inside `luaScripts` no longer passes with only
  the generic Lua note, and a `/fluent-bit/scripts/` reference
  to a name the declared `luaScripts` does not contain is
  G002. A non-empty `existingConfigMap` (Fluent Bit chart) or
  `existingConfigMaps` (Vector chart, takes precedence over
  `customConfig`) makes the config embedded in the values
  dead; the audit now reports G002 for the unaudited effective
  config instead of treating the dead copy as live.

- Referenced script files are now followed: a Vector remap
  `file:` / Fluent Bit Lua filter `script` reference is resolved
  beside the config (or the working directory) and its content
  audited by the existing drop-logic rules (remap `abort`, Lua
  `return -1`, undefined `call`). Previously a missing
  `drop.vrl` audited clean while Vector 0.64.0 validate exits
  78, a missing Lua script drew no specific finding while
  Fluent Bit 5.2.2 `--dry-run` exits 1, and a present script's
  drop logic drew only a generic unknown-file G002. A relative
  reference that resolves nowhere is now G002; absolute
  container mount paths (Helm chart script locations) are not
  reported missing.

- Repo-scan corpus check, continued (templated configs and
  accompanying files): a Vector / Fluent Bit config kept only as
  an Ansible/Chef/Terraform template (`vector.yaml.j2`,
  `fluent-bit.conf.j2`, `.tpl`/`.erb`/`.tmpl` and similar), a
  Vector Remap `.vrl` file (the drop logic itself), a Fluent Bit
  Lua filter script (`.lua` with the `function f(tag, timestamp,
  record)` signature), and unsupported pipelines under Kafka
  Connect / Log4j2 `.properties`, Logback / Log4j2 `.xml`,
  Logstash `.pipeline` and `.json5`/`.jsonc` were not scanned at
  all, so a repo scan passed with them unaudited. They are now
  pulled into the scan when the content signature matches --
  templated Vector / Fluent Bit configs audit like any config,
  the rest stay G002 -- while generic files without the
  signature (an nginx template, a Neovim `init.lua`, Spring
  `application.properties`, `pom.xml`) stay out.

### Fixed

- Repo-scan corpus check, continued (Ansible role layout,
  host/network YAML, dev-tooling JSON and the remaining classic
  non-log `.conf` files): Ansible defaults/vars/group_vars,
  requirements/galaxy/molecule, netplan, cloud-init user-data,
  Codefresh, Suricata, New Relic, APM Server, devcontainer /
  lerna / vcpkg / pnpm-workspace / pants, Terraform and Nomad
  JSON syntax, Consul service definitions, and supervisord /
  logrotate / fail2ban / Samba / BIND / dhcpd / squid /
  keepalived / chrony / ntp / WireGuard / OpenVPN / journald /
  resolved / Zabbix agent / Graphite carbon / munin-node /
  auditd `.conf` files no longer draw a false G002
  incomplete-audit high each on a directory audit. Two holes in
  the other direction are closed: a Grafana Alloy `.alloy`
  config was not scanned at all and passed a repo scan silently
  (now G002, like the Beats family, syslog-ng, NXLog, collectd
  and Wazuh), and a Vector / Fluent Bit config embedded in
  Terraform / Nomad HCL (template / user_data) was invisible to
  the scan (now audited; plain IaC without an embedded config
  stays out).

### Fixed

- Repo-scan corpus check, continued (CI / deploy-platform /
  dev-tooling shapes and classic non-log `.conf` files):
  Buildkite / Concourse pipelines, AppVeyor, Render / Fly.io /
  Wrangler / Netlify deploy configs, Deno / CDK / Ruff / uv /
  Semgrep / Falco / Trivy, Hugo / Jekyll / Zola, Spring Boot,
  Rails database.yml, Liquibase, Meltano, Atlantis, DevSpace,
  Garden, App Engine, Elasticsearch / Kibana, Consul / Vault
  JSON, and nginx / Redis / PostgreSQL / Apache / HAProxy /
  MariaDB `.conf` files no longer draw a false G002
  incomplete-audit high each on a directory audit. And a hole
  in the other direction is closed: Promtail shares
  `scrape_configs` with Prometheus and was silently skipped as
  a non-config manifest, so an unsupported log pipeline passed
  a repo scan clean; with its `clients` / `positions` /
  `__path__` markers it now stays G002, like Fluentd, rsyslog,
  Telegraf, Splunk inputs.conf and the Datadog Agent.

- Repo-scan corpus check, continued (observability and
  dev-tooling shapes): Prometheus / Alertmanager / Grafana
  provisioning / Loki / Traefik / Envoy / Kong YAML,
  OpenAPI, mkdocs, Taskfile, pre-commit, Helmfile and
  similar non-config YAML, plus package.json / tsconfig /
  pyproject.toml / Cargo.toml and other project JSON/TOML,
  no longer draw a false G002 incomplete-audit high each
  on a directory audit. Unsupported log pipelines
  (OpenTelemetry Collector, Filebeat, Logstash) deliberately
  stay G002 so a repo scan cannot silently pass a pipeline
  this tool does not audit -- and beside a single-kind
  config they no longer audit clean either: an unknown
  file next to a Vector-only (or Fluent Bit-only) config
  was silently dropped (exit 0), where a mixed input
  already reported it G002. Split-config fragments
  (transforms-only / globals-only Vector files,
  FILTER-only Fluent Bit files, comment-only files)
  still merge without G002.

- Repo-scan corpus check, continued (Ansible / GitLab CI / Azure /
  Bitbucket Pipelines shapes): playbooks and non-GitHub CI YAML
  sharing a repo with log configs no longer draw a false G002
  incomplete-audit high each on a directory audit (beside a Fluent
  Bit .conf they drew one G002 per top-level key). English G002
  findings for mixed-input unknown files and duplicate Vector
  component ids now name the file / component instead of only the
  generic catalogue explanation.

- Repo-scan corpus check (DaemonSet / Chart.yaml / kustomization /
  docker-compose / workflow shapes): non-config manifests that
  merely mention fluent-bit no longer draw a false G002
  incomplete-audit high each when a whole directory is audited --
  the bare `fluent-bit` string is no longer a kind marker, and the
  directory scan skips recognisable non-config manifests. A
  ConfigMap or Argo CD Application embedding a real config, and
  the unsupported Fluent Operator CRD, stay in scope; naming a
  manifest explicitly still reports it unaudited (G001/G002).

- Embedded-config corpus check, continued (Fluent Bit Helm values shape): `config.parsers: |` / `config.customParsers: |` blocks now satisfy the `Parsers_File parsers.conf` / `custom_parsers.conf` references in `config.service` instead of drawing a false G002 incomplete-audit high -- the chart renders those blocks into exactly those files and the embedded copy was already being audited; repeated classic `Parsers_File` lines (each loads, measured on Fluent Bit 5.2.2) no longer draw a duplicate-key G002 either. The English V004 explanation now covers both stagings (below the ~256MiB official minimum, and the effective-capacity note at or below 512MiB) instead of only the former.

- Embedded-config corpus check (Helm values / Kubernetes
  ConfigMap shapes): a Fluent Bit ConfigMap whose
  `fluent-bit.conf` references `Parsers_File parsers.conf`
  with `parsers.conf` as a sibling `data:` key no longer
  draws a false G002 incomplete-audit high -- the embedded
  copy was already being audited. And `--lang en` G002
  findings now name the unresolved include target instead
  of only the generic catalogue explanation.

- Real-config corpus check (production-style Vector /
  Fluent Bit configs): V018 no longer flags `{{ host }}`
  templates fed by a journald source (measured on Vector
  0.64.0: journald events always carry host / message /
  timestamp / source_type), and F141/F230 no longer both
  fire on k8s-logging.exclude -- F141 now covers
  namespace_exclude (medium) and F230 the Pod-level
  opt-out (low).

### Added

- GitHub Action `lang` input (`ja` default, `en` for English
  reports), so English-language CI no longer gets Japanese
  findings. The English README's `uvx` examples and sample
  output now use `--lang en` too.

- English error paths completed: suppression-config parse
  errors and `tolerance` failures (missing files, unreadable
  includes, unknown kind, no destination, duplicate
  components) now follow `--lang en` instead of leaking
  Japanese; Japanese output is unchanged.

- English output completed beyond audit text: `tolerance`
  gained `--lang en` (text, JSON notes and usage errors),
  `audit --json --lang en` now puts English in the primary
  title/detail/fix/source/applies_to fields (Japanese kept
  as `*_ja`), and suppressed-finding summaries, suppression
  warnings and SARIF properties no longer leak Japanese
  into English reports.

- English why/fix completed for all 515 rules: the final
  batch F273-F305 brings coverage from 482 to 515, so
  audit --lang en, JSON and SARIF now explain every rule
  in English, restated from the Japanese detail/fix with
  the same measured behaviour. A test now pins full
  coverage, so a new rule without English why/fix fails.

- English why/fix extended from 442 to 482 rules: F233-F272
  now explain themselves in English under
  audit --lang en, JSON and SARIF, restated from the
  Japanese detail/fix with the same measured behaviour.
  A test pins the batch so a sync cannot silently drop it.

- English why/fix extended from 402 to 442 rules: V201-V208
  and F201-F232 now explain themselves in English under
  audit --lang en, JSON and SARIF, restated from the
  Japanese detail/fix with the same measured behaviour.
  A test pins the batch so a sync cannot silently drop it.

- English why/fix extended from 362 to 402 rules: V181-V200
  and F181-F200 now explain themselves in English under
  audit --lang en, JSON and SARIF, restated from the
  Japanese detail/fix with the same measured behaviour.
  A test pins the batch so a sync cannot silently drop it.

- English why/fix extended from 322 to 362 rules: V161-V180
  and F161-F180 now explain themselves in English under
  audit --lang en, JSON and SARIF, restated from the
  Japanese detail/fix with the same measured behaviour.
  A test pins the batch so a sync cannot silently drop it.

- English why/fix extended from 283 to 322 rules: V141-V160
  and F141-F160 now explain themselves in English under
  audit --lang en, JSON and SARIF, restated from the
  Japanese detail/fix with the same measured behaviour.
  A test pins the batch so a sync cannot silently drop it.

- English why/fix extended from 243 to 283 rules: V121-V140
  and F121-F140 now explain themselves in English under
  audit --lang en, JSON and SARIF, restated from the
  Japanese detail/fix with the same measured behaviour.
  A test pins the batch so a sync cannot silently drop it.

- English why/fix extended from 203 to 243 rules: V101-V120
  and F101-F120 now explain themselves in English under
  audit --lang en, JSON and SARIF, restated from the
  Japanese detail/fix with the same measured behaviour.
  A test pins the batch so a sync cannot silently drop it.

- English why/fix extended from 163 to 203 rules: V081-V100
  and F081-F100 now explain themselves in English under
  audit --lang en, JSON and SARIF, restated from the
  Japanese detail/fix with the same measured behaviour.
  A test pins the batch so a sync cannot silently drop it.

- English why/fix extended from 123 to 163 rules: V061-V080
  and F061-F080 now explain themselves in English under
  audit --lang en, JSON and SARIF, restated from the
  Japanese detail/fix with the same measured behaviour.
  A test pins the batch so a sync cannot silently drop it.

- English why/fix extended from 83 to 123 rules: V041-V060
  and F041-F060 now explain themselves in English under
  audit --lang en, JSON and SARIF, restated from the
  Japanese detail/fix with the same measured behaviour.
  A test pins the batch so a sync cannot silently drop it.

- English why/fix extended from 42 to 83 rules: the discard-
  transform, framing, template and processor-condition rules
  (V019-V040, F021-F031, F033-F040) now explain themselves in
  English under audit --lang en, JSON and SARIF, restated from
  the Japanese detail/fix with the same measured behaviour.
  A test pins the batch so a sync cannot silently drop it.

- stdin input: `audit -` / `tolerance -` read the config from
  standard input, so rendered configs can be piped straight in
  (`helm template ... | logpipe-audit audit -`) without a temp
  file. `-` can be mixed with files (including mixed
  Vector + Fluent Bit audits), duplicate `-` is read once, empty
  stdin is G001 rather than a clean pass, and Fluent Bit relative
  includes from stdin resolve against the current directory.


- English why/fix extended from 22 to 42 rules: the core rules a
  first real config is most likely to hit (V004, V007-V017,
  F006-F018 range) now explain themselves in English under
  audit --lang en, JSON and SARIF, restated from the Japanese
  detail/fix with the same measured behaviour. A test pins the
  batch so a sync cannot silently drop it.


- English one-sentence why/fix for every rule that fires on the
  bundled examples, plus G001/G002 (22 rules): `audit --lang en`
  and errorformat print it, JSON findings carry `why_en`/`fix_en`,
  and SARIF help/message use it where available. A test pins the
  set to the rules the examples actually fire. This covers the
  demo path in English without pretending the other rules'
  detail/fix text is translated yet.


- English rule titles for all 515 rules (513 + G001/G002),
  derived from the English rule list in README.en.md:
  `audit --lang en` prints the English title, component and
  source URL per finding (detail/fix text remains Japanese
  for now), JSON findings carry `title_en`, SARIF short
  descriptions are English, and a new `rules` subcommand
  lists the catalogue. A test pins the catalogue to the
  known-rule set so a new rule cannot ship without an
  English title.

### Fixed

- A Vector config containing invalid UTF-8 (even in a comment) or a
  raw NUL byte no longer audits clean: Vector 0.64.0 refuses to load
  such a file (validate exit 78, measured), so it is now G002 high
  and `tolerance` refuses it. Fluent Bit tolerates both in comments
  (5.2.2 --dry-run, measured) and stays exempt. Conversely, a
  placeholder sink type (`type = "${SINK_TYPE}"`) or Fluent Bit
  output name (`Name ${OUT}`, which Fluent Bit expands) no longer
  draws high durability findings: the effective type is unknown, so
  V001/V002/F001 are info, matching the existing placeholder policy.

- Duplicate keys no longer merge silently. Vector TOML plain, dotted
  (`encoding.codec` twice) and inline-table duplicate keys, and
  duplicate keys in a Vector JSON config (last-wins in Vector
  0.64.0, measured: `inputs: []` then `["in"]` validates), are now
  G002 high; Vector JSON configs are also detected as Vector
  instead of falling through to G001 unaudited. Fluent Bit
  duplicate single-valued keys in one section (classic and YAML)
  and a repeated `[SERVICE]` block are G002 high too: measured on
  5.2.2, plugin properties such as `Path` abort the load
  ("set 2 times") while `Match`/`Tag`/`Flush` only warn and
  overwrite with the last value. Legitimately repeatable keys
  (`Rule`, `systemd_filter`, modify `Add`, ...) stay exempt.

- Directory audits no longer silently skip parts of the tree: symlinked subdirectories are followed (with cycle protection), extensionless / `.cfg` / `.ini` files whose component structure parses as a Vector / Fluent Bit config are audited, and a broken config symlink or unreadable subdirectory is a G002 high finding instead of a clean pass on a partial audit. Documentation files that merely embed example configs stay excluded. `--output` also refuses to overwrite a Fluent Bit included file, and a hardlink to an input / include / suppression config is refused by inode comparison, not just by resolved path.

- `tolerance` no longer prints a confident estimate (exit 0) for
  a config whose premise is broken: unclassifiable input, no
  destination (source-only / input-only), duplicate Vector
  component names or unresolved YAML anchors (the config does
  not start), an unreadable Fluent Bit include, or a mixed input
  containing an unclassifiable file are now usage errors
  (exit 2), matching the existing missing-input behaviour.
  Sink-only fragments still estimate. Auditing a large config
  is also faster: a per-component sink recount (O(n^2)) is
  hoisted, taking 5,000 sinks from ~6.2s to ~1.7s locally.

- Merged-config false passes fixed: the same Vector component
  name defined in two files now reports G002 high (measured:
  Vector 0.64.0 `validate` rejects duplicate sink/source/
  transform ids and same-name-across-kinds, exit 78), where each
  file alone could look clean. A source-only file in a multi-file
  audit (split `sources.toml` + `sinks.toml`) now contributes its
  sources to the merged topology and duplicate detection instead
  of being dropped. A hidden config file in an audited directory
  (`.hidden.toml`, which Vector `--config-dir` does load —
  measured) is now audited when its content is recognisably a
  Vector / Fluent Bit config, while hidden non-configs
  (`.github/`, `.pre-commit-config.yaml`) stay skipped.
  `--output` now refuses (exit 2) to overwrite an input config
  or the suppression config instead of replacing it with the
  report.

- A UTF-8 BOM no longer swallows the first component: configs
  saved by Windows editors / PowerShell start with a BOM that
  glued itself to the first section header, so a BOM'd Vector
  source-only config reported no findings (exit 0) instead of
  V013 high and a BOM'd Fluent Bit config lost its first INPUT.
  File reads now use utf-8-sig and the text API strips a
  leading BOM; the suppression config is read the same way.
  Non-finite `tolerance` rates (`nan`, `inf`, `1e999`) are now
  usage errors (exit 2) instead of a meaningless estimate.

- Incomplete audits no longer look clean: an unclassifiable
  file (empty, wrong file, unparseable) is now G001 **high**
  instead of info, so the default `--fail-on high` fails CI
  instead of passing an unaudited config. A known-kind text
  with no component markers at all (empty file, `[SERVICE]`
  only) now reports G002 high instead of phantom default
  findings (V001/V002, F001/F002/F003) about sinks/outputs
  that do not exist; real fragments keep the whole-text scan.
- Destination-less configs no longer pass silently: a Vector
  config with sources/transforms but no sink in the audited set
  now reports one V013 high (measured: Vector 0.64.0 `validate`
  rejects it, exit 78, "No sinks defined") instead of silence or
  phantom V001/V002 defaults about an absent sink; a Fluent Bit
  config with INPUTs but no OUTPUT reports one F011 high
  (measured: Fluent Bit 5.2.2 `--dry-run` accepts it, exit 0, so
  all input data would be deleted at routing). For fragment-only
  audits, pass the whole config set together or suppress with a
  recorded reason.
  Tests 924 -> 928.

### Added

- Discoverability and trial path: symptom-based sections in both
  READMEs (logs missing after restart, `Retry_Limit` /
  `Mem_Buf_Limit` drops, unmatched routes), `uvx` one-shot trial
  commands, an English sample-output excerpt, a CI badge on the
  Japanese README, wider PyPI keywords and a Changelog URL, and
  SECURITY.md (local-only design, redacted reporting).


- Vector rules V066-V208 and Fluent Bit rules F114-F305
  (measured on the real Vector 0.64.0 / Fluent Bit 5.2.2
  binaries unless noted; 513 rules total, 923 tests). The
  batches below are newest first.

- V207-V208, F304-F305 (513 rules): a lua transform
  event.log near-miss is always nil so an emit guard
  drops everything (V207), a remap assignment from a
  near-miss field is always null / the default (V208),
  a lua filter record near-miss is always nil (F304),
  and a file output dynamic path near-miss is never
  written (F305). Japanese README gained the alpha /
  PyPI-lag note, a Why section and a sample-output
  quickstart.

- V204-V206, F302-F303 (509 rules): a remap exists() on a
  near-miss of an assigned field is fixed false/true, so a
  default-fill branch can overwrite the real value -- V204
  medium. A dedupe fields.match naming a near-miss makes the
  missing key identical for every event, so distinct events
  collapse as duplicates -- V205 high. A throttle key_field
  template referencing a near-miss fails to render, so every
  event shares one bucket -- V206 medium. A rewrite_tag Rule
  key that is a near-miss never retags, so nothing reaches the
  new tag's output -- F302 high. A parser Key_Name that is a
  near-miss never parses, so the string is delivered
  unparsed -- F303 medium.

- V201-V203, F300-F301 (504 rules): a remap branch condition
  (if / while) referencing a near-miss of an assigned field
  never runs the branch -- V201 medium. A sink template
  (path etc.) referencing a near-miss fails to render and the
  event is dropped -- V202 high. A sample / throttle exclude
  condition referencing a near-miss never excludes, so the
  events meant to be protected are thinned too -- V203 high
  for sample rate >= 10, otherwise medium. A grep Regex key
  that is a near-miss matches nothing and every record is
  dropped -- F300 high. A modify Condition Key_does_not_exist
  key that is a near-miss always matches, so the operations
  apply unconditionally -- F301 medium. F299 now also covers
  Key_value_does_not_equal / does_not_match on a near-miss
  key (measured to never match on a missing key).

- V198-V200, F296-F299 (499 rules): a route branch condition
  referencing a near-miss of an upstream-assigned field sends
  nothing to the branch and everything to _unmatched -- V198
  high when _unmatched is unwired, medium when wired. A filter
  condition referencing a near-miss silently discards every
  event -- V199 high. A reduce group_by naming a near-miss
  folds every event into one group -- V200 medium. A modify
  Remove_wildcard pattern that is not a literal prefix of a
  key an earlier filter sets (near-miss or *-suffixed)
  silently removes nothing -- F296 medium. A grep Exclude key
  that is a near-miss excludes nothing -- F297 medium. A
  record_modifier Record for an already-set key delivers the
  record with the key twice -- F298 medium. A modify Condition
  key that is a near-miss never matches, so the whole modify
  does nothing -- F299 medium.

- V195-V197, F294-F295 (492 rules): a sink
  encoding.only_fields naming a near-miss of an
  upstream-assigned field silently drops that field from
  delivery -- V195 medium; encoding.except_fields with a
  near-miss excludes nothing and the field is delivered
  as-is -- V196 medium. A log_to_metric tags template
  referencing a near-miss drops the whole tag and merges
  series -- V197 medium. A modify Add for a key an earlier
  filter already set silently does nothing -- F294 medium.
  A nest Wildcard that is a near-miss of a key an earlier
  filter sets silently never nests -- F295 medium.

- V194, F291-F293 (487 rules): a dedupe fields.ignore
  naming a near-miss of an upstream-assigned field
  excludes nothing, so events differing only in that
  field pass the duplicate check -- V194 medium. A
  record_modifier Remove_key that is a near-miss of a
  key an earlier filter sets silently does nothing --
  F291 medium (repeated Remove_key lines accumulate,
  now all read). A parser Key_Name naming a key renamed
  away upstream, or a near-miss, silently never parses
  -- F292 medium. A Fluentd-style Match pattern
  ({a,b} or space-separated) is a literal in Fluent Bit
  and matches no tag -- F293 high for outputs, medium
  for filters.

- V192-V193, F289-F290 (483 rules): an exclusive_route
  branch condition referencing a near-miss of an
  upstream-assigned field, or a del()eted field, sends
  everything to _unmatched -- V192 high/medium. A remap
  del() naming a near-miss of an assigned field
  silently does nothing and the field stays delivered
  -- V193 medium. A modify Remove / Rename key that is
  a near-miss of a key an earlier modify sets silently
  does nothing -- F289 medium. A lua call naming a
  function the inline code does not define passes
  --dry-run but fails at startup -- F290 high.

- V190-V191, F287-F288 (479 rules): a dedupe fields.match
  naming a near-miss of an upstream-assigned field, or a
  del()eted field, treats distinct events as duplicates
  and drops them -- V190 high/medium. A throttle
  key_field template referencing such a field renders
  empty and collapses every event into one bucket --
  V191 medium/low. A modify Condition key that is a
  near-miss of a key an earlier modify sets never holds
  -- F287 medium. A record_modifier whitelist_key that
  is such a near-miss removes the intended key, and
  alone drops the whole record -- F288 high/medium.

- V188-V189, F285-F286 (475 rules): a filter / route /
  window condition referencing a near-miss spelling of an
  upstream remap-assigned field, or a del()eted field,
  never holds -- V188 high/medium. A reduce group_by
  near-miss collapses every group into one merged event
  -- V189 medium. A modify Condition naming a key an
  earlier modify renamed or removed away never holds
  -- F285 medium. A grep Regex / Exclude key that is a
  near-miss of a key an earlier modify sets drops
  everything or excludes nothing -- F286 high/medium.

- V186-V187, F282-F284 (471 rules): a log_to_metric
  increment_by_value field that is a near-miss of the
  upstream-assigned field means the metric series
  never exists -- V186 medium. A downstream
  aws_ec2_metadata reference in underscore form
  (.instance_id) or to a fields-excluded item
  (.region) is always missing -- V187 medium/high.
  record_modifier Record ${field} is environment
  expansion and $field stays literal -- F282 medium.
  A multiline key_content renamed or removed away by
  an earlier modify never merges -- F283 medium.
  otel_* attributes with neither envelope nor an
  opentelemetry output reach nowhere -- F284 low.

- V184-V185, F278-F281 (466 rules): a filter condition
  contradicting itself with exclusive equalities on one
  field drops every event -- V184 high. The same
  contradiction in a route branch never matches and
  everything falls to _unmatched -- V185 medium/high.
  Contradictory modify Conditions mean no rule ever
  runs -- F278 medium. A modify Rename / Copy / Add
  whose target was already created is silently dead
  -- F279 medium. content_modifier hash after delete
  in one chain is a no-op and a duplicate insert keeps
  the first value -- F280 medium/low. A lua filter
  mutating record then returning 0 discards the edits,
  and unconditional return -1 drops everything --
  F281 medium/high.

- V181-V183, F275-F277 (460 rules): a huge reduce
  max_events / end_every_period_ms makes the flush cap
  decorative and a hot group stays forever -- V181
  medium/low. An aws_ec2_metadata fields typo
  (instance_id) is silently inert and fields=[] is a
  no-op -- V182 high/medium/low. A huge delay delay_ms
  loses held events even on SIGTERM -- V183
  medium/low. After systemd lowercase /
  strip_underscores, downstream grep / rewrite_tag
  referencing pre-rename uppercase journal keys drops
  everything or never fires -- F275 high/medium.
  Inserting "yes" via content_modifier and converting
  to boolean silently yields false -- F276 medium.
  otel_* attributes set before opentelemetry_envelope
  are wiped by the envelope -- F277 medium.

- F273-F274, V179-V180 (454 rules): systemd lowercase /
  strip_underscores combined with journald_otel breaks
  exact journal field matching and the body comes out
  empty -- F273 high/medium. Python-style named groups
  (?P<name>...) in grep / rewrite_tag / content_modifier
  extract pass --dry-run but fail regex compilation at
  real startup -- F274 medium. Reduce flush_period_ms=0
  passes validate but panics and aborts the pipeline; a
  huge flush_period_ms delays expiry flushing, and zero
  expire/end periods flush immediately -- V179
  high/medium/low. A merge_strategies key near-miss
  (mesage) is silently inert and message keeps only the
  first event -- V180 medium/low.

- F271-F272, V177-V178 (450 rules): signal-specific
  processors (sampling=traces; cumulative_to_delta /
  metrics_selector / labels=metrics) placed under another
  signal are silently inert -- F271 medium. Labels
  insert/update/upsert take a single "key value" string;
  list/map forms and a lone key pass --dry-run but fail
  real startup -- F272 medium. Sample ratio_field /
  rate_field in template spelling never resolves and
  every event falls back to the static rate/ratio --
  V177 medium. A downstream ratio_field named like the
  upstream rate-mode sample_rate annotation is out of
  range and always falls back -- V178 medium.

- F269-F270, V175-V176 (446 rules): malformed
  `sampling_settings` contents (keys for the other type,
  OTel `num_traces`, empty block, bad booleans) pass
  --dry-run but fail real startup -- F269 medium.
  `cumulative_to_delta` `initial_value` outside
  auto/keep/drop, bad booleans, and negative
  `max_series`/`max_staleness` pass --dry-run but fail
  real startup; `initial_value` plus `drop_first`
  silently ignores `drop_first` -- F270 medium/low.
  Sample `key_field` in template spelling loses per-key
  consistency and a low-cardinality `key_field` makes
  buckets all-or-nothing (measured 0/100 and 100/100)
  -- V175 medium; bare `group_by` renders as a constant
  and collapses all groups -- V176 low.

- F268, V173-V174 (442 rules): malformed sampling tail
  `conditions` (unknown type, HTTP-code `status_codes`,
  latency `threshold_ms` spelling, missing required keys,
  bad `match_type`, inverted ranges) pass --dry-run but
  fail real startup, and empty arrays never match -- F268
  medium. Sample `ratio>1` (percent spelling) validates
  and keeps everything; `rate=1` / `ratio=1` also disable
  sampling -- V173 medium/low. Aggregate `interval_ms=0`
  validates but fails real startup; 15+ minutes delays
  flushing; under 1 second barely aggregates -- V174
  medium/low.

- F266-F267, V172 + F251/F056/V038 fixes (439 rules): a
  sql processor `query` that is missing or lacks the
  terminating semicolon passes --dry-run but fails real
  startup (exit 255, failed to parse SQL query) -- F266
  medium; with the semicolon, a WHERE/SELECT field typo
  silently drops every record (measured 0/3), which
  static audit cannot distinguish from a real field. A
  sampling processor `type` that is missing or mistyped
  (`head`, `probabilistc`; only `probabilistic` / `tail`
  are valid and there is no default) passes --dry-run
  but fails real startup -- F267 medium, and F056 no
  longer assumes a probabilistic default. F251 now also
  judges content_modifier `context` under traces:
  (span_name / span_kind / span_status / span_attributes)
  and metrics: (attributes / name /
  otel_resource_attributes / otel_scope_attributes /
  otel_scope_name; notably no otel_scope_version), all
  measured dry-run-passing startup failures.
  tag_cardinality_limit `max_tracked_keys: 0` passes
  validate but disables tracking entirely -- measured
  value_limit=2 + drop_event still delivered 5/5 -- V172
  high; 1-2 tracks only the first-seen keys and the
  rest fail open (medium). V038 now also covers
  value_limit=0 with drop_tag/default (every tag
  stripped, 5/5 delivered tagless) and small
  per_tag_limits value_limit under top-level drop_event
  (host limit 2 delivered 2/5, limit 0 delivered 0/5).
  F264/F265 are now registered in KNOWN_RULES so they
  can be suppressed like every other rule.

- F264-F265 + F251/F262/V020 fixes (436 rules): a grep
  `Logical_Op` value typo (`andd`, `xor`) is not an error
  -- measured on 5.2.2, it silently falls back to legacy
  semantics (two Regex conditions, one matching: `and`
  delivered 0/3, `andd`/`xor`/`legacy` delivered 3/3), so
  records an intended AND was written to drop pass
  through -- F264 high. A modify `Condition` name typo
  (`Key_exist`) passes --dry-run but fails real startup
  (exit 255, Invalid config for condition) -- F265
  medium; rule-name typos are rejected by --dry-run.
  F251 now also covers content_modifier context /
  converted_type value typos, convert without
  converted_type, and otel_scope_name/version key
  mismatch (all dry-run-passing startup failures), and
  no longer flags `action: convert`, which is valid.
  F262 now also covers metrics_selector `context` typos
  (`delete_label` kills the input at runtime). Kafka
  `acks=0` with `acknowledgements.enabled=true` is now
  V020 high: the ack is backed by no broker response,
  a false end-to-end guarantee that still validates.

- F261-F263 (434 rules): a YAML `defaults:` anchor that
  nothing merges is never applied (measured: storage.type
  filesystem inside an unreferenced anchor passed --dry-run
  with no warning and created no storage directory, while
  the merged form did; bogus keys inside it also pass
  unchecked) -- F261, high with durability keys, medium
  otherwise, references across includes tracked.
  metrics_selector `action: includ` and
  `operation_type: regex_match` pass --dry-run but fail
  processor initialisation at runtime and kill the whole
  input -- F262 high (valid: include/exclude,
  prefix/substring, case-insensitive). A memrb input routed
  to an unlimited-retry output silently overwrites its ring
  during an outage (measured: 2000 records / 1.84MB in,
  one 1.8K chunk retained, dropped_records 0, no drop
  metric in the metrics API; default ring ~9.8K) -- F263
  high, the mirror image of F258. F002 no longer fires on
  memrb inputs (own ring size, no pause), and F006 no
  longer claims drop metrics are watchable.

- F260 + YAML structure (431 rules): top-level YAML
  `stream_processor:` tasks (name/exec) are now parsed as
  stream tasks, so a stream-consumed Tag is not a false
  F011 and the emitted tag gets F257 (measured: delivered
  3/3 under the stream tag; `streams:` and pipeline
  `streams:` abort the load -- the binary wants
  stream_processor despite the docs wording). An unknown
  top-level YAML section with a flat mapping value
  (servce:/envv:/include:/default:) only warns and is
  ignored with --dry-run exit 0: F260, medium for
  near-miss names, low otherwise. List/scalar/empty/
  nested values and unknown pipeline components
  (streams/input/customs/foo) abort the load and are
  G002 high; their items no longer become phantom
  inputs/outputs (all measured on 5.2.2).

- F258 / F259 (430 rules): unlimited Retry_Limit (False /
  no_limits) on an output routed from a memory-buffered
  input with Mem_Buf_Limit is F258 medium -- the chunk is
  never discarded, so the input stays paused for the whole
  outage (measured: tail + 10K + dead http endpoint paused
  with retries continuing and no resume; finite Retry_Limit,
  filesystem storage, no limit, and unrouted shapes are
  silent). Near-miss SERVICE keys flush_interval /
  event_flush_interval (low) and grace_period /
  flush_timeout / shutdown_timeout (medium) are F259:
  unknown service property, one warn line, ignored
  (measured, --dry-run exit 0); the real keys are Flush
  and Grace. Also re-measured Vector ack propagation:
  direct / remap / filter / sample / throttle / dedupe /
  route / reduce all held the file checkpoint behind a
  hanging ack-enabled sink; only lua advanced it (V050
  scope confirmed, no new rule).

- F256 / F257 (428 rules): a huge SERVICE Flush delays
  delivery up to that long (low at 300s+, medium at
  3600s+, judged on the adaptive-clamped value;
  measured: Flush 3600 delivered nothing for 4s, all at
  SIGTERM, 0/3 on SIGKILL). streams_file is now followed
  like parsers_file, so a Tag consumed by a stream task
  no longer false-positives as F011, and a stream-emitted
  tag (the stream name when tag-less, measured) with no
  matching OUTPUT is F257 (high when the source tag is
  also unrouted, medium when only the copy vanishes).
  A missing streams_file is G002 (measured: Fluent Bit
  only logs errors and runs without the stream).

- V171 / F255 (426 rules): lua timer
  interval_seconds=0 passes validate but panics and aborts
  the task at runtime, stopping even process-hook events
  (high, measured); intervals of 30+ days effectively
  never fire (low, 1+ year medium). Fluent Bit: an unknown
  classic section -- a typo such as [OUTPT], or
  [STREAM_TASK] written in the main config instead of a
  streams_file -- only warns and is ignored while
  --dry-run succeeds (high, measured). A tag-less
  CREATE STREAM in a streams_file defaults its tag to the
  stream name (measured), so it is not flagged. V061/V066
  now also catch constant-false forms beyond the literal
  (!true, (false), false || false, 1 == 2; measured 0/2
  delivered). Multiple lua timers no longer draw a
  duplicate-key false positive.

- V170 / F254 (424 rules): lua hook/timer name
  references undefined in `source` (typo or
  `local function`) pass validate but fail real
  startup (medium, measured); defined name
  references no longer false-positive as V039, and
  the resolved body is emit-checked. Fluent Bit:
  small positive hot_reload.timeout aborts the whole
  process on reload (medium/low, measured:
  timeout=1 exits 134 even idle), despite docs
  describing a cancelled reload.

- V169 wording corrected by runtime measurement:
  ttl=0 entries stay readable until the next expiry
  scan (scan_interval, default 30s), while
  max_byte_size=0 is a confirmed silent read MISS.
  Duplicate test method names (23) renamed uniquely.

- V169 (422 rules): memory enrichment ttl=0 /
  max_byte_size=0 retains nothing (medium; schema text +
  validate acceptance measured on 0.64.0). Real-config
  corpus false-positive checks (storage.inherit, wildcard
  inputs, OTLP partial connection, Fluent Bit YAML
  defaults anchors, env: substitution) confirmed clean
  and locked in as regression tests.

- V164-V168 / F251-F253 (421 rules): unauthenticated Vector
  api bound to a non-loopback address (high, measured),
  removed api.playground / api.graphql keys reject startup
  (medium, measured), tiny visibility_timeout_secs
  redelivers mid-processing (medium/low), memory
  enrichment flush_interval >= ttl is never readable
  (medium), datadog_agent multiple_outputs unconsumed
  ports discarded (medium), all measured. Fluent Bit:
  content_modifier unknown action / extract without
  pattern passes --dry-run but fails real startup
  (medium, measured), hot_reload thread safety disabled
  (low), processor signal type differing from the input
  never runs (medium, measured). Top-level api and
  enrichment_tables are now parsed as components.

- V163 / F244-F250 (413 rules): aws_sqs delete_message=false
  redelivers processed messages (medium, measured). Signal-type
  mismatch into metrics-only outputs: statsd without metrics
  enabled (F244) and log inputs (F245) vanish with no warning
  (medium, measured). record_modifier allowlist_key plus
  remove_key drops the whole record (high, measured). lua/wasm
  missing required keys fail startup (medium, measured).
  health_check without http_server opens no endpoint (low),
  grep Logical_Op with Regex+Exclude drops unlike the manual
  (low), rewrite_tag new tag re-matching its own Match is
  rejected as an emitter cycle (medium/low), all measured.

- V162 / F236-F243 (405 rules): exec source streaming
  never restarts an exited command (low, measured).
  vivo_exporter volatile queue (medium when sole
  output), prometheus_textfile without path collects
  nothing with scrape_error 0 (medium, measured),
  health without host/port passes dry-run then fails
  init (medium, measured), elasticsearch input
  sniffing hostname localhost, skywalking default
  service names, collectd listen 0.0.0.0, websocket
  format and prometheus_remote_write uri unset (low).

- V159-V161 / F230-F235 (396 rules): mqtt source without client_id
  gets a random id per start, orphaning its
  QoS 1 persistent session on restart (medium, measured
  with a local fake broker). nats source without JetStream
  loses messages while down (low). internal_metrics
  without emit_incremental into datadog_metrics drops
  each series first value (low). Fluent Bit kubernetes K8S-Logging.Exclude /
  K8S-Logging.Parser let pods
  opt out or choose parsers via annotations (low). file
  output without mkdir cannot write when Path is missing,
  and without Path/File writes ./<tag> (low, measured at
  runtime). s3 without file_delivery_attempt_limit
  tries file delivery once (low). loki auto_kubernetes_labels
  turns every k8s label into a
  stream label (low).

- V156-V158 / F223-F229 (387 rules): sample `exclude`
  events get no `sample_rate` annotation while sampled
  events do (low, measured at runtime). aggregate
  without `interval_ms` flushes every 10s by default
  (low). gcp_cloud_storage `api_key` is recognised but
  not used for authentication (medium). Fluent Bit
  websocket / prometheus_remote_write / kafka-rest /
  udp without `host` default to 127.0.0.1 ports
  80/80/8082/5170 (medium, measured --dry-run;
  kafka-rest crashes). arvancloud_cloudlogs without
  `apikey`, gcs without `bucket`, and azure_kusto
  without its destination keys have no destination
  (medium).

- V154-V155 / F214-F222 (377 rules): opentelemetry source
  `signal_types` partial listing leaves unlisted signals
  in Vector native format (low). A sole console sink
  without `target` defaults to stdout (low). Fluent Bit
  td without `api`/`database`/`table`, chronicle without
  `customer_id`/`log_type`, and oracle_log_analytics
  without its two required keys have no destination
  (medium, measured --dry-run). datadog without `host`
  defaults to the US intake (low); syslog, splunk,
  influxdb, tcp, and nats without `host` default to
  127.0.0.1 ports 514/8088/8086/5170/4222 (medium).

- V150-V153 / F208-F213 (366 rules): azure_blob append
  with `blob_append_uuid` splits into a new blob per
  flush (medium). aws_s3 without `key_prefix` defaults to
  `date=%F` with no trailing slash, outside partition
  discovery (low). `retry_strategy` custom without 429/5xx
  drops batches on transient failures (medium-low). GELF
  decoding validation defaults to strict, dropping loose
  GELF at decode (low). Fluent Bit es/opensearch without
  `host` defaults to 127.0.0.1:9200 (medium, measured
  --dry-run); kafka without `brokers`, s3 without
  `bucket`, kinesis_streams without `stream`/`region`,
  datadog without `apikey`, and azure_blob without
  `account_name`/`container_name` have no destination or
  cannot authenticate (medium). Note: the previous 357
  headline overcounted by one (356 actual).

- V148-V149 / F202-F207 (357 rules): opentelemetry sink
  `codec: json` with batching is not a valid OTLP body
  (medium). splunk_hec indexer acknowledgements disabled
  counts HTTP success as delivered (low). Fluent Bit
  forward without `host` defaults to 127.0.0.1:24224 and
  gelf without `host` to 127.0.0.1:12201 (medium,
  measured --dry-run). cloudwatch_logs without
  `region`/`log_group_name` has no destination (medium).
  azure without `customer_id`/`shared_key` cannot
  authenticate (medium) and without `log_type` lands in
  the default `fluentbit` type (low). gelf `mode udp`
  has no delivery confirmation (low).

- V143-V147 / F195-F201 (348 rules): datadog_metrics without
  `default_namespace` sends bare metric names (low). mqtt
  source without `topic` and amqp source without `queue`
  default to `vector` (medium). eventstoredb_metrics without
  `endpoint` scrapes localhost:2113 (medium).
  elasticsearch/opensearch data_stream without
  dataset/namespace aggregates into generic/default (low).
  Fluent Bit datadog without `tls` sends the API key and log
  bodies over plain HTTP to the public intake (high,
  measured by local capture). loki / opentelemetry / http
  without `host` default to 127.0.0.1 (3100 / 80 / 80;
  medium, measured). bigquery without
  `dataset_id`/`table_id` has no destination (medium) and
  without credentials hits the no-ADC /
  GOOGLE_SERVICE_CREDENTIALS trap (low). stackdriver
  without `resource` aggregates under global (low).

- V137-V142 / F189-F194 (336 rules): datadog_logs and
  datadog_metrics without `site`/`endpoint` default to the
  US site (low). `prometheus_remote_write` schemeless
  endpoint defaults to https since 0.58, failing against
  plaintext receivers (medium). greptimedb_metrics without
  `dbname` lands in `public` (low). socket sink `mode: udp`
  has no delivery confirmation (low).
  aws_cloudwatch_metrics without `region` depends on the
  AWS default chain (low). logdna without `app` aggregates
  under "Fluent Bit" (low). gcs `store_dir` defaults to
  /tmp/fluent-bit/gcs with no size cap (medium). splunk
  without `splunk_token` and kinesis_firehose without
  `delivery_stream`/`region` fail at startup (medium,
  measured by real startup). syslog without
  `syslog_message_key` sends an empty body (medium).
  azure_blob without `tls` defaults to plaintext HTTP
  (medium).

- V131-V136 / F183-F188 (324 rules): greptimedb_logs
  `pipeline_name` defaults to identity (low). doris
  `max_retries` defaults to -1, unlimited retries (low).
  prometheus_exporter without `address` binds 0.0.0.0:9598
  (low). gcp_stackdriver_metrics `default_namespace`
  defaults to the literal "namespace" (low). clickhouse
  without `database` uses the server default DB (low).
  vector sink schemeless address defaults to https since
  0.61 (medium). kafka `topic_key` values outside the
  topic list silently fall back to the first topic
  (medium). s3 `store_dir` defaults to /tmp/fluent-bit/s3
  uncapped (medium). slack without `webhook` and logdna
  without `api_key` fail at startup (medium). influxdb
  without `database`/`org` defaults to fluentbit/fluent
  (low). blob without `database_file` and a success action
  resends everything on restart (medium).

- V125-V130 / F177-F182 (312 rules): humio without
  `endpoint` defaults to the US cloud (low).
  elasticsearch/opensearch `bulk.index` defaults to
  vector-%Y.%m.%d (low) and unset `suppress_type_name`
  still sends doc_type=_doc, removed in ES 8+ (medium).
  greptimedb_logs without `dbname` lands in `public`
  (low). Short pulsar topics resolve to
  persistent://public/default/ (low). Expanded loki label
  keys are lowercased by default (low). kafka without
  `topics` defaults to the fluent-bit topic (medium). loki
  without `labels` sends only job=fluent-bit (low).
  es/opensearch without `index` defaults to fluent-bit
  (low). tcp output without `format` defaults to msgpack
  (low). kinesis_streams without `time_key` sends no
  timestamp (low). s3 without `region` defaults to
  us-east-1 (low).

- V119-V124 / F171-F176 (300 rules): honeycomb, axiom and
  keep endpoint defaults (keep defaults to
  localhost:8080/test, medium; others low). papertrail
  without `process` reports as vector (low).
  `tls.verify_certificate`/`verify_hostname: false`
  disables verification (medium). webhdfs without
  `endpoint` defaults to 127.0.0.1:9870 (medium).
  es/opensearch unset `suppress_type_name` sends
  _type=_doc, rejected by ES 8+/OpenSearch 2+ (medium).
  azure_kusto without `ingestion_mapping_reference`
  assumes the default 3-column schema (low). azure Data
  Collector API support ends 2026-09-14 (medium).
  opentelemetry port defaults to 80; 4317 without grpc
  (medium). azure_blob `auto_create_container` defaults
  on (low). gcs without credentials falls back to the
  metadata-server identity (low).

- V113-V118 / F165-F170 (288 rules): datadog_events/traces
  without `site` default to US (low). mezmo without
  `default_env`/`default_app` reports production/vector
  (low). sematext and new_relic region defaults to us
  (low). databend `missing_field_as` NULL hides schema
  drift (low). oracle_log_analytics `oci_config_in_record`
  without the injection filter drops chunks (high).
  nrlogs, td, chronicle default to US endpoints (td
  medium, others low). collectd without `typesdb` uses
  the stock types.db (low). kafka-rest without `topic`
  defaults to fluent-bit (medium).

- V107-V112 / F159-F164 (276 rules): syslog `max_length`
  small, and TCP unset defaults to a 100KiB drop limit.
  aws_cloudwatch_logs short `retention` applies to new
  groups. gcp_stackdriver_logs without `severity_key`
  marks everything DEFAULT (low). databricks_zerobus
  batch defaults exceed the SDK 10MB limit after Arrow
  expansion; short stream timeouts pass validate.
  aws_cloudwatch_logs `create_missing_*: false` with
  templated names (medium). azure_logs_ingestion
  `table_name` without _CL or with reserved prefixes.
  checklist overwrites existing fields (measured).
  winevtlog without db loses downtime events (high),
  winlog without db re-reads (medium; docs-based, Windows
  only). azure `log_type` ending in _CL misroutes to
  _CL_CL (medium). winevtlog `ignore_missing_channels`
  (medium). splunk raw mode ignores `time_key` (medium).

- V101-V106 / F153-F158 (264 rules): file sink short
  `truncate.*_secs` truncates unread data.
  websocket_server small `message_buffering.max_events`
  ring buffer. sample small `max_state_bytes` with
  `group_by` evicts group state. gcp_stackdriver_logs
  `severity_key` removes the field from the body.
  aws_s3 `sqs.max_number_of_messages: 0` polls nothing
  (high); explicit `delete_failed_message: true` deletes
  failed messages (low). kubernetes_events
  `kube_watch_timeout: 0` never recovers a hung watch
  (medium). Short kube retention / small request limits
  miss events. docker_events short reconnect grace gives
  up permanently while the process stays up (measured);
  small `buffer_size`. datadog non-default `dd_message_key`
  absent from records (low). azure invalid `log_type`
  characters (medium); `log_type_key` without `log_type`
  misroutes to fluentbit (low).

- V095-V100 / F147-F152 (252 rules): datadog_agent empty
  `enabled_data_types` intersection drops everything at
  the source (high). prometheus_scrape `endpoints: []`
  scrapes nothing (high). host_metrics `collectors: []`
  collects nothing (medium). opentelemetry sink small
  `batch.max_bytes` rejects large single events. loki
  `remove_structured_metadata_fields` strips body fields
  (low). splunk_hec/humio `timestamp_key: ""` sends no
  timestamp (low). Input `routable: false` drops every
  record (high). blob `upload_failure_action: delete`
  deletes the original on failure (high).
  log_to_metrics `discard_logs` (medium). kmsg low
  `prio_level`, head small/unset `buf_size` (default 256
  bytes), forward fixed `tag` mismatching downstream
  matches (low).

- V089-V094 / F143-F146 (240 rules): docker_logs
  `exclude_containers` is prefix matching, so app also
  excludes app-worker. kubernetes_logs
  `exclude_paths_glob_patterns` leaves files unread.
  windows_event_log `ignore_event_ids`/`max_event_age_secs`
  exclusions and `max_event_data_length` truncation.
  opentelemetry source small `max_concurrent_requests`
  rejects excess. fluent/logstash small
  `connection_limit`. mqtt input small/unset `buffer_size`
  (default 2,048 bytes) drops oversized messages. splunk
  `splunk_send_raw` rejects batches with unknown keys
  (medium). cloudwatch_logs `log_key` drops other fields
  (low). rewrite_tag small `emitter_mem_buf_limit` stops
  re-emission.

- V083-V088 / F141-F142 (230 rules): doris
  `headers.max_filter_ratio > 0` discards bad rows as
  success; `headers.where` unselected rows vanish
  uncounted (medium). greptimedb_logs `skip_error`/
  `ignore_errors` extra_params (medium). aws_sns fixed
  `message_deduplication_id` deduplicates distinct events
  (high). nats source small `subscriber_capacity` and
  dnstap small `max_frame_length` drop overflow.
  kubernetes filter `k8s-logging.exclude` lets Pod
  annotations exclude everything (medium). pgsql silently
  accepts unknown properties, so legacy keys do nothing
  (high) and unset host/database/table/user fall back to
  libpq environment (medium). Parser fix: hyphenated
  classic keys such as k8s-logging.exclude were silently
  dropped by the auditor itself.

- V077-V082 / F133-F140 (222 rules): pulsar
  non-persistent topics store nothing without subscribers
  (medium). nats jetstream fixed `message_id`
  deduplicates later events (high). postgres
  `on_conflict` do_nothing discards conflicting rows; the
  default error fails the whole batch on one row. delay
  `overflow_strategy: drop_newest` drops queue overflow
  (measured 2 of 10 delivered). amqp short
  `expiration_ms`; amqp has no mandatory/publisher-confirm
  option, so unroutable publishes are undetectable.
  file `format template` default {time} {message} drops
  other fields; `on_missing_field`/`on_limit_reached`
  drop; small rotate retention deletes early. tcp/udp
  `raw_message_key` sends the literal key name (high).
  stackdriver `text_payload_key` narrows to the body
  (low). http parser limits reject whole batches with
  413. multiline partial-message cap flushes fragments
  unjoined. s3/gcs/azure `upload_timeout` leaves data
  unuploaded.

- V073-V076 / F124-F132 (208 rules): mqtt
  `max_packet_size` default 10,240 bytes loops reconnects
  on oversized events (measured with a fake broker);
  `retain: true` with a static topic keeps only the last
  event (low). websocket_server without
  `message_buffering` does not replay to late clients
  (low). azure_logs_ingestion default `batch.max_bytes`
  10,000,000 exceeds the 1MB Logs Ingestion API limit
  (medium). gelf without `gelf_short_message_key` drops
  every record (high); small `packet_size` exceeds the
  128-chunk cap. udp input oversized datagrams vanish
  (default 32KB). http input `tag_key` without Match *
  returns 201 while dropping mismatched tags (medium).
  azure_blob/azure_kusto shared buffering keys across
  instances and `delete_on_max_upload_error` (medium).
  chronicle legacy api (info). azure_kusto/chronicle
  `log_key` field narrowing (low). http input small
  `buffer_max_size` rejects with 413 (medium).

- V069-V072 / F118-F123 (195 rules): file source
  `exclude` covering `include` collects nothing (high,
  conservative glob containment only). journald
  include/exclude unit overlap (medium). clickhouse
  `skip_unknown_fields` discards unknown fields (low).
  loki `remove_label_fields` strips label sources from
  the body (low). grep Logical_Op and with mutually
  exclusive regexes on one field delivers nothing.
  forward input small `buffer_max_size` drops records.
  kafka `message_key` field narrowing (low). bigquery
  `skip_invalid_rows` (medium) / `ignore_unknown_values`
  (low). loki `remove_keys $log` strips the body
  (medium). exec small `buf_size` splits lines (low).

- V066-V068 / F114-F117 (185 rules): route/exclusive_route
  branch condition constant false delivers nothing to
  that branch (medium). remap `del(.)` forwards {} unless
  rebuilt later (high). azure_blob block overwrite with
  `blob_append_uuid: false` at day granularity, and
  append 50,000-block cap with coarse `blob_time_format`.
  loki `tenant_id_key` with default partial success drops
  the failing tenant's share (medium). tail
  `exclude_path` covering `path` collects nothing (high).
  syslog UDP capped only by `buffer_chunk_size` (low).
  http `body_key` + `headers_key` drops other fields
  (low). F044 extended to gcs `static_file_path`, F047 to
  opensearch `drop_unrecoverable_records`. False-positive
  fix: repeated keys in routes:/metrics: list items were
  misread as duplicate definitions (G002 high).

- Vector rules V060-V065 and Fluent Bit rules F110-F113
  (measured on the real Vector 0.64.0 / Fluent Bit 5.2.2
  binaries unless noted; 178 rules total): V060
  `log_to_metric` with no `metrics` definitions consumes its
  input and emits nothing (high). V061 `filter` condition
  literal `false` drops everything (high). V062 exec source
  `include_stderr: false` discards stderr (low; default
  true). V063 non-persistent pub/sub destinations: mqtt
  `atmostonce` and redis `channel` (low), nats without
  JetStream (info). V064 `datadog_logs` without
  `truncate_oversized_logs` lets the Datadog intake truncate
  oversized logs (low; `max_payload_bytes` over the API
  limit, medium). V065 `aws_cloudwatch_logs` batch over the
  PutLogEvents limits (medium; validate passes silently).
  F110 splunk `event_key` drops the other fields (low).
  F111 `counter` / `flowcounter` output counts only and
  delivers nothing (info; retry findings suppressed like
  `null`). F112 `format template` drops unreferenced fields
  and leaves missing keys literal (low). F113 kinesis
  `log_key` / `data_keys` whitelist the sent fields (low;
  official docs). Candidates rejected after measurement:
  influxdb without `sequence_tag` still emits an automatic
  `_seq` tag on 5.2.2, and exec input `buf_size` 32k
  delivered a 100k line in full.

- Fluent Bit rules F105-F109 and Vector rules V058-V059
  (measured on the real Fluent Bit 5.2.2 / Vector 0.64.0
  binaries; 168 rules total): F105
  `storage.backlog.mem_limit` 0 means chunks left from the
  previous run are never delivered (medium; non-numeric
  becomes unlimited, tiny values drain serially, low). F106
  invalid `storage.checksum` silently means off (low). F107
  invalid SERVICE `storage.type` is warn-only and treated as
  memory even with `storage.inherit on` (medium). F108
  invalid or tiny `storage.rejected.limit` skips the DLQ copy
  even with `storage.keep.rejected on` (medium/low). F109
  `record_modifier` allowlist without a body key delivers
  records with the body stripped (low). V058 Parquet
  `batch_encoding` with `schema_mode` relaxed (the default)
  silently drops fields outside the schema (low). V059
  top-level `compression` alongside `batch_encoding` is
  bypassed (info). F103 corrected: a negative
  `storage.max_chunks_up` disables the cap instead of
  falling back to 128.

- Fluent Bit rules F101-F104 and a wider V056 confinement
  field set (measured on the real Fluent Bit 5.2.2 /
  Vector 0.64.0 binaries; 161 rules total): F101 SERVICE
  `storage.type filesystem` without `storage.inherit on`
  leaves inputs with no own `storage.type` on memory
  (medium). F102 `storage.delete_irrecoverable_chunks`
  deletes corrupt chunks at startup (low). F103 invalid
  `storage.max_chunks_up` (0 / non-numeric) silently falls
  back to the default 128 (low). F104 no DLQ for
  retry-exhausted chunks: filesystem + finite `Retry_Limit`
  without `storage.keep.rejected` (info). V056 now also
  covers webhdfs `prefix`, doris `database`/`table`,
  gcp_stackdriver_logs `log_id`, greptimedb_logs `dbname`,
  humio_metrics / splunk_hec_metrics `index` (plus
  splunk `source`/`sourcetype`) and axiom `org_id`;
  measured NOT confined and deliberately absent:
  webhdfs `root`, axiom `dataset`,
  prometheus_remote_write request headers, elasticsearch
  `pipeline`, influxdb_logs `bucket`.
- Vector rules V056-V057 and Fluent Bit rules F093-F100
  (measured on the real Vector 0.64.0 / Fluent Bit 5.2.2
  binaries; 157 rules total): V056 routing template
  without a literal prefix fails startup under 0.57+
  template confinement (medium; exempt fields such as
  cloudwatch `stream_name` and loki label values are not
  flagged), V057
  `dangerously_allow_unconfined_template_resolution`
  disables confinement sink-wide (low). F093/F094 parser
  `Time_Key`/`Time_Format` pairing, F095 `Time_Strict Off`
  drops unparseable-time records, F096 `Time_Zone`
  combined with `Time_Offset`/`Time_System_Timezone`
  aborts startup, F097 year-less `Time_Format`, F098
  `Decode_Field json` top-level overwrite, F099 double
  unescaping, F100 dead `Time_Offset`.

- Fluent Bit rules F090-F092 (measured on the real
  Fluent Bit 5.2.2 binary; 147 rules total): F090 parser
  `Regex` missing anchors -- it is a search, not a full
  match, so text outside the match is discarded with no
  warning (both ends missing medium, one end low). F091
  parser `Time_Format` without a timezone is read as UTC
  whatever the process TZ says, so a JST log lands 9 hours
  off (low; explicit `Time_Offset` etc. is clean). F092
  parser `Logfmt_No_Bare_Keys On` -- a line with a bare key
  fails wholesale and passes through raw, losing every
  structured field (low; the default Off keeps bare keys
  as true).
- Fluent Bit rules F087-F089 (measured on the real
  Fluent Bit 5.2.2 binary; 144 rules total): F087 parser
  `Time_Key` / `Types` naming a field the regex never
  captures -- a `Time_Key` typo silently keeps collection
  time on every record (medium), an absent `Types` field
  is a silent no-op (low). F088 parser `Types`
  integer/float conversion failure silently becomes
  0 / 0.0, indistinguishable from a real zero (low; bool
  failure warns and keeps the string, so it is not
  flagged). F089 parser `Skip_Empty_Values` defaults On,
  so empty captures vanish and "empty" vs "absent" is
  indistinguishable (unset info, explicit On low, Off
  clean).
- Fluent Bit rule F086 (measured on the real Fluent Bit
  5.2.2 binary; 141 rules total): multiline parser
  `Flush_Timeout` huge holds the last group of every
  multiline record; in measurement it was not delivered
  even on SIGTERM shutdown flush, and after SIGKILL +
  restart with the same tail DB it never arrived
  (>=60s low, >=300s medium). Parser definitions are now
  audited wherever they live: classic `[MULTILINE_PARSER]`
  / `[PARSER]` sections (previously the underscore broke
  section parsing and the parser's `Name` overwrote the
  previous component), YAML `multiline_parsers:` /
  `parsers:` lists, and `Parsers_File` targets (followed
  like includes; a missing file is G002, matching the
  startup abort). A parsers-only file no longer draws
  bogus pipeline findings, and `KNOWN_RULES` now covers
  F084-F086 for suppression-config validation.
- Fluent Bit rules F084-F085 (measured on the real
  Fluent Bit 5.2.2 binary; 140 rules total): F084
  multiline filter `flush_ms` huge holds each group's
  tail record in memory until the timeout (only the
  shutdown flush delivered it in measurement), so a
  crash loses it permanently once the input offset has
  advanced (>=60s low, >=300s medium; `flush_ms 0` and
  a misplaced parser key `flush_timeout` on the filter
  fail at startup, low). F085 tail `Docker_Mode_Flush`
  huge holds split Docker records the same way;
  measured permanent loss after SIGKILL + restart with
  the same tail DB (>=60s low, >=300s medium; 0 and
  the 4s default deliver and are not flagged).
- Vector rules V053-V055 and Fluent Bit rules F082-F083
  (measured on the real binaries, Vector 0.64.0 / Fluent
  Bit 5.2.2; 138 rules total): V053 elasticsearch/
  opensearch `id_key` on a low-cardinality field (default
  `bulk.action: index` overwrites, high; `create` gets a
  409 with no retry, medium). V054 kafka
  `auto_offset_reset` unset defaults to `largest`, so a
  new consumer group or expired offsets skip the backlog
  (medium; explicit `largest` low). V055 journald
  `current_boot_only` unset defaults to true, so
  previous-boot entries written after Vector stopped are
  never read (low). F082 `read_newly_discovered_files_
  from_head Off` drops lines written between creation and
  discovery of a new tail file (medium). F083 `Rotate_Wait`
  below the 5s default loses late flushes after rotation
  (<=1 medium, <5 low; 0 fails at startup).
- Vector rules V051-V052 and Fluent Bit rules F078-F081
  (all measured on the real binaries, Vector 0.64.0 /
  Fluent Bit 5.2.2): V051 a `${VAR}` reference in a string
  position is not expanded by default (env interpolation is
  off by default since 0.57; without the launch flag,
  credentials/endpoints are sent literally; credential
  fields high, others medium). V052 file `read_from: end`
  with `ignore_checkpoints: true` skips downtime lines on
  every restart (medium; alone, a quiet file keeps an
  empty checkpoint and keeps skipping, low). F078 syslog
  output truncation at the 2048-byte default when
  `syslog_maxsize` is unset/0 (low; <=512 medium). F079
  es/opensearch `id_key` on a low-cardinality field
  (`$level` etc.) collapses records onto one `_id`; after
  the first, create accepts the 409 / index overwrites
  (high; an update/upsert design is low). F080 an unbalanced regex in a `modify`
  condition passes `--dry-run` but crashes the process on
  the first record (high). F081 a leftover `alter_size`
  filter (`remove` deterministically deletes chunk tails,
  medium; `add` injects synthetic records, low). Also
  added `skills/logpipe-audit/SKILL.md`, an Agent Skill
  wrapper so coding agents can discover and run the audit.
  A same-day review pass then closed detection gaps in
  these rules: F080 now sees multiple `Condition` lines,
  YAML list form, `Key_Matches`/`Matching_Keys`, and
  processors-embedded modify; F079 also covers the
  `elasticsearch` alias and more low-cardinality fields;
  V051 accepts `${VAR-default}` syntax and more string
  positions; F081 downgrades when `Match` is scoped.

- Fluent Bit rule F077: a tag reaching a `nats` output that is
  not a valid publish subject (space, `*`, `>`, empty segment,
  leading/trailing dot) drops the whole chunk with no retry
  (measured on 5.2.2 against a mock NATS server; medium).
  `invalid_subject_action encode` publishes under
  `_flb_encoded.<hex>` instead; any value other than
  reject/encode fails plugin init at startup (high, measured).

- Completed the Vector acknowledgement source matrix against
  0.64.0 (validate warning, exit 0, measured): V049 now also
  covers http_client, mqtt, okta, redis, nats, websocket and
  exec (low) plus dnstap and file_descriptor (info); the V050
  ack-capable list now also includes amqp, aws_kinesis_firehose,
  datadog_agent, gcp_pubsub, heroku_logs, opentelemetry and
  pulsar (no validate warning, measured).

- Vector rule V050 and a V049 extension: a `lua` transform
  breaks end-to-end acknowledgements (events count as
  acknowledged on reaching lua; measured on 0.64.0, the file
  checkpoint advanced to EOF behind a hanging ack-enabled sink
  while `vector validate` stayed silent; medium; remap/reduce
  preserve ack state). `docker_logs` and `kubernetes_logs`
  joined V049's ack-unsupported sources (same validate warning,
  exit 0, measured; low).

- Vector rule V049 and Fluent Bit rules F075–F076: an
  ack-unsupported source (socket in every mode, syslog, stdin,
  statsd) feeding an ack-enabled sink never becomes end-to-end
  (`vector validate` only warns and exits 0, measured on 0.64.0;
  UDP info, TCP/unix low); systemd `Read_From_Tail` on with no DB
  skips downtime journal entries on every restart (official
  behaviour, `--dry-run` passing measured on 5.2.2, medium); a
  `Kube_Tag_Prefix` that does not match the tail `Tag`/`Path`
  expansion breaks pod-name extraction, so no kubernetes metadata
  is attached and `Merge_Log` is not applied (measured on 5.2.2,
  medium; same-length prefix info).

- Vector rules V046–V048: `request.rate_limit_num` /
  `request.rate_limit_duration_secs` = 0 pass `vector validate` and
  then panic at startup in the rate limiter (measured), while
  concurrency/batch/backoff zeros are rejected by validate;
  `request.timeout_secs = 0` passes validate and times every
  request out immediately with 0 delivered (measured);
  fingerprint `lines` >= 2 leaves short files unread until they
  grow, losing them whole on rotation (measured: 3-line file
  delivered 0 at lines=5). F073 quarantine-limit wording now
  measured (a 1-byte limit deletes from the first exhausted
  chunk, with a warn line).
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

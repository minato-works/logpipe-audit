# Changelog

All notable changes to logpipe-audit are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Rule additions are grounded in official documentation and, where the
entry says "measured", in runs against the real Vector 0.64.0 /
Fluent Bit 5.2.2 binaries.

## [Unreleased]

### Added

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

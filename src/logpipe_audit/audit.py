"""Static checks for Vector / Fluent Bit configs.

Rules encode silent-loss failure modes: settings (or defaults) under which
logs disappear without an error the sender can see. Every rule carries a
source: official documentation where the behaviour is documented, or an
explicit "own measurement" marker where it was measured in practice and is
not (yet) backed by a public reference.

Documentation checked 2026-12-22 against Vector 0.64 and Fluent Bit 5.2.
That is a documentation check, not a claim that every rule was executed
against every release in between.

Parsing is per component (each Vector sink/transform, each Fluent Bit
INPUT/OUTPUT): one safe component must not mask a risky sibling. Vector
TOML is parsed with tomllib and JSON with json; Vector YAML and Fluent Bit
classic/YAML use small purpose-built parsers (stdlib only, no PyYAML).
Environment-variable expansion is not followed. Include files are
followed by audit_files() (Fluent Bit classic @INCLUDE and YAML includes:,
recursively, with wildcards; Vector multi-file configs are merged the way
`vector --config a --config b` merges them, including --config-dir style
namespaced component files). An include that cannot be resolved is a
high-severity G002 finding: an incomplete audit must not look clean.
When no component structure can be found at all, the audit falls back to a
whole-text scan so fragments still get the default-value traps flagged.
Configs embedded in another YAML file (Kubernetes ConfigMap block scalars,
Helm values) are retried dedented so per-component rules still apply.
Routing dead ends are checked too: a Fluent Bit Tag that no OUTPUT can
match (F011) and Vector outputs that cannot reach any sink (V013).
Intentional-discard components (Vector blackhole, Fluent Bit null) get an
info note instead of durability findings, and debug side-outputs (console
/ stdout) are downgraded to info with the production caveat stated.
"""
from __future__ import annotations

import glob as _glob
import json
import os
import difflib
import re
from pathlib import Path
from dataclasses import dataclass, asdict

try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11
    tomllib = None

VECTOR_GUARANTEES = "https://vector.dev/docs/architecture/guarantees/"
VECTOR_BUFFERING = "https://vector.dev/docs/architecture/buffering-model/"
# request.* (adaptive_concurrency / retry) fields are documented per sink;
# the S3 sink page carries the shared request section.
VECTOR_REQUEST = "https://vector.dev/docs/reference/sinks/s3/"
VECTOR_REDUCE = "https://vector.dev/docs/reference/configuration/transforms/reduce/"
VECTOR_ROUTE = "https://vector.dev/docs/reference/configuration/transforms/route/"
VECTOR_REMAP = "https://vector.dev/docs/reference/configuration/transforms/remap/"
VECTOR_ES = "https://vector.dev/docs/reference/configuration/sinks/elasticsearch/"
VECTOR_FILE_SOURCE = "https://vector.dev/docs/reference/configuration/sources/kubernetes_logs/"
# File-discovery defaults (60s both sides) vs kubelet rotation: measured
# 62% (Vector) / 85% (Fluent Bit) loss with no error, full delivery at
# 1-2s intervals (2026 benchmark, checked 2026-12-22).
DISCOVERY_MEASUREMENT = "https://victoriametrics.com/blog/log-collectors-benchmark-2026/"
FLUENT_5_2 = "https://fluentbit.io/announcements/v5.2.0/"
# Fluent Bit's manual is served as a single-page app; the stable entry point
# is cited rather than a guessed deep link. Section names are given in text.
FLUENT_MANUAL = "https://docs.fluentbit.io"
# Blackhole: "Send observability events nowhere, which can be useful for
# debugging purposes" (official components index, checked 2026-12-22).
VECTOR_COMPONENTS = "https://vector.dev/components/"
OWN_MEASUREMENT = "自社実測（2026-12、前身実験。公開出典は未確認）"
# Reproduced 2026-12-22 against the real Vector 0.64.0 binary; procedure
# and raw outcomes in docs/logpipe-audit-repro-vector-0.64-20261222.md.
OWN_MEASUREMENT_064 = "自社実測（2026-12-22、Vector 0.64.0 実バイナリ再現）"
# Reproduced 2026-12-22 against real Fluent Bit 5.2.2 / 5.1.5 binaries;
# procedure and raw outcomes in docs/logpipe-audit-repro-fluent-bit-5.2-20261222.md.
OWN_MEASUREMENT_FLUENT = "自社実測（2026-12-22、Fluent Bit 5.2.2/5.1.5 実バイナリ再現）"
# Reproduced 2026-12-22: Fluent Bit 5.2.2 (Tag with no matching OUTPUT is
# deleted, --dry-run passes, no warning) and Vector 0.64.0 (route /
# exclusive_route _unmatched and other unconsumed outputs: validate warns
# "has no consumers" but exits 0, events are dropped).
OWN_MEASUREMENT_ROUTING = "自社実測（2026-12-22、Fluent Bit 5.2.2 / Vector 0.64.0 実バイナリ再現）"
# Reproduced 2026-12-22 (16:30 session): Fluent Bit 5.2.2 tail without DB
# skips lines appended while down (Read_From_Head default off); with DB
# they are delivered; Read_From_Head On without DB duplicates instead.
# Two tails sharing one DB file: one side's downtime lines were lost on
# restart, --dry-run passes. Mem_Buf_Limit on an OUTPUT is an unknown
# property (dry-run exit 1, startup failure; measured on stdout).
# Vector 0.64.0 remap: parse_json! failure forwards the original event by
# default (drop_on_error default false) and drops it with
# drop_on_error = true; explicit abort drops the event by default
# (drop_on_abort defaults to dropping; only explicit false forwards).
OWN_MEASUREMENT_TAIL_DB = "自社実測（2026-12-22、Fluent Bit 5.2.2 実バイナリ再現）"
OWN_MEASUREMENT_REMAP = "自社実測（2026-12-22、Vector 0.64.0 実バイナリ再現）"
# Reproduced 2026-12-22 (18:30 session): Vector 0.64.0 http sink against
# a 500-returning server -- retry_attempts 0/2/5 dropped the batch after
# 1/3/6 attempts (attempts=2 exhausted within ~0.3s under full jitter),
# retry_strategy {type: none} at sink level dropped after 1 attempt,
# the string form retry_strategy: none failed validate (exit 78), and
# request.retry_strategy was ignored with a deprecation warning.
# Fluent Bit 5.2.2 Grace: Flush 15 / Grace 0-5 still delivered on
# SIGTERM (shutdown flush is immediate), and an in-flight HTTP request
# outlived Grace 0/5 (engine stopped with 1 pending task but the worker
# finished and delivered) -- so Flush > Grace alone is NOT a rule.
OWN_MEASUREMENT_RETRY_GRACE = "自社実測（2026-12-22、Vector 0.64.0 / Fluent Bit 5.2.2 実バイナリ再現）"
# Reproduced 2026-12-22 (19:30 session), Fluent Bit 5.2.2: with a
# filesystem tail input and an http output whose server hangs,
# Grace 3, SIGTERM -- shutdown took 21.6s (worker outlived Grace until
# the request resolved) and the chunk was delivered 100/100 after a
# restart with the same storage.path, with
# storage.backlog.flush_on_shutdown both off (default) and on. The
# docs issue #2350 report (off discards retrying chunks after grace)
# did not reproduce in this shape, so F019 is info, not medium.
OWN_MEASUREMENT_BACKLOG = "自社実測（2026-12-22、Fluent Bit 5.2.2 実バイナリ再現）"
VECTOR_TEMPLATES = "https://vector.dev/docs/reference/templates/"
# Reproduced 2026-12-22 (20:30 session), Vector 0.64.0: a missing
# template field drops the event for file path and http uri/headers
# (component_events_dropped, exit 0), but a missing loki label value
# only warns and the event is delivered without that label -- an
# exception to the generic "missing fields drop the event" doc text.
# A field assigned null renders as the literal "<null>" (not missing).
# There is no fallback syntax: {{ field | default: "x" }} fails
# validate (exit 78). Top-level elasticsearch `index` is an unknown
# field on 0.64 (bulk.index is the current spelling).
OWN_MEASUREMENT_TEMPLATE = "自社実測（2026-12-22、Vector 0.64.0 実バイナリ再現）"
# Fluent Bit 5.2.2 request/connection limits (official release notes
# and Networking / pipeline pages, checked 2026-12-23): each stream
# listener accepts 64 concurrent connections by default
# (net.max_connections, per listener worker, 0 disables); over the
# limit new connections are accepted and closed with no server log
# (unix_socket excepted). http_server.max_connections is a separate
# HTTP-layer cap and does not raise the net cap. Decoded-body and
# parser limits answer 413 for the whole request, unlogged for the
# http/elasticsearch inputs. Measured 2026-12-23 on 5.2.2 --dry-run
# (and runtime for the crash): the contradiction shapes below all
# pass --dry-run silently; limit keys in SERVICE only warn
# "unknown service property ... ignored" (exit 0); parser.* on a
# non-parser input and http_server.* on forward are load errors
# (loud, no rule); net.max_connections on a non-network input
# (tail/dummy/cpu) aborts the process (SIGABRT) in --dry-run and at
# runtime; net.max_connections abc/-1/1.5 is accepted with no
# warning. The workers/max_connections aliases are accepted on all
# five shared-HTTP inputs.
FLUENT_LIMITS_522 = ("https://fluentbit.io/announcements/v5.2.2/ / "
                     "https://docs.fluentbit.io/manual/administration/"
                     "networking.md")
OWN_MEASUREMENT_FB_LIMITS = ("自社実測（2026-12-23、Fluent Bit 5.2.2 "
                             "実バイナリ --dry-run／実行）")
FLUENT_REWRITE_TAG = "https://docs.fluentbit.io/manual/pipeline/filters/rewrite-tag"
OWN_MEASUREMENT_0330 = ("自社実測（2026-12-24、Fluent Bit 5.2.2 "
                        "実バイナリ、dummy入力で配送件数を確認）")
OWN_MEASUREMENT_0430 = ("自社実測（2026-12-24、Vector 0.64.0 / "
                        "Fluent Bit 5.2.2 実バイナリ再現）")
OWN_MEASUREMENT_0630 = ("自社実測（2026-12-24、Fluent Bit 5.2.2 "
                        "実バイナリ、dummy入力で配送件数を確認）")
FLUENT_MULTILINE = "https://docs.fluentbit.io/manual/data-pipeline/filters/multiline-stacktrace.md"
# Measured 2026-12-24 (07:30 session). Vector 0.64.0: throttle
# key_field is a template; a bare field name (key_field: level)
# is a constant literal, so every event shares one bucket
# (threshold 2/60s delivered 2/10, validate passes), while
# {{ level }} delivered 4/10 (2 per level) and {{ message }}
# 10/10; a missing template field also collapses to one bucket
# (2/10). reduce group_by [level] / [] / [missing] folded 10
# distinct events into 1 carrying only the first message (id
# summed to 45); merge_strategies.message=concat kept all 10
# messages, group_by [id] delivered 10/10. Fluent Bit 5.2.2:
# tail truncate_long_lines On + Buffer_Max_Size 15k delivered
# short/long/short (3), the long JSON truncated at ~15k with
# its tail marker gone and JSON parsing failed (raw log field,
# no warning); Off skipped the whole file (first line repeated,
# last never delivered); truncate+Skip_Long_Lines behaved as
# truncate (truncate wins).
OWN_MEASUREMENT_0730 = ("自社実測（2026-12-24、Vector 0.64.0 / "
                        "Fluent Bit 5.2.2 実バイナリ再現）")
# Measured 2026-12-24 (08:30 session), Fluent Bit 5.2.2. rate_gate
# (5.1+, per-input): udp input with rate_gate On +
# rate_gate.max_records 5, 60 JSON datagrams at 50/s delivered
# 18/60 (pause warn + per-datagram append error in the agent log,
# nothing back to the sender); no gate and gate-without-limit
# both delivered 60/60. throttle filter: two dummy inputs
# (app.a/app.b, 40 each) behind one Match * throttle
# (Rate 5/Window 5/Interval 1) delivered 25 total (12+13) with
# no warning, while per-tag throttle instances delivered 50
# (25+25) -- one shared bucket per filter instance, tag ignored.
# s3 output, unreachable endpoint, Retry_Limit no_retries:
# retry_exhausted_action delete left no file in store_dir and no
# delete-specific log line; quarantine and unset both moved the
# chunk under store_dir/<bucket>/quarantine/ (default is
# quarantine); an invalid value (bogus/leave) passes --dry-run
# but fails plugin init at real startup.
OWN_MEASUREMENT_0830 = ("自社実測（2026-12-24、Fluent Bit 5.2.2 "
                        "実バイナリ再現）")
# Measured 2026-12-24 (09:30 session). Vector 0.64.0 zero-value
# matrix: request.concurrency=0, batch.max_events/max_bytes/
# timeout_secs=0, retry_initial_backoff_secs=0 and
# retry_max_duration_secs=0 are all rejected by validate (exit
# 78), but request.rate_limit_num=0 and
# request.rate_limit_duration_secs=0 pass validate and then
# panic at startup (tower rate limiter assertion num > 0 /
# per.as_nanos() > 0), and request.timeout_secs=0 passes
# validate and makes every request time out immediately
# (0 delivered, retries forever, shutdown hangs). file source
# fingerprinting checksum lines=5: a 3-line file delivered 0
# with a WARN "ignoring file too small to fingerprint"; at 6
# lines all 6 arrived; lines=1 control delivered 3/3.
# Fluent Bit 5.2.2 s3 quarantine_dir_limit_size=1: the first
# retry-exhausted chunk was deleted instead of quarantined
# ("quarantine limit reached, deleting retry-exhausted chunk"
# warn), while limit 0 quarantined an 8192B chunk. rate_gate
# on tail (max_records 10, rate_window 10s, pause ~6s) with
# rotation + old-file deletion during the pause still
# delivered 160/160, so F072 is NOT extended to tail.
OWN_MEASUREMENT_0930 = ("自社実測（2026-12-24、Vector 0.64.0 / "
                        "Fluent Bit 5.2.2 実バイナリ再現）")
FLUENT_RATE_GATE = ("https://docs.fluentbit.io/manual/administration/"
                    "backpressure")
# Measured 2026-12-24 (10:30 session). Vector 0.64.0 validate with
# acknowledgements.enabled=true on the sink warns "Source has
# acknowledgements enabled by a sink, but acknowledgements are not
# supported by this source. Silent data loss could occur." (exit 0)
# for socket (udp/tcp/unix), syslog (udp/tcp), stdin and statsd
# (udp); no warning for file, http_server, journald, kafka, fluent,
# splunk_hec, vector or logstash sources. Fluent Bit 5.2.2:
# kubernetes filter with a tag that does not fit Kube_Tag_Prefix
# (default kube.var.log.containers.) logs "skip filter" /
# "invalid pattern for given tag" per record and delivers the record
# without kubernetes metadata (Merge_Log not applied); systemd
# input Read_From_Tail On with and without DB both pass --dry-run
# (restart behaviour itself is from the official docs: read_from_tail
# skips entries already stored, the cursor is only persisted via db;
# no synthetic journal was available to measure restart directly).
OWN_MEASUREMENT_1030 = ("自社実測（2026-12-24、Vector 0.64.0 / "
                        "Fluent Bit 5.2.2 実バイナリ再現）")
VECTOR_ACK = ("https://vector.dev/docs/architecture/"
              "end-to-end-acknowledgements/")
FLUENT_KUBERNETES = ("https://docs.fluentbit.io/manual/pipeline/"
                     "filters/kubernetes")
# Measured 2026-12-24 (11:30 session). Vector 0.64.0: file source
# (5 lines) -> lua transform -> http sink with
# acknowledgements.enabled=true and a hanging server: the file
# checkpoint advanced to the full position (35 bytes) while the
# sink had not answered, i.e. events are acknowledged on reaching
# lua (maintainer statement in Discussion #12991, still true in
# 0.64). Direct, remap and reduce paths left the checkpoint empty
# under the same hanging sink, and `vector validate` exits 0 with
# no warning for the lua shape. docker_logs and kubernetes_logs
# sources feeding an ack-enabled sink produce the same validate
# warning as socket/syslog/stdin/statsd (exit 0). Fluent Bit
# 5.2.2 kubernetes Buffer_Size re-verified with a ~60KB pod
# object: 8k/32k deliver without metadata (cannot increase
# buffer warn), 256k and 0 attach it -- already covered by F064.
OWN_MEASUREMENT_1130 = ("自社実測（2026-12-24、Vector 0.64.0 / "
                        "Fluent Bit 5.2.2 実バイナリ再現）")
# Measured 2026-12-24 (12:30 session). Vector 0.64.0 validate
# ack-warning matrix completed for the remaining log-relevant
# sources (ack-enabled http sink, exit 0 in every case):
# warn "acknowledgements are not supported" for http_client,
# mqtt, okta, redis, dnstap, exec, file_descriptor, nats and
# websocket; no warning for amqp, aws_kinesis_firehose,
# datadog_agent, gcp_pubsub, heroku_logs, opentelemetry, pulsar,
# aws_s3 and aws_sqs (prometheus_pushgateway /
# prometheus_remote_write also silent but metrics-only, not
# listed). This completes the V049/V050 source lists against the
# 0.64.0 source catalogue except metrics generators/scrapers.
OWN_MEASUREMENT_1230 = ("自社実測（2026-12-24、Vector 0.64.0 "
                        "実バイナリ再現）")
# Measured 2026-12-24 (12:30 session), Fluent Bit 5.2.2 with a
# mock NATS server: a tag that is not a valid publish subject
# (space, *, >, empty segment, leading/trailing dot) is never
# published; each chunk logs "invalid NATS publish subject in
# tag" and is dropped. invalid_subject_action encode publishes
# under _flb_encoded.<hex>; reject is the other valid value;
# any other value (drop/discard/ignore/error/fail/bogus) fails
# plugin init at startup (exit 255). --dry-run with a nats
# output segfaults in flb_output_exit on 5.2.2 (also for a valid
# tag; stdout output dry-runs clean), so dry-run cannot be
# relied on to catch this.
OWN_MEASUREMENT_1230_FB = ("自社実測（2026-12-24、Fluent Bit 5.2.2 "
                           "実バイナリ再現）")
FLUENT_NATS = ("https://docs.fluentbit.io/manual/pipeline/"
               "outputs/nats")

# Every rule ID the audit can emit; suppression config validates
# against this so a typo'd rule ID is an error, not a silent no-op.
KNOWN_RULES = frozenset(
    [f"V{i:03d}" for i in range(1, 177)]
    + [f"F{i:03d}" for i in range(1, 271)]
    + ["G001", "G002"])
# Measured 2026-12-23 (11:30 session). Vector 0.64.0: a truly unknown
# key (buffer.when_ful, acknowledgment, request_retry_partia) is a
# load error (exit 78, "unknown field"), so a typo near-miss rule
# would only duplicate validate -- candidate rejected. The silent
# class is the recognised-but-ignored field: request_retry_partial
# on gcp_pubsub / sematext_logs loads with a DEPRECATED warning and
# exit 0 (the partial-retry the operator asked for never happens),
# while aws_kinesis_streams / aws_kinesis_firehose / elasticsearch /
# opensearch accept it for real. generate-schema on 0.64.0 gives
# request_retry_partial default false for the shared Kinesis base
# config (streams + firehose) and for Elasticsearch; the official
# 0.50.0 release notes say true retries only the failed records.
# Fluent Bit 5.2.2, dummy input -> forward output into a local
# listener: the default wire format is byte-shape identical to
# retain_metadata_in_forward_mode true (extended metadata form) and
# differs from false (classic form), confirming the official
# "changed to true in v5.0.4" default; the official forward page
# says Fluentd does not support the extended form and discards
# every record ("skip invalid event"), so Fluentd peers need
# false. require_ack_response true adds the chunk option and a
# missing ack makes the flush fail and retry (measured); the
# official default is false (no delivery confirmation).
VECTOR_KINESIS = ("https://vector.dev/docs/reference/configuration/"
                  "sinks/aws_kinesis_streams/")
VECTOR_DEPRECATIONS = "https://vector.dev/deprecations/"
OWN_MEASUREMENT_PARTIAL = ("自社実測（2026-12-23、Vector 0.64.0 "
                           "validate／generate-schema）")
FLUENT_FORWARD = ("https://docs.fluentbit.io/manual/pipeline/"
                  "outputs/forward")
OWN_MEASUREMENT_FB_FORWARD = ("自社実測（2026-12-23、Fluent Bit "
                              "5.2.2 実バイナリ、ローカル受信で"
                              "ワイヤ形式を確認）")
# Measured 2026-12-23 (10:30 session), Vector 0.64.0 validate
# --no-environment: a buffer topology (list of stages) is accepted in
# YAML/TOML/JSON, including shapes the official buffering model says
# not to use -- a single/last stage with when_full=overflow, an empty
# list, and later stages behind a block/drop_newest stage (which can
# never receive overflow). Unknown buffer type / when_full and a disk
# stage without max_size are load errors (exit 78). The official docs
# warn overflow buffers are not yet suitable for production and may
# lose data, with no ordering guarantee across stages.
# Measured 2026-12-23 (12:30 session). Vector 0.64.0
# generate-schema: aws_s3 / gcp_cloud_storage filename_append_uuid
# defaults true (UUID v4 appended so object keys do not collide),
# filename_time_format defaults "%s" (epoch seconds) and an empty
# string appends no timestamp; key_prefix defaults "date=%F".
# validate passes filename_append_uuid=false with an empty or
# day-granularity filename_time_format (exit 0), so successive
# batches render the same object key and overwrite each other
# (S3/GCS PutObject semantics; versioning only keeps old versions,
# the latest object is still the last batch). Fluent Bit 5.2.2
# --dry-run passes s3 static_file_path On with a day-granularity
# s3_key_format and no $UUID/$INDEX; the official s3 page says
# static_file_path disables the automatic UUID suffix that exists
# precisely so a later upload never overwrites an earlier one
# (minute-granularity keys + small uploads are its example).
VECTOR_S3 = "https://vector.dev/docs/reference/sinks/s3/"
FLUENT_S3 = ("https://docs.fluentbit.io/manual/data-pipeline/"
             "outputs/s3.md")
OWN_MEASUREMENT_OBJKEY = ("自社実測（2026-12-23、Vector 0.64.0 "
                          "validate／generate-schema、Fluent Bit "
                          "5.2.2 --dry-run）")
OWN_MEASUREMENT_BUFFER_TOPOLOGY = (
    "自社実測（2026-12-23、Vector 0.64.0 validate が buffer topology "
    "の受理／拒否を確認）")
# Fluent Bit kafka output passes rdkafka.{property} through to
# librdkafka (official kafka output docs; acks=1 is the documented
# recommended example). Measured 2026-12-22 (23:30 session): Fluent
# Bit 5.2.2 --dry-run accepts rdkafka.request.required.acks 0.
FLUENT_KAFKA = "https://docs.fluentbit.io/manual/data-pipeline/outputs/kafka.md"
OWN_MEASUREMENT_FB_KAFKA = ("自社実測（2026-12-22、Fluent Bit 5.2.2 "
                            "--dry-run で rdkafka.* 受理を確認）")
# Measured 2026-12-22 (23:30 session), Vector 0.64.0 validate rejects
# a duplicated component name and a duplicated key inside a component
# ("duplicate entry with key ...", exit 78). The fallback parser used
# to merge the two definitions, so a safe first sink hid a risky
# second one and the audit came back clean on a config that does not
# load at all.
OWN_MEASUREMENT_DUP = ("自社実測（2026-12-22、Vector 0.64.0 validate が "
                       "duplicate entry で拒否）")
# Reproduced 2026-12-23 (00:30 session). YAML inline comments are
# accepted by both Vector 0.64.0 validate and Fluent Bit 5.2.2
# --dry-run, but the purpose-built YAML parsers kept " # ..." as part
# of the value, so `storage.type: filesystem # durable` drew a false
# F003 high (and V001/V002 high on the Vector side). Fluent Bit
# classic format is the opposite: there is no inline comment, the
# whole rest of the line is the value. Measured 5.2.2: `Match app #
# comment` delivered 0/3 events (plain Match app: 3/3) with no error;
# `Retry_Limit False # unlimited` only warns "invalid retry_limit.
# set default" and falls back to the default 1; `storage.type
# filesystem # durable` is a startup error. Vector env interpolation:
# buffer.type "${BUF}" / "$BUF" / "${BUF:-disk}" all fail validate
# (exit 78) on 0.64.0 even with BUF set -- interpolation is off by
# default since 0.57 (official docs), so a placeholder in an enum /
# bool position is a load error unless the operator enables it, and
# in a string position it stays literal. Fluent Bit YAML `env:` map
# values do substitute (bogus value via env map = startup error) and
# the file map wins over the process environment (measured).
OWN_MEASUREMENT_INLINE = ("自社実測（2026-12-23、Fluent Bit 5.2.2 / "
                          "Vector 0.64.0 実バイナリ再現）")
# Measured 2026-12-23 (03:30 session), Fluent Bit 5.2.2, dummy input
# + content_modifier delete processor: a condition rule whose field is
# absent from the record (typo'd $levle, or a field some records lack)
# evaluates neq / not_in / not_regex as TRUE, so the destructive
# processor applies to every such record (3/3 secret deleted, no
# warning, --dry-run passes). eq on an absent field is false (never
# applies). A field written without the record-accessor $ (field:
# level) never matches eq and always matches neq -- same absent-field
# semantics. Unknown processor keys (conditon:) and unknown rule
# operators (equals) are load errors, and a missing/empty rules array
# is a load error, so those need no rule. condition op is
# case-insensitive (AND/OR work) and operator: AND is ignored with
# rules still evaluated as AND. eq compares as string: value: "200"
# matches numeric 200, value: 200 (unquoted) never matches; gt works
# with both. Unquoted boolean value is a load error.
# Extended 2026-12-23 (04:30 session, 5.2.2 and 5.1.5, dummy input +
# content_modifier delete, 3 samples per case): unquoted integer
# value never matches eq/regex (numeric or string field) and always
# matches neq/not_regex; quoted "200" matches both numeric 200 and
# string "200". Unquoted float value (1.5 / 200.0) and numeric
# in/not_in arrays are load errors. Threshold operators do not act
# as thresholds for positive numeric fields (incl. numeric strings
# and 1.5): gt/gte were true and lt/lte false for every threshold
# tried (100 .. 1e15, fields 5 / 200 / 1.5), quoted or not; field 0,
# absent, and non-numeric fields behaved as 0 against value 1, and
# a negative threshold made all four false. Mechanism not claimed;
# the measured behaviour is what F030/F031 report.
OWN_MEASUREMENT_FB_CONDITION = ("自社実測（2026-12-23、Fluent Bit 5.2.2 "
                                "実バイナリ再現）")
FLUENT_PROCESSORS = ("https://docs.fluentbit.io/manual/data-pipeline/"
                     "processors")
VECTOR_ENV_INTERPOLATION = ("Vector 環境変数補間は 0.57 以降既定で無効"
                            "（公式ドキュメント）。有効化フラグなしでは"
                            "列挙・真偽値位置のプレースホルダは読み込み"
                            "エラー、文字列位置ではリテラルのままになる"
                            "（0.64.0 実測）。")
# Candidate-13 presentation rules (verified 2026-12-22): librdkafka
# acks defaults to -1 (all ISR); 0 means the broker sends no response.
LIBRDKAFKA_CONFIG = ("https://docs.confluent.io/platform/7.7/clients/"
                     "librdkafka/html/md_CONFIGURATION.html")
VECTOR_LOKI = "https://vector.dev/docs/reference/configuration/sinks/loki/"
# 0.39.0 changed the loki out_of_order_action default deny -> accept.
VECTOR_RELEASE_039 = "https://vector.dev/releases/0.39.0/"
# Reproduced 2026-12-22 (21:30 session), Vector 0.64.0 validate:
# loki out_of_order_action drop/accept/rewrite_timestamp pass, the old
# spelling deny is rejected (exit 78); kafka librdkafka_options
# acks="0" + "message.timeout.ms"="5000" passes validate.
OWN_MEASUREMENT_CAND13 = "自社実測（2026-12-22、Vector 0.64.0 実バイナリ validate）"

# Measured 2026-12-23 (13:30 session), Vector 0.64.0 real binary,
# fresh data_dir, file source -> file sink, 5 unread lines with mtime
# 2h old: ignore_older_secs=60 delivered 0/5 with no warning (only an
# INFO "Found new file to watch"), unset delivered 5/5, fresh file
# with =60 delivered 5/5, =86400 delivered 5/5, and =0 on a fresh
# file delivered 0/5. validate passes all of these, the alias
# ignore_older, and ignore_older_secs on kubernetes_logs. Official
# file source docs: default unset (no age-based ignoring), files
# whose mtime is older than the value are ignored. Fluent Bit 5.2.2
# --dry-run passes systemd_filter_type and with two different
# _SYSTEMD_UNIT values; official systemd input docs say the default
# filter type is or and and requires every filter to match, so a
# single-valued journal field listed with two values can never
# match (zero collection, no error).
VECTOR_FILE = ("https://vector.dev/docs/reference/configuration/"
               "sources/file/")
OWN_MEASUREMENT_IGNORE_OLDER = ("自社実測（2026-12-23、Vector 0.64.0 "
                                "実バイナリ再現）")
FLUENT_SYSTEMD = ("https://docs.fluentbit.io/manual/data-pipeline/"
                  "inputs/systemd.md")
OWN_MEASUREMENT_FB_SYSTEMD = ("自社実測（2026-12-23、Fluent Bit 5.2.2 "
                              "--dry-run）")
# Measured 2026-12-23 (14:30 session), Vector 0.64.0 real binary,
# file source -> file sink: the default max_line_bytes is 102400 and
# a line over the limit is discarded whole (not truncated), with one
# ERROR log that is then rate-limit suppressed. max_line_bytes=100
# delivered 3/5 (209-char and 200k lines discarded); a line exactly
# 100 bytes was delivered and 101 was discarded. =0 delivered 0/5
# with no error or warning at all. validate passes all of these and
# kubernetes_logs accepts the option too. Fluent Bit 5.2.2 real
# binary, dummy -> parser (json, Key_Name log) -> stdout: by default
# stream / kubernetes / log all disappear from the parsed record;
# Reserve_Data On keeps stream/kubernetes but not log, and only
# Reserve_Data + Preserve_Key keeps log. A later grep Regex on
# $kubernetes['namespace_name'] then delivered 0/1 by default and
# 1/1 with Reserve_Data On; grep Regex log delivered 0/1 even with
# Reserve_Data On (Preserve_Key off). Official parser filter docs
# state the same defaults.
OWN_MEASUREMENT_MAX_LINE = ("自社実測（2026-12-23、Vector 0.64.0 "
                           "実バイナリ再現）")
FLUENT_PARSER = ("https://docs.fluentbit.io/manual/pipeline/"
                 "filters/parser")
OWN_MEASUREMENT_RESERVE = ("自社実測（2026-12-23、Fluent Bit 5.2.2 "
                           "実バイナリ再現）")
# Measured 2026-12-23 (15:30 session). Vector 0.64.0, file source ->
# http sink (endpoint down, retry_attempts=2): remove_after_secs=0
# deleted the source file within 1s of EOF, =2 after ~3s, in both
# cases while delivery was still failing/retrying, and the same with
# acknowledgements.enabled=true -- deletion is timed from EOF, not
# from sink acknowledgement. Unset (default) never deletes.
# Fluent Bit 5.2.2, dummy -> es output against a mock _bulk endpoint
# returning HTTP 200 with one item status=400: with
# drop_unrecoverable_records on the bad record was sent once and
# dropped (one error log line, chunk treated as success, no retry);
# off/unset retried the chunk until Retry_Limit. Also measured:
# match + match_regex on one OUTPUT behave as OR in 5.2.2 (disjoint
# patterns both delivered), contrary to the old manual's precedence
# claim, and rotate_wait_secs 0/60/default showed no difference for
# rename rotation (old-fd appends >~0.2s after rename are lost in
# all cases), so neither became a rule.
OWN_MEASUREMENT_REMOVE_AFTER = ("自社実測（2026-12-23、Vector 0.64.0 "
                                "実バイナリ再現）")
FLUENT_ES = ("https://docs.fluentbit.io/manual/pipeline/outputs/"
             "elasticsearch")
OWN_MEASUREMENT_ES_DROP = ("自社実測（2026-12-23、Fluent Bit 5.2.2 "
                           "実バイナリ再現）")
# Measured 2026-12-23 (16:30 session). Vector 0.64.0, stdin source
# with framing.newline_delimited.max_length=10: lines over 10 bytes
# were discarded whole under the default oversized_action=drop
# (one ERROR decoder_frame_too_long, then rate-limit suppressed;
# the sender sees no error), and truncated to 10 bytes with the
# remainder discarded under oversized_action=truncate. Unset means
# no limit (generate-schema). Note framing sits at source level;
# decoding.framing is ignored with a deprecation warning (measured).
# Fluent Bit 5.2.2: opentelemetry input with tag_key set -- --dry-run
# passes, but an OTLP log whose app_tag attribute was "app.foo"
# arrived with tag v1_logs, i.e. tag_key is silently ignored
# (upstream issue #13174, filed 2026-12-18 against 5.1.3, after the
# 5.2.2 release). es output with a 300-char static Index: "could not
# format Index" error, the mock _bulk endpoint received nothing,
# chunk discarded without retry (5.2.2 index-name validation).
OWN_MEASUREMENT_FRAMING = ("自社実測（2026-12-23、Vector 0.64.0 "
                           "実バイナリ再現）")
OWN_MEASUREMENT_OTEL_TAG = ("自社実測（2026-12-23、Fluent Bit 5.2.2 "
                            "実バイナリ再現）")
FLUENT_OTEL_ISSUE = "https://github.com/fluent/fluent-bit/issues/13174"
OWN_MEASUREMENT_ES_INDEX = ("自社実測（2026-12-23、Fluent Bit 5.2.2 "
                            "実バイナリ再現）")
# Measured 2026-12-23 (17:30 session). Vector 0.64.0 demo_logs ->
# file sink: encoding.except_fields=["message"] delivered events
# without the message body, only_fields=["timestamp"] delivered
# timestamp only, only_fields=[] delivered {} -- all exit 0, no
# warning. Fluent Bit 5.2.2 es output against a mock _bulk:
# Buffer_Size 8k with a ~27kB errors:false response gave
# http_do=-1, full-batch retry, chunk discarded after Retry_Limit
# (the docs' truncated-response errors:false rescue did not
# happen at the HTTP layer); 512k succeeded in one request.
# Buffer_Size 1k is below the 4096 minimum and errors per request.
# Fluent Bit 5.2.2 tail, Buffer_Max_Size 4k, 10kB line appended:
# Skip_Long_Lines Off delivered the preceding short line
# repeatedly, never the following lines ("requires a larger
# buffer size ... Skipping file" each refresh); On delivered the
# short lines and dropped only the long line. This verifies F013.
# kubernetes_logs max_merged_line_bytes could not be measured
# locally (the source requires a Kubernetes API); V031 rests on
# the official schema/release notes, stated as such.
OWN_MEASUREMENT_ENCODING = ("自社実測（2026-12-23、Vector 0.64.0 "
                            "実バイナリ再現）")
OWN_MEASUREMENT_ES_BUFFER = ("自社実測（2026-12-23、Fluent Bit 5.2.2 "
                             "実バイナリ再現）")
OWN_MEASUREMENT_TAIL_LONG = ("自社実測（2026-12-23、Fluent Bit 5.2.2 "
                             "実バイナリ再現）")
# Vector 0.64.0, stdin -> remap -> file sink, encoding.codec=text:
# del(.message) and .body = del(.message) delivered a single empty
# line, exit 0, no warning. . = parse_json!(.message) delivered an
# empty line when the parsed object had no message key, and the
# inner message when it did. Reassigning .message after deletion
# delivered the new value.
OWN_MEASUREMENT_TEXT_CODEC = ("自社実測（2026-12-23、Vector 0.64.0 "
                              "実バイナリ再現）")
# Vector 0.64.0, stdin -> http sink, batch.max_events=100000,
# batch.timeout_secs=8: nothing arrived within 4s, the event was
# delivered at ~8s. validate rejects timeout_secs<=0 and
# max_events=0 but accepts 3600. generate-schema defaults:
# realtime sinks timeout_secs=1, bulk/object-store sinks
# (aws_s3/azure_blob/gcp_cloud_storage/webhdfs) =300.
OWN_MEASUREMENT_BATCH = ("自社実測（2026-12-23、Vector 0.64.0 "
                         "実バイナリ再現）")
# Measured 2026-12-23 (19:30 session), Fluent Bit 5.2.2 dummy input:
# throttle filter defaults are Rate=1, Interval=1, Window=5 (Print_Status
# shows "limit is 1.00 per 1 with window size of 5"); 20 records in ~1s
# delivered only 5, Rate=1000/Interval=1s delivered 20. Rate=abc also
# falls back to the default 1 with no warning; --dry-run passes.
# Direct routes (4.2+, YAML only): a routes.logs condition eq ERROR
# delivered ERROR to the routed output, dropped INFO silently even with
# a separate match="*" output (routes bypass tag routing), a
# condition.default=true route caught INFO, and a route with no
# condition at all delivered nothing. --dry-run passes throughout.
OWN_MEASUREMENT_THROTTLE = ("自社実測（2026-12-23、Fluent Bit 5.2.2 "
                            "実バイナリ再現）")
OWN_MEASUREMENT_ROUTES = ("自社実測（2026-12-23、Fluent Bit 5.2.2 "
                          "実バイナリ再現）")
FLUENT_THROTTLE = ("https://docs.fluentbit.io/manual/pipeline/filters/"
                   "throttle")
FLUENT_ROUTES = "https://fluentbit.io/announcements/v4.2.0/"
VECTOR_APPLIES = "Vector <=0.64（2026-12-22 公式ドキュメント確認）"
FLUENT_APPLIES = "Fluent Bit <=5.2（2026-12-22 公式ドキュメント確認）"

# Vector disk buffers: documented minimum max_size (~256MiB).
VECTOR_DISK_MIN_BYTES = 268435488
# Own measurement: the next segment reservation eats ~128MiB of max_size.
VECTOR_SEGMENT_RESERVATION = 128 * 1024**2


@dataclass
class Finding:
    rule: str
    severity: str  # high | medium | low | info
    title: str
    detail: str
    fix: str
    source: str = ""
    applies_to: str = ""
    component: str = ""  # e.g. "sinks.risky", "OUTPUT http (Match risky.*)"

    def to_dict(self):
        return asdict(self)


@dataclass
class Component:
    kind: str  # sink | transform | source | input | output | service
    label: str
    props: dict  # flat, dotted, lower-case keys -> string values

    def get(self, *keys):
        for k in keys:
            if k in self.props:
                return self.props[k]
        return None

    def has_suffix(self, suffix: str) -> bool:
        return any(k == suffix or k.endswith("." + suffix) for k in self.props)


# Measured 2026-12-24 on Fluent Bit 5.2.2: rewrite_tag evaluates
# multiple Rule lines in order and fires only the first match (the
# first rule's new tag was delivered/lost exactly as written, in
# classic, YAML duplicate-key and YAML list forms); record_modifier
# whitelist_key lines accumulate as a union; grep's first Regex
# decides inclusion (pass-then-fail delivered, fail-then-pass
# dropped) while any matching Exclude drops. Keeping only the last
# occurrence therefore both missed first-Rule losses and invented
# losses the binary does not produce.
_REPEATABLE_FLUENT_KEYS = frozenset({
    "rule", "whitelist_key", "allowlist_key", "blacklist_key",
    "regex", "exclude", "condition", "decode_field",
    "decode_field_as"})


def _remember_repeated(props, key, value):
    if key in _REPEATABLE_FLUENT_KEYS:
        prev = props.get("_repeated." + key, "")
        props["_repeated." + key] = (prev + "\n" if prev else "") + value


def _prop_values(comp, *keys):
    values = []
    for key in keys:
        repeated = comp.props.get("_repeated." + key)
        if repeated is not None:
            values.extend(repeated.splitlines())
        elif comp.get(key) is not None:
            values.append(comp.get(key))
    return values


def _first_prop_value(comp, key):
    values = _prop_values(comp, key)
    return values[0] if values else None


def _has(text: str, pattern: str) -> bool:
    return re.search(pattern, text, re.IGNORECASE | re.MULTILINE) is not None


def _num(text: str, key: str):
    m = re.search(rf"{re.escape(key)}\s*[:=\s]\s*\"?([0-9]*\.?[0-9]+)", text, re.IGNORECASE)
    return float(m.group(1)) if m else None


def _size_bytes(text: str, key: str):
    m = re.search(rf"{re.escape(key)}\s*[:=]\s*\"?([0-9]+)\s*(KiB|MiB|GiB|KB|MB|GB|bytes)?",
                  text, re.IGNORECASE)
    if not m:
        return None
    mult = {"kib": 1024, "mib": 1024**2, "gib": 1024**3,
            "kb": 1000, "mb": 1000**2, "gb": 1000**3, "bytes": 1, None: 1}
    return int(m.group(1)) * mult[(m.group(2) or "").lower() or None]


def _parse_size_value(value):
    """'2147483648' / '2GiB' / '1G' -> bytes, or None."""
    if value is None:
        return None
    m = re.fullmatch(r"\s*([0-9]+(?:\.[0-9]+)?)\s*(KiB|MiB|GiB|KB|MB|GB|K|M|G|bytes)?\s*",
                     str(value), re.IGNORECASE)
    if not m:
        return None
    mult = {"kib": 1024, "mib": 1024**2, "gib": 1024**3, "k": 1024,
            "m": 1024**2, "g": 1024**3, "kb": 1000, "mb": 1000**2,
            "gb": 1000**3, "bytes": 1, None: 1}
    return int(float(m.group(1)) * mult[(m.group(2) or "").lower() or None])


def _to_float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _parse_duration_secs(value):
    """'60' / '5m' / '1h' / '1d' -> seconds (Fluent Bit time syntax)."""
    if value is None:
        return None
    m = re.fullmatch(r"\s*([0-9]+(?:\.[0-9]+)?)\s*([smhd])?\s*",
                     str(value), re.IGNORECASE)
    if not m:
        return None
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400, None: 1}
    return float(m.group(1)) * mult[(m.group(2) or "").lower() or None]



def _key_time_granularity(text):
    """Finest strftime granularity in an object-key template:
    'second' | 'minute' | 'coarse' (hour/day/none)."""
    t = str(text or "")
    if re.search(r"%[sSfTTrX]|%[0-9]*f", t):
        return "second"
    if re.search(r"%[MR]", t):
        return "minute"
    return "coarse"


def _truthy(value) -> bool:
    return str(value).strip().strip("\"'").lower() in ("true", "on", "yes", "1")


def _is_placeholder(value) -> bool:
    """Env-var / Helm-template placeholder (${VAR}, {{ .Values.x }}):
    the effective value is unknown at audit time, which is not the same
    as unsafe -- downgrade instead of asserting the risky default."""
    if value is None:
        return False
    v = str(value).strip()
    # "*name" is a YAML alias; a bare "*" is a wildcard, not a placeholder.
    return ("${" in v or "{{" in v or "SECRET[" in v
            or re.fullmatch(r"\*[\w-]+", v) is not None)


def _strip_yaml_comment(value: str) -> str:
    """Strip a YAML inline comment (" # ...") from a scalar value.

    Quote-aware: a # inside quotes is data (VRL source, passwords),
    and a # with no preceding space is data too (URL fragments).
    Both Vector and Fluent Bit accept YAML inline comments
    (measured 0.64.0 / 5.2.2); keeping them in the value made
    `type: disk # durable` look like an unknown buffer type."""
    v = value.strip()
    if v.startswith("#"):
        return ""
    quote = None
    for i, ch in enumerate(v):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "#" and i > 0 and v[i - 1] in " \t":
            return v[:i].rstrip()
    return v


def detect_kind(text: str) -> str:
    if _has(text, r"\[SERVICE\]|\[INPUT\]|\[OUTPUT\]|\[MULTILINE_PARSER\]|\[PARSER\]|fluent-bit|mem_buf_limit|Retry_Limit"):
        return "fluent-bit"
    if _has(text, r"\[sources\.|\[sinks\.|sources:|sinks:|acknowledgements|when_full"):
        return "vector"
    # Fluent Bit YAML has no classic markers; pipeline + inputs/outputs is
    # distinctive enough (Vector YAML uses sources/sinks/transforms).
    if _has(text, r"^(multiline_parsers|parsers)\s*:"):
        return "fluent-bit"
    if _has(text, r"^pipeline\s*:") and _has(text, r"^\s+(inputs|outputs)\s*:"):
        return "fluent-bit"
    return "unknown"


# --------------------------------------------------------------------------
# Component parsing
# --------------------------------------------------------------------------

def _flatten(obj, prefix="") -> dict:
    props = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{str(k).lower()}" if prefix else str(k).lower()
            if isinstance(v, dict):
                if not v:
                    # Presence of an empty nested block can itself be
                    # the opt-in (aggregate event_time: {} enables
                    # event-time bucketing with drop defaults).
                    props[f"_present.{key}"] = "true"
                props.update(_flatten(v, key))
            elif isinstance(v, bool):
                props[key] = "true" if v else "false"
            elif isinstance(v, (list, tuple)) and key == "buffer":
                # Buffer topology: keep stages indexed (buffer.0.type,
                # buffer.1.type, ...) instead of stringifying the list,
                # which hid every stage after the first and made a
                # memory->disk overflow topology look memory-only.
                if not v:
                    props["_buffer_empty"] = "true"
                for i, stage in enumerate(v):
                    if isinstance(stage, dict):
                        props.update(_flatten(stage, f"buffer.{i}"))
                    elif stage is not None:
                        props[f"buffer.{i}"] = str(stage)
            elif isinstance(v, (list, tuple)) and key == "timers":
                # Lua timers: keep every interval/handler instead
                # of stringifying the list of dicts, which hid
                # interval_seconds from the audit (V171).
                ivals, handlers = [], []
                for stage in v:
                    if isinstance(stage, dict):
                        if stage.get("interval_seconds") is not None:
                            ivals.append(
                                str(stage["interval_seconds"]))
                        if stage.get("handler") is not None:
                            handlers.append(str(stage["handler"]))
                if ivals:
                    props["timers.interval_seconds"] = \
                        ",".join(ivals)
                if handlers:
                    props["timers.handler"] = \
                        "\x1f".join(handlers)
            elif isinstance(v, (list, tuple)):
                props[key] = ",".join(str(x) for x in v)
            elif v is not None:
                props[key] = str(v)
    return props


def _vector_components_from_mapping(data: dict):
    """Shared by TOML / JSON. Returns (components, global_ack) or None."""
    if not isinstance(data, dict):
        return None
    comps = []
    for section, kind in (("sources", "source"), ("transforms", "transform"),
                          ("sinks", "sink"),
                          ("enrichment_tables", "enrichment_table")):
        table = data.get(section)
        if isinstance(table, dict):
            for name, body in table.items():
                comps.append(Component(kind, f"{section}.{name}",
                                       _flatten(body if isinstance(body, dict) else {})))
    if not any(c.kind in ("sink", "transform") for c in comps):
        return None
    api = data.get("api")
    if isinstance(api, dict):
        comps.append(Component("api", "api", _flatten(api)))
    ack = data.get("acknowledgements")
    # acknowledgements = true/false (bool shorthand): Vector 0.64.0
    # rejects both at load time (measured; V011). global_ack keeps the
    # intended-on meaning so V001 still fires for the false form.
    global_ack = (isinstance(ack, dict) and ack.get("enabled") is True) \
        or ack is True
    return comps, global_ack, isinstance(ack, bool)


def _strip_quotes(value: str) -> str:
    value = value.strip().rstrip(",")
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def _parse_inline_table(value: str) -> dict:
    """'{type = \"disk\", max_size = 123}' / '{enabled: true}' -> flat props."""
    props = {}
    for part in value.strip().strip("{}").split(","):
        m = re.match(r"""\s*["']?([\w.]+)["']?\s*[:=]\s*(.+?)\s*$""", part)
        if m:
            props[m.group(1).lower()] = _strip_quotes(m.group(2))
    return props


def _parse_flow_buffer_list(value: str):
    """'[{type: memory, ...}, {type: disk, ...}]' -> [stage props, ...].

    Returns None when the value is not a flow list of inline tables.
    An empty list returns [] (Vector 0.64.0 validate accepts it; the
    audit reports it as an empty topology rather than guessing a
    default stage)."""
    v = value.strip()
    if not (v.startswith("[") and v.endswith("]")):
        return None
    inner = v[1:-1].strip()
    if not inner:
        return []
    stages, depth, quote, start = [], 0, None, None
    for i, ch in enumerate(inner):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0 and start is not None:
                stages.append(_parse_inline_table(inner[start:i + 1]))
                start = None
    return stages or None


def _vector_components_fallback(text: str):
    """Section-split TOML-ish / YAML-ish Vector config when tomllib cannot
    be used (invalid TOML, placeholders, YAML). Returns (comps, global_ack)
    or None."""
    comps: dict[str, Component] = {}
    global_ack = False
    global_ack_bool = False
    current: Component | None = None
    prefix = ""          # dotted prefix inside current component
    yaml_section = None  # sources | transforms | sinks
    yaml_stack: list[tuple[int, str]] = []  # (indent, key) inside component
    yaml_defined: set[str] = set()   # component labels defined in YAML
    toml_defined: set[str] = set()   # exact TOML table headers seen
    buffer_stage_counts: dict[str, int] = {}  # label -> next stage index
    # YAML anchors: Vector 0.64.0 accepts anchors/merge keys/aliases in
    # YAML configs (measured 2026-12-23: merge, whole-sink alias and
    # scalar alias all validate; a top-level `x-` anchor holder is an
    # unknown-field load error, and an unresolved alias is a load
    # error). Anchored mappings are captured by relative dotted path
    # and expanded where merged/aliased, explicit keys winning -- the
    # same treatment Fluent Bit YAML got on 2026-12-23. Without this,
    # a merged memory/drop_newest buffer was only an info downgrade
    # (missed detection) and a merged disk buffer drew a false info
    # "memory buffer" (both measured against the real binary).
    anchors: dict = {}          # name -> {relative dotted path: value}
    scalar_anchors: dict = {}   # name -> scalar value
    captures: list = []         # [name, comp label, base path]
    expansions: list = []       # (comp, base path, anchor name)

    def record(comp, full, val):
        comp.props[full] = val
        for name, label, base in captures:
            if label != comp.label:
                continue
            if base == "":
                rel = full
            elif full.startswith(base + "."):
                rel = full[len(base) + 1:]
            else:
                continue
            if rel:
                anchors[name][rel] = val

    def start_capture(name, comp, base):
        anchors[name] = {}
        captures[:] = [c for c in captures if c[0] != name]
        captures.append([name, comp.label, base])

    def note_unresolved(comp, name):
        # An alias whose anchor is defined somewhere this parser did
        # not capture (exotic placement) keeps the old info downgrade;
        # an anchor defined nowhere is a load error in Vector 0.64.0
        # (measured: "unknown anchor"), so it is G002, not a downgrade.
        if comp is None:
            return
        if re.search(r"&" + re.escape(name) + r"(?![\w-])", text):
            comp.props["_inherited_unknown"] = "true"
        else:
            comp.props["_merge_unresolved"] = name

    def get_comp(section: str, name: str) -> Component:
        label = f"{section}.{name}"
        if label not in comps:
            kind = {"sources": "source", "transforms": "transform",
                    "sinks": "sink",
                    "enrichment_tables": "enrichment_table"}[section]
            comps[label] = Component(kind, label, {})
        return comps[label]

    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        raw = lines[idx]
        idx += 1
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # TOML array-of-tables header: [[sinks.out.buffer]] (buffer
        # topology stages; repeating the header is the point, not a
        # duplicate definition).
        m = re.match(r"\[\[\s*(sources|transforms|sinks|enrichment_tables)\.([^\].]+)((?:\.[^\]]+)?)\s*\]\]", stripped)
        if m:
            current = get_comp(m.group(1), m.group(2).strip("\"'"))
            base_prefix = m.group(3).lstrip(".").lower()
            if base_prefix == "buffer":
                stage = buffer_stage_counts.get(current.label, 0)
                buffer_stage_counts[current.label] = stage + 1
                prefix = f"buffer.{stage}"
            else:
                prefix = base_prefix
            yaml_section = None
            continue
        # TOML section header: [sinks.out.buffer]
        m = re.match(r"\[\s*(sources|transforms|sinks|enrichment_tables)\.([^\].]+)((?:\.[^\]]+)?)\s*\]", stripped)
        if m:
            current = get_comp(m.group(1), m.group(2).strip("\"'"))
            prefix = m.group(3).lstrip(".").lower()
            # [sinks.out] then [sinks.out.buffer] is normal TOML; the
            # exact same header twice is a duplicate table, which
            # Vector (and TOML) reject at load time.
            if prefix:
                current.props[f"_present.{prefix}"] = "true"
            header = ".".join([m.group(1), m.group(2).strip("\"'"), prefix])
            if header in toml_defined:
                current.props["_duplicate_definition"] = "true"
            toml_defined.add(header)
            yaml_section = None
            continue
        if re.match(r"\[\s*acknowledgements\s*\]", stripped):
            current, prefix = None, "acknowledgements"
            continue
        if re.match(r"\[\s*api\s*\]", stripped):
            current = comps.setdefault(
                "api", Component("api", "api", {}))
            prefix, yaml_section = "", None
            continue
        if stripped.startswith("["):
            current, prefix, yaml_section = None, "", None
            continue
        m = re.match(r"acknowledgements\s*[:=]\s*(true|false)\s*$", stripped, re.IGNORECASE)
        if m and current is None and not line[:1].isspace():
            global_ack_bool = True
            if m.group(1).lower() == "true":
                global_ack = True
            continue
        # YAML top-level section
        m = re.match(r"(sources|transforms|sinks|acknowledgements|enrichment_tables|api)\s*:\s*(#.*)?$", stripped)
        if m and not line[:1].isspace():
            yaml_section = m.group(1)
            current, yaml_stack = None, []
            continue
        m = re.match(r"api\s*:\s*(\{.*\})\s*$", stripped)
        if m and not line[:1].isspace():
            comp = comps.setdefault(
                "api", Component("api", "api", {}))
            for k, v in _parse_inline_table(m.group(1)).items():
                comp.props[k] = v
            continue
        if yaml_section:
            indent = len(line) - len(line.lstrip())
            if (stripped == "-" or stripped.startswith("- ")) \
                    and current is not None:
                # Block-list items the key:value scan cannot see:
                #   inputs:        routes:          buffer:
                #     - in           - name: errors   - type: memory
                parent = ""
                for ind, path in yaml_stack:
                    if ind < indent:
                        parent = path
                item = _strip_yaml_comment(stripped[1:].strip())
                if parent == "inputs" or parent.endswith(".inputs"):
                    prev = current.props.get("inputs", "")
                    record(current, "inputs",
                           (prev + "," if prev else "")
                           + _strip_quotes(item))
                elif parent.endswith("metric_types"):
                    prev = current.props.get(parent, "")
                    record(current, parent,
                           (prev + "," if prev else "")
                           + _strip_quotes(item))
                elif parent in ("fields.match", "fields.ignore", "group_by"):
                    # dedupe key lists in YAML block form; without this
                    # a block-list ignore/match was invisible (V035/V019
                    # missed detection, measured shape 2026-12-23).
                    prev = current.props.get(parent, "")
                    record(current, parent,
                           (prev + "," if prev else "")
                           + _strip_quotes(item))
                elif parent == "timers" or parent.endswith(".timers"):
                    # Lua timer entry: `- interval_seconds: 0` is
                    # the first key of the item; without capturing
                    # it here the value was dropped entirely, and
                    # a second timer drew a duplicate-key G002.
                    m = re.match(
                        r"(interval_seconds|handler)\s*:\s*(.+)$",
                        item)
                    if m:
                        full = f"timers.{m.group(1)}"
                        sep = ("," if m.group(1)
                               == "interval_seconds" else "\x1f")
                        prev = current.props.get(full, "")
                        record(current, full,
                               (prev + sep if prev else "")
                               + _strip_quotes(m.group(2).strip()))
                elif parent == "routes" or parent.endswith(".routes"):
                    m = re.match(r"name\s*:\s*(.+)$", item)
                    if m:
                        prev = current.props.get("routes.names", "")
                        record(current, "routes.names",
                               (prev + "," if prev else "")
                               + _strip_quotes(m.group(1).strip()))
                    m = re.match(r"condition\s*:\s*(.+)$", item)
                    if m:
                        prev = current.props.get(
                            "routes.conditions", "")
                        record(current, "routes.conditions",
                               (prev + "\x1f" if prev else "")
                               + _strip_quotes(m.group(1).strip()))
                elif parent == "buffer" or parent.endswith(".buffer"):
                    # Buffer topology stage. Repeated keys across
                    # stages are not duplicates; keys are indexed
                    # (buffer.0.type, buffer.1.type, ...) so the audit
                    # can tell reachable stages from dead ones.
                    stage = buffer_stage_counts.get(current.label, 0)
                    buffer_stage_counts[current.label] = stage + 1
                    stage_path = f"{parent}.{stage}"
                    while yaml_stack and yaml_stack[-1][0] >= indent:
                        yaml_stack.pop()
                    yaml_stack.append((indent, stage_path))
                    if item.startswith("{"):
                        stage_props = _parse_inline_table(item)
                    else:
                        km = re.match(
                            r"""["']?([\w.-]+)["']?\s*:\s*(.*)$""", item)
                        stage_props = ({km.group(1).lower():
                                        _strip_quotes(km.group(2).strip())}
                                       if km else {})
                    for k, v in stage_props.items():
                        full = f"{stage_path}.{k}"
                        if full in current.props:
                            current.props["_duplicate_key"] = "true"
                        record(current, full, v)
                continue
            if stripped.startswith("<<:"):
                # YAML merge key: `<<: *anchor` or `<<: [*a, *b]`
                # (earlier sequence entries win). The merge target is
                # the enclosing mapping: component level or a nested
                # block such as buffer:. An inline mapping inside the
                # sequence is not expanded; keep the info downgrade.
                if current is not None:
                    parent = ""
                    for ind, path in yaml_stack:
                        if ind < indent:
                            parent = path
                    rest = _strip_yaml_comment(stripped[3:]).strip()
                    names = re.findall(r"\*([\w-]+)", rest)
                    if names and "{" not in rest:
                        for name in names:
                            if name in anchors:
                                expansions.append((current, parent, name))
                            else:
                                note_unresolved(current, name)
                    else:
                        current.props["_inherited_unknown"] = "true"
                continue
            # Quoted keys may be templates (loki label keys:
            # "{{ .t }}": v); the plain-key pattern dropped
            # them, hiding confinement-relevant keys.
            m = re.match(
                r"""(?:"([^"]+)"|'([^']+)'|([\w.-]+))"""
                r"""\s*:\s*(.*)$""", stripped)
            if not m:
                continue
            key = (m.group(1) or m.group(2)
                   or m.group(3)).lower()
            value = _strip_yaml_comment(m.group(4))
            # Anchor definition: `buffer: &buf` / `out: &sink` -- the
            # anchor token itself is not a value; what follows (nested
            # block, inline table or scalar) is the real value and is
            # captured for later merges/aliases.
            anchor_name = None
            alias_name = None
            am = re.match(r"&([\w-]+)(?:\s+(.*))?$", value)
            if am:
                anchor_name = am.group(1)
                value = (am.group(2) or "").strip()
                if value and not value.startswith(("{", "*", "[")):
                    scalar_anchors[anchor_name] = _strip_quotes(value)
            elif re.fullmatch(r"\*[\w-]+", value):
                alias_name = value[1:]
                if alias_name in scalar_anchors:
                    value = scalar_anchors[alias_name]
                    alias_name = None
            if yaml_section == "acknowledgements":
                if key == "enabled" and _truthy(value):
                    global_ack = True
                continue
            if yaml_section == "api":
                comp = comps.setdefault(
                    "api", Component("api", "api", {}))
                if value:
                    comp.props[key] = _strip_quotes(value)
                continue
            if indent <= 2 and current is None or (indent <= 2 and (value == ""
                                                   or value.startswith(("*", "{")))
                                                   and key not in ("buffer", "request",
                                                                   "acknowledgements")):
                # component name at the shallowest level under the section
                if indent <= 2:
                    current = get_comp(yaml_section, key)
                    # Same component name twice in one YAML mapping is a
                    # duplicate key: Vector rejects it at load time
                    # (measured 0.64.0), and merging the definitions
                    # here would let a safe first definition hide a
                    # risky second one.
                    label = f"{yaml_section}.{key}"
                    if label in yaml_defined:
                        current.props["_duplicate_definition"] = "true"
                    yaml_defined.add(label)
                    yaml_stack = [(indent, "")]
                    if alias_name is not None:
                        # Whole-component alias: `out2: *sink`.
                        if alias_name in anchors:
                            expansions.append((current, "", alias_name))
                        else:
                            note_unresolved(current, alias_name)
                    elif anchor_name is not None and value == "":
                        start_capture(anchor_name, current, "")
                    elif value.startswith("{") and not value.startswith("{{"):
                        inline = _parse_inline_table(value)
                        if anchor_name is not None:
                            anchors[anchor_name] = dict(inline)
                        for k, v in inline.items():
                            record(current, k, v)
                    continue
            if current is None:
                continue
            while yaml_stack and yaml_stack[-1][0] >= indent:
                yaml_stack.pop()
            parent = yaml_stack[-1][1] if yaml_stack else ""
            full = f"{parent}.{key}" if parent else key
            # A repeated key inside one component (two `type:` lines,
            # two `buffer:` blocks) is also a duplicate entry Vector
            # rejects at load time (measured 0.64.0); last-wins merging
            # here would audit a config that never runs.
            list_parent = parent.split(".")[0] in ("routes", "metrics",
                                              "timers")
            if not list_parent and (full in current.props or (
                    value == "" and any(k.startswith(full + ".")
                                        for k in current.props))):
                current.props["_duplicate_key"] = "true"
            if full in ("timers.interval_seconds",
                        "timers.handler") and value:
                sep = ("," if full.endswith("interval_seconds")
                       else "\x1f")
                prev = current.props.get(full, "")
                record(current, full,
                       (prev + sep if prev else "")
                       + _strip_quotes(value))
                continue
            if full in ("routes.condition",
                        "routes.condition.source") and value:
                prev = current.props.get("routes.conditions", "")
                record(current, "routes.conditions",
                       (prev + "\x1f" if prev else "")
                       + _strip_quotes(value))
            if alias_name is not None:
                # Mapping alias as a value: `buffer: *buf`.
                if alias_name in anchors:
                    expansions.append((current, full, alias_name))
                else:
                    note_unresolved(current, alias_name)
                continue
            if anchor_name is not None and value == "":
                start_capture(anchor_name, current, full)
            if value in ("|", ">", "|-", ">-", "|+", ">+"):
                # YAML block scalar (the usual remap `source: |` shape):
                # capture the indented body so VRL assignments / abort
                # are visible to V016 / V018. Without this the parser
                # stored "|" and every YAML remap looked empty.
                body_lines = []
                while idx < len(lines):
                    nxt = lines[idx]
                    if nxt.strip() and (len(nxt) - len(nxt.lstrip())
                                         <= indent):
                        break
                    body_lines.append(nxt.strip())
                    idx += 1
                record(current, full, "\n".join(body_lines))
            elif full == "buffer" and value.startswith("["):
                stages = _parse_flow_buffer_list(value)
                if stages is None:
                    record(current, full, _strip_quotes(value))
                else:
                    if any(k.startswith("buffer.")
                           for k in current.props):
                        current.props["_duplicate_key"] = "true"
                    if not stages:
                        record(current, "_buffer_empty", "true")
                    if anchor_name is not None:
                        anchors[anchor_name] = {
                            f"{i}.{k}": v
                            for i, stage in enumerate(stages)
                            for k, v in stage.items()}
                    for i, stage in enumerate(stages):
                        buffer_stage_counts[current.label] = max(
                            buffer_stage_counts.get(current.label, 0),
                            i + 1)
                        for k, v in stage.items():
                            record(current, f"buffer.{i}.{k}", v)
            elif value == "":
                record(current, f"_present.{full}", "true")
                yaml_stack.append((indent, full))
            elif value.startswith("{") and not value.startswith("{{"):
                inline = _parse_inline_table(value)
                if anchor_name is not None:
                    anchors[anchor_name] = dict(inline)
                # Inline merge: `buffer: {<<: *buf, type: disk}` --
                # _parse_inline_table drops the `<<` key, so pull the
                # alias out of the raw text.
                mm = re.search(r"<<\s*:\s*\*([\w-]+)", value)
                if mm:
                    if mm.group(1) in anchors:
                        expansions.append((current, full, mm.group(1)))
                    else:
                        note_unresolved(current, mm.group(1))
                elif "<<" in value:
                    current.props["_inherited_unknown"] = "true"
                if not inline:
                    record(current, f"_present.{full}", "true")
                for k, v in inline.items():
                    if re.fullmatch(r"\*[\w-]+", v.strip()):
                        v = scalar_anchors.get(v.strip()[1:], v)
                    record(current, f"{full}.{k}", v)
            elif not value.startswith("-"):
                record(current, full, _strip_quotes(value))
            continue
        # key = value (TOML-ish) inside a component / global ack table
        m = re.match(r"([\w.]+)\s*=\s*(.+)$", stripped)
        if not m:
            continue
        key, value = m.group(1).lower(), m.group(2).strip()
        if prefix == "acknowledgements" and current is None:
            if key == "enabled" and _truthy(value):
                global_ack = True
            continue
        if current is None:
            if key == "acknowledgements.enabled" and _truthy(value):
                global_ack = True
            continue
        full = f"{prefix}.{key}" if prefix else key
        if full == "buffer" and value.startswith("["):
            stages = _parse_flow_buffer_list(value)
            if stages is None:
                current.props[full] = _strip_quotes(value)
            elif not stages:
                current.props["_buffer_empty"] = "true"
            else:
                for i, stage in enumerate(stages):
                    for k, v in stage.items():
                        current.props[f"buffer.{i}.{k}"] = v
        elif value.startswith("{") and not value.startswith("{{"):
            inline = _parse_inline_table(value)
            if not inline:
                current.props[f"_present.{full}"] = "true"
            for k, v in inline.items():
                current.props[f"{full}.{k}"] = v
        elif full in ("timers.interval_seconds",
                      "timers.handler"):
            sep = ("," if full.endswith("interval_seconds")
                   else "\x1f")
            prev = current.props.get(full, "")
            current.props[full] = (
                (prev + sep if prev else "")
                + _strip_quotes(value))
        else:
            current.props[full] = _strip_quotes(value)

    for comp, base, name in expansions:
        for rel, v in anchors.get(name, {}).items():
            target = f"{base}.{rel}" if base else rel
            comp.props.setdefault(target, v)  # explicit keys win
    result = list(comps.values())
    if not any(c.kind in ("sink", "transform") for c in result):
        return None
    return result, global_ack, global_ack_bool


def _dedented_variants(text: str):
    """Yield dedented copies for configs embedded in another YAML file:
    a Kubernetes ConfigMap block scalar (`data: vector.yaml: |` + indented
    config) or Helm values (`customConfig:` + indented sources/sinks).
    Without this, such files fell back to the whole-text scan, where one
    safe sink masked a risky sibling completely (measured 2026-12-22 on
    realistic ConfigMap/Helm shapes)."""
    indents = sorted({
        len(m.group(1)) for m in re.finditer(
            r"^([ ]+)(?:sources|transforms|sinks|acknowledgements)\s*:\s*$",
            text, re.MULTILINE)})
    for indent in indents:
        lines = []
        for line in text.splitlines():
            cut = min(indent, len(line) - len(line.lstrip(" ")))
            lines.append(line[cut:])
        yield "\n".join(lines)


def _parse_vector(text: str):
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            parsed = _vector_components_from_mapping(json.loads(text))
            if parsed:
                return parsed
        except (ValueError, TypeError):
            pass
    if tomllib is not None:
        try:
            parsed = _vector_components_from_mapping(tomllib.loads(text))
            if parsed:
                return parsed
        except Exception:
            pass  # YAML or placeholder-laden TOML: use the fallback parser
    parsed = _vector_components_fallback(text)
    if parsed:
        return parsed
    for variant in _dedented_variants(text):
        parsed = _vector_components_fallback(variant)
        if parsed:
            return parsed
    return None


def _fluent_label(section: str, props: dict, index: int, seen: dict) -> str:
    name = props.get("name", "?")
    hint = ""
    for key in ("match", "tag", "path"):
        if props.get(key):
            hint = f" ({key.capitalize()} {props[key]})"
            break
    label = f"{section} {name}{hint}"
    seen[label] = seen.get(label, 0) + 1
    if seen[label] > 1:
        label = f"{label} #{seen[label]}"
    return label


# Fluent Bit classic keys whose values never legitimately contain
# " # ..." -- a trailing comment there is read as part of the value.
_FLUENT_SCALAR_KEYS = frozenset({
    "name", "match", "tag", "host", "port", "retry_limit",
    "storage.type", "storage.path", "storage.total_limit_size",
    "storage.inherit", "mem_buf_limit", "skip_long_lines",
    "refresh_interval", "db", "path", "flush", "grace",
    "scheduler.cap", "scheduler.base", "emitter_storage.type",
    "emitter_mem_buf_limit", "buffer_chunk_size", "buffer_max_size",
    "read_from_head", "db.sync", "tls", "tls.verify",
})


def _parse_fluent_classic(text: str):
    comps, seen = [], {}
    current_section, current_props = None, None

    def flush():
        if current_section is None:
            return
        kind = {"SERVICE": "service", "INPUT": "input",
                "OUTPUT": "output", "FILTER": "filter",
                "PARSER": "parser", "CUSTOM": "custom",
                "STREAM_TASK": "stream_task",
                "MULTILINE_PARSER": "multiline_parser"}.get(
                    current_section)
        if kind is None:
            # Unknown classic section: Fluent Bit 5.2.2 warns
            # "unknown configuration section ... it has been
            # ignored" and --dry-run still succeeds (measured
            # 2026-12-26: [OUTPT] and a main-config
            # [STREAM_TASK] both silently did nothing, 0
            # delivered). Keep it as a component so F255 can
            # report the dead section instead of dropping it.
            props = dict(current_props)
            props["section"] = current_section
            comps.append(Component(
                "unknown_section",
                f"[{current_section}]", props))
            return
        label = ("SERVICE" if kind == "service"
                 else _fluent_label(current_section, current_props,
                                    len(comps) + 1, seen))
        comps.append(Component(kind, label, dict(current_props)))

    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = re.match(r"\[\s*([A-Za-z_]+)\s*\]", stripped)
        if m:
            flush()
            current_section, current_props = m.group(1).upper(), {}
            continue
        if current_section is None:
            continue
        # Hyphenated keys are real Fluent Bit properties
        # (k8s-logging.exclude, measured 5.2.2); without the
        # hyphen in the key class they were silently dropped
        # by this parser, hiding F141-class settings.
        m = re.match(r"([\w.-]+)\s+(.+)$", stripped) or \
            re.match(r"([\w.-]+)\s*[:=]\s*(.+)$", stripped)
        if m:
            key = m.group(1).lower()
            value = _strip_quotes(m.group(2).strip())
            _remember_repeated(current_props, key, value)
            if key in ("systemd_filter", "remove", "remove_wildcard",
                       "remove_regex", "rename", "set", "add",
                       "copy") and key in current_props:
                # systemd_filter and modify rules are repeatable
                # (official); keep every
                # occurrence comma-joined (YAML list flattening shape)
                # so F045 can see same-key contradictions instead of
                # only the last line.
                current_props[key] += "," + value
            else:
                current_props[key] = value
            # Classic format has no inline comments: the rest of the
            # line is the value (measured 5.2.2, see F026). Only
            # scalar keys are recorded -- free-text values (regex,
            # SQL, dummy payloads) may legitimately contain " #".
            if " #" in value and key in _FLUENT_SCALAR_KEYS:
                prev = current_props.get("_inline_comment", "")
                current_props["_inline_comment"] = (
                    prev + "," if prev else "") + key
    flush()
    return comps


def _parse_fluent_yaml(text: str):
    # Fluent Bit 5.2.1+ YAML composition (official yaml-composition.md,
    # checked 2026-12-23): a top-level `defaults:` mapping only stores
    # YAML anchors -- nothing is auto-applied. Values take effect where
    # a component merges them with `<<: *anchor` (explicit keys win,
    # shallow merge) or aliases a scalar. Measured on 5.2.2: a
    # `defaults:` block with bogus values passes --dry-run untouched,
    # and a merged tail input runs with the anchored storage.type.
    # Without expanding merges the merged component is invisible, so a
    # durable config drew a high F003 false positive (and a dangerous
    # merged value would be missed). Anchors are therefore captured
    # wherever they are defined and merges expanded here.
    #
    # Nested blocks under a component (processors: logs: - name: grep)
    # are not components: measured 5.2.2, an input/output grep
    # processor silently drops matching records (0/3 delivered, no
    # warning), but treating `- name: grep` as a phantom INPUT made
    # F002/F003 fire on a component that does not exist. Nested items
    # are recorded as _processors on the owning component instead.
    comps, seen = [], {}
    section = None       # inputs | outputs | filters
    current: Component | None = None
    service_props: dict = {}
    in_service = False
    env_map: dict = {}
    in_env = False
    anchors: dict = {}          # name -> flat props of anchored mapping
    scalar_anchors: dict = {}   # name -> scalar value
    capture = None              # [name, parent_indent, child_indent|None]
    item_indent = None          # indent of `- ` items in this section
    merged: dict = {}           # id(comp) -> props from `<<:` merges
    proc_entry = None           # current _processors entry being built
    proc_signal = ""            # logs|metrics|traces under processors:
    routes_indent = None        # indent of an input's `routes:` key
    route_signal = None         # logs | any | metrics | traces
    route_entry = None          # [signal, name, cond, default, rules, [to]]
    route_dest_block = False    # inside a block `outputs:` list
    route_entries = {}          # id(comp) -> [route_entry, ...]
    pending_repeat = None       # (key, indent) awaiting block list items
    # 2026-12-26 08:30: YAML structure shapes measured on 5.2.2.
    # Top-level `stream_processor:` is the real YAML stream-task
    # section (delivered 3/3); `streams:` / pipeline `streams:` are
    # not (load abort). An unknown top-level section with a flat
    # mapping value only warns "unknown configuration section ...
    # it has been ignored" and --dry-run exits 0 (servce/envv/
    # include/default/foo), while list / scalar / empty / nested
    # values abort the load. An unknown pipeline component
    # (streams/input/customs/foo) also aborts; its items must not
    # be parsed as phantom inputs/outputs.
    in_pipeline = False
    in_defaults = False
    defaults_anchors: list = []  # anchor names defined under defaults:
    pipeline_child_indent = None
    unknown_top = None  # [name, shape|None, first_child_indent|None]
    unknown_comps = []

    def flush_unknown_top():
        nonlocal unknown_top
        if unknown_top is not None:
            name, shape, _ = unknown_top
            unknown_comps.append(Component(
                "unknown_section", f"{name}:",
                {"section": name, "_yaml_shape": shape or "empty"}))
            unknown_top = None

    def add_merged(comp, props):
        merged.setdefault(id(comp), {}).update(props)

    for raw in text.splitlines():
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        is_item = stripped.startswith("- ") or stripped == "-"
        body = stripped[2:].strip() if stripped.startswith("- ") else stripped

        if unknown_top is not None and indent > 0:
            if unknown_top[1] is None:
                unknown_top[1] = "list" if is_item else "mapping"
                unknown_top[2] = indent
            elif (unknown_top[1] == "mapping"
                    and unknown_top[2] is not None
                    and indent > unknown_top[2]):
                unknown_top[1] = "nested"
            continue

        # Block list under a repeatable direct key (`rule:` then
        # `- $level ...` items; measured effective on 5.2.2).
        if pending_repeat is not None and current is not None:
            pkey, pindent = pending_repeat
            if is_item and indent > pindent:
                value = _strip_quotes(_strip_yaml_comment(body))
                if value:
                    _remember_repeated(current.props, pkey, value)
                    current.props[pkey] = value
                continue
            pending_repeat = None

        # Anchor capture: flat scalar children of `key: &anchor`.
        if capture is not None:
            name, parent_indent, child_indent = capture
            if indent > parent_indent:
                if child_indent is None:
                    capture[2] = child_indent = indent
                if indent == child_indent and not is_item:
                    m = re.match(r"([\w.]+)\s*:\s*(.*)$", body)
                    if m:
                        v = _strip_quotes(_strip_yaml_comment(m.group(2)))
                        if v and not v.startswith("{"):
                            anchors[name][m.group(1).lower()] = v
                continue
            capture = None

        if indent == 0:
            flush_unknown_top()
            m = re.match(
                r"(service|pipeline|inputs|outputs|filters|env|"
                r"defaults|multiline_parsers|parsers|"
                r"stream_processor|includes|plugins)"
                r"\s*:\s*(.*)$",
                stripped)
            in_service = bool(m and m.group(1) == "service")
            in_env = bool(m and m.group(1) == "env")
            in_pipeline = bool(m and m.group(1) == "pipeline")
            in_defaults = bool(m and m.group(1) == "defaults")
            pipeline_child_indent = None
            section = m.group(1) if m and m.group(1) in (
                "inputs", "outputs", "filters",
                "multiline_parsers", "parsers",
                "stream_processor") else None
            item_indent = None
            current = None
            proc_entry = None
            if m is None:
                km = re.match(r"([\w-]+)\s*:\s*(.*)$", stripped)
                if km and km.group(1).lower() not in ("filter",):
                    inline = _strip_yaml_comment(
                        km.group(2)).strip()
                    # Inline scalar (foo: bar) aborts the load;
                    # a block value's shape is decided by its
                    # first child line (see unknown_top above).
                    unknown_top = [
                        km.group(1).lower(),
                        "scalar" if inline else None, None]
            continue

        # Anchored mapping definition anywhere (defaults:, pipeline:,
        # or a component key): `key: &name` + indented block, or flow
        # style `key: &name {a: b}`.
        m = re.match(r"([\w.]+)\s*:\s*&([\w-]+)\s*(.*)$", body)
        if m and not (section and current is not None
                      and item_indent is not None
                      and indent <= item_indent + 2 and is_item):
            rest = _strip_yaml_comment(m.group(3)).strip()
            if rest.startswith("{"):
                anchors[m.group(2)] = _parse_inline_table(rest)
                if in_defaults and m.group(2) not in defaults_anchors:
                    defaults_anchors.append(m.group(2))
                continue
            if not rest:
                anchors[m.group(2)] = {}
                capture = [m.group(2), indent, None]
                if in_defaults and m.group(2) not in defaults_anchors:
                    defaults_anchors.append(m.group(2))
                continue
            if in_defaults:
                # Scalar anchor under defaults: (`limit: &limit 10M`).
                scalar_anchors[m.group(2)] = _strip_quotes(rest)
                if m.group(2) not in defaults_anchors:
                    defaults_anchors.append(m.group(2))
                continue
            # `key: &name scalar` falls through as a scalar anchor.

        m = re.match(r"(inputs|outputs|filters)\s*:\s*(#.*)?$", stripped)
        if m and not is_item:
            if in_pipeline and pipeline_child_indent is None:
                pipeline_child_indent = indent
            section = m.group(1)
            item_indent = None
            current = None
            proc_entry = None
            continue

        # Unknown pipeline component (streams:/input:/customs:/foo:):
        # 5.2.2 aborts the load ("the pipeline component 'X' is not
        # valid"), measured 2026-12-26. Record it for G002 and keep
        # its items from becoming phantom components. Only keys at
        # the pipeline-child indent count; deeper keys belong to a
        # component (processors:, routes:, ...).
        if in_pipeline and not is_item and (
                pipeline_child_indent is None
                or indent == pipeline_child_indent):
            km = re.match(r"([\w-]+)\s*:\s*(#.*)?$", stripped)
            if km and km.group(1).lower() not in (
                    "inputs", "outputs", "filters"):
                if pipeline_child_indent is None:
                    pipeline_child_indent = indent
                unknown_comps.append(Component(
                    "unknown_section",
                    f"pipeline.{km.group(1).lower()}:",
                    {"section": km.group(1).lower(),
                     "_yaml_pipeline": "1"}))
                section = None
                item_indent = None
                current = None
                proc_entry = None
                continue

        # Merge key / whole-component alias inside a section.
        if section is not None:
            mm = re.match(r"<<\s*:\s*\*([\w-]+)\s*$", body)
            alias_item = re.match(r"\*([\w-]+)\s*$", body) if is_item else None
            if mm or alias_item:
                anchor = (mm or alias_item).group(1)
                if is_item and item_indent is None:
                    item_indent = indent
                if is_item and indent == item_indent:
                    kind = {"inputs": "input", "outputs": "output",
                            "filters": "filter",
                            "multiline_parsers": "multiline_parser",
                            "parsers": "parser",
                            "stream_processor": "stream_task"}[section]
                    current = Component(kind, "", {})
                    comps.append(current)
                    proc_entry = None
                if current is not None:
                    if anchor in anchors:
                        add_merged(current, anchors[anchor])
                    elif not re.search(r"&" + re.escape(anchor)
                                       + r"(?![\w-])", text):
                        # Defined nowhere: Fluent Bit 5.2.2 aborts at
                        # load ("unresolved alias", measured
                        # 2026-12-23), so this is G002 below. An
                        # anchor defined in a shape this parser does
                        # not capture is left alone instead.
                        current.props["_merge_unresolved"] = anchor
                continue

        m = re.match(r"([\w.]+)\s*:\s*(.*)$", body)
        if not m:
            # Block destination list item under routes `outputs:`.
            if route_dest_block and route_entry is not None and is_item:
                dest = _strip_quotes(_strip_yaml_comment(body))
                if dest:
                    route_entry[5].append(dest)
            continue
        key = m.group(1).lower()
        value = _strip_yaml_comment(m.group(2)).strip()
        raw_value = value
        # Scalar anchor / alias resolution.
        am = re.match(r"&([\w-]+)\s+(.+)$", value)
        if am:
            scalar_anchors[am.group(1)] = _strip_quotes(am.group(2))
            value = am.group(2)
        elif re.fullmatch(r"\*[\w-]+", value):
            value = scalar_anchors.get(value[1:], value)
        value = _strip_quotes(value)
        if in_env:
            # YAML `env:` map: values substitute into ${VAR} in the
            # same file and win over the process environment
            # (measured 5.2.2), so resolving them here is exact,
            # not a guess. Keys are case-sensitive env names.
            raw_key = m.group(1)
            if value:
                env_map[raw_key] = value
            continue
        if in_service:
            if value:
                service_props[key] = value
            continue
        if section is None:
            continue
        if is_item and item_indent is None:
            item_indent = indent
        if is_item and indent == item_indent:
            kind = {"inputs": "input", "outputs": "output",
                    "filters": "filter",
                    "multiline_parsers": "multiline_parser",
                    "parsers": "parser",
                    "stream_processor": "stream_task"}[section]
            current = Component(kind, "", {})
            if section == "stream_processor":
                current.props["_from_yaml_stream_processor"] = "1"
            comps.append(current)
            proc_entry = None
            routes_indent = None
            route_entry = None
            if value and not (value.startswith("{")
                              and not value.startswith("{{")):
                current.props[key] = value
            continue
        if current is None:
            continue
        direct = item_indent is not None and indent <= item_indent + 2
        if direct:
            proc_entry = None
            routes_indent = indent if key == "routes" and not value else None
            route_signal = None
            route_entry = None
            pending_repeat = None
            if value and not (value.startswith("{")
                              and not value.startswith("{{")):
                if key in _REPEATABLE_FLUENT_KEYS and \
                        value.startswith("[") and \
                        value.endswith("]"):
                    # Inline list form (`condition: [A, B]`):
                    # split only before a known condition
                    # keyword so commas inside a regex survive.
                    inner = value[1:-1].strip()
                    if key == "condition":
                        items = re.split(
                            r",\s*(?=(?:key_|matching_|no_key))",
                            inner, flags=re.IGNORECASE) \
                            if inner else []
                    else:
                        items = inner.split(",") if inner else []
                    for item in items:
                        item = _strip_quotes(item.strip())
                        if item:
                            _remember_repeated(
                                current.props, key, item)
                            current.props[key] = item
                else:
                    _remember_repeated(current.props, key, value)
                    current.props[key] = value
            elif not value and key in _REPEATABLE_FLUENT_KEYS:
                pending_repeat = (key, indent)
        elif routes_indent is not None and indent > routes_indent:
            # Direct routes (F052): record signal/name/condition shape;
            # route items are not processors or components.
            if not is_item and key in ("logs", "any", "metrics", "traces") \
                    and indent <= routes_indent + 2:
                route_signal = key
                route_entry = None
            elif is_item and key == "name" and value:
                route_entry = [route_signal or "", value, 0, 0, 0, []]
                route_dest_block = False
                route_entries.setdefault(id(current), []).append(route_entry)
            elif route_entry is not None:
                if key == "condition":
                    route_entry[2] = 1
                    if re.search(r"default\s*:\s*(true|on|yes)", value, re.I):
                        route_entry[3] = 1
                    if "rules" in value and "rules: []" not in value \
                            and "rules:[]" not in value:
                        route_entry[4] = 1
                elif key == "default" and _truthy(value):
                    route_entry[3] = 1
                elif key == "rules":
                    # `rules: []` is a pure default route (measured
                    # 5.2.2: delivers everything), not a rules route.
                    if value.strip() != "[]":
                        route_entry[4] = 1
                elif key in ("to", "outputs"):
                    # Destinations for F053/F054: inline
                    # `to: {outputs: [err, all]}`, `outputs: [err]`,
                    # or a block list under `outputs:`.
                    mm = re.search(r"outputs\s*:\s*\[([^\]]*)\]",
                                   raw_value)
                    if mm:
                        route_entry[5].extend(
                            _strip_quotes(x.strip())
                            for x in mm.group(1).split(",") if x.strip())
                        route_dest_block = False
                    elif key == "outputs" and value.startswith("["):
                        route_entry[5].extend(
                            _strip_quotes(x.strip())
                            for x in value.strip("[]").split(",")
                            if x.strip())
                        route_dest_block = False
                    elif key == "outputs" and not value:
                        route_dest_block = True
                    else:
                        route_dest_block = False
                else:
                    route_dest_block = False
        else:
            # Nested block (processors:, condition:, ...): never a
            # component, never overwrites the owner's props. Record
            # processor entries for rules that need them.
            if (not is_item and not value and key in
                    ("logs", "metrics", "traces")):
                proc_signal = key
            elif is_item and key == "name" and value and \
                    current.kind in ("input", "output", "filter"):
                proc_entry = [value]
                prev = current.props.get("_processors", "")
                current.props["_processors"] = (
                    prev + ";" if prev else "") + value
                prev_sig = current.props.get(
                    "_processor_signals", "")
                current.props["_processor_signals"] = (
                    prev_sig + ";" if prev_sig else "") \
                    + proc_signal + ":" + value
            elif proc_entry is not None and not value and key in (
                    "conditions", "sampling_settings"):
                # Block-form nested keys carry no scalar value;
                # record a marker so F268 can group the condition
                # items that follow (2026-12-26 12:30 session).
                current.props["_processors"] += (
                    f"|{key}=__block__")
            elif proc_entry is not None and value:
                if proc_entry[0].lower() == "sql" \
                        and key == "query":
                    # A query's terminating ";" is also the
                    # _processors entry separator; escape it
                    # so F266 can see the real query shape.
                    value = value.replace(";", "\x1e")
                current.props["_processors"] += f"|{key}={value}"
                if proc_entry[0].lower() == "modify" and \
                        key == "condition":
                    prev = current.props.get(
                        "_processor_modify_conditions", "")
                    current.props[
                        "_processor_modify_conditions"] = (
                        prev + "\n" if prev else "") + value
                if key == "value" and re.fullmatch(r"\d+", raw_value):
                    # Quoting is load-bearing in processor conditions
                    # (F030): value: 200 never matches eq, "200" does.
                    current.props["_processors"] += \
                        f"|value_unquoted_numeric={raw_value}"
    for c in comps:
        entries = route_entries.get(id(c))
        if entries:
            c.props["_routes"] = ";".join(
                f"{sig}:{name}:cond={cond}:default={dflt}:rules={rules}"
                f":to={','.join(dests)}"
                for sig, name, cond, dflt, rules, dests in entries)
        for k, v in merged.get(id(c), {}).items():
            c.props.setdefault(k, v)  # explicit keys win over merges
    if env_map:
        def _sub(v: str) -> str:
            def one(mm):
                name = mm.group(1)
                return env_map.get(name, mm.group(0))
            return re.sub(r"\$\{([A-Za-z_]\w*)(?::-[^}]*)?\}", one, v)
        for c in comps:
            for k in list(c.props):
                if isinstance(c.props[k], str) and "${" in c.props[k]:
                    c.props[k] = _sub(c.props[k])
        for k in list(service_props):
            if "${" in service_props[k]:
                service_props[k] = _sub(service_props[k])
    flush_unknown_top()
    comps.extend(unknown_comps)
    # F261: anchors defined under defaults: plus every `*name`
    # reference in this file, so the rule can tell an unreferenced
    # defaults anchor from one merged in an included file (anchors
    # cross includes since 5.2.1, measured 2026-12-26).
    for name in defaults_anchors:
        comps.append(Component(
            "defaults_anchor", f"defaults: &{name}",
            {"anchor": name,
             "_keys": ",".join(sorted(anchors.get(name, {}).keys()))}))
    refs = sorted(set(re.findall(r"\*([\w-]+)", text)))
    if refs:
        comps.append(Component("anchor_refs", "",
                               {"refs": ";".join(refs)}))
    if service_props:
        comps.insert(0, Component("service", "SERVICE", service_props))
    for i, c in enumerate(comps):
        if c.kind in ("input", "output", "filter", "parser",
                      "multiline_parser", "stream_task"):
            c.label = _fluent_label(c.kind.upper(), c.props, i + 1, seen)
    return comps


def _parse_fluent(text: str):
    comps = _parse_fluent_classic(text)
    if not any(c.kind in ("input", "output") for c in comps):
        yaml_comps = _parse_fluent_yaml(text)
        if any(c.kind in ("input", "output", "parser",
                          "multiline_parser", "stream_task",
                          "unknown_section", "defaults_anchor")
               for c in yaml_comps):
            return yaml_comps
    return comps


# --------------------------------------------------------------------------
# Routing dead ends (F011 / V013)
# --------------------------------------------------------------------------
# Fluent Bit: "If some data has a Tag that doesn't match upon routing
# time, the data is deleted" (official manual, Router; checked
# 2026-12-22). Reproduced on 5.2.2: Tag kube.app + Match app.* delivers
# 0/3, --dry-run exits 0, no warning. Vector: route / exclusive_route
# send unmatched events to `<id>._unmatched` (reroute_unmatched defaults
# true for route; exclusive_route has no such option, measured: setting
# it is a load error). An output nobody consumes drops its events;
# `vector validate` warns "has no consumers" but still exits 0
# (0.64.0 measured), so CI passes while logs disappear.
#
# Both rules are deliberately conservative to protect trust:
# - F011 fires high only when the input Tag pattern and every OUTPUT
#   Match pattern are provably disjoint (glob intersection). Partial
#   overlap (selective routing) is not flagged. Match_Regex, placeholders,
#   a missing Match, or a rewrite_tag filter that may retag the input
#   downgrade to info / suppress instead of asserting loss.
# - V013 fires only when at least one sink is in the audited set and
#   every sink's inputs were parsed; otherwise the topology may simply
#   be a fragment whose consumers live in a file that was not audited.


def _glob_match(pattern: str, value: str) -> bool:
    """Wildcard match where only `*` is special (Fluent Bit Match /
    Vector wildcard inputs). Case-sensitive, like both routers."""
    rx = ".*".join(re.escape(part) for part in pattern.split("*"))
    return re.fullmatch(rx, value, re.DOTALL) is not None


def _glob_intersects(a: str, b: str) -> bool:
    """True iff some string matches both `*`-glob patterns.

    BFS over (i, j) pattern positions. `*` may match empty (epsilon
    step) or consume one character: a literal the other side requires,
    or an arbitrary character when both sides are `*` (that step makes
    no progress, so skipping one `*` covers it)."""
    seen = {(0, 0)}
    stack = [(0, 0)]
    while stack:
        i, j = stack.pop()
        if i == len(a) and j == len(b):
            return True
        nxt = []
        if i < len(a) and a[i] == "*":
            nxt.append((i + 1, j))          # * matches empty
            if j < len(b) and b[j] != "*":
                nxt.append((i, j + 1))      # * consumes b's literal
        if j < len(b) and b[j] == "*":
            nxt.append((i, j + 1))
            if i < len(a) and a[i] != "*":
                nxt.append((i + 1, j))
        if (i < len(a) and j < len(b) and a[i] != "*" and b[j] != "*"
                and a[i] == b[j]):
            nxt.append((i + 1, j + 1))
        for state in nxt:
            if state not in seen:
                seen.add(state)
                stack.append(state)
    return False


def _vector_component_id(comp: Component) -> str:
    """'sinks.out' / 'file.yaml: sinks.out' -> 'out'."""
    label = comp.label.rsplit(": ", 1)[-1]
    return label.split(".", 1)[1] if "." in label else label


def _vector_inputs(comp: Component):
    """Parsed inputs list, or None when the prop is absent/unparsed.
    Handles TOML/JSON flattening ('a,b'), inline lists ('["a", "b"]')
    and YAML block lists (joined by the fallback parser)."""
    raw = comp.get("inputs")
    if raw is None:
        return None
    raw = raw.strip().strip("[]")
    if not raw:
        return []
    return [_strip_quotes(part.strip()) for part in raw.split(",")
            if part.strip()]


def _vector_named_outputs(comp: Component):
    """[(output_id, kind)] for a transform. kind: branch | unmatched |
    dropped | plain. Branch names come from route.* props (TOML/YAML/
    JSON) or exclusive_route routes (flattened list repr / YAML names)."""
    cid = _vector_component_id(comp)
    ttype = (comp.get("type") or "").lower()
    if ttype == "route":
        branches = sorted(k[len("route."):] for k in comp.props
                          if k.startswith("route.") and "." not in k[6:])
        outs = [(f"{cid}.{b}", "branch") for b in branches]
        if (comp.get("reroute_unmatched") or "true").lower() != "false":
            outs.append((f"{cid}._unmatched", "unmatched"))
        return outs
    if ttype == "exclusive_route":
        names = []
        if comp.get("routes.names"):
            names = comp.props["routes.names"].split(",")
        elif comp.get("routes"):
            names = re.findall(r"'name':\s*'([^']+)'", comp.props["routes"])
        outs = [(f"{cid}.{n}", "branch") for n in names if n]
        outs.append((f"{cid}._unmatched", "unmatched"))
        return outs
    if ttype == "remap" and _truthy(comp.get("reroute_dropped") or ""):
        return [(cid, "plain"), (f"{cid}.dropped", "dropped")]
    return [(cid, "plain")]


def _audit_vector_topology(comps) -> list[Finding]:
    """V013: producer outputs that cannot reach any sink."""
    f: list[Finding] = []
    sinks = [c for c in comps if c.kind == "sink"]
    if not sinks:
        return f  # fragment: consumers may live outside the audited set
    consumers = [c for c in comps if c.kind in ("transform", "sink")]
    inputs_by_comp = {}
    for c in consumers:
        inputs = _vector_inputs(c)
        if c.kind == "sink" and inputs is None:
            return f  # unparsed sink inputs: topology not trustworthy
        inputs_by_comp[id(c)] = inputs or []
    placeholder_consumer = any(
        _is_placeholder(inp)
        for inputs in inputs_by_comp.values() for inp in inputs)

    # Explicit discard is a design choice, not a silent loss: info only,
    # mirroring blackhole (V012) / null (F010).
    for c in comps:
        if (c.kind == "transform"
                and (c.get("type") or "").lower() == "route"
                and (c.get("reroute_unmatched") or "").lower() == "false"):
            f.append(Finding(
                "V013", "info", "route の _unmatched を明示破棄",
                "reroute_unmatched = false により、どの route 条件にも"
                "一致しないイベントは破棄される（0.64.0 実測: 3件中"
                "一致した1件のみ配送）。明示設定なので意図した破棄と"
                "みなすが、条件追加時に想定外の破棄が増えていないか"
                "確認すること。",
                "意図した破棄なら対応不要。残したいなら "
                "reroute_unmatched を戻し、<id>._unmatched を sink に接続する。",
                VECTOR_ROUTE + "（reroute_unmatched）／"
                + OWN_MEASUREMENT_ROUTING,
                VECTOR_APPLIES, c.label))

    # Graph: output node -> consumer component -> its output nodes.
    # A node is safe iff it can reach a sink component.
    producers = []  # (output_id, kind, comp)
    for c in comps:
        if c.kind == "source":
            producers.append((_vector_component_id(c), "source", c))
        elif c.kind == "transform":
            for oid, okind in _vector_named_outputs(c):
                producers.append((oid, okind, c))
    if not producers:
        return f
    output_ids = {oid for oid, _, _ in producers}
    edges: dict[str, set] = {}  # node -> downstream nodes

    def add_edge(src, dst):
        edges.setdefault(src, set()).add(dst)

    for c in consumers:
        cnode = f"comp:{c.kind}:{_vector_component_id(c)}"
        for inp in inputs_by_comp[id(c)]:
            if _is_placeholder(inp):
                continue
            if "*" in inp:
                matched = [oid for oid in output_ids
                           if _glob_match(inp, oid)]
            elif inp in output_ids:
                matched = [inp]
            else:
                # Unknown input id is a load error in Vector (validate
                # exit 78, measured), not a silent loss: not our rule.
                # A named output of a transform type we do not model
                # (e.g. <id>.something) still consumes that transform.
                base = inp.rsplit(".", 1)[0]
                matched = [base] if base in output_ids else []
            for oid in matched:
                add_edge(f"out:{oid}", cnode)
        if c.kind == "transform":
            for oid, _ in _vector_named_outputs(c):
                add_edge(cnode, f"out:{oid}")
    # Reverse reachability from sinks.
    reverse: dict[str, set] = {}
    for src, dsts in edges.items():
        for dst in dsts:
            reverse.setdefault(dst, set()).add(src)
    reaches_sink = {f"comp:sink:{_vector_component_id(c)}" for c in sinks}
    stack = list(reaches_sink)
    while stack:
        node = stack.pop()
        for prev in reverse.get(node, ()):
            if prev not in reaches_sink:
                reaches_sink.add(prev)
                stack.append(prev)

    severity_note = ("ただし inputs にプレースホルダがあり、展開後に"
                     "接続される可能性があるため info とした。"
                     if placeholder_consumer else "")
    for oid, okind, c in producers:
        if f"out:{oid}" in reaches_sink:
            continue
        if okind == "unmatched":
            severity, title = "high", "route の _unmatched がどこにも接続されていない"
            detail = (f"{oid} を消費するコンポーネントが監査対象内に無く、"
                      "どの route 条件にも一致しないイベントは破棄される。"
                      "reroute_unmatched の既定は true で、_unmatched を"
                      "接続し忘れると条件外のログだけが無言で消える"
                      "（0.64.0 実測: 3件中2件が破棄、validate は警告のみで"
                      "終了コード0）。")
            fix = (f"inputs に \"{oid}\" を追加して sink（または意図的破棄なら "
                   "blackhole sink）に接続する。条件外を捨てる設計なら "
                   "reroute_unmatched = false で明示する。別ファイルで"
                   "消費しているなら、そのファイルも一緒に監査する。")
        elif okind == "branch":
            severity, title = "high", "route の分岐出力がどこにも接続されていない"
            detail = (f"{oid} を消費するコンポーネントが監査対象内に無く、"
                      "この分岐に一致したイベントは破棄される（0.64.0 実測:"
                      "分岐未接続でも validate は警告のみで終了コード0）。")
            fix = (f"inputs に \"{oid}\" を追加して接続するか、不要な分岐なら"
                   "route 条件ごと削除する。別ファイルで消費しているなら、"
                   "そのファイルも一緒に監査する。")
        elif okind == "dropped":
            severity, title = "high", "remap の dropped 出力がどこにも接続されていない"
            detail = (f"reroute_dropped = true なのに {oid} の消費先が"
                      "監査対象内に無く、処理に失敗したイベントは結局破棄"
                      "される（0.64.0 実測: validate は警告のみで終了コード0）。")
            fix = (f"inputs に \"{oid}\" を追加して失敗イベントの行き先を作るか、"
                   "reroute_dropped を外して破棄を明示する。")
        elif okind == "source":
            severity, title = "high", "source がどの sink にも到達しない"
            detail = (f"sources.{oid} から到達できる sink が監査対象内に無く、"
                      "収集したイベントは破棄される（0.64.0 実測: validate は"
                      "「has no consumers」警告のみで終了コード0）。")
            fix = ("この source を transform / sink の inputs に接続するか、"
                   "不要なら source ごと削除する。別ファイルで消費して"
                   "いるなら、そのファイルも一緒に監査する。")
        else:
            severity, title = "medium", "transform の出力がどの sink にも到達しない"
            detail = (f"transforms.{oid} から到達できる sink が監査対象内に"
                      "無く、この変換を通ったイベントは破棄される"
                      "（0.64.0 実測: validate は警告のみで終了コード0）。"
                      "入力側が別の経路でも sink に届く場合は、この枝だけの"
                      "損失になる。")
            fix = ("この transform を sink の inputs に接続するか、不要なら"
                   "削除する。別ファイルで消費しているなら、そのファイルも"
                   "一緒に監査する。")
        f.append(Finding("V013", "info" if placeholder_consumer else severity,
                         title, detail + severity_note, fix,
                         VECTOR_ROUTE + "／" + OWN_MEASUREMENT_ROUTING,
                         VECTOR_APPLIES, c.label))
    return f


def _audit_fluent_routing(comps) -> list[Finding]:
    """F011: input Tag that no OUTPUT can match is deleted at routing."""
    f: list[Finding] = []
    inputs = [c for c in comps if c.kind == "input"]
    outputs = [c for c in comps if c.kind == "output"]
    if not outputs:
        return f  # fragment: the other side may be in an unaudited file
    rewrite_filters = [c for c in comps if c.kind == "filter"
                       and (c.get("name") or "").lower() == "rewrite_tag"]
    streams, streams_unknown = _legit_stream_tasks(comps)
    for c in inputs:
        tag = c.get("tag")
        if not tag:
            continue  # default tag is plugin-specific; do not guess
        if _is_placeholder(tag):
            continue
        # A rewrite_tag filter that may retag this input makes the
        # routing outcome unknowable from the input Tag alone.
        retagged = False
        for flt in rewrite_filters:
            fmatch, fregex = flt.get("match"), flt.get("match_regex")
            if fregex:
                retagged = True
            elif fmatch and (_is_placeholder(fmatch)
                             or _glob_intersects(tag, fmatch)):
                retagged = True
        if retagged:
            continue
        definite, unknown = False, False
        for out in outputs:
            regex = out.get("match_regex")
            match = out.get("match")
            # Measured 5.2.2: Match and Match_Regex on one OUTPUT are
            # OR-ed (disjoint patterns both delivered), despite the
            # old manual's precedence claim. Evaluate both.
            if regex:
                if _is_placeholder(regex) or "*" in tag:
                    unknown = True
                else:
                    try:
                        if re.search(regex, tag):
                            definite = True
                    except re.error:
                        unknown = True
            if match:
                if _is_placeholder(match):
                    unknown = True
                elif _glob_intersects(tag, match):
                    definite = True
            elif not regex:
                unknown = True
        if definite:
            continue
        # A legit stream task consuming this Tag re-emits it under
        # the stream tag (measured 5.2.2: Tag app, CREATE STREAM
        # agg FROM TAG:'app', Match agg only -> 3/3 delivered), so
        # the input is not deleted even with no direct OUTPUT.
        # The emitted side is judged by F257 instead.
        if any(_glob_intersects(tag, st["source"])
               for st in streams if st["source"]):
            continue
        if streams_unknown:
            # streams_file referenced but its tasks are not in the
            # audit scope: a task there may consume this Tag.
            f.append(Finding(
                "F011", "info", "Tag の行き先を確認できない"
                "（streams_file 未監査）",
                f"Tag {tag} に一致する OUTPUT の Match が監査対象内で"
                "確認できなかったが、SERVICE の streams_file 先が"
                "監査対象に無く、そちらの stream task がこの Tag を"
                "消費して別タグで再発行している可能性がある"
                "（5.2.2 実測: その形では配送される）。",
                "streams_file も一緒に監査する（CLI でメイン設定の"
                "パスを渡せば自動で追う）。",
                FLUENT_MANUAL + "（Router）／" + FLUENT_STREAMS_0530
                + "／" + OWN_MEASUREMENT_0630,
                FLUENT_APPLIES, c.label))
            continue
        internal_input = (c.get("name") or "").lower() in (
            "fluentbit_metrics", "fluentbit_metrics".replace("_", "-"))
        patterns = ", ".join(
            (o.get("match_regex") or o.get("match") or "(Match なし)")
            for o in outputs)
        if unknown:
            f.append(Finding(
                "F011", "info", "Tag の行き先を確認できない",
                f"Tag {tag} に一致する OUTPUT の Match が監査対象内で"
                f"確認できなかった（Match/Match_Regex: {patterns}）。"
                "プレースホルダ・Match_Regex・Match 欠落があり、実効値"
                "次第では一致しうるため info とした。一致しない Tag の"
                "データはルーティング時に削除される（公式）。",
                "展開後の Match がこの Tag を拾うか確認する。拾わないなら "
                "Match を直すか、意図的破棄なら null output で明示する。",
                FLUENT_MANUAL + "（Router）／" + OWN_MEASUREMENT_ROUTING,
                FLUENT_APPLIES, c.label))
        elif internal_input:
            f.append(Finding(
                "F011", "info", "内部メトリクス入力の Tag に行き先がない",
                f"fluentbit_metrics 入力の Tag {tag} に一致する OUTPUT が"
                "ない。内部メトリクスの欠落はログ損失と同列ではないため "
                "info とした。メトリクスを収集する設計なら Match を合わせる。",
                "意図的なら対応不要。収集するなら Match を合わせた OUTPUT を置く。",
                FLUENT_MANUAL + "（Fluent Bit Metrics input）",
                FLUENT_APPLIES, c.label))
        else:
            f.append(Finding(
                "F011", "high", "Tag に一致する OUTPUT がない（データ削除）",
                f"Tag {tag} はどの OUTPUT の Match（{patterns}）にも"
                "一致し得ない。一致しない Tag のデータはルーティング時に"
                "削除される（公式）。5.2.2 実測では Tag kube.app / "
                "Match app.* で3件中0件配送、--dry-run は通過し警告も"
                "出なかった。入力側の Tag 変更や OUTPUT 追加漏れで"
                "起きやすい。",
                "Tag か Match を合わせて行き先を作る。意図的に捨てる入力"
                "なら Match を合わせた null output で明示する。別ファイルの"
                "OUTPUT で拾っているなら、そのファイルも一緒に監査する"
                "（@INCLUDE は自動で追う）。",
                FLUENT_MANUAL + "（Router）／" + OWN_MEASUREMENT_ROUTING,
                FLUENT_APPLIES, c.label))
    # F068: rewrite_tag re-emits under a new tag; F011 is suppressed
    # whenever a rewrite_tag may retag an input, so a new tag with no
    # OUTPUT receiver was invisible. Measured 5.2.2 (2026-12-24):
    # Rule $msg .* other.tag false with only Match app.* delivered
    # 0/3 with no warning; Match other.* delivered 3/3; KEEP=true
    # with only the original receiver delivered the original 3/3
    # while the re-emitted copy vanished. The classic parser keeps
    # only the last Rule line, so only that rule is judged. A new
    # tag containing $ (record accessor / $TAG) or a placeholder,
    # an output with Match_Regex / placeholder / missing Match, or
    # another rewrite_tag whose Match may catch the new tag makes
    # the outcome unprovable -> info or skip, never high. Every Rule
    # line is judged: measured 5.2.2, multiple Rules fire first-match
    # only, so an earlier Rule with no receiver loses its records
    # even when a later Rule is routed correctly.
    seen_rewrite_rules = set()
    for flt, rule in [(flt, rule) for flt in rewrite_filters
                      for rule in _prop_values(flt, "rule")]:
        rule = rule.strip()
        if (id(flt), rule) in seen_rewrite_rules:
            continue
        seen_rewrite_rules.add((id(flt), rule))
        tokens = rule.split()
        if len(tokens) < 3:
            continue
        keep_raw = tokens[-1].strip("\"'").lower()
        if keep_raw not in ("true", "false"):
            continue
        new_tag = tokens[-2].strip("\"'")
        if _is_placeholder(new_tag) or "$" in new_tag:
            f.append(Finding(
                "F068", "info",
                "rewrite_tag の新タグが動的で行き先を確認できない",
                f"Rule の新タグ {new_tag} はレコード値や $TAG で"
                "決まるため、一致する OUTPUT があるか静的に"
                "判定できない。新タグに一致しないデータは"
                "ルーティング時に削除される（公式）。KEEP="
                f"{keep_raw} のため、"
                + ("元レコードも破棄され、受け口がなければ"
                   "対象分は全て消える。" if keep_raw == "false"
                   else "原本は残るが再発行された複製は消える。"),
                "展開後の新タグ例で Match を確認する。受け口が"
                "なければ Match を合わせた OUTPUT を追加する。",
                FLUENT_REWRITE_TAG + "（Rule）／" + FLUENT_MANUAL
                + "（Router）／" + OWN_MEASUREMENT_0330,
                FLUENT_APPLIES, flt.label))
            continue
        chained = any(
            other is not flt and (
                other.get("match_regex")
                or _is_placeholder(other.get("match") or "")
                or (other.get("match")
                    and _glob_intersects(new_tag, other.get("match"))))
            for other in rewrite_filters)
        if chained:
            continue  # may be retagged again before routing
        definite, unknown = False, False
        for out in outputs:
            regex = out.get("match_regex")
            match = out.get("match")
            if regex:
                if _is_placeholder(regex) or "*" in new_tag:
                    unknown = True
                else:
                    try:
                        if re.search(regex, new_tag):
                            definite = True
                    except re.error:
                        unknown = True
            if match:
                if _is_placeholder(match):
                    unknown = True
                elif _glob_intersects(new_tag, match):
                    definite = True
            elif not regex:
                unknown = True
        if definite:
            continue
        patterns = ", ".join(
            (o.get("match_regex") or o.get("match") or "(Match なし)")
            for o in outputs)
        if unknown:
            f.append(Finding(
                "F068", "info",
                "rewrite_tag の新タグの行き先を確認できない",
                f"新タグ {new_tag} に一致する OUTPUT の Match が"
                f"監査対象内で確認できなかった（{patterns}）。"
                "プレースホルダ・Match_Regex・Match 欠落があり"
                "実効値次第では一致しうるため info とした。"
                "一致しないタグのデータは削除される（公式）。",
                "展開後の Match が新タグを拾うか確認する。",
                FLUENT_REWRITE_TAG + "（Rule）／" + FLUENT_MANUAL
                + "（Router）／" + OWN_MEASUREMENT_0330,
                FLUENT_APPLIES, flt.label))
        else:
            f.append(Finding(
                "F068", "high" if keep_raw == "false" else "medium",
                "rewrite_tag の新タグに一致する OUTPUT がない",
                f"Rule はレコードを新タグ {new_tag} で再発行するが、"
                f"どの OUTPUT の Match（{patterns}）にも一致し得"
                "ない。一致しないタグのデータはルーティング時に"
                "削除される（公式）。5.2.2 実測では新タグ other.tag"
                "／Match app.* のみで3件中0件配送、警告も出な"
                "かった。KEEP="
                f"{keep_raw} のため、"
                + ("元レコードも破棄され、Rule に一致した分は"
                   "全て消える。元タグ側の受け口では救済されない。"
                   if keep_raw == "false" else
                   "原本は通常経路に残るが、再発行された複製"
                   "（通知用コピー等）は無言で消える。"),
                f"新タグ {new_tag} に Match を合わせた OUTPUT を"
                "追加するか、Rule の新タグを既存 Match に合わせる。"
                "別ファイルの OUTPUT で拾っているなら、その"
                "ファイルも一緒に監査する（@INCLUDE は自動で追う）。",
                FLUENT_REWRITE_TAG + "（Rule）／" + FLUENT_MANUAL
                + "（Router）／" + OWN_MEASUREMENT_0330,
                FLUENT_APPLIES, flt.label))
    f.extend(_f257_findings(comps, streams, outputs))
    return f


# --------------------------------------------------------------------------
# Vector rules
# --------------------------------------------------------------------------


def _v008_finding(component: str = "") -> Finding:
    return Finding(
        "V008", "info", "retry_max_duration_secs の意味",
        "これは総リトライ時間ではなく、リトライ間の待機（バックオフ間隔）の"
        "上限（公式。既定30秒）。0.64.0 実測では retry_max_duration_secs=2・"
        "送信先500で14秒間に12回試行が続き（間隔は約2秒以下）、総時間を"
        "制限したつもりでも試行は止まらない。retry_attempts=2 の対照は"
        "計3回で終了した。",
        "総量を制限したい場合は retry_attempts と組み合わせる。",
        VECTOR_REQUEST + "／" + OWN_MEASUREMENT_064 + "（間隔上限・総時間でない）",
        VECTOR_APPLIES, component)


# reduce: an idle group flushes when expire_after_ms (default 30000)
# elapses, but a group that keeps receiving events never expires.
# Only max_events / end_every_period_ms bound a hot group. Measured
# 2026-12-22 on Vector 0.64.0 (docs/logpipe-audit-session-20261222-1430.md):
# default idle flush at 30.3s; hot group (1 event/s, expire 2s) did not
# flush for 8s; pending group lost on SIGKILL, flushed on SIGTERM;
# ends_when never true still flushed on expiry.
REDUCE_EXPIRE_MEDIUM_MS = 300_000


def _v009_finding(expire_ms, expire_present: bool,
                  component: str = "") -> Finding:
    if expire_ms is not None and expire_ms > REDUCE_EXPIRE_MEDIUM_MS:
        severity = "medium"
        title = "reduce の expire_after_ms が大きい／ホットグループは無期限"
        lead = (f"expire_after_ms={int(expire_ms)} が明示されており、"
                f"アイドルなグループでも最大約{int(expire_ms // 1000)}秒"
                "滞留する。")
    elif expire_present and expire_ms is None:
        severity = "low"
        title = "reduce に件数／周期のフラッシュ上限がない"
        lead = ("expire_after_ms はあるが実効値が読めない（プレースホルダ等）。"
                "アイドルなグループはその期限で吐き出される。")
    elif expire_ms is not None:
        severity = "low"
        title = "reduce に件数／周期のフラッシュ上限がない"
        lead = (f"アイドルなグループは expire_after_ms={int(expire_ms)} で"
                "吐き出される（0.64.0 実測）。")
    else:
        severity = "low"
        title = "reduce に件数／周期のフラッシュ上限がない"
        lead = ("アイドルなグループは expire_after_ms の既定30,000ms で"
                "吐き出される（0.64.0 実測: 30.3秒でフラッシュ）。")
    return Finding(
        "V009", severity, title,
        lead + "ただし更新が続くホットグループは期限が延び続け、"
        "max_events / end_every_period_ms がないと無期限に滞留しうる"
        "（1秒間隔投入・expire 2秒で8秒間フラッシュなしを実測）。"
        "滞留分は SIGKILL／クラッシュで消え（実測）、ack 有効時はその"
        "グループの ack も止まる。正常な SIGTERM ではフラッシュされる"
        "（実測）。ends_when が真にならなくても期限で吐き出されるが、"
        "ends_when 自体はホットグループの上限にはならない。",
        "グループが熱くなりうるなら max_events か end_every_period_ms で"
        "件数／周期の上限を付ける。短命グループ専用なら無視してよい。",
        VECTOR_REDUCE + "（end_every_period_ms は0.39で追加）／"
        + OWN_MEASUREMENT_064 + "（既定30秒・ホットグループ・SIGKILL損失）",
        VECTOR_APPLIES, component)


def _v045_finding(c: Component):
    """V045: reduce folding distinct events into the first message.

    Measured 2026-12-24 on Vector 0.64.0: group_by [level], [] and
    [missing-field] each folded 10 distinct events into 1 carrying
    only the first message (numeric id summed to 45, no warning);
    merge_strategies.message=concat kept all messages and
    group_by [id] delivered 10/10. An explicit discard/retain
    strategy is read as intentional aggregation and not flagged.
    """
    raw_group = c.get("group_by")
    if raw_group is not None and _is_placeholder(raw_group):
        return Finding(
            "V045", "info", "reduce の group_by はプレースホルダ",
            "実効値不明。group_by が空・分類項目だけだと、窓内の"
            "別イベントが1件に畳まれ message は先頭分しか残らない"
            "（0.64.0 実測: 10件→1件）。展開後の値を確認すること。",
            "展開後の group_by と merge_strategies.message を確認する。",
            VECTOR_REDUCE + "（group_by / merge_strategies）／"
            + OWN_MEASUREMENT_0730,
            VECTOR_APPLIES, c.label)
    group = _parse_field_list(raw_group) or []
    normalized = [x.lower().lstrip(".").rsplit(".", 1)[-1]
                  for x in group]
    strategy = (c.get("merge_strategies.message") or "").strip().lower()
    if not strategy:
        inline = c.get("merge_strategies") or ""
        m = re.search(r"message\s*[:=]\s*[\"']?(\w+)", inline)
        if m:
            strategy = m.group(1).lower()
    if strategy in ("concat", "concat_newline", "concat_raw", "array",
                    "flat_unique", "discard", "retain"):
        return None
    if normalized and any(x in _IDENTIFYING_FIELDS for x in normalized):
        return None
    has_window = any(k in c.props for k in
                     ("starts_when", "ends_when"))
    other_strategies = any(
        k.startswith("merge_strategies.") and k != "merge_strategies.message"
        for k in c.props)
    if not normalized or all(x in _LOW_CARDINALITY for x in normalized):
        sev = "low" if (has_window or other_strategies) else "medium"
        scope = ("group_by が空／未指定のため全イベントが1グループ"
                 if not normalized else
                 f"group_by = {group} は分類項目だけのため、本文・"
                 "識別子が異なる別イベントも同一グループ")
    else:
        sev = "info"
        scope = f"group_by = {group} で畳まれるイベント"
    return Finding(
        "V045", sev,
        "reduce で畳まれた後続イベントの message が消える",
        scope + "になる。merge_strategies.message が無いと既定では"
        "文字列フィールドは先頭値だけが残り、2件目以降の message "
        "等は消え、数値フィールドは合算されて水増しされる"
        "（0.64.0 実測: level のみ・group_by 空・欠落フィールドの"
        "いずれも異なる10件が1件になり message は先頭のみ、id は"
        "合計45。警告なし）。下流では件数自体が減るため、消えた"
        "こと自体が見えない。",
        "本文を残すなら merge_strategies.message に concat / "
        "concat_newline / array を指定する。集約が意図的なら "
        "message: discard を明示するか理由を記録して抑制する。",
        VECTOR_REDUCE + "（group_by / merge_strategies）／"
        + OWN_MEASUREMENT_0730,
        VECTOR_APPLIES, c.label)


def _v016_findings(c: Component, dropped_consumers) -> list[Finding]:
    """V016: remap drop paths with no DLQ (.dropped) wired.

    Measured on Vector 0.64.0 (2026-12-22): the two defaults are
    asymmetric. A fallible-call failure (parse_json!(...)) forwards the
    original event by default (drop_on_error defaults to false) and is
    dropped only with drop_on_error = true. An explicit abort drops
    the event by default; only drop_on_abort = false forwards it.
    reroute_dropped = true sends dropped events to <id>.dropped
    instead of discarding them -- but only if something consumes it
    (unwired is V013)."""
    f: list[Finding] = []
    cid = _vector_component_id(c)
    dropped_id = f"{cid}.dropped"
    reroute = _truthy(c.get("reroute_dropped") or "")
    wired = any(inp == dropped_id
                or ("*" in inp and _glob_match(inp, dropped_id))
                for inp in dropped_consumers)
    if reroute and wired:
        return f  # DLQ exists; durability of that sink is its own rule
    if reroute:
        return f  # unwired .dropped: V013 high already covers it
    source = c.get("source") or ""
    has_abort = bool(re.search(r"\babort\b", source))
    has_fallible = bool(re.search(r"[A-Za-z_]\w*!\s*\(", source))
    if _truthy(c.get("drop_on_error") or ""):
        f.append(Finding(
            "V016", "medium",
            "remap のエラー破棄に DLQ（.dropped）がない",
            "drop_on_error = true のため、VRL 実行時エラー（parse_json! の"
            "失敗等）のイベントは破棄される（0.64.0 実測: 既定では元の"
            "イベントが素通りし、true で初めて消える）。reroute_dropped が"
            "無いので失敗イベントの行き先もない。入力フォーマットが変わると"
            "全量が無言で消えうる。破棄件数"
            "（component_discarded_events_total 等）を監視しているなら"
            "その旨を確認すること。",
            "reroute_dropped = true にして <id>.dropped を DLQ sink に"
            "接続するか、drop_on_error を外して素通り＋下流で処理する。"
            "意図的破棄なら破棄メトリクスの監視を入れる。",
            VECTOR_REMAP + "（drop_on_error / reroute_dropped）／"
            + OWN_MEASUREMENT_REMAP,
            VECTOR_APPLIES, c.label))
    # abort drops by default; only explicit drop_on_abort = false
    # forwards. Intentional filtering is the primary use, hence low.
    if has_abort and (c.get("drop_on_abort") or "").lower() != "false":
        explicit = _truthy(c.get("drop_on_abort") or "")
        f.append(Finding(
            "V016", "low",
            "remap の abort 破棄に DLQ（.dropped）がない",
            "VRL の abort は既定でイベントを破棄する（0.64.0 実測: "
            "drop_on_abort 未設定でも消え、明示 false のときだけ元の"
            "イベントが素通りする）。reroute_dropped が無いので、条件に"
            "一致したイベントは回収できない。意図的フィルタ（ノイズ除外・"
            "fail-closed なマスク等）なら正当だが、条件が「必須フィールド"
            "欠落」型だと入力変化で全量喪失しうる。",
            "意図的フィルタなら対応不要（破棄メトリクスの監視推奨）。"
            "回収したいなら reroute_dropped = true ＋ <id>.dropped を"
            "DLQ sink に接続する。",
            VECTOR_REMAP + "（drop_on_abort / reroute_dropped）／"
            + OWN_MEASUREMENT_REMAP,
            VECTOR_APPLIES, c.label))
    elif has_fallible and not _truthy(c.get("drop_on_error") or ""):
        # Not a loss: the original event is forwarded unprocessed.
        # Surface at info because unmasked/unparsed events leaking
        # downstream is the mirror-image surprise.
        f.append(Finding(
            "V016", "info",
            "remap の fallible 呼び出し失敗時は元イベントが素通りする",
            "parse_json! 等の失敗は drop_on_error 既定（false）では破棄"
            "されず、元のイベントが未加工のまま下流へ流れる（0.64.0 "
            "実測）。損失ではないが、マスク・整形前の素のイベントが"
            "sink に届く点に注意。",
            "素通りでよいか確認する。落とすなら drop_on_error = true、"
            "回収するなら reroute_dropped = true ＋ .dropped 接続。",
            VECTOR_REMAP + "（drop_on_error）／" + OWN_MEASUREMENT_REMAP,
            VECTOR_APPLIES, c.label))
    return f



def _remap_message_state(source: str):
    """Final .message state after a remap source: 'deleted',
    'replaced' (whole-event assignment, payload-dependent),
    'assigned', or None; plus whether a deletion looks conditional.
    Last operation in source order wins."""
    events = []
    for m in re.finditer(r'del\(\s*\."?message"?\s*\)', source):
        events.append((m.start(), "deleted"))
    for m in re.finditer(r'\."?message"?\s*=(?!=)', source):
        events.append((m.start(), "assigned"))
    for m in re.finditer(r"(?m)(?:^|[;{]\s*)\.\s*=(?!=)", source):
        events.append((m.start(), "replaced"))
    if not events:
        return None, False
    pos, state = max(events)
    conditional = state == "deleted" and bool(
        re.search(r"\bif\b", source[:pos]))
    return state, conditional


def _v033_findings(c: Component, comps) -> list[Finding]:
    """encoding.codec=text/raw_message with message deleted upstream.

    text/raw_message emit only the message field. Measured 0.64.0:
    an upstream remap del(.message) (or rename via del) delivers an
    empty line per event, exit 0, no warning; whole-event replace
    (. = parse_json!(.message)) delivers empty lines whenever the
    parsed object has no message key. Any upstream reassignment of
    .message suppresses the finding (conservative: chain order
    across branches is not fully resolved)."""
    codec = (c.get("encoding.codec") or "").strip().strip("\"'").lower()
    if codec not in ("text", "raw_message"):
        return []
    by_id = {_vector_component_id(comp): comp for comp in comps
             if comp.kind == "transform"}
    seen, stack, remaps = set(), list(_vector_inputs(c) or []), []
    while stack:
        base = stack.pop().split(".")[0]
        if base in seen or base not in by_id:
            continue
        seen.add(base)
        comp = by_id[base]
        if (comp.get("type") or "").lower() == "remap":
            remaps.append(comp)
        stack.extend(_vector_inputs(comp) or [])
    deleted = replaced = assigned = conditional = False
    culprit = ""
    for comp in remaps:
        state, cond = _remap_message_state(comp.get("source") or "")
        if state == "deleted":
            deleted, culprit = True, _vector_component_id(comp)
            conditional = conditional or cond
        elif state == "replaced":
            replaced = True
            culprit = culprit or _vector_component_id(comp)
        elif state == "assigned":
            assigned = True
    if assigned or not (deleted or replaced):
        return []
    if deleted and not conditional:
        severity = "high"
        what = ("上流 remap（" + culprit + "）が del(.message) で"
                "本文を削除している")
    elif deleted:
        severity = "medium"
        what = ("上流 remap（" + culprit + "）に条件付きの"
                "del(.message) がある")
    else:
        severity = "medium"
        what = ("上流 remap（" + culprit + "）がイベント全体を"
                "置換している（. = parse_json!(.message) 等）")
    return [Finding(
        "V033", severity,
        "codec=text/raw_message だが上流で message が消える",
        "encoding.codec=" + codec + " は message フィールドだけを"
        "出力するが、" + what + "。0.64.0 実測では空行だけが配送"
        "され、終了コード0・警告なしだった（全体置換の場合は置換後"
        "オブジェクトに message キーが無いイベントが空行になる）。"
        "件数は合うため気づきにくい。log_schema の message_key を"
        "変えている場合はそのキー名で読み替える。",
        "本文が要るなら codec=json にするか、上流で .message を"
        "残す／再代入する。意図的なら理由を記録して抑制する。",
        VECTOR_REQUEST + "（encoding codec text / raw_message）／"
        + VECTOR_REMAP + "／" + OWN_MEASUREMENT_TEXT_CODEC,
        VECTOR_APPLIES, c.label)]


def _v034_findings(c: Component, sink_type: str,
                   debug_sink: bool) -> list[Finding]:
    """Extreme batch.timeout_secs: long unflushed window.

    Measured 0.64.0: with max_events huge and timeout_secs=8 the
    event arrived only at ~8s. Defaults are 1s (realtime sinks) /
    300s (bulk object-store sinks) per generate-schema. Graceful
    shutdown flushes, but kill/crash inside the window loses the
    unflushed batch with the memory buffer; low-traffic streams
    also look undelivered for the whole window."""
    raw = c.get("batch.timeout_secs")
    if raw is None:
        return []
    if _is_placeholder(raw):
        return [Finding(
            "V034", "info", "batch.timeout_secs はプレースホルダ",
            "実効値不明。極端に大きいと低流量時に長時間未配送となり、"
            "kill/クラッシュ時は未 flush 分が消えるため、展開後の"
            "値を確認すること（既定はリアルタイム系1秒、"
            "オブジェクトストレージ系300秒）。",
            "展開後の値を確認する。",
            VECTOR_REQUEST + "（batch timeout_secs）／"
            + OWN_MEASUREMENT_BATCH,
            VECTOR_APPLIES, c.label)]
    val = _to_float(raw)
    if val is None or val <= 0:
        return []  # validate rejects <= 0 (measured 0.64.0)
    bulk = sink_type in ("aws_s3", "azure_blob",
                         "gcp_cloud_storage", "webhdfs")
    if bulk:
        severity = ("medium" if val > 21600
                    else "low" if val > 3600 else None)
        default_note = "オブジェクトストレージ系の既定300秒"
    else:
        severity = ("medium" if val > 600
                    else "low" if val > 60 else None)
        default_note = "リアルタイム系 sink の既定1秒"
    if severity is None:
        return []
    if debug_sink:
        severity = "info"
    return [Finding(
        "V034", severity,
        "batch.timeout_secs が大きい（未配送ウィンドウ）",
        "batch.timeout_secs=" + str(raw) + "（" + default_note
        + "）。バッチは max_events/max_bytes 到達か timeout 経過で"
        "しか flush されず（0.64.0 実測: timeout 8秒で配送も約8秒"
        "遅延）、低流量ではその間「届いていない」状態が続く。"
        "正常終了時は flush されるが、ウィンドウ内の kill/"
        "クラッシュでは未 flush 分がメモリバッファと一緒に消える。",
        "遅延許容と損失ウィンドウに見合う値か確認する。アーカイブ"
        "用途の意図的な長周期なら理由を記録して抑制する。",
        VECTOR_REQUEST + "（batch timeout_secs）／"
        + OWN_MEASUREMENT_BATCH,
        VECTOR_APPLIES, c.label)]

def _retry_wait_estimate(attempts: int, initial: float, cap: float) -> float:
    """Upper bound on total backoff wait: delays follow a Fibonacci
    sequence from retry_initial_backoff_secs, each capped at
    retry_max_duration_secs (official request docs). Full jitter is
    the default, so the expected wait is roughly half of this."""
    total, a, b = 0.0, 1, 1
    for _ in range(max(0, attempts)):
        total += min(initial * a, cap)
        a, b = b, a + b
    return total


def _v017_findings(c: Component, debug_sink: bool,
                   inherited: bool) -> list[Finding]:
    """Finite retry window / retry_strategy none (candidate 10).

    retry_attempts defaults to ~9.2e18 (effectively infinite); an
    explicit small value turns a destination outage longer than the
    backoff window into silent batch discard. Measured 0.64.0: a
    500-returning http sink dropped the batch after 1/3/6 attempts
    for retry_attempts 0/2/5, attempts=2 exhausting in ~0.3s under
    full jitter. retry_strategy {type: none} (sink level, v0.56+)
    dropped after 1 attempt; the string form failed validate, and
    request.retry_strategy was ignored with a warning."""
    downgrade = "info" if (debug_sink or inherited) else None
    strategy_type = (c.get("retry_strategy.type") or "").strip().lower()
    strategy_raw = c.get("retry_strategy")
    if _is_placeholder(strategy_type) or _is_placeholder(strategy_raw):
        return [Finding(
            "V017", "info", "retry_strategy はプレースホルダ",
            "実効値不明。none だとリトライ対象エラーでも1回でバッチが"
            "破棄される（0.64.0 実測）ため、展開後の値を確認すること。",
            "展開後の値が none でないか確認する。",
            VECTOR_REQUEST + "（retry_strategy）／" + OWN_MEASUREMENT_RETRY_GRACE,
            "Vector 0.56-0.64（retry_strategy は0.56で追加）", c.label)]
    if strategy_type == "none":
        return [Finding(
            "V017", downgrade or "high",
            "retry_strategy = none（リトライなしで破棄）",
            "retry_strategy none では 5xx・接続失敗・timeout でも"
            "リトライされず、バッチが1回で破棄される（0.64.0 実測: "
            "500 応答で1回のみ試行し dropping the request）。"
            "送信先の短い障害・再起動でもその間のログが消える。",
            "意図的な best-effort でなければ retry_strategy を外す"
            "（既定 default）か、破棄を許容する設計として明記し"
            "破棄メトリクスを監視する。",
            VECTOR_REQUEST + "（retry_strategy）／" + OWN_MEASUREMENT_RETRY_GRACE,
            "Vector 0.56-0.64（retry_strategy は0.56で追加）", c.label)]
    if (strategy_raw or "").strip().lower() == "none":
        return [Finding(
            "V017", downgrade or "medium",
            "retry_strategy の文字列記法（読み込み拒否の可能性）",
            "retry_strategy: none の文字列記法は http sink では "
            "vector validate が終了コード78で拒否した（0.64.0 実測）。"
            "正しくは retry_strategy: {type: none} だが、それは"
            "リトライなし破棄そのもの（V017 high 相当）。sink や"
            "バージョンにより扱いが違うため medium とした。",
            "リトライを止めたい意図か確認する。止めるなら "
            "{type: none} 形式で明示し破棄を許容する設計にする、"
            "止めないならこの行を外す。",
            VECTOR_REQUEST + "（retry_strategy）／" + OWN_MEASUREMENT_RETRY_GRACE,
            "Vector 0.56-0.64（retry_strategy は0.56で追加）", c.label)]
    if c.has_suffix("request.retry_strategy") or \
            "request.retry_strategy.type" in c.props:
        return [Finding(
            "V017", "low",
            "request 配下の retry_strategy は無視される",
            "retry_strategy は sink 直下の設定で、request 配下に書くと"
            "無視され警告のみになる（0.64.0 実測: ignored configuration "
            "field）。リトライを止めた／変えたつもりで効いていない。",
            "sink 直下へ移すか、不要なら外す。none にする場合は"
            "リトライなし破棄になる点に注意する。",
            VECTOR_REQUEST + "（retry_strategy）／" + OWN_MEASUREMENT_RETRY_GRACE,
            "Vector 0.56-0.64（retry_strategy は0.56で追加）", c.label)]
    attempts_raw = c.get("request.retry_attempts", "retry_attempts")
    if attempts_raw is None:
        return []
    if _is_placeholder(attempts_raw):
        return [Finding(
            "V017", "info", "retry_attempts はプレースホルダ",
            "実効値不明。小さい値だと送信先障害がリトライ窓を超えた"
            "時点でバッチが破棄されるため、展開後の値を確認すること。",
            "展開後の値と backoff から総リトライ窓を見積もる。",
            VECTOR_REQUEST + "（retry_attempts）／" + OWN_MEASUREMENT_RETRY_GRACE,
            VECTOR_APPLIES, c.label)]
    attempts = _to_float(attempts_raw)
    if attempts is None or attempts > 1000:
        return []
    initial = _to_float(c.get("request.retry_initial_backoff_secs",
                              "retry_initial_backoff_secs")) or 1.0
    cap = _to_float(c.get("request.retry_max_duration_secs",
                          "retry_max_duration_secs")) or 30.0
    wait = _retry_wait_estimate(int(attempts), initial, cap)
    if wait > 60:
        return []
    severity = downgrade or ("high" if wait <= 10 else "medium")
    return [Finding(
        "V017", severity,
        "retry_attempts が有限で小さい（障害が窓を超えると破棄）",
        f"retry_attempts={int(attempts)} の総バックオフ待ちは最大でも"
        f"約{wait:.0f}秒（Fibonacci 列・間隔上限{cap:g}秒、full jitter "
        "既定では期待値はその約半分）。既定は約9.2×10^18回＝実質無限"
        "なので、明示した有限値は「この窓を超える送信先障害では"
        "バッチを捨てる」という宣言になる（0.64.0 実測: attempts=2 は"
        "約0.3秒で使い切り破棄、attempts=5 でも約6秒）。",
        "意図的な上限か確認する。poison payload 対策なら破棄メトリクス"
        "監視とセットにし、そうでなければ外す（実質無限に戻る）か、"
        "想定障害時間より窓が長くなる値にする。",
        VECTOR_REQUEST + "（retry_attempts / backoff 既定値）／"
        + OWN_MEASUREMENT_RETRY_GRACE,
        VECTOR_APPLIES, c.label)]


def _v046_v047_findings(c: Component, debug_sink: bool,
                        inherited: bool) -> list[Finding]:
    """Request zero values that pass validate (measured 0.64.0).

    The validate matrix rejected concurrency=0, batch zeros and
    retry backoff zeros, but rate_limit_num=0 /
    rate_limit_duration_secs=0 pass validate and panic at
    startup inside the tower rate limiter, and timeout_secs=0
    passes validate and times every request out immediately.
    """
    downgrade = "info" if (debug_sink or inherited) else None
    f: list[Finding] = []
    for key in ("request.rate_limit_num",
                "request.rate_limit_duration_secs"):
        raw = c.get(key)
        if raw is None:
            continue
        if _is_placeholder(raw):
            f.append(Finding(
                "V046", "info", key + " はプレースホルダ",
                "実効値不明。0 だと vector validate を通過した"
                "うえで起動時に panic する（0.64.0 実測）ため、"
                "展開後の値を確認すること。",
                "展開後の値が 0 でないか確認する。",
                VECTOR_REQUEST + "（rate_limit）／"
                + OWN_MEASUREMENT_0930,
                VECTOR_APPLIES, c.label))
            continue
        if _to_float(raw) == 0:
            f.append(Finding(
                "V046", downgrade or "medium",
                key + " = 0（validate 通過後に起動時 panic）",
                key + "=0 は vector validate を通過するが、"
                "実起動でレートリミッタの assertion"
                "（num > 0 / per.as_nanos() > 0）に触れて "
                "panic し、プロセスが落ちる（0.64.0 実測、"
                "配送0件）。CI の validate が緑でも本番で"
                "起動しない／再起動ループになる。対照的に "
                "concurrency=0 や batch 系・backoff 系の 0 は "
                "validate が拒否する（実測）ため、ここだけが"
                "素通りする。",
                "0 を外す（既定は rate_limit_num 実質無制限・"
                "duration 1秒）。制限したい場合は正の値を"
                "明示する。",
                VECTOR_REQUEST + "（rate_limit_num / "
                "rate_limit_duration_secs）／"
                + OWN_MEASUREMENT_0930,
                VECTOR_APPLIES, c.label))
    raw = c.get("request.timeout_secs")
    if raw is not None:
        if _is_placeholder(raw):
            f.append(Finding(
                "V047", "info",
                "request.timeout_secs はプレースホルダ",
                "実効値不明。0 だと全リクエストが即時"
                "タイムアウトして配送ゼロになる（0.64.0 "
                "実測）ため、展開後の値を確認すること。",
                "展開後の値が 0 でないか確認する。",
                VECTOR_REQUEST + "（timeout_secs）／"
                + OWN_MEASUREMENT_0930,
                VECTOR_APPLIES, c.label))
        elif _to_float(raw) == 0:
            f.append(Finding(
                "V047", downgrade or "high",
                "request.timeout_secs = 0（全リクエスト即時"
                "タイムアウト）",
                "request.timeout_secs=0 は vector validate を"
                "通過するが、全リクエストが即時にタイム"
                "アウト扱いになる（0.64.0 実測: 即応答する"
                "ローカル宛でも配送0件、Request timed out "
                "警告を繰り返しながら既定の実質無限リトライ"
                "で滞留し、正常終了も完了しなかった）。"
                "有限の retry_attempts や retry_strategy "
                "none と併用すれば即時破棄に直結する（V017）。"
                "「タイムアウト無効」のつもりで 0 を書く"
                "事故が典型で、正当な用途はない。",
                "0 を外す（既定60秒）か、宛先の応答時間に"
                "見合う正の値を設定する。",
                VECTOR_REQUEST + "（timeout_secs）／"
                + OWN_MEASUREMENT_0930,
                VECTOR_APPLIES, c.label))
    return f


# Sink options documented (or measured) as event-field templates.
# A missing field drops the event, except loki/gcp labels.* where the
# event is delivered without the label (measured 0.64.0 for loki).
# Options not in this list (bucket, container_name, ...) are literal:
# flagging {{ }} there would be a false positive.
_TEMPLATE_DROP_KEYS = frozenset({
    "path", "key_prefix", "bulk.index", "index", "topic", "uri",
    "group_name", "stream_name", "tenant_id", "table", "database",
    "channel", "queue", "subject", "ssekms_key_id", "sourcetype",
    "stream", "routing_key", "exchange", "filename", "prefix",
})
_TEMPLATE_DEGRADE_PREFIXES = ("labels.",)
_TEMPLATE_DROP_PREFIXES = ("structured_metadata.", "headers.",
                           "request.headers.", "tags.", "metadata.")
_HELM_TOP = frozenset({"values", "chart", "release", "files",
                       "capabilities", "template"})
_TEMPLATE_REF = re.compile(
    r"(?<!\\)\{\{\s*\.?\s*"
    r"([A-Za-z_@][\w@]*(?:\.(?:[A-Za-z_@][\w@]*|\"[^\"]+\"))*"
    r"|\"[^\"]+\"(?:\.(?:[A-Za-z_@][\w@]*|\"[^\"]+\"))*)"
    r"\s*\}\}")
_STANDARD_FIELDS = frozenset({"host", "message", "timestamp",
                              "source_type"})
_K8S_META_FIELDS = frozenset({
    "pod_name", "pod_namespace", "container_name", "container_image",
    "pod_uid", "pod_node_name"})


def _template_refs(value: str):
    refs = []
    for m in _TEMPLATE_REF.finditer(value or ""):
        ref = m.group(1).replace('"', "")
        if ref.split(".")[0].lower() in _HELM_TOP:
            continue  # Helm placeholder, not an event field
        if ref not in refs:
            refs.append(ref)
    return refs


def _remap_field_state(source: str, field: str):
    """(state, payload_unknown) for one field in one remap source.
    state: assigned | conditional | deleted | absent.
    `if !exists(.x) { .x = ... }` is the official default pattern and
    counts as assigned. `. = parse_json!(...)` whole-event replace
    makes payload fields unknowable statically."""
    top = field.split(".")[0]
    state = "absent"
    payload_unknown = bool(re.search(r"(?m)^\s*\.\s*=(?!=)", source))
    depth = 0
    guard = False
    for raw in source.splitlines():
        line = raw.strip()
        if re.search(r"if\s+!exists\(\s*\." + re.escape(top) + r"\b",
                     line):
            guard = True
        if re.search(r"\bdel\(\s*\." + re.escape(top) + r"\b", line):
            state = "deleted"
        m = re.match(r"\.([A-Za-z_@][\w@]*)"
                     r"((?:\.[A-Za-z_@][\w@]*)*)\s*(\?\?=|=(?!=))", line)
        if m and m.group(1) == top:
            if depth == 0 or guard:
                state = "assigned"
            elif state != "assigned":
                state = "conditional"
        depth += line.count("{") - line.count("}")
        if depth <= 0:
            depth, guard = 0, False
    return state, payload_unknown


def _v018_findings(c: Component, comps, debug_sink: bool,
                   inherited: bool) -> list[Finding]:
    """V018: sink template references a field nothing guarantees.

    Official docs: a missing template field logs an error and drops
    the event; there is no fallback syntax. Measured 0.64.0: file
    path and http uri/headers drop, loki labels only warn and deliver
    without the label, null renders as "<null>". Severity is staged
    by what the upstream graph proves: unconditional remap assignment
    (or a standard field from file/kubernetes_logs) is clean,
    conditional assignment / payload-parsed fields are lower, and a
    field nothing assigns from a known source is high."""
    refs = {}  # field -> (drop_bool, [prop keys], uri_authority_bool)
    has_fallback_index = bool(c.get("bulk.fallback_index"))
    for key, value in c.props.items():
        if has_fallback_index and key == "bulk.index":
            continue  # fallback_index receives unresolvable events
        if "{{" not in str(value):
            continue
        degrade = key.startswith(_TEMPLATE_DEGRADE_PREFIXES)
        drop = (key in _TEMPLATE_DROP_KEYS
                or key.rsplit(".", 1)[-1] in _TEMPLATE_DROP_KEYS
                or key.startswith(_TEMPLATE_DROP_PREFIXES))
        if not (degrade or drop):
            continue
        for ref in _template_refs(str(value)):
            authority = bool(
                key.rsplit(".", 1)[-1] == "uri"
                and re.search(r"://[^/]*\{\{", str(value)))
            prev = refs.get(ref)
            if prev is None:
                refs[ref] = (drop, [key], authority)
            else:
                refs[ref] = (prev[0] or drop, prev[1] + [key],
                             prev[2] or authority)
    if not refs:
        return []
    # Upstream graph: walk inputs back through transforms to sources.
    by_id = {}
    for comp in comps:
        by_id.setdefault(_vector_component_id(comp), comp)
    upstream, seen, stack = [], set(), list(_vector_inputs(c) or [])
    unknown_upstream = not stack or any(
        _is_placeholder(i) for i in stack)
    while stack:
        inp = stack.pop()
        base = inp.split(".")[0]
        comp = by_id.get(base)
        if comp is None or base in seen:
            if comp is None and "*" not in inp \
                    and not _is_placeholder(inp):
                unknown_upstream = True
            continue
        seen.add(base)
        upstream.append(comp)
        if comp.kind == "transform":
            stack.extend(_vector_inputs(comp) or [])
    sources = [u for u in upstream if u.kind == "source"]
    remaps = [u for u in upstream if u.kind == "transform"
              and (u.get("type") or "").lower() == "remap"]
    source_types = {(u.get("type") or "").lower() for u in sources}
    payload_source = any(
        (u.get("decoding.codec") or "").lower() in ("json", "avro",
                                                    "protobuf")
        for u in sources)
    f: list[Finding] = []
    for field, (drop, keys, authority) in sorted(refs.items()):
        top = field.split(".")[0]
        states = [_remap_field_state(u.get("source") or "", field)
                  for u in remaps]
        payload_unknown = payload_source or any(p for _, p in states)
        state = ("assigned" if any(s == "assigned" for s, _ in states)
                 else "conditional"
                 if any(s == "conditional" for s, _ in states)
                 else "deleted"
                 if any(s == "deleted" for s, _ in states) else "absent")
        standard = (
            (top in _STANDARD_FIELDS
             and source_types & {"file", "kubernetes_logs"})
            or (top == "file"
                and source_types & {"file", "kubernetes_logs"}))
        k8s_meta = (top == "kubernetes"
                    and field.split(".")[1:2]
                    and field.split(".")[1] in _K8S_META_FIELDS
                    and "kubernetes_logs" in source_types)
        if state == "assigned" and not authority:
            continue
        if standard and state != "deleted" and not payload_unknown:
            continue
        if authority:
            severity = "low"
            reason = ("URI authority 内のテンプレート参照は v0.58 以降 "
                      "validate が拒否するが、v0.57 以前では全イベントが"
                      "黙って破棄されていた。対象バージョンを確認すること。")
        elif state == "conditional":
            severity = "medium" if drop else "low"
            reason = ("上流 remap の代入が条件付き（if の中だけ等）で、"
                      "条件を満たさないイベントにはこのフィールドが無い。")
        elif state == "deleted":
            severity = "high" if drop else "medium"
            reason = "上流 remap で del() されており、参照時点でフィールドが無い。"
        elif top == "kubernetes" and "kubernetes_logs" in source_types \
                and not k8s_meta:
            severity = "medium" if drop else "low"
            reason = ("kubernetes 配下でも pod_labels 等はラベルが無い "
                      "pod では欠落する条件付きフィールドで、全 pod に"
                      "付く保証は設定内に見えない。")
        elif k8s_meta:
            severity = "low"
            reason = ("kubernetes メタデータは通常付くが、v0.57 以前は "
                      "pod が見つからない場合にメタデータ無しで送られる"
                      "ことがあった。pod_labels 配下はラベルが無い pod "
                      "では欠落する。")
        elif payload_unknown:
            severity = "low" if drop else "info"
            reason = ("フィールドは入力ペイロード由来とみられ静的には"
                      "保証できない。typo や入力フォーマット変化で"
                      "欠落した分だけが消える。")
        elif unknown_upstream or not sources \
                or source_types <= {"vector"}:
            severity = "medium" if drop else "low"
            reason = ("上流（別ファイル／上流 agent 等）が監査対象内で"
                      "確認できず、このフィールドが常時付く保証が見えない。")
        else:
            severity = "high" if drop else "medium"
            reason = ("監査対象内の上流 source / remap のどこでもこの"
                      "フィールドを代入しておらず、標準フィールドでも"
                      "ないため、全イベントで欠落する可能性が高い。")
        if debug_sink or inherited:
            severity = "info"
        outcome = ("フィールドが無いイベントはエラーとなり破棄される"
                   "（0.64.0 実測: file path / http uri・headers で "
                   "component_events_dropped、終了コード0）。"
                   if drop else
                   "フィールドが無い場合、ラベルだけが省略されて配送"
                   "される（0.64.0 実測: loki labels は WARN のみ）。"
                   "宛先側では別ストリーム／検索漏れとして実質見えなくなる。")
        f.append(Finding(
            "V018", severity,
            f"sink テンプレート参照フィールド '{field}' の保証がない",
            f"{', '.join(sorted(set(keys)))} が {{{{ {field} }}}} を参照"
            f"している。{reason}{outcome}"
            "テンプレートにフォールバック記法は無い"
            "（{{ field | default: ... }} は validate 終了コード78、"
            "0.64.0 実測）。null 代入は \"<null>\" と描画され欠落には"
            "ならない。",
            "上流 remap で既定値を保証する"
            f"（if !exists(.{top}) {{ .{top} = \"unknown\" }} が公式推奨"
            "パターン）か、テンプレート参照を外す。意図的に任意"
            "フィールドで振り分ける設計なら、欠落分が消える／ラベル"
            "無しになることを明記し template_failed メトリクスを監視する。",
            VECTOR_TEMPLATES + "（Missing fields / Fallback values）／"
            + OWN_MEASUREMENT_TEMPLATE,
            VECTOR_APPLIES, c.label))
    return f


VECTOR_SAMPLE = "https://vector.dev/docs/reference/configuration/transforms/sample/"
VECTOR_THROTTLE = "https://vector.dev/highlights/2021-11-12-event-throttle-transform/"
VECTOR_DEDUPE = "https://vector.dev/docs/reference/configuration/transforms/dedupe/"
VECTOR_TAG_CARDINALITY = ("https://vector.dev/docs/reference/configuration/"
                          "transforms/tag_cardinality_limit/")
OWN_MEASUREMENT_1130 = ("自社実測（2026-12-26、Vector 0.64.0 / "
                        "Fluent Bit 5.2.2 実バイナリ再現）")
VECTOR_LUA = ("https://vector.dev/docs/reference/configuration/"
              "transforms/lua/")
VECTOR_WILDCARD_RELAXED = "https://vector.dev/releases/0.47.0/"
FLUENT_OTEL_OUTPUT = ("https://docs.fluentbit.io/manual/data-pipeline/"
                      "outputs/opentelemetry.md")
# Measured 2026-12-23 (21:30 session). Vector 0.64.0:
# wildcard_matching: relaxed + sink inputs ["parse-*"] matching no
# component passes validate and delivers 0/5 (only a "has no
# consumers" warning for the upstream transform); without relaxed
# validate exits 78; a matching wildcard delivers 3/3.
# tag_cardinality_limit value_limit=3 + limit_exceeded_action=
# drop_event delivered 3/10 distinct host values; drop_tag and the
# unset default delivered 10/10. lua v2 hooks.process emitting only
# inside `if level == "error"` delivered 5/10; no emit at all
# delivered 0/3 and validate passes. Fluent Bit 5.2.2:
# opentelemetry output with logs_body_key $log and no
# logs_body_key_attributes sent the body 5/5 but none of
# level/service/request_id; with attributes true all were present.
OWN_MEASUREMENT_2130 = ("自社実測（2026-12-23、Vector 0.64.0 / "
                        "Fluent Bit 5.2.2 実バイナリ再現）")
VECTOR_AGGREGATE = ("https://vector.dev/docs/reference/configuration/"
                    "transforms/aggregate/")
FLUENT_SAMPLING = "https://fluentbit.io/blog/2025/04/01/fluent-bit-v4.0/"
FLUENT_CLOUDWATCH = ("https://artifacthub.io/packages/helm/aws/"
                     "aws-for-fluent-bit/0.1.24")
FLUENT_FTS = "https://fluentbit.io/fts/"
# Measured 2026-12-23 (22:30 session). Vector 0.64.0 aggregate with
# event_time: {} (generate-schema defaults allowed_lateness_ms=0,
# late_events.strategy=drop, missing_timestamp=drop,
# max_future_ms=10000): a counter 2s late and one 60s in the future
# were dropped while a current counter was delivered; validate
# passed. late_events forward delivered the late counter and gauge;
# forward with metric_types=[distribution] still dropped both;
# allowed_lateness_ms=5000 delivered the late events;
# max_future_ms=0 delivered the future event. Fluent Bit 5.2.2
# sampling probabilistic over 1000 hashed trace IDs:
# sampling_percentage 0.1/0.5 delivered 0, 1.0/1.5 delivered 7
# (the 1% bucket), 2.5 delivered 19, omitted delivered 102 (the
# 10% default), 10 delivered 102 and 40 delivered 389; --dry-run
# passes for fractional, omitted, negative and >100 values.
# cloudwatch_logs with a dynamic log_group_template and no
# auto_create_group passes --dry-run (no AWS mock delivery was
# measured). fts with an erroring policy delivered 0/3 when
# error_mode was omitted or drop, and 3/3 with keep.
OWN_MEASUREMENT_2230 = ("自社実測（2026-12-23、Vector 0.64.0 / "
                        "Fluent Bit 5.2.2 実バイナリ再現）")
VECTOR_INCREMENTAL = ("https://vector.dev/docs/reference/configuration/"
                      "transforms/incremental_to_absolute/")
VECTOR_WINDOW = ("https://vector.dev/docs/reference/configuration/"
                 "transforms/window/")
FLUENT_FILTERS = "https://docs.fluentbit.io/manual/pipeline/filters/"
# Measured 2026-12-23 (23:30 session). Vector 0.64.0 generate-schema:
# incremental_to_absolute cache.time_to_live defaults to 300s ("evicted
# after 5 minutes of not being updated; the next incremental value will
# be reset"), max_events/max_bytes default null. With cache.max_events=2
# series a,b,c,a delivered a=1,1,1,1 (evicted a restarted) vs a=2 last
# without the cap; validate passes. TTL eviction itself was not
# reproduced in a 4s window with time_to_live=1 (sweep timing), so the
# TTL part rests on the schema description. window: flush_when is
# required, num_events_before defaults to 100, no timeout flush field;
# 5 INFO events with flush on ERROR delivered 0/5 at EOF (exit 0), and
# with a following ERROR only seq 2,3,4,99 were delivered (num_events_
# before=3 evicted seq 0,1). Fluent Bit 5.2.2: expect action exit
# passes --dry-run and shuts the service down (exit 255) on the first
# non-matching record; record_modifier allowlist_key=message before
# grep Regex level delivered 0/3 vs 3/3 when level was allowlisted;
# a Lua filter runtime error drops the record ("error code 2, dropping
# record", 0 delivered) -- this corrects the earlier F058 wording that
# claimed the legacy Lua filter passes records through on failure;
# nest lift without Add_prefix overwrote top-level namespace_name=top
# with the nested value.
OWN_MEASUREMENT_2330 = ("自社実測（2026-12-23、Vector 0.64.0 / "
                        "Fluent Bit 5.2.2 実バイナリ再現）")
# Measured 2026-12-24 (00:30 session), Fluent Bit 5.2.2 dummy input:
# modify Remove / Rename (old name) / Remove_wildcard k_ (prefix
# match, no glob) before grep Regex k_env delivered 0/1, while
# Remove_wildcard k_* and kubernetes. removed nothing (the pattern
# is a literal key prefix, so a trailing * or . only matches keys
# literally starting that way) and re-adding the field with Set
# restored delivery. kubernetes filter against a local mock API
# returning a ~40KB pod object: Buffer_Size 32k attached no
# kubernetes metadata ("cannot increase buffer: current=32000
# requested=64768 max=32000"), Buffer_Size 0 attached it; a later
# grep on $kubernetes['labels']['app'] then drops every record
# whose metadata is missing.
OWN_MEASUREMENT_0030 = ("自社実測（2026-12-24、Fluent Bit 5.2.2 "
                        "実バイナリ再現）")
# Measured 2026-12-24 (01:30 session) on Fluent Bit 5.2.2: tail +
# custom regex multiline parser, one 21-line message (~1.2KB).
# service multiline_buffer_limit=200 split it into 19 records
# (first record carries multiline_truncated=true in metadata only,
# one warn line; the continuation lines arrive as orphan records
# with no header), while 0 (disabled) and unset (default 2MB per
# official service-section docs) delivered 1 record. Putting
# multiline_buffer_limit in [INPUT] is an unknown-property startup
# error, so only the service value is audited. Kafka input: the
# 5.2.2 binary help lists group_id/client_id/enable_auto_commit
# (default false); fluent-bit source falls back to group_id
# "fluent-bit" when unset, and librdkafka auto.offset.reset
# defaults to largest/latest (official librdkafka/Confluent docs),
# so a new or expired-offset group silently skips the backlog.
# No broker was available, so F066 is docs/source-based, not a
# delivery measurement.
OWN_MEASUREMENT_0130 = ("自社実測（2026-12-24、Fluent Bit 5.2.2 "
                        "実バイナリ再現）")
# Measured 2026-12-24 (02:30 session) on Fluent Bit 5.2.2, tail +
# multiline filter, header+continuation appended, then a second
# continuation + next header ~2s later (separate chunk): with
# Buffer unset and with Buffer on (flush_ms=10000) the late
# continuation joined the first group (2 records delivered) and an
# emitter input existed in both cases, so the undocumented Buffer
# default is ON; with Buffer off the late continuation arrived as
# an orphan record (3 records). Vector: windows_event_log
# include_xml defaults to false in the 0.64.0 generate-schema;
# upstream issue #27666 reports entity references (& < >) in
# event_data/string_inserts silently dropped without include_xml
# (observed 0.62, xml_parser.rs unchanged in 0.64 per reporter).
# Not measured locally (no Windows host): V043 is issue/schema-based
# and version-bounded.
OWN_MEASUREMENT_0230 = ("自社実測（2026-12-24、Fluent Bit 5.2.2 "
                        "実バイナリ再現）")

# Measured 2026-12-23 (20:30 session) on Vector 0.64.0: dedupe
# fields.match = [] passes validate and delivers 1 of 5 distinct
# events with no warning (empty key == empty key); fields.ignore
# containing message/id collapses distinct events the same way;
# sample ratio_field/rate_field missing or invalid (0, negative,
# >1 such as a percent-style 10, non-numeric, null) silently falls
# back to the static ratio/rate with no warning.
OWN_MEASUREMENT_DEDUPE_SAMPLE = (
    "自社実測（2026-12-23、Vector 0.64.0 実バイナリ再現）")
# Reproduced 2026-12-22 (20:30 session): Vector 0.64.0 dedupe with
# fields.match = ["tenant"] and no tenant on any event passed only
# the first of three distinct events (missing == missing counts as
# duplicate). Fluent Bit 5.2.2 grep: Regex on a missing field drops
# the record, Exclude on a missing field passes it. Sample ratio 0
# and throttle threshold 0 are rejected by validate (exit 78), so
# they are not rules.
OWN_MEASUREMENT_DISCARD = "自社実測（2026-12-22、Vector 0.64.0 / Fluent Bit 5.2.2 実バイナリ再現）"
_LOW_CARDINALITY = frozenset({
    "level", "severity", "log_level", "priority", "status", "host",
    "hostname", "service", "service_name", "env", "environment",
    "namespace", "namespace_name", "cluster", "region"})
_IDENTIFYING_FIELDS = frozenset({
    "message", "msg", "id", "event_id", "request_id", "trace_id",
    "span_id", "uuid", "guid", "seq", "sequence"})
_TIMESTAMP_FIELDS = frozenset({
    "timestamp", "@timestamp", "ts", "time", "datetime", "date"})


def _parse_field_list(raw):
    """'["id", "message"]' / flattened "id,message" / "[]" -> list.

    Returns None for placeholder values (effective list unknown).
    """
    if raw is None or _is_placeholder(raw):
        return None
    v = raw.strip()
    if v.startswith("[") and v.endswith("]"):
        v = v[1:-1].strip()
    if not v:
        return []
    return [x.strip().strip("\"'") for x in v.split(",") if x.strip()]


def _v019_findings(c: Component) -> list[Finding]:
    """V019: discard-type transforms at extreme / structural settings.

    Intentional discard itself is not a finding (sample/throttle/
    filter are designed to drop, with no dropped-side output). Only
    settings where the discard is plausibly unintended are flagged:
    extreme keep rates, and dedupe keyed on fields that collapse
    distinct events when missing or low-cardinality (measured)."""
    ttype = (c.get("type") or "").lower()
    f: list[Finding] = []
    has_exclude = any(k == "exclude" or k.startswith("exclude.")
                      for k in c.props)
    if ttype == "sample":
        ratio = _to_float(c.get("ratio"))
        rate = _to_float(c.get("rate"))
        keep = ratio if ratio is not None else (
            1.0 / rate if rate else None)
        field = c.get("ratio_field") or c.get("rate_field")
        if field:
            # V036: ratio_field/rate_field missing or invalid silently
            # falls back to the static ratio/rate (measured 0.64.0:
            # sr missing/0/-1/10/"abc"/null with static ratio=0.01
            # delivered 1/100, no warning; rate_field rejects floats
            # the same way). The static value is only a fallback, so
            # V019 must not report it as the effective keep rate.
            if keep is not None and 0 < keep <= 0.01:
                sev = "medium"
            elif keep is not None and 0 < keep <= 0.10:
                sev = "low"
            else:
                sev = "info"
            if has_exclude:
                sev = {"medium": "low", "low": "info"}.get(sev, sev)
            fname = "ratio_field" if c.get("ratio_field") else "rate_field"
            f.append(Finding(
                "V036", sev,
                "sample の " + fname + " 無効時に静的値へ無言フォールバック",
                fname + " の値が欠落・無効（ratio_field は (0,1] の数値"
                "のみ有効で、0・負・百分率形式の10・1/N形式の100・非数値・"
                "null は全て無効。rate_field は正の整数のみで浮動小数も"
                "無効）だと、警告なしで静的 ratio/rate にフォールバック"
                "する（0.64.0 実測: 静的 ratio=0.01 でフィールド欠落・"
                "sr=10 とも 100件中1件のみ配送）。上流のフィールド名変更や"
                "形式変更で保持率が静的値に落ちても気づけない。"
                + (f"静的保持率は約{keep:.2%}のため、フォールバック時は"
                   "ほぼ全量が消える。" if sev == "medium" else ""),
                "上流で " + fname + " が全イベントに正しい形式で付く保証"
                "（remap の既定値代入等）を確認し、静的値はフォールバック"
                "として安全側に置く。破棄メトリクス"
                "（component_discarded_events_total）を監視する。",
                VECTOR_SAMPLE + "（ratio_field / rate_field）／"
                + OWN_MEASUREMENT_DEDUPE_SAMPLE,
                VECTOR_APPLIES, c.label))
        elif not has_exclude and keep is not None and 0 < keep <= 0.01:
            f.append(Finding(
                "V019", "medium" if keep <= 0.001 else "low",
                "sample の保持率が極端に小さい",
                f"保持率は約{keep:.2%}で、残りは破棄される。sample には"
                "落ちた側の出力がなく回収できない。ratio は保持率"
                "（rate は「N件に1件保持」）で、破棄率と取り違えると"
                "意図と逆の全量近くが消える。exclude 条件も無いため、"
                "エラー等の重要イベントも同じ率で落ちる。",
                "意図した保持率か確認する。重要イベントは exclude で"
                "常時通過させ、破棄メトリクス"
                "（component_discarded_events_total、intentional=true）"
                "を監視する。",
                VECTOR_SAMPLE + "（ratio / rate / exclude）",
                VECTOR_APPLIES, c.label))
    elif ttype == "throttle":
        threshold = _to_float(c.get("threshold"))
        window = _to_float(c.get("window_secs"))
        rate = threshold / window if threshold and window else None
        key_field = c.get("key_field")
        if key_field is None:
            if not has_exclude and rate is not None and rate <= 1 / 60:
                f.append(Finding(
                    "V019", "low", "throttle の許容レートが極端に小さい",
                    f"許容は {threshold:g} 件 / {window:g} 秒（全体で1"
                    "バケット、key_field なし）で、超過分は破棄され落ちた"
                    "側の出力はない。障害時に流量が増えるほど、要るログの"
                    "大半がここで消える形になる。",
                    "意図した上限か確認する。キー別に分けるなら "
                    "key_field はテンプレート形式（{{ level }} 等）で、"
                    "重要イベントを通すなら exclude を付け、破棄"
                    "メトリクスを監視する。",
                    VECTOR_THROTTLE + "（threshold / window_secs）",
                    VECTOR_APPLIES, c.label))
        elif "${" in key_field or "{{ ." in key_field or "{{-" in key_field:
            # Helm/env placeholder, not a Vector template.
            f.append(Finding(
                "V044", "info", "throttle の key_field はプレースホルダ",
                "実効値不明。key_field はテンプレート文字列で、"
                "{{ level }} のように書かないと全イベント共通の"
                "リテラル文字列として1バケットになる（0.64.0 実測）。"
                "展開後の値を確認すること。",
                "展開後が {{ フィールド }} 形式か確認する。",
                VECTOR_THROTTLE + "（key_field）／"
                + OWN_MEASUREMENT_0730,
                VECTOR_APPLIES, c.label))
        elif "{{" not in key_field:
            # V044: bare key_field is a constant literal, not a field
            # reference (measured: key_field: level delivered 2/10 at
            # threshold 2/60s, same as no key; {{ level }} 4/10).
            bare = key_field.strip().strip("\"'")
            identifier_like = bool(re.fullmatch(
                r"[A-Za-z_][\w.-]*", bare))
            if identifier_like:
                sev = "low" if has_exclude else "medium"
            else:
                sev = "info" if has_exclude else "low"
            f.append(Finding(
                "V044", sev,
                "throttle の key_field が裸の文字列で全イベント1バケット",
                f"key_field = {bare!r} はフィールド参照ではなく"
                "テンプレート文字列として評価されるため、全イベントで"
                "同じリテラル値になり、キー別に分けたつもりでも全体で"
                "1バケットの制限になる（0.64.0 実測: threshold 2/60秒・"
                "level 2値の10件で key_field: level は2件のみ配送、"
                "{{ level }} は4件、{{ message }} は10件。validate は"
                "通過し警告なし）。超過分は破棄され落ちた側の出力は"
                "ない。"
                + ("exclude があるため重要イベントは救済されうるが、"
                   "通常イベント同士の枠の奪い合いは残る。"
                   if has_exclude else
                   "exclude も無いため error 等の重要イベントも同じ"
                   "枠を奪い合う。"),
                "キー別に分けるなら key_field: '{{ " + bare + " }}' の"
                "テンプレート形式にする。全体制限が意図的なら "
                "key_field を外して意図を明示し、破棄メトリクス"
                "（component_discarded_events_total）を監視する。",
                VECTOR_THROTTLE + "（key_field はテンプレート）／"
                + OWN_MEASUREMENT_0730,
                VECTOR_APPLIES, c.label))
        elif not has_exclude:
            fields = [x.lower().rsplit(".", 1)[-1] for x in
                      re.findall(r"\{\{\s*\.?([\w.]+)", key_field)]
            coarse = {"level", "severity", "log_level", "priority",
                      "status"}
            if fields and all(x in coarse for x in fields):
                if rate is not None and rate <= 1 / 60:
                    sev = "medium"
                elif rate is None or rate <= 1:
                    sev = "low"
                else:
                    sev = None
                if sev:
                    f.append(Finding(
                        "V044", sev,
                        "throttle のキーが level 等だけで全サービスが枠を奪い合う",
                        f"key_field = {key_field!r} は分類項目だけを"
                        "キーにするため、サービス・ホスト・本文が異なる"
                        "イベントも同一バケットを共有する（0.64.0 実測: "
                        "{{ level }}・threshold 2/60秒で level 2値の"
                        "10件中4件のみ配送）。障害時のエラーフラッドでは"
                        "先着順に枠が埋まり、後続の重要エラーが破棄"
                        "される。exclude も無い。",
                        "キーに service / host 等を組み合わせるか、"
                        "error 等を exclude で常時通過させ、破棄"
                        "メトリクスを監視する。意図的な全体クォータなら"
                        "理由を記録して抑制する。",
                        VECTOR_THROTTLE + "（key_field / exclude）／"
                        + OWN_MEASUREMENT_0730,
                        VECTOR_APPLIES, c.label))
            elif fields and all(x in _LOW_CARDINALITY for x in fields) \
                    and rate is not None and rate <= 1 / 60:
                f.append(Finding(
                    "V044", "low",
                    "throttle のキー別許容レートが極端に小さい",
                    f"key_field = {key_field!r}、許容は "
                    f"{threshold:g} 件 / {window:g} 秒（キーごと）。"
                    "host / service 別クォータ自体は正常な設計だが、"
                    "1分に1件以下では通常流量でも大半が破棄され、"
                    "落ちた側の出力はない。exclude も無い。",
                    "意図した上限か確認する。重要イベントは exclude "
                    "で通し、破棄メトリクスを監視する。",
                    VECTOR_THROTTLE + "（key_field / threshold）／"
                    + OWN_MEASUREMENT_0730,
                    VECTOR_APPLIES, c.label))
    elif ttype == "dedupe":
        match = _parse_field_list(c.get("fields.match"))
        ignore = _parse_field_list(c.get("fields.ignore"))
        cache_n = _to_float(c.get("cache.num_events"))
        cache_note = ""
        if cache_n and cache_n >= 1_000_000:
            cache_note = (f"cache.num_events={cache_n:g}（既定5000）と"
                          "巨大なため、抑制が長期間続くうえメモリも"
                          "圧迫する（1億件設定で最大RSS約212MBを実測）。")
        if "fields.match" in c.props and match == []:
            # V035: explicit empty match list. Measured 0.64.0:
            # validate passes, 1 of 5 distinct events delivered,
            # no warning (empty key equals empty key).
            f.append(Finding(
                "V035", "high",
                "dedupe の fields.match が空リストで全イベントが重複扱い",
                "fields.match = [] では重複判定キーが空になり、全イベント"
                "が「空キー同士＝一致」で重複扱いされる。0.64.0 実測では"
                "validate を通過し、異なる5件中1件のみ配送・警告なし"
                "だった。キャッシュ（既定5000件）に残る間、後続はほぼ"
                "全て消える。",
                "識別子として十分なフィールドを fields.match に指定する。"
                "「最初の1件だけ通す」意図なら理由を記録して抑制する。",
                VECTOR_DEDUPE + "（fields.match）／"
                + OWN_MEASUREMENT_DEDUPE_SAMPLE,
                VECTOR_APPLIES, c.label))
        elif ignore:
            # V035: ignore-mode coarse key. Measured 0.64.0:
            # ignore=[timestamp,message,id] delivered 1/5 distinct
            # events; ignore=[timestamp] alone permanently suppresses
            # repeated identical messages (heartbeat) while cached.
            lowered = [x.lower().lstrip(".") for x in ignore]
            identifying = [x for x in lowered
                           if x in _IDENTIFYING_FIELDS]
            ts_only = all(x in _TIMESTAMP_FIELDS for x in lowered)
            if identifying or ts_only:
                sev = "medium" if identifying else "low"
                if cache_note and sev == "low":
                    sev = "medium"
                f.append(Finding(
                    "V035", sev,
                    "dedupe の fields.ignore でキーが粗くなり別イベントが潰れる",
                    f"fields.ignore = {ignore} は指定以外全フィールドで"
                    "比較する方式のため、識別フィールドを無視すると残りの"
                    "低カーディナリティ項目だけで一致判定になる。0.64.0 "
                    "実測では ignore=[timestamp,message,id] で異なる5件中"
                    "1件のみ配送・警告なし、ignore=[timestamp] のみでも"
                    "同一 message の繰り返し（heartbeat 等）がキャッシュに"
                    "残る限り二度と通らなかった。" + cache_note,
                    "上流 remap で一意キーを付与して fields.match 方式に"
                    "寄せるか、ignore から識別フィールドを外す。意図的な"
                    "集約なら理由を記録して抑制し、破棄メトリクスを監視する。",
                    VECTOR_DEDUPE + "（fields.ignore / cache.num_events）／"
                    + OWN_MEASUREMENT_DEDUPE_SAMPLE,
                    VECTOR_APPLIES, c.label))
        if match:
            normalized = [x.lower().lstrip(".").rsplit(".", 1)[-1]
                          for x in match]
            all_low_card = all(x in _LOW_CARDINALITY
                               for x in normalized)
            f.append(Finding(
                "V019", "medium" if all_low_card else "low",
                ("dedupe のキーが低カーディナリティ項目だけで"
                 "別イベントが潰れる" if all_low_card else
                 "dedupe のキーが欠落・低カーディナリティで潰れうる"),
                f"fields.match = {match} で重複判定する。キー"
                "フィールドが全イベントで欠落すると「欠落同士＝一致」"
                "となり、2件目以降が全て重複として破棄される"
                "（0.64.0 実測: tenant 欠落の異なる3件中1件のみ通過）。"
                + ("キー全体が level/service/host 等の分類項目だけ"
                   "だと、message・id・timestamp が異なる別イベントも"
                   "同一視される（0.64.0 実測: level+service+host で"
                   "異なる5件中3件、level のみで2件のみ配送。"
                   "level+message では5件全て配送）。意図的な"
                   "アラート抑制でない限り、本文や識別子を含めること。"
                   + cache_note if all_low_card else ""),
                "キーフィールドが全イベントに付く保証（上流 remap の"
                "既定値代入等）を確認し、識別子として十分な項目を"
                "組み合わせる。意図的な抑制なら理由を記録して抑制し、"
                "破棄メトリクスを監視する。",
                VECTOR_DEDUPE + "（fields.match）／"
                + OWN_MEASUREMENT_DISCARD + "（dedupe 欠落キー）／"
                + OWN_MEASUREMENT_0430 + "（低カーディナリティキー）",
                VECTOR_APPLIES, c.label))
    elif ttype == "tag_cardinality_limit":
        action = (c.get("limit_exceeded_action") or "").strip().lower()
        limit_raw = c.get("value_limit")
        limit = _to_float(limit_raw)
        if _is_placeholder(action) or _is_placeholder(limit_raw):
            f.append(Finding(
                "V038", "info",
                "tag_cardinality_limit はプレースホルダ",
                "実効値不明。limit_exceeded_action = drop_event だと、"
                "value_limit 到達後に現れた新しいタグ値のメトリクスが"
                "イベントごと破棄される（0.64.0 実測: value_limit=3 で"
                "異なる host 10件中3件のみ配送。drop_tag と未設定の"
                "既定では10件配送）。展開後の値を確認すること。",
                "展開後の action が drop_tag か、drop_event なら "
                "value_limit が実タグ値数に見合うか確認する。",
                VECTOR_TAG_CARDINALITY
                + "（limit_exceeded_action / value_limit）／"
                + OWN_MEASUREMENT_2130,
                VECTOR_APPLIES, c.label))
        elif action == "drop_event":
            if limit is not None and limit <= 10:
                sev = "high"
            elif limit is None or limit <= 100:
                sev = "medium"
            else:
                sev = "low"
            scope = (c.get("tracking_scope") or "").strip().lower()
            scope_note = ("" if scope == "per_metric" else
                          "tracking_scope 未指定／global では無関係な"
                          "メトリクス同士も同じタグキー枠を奪い合う。")
            f.append(Finding(
                "V038", sev,
                "tag_cardinality_limit が上限超過でイベントごと破棄",
                "limit_exceeded_action = drop_event"
                + (f"、value_limit={limit:g}" if limit is not None
                   else "（value_limit 未指定）")
                + "。上限に先に到達したタグ値が枠を占め、後から現れた"
                "新規ホスト／新規テナント／新バージョンのメトリクスは"
                "破棄され続ける（0.64.0 実測: value_limit=3 で異なる "
                "host 10件中3件のみ配送・validate 通過。drop_tag と"
                "未設定の既定では10件配送）。" + scope_note
                + "破棄は内部メトリクスにしか現れにくい。",
                "イベントを残すなら drop_tag にする。drop_event が"
                "意図的なら value_limit を実タグ値数の上限より大きく"
                "し、tracking_scope = per_metric の要否と破棄"
                "メトリクス（tag_value_limit_exceeded_total）を監視する。",
                VECTOR_TAG_CARDINALITY
                + "（limit_exceeded_action / value_limit / "
                "tracking_scope）／" + OWN_MEASUREMENT_2130,
                VECTOR_APPLIES, c.label))
        # 2026-12-26 11:30 session, measured on Vector 0.64.0
        # (log_to_metric -> tag_cardinality_limit -> console,
        # 5 events with distinct host/tenant/region):
        # value_limit=0 + drop_tag (or unset default) passes
        # validate and strips every tag (5/5 delivered
        # tagless); per_tag_limits.<tag>.value_limit=2 with
        # top-level drop_event delivered 2/5 and =0 delivered
        # 0/5 (per-tag entries take mode: limit_override +
        # value_limit only, no own limit_exceeded_action --
        # validate rejects it); max_tracked_keys=0 passes
        # validate and disables tracking entirely (value_
        # limit=2 + drop_event still delivered 5/5), while
        # max_tracked_keys=1 tracks only the first-seen key
        # (value_limit=2 + drop_event delivered 2/5, drop_tag
        # stripped only that key, value_limit=100 delivered
        # 5/5: untracked keys fail open).
        if action != "drop_event" and limit == 0:
            f.append(Finding(
                "V038", "high",
                "tag_cardinality_limit value_limit=0 で"
                "全タグが剥がれる",
                "value_limit=0 で limit_exceeded_action が "
                "drop_tag（または未設定の既定）。0.64.0 実測"
                "では validate を通過し、5件全てタグ無しで"
                "配送された。メトリクスは届くためダッシュ"
                "ボードは生きて見えるが、host / tenant 等の"
                "次元は全て消える。",
                "value_limit を実タグ値数に見合う正の値に"
                "する（0 は「無制限」ではない）。タグを"
                "落とす設計なら対象タグを per_tag_limits の "
                "mode: excluded で明示する。",
                VECTOR_TAG_CARDINALITY
                + "（value_limit / limit_exceeded_action）／"
                + OWN_MEASUREMENT_1130,
                VECTOR_APPLIES, c.label))
        for key, raw in sorted(c.props.items()):
            m = re.fullmatch(
                r"per_tag_limits\.(.+)\.value_limit", key)
            if not m or action != "drop_event":
                continue
            tag_limit = _to_float(raw)
            if tag_limit is None or _is_placeholder(raw):
                continue
            if tag_limit <= 10:
                sev = "high"
            elif tag_limit <= 100:
                sev = "medium"
            else:
                sev = "low"
            f.append(Finding(
                "V038", sev,
                "per_tag_limits の小さい value_limit＋"
                "drop_event でイベントごと破棄",
                f"per_tag_limits.{m.group(1)}.value_limit="
                f"{tag_limit:g} で limit_exceeded_action="
                "drop_event。0.64.0 実測では host の上限2で"
                "異なる host 5件中2件のみ配送、上限0では"
                "0件だった（validate 通過）。per-tag 側に"
                "個別の limit_exceeded_action は書けず、"
                "トップレベルの drop_event がそのまま効く。",
                "そのタグの実値数より value_limit を大きく"
                "するか、イベントを残すならトップレベルを "
                "drop_tag にする。破棄メトリクス"
                "（tag_value_limit_exceeded_total）も監視"
                "する。",
                VECTOR_TAG_CARDINALITY
                + "（per_tag_limits / value_limit）／"
                + OWN_MEASUREMENT_1130,
                VECTOR_APPLIES, c.label))
        max_keys_raw = c.get("max_tracked_keys")
        max_keys = _to_float(max_keys_raw)
        if _is_placeholder(max_keys_raw):
            f.append(Finding(
                "V172", "info",
                "tag_cardinality_limit max_tracked_keys は"
                "プレースホルダ",
                "実効値不明。0.64.0 実測では 0 で追跡自体が"
                "無効化され value_limit も効かず全件素通り、"
                "1 では最初に見たキーだけが追跡対象になり"
                "残りのキーは無制限に素通りした。展開後の"
                "値を確認すること。",
                "展開後の値が実タグキー数に見合うか確認"
                "する。0 や1〜2なら保護が効いていない。",
                VECTOR_TAG_CARDINALITY
                + "（max_tracked_keys）／"
                + OWN_MEASUREMENT_1130,
                VECTOR_APPLIES, c.label))
        elif max_keys == 0:
            f.append(Finding(
                "V172", "high",
                "max_tracked_keys=0 でカーディナリティ保護が"
                "無効化される",
                "max_tracked_keys=0 は validate を通過する"
                "が、0.64.0 実測では追跡自体が止まり、"
                "value_limit=2＋drop_event でも異なる"
                "タグ値5件が全て配送された。「0＝無制限の"
                "キー追跡」ではなく「保護なし」であり、"
                "高カーディナリティのタグが下流へ素通り"
                "して系列爆発・課金増を招く。",
                "max_tracked_keys を実タグキー数より大きい"
                "正の値にするか、キー数上限が不要なら設定"
                "自体を外す（未設定が無制限）。",
                VECTOR_TAG_CARDINALITY
                + "（max_tracked_keys）／"
                + OWN_MEASUREMENT_1130,
                VECTOR_APPLIES, c.label))
        elif max_keys is not None and 0 < max_keys <= 2:
            f.append(Finding(
                "V172", "medium",
                "max_tracked_keys が極小で大半のタグキーが"
                "追跡されない",
                f"max_tracked_keys={max_keys:g}。0.64.0 実測"
                "（=1、host/tenant/region の3キー）では"
                "最初に見たキーだけが追跡され、残りの"
                "キーは value_limit を超えても無言で"
                "素通りした（value_limit=100 では5件全て"
                "配送、=2＋drop_tag では追跡キーのタグ"
                "だけ剥がれた）。保護しているつもりの"
                "キーが到着順次第で対象外になる。",
                "max_tracked_keys を実タグキー数（通常"
                "5〜10）より大きくする。メモリ上限が目的"
                "でも、キー数×value_limit の積で見積もる"
                "こと。",
                VECTOR_TAG_CARDINALITY
                + "（max_tracked_keys）／"
                + OWN_MEASUREMENT_1130,
                VECTOR_APPLIES, c.label))
    elif ttype == "lua":
        # V170 / V039 name references: hooks may name a global
        # function defined in `source` instead of inline code.
        # Measured 2026-12-26 on Vector 0.64.0: a defined name
        # delivers normally (the bare name must not be read as
        # emit-less inline code); an undefined name -- typo or
        # `local function` -- passes validate (exit 0) but
        # startup fails (exit 78, Lua nil to function), for
        # hooks.process/init and timer handlers alike.
        lua_source = c.get("source") or ""
        defined = {}
        for m in re.finditer(
                r"(?m)^[ \t]*function[ \t]+"
                r"([A-Za-z_][\w.]*)[ \t]*\(", lua_source):
            defined[m.group(1)] = m.start()
        for m in re.finditer(
                r"(?m)^[ \t]*([A-Za-z_][\w.]*)[ \t]*=[ \t]*"
                r"function[ \t]*\(", lua_source):
            defined.setdefault(m.group(1), m.start())
        proc = c.get("hooks.process")
        hook_values = []
        for hook_key in ("hooks.process", "hooks.init",
                         "hooks.shutdown"):
            hook_values.append((hook_key, c.get(hook_key) or ""))
        for raw in (c.get("timers.handler") or "").split("\x1f"):
            hook_values.append(("timers.handler", raw))
        for hook_key, raw_value in hook_values:
            raw_hook = raw_value.strip().strip("\"'")
            if not raw_hook or _is_placeholder(raw_hook):
                continue
            if not re.fullmatch(r"[A-Za-z_][\w.]*", raw_hook):
                continue
            if raw_hook in defined:
                continue
            f.append(Finding(
                "V170", "medium",
                "lua " + hook_key + " の名前参照先が source に"
                "定義されていない",
                hook_key + " = " + raw_hook + " は source 内の"
                "グローバル関数として定義されていない"
                "（タイプミス、または local function は参照"
                "できない）。Vector 0.64.0 実測では validate "
                "は通る（終了コード0）が実起動は Lua nil "
                "変換エラーで終了コード78となり、"
                "パイプライン全体が起動しない。",
                "source に function " + raw_hook + "(...) を"
                "グローバル定義するか、" + hook_key + " の"
                "名前を定義済み関数に合わせる。local は外す。",
                VECTOR_LUA + "（hooks / timers）／"
                "自社実測（2026-12-26、Vector 0.64.0 "
                "実バイナリ再現）",
                VECTOR_APPLIES, c.label))
        proc_name = (proc or "").strip().strip("\"'")
        if re.fullmatch(r"[A-Za-z_][\w.]*", proc_name or ""):
            if proc_name in defined:
                # Analyse the resolved function body for emit.
                body = lua_source[defined[proc_name]:]
                depth = 0
                cut = len(body)
                for tm in re.finditer(
                        r"\b(function|if|for|while|end)\b",
                        body):
                    if tm.group(1) == "end":
                        depth -= 1
                        if depth == 0:
                            cut = tm.end()
                            break
                    else:
                        depth += 1
                proc = body[:cut]
            else:
                proc = None  # V170 above; not emit-less code
        if proc and not _is_placeholder(proc):
            # Strip -- line comments so a commented-out emit does not
            # count as emitting.
            code = "\n".join(
                ln.split("--", 1)[0] for ln in proc.splitlines())
            emits = [m.start() for m in re.finditer(r"\bemit\s*\(", code)]
            if not emits:
                f.append(Finding(
                    "V039", "high",
                    "lua hooks.process に emit がない（全イベント破棄）",
                    "Lua v2 は emit(event) を呼ばなければイベントは"
                    "出力されない。hooks.process 内に emit が一切ない"
                    "ため、入力は全て破棄される（0.64.0 実測: 3件中"
                    "0件配送、validate は通過）。状態だけ更新する"
                    "つもりのフックでも、通す分は emit が要る。",
                    "通すイベントには emit(event) を追加する。全量破棄が"
                    "意図的なら blackhole sink 等で明示するか、理由を"
                    "記録して抑制する。",
                    VECTOR_LUA + "（hooks.process / emit）／"
                    + OWN_MEASUREMENT_2130,
                    VECTOR_APPLIES, c.label))
            else:
                # Block depth at each emit: function body is depth 1.
                # emit only at depth >= 2 means every emit is inside
                # an if/for/while branch.
                depths = []
                for pos in emits:
                    head = code[:pos]
                    opens = len(re.findall(
                        r"\b(?:function|if|for|while)\b", head))
                    closes = len(re.findall(r"\bend\b", head))
                    depths.append(opens - closes)
                if depths and min(depths) >= 2:
                    f.append(Finding(
                        "V039", "medium",
                        "lua hooks.process の emit が分岐の中だけ",
                        "emit が if/for/while の分岐の中にしかなく、"
                        "分岐の外に無条件の emit がない。条件に合わない"
                        "イベントは出力されず破棄される（0.64.0 実測: "
                        "level=error のときだけ emit するフックで "
                        "info 5件＋error 5件中5件のみ配送、validate は"
                        "通過）。フィルタとして意図的なら問題ないが、"
                        "else 側の emit 漏れだと大半が無言で消える。",
                        "全イベントを通す意図なら分岐の外にも "
                        "emit(event) を置く。意図的なフィルタなら理由を"
                        "記録して抑制し、破棄メトリクスを監視する。",
                        VECTOR_LUA + "（hooks.process / emit）／"
                        + OWN_MEASUREMENT_2130,
                        VECTOR_APPLIES, c.label))
    elif ttype == "aggregate":
        # V040: event_time opt-in carries drop defaults. Measured
        # 0.64.0 (see OWN_MEASUREMENT_2230): event_time: {} drops
        # late and far-future metrics while validate passes.
        present = ("_present.event_time" in c.props or any(
            k == "event_time" or k.startswith("event_time.")
            for k in c.props))
        if present:
            lateness_raw = c.get("event_time.allowed_lateness_ms")
            strategy_raw = c.get("event_time.late_events.strategy")
            metric_types_raw = c.get(
                "event_time.late_events.metric_types")
            missing_raw = c.get("event_time.missing_timestamp")
            future_raw = c.get("event_time.max_future_ms")
            lateness = _to_float(lateness_raw)
            future = _to_float(future_raw)
            strategy = (strategy_raw or "drop").strip().lower()
            metric_types = _parse_field_list(metric_types_raw)
            missing = (missing_raw or "drop").strip().lower()
            placeholder = any(_is_placeholder(x) for x in (
                lateness_raw, strategy_raw, metric_types_raw,
                missing_raw, future_raw))
            if placeholder:
                severity = "info"
            elif strategy == "forward" and metric_types:
                severity = "medium"
            elif strategy == "forward":
                severity = ("low" if missing == "drop"
                            or future_raw is None
                            or (future is not None and 0 < future <= 10000)
                            else None)
            elif lateness_raw is None:
                severity = "medium"
            elif lateness == 0:
                severity = "low" if strategy_raw else "medium"
            elif lateness is not None and lateness < 5000:
                severity = "low"
            elif missing == "drop" or future_raw is None:
                severity = "low"
            else:
                severity = None
            if severity:
                lateness_text = (
                    "未設定（既定0）" if lateness_raw is None
                    else f"{lateness_raw}")
                strategy_text = (
                    "未設定（既定 drop）" if strategy_raw is None
                    else strategy)
                if metric_types:
                    strategy_text += (
                        f"、metric_types={metric_types}")
                missing_text = (
                    "未設定（既定 drop）" if missing_raw is None
                    else missing)
                future_text = (
                    "未設定（既定10000）" if future_raw is None
                    else f"{future_raw}")
                f.append(Finding(
                    "V040", severity,
                    "aggregate event_time の既定値で遅延・未来・"
                    "timestamp欠落メトリクスが破棄される",
                    "event_time が有効で、allowed_lateness_ms="
                    + lateness_text + "、late_events.strategy="
                    + strategy_text + "、missing_timestamp="
                    + missing_text + "、max_future_ms=" + future_text
                    + "。event_time: {} と書くだけで、バケット終了後"
                    "に着いたメトリクス、timestamp の無い対象"
                    "メトリクス、現在より max_future_ms 以上未来の"
                    "メトリクスが破棄される既定が入る（0.64.0 実測: "
                    "2秒遅延と60秒未来は破棄、現在時刻は配送、"
                    "validate は通過。forward＋metric_types 指定では"
                    "リスト外・absolute の遅延分が依然破棄された）。"
                    "破棄は component_discarded_events_total にしか"
                    "現れにくい。",
                    "想定遅延より大きい allowed_lateness_ms を置くか、"
                    "late_events.strategy: forward（metric_types 制限"
                    "なし）にする。timestamp 欠落があり得るなら "
                    "missing_timestamp: use_system_time、時刻ずれが"
                    "大きいホストが混ざるなら max_future_ms を広げる"
                    "（0 は無制限）。厳密な順序付けが意図的なら理由を"
                    "記録して抑制し、破棄メトリクスを監視する。",
                    VECTOR_AGGREGATE + "（event_time）／"
                    + OWN_MEASUREMENT_2230,
                    "Vector 0.59-0.64（late_events は0.62以降、"
                    "0.64.0実測）", c.label))
    elif ttype == "incremental_to_absolute":
        # V041: cache eviction resets cumulative counters. Schema
        # defaults (0.64.0): time_to_live=300s even when cache is
        # omitted; max_events/max_bytes evict under pressure
        # (measured rollback, see OWN_MEASUREMENT_2330).
        ttl_raw = c.get("cache.time_to_live")
        max_events_raw = c.get("cache.max_events")
        max_bytes_raw = c.get("cache.max_bytes")
        ttl = _to_float(ttl_raw)
        max_events = _to_float(max_events_raw)
        max_bytes = _to_float(max_bytes_raw)
        if any(_is_placeholder(x) for x in
               (ttl_raw, max_events_raw, max_bytes_raw)):
            severity = "info"
            detail = ("cache 設定はプレースホルダで実効値不明。"
                      "time_to_live の既定は300秒で、5分更新の無い"
                      "系列は evict され次回値がリセットされる"
                      "（0.64.0 スキーマ）。展開後の値を確認する"
                      "こと。")
        elif (max_events is not None and max_events <= 100) or \
                (max_bytes is not None and max_bytes <= 65536) or \
                (ttl is not None and ttl < 60):
            severity = "medium"
            detail = None
        elif max_events is not None or max_bytes is not None or \
                (ttl is not None and ttl < 300):
            severity = "low"
            detail = None
        elif ttl_raw is None:
            severity = "low"
            detail = None
        else:
            severity = None
            detail = None
        if severity:
            if detail is None:
                ttl_text = ("未設定（既定300秒）" if ttl_raw is None
                            else f"{ttl_raw}秒")
                caps = []
                if max_events_raw is not None:
                    caps.append(f"max_events={max_events_raw}")
                if max_bytes_raw is not None:
                    caps.append(f"max_bytes={max_bytes_raw}")
                cap_text = ("、" + "、".join(caps)) if caps else ""
                detail = (
                    f"cache.time_to_live={ttl_text}{cap_text}。"
                    "incremental_to_absolute の累積状態はキャッシュ"
                    "にあり、evict された系列が再来すると累積が"
                    "ゼロ起点に戻る（0.64.0 実測: max_events=2 で"
                    "系列 a,b,c,a の最後の a は2でなく1、validate "
                    "は通過。time_to_live 既定300秒はスキーマ明記）。"
                    "間隔の空くバッチ系・低頻度系列や系列数爆発時に、"
                    "下流ではカウンタ巻き戻り／rate 破壊として見える。")
            f.append(Finding(
                "V041", severity,
                "incremental_to_absolute の cache eviction で累積が"
                "巻き戻る",
                detail,
                "系列の最大更新間隔より長い cache.time_to_live を"
                "明示し（null で無効化できるかは対象バージョンで"
                "確認）、max_events/max_bytes は想定系列数に余裕を"
                "持たせる。巻き戻りを許容する下流なら理由を記録"
                "して抑制する。",
                VECTOR_INCREMENTAL + "（cache）／"
                + OWN_MEASUREMENT_2330,
                VECTOR_APPLIES, c.label))
    elif ttype == "window":
        # V042: no timeout flush; unflushed events are held (and lost
        # at shutdown) and only num_events_before are retained.
        before_raw = c.get("num_events_before")
        before = _to_float(before_raw)
        forward = c.get("forward_when") or \
            ("_present.forward_when" in c.props)
        if _is_placeholder(before_raw):
            severity = "info"
        elif before is not None and before <= 10:
            severity = "medium"
        elif forward:
            severity = "info"
        else:
            severity = "low"
        before_text = ("未設定（既定100）" if before_raw is None
                       else f"{before_raw}")
        f.append(Finding(
            "V042", severity,
            "window の保持イベントは flush 条件が来なければ配送"
            "されない",
            f"num_events_before={before_text}。window には時間"
            "経過での flush 設定がなく、flush_when が成立しない"
            "イベントは保持され続け、終了時も配送されない"
            "（0.64.0 実測: ERROR で flush する設定に INFO 5件"
            "だけでは0件配送・終了コード0。ERROR が来ても保持"
            "上限を超えた古い分は既に消えている）。単独経路では"
            "条件が来ない期間のログが全てここで滞留・消失する。",
            "ノイズ削減が目的で並行する raw 経路があるなら抑制"
            "してよい。単独経路なら num_events_before を想定"
            "バーストに合わせ、flush 条件が確実に来るか、"
            "component_discarded_events_total 等で滞留を監視"
            "する。",
            VECTOR_WINDOW + "（flush_when / num_events_before）／"
            + OWN_MEASUREMENT_2330,
            VECTOR_APPLIES, c.label))
    elif ttype == "filter":
        f.append(Finding(
            "V019", "info", "filter の不一致イベントに行き先がない",
            "filter は condition 不一致を破棄し、remap のような "
            ".dropped 出力は接続できない。条件が「必須フィールド"
            "欠落」型だと入力変化で全量喪失しうる。",
            "意図的フィルタなら対応不要（破棄メトリクス監視推奨）。"
            "落とした側を残すなら route + _unmatched へ書き換える。",
            VECTOR_ROUTE + "（filter との対比）／"
            + OWN_MEASUREMENT_DISCARD,
            VECTOR_APPLIES, c.label))
    return f


def _vector_buffer_stages(c: Component):
    """Buffer stages in order: [{}] for the default/single-object form,
    [{...}, {...}] for a topology, [] for an explicit empty list."""
    if c.props.get("_buffer_empty") == "true":
        return []
    indexed: dict[int, dict] = {}
    for k, v in c.props.items():
        m = re.match(r"buffer\.(\d+)\.(.+)$", k)
        if m:
            indexed.setdefault(int(m.group(1)), {})[m.group(2)] = v
    if indexed:
        return [indexed[i] for i in sorted(indexed)]
    stage = {k[len("buffer."):]: v for k, v in c.props.items()
             if k.startswith("buffer.")}
    if "max_size" not in stage and c.get("max_size") is not None:
        stage["max_size"] = c.get("max_size")
    return [stage]


def _vector_buffer_findings(c: Component, debug_sink: bool,
                            debug_note: str,
                            inherited: bool) -> list[Finding]:
    """V002/V003/V004/V010/V023 over buffer stages.

    A stage is reachable only when every earlier stage overflows into
    it. A disk stage behind a block/drop_newest stage therefore does
    not make the sink durable, however reassuring it looks in review;
    conversely a memory stage overflowing to disk is not the
    memory-only default V002 exists to flag."""
    f: list[Finding] = []
    stages = _vector_buffer_stages(c)
    durability_severity = "info" if debug_sink else "high"
    inherited_note = ("ただしこの sink は YAML アンカー／マージキーで値を継承しており、"
                      "実効値が監査対象内で見えないため info とした。アンカー定義側で"
                      "buffer/ack が設定されているか確認すること。" if inherited else "")
    if not stages:
        f.append(Finding(
            "V023", "info" if debug_sink else "medium",
            "buffer topology が空（buffer: []）",
            "buffer に空リストが指定されている。Vector 0.64.0 の "
            "validate は受理する（実測）が、公式の buffering model が"
            "定義する topology は2段以上で、空リストでどのバッファが"
            "効くかは公式に保証されていない。耐久バッファが効いている"
            "前提で運用してはいけない。",
            "単段なら buffer.type / max_size のオブジェクト形式、"
            "多段なら overflow でつないだ段のリストに書き換える。",
            VECTOR_BUFFERING + "（Overflow to another buffer）／"
            + OWN_MEASUREMENT_BUFFER_TOPOLOGY,
            VECTOR_APPLIES, c.label))
        f.append(Finding(
            "V002", "info" if inherited else durability_severity,
            "メモリバッファ使用",
            "buffer: [] では disk バッファ段が確認できないため、"
            "メモリ滞留分はプロセス異常終了で消える前提で扱う。"
            + debug_note + inherited_note,
            "buffer.type = \"disk\" にし、max_size は実効容量が "
            "max_size-128MiB になる前提で決める。",
            VECTOR_BUFFERING, VECTOR_APPLIES, c.label))
        return f

    def stage_type(stage):
        return (stage.get("type") or "memory").strip().strip("\"'").lower()

    def stage_when_full(stage):
        return (stage.get("when_full") or "block").strip().strip("\"'").lower()

    reachable = []
    still_reachable = True
    for stage in stages:
        reachable.append(still_reachable)
        if stage_when_full(stage) != "overflow":
            still_reachable = False
    reachable_disk = [i for i, s in enumerate(stages)
                      if reachable[i] and stage_type(s) == "disk"]
    unreachable = [i for i in range(len(stages)) if not reachable[i]]
    unreachable_disk = [i for i in unreachable
                        if stage_type(stages[i]) == "disk"]
    placeholder_type = any(_is_placeholder(s.get("type"))
                           for i, s in enumerate(stages) if reachable[i])

    if not reachable_disk:
        if unreachable_disk:
            detail = (
                f"disk バッファ段（{', '.join(str(i + 1) for i in unreachable_disk)}段目）"
                "が設定されているが、前段が when_full=overflow でない"
                "ため、満杯時にイベントは前段で block / drop_newest "
                "され、disk 段へは到達しない。実効的にはメモリ"
                "バッファのみで、プロセス異常終了で滞留分が消える。"
                "設定レビューでは耐久化済みに見える分だけ危険。")
        elif placeholder_type:
            detail = ("buffer.type はプレースホルダで実効値は不明なため "
                      "info とした。展開後の値が disk か確認すること。"
                      + VECTOR_ENV_INTERPOLATION)
        else:
            detail = ("buffer既定はmemory（500イベント）で、未設定でも"
                      "メモリバッファになる。プロセス異常終了で滞留分が"
                      "全て消える。ディスクバッファなら損失は重複"
                      "（数バッチ）に変換できる。")
        f.append(Finding(
            "V002",
            "info" if (placeholder_type or inherited)
            else durability_severity,
            "メモリバッファ使用",
            detail + debug_note + inherited_note,
            "buffer.type = \"disk\" にするか、多段なら前段を "
            "when_full = \"overflow\" にして disk 段へ到達させる。"
            "max_size は実効容量が max_size-128MiB になる前提で決める。",
            VECTOR_BUFFERING, VECTOR_APPLIES, c.label))

    drop_stages = [i for i, s in enumerate(stages)
                   if reachable[i]
                   and stage_when_full(s) == "drop_newest"]
    if drop_stages:
        where = (f"（{', '.join(str(i + 1) for i in drop_stages)}段目）"
                 if len(stages) > 1 else "")
        f.append(Finding(
            "V003", "info" if debug_sink else "medium",
            "when_full = drop_newest",
            f"バッファ満杯時に新しいイベントを捨てる{where}。"
            "受理応答は成功のままなので送信元からは見えない。",
            "損失を許容する設計か確認。許容しないなら block＋ack、"
            "または容量増。破棄メトリクスを監視する。",
            VECTOR_BUFFERING, VECTOR_APPLIES, c.label))

    for i, stage in enumerate(stages):
        if stage_type(stage) != "disk":
            continue
        where = f"（{i + 1}段目）" if len(stages) > 1 else ""
        max_size = _parse_size_value(stage.get("max_size"))
        if max_size is None:
            max_placeholder = _is_placeholder(stage.get("max_size"))
            f.append(Finding(
                "V010",
                "info" if (max_placeholder or inherited) else "medium",
                "disk buffer に max_size がない",
                f"diskバッファ{where}の max_size は必須項目。"
                "無い設定は Vector 0.64.0 の validate で読み込み拒否"
                "される（実測）。"
                + ("ただし値はプレースホルダで実効値は不明なため info "
                   "とした。展開後の値が公式最小以上か確認すること。"
                   + VECTOR_ENV_INTERPOLATION if max_placeholder else ""),
                "max_size を明示する（公式最小は約256MiB、実効容量は "
                "max_size-128MiB で見積もる）。",
                VECTOR_BUFFERING, VECTOR_APPLIES, c.label))
        elif reachable[i]:
            eff = max_size - VECTOR_SEGMENT_RESERVATION
            if max_size < VECTOR_DISK_MIN_BYTES:
                f.append(Finding(
                    "V004", "high",
                    "disk buffer max_size が公式最小未満",
                    f"max_size={max_size/1024**2:.0f}MiB{where} は公式最小"
                    f"（約256MiB = {VECTOR_DISK_MIN_BYTES} bytes）未満。"
                    "次セグメント予約128MiBを引いた実効容量もほぼ無い。",
                    "max_size を最低でも 512MiB 以上にし、実効容量 = "
                    "max_size-128MiB で見積もる。",
                    VECTOR_BUFFERING + "（最小値）／" + OWN_MEASUREMENT
                    + "（実効容量）",
                    VECTOR_APPLIES, c.label))
            elif max_size <= 512 * 1024**2:
                f.append(Finding(
                    "V004", "medium", "disk buffer 実効容量に注意",
                    f"max_size={max_size/1024**2:.0f}MiB{where} の実効容量は"
                    f"約{eff/1024**2:.0f}MiB。利用率メトリクスは満杯でも"
                    "100%に届かない場合がある。",
                    "容量アラートは利用率%ではなく絶対残量で張る。",
                    OWN_MEASUREMENT, VECTOR_APPLIES, c.label))

    issues: list[str] = []
    severity = "low"
    unknown = [i for i, s in enumerate(stages)
               if (not _is_placeholder(s.get("type"))
                   and stage_type(s) not in ("memory", "disk"))
               or (not _is_placeholder(s.get("when_full"))
                   and stage_when_full(s) not in
                   ("block", "drop_newest", "overflow"))]
    if unknown:
        severity = "medium"
        issues.append(
            f"{', '.join(str(i + 1) for i in unknown)}段目の buffer.type / "
            "when_full が公式の値（memory|disk、"
            "block|drop_newest|overflow）でない。Vector 0.64.0 の "
            "validate は読み込み拒否する（実測）ため、アップグレードや"
            "設定投入でパイプライン自体が起動しなくなる。")
    if unreachable:
        if unreachable_disk or not reachable_disk:
            severity = "medium"
        issues.append(
            f"{', '.join(str(i + 1) for i in unreachable)}段目は前段が "
            "when_full=overflow でないため到達不能で、容量にも耐久性にも"
            "寄与しない（validate は受理する、0.64.0 実測）。")
    overflow_stages = [i for i, s in enumerate(stages)
                       if stage_when_full(s) == "overflow"]
    if overflow_stages:
        last_overflow = overflow_stages[-1] == len(stages) - 1
        if last_overflow:
            severity = "medium"
            issues.append(
                "末段（または単段）が when_full=overflow だが、overflow "
                "先の段がない。公式 buffering model は末段は block か "
                "drop_newest でなければならないとし、validate が受理"
                "する（0.64.0 実測）ことと挙動の保証は別である。")
        else:
            issues.append(
                "overflow topology は公式 buffering model で「本番用途に"
                "はまだ適さず、データ損失につながるバグがありうる」と"
                "警告され、段をまたぐイベント順序も保証されない。"
                "メモリ段に滞留した分はプロセス異常終了で消える。")
    if issues:
        f.append(Finding(
            "V023", "info" if (debug_sink or inherited) else severity,
            "buffer topology の到達不能段／overflow 前提",
            "".join(issues),
            "耐久性が要るなら単段 disk buffer + block を既定にし、"
            "多段を使う場合は前段 overflow・末段 block/drop_newest "
            "の形と順序保証なしを明示して抑制理由を残す。",
            VECTOR_BUFFERING + "（Overflow to another buffer）／"
            + OWN_MEASUREMENT_BUFFER_TOPOLOGY,
            VECTOR_APPLIES, c.label))
    return f



# V049: sink acknowledgements cannot make an ack-unsupported source
# end-to-end. Measured 2026-12-24 on Vector 0.64.0 validate (exit 0
# with the "acknowledgements are not supported by this source"
# warning) for socket (every mode), syslog (udp/tcp), stdin and
# statsd; file/http_server/journald/kafka/fluent/splunk_hec/vector/
# logstash produced no warning. Only external-input sources are
# docker_logs / kubernetes_logs warn the same way (measured
# 2026-12-24, validate exit 0): their checkpoints track read
# position, not sink delivery, so they are low like TCP.
# listed: generator sources (demo_logs/internal_logs) also warn but
# have no sender to protect, so flagging them is noise. The finding
# needs an ack-enabled sink actually reachable from the source;
# UDP/datagram loss is usually accepted by design (info), while
# TCP/unix-stream looks reliable and invites false confidence (low).
_ACK_UNSUPPORTED_SOURCES = frozenset(
    {"socket", "syslog", "stdin", "statsd",
     "docker_logs", "kubernetes_logs",
     # 12:30 matrix: queue/polling sources whose users plausibly
     # expect redelivery (mqtt/nats/redis), plus exec/http_client/
     # okta/websocket/dnstap/file_descriptor.
     "http_client", "mqtt", "okta", "redis", "nats", "websocket",
     "exec", "dnstap", "file_descriptor"})


def _v049_findings(comps, global_ack: bool) -> list[Finding]:
    f: list[Finding] = []
    sources = [c for c in comps if c.kind == "source"
               and (c.get("type") or "").lower()
               in _ACK_UNSUPPORTED_SOURCES]
    if not sources:
        return f
    ack_sinks = []
    for c in comps:
        if c.kind != "sink":
            continue
        if (global_ack
                or _truthy(c.get("acknowledgements.enabled") or "")
                or (c.get("acknowledgements") or "").lower()
                == "true"):
            ack_sinks.append(c)
    if not ack_sinks:
        return f
    # Forward reachability: producer output id -> consumer comps.
    consumers = [c for c in comps if c.kind in ("transform", "sink")]
    output_ids = set()
    for c in comps:
        if c.kind == "source":
            output_ids.add(_vector_component_id(c))
        elif c.kind == "transform":
            output_ids.update(oid for oid, _
                              in _vector_named_outputs(c))
    downstream: dict[str, list] = {}
    for c in consumers:
        for inp in _vector_inputs(c) or []:
            if _is_placeholder(inp):
                continue
            if "*" in inp:
                matched = [oid for oid in output_ids
                           if _glob_match(inp, oid)]
            elif inp in output_ids:
                matched = [inp]
            else:
                base = inp.rsplit(".", 1)[0]
                matched = [base] if base in output_ids else []
            for oid in matched:
                downstream.setdefault(oid, []).append(c)
    ack_sink_ids = {id(c) for c in ack_sinks}
    for src in sources:
        seen, stack, hit = set(), [_vector_component_id(src)], False
        while stack and not hit:
            oid = stack.pop()
            if oid in seen:
                continue
            seen.add(oid)
            for c in downstream.get(oid, []):
                if id(c) in ack_sink_ids:
                    hit = True
                    break
                if c.kind == "transform":
                    stack.extend(o for o, _
                                 in _vector_named_outputs(c))
        if not hit:
            continue
        stype = (src.get("type") or "").lower()
        mode = (src.get("mode") or "").strip().lower()
        datagram = mode in ("udp", "unix_datagram", "datagram") \
            or stype in ("stdin", "dnstap", "file_descriptor")
        f.append(Finding(
            "V049", "info" if datagram else "low",
            f"{stype} source は acknowledgements 非対応"
            "（下流 sink の ack は end-to-end にならない）",
            f"到達可能な sink で acknowledgements が有効だが、"
            f"{stype} source（mode={mode or '未指定'}）は送信側へ"
            "ack／再送要求を返す機構を持たないため、この経路は "
            "end-to-end の at-least-once 保証にならない"
            "（公式 End-to-end Acknowledgements。0.64.0 実測では "
            "validate が「acknowledgements are not supported by "
            "this source. Silent data loss could occur」と警告しつつ"
            "終了コード0で通る）。sink の ack は Vector 受信後の"
            "配送確認には使えるが、受信前・処理失敗時の損失は"
            "回復できない。"
            + ("UDP／datagram の損失を許容する設計なら抑制してよい。"
               if datagram else
               "TCP／unix stream は transport の信頼性から「届く"
               "はず」と誤解しやすいが、sink 配送失敗後の replay "
               "はできない。"),
            "損失が許容できない経路は ack 対応 source（http_server / "
            "fluent / vector 等）か送信側 spool／queue に替える。"
            "許容する設計なら理由を記録して抑制する。disk buffer "
            "だけでは end-to-end 保証にはならない。",
            VECTOR_ACK + "／" + OWN_MEASUREMENT_1030 + "／"
            + OWN_MEASUREMENT_1230,
            VECTOR_APPLIES, src.label))
    return f


# V050: a lua transform breaks end-to-end acknowledgements.
# Acknowledgement state does not cross the Lua runtime: events
# are acknowledged when they reach lua, whatever the downstream
# sink does (Discussion #12991; re-measured 2026-12-24 on
# 0.64.0: file checkpoint advanced to EOF behind a hanging
# ack-enabled http sink, while direct/remap/reduce paths held
# the checkpoint; validate exits 0 with no warning). Only fires
# when an ack-capable source can reach the lua transform and an
# ack-enabled sink is reachable from it -- otherwise no
# guarantee was expected or none existed to break (V049 covers
# ack-unsupported sources). remap/reduce/aggregate preserve ack
# state, so they are not flagged.
_ACK_SUPPORTED_SOURCES = frozenset({
    "file", "http_server", "kafka", "fluent", "vector",
    "splunk_hec", "logstash", "journald", "aws_s3", "aws_sqs",
    # 12:30 matrix, no validate warning: amqp, aws_kinesis_firehose,
    # datadog_agent, gcp_pubsub, heroku_logs, opentelemetry, pulsar.
    "amqp", "aws_kinesis_firehose", "datadog_agent", "gcp_pubsub",
    "heroku_logs", "opentelemetry", "pulsar"})


def _v050_findings(comps, global_ack: bool) -> list[Finding]:
    f: list[Finding] = []
    luas = [c for c in comps if c.kind == "transform"
            and (c.get("type") or "").lower() == "lua"]
    if not luas:
        return f
    ack_sinks = [c for c in comps if c.kind == "sink" and (
        global_ack
        or _truthy(c.get("acknowledgements.enabled") or "")
        or (c.get("acknowledgements") or "").lower() == "true")]
    if not ack_sinks:
        return f
    sources = [c for c in comps if c.kind == "source"
               and (c.get("type") or "").lower()
               in _ACK_SUPPORTED_SOURCES]
    if not sources:
        return f
    consumers = [c for c in comps if c.kind in ("transform", "sink")]
    output_ids = set()
    for c in comps:
        if c.kind == "source":
            output_ids.add(_vector_component_id(c))
        elif c.kind == "transform":
            output_ids.update(oid for oid, _
                              in _vector_named_outputs(c))
    downstream: dict[str, list] = {}
    for c in consumers:
        for inp in _vector_inputs(c) or []:
            if _is_placeholder(inp):
                continue
            if "*" in inp:
                matched = [oid for oid in output_ids
                           if _glob_match(inp, oid)]
            elif inp in output_ids:
                matched = [inp]
            else:
                base = inp.rsplit(".", 1)[0]
                matched = [base] if base in output_ids else []
            for oid in matched:
                downstream.setdefault(oid, []).append(c)

    def reachable(start_ids, targets):
        seen, stack = set(), list(start_ids)
        while stack:
            oid = stack.pop()
            if oid in seen:
                continue
            seen.add(oid)
            for c in downstream.get(oid, []):
                if id(c) in targets:
                    return True
                if c.kind == "transform":
                    stack.extend(o for o, _
                                 in _vector_named_outputs(c))
        return False

    ack_sink_ids = {id(c) for c in ack_sinks}
    for lua in luas:
        lua_id = _vector_component_id(lua)
        upstream = [src for src in sources
                    if reachable([_vector_component_id(src)],
                                 {id(lua)})]
        if not upstream:
            continue
        if not reachable([lua_id], ack_sink_ids):
            continue
        names = ", ".join(
            f"{(src.get('type') or '').lower()}"
            for src in upstream)
        f.append(Finding(
            "V050", "medium",
            "lua transform で end-to-end acknowledgements が途切れる",
            f"ack 対応 source（{names}）から lua transform を経て "
            "acknowledgements 有効な sink へ届く経路があるが、"
            "ack 状態は Lua ランタイムを越えず、イベントは lua "
            "到達時点で acknowledged 扱いになる（公式 Discussion "
            "#12991。0.64.0 実測: 応答しない ack 有効 http sink の"
            "背後でも file source のチェックポイントが全量進み、"
            "直接／remap／reduce 経路では進まなかった。"
            "validate は警告なしで終了コード0）。sink 配送前に"
            "落ちれば、source 側は配送済みとして再送しないため"
            "恒久欠落になる。sink の disk buffer でも lua より"
            "前段の保証は回復しない。",
            "ack 保証が要る経路は lua を remap（VRL）に置き換える"
            "か、lua を ack が不要な分岐に分離する。保証不要なら"
            "理由を記録して抑制する。",
            VECTOR_ACK + "／" + OWN_MEASUREMENT_1130,
            VECTOR_APPLIES, lua.label))
    return f


# --- 2026-12-24 13:30 session rules (V051/V052, F078-F081) ---
# Measured on the real binaries (Vector 0.64.0 / Fluent Bit
# 5.2.2): an http sink Authorization header "Bearer ${LOG_TOKEN}"
# was sent literally with LOG_TOKEN set and no interpolation
# flag (validate exit 0); with
# --dangerously-allow-env-var-interpolation it was substituted.
# file source read_from=end + ignore_checkpoints=true lost the
# downtime line on every restart (live lines delivered 1/2/3,
# downtime never); read_from=end alone lost downtime lines
# while the file was quiet (0/0/0 across restarts, checkpoint
# stays empty until a line is actually read) but recovered
# them once a checkpoint existed (1/3/5); default delivered
# downtime lines (3/4/5). Fluent Bit syslog output truncated a
# 3000-char message to 2048 bytes total by default (2001 x's +
# header), to 101 bytes with syslog_maxsize 100, 0 behaved as
# the 2048 default, and 64KB delivered it whole; --dry-run
# passes all of these. es output id_key $level sent _id=error
# for 3 different records, the mock stored 1 and returned 409
# for the rest, and Fluent Bit did not retry (3 sends total
# with Retry_Limit 3); bare id_key level resolved the same.
# modify filter Condition Key_Value_Matches with an unbalanced
# regex "(error|warn" passed --dry-run and crashed on the first
# record (exit -6, 0 delivered); the balanced form delivered.
# alter_size remove 3 delivered 0 dummy records where the same
# pipeline without it delivered every sample.
OWN_MEASUREMENT_1330 = ("自社実測（2026-12-24、Vector 0.64.0 / "
                        "Fluent Bit 5.2.2 実バイナリ再現）")
VECTOR_ENV_DOC = ("https://vector.dev/docs/reference/"
                  "environment_variables/")
FLUENT_SYSLOG = ("https://docs.fluentbit.io/manual/pipeline/"
                 "outputs/syslog")
FLUENT_MODIFY = ("https://docs.fluentbit.io/manual/pipeline/"
                 "filters/modify")

_ENV_REF = re.compile(r"(?<!\$)\$\{([A-Za-z_][A-Za-z0-9_]*)"
                      r"(?::?[-?+][^}]*)?\}")
_V051_STRING_KEYS = (
    "uri", "endpoint", "url", "host", "hostname", "address",
    "password", "token", "secret", "api_key", "apikey",
    "authorization", "username", "bucket", "index", "topic",
    "brokers", "bootstrap_servers", "path", "region",
    "access_key_id", "secret_access_key", "private_key",
    "connection_string", "dsn", "include", "exclude",
    "database", "table", "user")
_V051_CREDENTIAL_KEYS = (
    "password", "token", "secret", "api_key", "apikey",
    "authorization", "access_key_id", "secret_access_key",
    "private_key", "connection_string", "dsn")


def _v051_v052_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        # V051: ${VAR} in a string position stays literal unless
        # interpolation is enabled at launch (off by default
        # since 0.57). Enum/bool positions are load errors and
        # already downgraded to info by their own rules, so
        # only string-ish keys are judged here. VRL source and
        # condition strings are excluded: ${...} there can be
        # an intentional literal/regex.
        hits = []
        credential = False
        for k, v in c.props.items():
            if not isinstance(v, str) or "${" not in v:
                continue
            leaf = k.rsplit(".", 1)[-1]
            if leaf in ("source", "condition", "hooks.process",
                        "hooks.init", "hooks.timer") or \
                    k.startswith("hooks"):
                continue
            if leaf not in _V051_STRING_KEYS and \
                    not leaf.endswith("_file") and \
                    not k.startswith("request.headers") and \
                    ".headers." not in k and \
                    not k.startswith(("auth.", "tags.", "labels.")) and \
                    ".tags." not in k and ".labels." not in k:
                continue
            m = _ENV_REF.search(v)
            if m:
                hits.append(f"{k}=${{{m.group(1)}}}")
                if leaf in _V051_CREDENTIAL_KEYS or \
                        leaf in ("authorization", "user",
                                 "username") or \
                        any(h in leaf.replace("-", "_")
                            for h in
                            ("api_key", "apikey", "token",
                             "secret", "password")):
                    credential = True
        if hits:
            f.append(Finding(
                "V051", "high" if credential else "medium",
                "${VAR} は既定で展開されずリテラルのまま送られる",
                "、".join(sorted(set(hits))) + " を含む。Vector の"
                "環境変数補間は 0.57 以降既定で無効で、起動時に"
                "--dangerously-allow-env-var-interpolation（または"
                "VECTOR_DANGEROUSLY_ALLOW_ENV_VAR_INTERPOLATION=true）"
                "が無ければ文字列位置の ${VAR} はそのままの文字列"
                "として使われる（0.64.0 実測: Authorization "
                "ヘッダが Bearer ${LOG_TOKEN} のまま送信され、"
                "validate は終了コード0）。認証情報・接続先なら"
                "401/接続失敗が続き、リトライ枯渇でバッチが"
                "捨てられる。起動フラグは設定ファイルからは"
                "見えないため、フラグ無し前提の指摘である。",
                "起動フラグで補間を有効化しているか確認する。"
                "有効化していないなら secret 管理（env secret / "
                "file secret）へ移すか、envsubst 等の前処理を"
                "明示する。",
                VECTOR_ENV_DOC + "／" + OWN_MEASUREMENT_1330,
                "Vector 0.57-0.64（実測 0.64.0）", c.label))
        # V052: read_from=end seeks to EOF; with checkpoints
        # ignored that happens on every restart, and even
        # without it a quiet file keeps an empty checkpoint so
        # downtime lines are skipped restart after restart
        # until a live line establishes a checkpoint.
        if c.kind == "source" and \
                (c.get("type") or "").lower() == "file":
            read_from = (c.get("read_from") or "").strip().lower()
            ignore = c.get("ignore_checkpoints")
            if read_from == "end" and _truthy(ignore or ""):
                f.append(Finding(
                    "V052", "medium",
                    "read_from=end + ignore_checkpoints で停止中の"
                    "行が毎回捨てられる",
                    "ignore_checkpoints=true ではチェックポイントを"
                    "読まないため、再起動のたびに read_from=end が"
                    "ファイル末尾へシークし、停止中（デプロイ・"
                    "クラッシュ・ノードドレイン）に書かれた行は"
                    "永久に読まれない（0.64.0 実測: 稼働中の行は"
                    "届くが停止中の行は3回の再起動とも0件）。"
                    "エラーは出ず、チェックポイントだけが先へ進む。",
                    "停止中の行も要るなら ignore_checkpoints を"
                    "外す（既定 false）。末尾だけ追う意図なら"
                    "その旨を明記し、欠落を許容できるか確認する。",
                    VECTOR_FILE + "（read_from / "
                    "ignore_checkpoints）／" + OWN_MEASUREMENT_1330,
                    VECTOR_APPLIES, c.label))
            elif read_from == "end":
                f.append(Finding(
                    "V052", "low",
                    "read_from=end は静かなファイルで停止中の行を"
                    "捨て続ける",
                    "read_from=end は初回発見時に末尾へシークする。"
                    "1行も読まないうちはチェックポイントが空の"
                    "ままなので、静かなファイルでは再起動のたびに"
                    "再び末尾へシークし、停止中の行が捨てられ"
                    "続ける（0.64.0 実測: 停止中の行は3回の"
                    "再起動とも0件。稼働中に行を読んでチェック"
                    "ポイントができれば停止中の行も回収された）。"
                    "初回デプロイ前の既存行も読まれない。",
                    "既存行・停止中の行が要るなら read_from を"
                    "beginning（既定）に戻す。末尾追尾が意図なら"
                    "静かなファイルでの再起動欠落を許容できるか"
                    "確認する。",
                    VECTOR_FILE + "（read_from）／"
                    + OWN_MEASUREMENT_1330,
                    VECTOR_APPLIES, c.label))
    return f


_F079_LOW_CARDINALITY = {
    "level", "severity", "host", "hostname", "namespace",
    "namespace_name", "service", "app", "stream", "tag", "env",
    "environment", "region", "container", "container_name",
    "pod", "pod_name", "logger", "source", "status",
    "status_code", "method", "facility", "priority", "type",
    "kind", "component", "node", "node_name", "cluster",
    "datacenter", "zone", "version", "name", "message",
    "timestamp", "@timestamp", "host_name", "service_name",
    "thread_name", "pid", "user", "event_type"}
_F079_UNIQUE_HINTS = ("id", "uuid", "guid", "hash",
                      "fingerprint", "request", "trace",
                      "event", "seq", "offset", "key")


def _regex_unbalanced(pattern: str) -> bool:
    depth = {"(": 0, "[": 0}
    pairs = {")": "(", "]": "["}
    i = 0
    in_class = False
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            i += 2
            if i > len(pattern):
                return True
            continue
        if ch == "[" and not in_class:
            in_class = True
            depth["["] += 1
        elif ch == "]" and in_class:
            in_class = False
            depth["["] -= 1
        elif not in_class and ch == "(":
            depth["("] += 1
        elif not in_class and ch == ")":
            depth["("] -= 1
            if depth["("] < 0:
                return True
        i += 1
    return depth["("] != 0 or depth["["] != 0 or \
        pattern.endswith("\\")


def _f078_f081_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        name = (c.get("name") or "").lower()
        if c.kind == "output" and name == "syslog":
            raw = c.get("syslog_maxsize")
            size = _parse_size_value(raw) if raw is not None \
                else None
            if raw is None or size == 0:
                f.append(Finding(
                    "F078", "low",
                    "syslog 出力は既定で2048バイトに切り捨てられる",
                    "syslog_maxsize 未指定（0も同じ）は既定2048"
                    "バイトで、超過分は分割も再送もされず末尾が"
                    "切り捨てられる（5.2.2 実測: 3000文字の"
                    "メッセージが合計2049バイトで届き、--dry-run "
                    "は通る）。スタックトレースやJSONログでは"
                    "容易に超え、肝心の末尾が静かに消える。",
                    "受信側が受け付けるなら syslog_maxsize を"
                    "64KB 等へ上げる。短文専用と割り切るなら"
                    "切り捨てを許容できるか確認する。",
                    FLUENT_SYSLOG + "（syslog_maxsize）／"
                    + OWN_MEASUREMENT_1330,
                    FLUENT_APPLIES, c.label))
            elif size is not None and 0 < size <= 2048:
                f.append(Finding(
                    "F078",
                    "medium" if size <= 512 else "low",
                    "syslog_maxsize が小さく末尾が切り捨てられる",
                    f"syslog_maxsize={raw}（{int(size)}バイト）。"
                    "超過分は分割も再送もされず末尾が切り捨て"
                    "られる（5.2.2 実測: 100指定で3000文字が"
                    "101バイトに、既定2048でも切り捨て）。"
                    "コピペ由来の1024/2048指定ではスタック"
                    "トレースやJSONログの末尾が静かに消える。",
                    "受信側が受け付けるなら syslog_maxsize を"
                    "64KB 等へ上げる。",
                    FLUENT_SYSLOG + "（syslog_maxsize）／"
                    + OWN_MEASUREMENT_1330,
                    FLUENT_APPLIES, c.label))
        if c.kind == "output" and name in (
                "es", "opensearch", "elasticsearch"):
            id_key = (c.get("id_key") or "").strip()
            if id_key and not _is_placeholder(id_key):
                terminal = re.split(r"[\[\].'\"$ ]+", id_key)
                terminal = [t for t in terminal if t]
                leaf = terminal[-1].lower() if terminal else ""
                if leaf == "keyword" and len(terminal) >= 2:
                    leaf = terminal[-2].lower()
                if leaf in _F079_LOW_CARDINALITY and not any(
                        h in leaf for h in _F079_UNIQUE_HINTS):
                    op = (c.get("write_operation") or "create") \
                        .strip().lower()
                    # create/index deterministically collapse
                    # almost every record (high); update/upsert
                    # on a low-cardinality key can be an
                    # intentional latest-state design (low).
                    sev = "low" if op == "update" else "high"
                    f.append(Finding(
                        "F079", sev,
                        "id_key が低カーディナリティ項目で同一 _id "
                        "に潰れる",
                        f"id_key={id_key} はレコードの {leaf} の値を"
                        "そのまま _id にする。write_operation="
                        f"{op} では同じ _id の2件目以降が"
                        "（create なら409で受理扱い、index なら"
                        "上書き）静かに捨てられる（5.2.2 実測: "
                        "level=error の異なる3件が _id=error で"
                        "送られ、保存は1件、Retry_Limit 3でも"
                        "再送なし）。level/host/namespace のような"
                        "項目は一意IDではない。",
                        "id_key には event_id / uuid 等の一意な"
                        "項目を指定するか、id_key 自体を外して"
                        "自動採番に戻す。重複排除が意図なら"
                        "その旨を明記する。",
                        FLUENT_ES + "（id_key / write_operation）／"
                        + OWN_MEASUREMENT_1330,
                        FLUENT_APPLIES, c.label))
        conds = []
        if c.kind == "filter" and name == "modify":
            conds = [str(v) for v in
                     _prop_values(c, "condition")]
            conds += [str(v) for k, v in c.props.items()
                      if k.startswith("condition.")]
        proc_conds = c.props.get(
            "_processor_modify_conditions", "")
        if proc_conds:
            conds += proc_conds.splitlines()
        if conds:
            for cond in conds:
                # Key_Matches / Matching_Keys take the pattern
                # directly; the Key_Value_* forms take a key
                # first. Eating the pattern's first token as a
                # key hid broken patterns like "(foo|bar baz".
                m = re.search(
                    r"(?i)(?:key_matches|matching_keys)\s+"
                    r"(.+)$", cond.strip())
                if not m:
                    m = re.search(
                        r"(?i)(?:key_value_matches|"
                        r"key_value_does_not_match|"
                        r"key_value_match)\s+\S+\s+(.+)$",
                        cond.strip())
                if not m:
                    continue
                pattern = m.group(1).strip().strip("\"'")
                if pattern and _regex_unbalanced(pattern):
                    f.append(Finding(
                        "F080", "high",
                        "modify 条件の正規表現が壊れており初回"
                        "レコードで落ちる",
                        f"Condition の正規表現 {pattern!r} は括弧・"
                        "角括弧が未バランス（または末尾が単独の"
                        "バックスラッシュ）。--dry-run は通るが、"
                        "最初のレコード処理時にプロセスが落ちる"
                        "（5.2.2 実測: (error|warn で終了コード"
                        "-6、配送0件。閉じ括弧を補うと正常配送）。"
                        "設定検証では捕まらず、本番投入直後に"
                        "全ログが止まる形になる。",
                        "正規表現の括弧・角括弧を閉じ、実レコード"
                        "を1件流して落ちないことを確認する。",
                        FLUENT_MODIFY + "（Condition）／"
                        + OWN_MEASUREMENT_1330,
                        FLUENT_APPLIES, c.label))
                    break
        if c.kind == "filter" and name == "alter_size":
            remove = _to_float(c.get("remove"))
            add = _to_float(c.get("add"))
            match = (c.get("match") or "*").strip().strip("\"'")
            scoped = match not in ("*", "**") and \
                not match.startswith("*")
            if remove is not None and remove > 0:
                f.append(Finding(
                    "F081", "low" if scoped else "medium",
                    "alter_size remove がチャンク末尾を決定的に消す",
                    f"alter_size remove={c.get('remove')} は"
                    "チャンクごとに末尾のレコードを差し引く"
                    "テスト用フィルタで、通常の本番パイプライン"
                    "に置く理由はない（5.2.2 実測: remove 3 で"
                    "dummy レコードの配送が0件、フィルタ無しでは"
                    "全件配送）。負荷試験設定の残留だと、流量に"
                    "よらず一定割合が静かに欠ける。",
                    "本番設定から alter_size フィルタを外す。"
                    "試験用なら試験タグだけに Match を絞る。",
                    OWN_MEASUREMENT_1330,
                    FLUENT_APPLIES, c.label))
            if add is not None and add > 0:
                f.append(Finding(
                    "F081", "info" if scoped else "low",
                    "alter_size add が合成レコードを混入させる",
                    f"alter_size add={c.get('add')} はチャンクに"
                    "合成レコードを追加するテスト用フィルタで、"
                    "下流では重複・水増しとして見える。通常の"
                    "本番パイプラインに置く理由はない。",
                    "本番設定から alter_size フィルタを外す。"
                    "試験用なら試験タグだけに Match を絞る。",
                    OWN_MEASUREMENT_1330,
                    FLUENT_APPLIES, c.label))
    return f


# --- 2026-12-24 15:30 session rules (V053-V055, F082/F083) ---
# Measured on the real binaries (Vector 0.64.0 / Fluent Bit
# 5.2.2): an elasticsearch sink with id_key ".level" sent three
# different records as three bulk index actions all with
# _id="error" (bulk.action defaults to index, so each overwrites
# the previous); with bulk.action=create the same _id was sent
# and a mock 409 item response was not retried even with
# request.retry_attempts=2 (one request total). generate-schema
# on 0.64.0: kafka source auto_offset_reset defaults to
# "largest", journald current_boot_only defaults to true, file
# fingerprint defaults to checksum. validate passes every
# auto_offset_reset / bulk.action string including bogus ones.
# Fluent Bit tail: a file discovered while running had its
# pre-existing lines delivered by default and with
# read_newly_discovered_files_from_head On, but only the
# post-discovery line with Off (the key exists on 5.2.2 even
# though the public docs table could not be confirmed).
# Rotate_Wait 0 is rejected at input init ("invalid
# 'rotate_wait' config value"); Rotate_Wait 1 lost a line
# appended via the old fd 2s after rename, Rotate_Wait 5
# (the documented default) delivered it.
OWN_MEASUREMENT_1530 = ("自社実測（2026-12-24、Vector 0.64.0 / "
                        "Fluent Bit 5.2.2 実バイナリ再現）")
VECTOR_KAFKA = ("https://vector.dev/docs/reference/configuration/"
                "sources/kafka/")
VECTOR_JOURNALD = ("https://vector.dev/docs/reference/"
                   "configuration/sources/journald/")
FLUENT_TAIL = ("https://docs.fluentbit.io/manual/pipeline/"
               "inputs/tail")


def _v053_v055_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        ctype = (c.get("type") or "").strip().lower()
        # V053: elasticsearch id_key on a low-cardinality field.
        # bulk.action defaults to index (overwrite, high);
        # create fails the duplicate with 409 and Vector does
        # not retry it (medium); update/delete/upsert on a
        # shared key can be an intentional latest-state design.
        if c.kind == "sink" and ctype in (
                "elasticsearch", "opensearch"):
            id_key = (c.get("id_key") or "").strip()
            if id_key and not _is_placeholder(id_key):
                terminal = re.split(r"[\[\].'\"$ ]+", id_key)
                terminal = [t for t in terminal if t]
                leaf = terminal[-1].lower() if terminal else ""
                if leaf == "keyword" and len(terminal) >= 2:
                    leaf = terminal[-2].lower()
                if leaf in _F079_LOW_CARDINALITY and not any(
                        h in leaf for h in _F079_UNIQUE_HINTS):
                    action = (c.get("bulk.action") or "index") \
                        .strip().strip("\"'").lower()
                    sev = ("high" if action == "index" else
                           "medium" if action == "create"
                           else "low")
                    f.append(Finding(
                        "V053", sev,
                        "id_key が低カーディナリティ項目で同一 "
                        "_id に潰れる",
                        f"id_key={id_key} はレコードの {leaf} の"
                        f"値をそのまま _id にする。bulk.action="
                        f"{action} では同じ _id の2件目以降が"
                        "（index なら上書き、create なら409で"
                        "再送なし）静かに捨てられる（0.64.0 "
                        "実測: level=error の異なる3件が "
                        "_id=error の index アクション3件で送"
                        "られ、保存は最後の1件だけ。create で"
                        "409を返しても retry_attempts=2 で再送"
                        "なし）。level/host/service のような項"
                        "目は一意IDではない。",
                        "id_key には event_id / uuid 等の一意な"
                        "項目を指定するか、id_key 自体を外して"
                        "自動採番に戻す。最新状態だけ残す意図"
                        "ならその旨を明記する。",
                        VECTOR_ES + "（id_key / bulk.action）／"
                        + OWN_MEASUREMENT_1530,
                        VECTOR_APPLIES, c.label))
        # V054: kafka auto_offset_reset defaults to "largest"
        # (generate-schema, 0.64.0): a new consumer group, a
        # group_id change, or expired committed offsets start
        # at the tail and the backlog is never read. Explicit
        # largest/latest/end is the same behaviour chosen on
        # purpose, so it is only low.
        if c.kind == "source" and ctype == "kafka":
            raw = c.get("auto_offset_reset")
            val = (raw or "").strip().strip("\"'").lower()
            if raw is None:
                f.append(Finding(
                    "V054", "medium",
                    "auto_offset_reset 未指定は既定 largest で"
                    "バックログを読み飛ばす",
                    "Vector 0.64.0 の generate-schema で "
                    "auto_offset_reset の既定は largest。"
                    "新規 consumer group（初回デプロイ・"
                    "group_id 変更）やコミット済みオフセット"
                    "の保持期限切れ後の再開では、トピックの"
                    "末尾から読み始め、それまでのバックログ"
                    "はエラーなく読み飛ばされる。通常の再起"
                    "動で group_id が安定していればコミット"
                    "位置から再開するため実害はないが、移行"
                    "や group_id 変更のタイミングで静かに欠"
                    "ける。",
                    "バックログも要るなら auto_offset_reset "
                    "を smallest / earliest に明示する。末尾"
                    "からでよい場合も largest と明示して意図"
                    "を残す。",
                    VECTOR_KAFKA + "（auto_offset_reset）／"
                    + OWN_MEASUREMENT_1530,
                    VECTOR_APPLIES, c.label))
            elif val in ("largest", "latest", "end") and \
                    not _is_placeholder(raw):
                f.append(Finding(
                    "V054", "low",
                    "auto_offset_reset が末尾開始でバックログ"
                    "を読み飛ばす",
                    f"auto_offset_reset={val} は新規 consumer "
                    "group・group_id 変更・オフセット保持期"
                    "限切れ後の再開でトピック末尾から読み始"
                    "め、バックログをエラーなく読み飛ばす。"
                    "ライブ用途では正当な選択だが、移行時に"
                    "意図せず効くと停止中の分が静かに欠ける。",
                    "末尾開始が意図通りか、移行・group_id "
                    "変更時の手順と合わせて確認する。",
                    VECTOR_KAFKA + "（auto_offset_reset）／"
                    + OWN_MEASUREMENT_1530,
                    VECTOR_APPLIES, c.label))
        # V055: journald current_boot_only defaults to true
        # (generate-schema, 0.64.0; official Docker page says
        # the same): entries written after Vector stopped in
        # the previous boot are never read after a reboot.
        # Explicit true is a stated choice, so only the unset
        # default is flagged. false is not universally
        # available: systemd 250-257 rejects it at startup.
        if c.kind == "source" and ctype == "journald" and \
                c.get("current_boot_only") is None:
            f.append(Finding(
                "V055", "low",
                "current_boot_only 未指定は既定 true で前回"
                "ブート分を読まない",
                "Vector 0.64.0 の generate-schema で "
                "current_boot_only の既定は true。再起動を"
                "またぐと、前回ブートで Vector 停止後から"
                "シャットダウン完了までに書かれたエントリ"
                "（クラッシュ直前・シャットダウンシーケン"
                "ス）は次回起動時に読まれず、カーソルが"
                "あっても回収できない。障害直前のログが"
                "欲しい場面でちょうど欠ける。",
                "前回ブート分も要るなら current_boot_only: "
                "false を明示する。ただし systemd 250〜257 "
                "では false が起動時エラーになる環境があ"
                "るため、systemd のバージョンを先に確認す"
                "る。揮発性ジャーナル（/var/log/journal "
                "なし）では false でも前回分は残らない。",
                VECTOR_JOURNALD + "（current_boot_only）／"
                + OWN_MEASUREMENT_1530,
                VECTOR_APPLIES, c.label))
    return f


def _f082_f083_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        name = (c.get("name") or "").lower()
        if c.kind != "input" or name != "tail":
            continue
        # F082: files discovered while running are read from
        # the head by default; explicit Off drops everything
        # written between file creation and discovery.
        raw = c.get("read_newly_discovered_files_from_head")
        if raw is not None and not _is_placeholder(raw) and \
                not _truthy(raw):
            f.append(Finding(
                "F082", "medium",
                "read_newly_discovered_files_from_head Off で"
                "新規ファイルの既存行が消える",
                "実行中に発見されたファイルは既定で先頭から"
                "読まれるが、Off では発見時点の末尾から読み"
                "始めるため、ファイル生成から発見"
                "（refresh_interval の間隔）までに書かれた"
                "行が丸ごと読まれない（5.2.2 実測: 既存3行"
                "のある新規ファイルで Off は発見後の1行だけ"
                "配送、既定/On は4行すべて配送）。ローテー"
                "ション直後の新規ファイルや短命なコンテナ"
                "のログで静かに欠ける。",
                "read_newly_discovered_files_from_head を "
                "On（既定）に戻す。末尾だけ追う意図なら、"
                "生成直後の行が欠けることを明記する。",
                FLUENT_TAIL
                + "（read_newly_discovered_files_from_head）／"
                + OWN_MEASUREMENT_1530,
                FLUENT_APPLIES, c.label))
        # F083: rotate_wait below the documented default of 5s
        # stops watching the rotated file early; a writer that
        # flushes late through the old fd loses those lines.
        # 0 is rejected at startup, so it is loud, not silent.
        raw_rw = c.get("rotate_wait")
        rw = _parse_duration_secs(raw_rw) \
            if raw_rw is not None else None
        if rw is not None and not _is_placeholder(raw_rw):
            if rw == 0:
                f.append(Finding(
                    "F083", "low",
                    "Rotate_Wait 0 は起動時エラーになる",
                    "Rotate_Wait 0 は 5.2.2 で入力初期化時に"
                    " invalid 'rotate_wait' config value と"
                    "して拒否され、Fluent Bit が起動しない"
                    "（実測）。欠落ではなく全停止の形で表面"
                    "化する。",
                    "Rotate_Wait を既定の5秒以上に戻す。",
                    FLUENT_TAIL + "（Rotate_Wait）／"
                    + OWN_MEASUREMENT_1530,
                    FLUENT_APPLIES, c.label))
            elif rw < 5:
                f.append(Finding(
                    "F083", "medium" if rw <= 1 else "low",
                    "Rotate_Wait が短くローテーション後の遅延"
                    "flushを取りこぼす",
                    f"Rotate_Wait={raw_rw}（既定5秒）。ロー"
                    "テーション検知後に旧ファイルを見続ける"
                    "時間が短いと、書き手が旧fdを保持したま"
                    "ま遅れて flush した分が読まれずに消える"
                    "（5.2.2 実測: rename の2秒後に旧fd経由"
                    "で書いた行は Rotate_Wait 1 で欠落、5で"
                    "配送）。バッファリングするアプリほど"
                    "遅延が大きい。",
                    "Rotate_Wait を既定の5秒以上に戻す。短く"
                    "する理由があるなら書き手がローテーショ"
                    "ン前に flush/close することを確認する。",
                    FLUENT_TAIL + "（Rotate_Wait）／"
                    + OWN_MEASUREMENT_1530,
                    FLUENT_APPLIES, c.label))
    return f


# --- 2026-12-24 16:30 session rules (F084/F085) ---
# Measured on Fluent Bit 5.2.2 (tail input, file output): a
# Docker JSON partial record (no trailing newline in "log")
# with Docker_Mode_Flush 300 was still undelivered after 9s
# and arrived only on SIGTERM shutdown flush; with 2, with 0
# and unset (documented default 4s) it was delivered within
# the wait, so 0 is not "never flush". After SIGKILL +
# restart with the same tail DB the held partial never
# arrived (the DB offset had already advanced past it), i.e.
# the delay becomes permanent loss on crash. The multiline
# filter behaves the same via flush_ms: a docker partial
# with flush_ms=3600000 was held until shutdown, while
# flush_ms=2000 delivered; flush_ms=0 is rejected at filter
# init ("flush timeout '0' is too low"), and putting the
# parser key flush_timeout on the filter is an unknown
# property that fails filter initialization. Both are loud
# startup failures, reported low like F083's Rotate_Wait 0.
OWN_MEASUREMENT_1630 = ("自社実測（2026-12-24、Fluent Bit 5.2.2 "
                        "実バイナリ再現）")


def _f084_f085_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        name = (c.get("name") or "").lower()
        # F084: multiline filter flush_ms far above the
        # continuation-arrival interval holds the tail
        # record of every group in memory; a crash loses
        # it while the input offset has already advanced.
        if c.kind == "filter" and name == "multiline":
            raw_ft = c.get("flush_timeout")
            if raw_ft is not None:
                f.append(Finding(
                    "F084", "low",
                    "multiline フィルタに flush_timeout は"
                    "書けない（起動時エラー）",
                    "flush_timeout は multiline パーサ側のキーで、"
                    "フィルタ側のキーは flush_ms。フィルタに "
                    "flush_timeout を書くと unknown property "
                    "としてフィルタ初期化に失敗し、Fluent Bit "
                    "が起動しない（5.2.2 実測）。欠落ではなく"
                    "全停止の形で表面化する。",
                    "フィルタ側は flush_ms（ミリ秒）に書き換える。"
                    "パーサ側の Flush_Timeout と単位・置き場所を"
                    "取り違えていないか確認する。",
                    FLUENT_MULTILINE + "（flush_ms）／"
                    + OWN_MEASUREMENT_1630,
                    FLUENT_APPLIES, c.label))
            raw = c.get("flush_ms")
            if raw is not None:
                if _is_placeholder(raw):
                    f.append(Finding(
                        "F084", "info",
                        "multiline フィルタ flush_ms は"
                        "プレースホルダ",
                        "flush_ms はプレースホルダで実効値不明。"
                        "極大値に展開されると各グループの末尾"
                        "レコードが長時間メモリに滞留し、"
                        "クラッシュ時に永久欠落する"
                        "（5.2.2 実測）。展開後の値を確認する"
                        "こと。",
                        "展開後の flush_ms が継続行の到着間隔に"
                        "見合う値（通常は数秒）か確認する。",
                        FLUENT_MULTILINE + "（flush_ms）／"
                        + OWN_MEASUREMENT_1630,
                        FLUENT_APPLIES, c.label))
                else:
                    ms = _to_float(str(raw).strip().strip("\"'"))
                    if ms is not None and ms <= 0:
                        f.append(Finding(
                            "F084", "low",
                            "multiline フィルタ flush_ms 0 は"
                            "起動時エラーになる",
                            f"flush_ms={raw} は 5.2.2 で "
                            "flush timeout '0' is too low "
                            "としてフィルタ初期化に失敗し、"
                            "Fluent Bit が起動しない（実測）。"
                            "「flush しない」設定にはならない。",
                            "flush_ms を継続行の到着間隔に見合う"
                            "正の値（通常は数千ms）にする。",
                            FLUENT_MULTILINE + "（flush_ms）／"
                            + OWN_MEASUREMENT_1630,
                            FLUENT_APPLIES, c.label))
                    elif ms is not None and ms >= 60000:
                        f.append(Finding(
                            "F084",
                            "medium" if ms >= 300000 else "low",
                            "multiline フィルタ flush_ms が極大で"
                            "末尾レコードが滞留する",
                            f"flush_ms={raw}（{ms / 1000:g}秒）。"
                            "後続の開始行が来ないグループの末尾"
                            "レコードは flush_ms 経過まで配送"
                            "されずメモリに滞留する（5.2.2 実測: "
                            "docker partial は flush_ms=3600000 "
                            "で終了時 flush まで未配送、2000 "
                            "では配送）。滞留中にクラッシュ/"
                            "強制終了すると、入力側 offset は"
                            "進んでいるため再起動しても戻らず"
                            "永久欠落になる。アラート遅延の原因"
                            "にもなる。",
                            "flush_ms を継続行の最大到着間隔より"
                            "少し長い程度（通常は数秒）に戻す。"
                            "長い間隔が正当なら、滞留中の末尾が"
                            "クラッシュで消えることを明記する。",
                            FLUENT_MULTILINE + "（flush_ms）／"
                            + OWN_MEASUREMENT_1630,
                            FLUENT_APPLIES, c.label))
        # F085: tail Docker_Mode_Flush far above the 4s
        # default holds split (partial) Docker records;
        # measured permanent loss after SIGKILL + restart.
        if c.kind == "input" and name == "tail" and \
                _truthy(c.get("docker_mode") or ""):
            raw = c.get("docker_mode_flush")
            if raw is not None:
                if _is_placeholder(raw):
                    f.append(Finding(
                        "F085", "info",
                        "Docker_Mode_Flush はプレースホルダ",
                        "Docker_Mode_Flush はプレースホルダで"
                        "実効値不明。極大値に展開されると "
                        "Docker に分割された未完結レコードが"
                        "長時間滞留し、クラッシュ時に永久"
                        "欠落する（5.2.2 実測）。展開後の値を"
                        "確認すること。",
                        "展開後の Docker_Mode_Flush が既定4秒"
                        "前後か確認する。",
                        FLUENT_TAIL + "（Docker_Mode_Flush）／"
                        + OWN_MEASUREMENT_1630,
                        FLUENT_APPLIES, c.label))
                else:
                    secs = _parse_duration_secs(raw)
                    if secs is not None and secs >= 60:
                        f.append(Finding(
                            "F085",
                            "medium" if secs >= 300 else "low",
                            "Docker_Mode_Flush が極大で分割"
                            "レコードが滞留する",
                            f"Docker_Mode_Flush={raw}（既定4秒）。"
                            "改行で終わらない分割レコードはこの"
                            "時間だけ配送されず滞留する（5.2.2 "
                            "実測: 300では9秒待っても未配送で"
                            "終了時 flush でのみ配送、2/0/未設定"
                            "では配送）。滞留中に SIGKILL され"
                            "再起動すると、tail DB の offset は"
                            "進んでいるためそのレコードは二度と"
                            "届かない（実測）。",
                            "Docker_Mode_Flush を既定4秒前後に"
                            "戻す。分割間隔が長い正当な理由が"
                            "あるなら、滞留分のクラッシュ欠落を"
                            "明記するか multiline.parser docker "
                            "方式への移行を検討する。",
                            FLUENT_TAIL + "（Docker_Mode_Flush）／"
                            + OWN_MEASUREMENT_1630,
                            FLUENT_APPLIES, c.label))
    return f


# --- 2026-12-24 17:30 session rule (F086) ---
# Measured on Fluent Bit 5.2.2 (tail + custom regex
# [MULTILINE_PARSER] via Parsers_File, file output): with
# Flush_Timeout 3600000 the first group was delivered when the
# next start line arrived, but the last group was still held
# after 6s and was NOT delivered even on SIGTERM shutdown
# flush (worse than the multiline filter's flush_ms, F084).
# Flush_Timeout 2000 and 0 delivered both groups. After
# SIGKILL + restart with the same tail DB the held group never
# arrived even when a third start line was appended: the DB
# offset had advanced past it, i.e. permanent loss. Bare
# numbers are milliseconds; duration suffixes are accepted
# (4s/1m/3600s all pass --dry-run), matching the documented
# 4s default. Before this session [MULTILINE_PARSER] was not
# parsed at all (the underscore broke the section regex, so
# its Name overwrote the previous component), YAML
# multiline_parsers: was ignored, Parsers_File was not
# followed, and a parsers-only file drew bogus F001/F002/F003
# from the whole-text fallback.
OWN_MEASUREMENT_1730 = ("自社実測（2026-12-24、Fluent Bit 5.2.2 "
                        "実バイナリ再現）")
FLUENT_MULTILINE_PARSING = (
    "https://docs.fluentbit.io/manual/administration/"
    "configuring-fluent-bit/multiline-parsing")


def _flush_timeout_ms(raw):
    """Flush_Timeout value -> milliseconds. Bare = ms (official),
    suffix = Fluent Bit duration (measured 4s/1m accepted)."""
    if raw is None:
        return None
    v = str(raw).strip().strip("\"'")
    m = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)\s*([smhd])?", v,
                     re.IGNORECASE)
    if not m:
        return None
    if m.group(2):
        return _parse_duration_secs(v) * 1000
    return float(m.group(1))


def _f086_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        if c.kind != "multiline_parser":
            continue
        raw = c.get("flush_timeout")
        if raw is None:
            continue
        if _is_placeholder(raw):
            f.append(Finding(
                "F086", "info",
                "multiline パーサ Flush_Timeout はプレースホルダ",
                "Flush_Timeout はプレースホルダで実効値不明。"
                "極大値に展開されると各グループの末尾レコードが"
                "長時間滞留し、終了時 flush でも配送されず、"
                "クラッシュ時は永久欠落する（5.2.2 実測）。"
                "展開後の値を確認すること。",
                "展開後の Flush_Timeout が継続行の到着間隔に"
                "見合う値（既定4秒前後）か確認する。",
                FLUENT_MULTILINE_PARSING + "（flush_timeout）／"
                + OWN_MEASUREMENT_1730,
                FLUENT_APPLIES, c.label))
            continue
        ms = _flush_timeout_ms(raw)
        if ms is not None and ms >= 60000:
            f.append(Finding(
                "F086",
                "medium" if ms >= 300000 else "low",
                "multiline パーサ Flush_Timeout が極大で"
                "末尾レコードが滞留する",
                f"Flush_Timeout={raw}（{ms / 1000:g}秒、既定4秒）。"
                "後続の開始行が来ないグループの末尾レコードは"
                "この時間まで配送されず滞留する（5.2.2 実測: "
                "3600000 では終了時 SIGTERM flush でも未配送、"
                "2000 では配送）。滞留中に SIGKILL され再起動"
                "すると、tail DB の offset は進んでいるため"
                "そのグループは二度と届かない（実測）。"
                "フィルタ側 flush_ms（F084）より終了時に"
                "弱い点に注意。",
                "Flush_Timeout を継続行の最大到着間隔より"
                "少し長い程度（通常は数秒）に戻す。長い間隔が"
                "正当なら、末尾グループが終了・クラッシュで"
                "消えることを明記する。",
                FLUENT_MULTILINE_PARSING + "（flush_timeout）／"
                + OWN_MEASUREMENT_1730,
                FLUENT_APPLIES, c.label))
    return f


# --- 2026-12-24 18:30 session rules (F087-F089) ---
# Measured on Fluent Bit 5.2.2 (tail + custom regex [PARSER]
# via Parsers_File, parser filter, file output):
# - Time_Key naming a capture the Regex does not produce
#   (Time_Key time vs capture ts): no warning at all, the
#   record timestamp silently stays collection time and ts
#   remains a plain string; with the correct Time_Key the
#   2020 log timestamp was promoted as expected.
# - Types naming a field absent from the captures: silent
#   no-op, no warning.
# - Types integer/float conversion failure (code=abc,
#   ratio=abc): silently becomes 0 / 0.0 with no warning,
#   indistinguishable from a real zero. bool failure is
#   different: it warns ("cast error. save as string") and
#   keeps the string, so bool-only Types is not flagged.
# - Skip_Empty_Values defaults to On (official docs): an
#   empty capture (user=) is removed from the record, so
#   "empty" and "absent" become indistinguishable; Off
#   keeps "". Time_Keep also defaults Off (the time field
#   is removed after promotion) but that is the documented
#   promotion path, so it is not ruled on its own.
OWN_MEASUREMENT_1830 = ("自社実測（2026-12-24、Fluent Bit 5.2.2 "
                        "実バイナリ再現）")
FLUENT_CONFIGURING_PARSER = (
    "https://docs.fluentbit.io/manual/data-pipeline/parsers/"
    "configuring-parser")


def _parser_captures(regex):
    return set(re.findall(r"\(\?<([A-Za-z_][\w]*)>", regex)) | \
        set(re.findall(r"\(\?P<([A-Za-z_][\w]*)>", regex))


def _types_entries(raw):
    entries = []
    for tok in re.split(r"[\s,]+", str(raw).strip()):
        if ":" in tok:
            field, _, typ = tok.partition(":")
            if field:
                entries.append((field.strip(chr(34) + chr(39)),
                                typ.strip(chr(34) + chr(39)).lower()))
    return entries


def _f087_f089_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        if c.kind != "parser":
            continue
        fmt = (c.get("format") or "").strip().lower()
        regex = c.get("regex") or ""
        captures = None
        if regex and not _is_placeholder(regex) and \
                fmt in ("", "regex"):
            captures = _parser_captures(regex)
        types_raw = c.get("types")
        # F087: Time_Key / Types referencing a field the
        # regex never captures -- statically decidable, and
        # the binary stays silent (measured).
        if captures is not None:
            time_key = (c.get("time_key") or "").strip().strip(chr(34) + chr(39))
            decode = c.get("decode_field_as") or ""
            if time_key and not _is_placeholder(time_key) and \
                    time_key not in captures and \
                    time_key not in decode.split():
                f.append(Finding(
                    "F087", "medium",
                    "パーサ Time_Key が Regex のキャプチャに無い",
                    f"Time_Key={time_key} だが Regex の名前付き"
                    f"キャプチャは {sorted(captures) or 'なし'}。"
                    "一致するフィールドが無いため時刻は一切抽出"
                    "されず、警告なしに収集時刻が使われ続ける"
                    "（5.2.2 実測: Time_Key の綴り違いで2020年の"
                    "ログ時刻が現在時刻に化けた）。見た目は正常"
                    "なまま全レコードの時刻がずれる。",
                    "Time_Key を Regex のキャプチャ名に合わせる"
                    "（またはキャプチャ名を Time_Key に合わせる）。",
                    FLUENT_CONFIGURING_PARSER + "（time_key）／"
                    + OWN_MEASUREMENT_1830,
                    FLUENT_APPLIES, c.label))
            if types_raw and not _is_placeholder(types_raw):
                absent = [fld for fld, _ in _types_entries(types_raw)
                          if fld not in captures]
                if absent:
                    f.append(Finding(
                        "F087", "low",
                        "パーサ Types の対象フィールドが"
                        "キャプチャに無い",
                        f"Types の {', '.join(absent)} は Regex の"
                        "名前付きキャプチャに無く、型変換は警告"
                        "なしに何もしない（5.2.2 実測）。下流は"
                        "文字列のまま受け取るか、フィールド自体"
                        "が欠落する。",
                        "Types のフィールド名をキャプチャ名に"
                        "合わせるか、不要なら Types から外す。",
                        FLUENT_CONFIGURING_PARSER + "（types）／"
                        + OWN_MEASUREMENT_1830,
                        FLUENT_APPLIES, c.label))
        # F088: Types integer/float conversion failure is
        # silently 0 / 0.0 (measured); bool warns instead.
        if types_raw:
            if _is_placeholder(types_raw):
                f.append(Finding(
                    "F088", "info",
                    "パーサ Types はプレースホルダ",
                    "Types はプレースホルダで実効値不明。"
                    "integer/float 変換に展開される場合、変換"
                    "不能値は警告なしに 0 になる（5.2.2 実測）。"
                    "展開後の値を確認すること。",
                    "展開後の Types と、変換不能値が来た場合の"
                    "扱い（0 化）を確認する。",
                    FLUENT_CONFIGURING_PARSER + "（types）／"
                    + OWN_MEASUREMENT_1830,
                    FLUENT_APPLIES, c.label))
            else:
                numeric = [f"{fld}:{typ}"
                           for fld, typ in _types_entries(types_raw)
                           if typ in ("integer", "float")]
                if numeric:
                    f.append(Finding(
                        "F088", "low",
                        "パーサ Types の数値変換失敗は警告なしに"
                        "0になる",
                        f"Types {', '.join(numeric)}: 変換不能な"
                        "値（例 code=abc、nginx の '-' 等）は"
                        "警告なしに 0 / 0.0 になり、本物の 0 と"
                        "区別できない（5.2.2 実測。bool 変換失敗"
                        "は警告して文字列を保持する点が異なる）。"
                        "集計・課金・アラート閾値が静かに狂う。",
                        "変換不能値が来うるフィールドは Types を"
                        "外して文字列で受け、下流で検証するか、"
                        "0 化を仕様として明記する。",
                        FLUENT_CONFIGURING_PARSER + "（types）／"
                        + OWN_MEASUREMENT_1830,
                        FLUENT_APPLIES, c.label))
        # F089: Skip_Empty_Values defaults On; empty captures
        # vanish from the record (measured).
        skip = c.get("skip_empty_values")
        if skip is None:
            f.append(Finding(
                "F089", "info",
                "パーサ Skip_Empty_Values 未指定（既定 On で"
                "空フィールドが消える）",
                "Skip_Empty_Values の既定は On（公式）で、空の"
                "キャプチャ（user= 等）はレコードから除去され、"
                "「空」と「欠落」が区別できなくなる（5.2.2 "
                "実測。Off では空文字列が残る）。下流のスキーマ"
                "や grep Regex がフィールド存在を前提にすると"
                "静かに外れる。",
                "空と欠落を区別したいなら Skip_Empty_Values "
                "Off を明示する。区別不要なら On を明示して"
                "意図を残す。",
                FLUENT_CONFIGURING_PARSER
                + "（skip_empty_values）／" + OWN_MEASUREMENT_1830,
                FLUENT_APPLIES, c.label))
        elif _is_placeholder(skip):
            f.append(Finding(
                "F089", "info",
                "パーサ Skip_Empty_Values はプレースホルダ",
                "Skip_Empty_Values はプレースホルダで実効値"
                "不明。On に展開されると空キャプチャがレコード"
                "から消える（既定も On、5.2.2 実測）。",
                "展開後の値を確認し、空と欠落の区別が要るなら"
                "Off にする。",
                FLUENT_CONFIGURING_PARSER
                + "（skip_empty_values）／" + OWN_MEASUREMENT_1830,
                FLUENT_APPLIES, c.label))
        elif _truthy(skip):
            f.append(Finding(
                "F089", "low",
                "パーサ Skip_Empty_Values On（空フィールドが"
                "消える）",
                "Skip_Empty_Values On では空のキャプチャ"
                "（user= 等）がレコードから除去され、「空」と"
                "「欠落」が区別できなくなる（5.2.2 実測）。"
                "意図的なら問題ないが、下流がフィールド存在を"
                "前提にすると静かに外れる。",
                "空と欠落を区別したいなら Off にする。"
                "意図的なら抑制設定に理由を残す。",
                FLUENT_CONFIGURING_PARSER
                + "（skip_empty_values）／" + OWN_MEASUREMENT_1830,
                FLUENT_APPLIES, c.label))
    return f


# --- 2026-12-24 19:30 session rules (F090-F092) ---
# Measured on Fluent Bit 5.2.2 (tail + custom [PARSER] via
# Parsers_File, parser filter, file output):
# - F090: an unanchored regex is a search, not a full match:
#   Regex (?<user>\S+) on "alice SECRET-TAIL" delivered only
#   {"user":"alice"} -- the tail text was discarded with no
#   warning (Preserve_Key On kept the raw log field; the
#   anchored ^...(?<msg>.*)$ form kept everything). A regex
#   that does not match at all passes the record through raw
#   with no failure marker, also silently.
# - F091: Time_Format without %z/%Z is interpreted as UTC
#   regardless of the process TZ: "2020-06-01 12:00:00" gave
#   epoch 1591012800 (12:00 UTC) under both TZ=Asia/Tokyo and
#   TZ=UTC. A JST log therefore lands 9h in the future with
#   no warning; Time_Offset / Time_Zone /
#   Time_System_Timezone are the explicit alternatives.
# - F092: logfmt bare keys are kept as true by default
#   (level=info barekey -> {"barekey":true}); with
#   Logfmt_No_Bare_Keys On the whole line fails to parse and
#   passes through raw, losing every structured field, with
#   no warning.
OWN_MEASUREMENT_1930 = ("自社実測（2026-12-24、Fluent Bit 5.2.2 "
                        "実バイナリ再現）")


def _regex_anchored(regex):
    """(start_ok, end_ok) for a parser Regex. A leading .* or
    trailing .* captures the rest, so it counts as anchored."""
    r = regex.strip().strip(chr(34) + chr(39))
    start_ok = r.startswith(("^", r"\A", ".*", ".+")) or \
        re.match(r"\(\?P?<[^>]+>\.\*", r) is not None
    end_ok = r.endswith(("$", r"\z", r"\Z")) or \
        re.search(r"\.\*\)?$", r) is not None or \
        re.search(r"\.\+\)?$", r) is not None
    return start_ok, end_ok


def _f090_f092_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        if c.kind != "parser":
            continue
        fmt = (c.get("format") or "").strip().lower()
        regex = c.get("regex") or ""
        # F090: unanchored regex silently discards the text
        # outside the match (measured).
        if regex and fmt in ("", "regex"):
            if _is_placeholder(regex):
                f.append(Finding(
                    "F090", "info",
                    "パーサ Regex はプレースホルダ",
                    "Regex はプレースホルダで実効値不明。"
                    "アンカー（^ と $）が無い形に展開されると、"
                    "マッチ範囲外のテキストは警告なしに破棄"
                    "される（5.2.2 実測）。展開後の値を確認"
                    "すること。",
                    "展開後の Regex が ^...$ で全体を捕捉する"
                    "か確認する。",
                    FLUENT_CONFIGURING_PARSER + "（regex）／"
                    + OWN_MEASUREMENT_1930,
                    FLUENT_APPLIES, c.label))
            else:
                start_ok, end_ok = _regex_anchored(regex)
                if not (start_ok and end_ok):
                    missing = []
                    if not start_ok:
                        missing.append("先頭の ^")
                    if not end_ok:
                        missing.append("末尾の $")
                    f.append(Finding(
                        "F090",
                        "medium" if len(missing) == 2 else "low",
                        "パーサ Regex にアンカーが無く範囲外"
                        "テキストが破棄される",
                        f"Regex に {' と '.join(missing)} が無い。"
                        "Fluent Bit の regex パーサは全体一致では"
                        "なく検索であり、マッチ範囲外のテキスト"
                        "は警告なしに破棄される（5.2.2 実測: "
                        "Regex (?<user>\\S+) は末尾テキストを"
                        "捨てて user だけを配送した）。parser "
                        "フィルタの Preserve_Key が既定 Off の"
                        "ままなら原文も残らない。意図的な部分"
                        "抽出なら問題ないが、行の残りが消える"
                        "ことは設定からは読み取れない。",
                        "全体を捕捉するなら ^...$（末尾は "
                        "(?<message>.*)$ 等）にする。部分抽出が"
                        "意図的なら Preserve_Key On で原文を"
                        "残すか、抑制設定に理由を残す。",
                        FLUENT_CONFIGURING_PARSER + "（regex）／"
                        + OWN_MEASUREMENT_1930,
                        FLUENT_APPLIES, c.label))
        # F091: Time_Format with no timezone is read as UTC
        # whatever TZ says (measured).
        time_key = (c.get("time_key") or "").strip()
        time_format = (c.get("time_format") or "").strip()
        if time_key and time_format:
            if _is_placeholder(time_format):
                f.append(Finding(
                    "F091", "info",
                    "パーサ Time_Format はプレースホルダ",
                    "Time_Format はプレースホルダで実効値不明。"
                    "タイムゾーン（%z 等）を含まない形に展開"
                    "されると、時刻はプロセスの TZ によらず"
                    "UTC として解釈される（5.2.2 実測）。",
                    "展開後の Time_Format に %z が含まれるか、"
                    "Time_Offset 等で前提が明示されているか"
                    "確認する。",
                    FLUENT_CONFIGURING_PARSER
                    + "（time_format）／" + OWN_MEASUREMENT_1930,
                    FLUENT_APPLIES, c.label))
            elif "%z" not in time_format and \
                    "%Z" not in time_format and \
                    "%s" not in time_format and \
                    not time_format.rstrip(chr(34) + chr(39))\
                    .endswith("Z") and \
                    not c.get("time_offset") and \
                    not c.get("time_zone") and \
                    not _truthy(c.get("time_system_timezone")
                                or ""):
                f.append(Finding(
                    "F091", "low",
                    "パーサ Time_Format にタイムゾーンが無く"
                    "UTC として解釈される",
                    f"Time_Format={time_format} に %z/%Z が無く、"
                    "Time_Offset / Time_Zone / "
                    "Time_System_Timezone も無い。この場合時刻"
                    "はプロセスの TZ によらず UTC として解釈"
                    "される（5.2.2 実測: TZ=Asia/Tokyo でも "
                    "12:00 のログが 12:00 UTC の epoch になった）。"
                    "元ログが JST 等なら全レコードの時刻が静か"
                    "にずれ、検索窓・インデックス日付・保持"
                    "期限判定を誤らせる。元ログが本当に UTC "
                    "なら正常だが、その前提が設定に書かれて"
                    "いない。",
                    "元ログのタイムゾーンを Time_Offset +0900 "
                    "等で明示するか、Time_Format に %z を含め"
                    "る。UTC 前提なら末尾 Z や Time_Offset "
                    "+0000 で明記する。",
                    FLUENT_CONFIGURING_PARSER
                    + "（time_format）／" + OWN_MEASUREMENT_1930,
                    FLUENT_APPLIES, c.label))
        # F092: Logfmt_No_Bare_Keys On makes any line with a
        # bare key fail wholesale and pass through raw
        # (measured); the default keeps bare keys as true.
        if fmt == "logfmt":
            nobare = c.get("logfmt_no_bare_keys")
            if nobare is not None and _is_placeholder(nobare):
                f.append(Finding(
                    "F092", "info",
                    "パーサ Logfmt_No_Bare_Keys は"
                    "プレースホルダ",
                    "Logfmt_No_Bare_Keys はプレースホルダで"
                    "実効値不明。On に展開されると、値のない"
                    "キー（bare key）を含む行は全体がパース"
                    "失敗し、構造化フィールドを全て失って原文"
                    "のまま素通りする（5.2.2 実測）。",
                    "展開後の値を確認し、bare key を含む行が"
                    "来うるなら Off（既定、bare key は true "
                    "として保持される）にする。",
                    FLUENT_CONFIGURING_PARSER
                    + "（logfmt_no_bare_keys）／"
                    + OWN_MEASUREMENT_1930,
                    FLUENT_APPLIES, c.label))
            elif nobare is not None and _truthy(nobare):
                f.append(Finding(
                    "F092", "low",
                    "パーサ Logfmt_No_Bare_Keys On（bare key "
                    "を含む行が丸ごと素通りする）",
                    "Logfmt_No_Bare_Keys On では、値のないキー"
                    "（例 level=info barekey msg=x の barekey）"
                    "を含む行は全体がパース失敗し、警告なしに"
                    "原文のまま素通りして構造化フィールドを"
                    "全て失う（5.2.2 実測。既定 Off では bare "
                    "key は true として保持され、他の"
                    "フィールドも通常どおり取れる）。下流の "
                    "grep や出力条件が構造化フィールドを前提"
                    "にすると、その行だけ静かに落ちる。",
                    "bare key が来うるなら Off に戻す。厳密化"
                    "が意図的なら、パース失敗行の受け皿"
                    "（原文フィールド前提の出力等）と抑制設定"
                    "の理由を用意する。",
                    FLUENT_CONFIGURING_PARSER
                    + "（logfmt_no_bare_keys）／"
                    + OWN_MEASUREMENT_1930,
                    FLUENT_APPLIES, c.label))
    return f


# --- 2026-12-24 20:30 session rules (V056/V057, F093/F094) ---
# Measured on the real binaries (Vector 0.64.0 / Fluent Bit
# 5.2.2):
# - V056: template confinement (0.57+). A routing template
#   with no literal prefix fails validate/startup: file.path
#   "{{ .tenant }}.log", kafka.topic "{{ .t }}",
#   aws_s3.key_prefix "{{ .t }}/", loki.tenant_id and
#   aws_cloudwatch_logs.group_name all rejected on 0.64.0,
#   while cloudwatch stream_name (exempt since 0.58) and
#   loki label values pass. With a prefix, a rendered path
#   escaping the base ("../escape") is dropped at runtime
#   with error_type="confinement_failed"; "a/b" subdirs are
#   allowed. file.path accepts base_dir instead of a prefix.
# - V057: dangerously_allow_unconfined_template_resolution
#   true makes the no-prefix kafka topic validate again: it
#   disables both startup and runtime confinement for every
#   templated field of the sink (official 0.57 notes), so a
#   log producer who controls a field can route/write
#   outside the intended boundary.
# - F093: [PARSER] Time_Key without Time_Format does
#   nothing: {"ts":"2020-06-01T12:00:00.000Z"} kept the ts
#   field and got the ingest time as event time, no warning.
# - F094: Time_Format without Time_Key targets the field
#   literally named "time" and deletes it (Time_Keep
#   default Off): {"time":...} became epoch 1591012800 with
#   the field gone, while {"ts":...} was untouched.
OWN_MEASUREMENT_2030 = ("自社実測（2026-12-24、Vector 0.64.0 / "
                        "Fluent Bit 5.2.2 実バイナリ再現）")
VECTOR_CONFINEMENT = "https://vector.dev/releases/0.57.0/"

# Routing fields confirmed confined on 0.64.0 by validate
# (this session) or the official 0.57/0.58 release notes.
# Exempt since 0.58 and deliberately absent: cloudwatch
# stream_name, loki label/structured-metadata values,
# gcp_stackdriver label values.
# Extended 2026-12-24 21:30 by validate on 0.64.0: the
# confinement rejection also fires for azure_blob.blob_prefix,
# gcp_cloud_storage.key_prefix, http.uri and http
# request.headers.*, nats.subject, mqtt.topic,
# clickhouse.database/table, splunk_hec_logs
# index/source/sourcetype, elasticsearch/opensearch
# bulk.index, redis.key, amqp.exchange/routing_key,
# pulsar.topic, humio_logs.index, greptimedb_logs.table,
# aws_s3.ssekms_key_id, opentelemetry protocol.uri and loki
# label KEYS (values exempt since 0.58). Measured NOT
# confined: azure_blob.container_name, aws_s3.bucket,
# aws_kinesis_streams.stream_name, aws_sqs.queue_url,
# axiom.dataset, elasticsearch data_stream.dataset (0.62
# composite-name relaxation).
_V056_CONFINED_FIELDS = {
    "file": ("path",),
    "kafka": ("topic",),
    "aws_s3": ("key_prefix", "ssekms_key_id"),
    "loki": ("tenant_id",),
    "aws_cloudwatch_logs": ("group_name",),
    "azure_blob": ("blob_prefix",),
    "gcp_cloud_storage": ("key_prefix",),
    "http": ("uri",),
    "nats": ("subject",),
    "mqtt": ("topic",),
    "clickhouse": ("database", "table"),
    "splunk_hec_logs": ("index", "source", "sourcetype"),
    "elasticsearch": ("bulk.index",),
    "opensearch": ("bulk.index",),
    "redis": ("key",),
    "amqp": ("exchange", "routing_key"),
    "pulsar": ("topic",),
    "humio_logs": ("index",),
    "greptimedb_logs": ("table", "dbname"),
    "opentelemetry": ("protocol.uri", "uri"),
    # Extended 2026-12-24 22:30 by validate on 0.64.0:
    # webhdfs.prefix (root is NOT confined), doris
    # database/table, gcp_stackdriver_logs.log_id (labels
    # exempt since 0.58), greptimedb_logs.dbname,
    # humio_metrics.index, splunk_hec_metrics
    # index/source/sourcetype, axiom.org_id (dataset is
    # NOT confined). Measured NOT confined this session:
    # prometheus_remote_write request headers, elasticsearch
    # pipeline, clickhouse auth user, influxdb_logs bucket,
    # aws_kinesis_firehose stream_name, splunk default_token,
    # http auth user.
    "webhdfs": ("prefix",),
    "doris": ("database", "table"),
    "gcp_stackdriver_logs": ("log_id",),
    "humio_metrics": ("index",),
    "splunk_hec_metrics": ("index", "source", "sourcetype"),
    "axiom": ("org_id",),
}


def _is_helm_placeholder(value) -> bool:
    v = str(value)
    return ("${" in v or ".Values" in v or ".Chart" in v
            or "{{-" in v or "{{ include" in v)


def _v056_v057_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        if c.kind != "sink":
            continue
        ctype = (c.get("type") or "").strip().lower()
        opt_out_raw = c.get(
            "dangerously_allow_unconfined_template_resolution")
        opt_out = opt_out_raw is not None and _truthy(opt_out_raw)
        templated = [k for k, v in c.props.items()
                     if isinstance(v, str) and "{{" in v
                     and not _is_helm_placeholder(v)]
        # V057: the opt-out disables startup and runtime
        # confinement for the whole sink (measured: the
        # no-prefix kafka topic validates again). Only flag
        # when a templated field actually exists to unconfine.
        if opt_out and templated:
            f.append(Finding(
                "V057", "low",
                "dangerously_allow_unconfined_template_"
                "resolution が有効でテンプレート境界が無い",
                "この sink は dangerously_allow_unconfined_"
                "template_resolution: true で、0.57 以降の "
                "template confinement（起動時の接頭辞検証と"
                "実行時の境界外 drop の両方）を sink 全体の"
                "テンプレート項目について無効化している"
                "（0.64.0 実測: 接頭辞なし kafka topic が "
                "validate を通過した）。イベント項目を制御"
                "できるログ生産者がいれば、意図した境界の"
                "外のパス／トピック／キーへ書ける。移行期の"
                "一時措置なら期限を決めること。",
                "テンプレートに静的接頭辞を付ける（file は "
                "base_dir でも可）か、対象項目を 0.58 以降の"
                "免除項目（cloudwatch stream_name、loki "
                "ラベル値等）に寄せて opt-out を外す。残す"
                "場合は vector_security_confinement_disabled "
                "メトリクスと理由を運用記録に残す。",
                VECTOR_CONFINEMENT + "／" + OWN_MEASUREMENT_2030,
                VECTOR_APPLIES, c.label))
        # V056: confined routing field whose template starts
        # with {{ has no literal prefix: 0.57+ refuses to
        # start; older versions accept it and the field value
        # alone decides the destination.
        if opt_out:
            continue
        fields = list(_V056_CONFINED_FIELDS.get(ctype, ()))
        if ctype == "loki":
            fields += [k for k in c.props
                       if k.startswith(("labels.",
                                        "structured_metadata."))
                       and "{{" in k.split(".", 1)[1]]
        if ctype == "http":
            fields += [k for k in c.props
                       if k.startswith("request.headers.")]
        for field in fields:
            # A loki label KEY template is confined as a key:
            # the template text is in the prop name itself.
            if ctype == "loki" and "{{" in field:
                key_part = field.split(".", 1)[1]
                raw = key_part if key_part.startswith(
                    "{{") else None
            else:
                raw = c.get(field)
            if raw is None:
                continue
            val = str(raw).strip().strip("\"'")
            if "{{" not in val:
                continue
            if ctype == "file" and c.get("base_dir"):
                continue
            if _is_helm_placeholder(val):
                f.append(Finding(
                    "V056", "info",
                    f"{field} はプレースホルダで接頭辞不明",
                    f"{field}={val} はプレースホルダで実効値"
                    "不明。接頭辞なしテンプレート（{{ ... }} "
                    "始まり）に展開されると、Vector 0.57 以降"
                    "は template confinement で起動／validate "
                    "に失敗する（0.64.0 実測）。",
                    "展開後の値に静的接頭辞があるか確認する"
                    "（file.path は base_dir でも可）。",
                    VECTOR_CONFINEMENT + "／"
                    + OWN_MEASUREMENT_2030,
                    VECTOR_APPLIES, c.label))
            elif val.startswith("{{"):
                f.append(Finding(
                    "V056", "medium",
                    f"{field} テンプレートに接頭辞が無く "
                    "0.57+ で起動失敗する",
                    f"{field}={val} はイベント項目参照から"
                    "始まり、静的接頭辞が無い。Vector 0.57 "
                    "以降の template confinement ではこの形"
                    "は起動／validate で拒否される（0.64.0 "
                    "実測: file.path / kafka.topic / "
                    "aws_s3.key_prefix / loki.tenant_id / "
                    "aws_cloudwatch_logs.group_name で確認。"
                    "cloudwatch stream_name と loki ラベル"
                    "値は 0.58 以降免除）。0.56 以前では起動"
                    "する代わりに項目値だけで配送先が決まり、"
                    "境界外へ書ける。接頭辞があっても、"
                    "レンダリング結果が境界外に出たイベント"
                    "は実行時に confinement_failed で drop "
                    "される（../escape で実測）ため、"
                    "component_errors_total の監視も要る。",
                    "静的接頭辞を付ける（例 logs-{{ ... }}、"
                    "file.path は base_dir 明示でも可）。"
                    "dangerously_allow_unconfined_template_"
                    "resolution での回避は境界そのものを"
                    "外すので最終手段にする。",
                    VECTOR_CONFINEMENT + "／"
                    + OWN_MEASUREMENT_2030,
                    VECTOR_APPLIES, c.label))
    return f


def _f093_f094_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        if c.kind != "parser":
            continue
        time_key = (c.get("time_key") or "").strip()
        time_format = (c.get("time_format") or "").strip()
        # F093: Time_Key alone is a no-op (measured).
        if time_key and not time_format:
            if _is_placeholder(time_key):
                sev, title = "info", (
                    "パーサ Time_Key はプレースホルダで "
                    "Time_Format が無い")
            else:
                sev, title = "low", (
                    "パーサ Time_Key のみで Time_Format が"
                    "無く時刻抽出が効かない")
            f.append(Finding(
                "F093", sev, title,
                f"Time_Key={time_key} があるのに Time_Format "
                "が無い。この組み合わせでは時刻抽出そのもの"
                "が丸ごとスキップされる（5.2.2 実測: "
                "ts=2020-06-01T12:00:00.000Z のレコードは "
                "ts 項目を残したまま取り込み時刻がイベント"
                "時刻になり、警告も出なかった）。元ログの"
                "時刻で検索・保持判定をしているつもりでも、"
                "実際は到着時刻で並ぶ。遅延配送・再送・"
                "バックフィルで時刻が静かにずれる。",
                "Time_Key の形式に合う Time_Format を明示"
                "する。取り込み時刻でよいなら Time_Key を"
                "外して意図を明確にする。",
                FLUENT_CONFIGURING_PARSER + "（time_key）／"
                + OWN_MEASUREMENT_2030,
                FLUENT_APPLIES, c.label))
        # F094: Time_Format alone targets the literal "time"
        # field and deletes it (measured).
        if time_format and not time_key:
            if _is_placeholder(time_format):
                sev, title = "info", (
                    "パーサ Time_Format はプレースホルダで "
                    "Time_Key が無い")
            else:
                sev, title = "low", (
                    "パーサ Time_Format のみで対象は既定の "
                    "time 項目になる")
            f.append(Finding(
                "F094", sev, title,
                f"Time_Format={time_format} があるのに "
                "Time_Key が無い。この場合対象は既定で "
                "time という名前の項目になり、解釈できた"
                "レコードでは time 項目が削除されてイベン"
                "ト時刻になる（5.2.2 実測: time=2020-06-"
                "01T12:00:00.000Z は epoch 1591012800 に"
                "なり項目は消えた。ts という名前の項目は"
                "対象外で取り込み時刻のままだった）。"
                "意図した項目名が time でないと時刻抽出は"
                "効かず、逆に偶然 time 項目があると勝手に"
                "イベント時刻化して消える。",
                "対象項目を Time_Key で明示する。time 項目"
                "が対象で正しい場合も Time_Key time と"
                "書いて前提を残す。項目を残したいなら "
                "Time_Keep On を併記する。",
                FLUENT_CONFIGURING_PARSER + "（time_format）／"
                + OWN_MEASUREMENT_2030,
                FLUENT_APPLIES, c.label))
    return f


# --- 2026-12-24 21:30 session rules (F095-F100) ---
# Measured on Fluent Bit 5.2.2 (tail + custom [PARSER] via
# Parsers_File, parser filter, stdout json_lines):
# - F095: Time_Strict Off drops records whose time does not
#   parse ("log event encoder error : -4", record gone);
#   default and On keep them with ingest time + warning.
#   Trailing garbage after a valid prefix parses either way.
# - F096: Time_Zone combined with Time_Offset or
#   Time_System_Timezone aborts startup ("time_zone cannot
#   be combined with ...").
# - F097: a year-less Time_Format fills in the CURRENT year
#   (%m-%d 12:00 in Dec 2026 -> 2026-06-01 epoch).
# - F098: Decode_Field json <field> expands the inner object
#   at top level and inner keys silently overwrite outer
#   ones (outer level=outer became level=inner).
# - F099: Format json + Decode_Field_As escaped double-
#   unescapes: C:\\temp\\file became C:<TAB>emp<FF>ile and a
#   literal \\u0041 became u0041.
# - F100: Time_Offset is dead when Time_Format carries %z
#   (offset ignored) and when Time_System_Timezone is On
#   (system zone wins, measured under TZ=UTC).
OWN_MEASUREMENT_2130 = ("自社実測（2026-12-24、Fluent Bit 5.2.2 "
                        "実バイナリ再現）")


def _f095_f100_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        if c.kind != "parser":
            continue
        fmt = (c.get("format") or "").strip().lower()
        time_key = (c.get("time_key") or "").strip()
        time_format = (c.get("time_format") or "").strip()
        time_offset = c.get("time_offset")
        time_zone = c.get("time_zone")
        systz = c.get("time_system_timezone")
        systz_on = systz is not None and _truthy(systz)
        src = FLUENT_CONFIGURING_PARSER
        # F095: explicit Time_Strict Off drops unparseable
        # time records entirely (measured).
        strict = c.get("time_strict")
        if strict is not None and time_format:
            if _is_placeholder(strict):
                f.append(Finding(
                    "F095", "info",
                    "パーサ Time_Strict はプレースホルダ",
                    "Time_Strict はプレースホルダで実効値不明。"
                    "Off に展開されると、Time_Format で解釈"
                    "できない時刻のレコードは encoder error "
                    "で丸ごと破棄される（5.2.2 実測。既定と "
                    "On では取り込み時刻で配送され警告が"
                    "出る）。",
                    "展開後の値を確認し、時刻不良レコードを"
                    "残したいなら On（または未指定）にする。",
                    src + "（time_strict）／"
                    + OWN_MEASUREMENT_2130,
                    FLUENT_APPLIES, c.label))
            elif not _truthy(strict):
                f.append(Finding(
                    "F095", "medium",
                    "パーサ Time_Strict Off（時刻解釈失敗"
                    "レコードが丸ごと破棄される）",
                    "Time_Strict Off では、Time_Format で"
                    "解釈できない時刻値を持つレコードは "
                    "log event encoder error で破棄され、"
                    "配送されない（5.2.2 実測。既定と On "
                    "では同じレコードが取り込み時刻で配送"
                    "され、警告ログも出る）。「緩く読む」"
                    "つもりの Off が、実際は不良時刻の行"
                    "だけを静かに落とす。末尾ゴミ付きの"
                    "時刻は Off でも On でも前方一致で"
                    "読めるため、厳密化の効果もない。",
                    "Time_Strict On にするか行自体を外す"
                    "（既定が保持側）。不良時刻を落とすのが"
                    "意図的なら抑制設定に理由を残し、"
                    "encoder error の監視を用意する。",
                    src + "（time_strict）／"
                    + OWN_MEASUREMENT_2130,
                    FLUENT_APPLIES, c.label))
        # F096: Time_Zone cannot combine with Time_Offset /
        # Time_System_Timezone: startup abort (measured).
        if time_zone and (time_offset or systz_on):
            combo = ("Time_Offset" if time_offset
                     else "Time_System_Timezone")
            placeholder = (_is_placeholder(time_zone) or
                           (time_offset and
                            _is_placeholder(time_offset)) or
                           (systz and _is_placeholder(systz)))
            f.append(Finding(
                "F096", "info" if placeholder else "medium",
                f"パーサ Time_Zone と {combo} の併用"
                "（起動失敗）",
                f"Time_Zone と {combo} が併記されている。"
                "Fluent Bit はこの組み合わせを起動時に"
                "拒否する（5.2.2 実測: time_zone cannot "
                "be combined with ... で設定読み込み"
                "中止）。どちらか一方のつもりで残した"
                "行が、パイプライン全体を止める。",
                "タイムゾーン指定を1つに絞る（固定"
                "オフセットなら Time_Offset、IANA 名なら "
                "Time_Zone、ホスト依存でよいなら "
                "Time_System_Timezone）。",
                src + "（time_zone）／" + OWN_MEASUREMENT_2130,
                FLUENT_APPLIES, c.label))
        # F097: year-less Time_Format fills the current year.
        if time_key and time_format and \
                not _is_placeholder(time_format) and \
                "%Y" not in time_format and \
                "%y" not in time_format and \
                "%G" not in time_format and \
                "%s" not in time_format and \
                ("%" in time_format):
            f.append(Finding(
                "F097", "low",
                "パーサ Time_Format に年が無く当年で"
                "補完される",
                f"Time_Format={time_format} に年（%Y/%y）"
                "が無い。不足する年は解析時点の当年で"
                "補完される（5.2.2 実測: 2026年12月に "
                "06-01 12:00:00 が 2026-06-01 の epoch に"
                "なった）。年末年始を跨ぐ遅延配送・再送・"
                "バックフィルでは、前年のログが今年の"
                "日付に化けて検索窓と保持判定を誤らせる。",
                "生産者側に年を含めるか、年なし形式は"
                "年跨ぎでずれる前提を運用記録と抑制"
                "設定の理由に残す。",
                src + "（time_format）／"
                + OWN_MEASUREMENT_2130,
                FLUENT_APPLIES, c.label))
        # F098: Decode_Field json expands at top level;
        # inner keys overwrite outer ones (measured).
        for raw in _prop_values(c, "decode_field"):
            toks = raw.split()
            if not toks:
                continue
            if _is_placeholder(raw):
                f.append(Finding(
                    "F098", "info",
                    "パーサ Decode_Field はプレースホルダ",
                    "Decode_Field はプレースホルダで実効値"
                    "不明。json 展開に展開されると、内側の"
                    "キーが外側の同名キーを警告なしに"
                    "上書きする（5.2.2 実測）。",
                    "展開後の値を確認し、衝突が困るなら "
                    "Decode_Field_As でネスト化する。",
                    src + "（decode_field）／"
                    + OWN_MEASUREMENT_2130,
                    FLUENT_APPLIES, c.label))
            elif toks[0].lower() == "json":
                field = toks[1] if len(toks) > 1 else "?"
                f.append(Finding(
                    "F098", "low",
                    "パーサ Decode_Field json の展開が外側"
                    "キーを上書きする",
                    f"Decode_Field json {field} は内側 JSON "
                    "をトップレベルへ展開し、同名キーは"
                    "内側が警告なしに勝つ（5.2.2 実測: "
                    "外側 level=outer が内側 level=inner "
                    "に置き換わった）。level / time / "
                    "service 等の汎用名が内側にあると、"
                    "外側の意味が静かに消え、下流の条件"
                    "分岐やアラートが誤る。",
                    "衝突しうるなら Decode_Field_As json "
                    f"{field} でネスト化するか、展開前に "
                    "modify フィルタで外側キーを退避する。",
                    src + "（decode_field）／"
                    + OWN_MEASUREMENT_2130,
                    FLUENT_APPLIES, c.label))
        # F099: Format json already unescaped once; an
        # escaped decoder unescapes again and destroys
        # literal backslashes (measured).
        if fmt == "json":
            for raw in _prop_values(c, "decode_field_as"):
                toks = raw.split()
                if toks and toks[0].lower() == "escaped":
                    field = toks[1] if len(toks) > 1 else "?"
                    f.append(Finding(
                        "F099", "low",
                        "パーサ Format json と Decode_Field_As "
                        "escaped の二重アンエスケープ",
                        f"Format json で既に解かれた文字列に "
                        f"Decode_Field_As escaped {field} を"
                        "重ねると、正当なバックスラッシュが"
                        "制御文字化・欠落する（5.2.2 実測: "
                        "C:\\temp\\file がタブとフォーム"
                        "フィード入りに化け、リテラルな "
                        "\\u0041 は u0041 になった）。警告は"
                        "出ない。二重エンコードされた入力が"
                        "本当に対象なら正当だが、通常の JSON "
                        "ログでは本文破壊になる。",
                        "入力が二重エンコードでないなら "
                        "escaped 行を外す。必要な場合は対象"
                        "フィールドと理由を抑制設定に残す。",
                        src + "（decode_field_as）／"
                        + OWN_MEASUREMENT_2130,
                        FLUENT_APPLIES, c.label))
        # F100: Time_Offset is silently dead next to %z in
        # the format or Time_System_Timezone On (measured).
        if time_offset and not _is_placeholder(time_offset):
            dead = None
            if time_format and ("%z" in time_format or
                                "%Z" in time_format):
                dead = ("Time_Format の %z/%Z が優先され、"
                        "Time_Offset は無視される")
            elif systz_on:
                dead = ("Time_System_Timezone が優先され、"
                        "Time_Offset は無視される（ホストの "
                        "TZ 次第で時刻が変わる）")
            if dead:
                f.append(Finding(
                    "F100", "low",
                    "パーサ Time_Offset が効かない組み合わせ",
                    f"Time_Offset={time_offset} があるが、"
                    f"{dead}（5.2.2 実測）。固定オフセット"
                    "で読んでいるつもりでも実際は別の"
                    "前提で解釈され、時刻ずれの原因調査"
                    "を誤らせる。",
                    "前提を1つに絞る（%z を含む形式なら "
                    "Time_Offset を外す。固定オフセットが"
                    "正なら Time_System_Timezone を外す）。",
                    src + "（time_offset）／"
                    + OWN_MEASUREMENT_2130,
                    FLUENT_APPLIES, c.label))
    return f


def _audit_vector_components(comps, global_ack: bool,
                             global_ack_bool: bool = False,
                             wildcard_relaxed: bool = False) -> list[Finding]:
    f: list[Finding] = []
    # Inputs that consume a remap's .dropped port (exact or wildcard), so
    # V016 does not flag a DLQ that is actually wired. An unwired
    # reroute_dropped port is V013's finding, not V016's.
    dropped_consumers = []
    for c in comps:
        if c.kind in ("transform", "sink"):
            dropped_consumers.extend(_vector_inputs(c) or [])
    for c in comps:
        if c.props.get("_duplicate_definition") or \
                c.props.get("_duplicate_key"):
            f.append(Finding(
                "G002", "high",
                "コンポーネント／キーの重複定義（Vector が読み込み拒否）",
                "同じコンポーネント名または同じキーが1つの設定内に"
                "複数回定義されている。Vector 0.64.0 の validate は "
                "duplicate entry として読み込みを拒否する（実測、"
                "終了コード78）ため、この設定はそのままでは起動"
                "しない。定義をマージして監査すると、安全な前定義が"
                "危険な後定義を隠して「問題なし」に見えるため、"
                "監査不完全として high にする。",
                "重複した定義を1つに統合し、意図した値だけを残して"
                "から再監査する。",
                OWN_MEASUREMENT_DUP, "Vector 0.64（実測）", c.label))
    for c in comps:
        if c.props.get("_merge_unresolved"):
            f.append(Finding(
                "G002", "high",
                "未解決の YAML アンカー参照（Vector が読み込み拒否）",
                "アンカー *" + c.props["_merge_unresolved"] + " が設定内の"
                "どこにも定義されていない。Vector 0.64.0 の validate は"
                " unknown anchor として読み込みを拒否する（2026-12-23"
                "実測）ため、この設定はそのままでは起動しない。継承値を"
                "不明として info に格下げすると、起動しない設定が"
                "「問題なし」に見えるため監査不完全として high にする。",
                "アンカー定義を追加するか、参照を実値に書き換えてから"
                "再監査する。",
                OWN_MEASUREMENT_064, "Vector 0.64（実測）", c.label))
    if global_ack_bool:
        f.append(Finding("V011", "medium", "acknowledgements の bool 省略記法",
                         "global の acknowledgements = true/false は Vector 0.64.0 で読み込み時に拒否される（validate 終了コード78、Expected object、2026-12-23 実測）。アップグレードでパイプライン自体が起動しなくなる。",
                         "acknowledgements.enabled = true/false のオブジェクト形式に書き換える。単に削除すると配送確認の意図が消える。",
                         OWN_MEASUREMENT_064, "Vector 0.64（実測）", "acknowledgements"))
    f.extend(_v051_v052_findings(comps))
    f.extend(_v053_v055_findings(comps))
    f.extend(_v056_v057_findings(comps))
    f.extend(_v058_v059_findings(comps))
    f.extend(_v060_v065_findings(comps))
    f.extend(_v066_v068_findings(comps))
    f.extend(_v069_v072_findings(comps))
    f.extend(_v073_v076_findings(comps))
    f.extend(_v077_v082_findings(comps))
    f.extend(_v083_v088_findings(comps))
    f.extend(_v089_v094_findings(comps))
    f.extend(_v095_v100_findings(comps))
    f.extend(_v101_v106_findings(comps))
    f.extend(_v107_v112_findings(comps))
    f.extend(_v113_v118_findings(comps))
    f.extend(_v119_v124_findings(comps))
    f.extend(_v125_v130_findings(comps))
    f.extend(_v131_v136_findings(comps))
    f.extend(_v137_v142_findings(comps))
    f.extend(_v143_v147_findings(comps))
    f.extend(_v148_v149_findings(comps))
    f.extend(_v150_v153_findings(comps))
    f.extend(_v154_v155_findings(comps))
    f.extend(_v156_v158_findings(comps))
    f.extend(_v173_v174_findings(comps))
    f.extend(_v175_v176_findings(comps))
    f.extend(_v159_v161_findings(comps))
    f.extend(_v162_findings(comps))
    f.extend(_v163_findings(comps))
    f.extend(_v164_v168_findings(comps))
    f.extend(_v169_findings(comps))
    f.extend(_v171_findings(comps))
    f.extend(_v049_findings(comps, global_ack))
    f.extend(_v050_findings(comps, global_ack))
    for c in comps:
        if c.kind == "source":
            stype = (c.get("type") or "").lower()
            paths = " ".join(str(v) for v in c.props.values())
            k8s_logs = stype == "kubernetes_logs" or (
                stype == "file" and "/var/log/containers" in paths)
            if k8s_logs:
                cooldown = c.get("glob_minimum_cooldown_ms")
                ms = _to_float(cooldown)
                # kubernetes_logs defaults to 60000ms; plain file
                # defaults to 1000ms, so only an explicit large value
                # is a finding there.
                if (stype == "kubernetes_logs" and cooldown is None) or                         (ms is not None and ms > 5000):
                    eff = "既定60,000ms" if cooldown is None else f"{int(ms)}ms"
                    f.append(Finding(
                        "V015", "medium",
                        "ファイル発見間隔が長くローテーションで消えうる",
                        f"glob_minimum_cooldown_ms は{eff}。kubelet は約10MiBで"
                        "ローテーションし数ファイルしか保持しないため、忙しい Pod "
                        "では発見前にファイルが消える。実測では既定60秒で約62%が"
                        "エラーなく失われ、1〜2秒に下げると全量配送された。"
                        "障害時に要るログほど流量が多く消えやすい。",
                        "glob_minimum_cooldown_ms を 1000〜2000 程度に下げる。"
                        "CPU 負荷とのトレードオフは実測で確認する。",
                        VECTOR_FILE_SOURCE + "（glob_minimum_cooldown_ms）／"
                        + DISCOVERY_MEASUREMENT,
                        VECTOR_APPLIES, c.label))
            ack_keys = [k for k in c.props
                        if k == "acknowledgements"
                        or k.startswith("acknowledgements.")]
            if ack_keys and stype == "splunk_hec":
                if (c.get("acknowledgements") or "").lower() in (
                        "true", "false"):
                    f.append(Finding(
                        "V011", "medium",
                        "splunk_hec acknowledgements の bool 省略記法",
                        "splunk_hec source の acknowledgements = true/false "
                        "は Vector 0.64.0 で読み込み時に拒否される"
                        "（validate 終了コード78、Expected object、"
                        "2026-12-23 実測）。オブジェクト形式は受け付けられる。",
                        "acknowledgements.enabled = true/false の"
                        "オブジェクト形式に書き換える。",
                        OWN_MEASUREMENT_064, "Vector 0.64（実測）", c.label))
            elif ack_keys:
                f.append(Finding(
                    "V022", "medium",
                    "source 側の旧 acknowledgements 設定（0.64 で削除）",
                    "source の acknowledgements 設定（bool／オブジェクト"
                    "形式とも）は Vector 0.64.0 で削除され、読み込み時に"
                    "拒否される（validate 終了コード78、removed setting、"
                    "2026-12-23 実測）。単に削除して直すと、意図していた"
                    "配送確認が静かに消える。",
                    "source から外し、下流 sink か global で "
                    "acknowledgements.enabled = true を有効化する。",
                    OWN_MEASUREMENT_064, "Vector 0.64（実測）", c.label))
            if stype in ("file", "kubernetes_logs"):
                # V048: checksum fingerprint needs `lines` lines
                # before a file is read at all (measured 0.64.0:
                # lines=5, 3-line file -> 0 delivered; 6 lines
                # -> all 6). kubernetes_logs spells it
                # fingerprint_lines and cannot be measured
                # without a cluster, so it is one notch lower.
                if stype == "file":
                    fp_raw = c.get("fingerprinting.lines")
                    fp_strategy = (c.get("fingerprinting.strategy")
                                   or "checksum").strip().lower()
                    fp_measured = fp_strategy == "checksum"
                else:
                    fp_raw = c.get("fingerprint_lines")
                    fp_measured = False
                if fp_raw is not None and (
                        stype == "kubernetes_logs" or fp_measured):
                    fp_lines = _to_float(fp_raw)
                    if _is_placeholder(fp_raw):
                        f.append(Finding(
                            "V048", "info",
                            "fingerprint の lines はプレースホルダ",
                            "実効値不明。2以上だと行数が足りない"
                            "ファイルが一切読まれない（0.64.0 "
                            "実測）ため、展開後の値を確認する"
                            "こと。",
                            "展開後の値を確認する。",
                            VECTOR_FILE_SOURCE
                            + "（fingerprinting）／"
                            + OWN_MEASUREMENT_0930,
                            VECTOR_APPLIES, c.label))
                    elif fp_lines is not None and fp_lines >= 2:
                        if stype == "file":
                            sev = ("medium" if fp_lines >= 10
                                   else "low")
                            note = ("0.64.0 実測: lines=5 で"
                                    "3行ファイルは配送0件"
                                    "（WARN: ignoring file too "
                                    "small to fingerprint）、"
                                    "6行で全量配送。")
                        else:
                            sev = ("low" if fp_lines >= 10
                                   else "info")
                            note = ("kubernetes_logs の "
                                    "fingerprint_lines は同機構と"
                                    "みられるが、クラスタ必須の"
                                    "ため未実測。")
                        f.append(Finding(
                            "V048", sev,
                            "fingerprint lines が2以上"
                            "（短いファイルは一切読まれない）",
                            f"fingerprint lines={fp_lines:g}。"
                            "checksum フィンガープリントが作れる"
                            "行数に達するまでファイルは読まれ"
                            "ず、その前にローテーション・削除"
                            "されれば全欠落する。低頻度ログや"
                            "短命ジョブのログほど該当する。"
                            + note,
                            "共通ヘッダ対策など意図がある場合"
                            "を除き lines=1（既定）に戻す。"
                            "意図的なら短いファイルの欠落を"
                            "許容する設計として記録して抑制"
                            "する。",
                            VECTOR_FILE_SOURCE
                            + "（fingerprinting / "
                            "fingerprint_lines）／"
                            + OWN_MEASUREMENT_0930,
                            VECTOR_APPLIES, c.label))
                raw_io = c.get("ignore_older_secs", "ignore_older")
                io = _to_float(raw_io)
                if raw_io is not None and (_is_placeholder(raw_io)
                                           or (io is not None
                                               and io < 3600)):
                    if _is_placeholder(raw_io):
                        sev = "info"
                    elif io == 0:
                        sev = "high"
                    elif io < 300:
                        sev = "medium"
                    else:
                        sev = "low"
                    f.append(Finding(
                        "V027", sev,
                        "ignore_older_secs が短く未読ファイルを捨てうる",
                        "ignore_older_secs は"
                        + ("プレースホルダで実効値不明"
                           if _is_placeholder(raw_io)
                           else f"{io:g}秒")
                        + "。mtime がそれより古いファイルは無視される"
                        "（既定は未設定＝無視しない、公式）。停止・障害が"
                        "この時間を超えると、復旧時に未読分が古いと判定"
                        "されて読まれない。0.64.0 実測では mtime 2時間前"
                        "の未読5行が ignore_older_secs=60 で0件配送・"
                        "警告なし（未設定では5件、86400では5件）、"
                        "0 では新しいファイルでも0件だった。validate "
                        "はすべて通る。閾値（5分／1時間）は公式推奨では"
                        "なく、短い停止でも超え得る時間からの目安"
                        "（Fluent Bit F023 と同じ物差し）。",
                        "想定する最大停止時間より長くするか、外す"
                        "（古いアーカイブ再読防止が目的でも 86400 等の"
                        "長い値で足りることが多い）。意図的なら理由を"
                        "記録して抑制する。",
                        VECTOR_FILE + "（ignore_older_secs）／"
                        + OWN_MEASUREMENT_IGNORE_OLDER,
                        VECTOR_APPLIES, c.label))
            if stype == "windows_event_log":
                # V043: include_xml defaults to false (0.64.0
                # schema); without it, entity references in
                # event_data/string_inserts are silently dropped
                # (upstream issue #27666, 0.62-0.64). Issue-based,
                # not locally measured; retire when upstream fixes.
                raw_xml = c.get("include_xml")
                if _is_placeholder(raw_xml):
                    sev_xml = "info"
                elif _truthy(raw_xml or ""):
                    sev_xml = None
                else:
                    sev_xml = "low"
                if sev_xml:
                    f.append(Finding(
                        "V043", sev_xml,
                        "windows_event_log で include_xml 無効のまま"
                        "entity 参照が落ちうる",
                        "include_xml "
                        + ("はプレースホルダで実効値不明"
                           if sev_xml == "info"
                           else "未設定（既定 false）"
                           if raw_xml is None else f"={raw_xml}")
                        + "。この状態では event_data / string_inserts "
                        "内の & < > 等の entity 参照が警告なしに"
                        "落ち、隣接スペースも失われることが upstream "
                        "issue #27666 で報告されている（0.62 で観測、"
                        "0.64 でも xml_parser は同一と報告）。イベント"
                        "全体ではなくフィールド内容の部分損失だが、"
                        "セキュリティログでは改変に近い。Windows "
                        "実機がないため自社実測ではなく issue／"
                        "スキーマに基づく期限付きルール。",
                        "include_xml = true にして raw XML を保持"
                        "するか、entity 参照を含む値が来ないことを"
                        "確認して理由を記録し抑制する。upstream "
                        "修正版が出たらこのルールは不要になる。",
                        "https://github.com/vectordotdev/vector/"
                        "issues/27666 / Vector 0.64.0 "
                        "generate-schema（include_xml 既定 false）",
                        "Vector 0.62-0.64（issue 報告範囲）", c.label))
            if stype in ("file", "kubernetes_logs"):
                raw_ml = c.get("max_line_bytes")
                ml = _to_float(raw_ml)
                if raw_ml is not None and (_is_placeholder(raw_ml)
                                           or (ml is not None
                                               and 0 <= ml <= 8192)):
                    if _is_placeholder(raw_ml):
                        sev = "info"
                    elif ml == 0:
                        sev = "high"
                    elif ml <= 1024:
                        sev = "medium"
                    else:
                        sev = "low"
                    f.append(Finding(
                        "V028", sev,
                        "max_line_bytes が小さい（超過行は丸ごと破棄）",
                        "max_line_bytes は"
                        + ("プレースホルダで実効値不明"
                           if _is_placeholder(raw_ml)
                           else f"{ml:g}バイト")
                        + "（既定は file 102400／kubernetes_logs 32768バイト）。上限を超える行は"
                        "切り捨てではなく行全体が破棄される。長い行は"
                        "例外・監査レコード・1行JSONであることが多く、"
                        "障害時に要る行ほど消える。0.64.0 実測では"
                        "=100 で209文字と20万文字の行が破棄され5行中"
                        "3行だけ配送（ちょうど100バイトは配送、101は"
                        "破棄）、=0 では警告もエラーもなく0件配送"
                        "だった。破棄時の ERROR ログはレート制限で"
                        "抑制される。validate はすべて通る。閾値"
                        "（1KiB／8KiB）は公式推奨ではなく、構造化"
                        "ログ1行が超えやすい長さからの目安。",
                        "想定する最大行長より大きくするか、外して"
                        "既定に戻す。意図的な上限なら理由を"
                        "記録して抑制する。",
                        VECTOR_FILE + "（max_line_bytes）／"
                        + OWN_MEASUREMENT_MAX_LINE,
                        VECTOR_APPLIES, c.label))
            # V030: framing max_length (any source with framing).
            # Keys are framing.<method>.max_length; oversized_action
            # sits beside it. Unset = no limit, so only explicit
            # small values fire (same ladder as V028).
            for fk, fv in sorted(c.props.items()):
                if not (fk.startswith("framing.")
                        and fk.endswith(".max_length")):
                    continue
                ml = _to_float(fv)
                if not (_is_placeholder(fv)
                        or (ml is not None and 0 <= ml <= 8192)):
                    continue
                oa_key = fk[:-len("max_length")] + "oversized_action"
                truncate = (c.get(oa_key) or "").strip().lower() \
                    == "truncate"
                if _is_placeholder(fv):
                    sev = "info"
                elif ml == 0:
                    sev = "high" if not truncate else "medium"
                elif ml <= 1024:
                    sev = "medium" if not truncate else "low"
                else:
                    sev = "low" if not truncate else "info"
                f.append(Finding(
                    "V030", sev,
                    "framing max_length が小さい（超過フレームは"
                    + ("切り捨て" if truncate else "丸ごと破棄")
                    + "）",
                    fk + " は"
                    + ("プレースホルダで実効値不明"
                       if _is_placeholder(fv)
                       else f"{ml:g}バイト")
                    + "（既定は未設定＝上限なし、公式スキーマ）。"
                    + ("oversized_action=truncate のため上限を"
                       "超えるフレームは上限まで切り捨てられ、"
                       "残りは次の区切りまで捨てられる。JSON 等は"
                       "壊れた形で下流に渡り、parse 失敗で二次的に"
                       "落ちうる。"
                       if truncate else
                       "oversized_action は既定 drop のため、上限を"
                       "超えるフレームは切り捨てではなく丸ごと"
                       "破棄される。")
                    + "長い行は例外・監査レコード・1行JSONである"
                    "ことが多く、障害時に要る行ほど消える。0.64.0 "
                    "実測（stdin、max_length=10）では11バイト以上の"
                    "行が破棄され（truncate では10バイトに切り捨て）、"
                    "ERROR ログはレート制限で抑制され送信側には"
                    "エラーが返らなかった。validate は通る。閾値"
                    "（1KiB／8KiB）は公式推奨ではなく V028 と同じ"
                    "目安。なお framing は source 直下が正しく、"
                    "decoding.framing は無視される（実測）。",
                    "想定する最大フレーム長より大きくするか、外して"
                    "上限なしに戻す。意図的な上限なら理由を記録して"
                    "抑制する。",
                    "https://vector.dev/releases/0.58.0/"
                    "（oversized_action 追加、既定 drop）／"
                    + OWN_MEASUREMENT_FRAMING,
                    VECTOR_APPLIES, c.label))
            # V031: kubernetes_logs max_merged_line_bytes. Unset =
            # no merged limit (schema default null); explicit small
            # values discard (action drop, default) or truncate
            # merged partial lines. Also fires when it caps an
            # explicitly raised max_line_bytes. Not measured locally
            # (source needs a Kubernetes API); schema/docs based.
            if stype == "kubernetes_logs" and \
                    (c.get("auto_partial_merge") or "").strip().lower() \
                    not in ("false", "off", "no"):
                raw_mm = c.get("max_merged_line_bytes")
                mm = _to_float(raw_mm)
                ml_cap = _to_float(c.get("max_line_bytes"))
                inconsistent = (mm is not None and ml_cap is not None
                                and mm < ml_cap)
                if raw_mm is not None and (
                        _is_placeholder(raw_mm)
                        or (mm is not None
                            and (mm <= 8192 or inconsistent))):
                    truncate = (c.get("max_merged_line_action")
                                or "").strip().lower() == "truncate"
                    if _is_placeholder(raw_mm):
                        sev = "info"
                    elif mm == 0:
                        sev = "medium" if truncate else "high"
                    elif mm <= 1024:
                        sev = "low" if truncate else "medium"
                    elif mm <= 8192:
                        sev = "info" if truncate else "low"
                    else:
                        sev = "low" if truncate else "medium"
                    f.append(Finding(
                        "V031", sev,
                        "max_merged_line_bytes が結合行を"
                        + ("切り捨てる" if truncate else "破棄する")
                        + ("（max_line_bytes 引き上げが効かない）"
                           if inconsistent else ""),
                        "max_merged_line_bytes は"
                        + ("プレースホルダで実効値不明"
                           if _is_placeholder(raw_mm)
                           else f"{mm:g}バイト")
                        + "（既定は未設定＝結合後上限なし、公式"
                        "スキーマ）。auto_partial_merge で結合した"
                        "行が上限を超えると、max_merged_line_action"
                        + ("=truncate のため上限まで切り捨てられ"
                           "末尾が黙って欠ける。"
                           if truncate else
                           " は既定 drop のため結合行全体が破棄"
                           "される。")
                        + ("max_line_bytes="
                           f"{ml_cap:g} より小さいため、長行対策で"
                           "max_line_bytes を上げても結合行はこの"
                           "上限で頭打ちになる。"
                           if inconsistent else "")
                        + "コンテナランタイムの分割単位（CRI/Docker "
                        "の部分行）を超える長行は例外・スタック"
                        "トレースであることが多い。本ルールは公式"
                        "スキーマ／リリースノートに基づき、実測は"
                        "未実施（kubernetes_logs は Kubernetes API "
                        "が必須でローカル再現できなかった）。閾値"
                        "（1KiB／8KiB）は V028 と同じ目安。",
                        "想定する最大結合行長より大きくするか、"
                        "外して上限なしに戻す。下流のメッセージ上限"
                        "に合わせる意図的なキャップなら truncate "
                        "を検討し、理由を記録して抑制する。",
                        "https://vector.dev/releases/0.48.0/"
                        "（max_merged_line_bytes 追加）／"
                        "https://vector.dev/releases/0.58.0/"
                        "（max_merged_line_action 追加、既定 drop）",
                        "Vector 0.48-0.64（action は0.58以降）",
                        c.label))
            if stype == "file":
                raw_ra = c.get("remove_after_secs")
                ra = _to_float(raw_ra)
                if raw_ra is not None and (_is_placeholder(raw_ra)
                                           or (ra is not None
                                               and 0 <= ra <= 3600)):
                    if _is_placeholder(raw_ra):
                        sev = "info"
                    elif ra == 0:
                        sev = "high"
                    elif ra <= 300:
                        sev = "medium"
                    else:
                        sev = "low"
                    f.append(Finding(
                        "V029", sev,
                        "remove_after_secs で配送確認前に元ファイル"
                        "が消える",
                        "remove_after_secs は"
                        + ("プレースホルダで実効値不明"
                           if _is_placeholder(raw_ra)
                           else f"{ra:g}秒")
                        + "（既定は未設定＝削除しない、公式）。"
                        "削除は EOF 到達からの経過時間で決まり、"
                        "sink への配送完了ではない。0.64.0 実測"
                        "では宛先停止・リトライ中でも =0 で1秒"
                        "以内、=2 で約3秒後に元ファイルが削除"
                        "され、acknowledgements 有効でも同じ"
                        "だった。削除後は再読込の元が無く、"
                        "メモリバッファ滞留分や有限リトライで"
                        "落ちた分は復旧できない。validate は"
                        "通る。閾値（5分／1時間）は公式推奨では"
                        "なく、宛先障害が超え得る時間からの目安。",
                        "spool 処理として意図的なら、下流に disk "
                        "buffer＋acknowledgements を置くか、想定"
                        "する最大宛先障害時間より長くする。不要"
                        "なら外す。意図的なら理由を記録して抑制"
                        "する。",
                        VECTOR_FILE + "（remove_after_secs）／"
                        + OWN_MEASUREMENT_REMOVE_AFTER,
                        VECTOR_APPLIES, c.label))
            continue
        if c.kind == "transform":
            ttype = (c.get("type") or "").lower()
            if ttype == "reduce":
                if not (c.has_suffix("end_every_period_ms")
                        or c.has_suffix("max_events")):
                    expire_raw = c.get("expire_after_ms")
                    f.append(_v009_finding(_to_float(expire_raw),
                                           expire_raw is not None,
                                           c.label))
                v045 = _v045_finding(c)
                if v045 is not None:
                    f.append(v045)
            if ttype == "remap":
                f.extend(_v016_findings(c, dropped_consumers))
            f.extend(_v019_findings(c))
            continue
        if c.kind != "sink":
            continue
        ack_bool = (c.get("acknowledgements") or "").lower() in ("true", "false")
        jetstream_bool = (c.get("type") or "").lower() == "nats" and \
            (c.get("jetstream") or "").lower() in ("true", "false")
        if ack_bool or jetstream_bool or \
                (c.get("healthcheck") or "").lower() in ("true", "false"):
            f.append(Finding("V011", "medium", "acknowledgements / healthcheck / jetstream の bool 省略記法",
                             "acknowledgements = true、healthcheck = false、nats sink の jetstream = true のような bool 省略記法は Vector 0.64.0 で読み込み時に拒否される（validate 終了コード78、Expected object、2026-12-23 実測）。アップグレードでパイプライン自体が起動しなくなる。",
                             "acknowledgements.enabled / healthcheck.enabled / jetstream.enabled のオブジェクト形式に書き換える。",
                             OWN_MEASUREMENT_064, "Vector 0.64（実測）", c.label))
        sink_type = (c.get("type") or "").lower()
        if sink_type == "blackhole":
            # Intentional discard by design; durability rules would be
            # pure noise. Surface it once at info in case it was left in
            # a production config by accident.
            f.append(Finding("V012", "info", "blackhole sink（意図的破棄）",
                             "blackhole はイベントをどこにも送らないデバッグ用 sink。ack/バッファの耐久性ルールは適用しない。本番設定に残っていないかだけ確認する。",
                             "意図した破棄なら対応不要。本番経路なら実 sink に差し替える。",
                             VECTOR_COMPONENTS + "（Blackhole sink）",
                             VECTOR_APPLIES, c.label))
            continue
        # V032: encoding.only_fields / except_fields / csv.fields
        # silently drop the message body (measured 0.64.0: events
        # delivered without message, {} for empty only_fields,
        # exit 0). PII stripping is legitimate, so medium except
        # the empty-list case.
        def _field_list(raw):
            if raw is None:
                return None
            return [x.strip().strip("[]\"'").lstrip(".")
                    for x in str(raw).split(",")
                    if x.strip().strip("[]\"'")]
        only_f = _field_list(c.get("encoding.only_fields"))
        except_f = _field_list(c.get("encoding.except_fields"))
        csv_f = _field_list(c.get("encoding.csv.fields"))
        enc_raw = (c.get("encoding.only_fields")
                   or c.get("encoding.except_fields")
                   or c.get("encoding.csv.fields"))
        v032 = None
        if _is_placeholder(enc_raw):
            v032 = ("info", "encoding のフィールド指定が"
                    "プレースホルダ",
                    "only_fields / except_fields / csv.fields の"
                    "実効値が不明。message が含まれるか展開後の"
                    "値で確認すること。")
        elif only_f is not None and not only_f:
            v032 = ("high", "encoding.only_fields が空"
                    "（全フィールドが消える）",
                    "only_fields=[] ではイベントは {} として"
                    "配送される（0.64.0 実測、終了コード0、"
                    "警告なし）。件数だけ合って中身が空になる。")
        elif except_f and "message" in except_f:
            v032 = ("medium", "encoding.except_fields が message "
                    "を除外している",
                    "except_fields に message が含まれ、本文"
                    "フィールドが黙って落とされる（0.64.0 実測:"
                    "host/timestamp 等だけ配送、終了コード0）。")
        elif only_f and "message" not in only_f:
            v032 = ("medium", "encoding.only_fields に message "
                    "が無い",
                    "only_fields=" + ",".join(only_f) + " で本文"
                    "フィールド message が配送されない"
                    "（0.64.0 実測、終了コード0、警告なし）。")
        elif csv_f and "message" not in csv_f:
            v032 = ("medium", "encoding.csv.fields に message "
                    "が無い",
                    "csv.fields=" + ",".join(csv_f) + " で本文"
                    "フィールド message が列に含まれない。"
                    "欠落フィールドは空文字列になる（公式）。")
        if v032:
            f.append(Finding(
                "V032", v032[0], v032[1],
                v032[2] + "PII 除去やメトリクス専用 sink では"
                "意図的な場合があるため、本文が要る経路か"
                "確認すること。log_schema の message_key を"
                "変えている場合はそのキー名で読み替える。",
                "message を含めるか、意図的な除外なら理由を"
                "記録して抑制する。",
                VECTOR_REQUEST + "（encoding only_fields / "
                "except_fields）／" + OWN_MEASUREMENT_ENCODING,
                VECTOR_APPLIES, c.label))
        # console is usually a debug side-output next to a real sink;
        # flagging it high breaks CI on otherwise-safe configs. Downgrade
        # to info, but say when to treat it as high anyway.
        # statsd: fire-and-forget metrics (UDP has no delivery ack at
        # all; TCP mode still has no application-level ack). Demanding
        # disk buffer + ack at high is a false positive. Other metrics
        # sinks (datadog_metrics, prometheus_remote_write, ...) are
        # push/HTTP delivery with ack support, so they stay high.
        debug_sink = sink_type in ("console", "prometheus_exporter",
                                   "statsd")
        durability_severity = "info" if debug_sink else "high"
        if sink_type == "console":
            debug_note = ("console sink はデバッグ併用が多いため info に格下げした。"
                          "プラットフォームが stdout を回収する本番経路なら high として扱うこと。")
        elif sink_type == "statsd":
            debug_note = ("statsd は fire-and-forget のメトリクス配送で、UDP では配送確認自体が"
                          "成立しないため耐久性ルールは info とした。欠落が許容できないメトリクスは"
                          "配送型 sink（prometheus_remote_write 等）を使うこと。")
        elif sink_type == "prometheus_exporter":
            debug_note = ("prometheus_exporter はスクレイプ型メトリクス公開 sink のため耐久性ルールは info とした。"
                          "メトリクス欠落が許容できない場合は prometheus_remote_write 等の配送型 sink を使うこと。")
        else:
            debug_note = ""
        inherited = c.get("_inherited_unknown") == "true"
        inherited_note = ("ただしこの sink は YAML アンカー／マージキーで値を継承しており、"
                          "実効値が監査対象内で見えないため info とした。アンカー定義側で"
                          "buffer/ack が設定されているか確認すること。" if inherited else "")
        ack_on = (global_ack
                  or _truthy(c.get("acknowledgements.enabled") or "")
                  or (c.get("acknowledgements") or "").lower() == "true")
        if not ack_on:
            ack_placeholder = _is_placeholder(c.get("acknowledgements.enabled"))
            f.append(Finding("V001", "info" if (ack_placeholder or inherited) else durability_severity,
                             "acknowledgements が有効でない",
                             "ack無効では送信元は受理応答で完了とみなすが、チャネル滞留分（sinkあたり約8,000件＋変換段）がkill/再起動で無言に消える。ackはメモリ膨張の防壁でもある。" + debug_note
                             + ("ただし値はプレースホルダで、実効値は監査時点では不明なため info とした。展開後の値が true か確認すること。" + VECTOR_ENV_INTERPOLATION
                                if ack_placeholder else "") + inherited_note,
                             "sink単位（またはglobal）で acknowledgements.enabled = true を設定する。source側の旧設定は0.21でsinkへ移動し0.64で削除された。送信側タイムアウトは最遅グループ到達時間より長くする。",
                             VECTOR_GUARANTEES, "Vector 0.21-0.64", c.label))
        f.extend(_vector_buffer_findings(c, debug_sink, debug_note,
                                         inherited))
        dec = _to_float(c.get("request.adaptive_concurrency.decrease_ratio", "request.adaptive.decrease_ratio",
                               "adaptive.decrease_ratio", "decrease_ratio"))
        if dec is not None and not (0 < dec < 1):
            f.append(Finding("V005", "medium", "decrease_ratio が値域外（公式: 0<値<1）",
                             "公式値域外だが vector validate は通る（0.64.0 実測）。前身実験のストール症状は 0.64.0 の再現テスト（500リトライ／レイテンシ増加、0 と 1.5）では再現しなかった。未定義動作のリスクとして残す。",
                             "decrease_ratio を 0<値<1 に収める（既定0.9）。CIで値域チェックを入れる。",
                             VECTOR_REQUEST + "（値域・既定値）／" + OWN_MEASUREMENT_064 + "（validate通過・症状未再現）",
                                 VECTOR_APPLIES, c.label))
        alpha = _to_float(c.get("request.adaptive_concurrency.ewma_alpha", "request.adaptive.ewma_alpha",
                                 "adaptive.ewma_alpha", "ewma_alpha"))
        if alpha is not None and not (0 < alpha < 1):
            f.append(Finding("V006", "high", "ewma_alpha が値域外（公式: 0<値<1）",
                             "ewma_alpha=1.5＋レイテンシ変動で Duration 変換 panic（cannot convert float seconds to Duration: NaN）し、終了コード0で停止した（0.64.0 実測、300件中3件のみ配送）。終了コード監視をすり抜ける。alpha=0 では同条件で panic しなかったが公式値域外。",
                             "ewma_alpha を 0<値<1 に収める（既定0.4）。ERRORログと配送レートで監視する。",
                             VECTOR_REQUEST + "（値域・既定値）／" + OWN_MEASUREMENT_064 + "（panic・終了コード0）",
                                 VECTOR_APPLIES, c.label))
        init = _to_float(c.get("request.adaptive_concurrency.initial_concurrency", "request.adaptive.initial_concurrency",
                                "adaptive.initial_concurrency", "initial_concurrency"))
        if init is not None and init == 0:
            f.append(Finding("V007", "high", "initial_concurrency = 0",
                             "並行度上限0でデッドロックする。正常な送信先でも配送0件、シャットダウンも完了せず SIGTERM が必要だった（0.64.0 実測）。vector validate は通る。",
                             "initial_concurrency を1以上にする（未指定時の既定は1）。",
                             VECTOR_REQUEST + "（既定値）／" + OWN_MEASUREMENT_064 + "（デッドロック）",
                             "Vector 0.32-0.64（initial_concurrency は0.32で追加）", c.label))
        if c.has_suffix("retry_max_duration_secs"):
            f.append(_v008_finding(c.label))
        f.extend(_v017_findings(c, debug_sink, inherited))
        f.extend(_v033_findings(c, comps))
        f.extend(_v034_findings(c, sink_type, debug_sink))
        f.extend(_v046_v047_findings(c, debug_sink, inherited))
        f.extend(_v018_findings(c, comps, debug_sink, inherited))
        if sink_type in ("elasticsearch", "opensearch"):
            rrp = c.get("request_retry_partial")
            if rrp is None or not _truthy(rrp):
                explicit = rrp is not None and not _is_placeholder(rrp)
                f.append(Finding(
                    "V014", "info" if _is_placeholder(rrp) else
                    ("medium" if explicit else "high"),
                    "request_retry_partial が有効でない（ES 部分失敗が消える）",
                    "bulk 応答が HTTP 200 でも一部ドキュメントだけ失敗"
                    "（es_rejected_execution_exception 等）する partial failure は、"
                    "request_retry_partial（既定 false）が有効でないと再送されず、"
                    "その分だけ無言で消える。本番で約79,000件が静かに落ちた事例"
                    "報告がある。ES が圧迫している時＝一番ログが欲しい時に落ちる。"
                    + ("明示的に false のため、重複回避の意図的選択の可能性を"
                       "考え medium とした。" if explicit else
                       "未設定は既定 false の罠を知らない可能性が高いため high とした。"),
                    "request_retry_partial = true にする。再送で重複しうるため、"
                    "id_key で決定的なドキュメント ID を付けて冪等化する。",
                    VECTOR_ES + "（request_retry_partial）",
                    VECTOR_APPLIES, c.label))
            elif _truthy(rrp) and not c.get("id_key"):
                f.append(Finding(
                    "V014", "low",
                    "request_retry_partial 有効だが id_key がない",
                    "部分失敗の再送自体は有効だが、決定的なドキュメント ID "
                    "（id_key）がないと再送分が重複しうる（0.49 未満では "
                    "bulk 全体が再送され重複しやすかった）。",
                    "id_key に決定的な ID フィールドを指定する"
                    "（remap でハッシュ生成する等）。",
                    VECTOR_ES + "（request_retry_partial / id_key）",
                    VECTOR_APPLIES, c.label))
        if sink_type in ("aws_kinesis_streams",
                         "aws_kinesis_firehose"):
            rrp = c.get("request_retry_partial")
            if rrp is None or not _truthy(rrp):
                explicit = rrp is not None and not _is_placeholder(rrp)
                f.append(Finding(
                    "V024", "info" if _is_placeholder(rrp) else
                    ("medium" if explicit else "high"),
                    "request_retry_partial が有効でない"
                    "（Kinesis 部分失敗が消える）",
                    "PutRecords / PutRecordBatch が全体成功でも"
                    "レコード単位で失敗する partial failure は、"
                    "request_retry_partial（既定 false、0.64.0 の"
                    "generate-schema で確認）が有効でないと再送"
                    "されず、その分だけ無言で消える。true のときは"
                    "失敗レコードだけが再送される（公式 0.50.0、"
                    "成功分の重複再送はない）。validate は未設定"
                    "でも通る（0.64.0 実測）。"
                    + ("明示的に false のため、意図的選択の可能性を"
                       "考え medium とした。" if explicit else
                       "未設定は既定 false の罠を知らない可能性が"
                       "高いため high とした。"),
                    "request_retry_partial = true にする。",
                    VECTOR_KINESIS + "（request_retry_partial）／"
                    + OWN_MEASUREMENT_PARTIAL,
                    VECTOR_APPLIES, c.label))
        if sink_type in ("gcp_pubsub", "sematext_logs") \
                and c.get("request_retry_partial") is not None:
            f.append(Finding(
                "V025", "medium",
                "request_retry_partial はこの sink では無視される",
                sink_type + " に書かれた request_retry_partial は"
                "認識されるが無視される設定で、validate は"
                "DEPRECATED 警告1行で終了コード0のまま通る"
                "（Vector 0.64.0 実測。gcp_pubsub / sematext_logs"
                "で確認）。部分失敗を再送するつもりでも、その"
                "保証は得られていない。将来リリースでは拒否に"
                "変わる予告がある（公式 deprecations）。",
                "request_retry_partial を外し、部分失敗時の扱いは"
                "この sink の再送仕様（request.retry_* 等）で"
                "確認する。部分失敗の再送が必須なら、対応 sink"
                "（elasticsearch / aws_kinesis_* 等）への切替を"
                "検討する。",
                VECTOR_DEPRECATIONS + "（ignored configuration "
                "fields）／" + OWN_MEASUREMENT_PARTIAL,
                "Vector 0.64（実測）", c.label))
        if sink_type in ("aws_s3", "gcp_cloud_storage"):
            uuid_v = c.get("filename_append_uuid")
            if uuid_v is not None and not _truthy(uuid_v):
                fmt = c.get("filename_time_format")
                fmt_eff = "%s" if fmt is None else \
                    fmt.strip().strip("\"'")
                prefix = c.get("key_prefix") or "date=%F"
                combined = prefix + fmt_eff
                gran = _key_time_granularity(combined)
                templated = "{{" in combined
                if _is_placeholder(uuid_v) or _is_placeholder(fmt):
                    sev = "info"
                elif templated:
                    sev = "medium"
                elif gran == "coarse":
                    sev = "high"
                elif gran == "minute":
                    sev = "medium"
                else:
                    sev = "low"
                f.append(Finding(
                    "V026", sev,
                    "filename_append_uuid 無効でオブジェクトキーが"
                    "衝突し上書きされる",
                    "filename_append_uuid の既定は true で、キー末尾の"
                    " UUID が名前衝突を防ぐ（0.64.0 generate-schema"
                    "で確認）。false ではキーは key_prefix＋"
                    "filename_time_format（既定 %s＝秒粒度、空文字"
                    "では時刻なし）だけで決まるため、同じ粒度バケット"
                    "内の後続バッチが同一キーへ PutObject し、前"
                    "バッチを無言で上書きする（バージョニング有効"
                    "でも最新オブジェクトは最後のバッチだけ）。"
                    "filename_time_format 空文字／日粒度でも "
                    "validate は通る（0.64.0 実測）。"
                    + ("key_prefix にテンプレートがあり、グループ"
                       "内では衝突しうるため medium とした。"
                       if templated else
                       "秒粒度のため同一秒の複数フラッシュ／複数"
                       "インスタンス同一 prefix の場合に限られ low "
                       "とした。" if gran == "second" else
                       "時刻粒度が分以下で衝突が現実的である。"),
                    "filename_append_uuid を true（既定）に戻す。"
                    "決定的なキー名が必須なら、バッチごとに一意に"
                    "なる要素（秒未満の時刻・一意なテンプレート値）"
                    "を入れ、上書きが意図どおりか抑制設定で明示する。",
                    VECTOR_S3 + "（filename_append_uuid / "
                    "filename_time_format）／"
                    + OWN_MEASUREMENT_OBJKEY,
                    VECTOR_APPLIES, c.label))
        if sink_type == "kafka":
            # Candidate 13: librdkafka_options pass-through can silently
            # void the durability the ack/buffer rules just verified.
            # acks=0: broker sends no response at all (default -1 = all
            # ISR), so delivery failure is invisible and unretryable.
            acks = c.get("librdkafka_options.acks",
                         "librdkafka_options.request.required.acks")
            ack_enabled = _truthy(
                c.get("acknowledgements.enabled") or "") \
                or (c.get("acknowledgements") or "").lower() \
                == "true"
            if acks is not None and acks.strip().strip("\"'") == "0":
                # Measured 2026-12-26 (10:30): acks=0 together
                # with acknowledgements.enabled=true still
                # validates clean (0.64.0, --skip-healthchecks)
                # -- the ack the source waits for is then
                # backed by no broker response at all, a
                # false end-to-end guarantee, hence high.
                # A librdkafka_options key typo (ack) is loud
                # instead: producer creation fails at startup
                # ("No such configuration property"), so no
                # rule for that.
                f.append(Finding(
                    "V020",
                    "info" if inherited else
                    "high" if ack_enabled else "medium",
                    "kafka librdkafka_options acks=0（配送確認なし）",
                    "acks=0 ではブローカーが応答を一切返さない（既定 -1 = "
                    "全 ISR コミット待ち）。ブローカー未達・リーダー障害でも"
                    "成功扱いになり、再送も効かない。"
                    + ("この sink は acknowledgements.enabled=true "
                       "だが、その ack はブローカー応答の裏付けが"
                       "一切ないまま source へ返るため、"
                       "end-to-end 保証があるように見えて実際は"
                       "ない（acks=0＋ack 有効でも validate は"
                       "通る、0.64.0 実測）。" if ack_enabled else
                       "acknowledgements を有効にしても、この経路"
                       "では「届いた」ことの裏付けにならない。"
                       "vector validate は通る（0.64.0 実測）。"),
                    "acks を all（-1）に戻す。喪失許容のメトリクス用途なら"
                    "理由を記録して抑制する。",
                    LIBRDKAFKA_CONFIG + "（acks）／" + OWN_MEASUREMENT_CAND13,
                    VECTOR_APPLIES, c.label))
            elif acks is not None and acks.strip().strip("\"'") == "1":
                f.append(Finding(
                    "V020", "info",
                    "kafka librdkafka_options acks=1（リーダーのみ確認）",
                    "acks=1 はリーダーブローカーの書き込み確認のみで、"
                    "レプリケーション前にリーダーが落ちると確認済み分が"
                    "消えうる（既定 -1 = 全 ISR）。",
                    "損失を許容しないなら acks を all（-1）にする。",
                    LIBRDKAFKA_CONFIG + "（acks）",
                    VECTOR_APPLIES, c.label))
            mtimeout = c.get("librdkafka_options.message.timeout.ms",
                             "librdkafka_options.delivery.timeout.ms")
            mt = _to_float(mtimeout)
            if mt is not None and 0 < mt < 30000:
                f.append(Finding(
                    "V020", "low",
                    "kafka message.timeout.ms が短い",
                    f"message.timeout.ms={mt:g}（既定 300000 = 5分）。"
                    "リトライ込みの配信待ち上限が短いため、短いブローカー"
                    "障害でも delivery error で諦める。sink 側リトライで"
                    "救えるかは構成次第で、喪失か遅延・重複かは断定"
                    "できないため low とした。",
                    "想定ブローカー障害時間より長くする（既定 300000 が"
                    "目安）。意図的に短くしているなら上位の再送設計を確認。",
                    LIBRDKAFKA_CONFIG + "（message.timeout.ms）",
                    VECTOR_APPLIES, c.label))
        if sink_type == "loki":
            ooo = (c.get("out_of_order_action") or "").strip().lower()
            if ooo == "drop":
                f.append(Finding(
                    "V021", "low",
                    "loki out_of_order_action=drop（順序外を破棄）",
                    "同一ストリームで既送信の最新タイムスタンプより古い"
                    "イベントは Loki へ送られず破棄される。既定は 0.39 で"
                    "deny から accept に変わり、現行 Loki（2.4 以降）も"
                    "既定で順序外書き込みを受け付けるため、古い設定が"
                    "残っているだけの可能性がある。バッチ全体が 400 で"
                    "落ちる事故の回避として意図的な場合もあるため low。",
                    "Loki 側が順序外を受け付ける構成なら accept を検討。"
                    "drop を維持するなら破棄件数を監視する。",
                    VECTOR_LOKI + "（out_of_order_action）／"
                    + VECTOR_RELEASE_039 + "（既定変更）／"
                    + OWN_MEASUREMENT_CAND13,
                    VECTOR_APPLIES, c.label))
            elif ooo == "deny":
                f.append(Finding(
                    "V021", "medium",
                    "loki out_of_order_action=deny は旧表記（0.64 で拒否）",
                    "deny は drop への改名前の表記で、Vector 0.64.0 の "
                    "validate では読み込み拒否された（終了コード78、実測）。"
                    "アップグレードでパイプライン自体が起動しなくなる。",
                    "drop（破棄を維持）か accept（現行既定）に書き換える。",
                    VECTOR_RELEASE_039 + "／" + OWN_MEASUREMENT_CAND13,
                    "Vector 0.64（実測）", c.label))
    if wildcard_relaxed:
        # V037: relaxed wildcard matching disables the load-time
        # "input doesn't match any components" error, so a typo'd
        # wildcard leaves the consumer with zero inputs forever.
        producer_ids = set()
        for c in comps:
            if c.kind == "source":
                producer_ids.add(_vector_component_id(c))
            elif c.kind == "transform":
                producer_ids.update(
                    oid for oid, _ in _vector_named_outputs(c))
        unmatched = []
        for c in comps:
            if c.kind not in ("transform", "sink"):
                continue
            for inp in _vector_inputs(c) or []:
                if "*" not in inp or _is_placeholder(inp):
                    continue
                if producer_ids and not any(
                        _glob_match(inp, oid) for oid in producer_ids):
                    unmatched.append((c, inp))
        for c, inp in unmatched:
            f.append(Finding(
                "V037", "high",
                "wildcard_matching: relaxed で入力ワイルドカードが"
                "何にも一致しない",
                f'inputs の "{inp}" は監査対象内のどのコンポーネント'
                "にも一致しない。wildcard_matching: relaxed は"
                "「一致しないワイルドカード入力」をエラーにしない"
                "設定のため、このコンポーネントは入力ゼロのまま"
                "正常起動し、宛先だけが空になる（0.64.0 実測: "
                'inputs ["parse-*"] で5件中0件配送、validate 通過。'
                "relaxed を外すと validate は終了コード78で拒否、"
                "一致するワイルドカードでは3件中3件配送）。"
                "Helm 等で後から差し込まれる前提が崩れた環境や、"
                "リネーム漏れで起きる。別ファイルで生産側を定義"
                "しているなら、そのファイルも一緒に監査すること。",
                "入力名のタイプミス／リネーム漏れを直す。前提が"
                "保証できない環境では wildcard_matching: relaxed を"
                "外し、起動時エラーで気づける形に戻す。",
                VECTOR_WILDCARD_RELAXED + "（wildcard_matching: "
                "relaxed）／" + OWN_MEASUREMENT_2130,
                "Vector >=0.47（relaxed 導入、0.64.0 実測）", c.label))
        if not unmatched:
            f.append(Finding(
                "V037", "low",
                "wildcard_matching: relaxed（入力検証が無効）",
                "wildcard_matching: relaxed では、一致しない"
                "ワイルドカード入力がエラーにならない。現時点の"
                "監査対象内では一致しない入力は見つからなかったが、"
                "今後のリネーム／タイプミスは起動時エラーにならず、"
                "宛先だけが空になる形で現れる（0.64.0 実測）。",
                "後からコンポーネントが差し込まれる前提が本当に"
                "ある環境だけに限定し、それ以外では外す。残すなら"
                "入力ゼロのコンポーネントをメトリクスで監視する。",
                VECTOR_WILDCARD_RELAXED + "（wildcard_matching: "
                "relaxed）／" + OWN_MEASUREMENT_2130,
                "Vector >=0.47（relaxed 導入、0.64.0 実測）",
                "wildcard_matching"))
    f.extend(_audit_vector_topology(comps))
    return f


def _wildcard_relaxed(text: str) -> bool:
    return _has(text, r"(?m)^\s*wildcard_matching\s*[:=]\s*\"?relaxed")


def audit_vector(text: str) -> list[Finding]:
    parsed = _parse_vector(text)
    if parsed:
        comps, global_ack, global_ack_bool = parsed
        return _audit_vector_components(
            comps, global_ack, global_ack_bool,
            wildcard_relaxed=_wildcard_relaxed(text))
    return _audit_vector_whole(text)


def _audit_vector_whole(text: str) -> list[Finding]:
    """Fallback for fragments with no sink/transform structure."""
    f: list[Finding] = []
    ack_bool = _has(text, r"(?m)^\s*(acknowledgements|healthcheck)\s*[:=]\s*(true|false)\s*$")
    if ack_bool:
        f.append(Finding("V011", "medium", "acknowledgements / healthcheck の bool 省略記法",
                         "bool 省略記法は Vector 0.64.0 で読み込み時に拒否される（validate 終了コード78、Expected object）。アップグレードでパイプライン自体が起動しなくなる。",
                         "acknowledgements.enabled / healthcheck.enabled のオブジェクト形式に書き換える。",
                         OWN_MEASUREMENT_064, "Vector 0.64（実測）"))
    ack_on = _has(text, r"acknowledgements[^\n]*\n(?:[^\n]*\n){0,3}?\s*enabled\s*[:=]\s*true") \
        or _has(text, r"acknowledgements\s*[:=]\s*\{[^}]*enabled\s*[:=]\s*true") \
        or _has(text, r"acknowledgements\.enabled\s*[:=]\s*true") \
        or _has(text, r"(?m)^\s*acknowledgements\s*[:=]\s*true\s*$")
    if not ack_on:
        f.append(Finding("V001", "high", "acknowledgements が有効でない",
                         "ack無効では送信元は受理応答で完了とみなすが、チャネル滞留分（sinkあたり約8,000件＋変換段）がkill/再起動で無言に消える。ackはメモリ膨張の防壁でもある。",
                         "sink単位（またはglobal）で acknowledgements.enabled = true を設定する。source側の旧設定は0.21でsinkへ移動し0.64で削除された。送信側タイムアウトは最遅グループ到達時間より長くする。",
                         VECTOR_GUARANTEES, "Vector 0.21-0.64"))
    disk_buffer = _has(text, r"type\s*[:=]\s*\"?disk\"?")
    if not disk_buffer:
        f.append(Finding("V002", "high", "メモリバッファ使用",
                         "buffer既定はmemory（500イベント）で、未設定でもメモリバッファになる。プロセス異常終了で滞留分が全て消える。ディスクバッファなら損失は重複（数バッチ）に変換できる。",
                         "buffer.type = \"disk\" にし、max_size は実効容量が max_size-128MiB になる前提で決める。",
                         VECTOR_BUFFERING, VECTOR_APPLIES))
    if _has(text, r"when_full\s*[:=]\s*\"?drop_newest"):
        f.append(Finding("V003", "medium", "when_full = drop_newest",
                         "バッファ満杯時に新しいイベントを捨てる。受理応答は成功のままなので送信元からは見えない。",
                         "損失を許容する設計か確認。許容しないなら block＋ack、または容量増。破棄メトリクスを監視する。",
                         VECTOR_BUFFERING, VECTOR_APPLIES))
    if _has(text, r"when_full\s*[:=]\s*\"?overflow") or \
            _has(text, r"buffer\s*[:=]\s*\[\s*\]"):
        f.append(Finding(
            "V023", "low", "buffer topology の到達不能段／overflow 前提",
            "overflow topology は公式 buffering model で「本番用途には"
            "まだ適さず、データ損失につながるバグがありうる」と警告され、"
            "段をまたぐイベント順序も保証されない。断片監査では段の"
            "到達可能性まで判定できないため、sink 全体を含む設定で"
            "再監査すること。",
            "耐久性が要るなら単段 disk buffer + block を既定にする。",
            VECTOR_BUFFERING + "（Overflow to another buffer）／"
            + OWN_MEASUREMENT_BUFFER_TOPOLOGY,
            VECTOR_APPLIES))
    max_size = _size_bytes(text, "max_size")
    if disk_buffer and max_size is None:
        f.append(Finding("V010", "medium", "disk buffer に max_size がない",
                         "diskバッファの max_size は必須項目。無い設定は起動時エラーになるか、意図しない容量で動く。",
                         "max_size を明示する（公式最小は約256MiB、実効容量は max_size-128MiB で見積もる）。",
                         VECTOR_BUFFERING, VECTOR_APPLIES))
    if max_size is not None:
        eff = max_size - VECTOR_SEGMENT_RESERVATION
        if max_size < VECTOR_DISK_MIN_BYTES:
            f.append(Finding("V004", "high", "disk buffer max_size が公式最小未満",
                             f"max_size={max_size/1024**2:.0f}MiB は公式最小（約256MiB = {VECTOR_DISK_MIN_BYTES} bytes）未満。次セグメント予約128MiBを引いた実効容量もほぼ無い。",
                             "max_size を最低でも 512MiB 以上にし、実効容量 = max_size-128MiB で見積もる。",
                             VECTOR_BUFFERING + "（最小値）／" + OWN_MEASUREMENT + "（実効容量）",
                             VECTOR_APPLIES))
        elif max_size <= 512 * 1024**2:
            f.append(Finding("V004", "medium", "disk buffer 実効容量に注意",
                             f"max_size={max_size/1024**2:.0f}MiB の実効容量は約{eff/1024**2:.0f}MiB。利用率メトリクスは満杯でも100%に届かない場合がある。",
                             "容量アラートは利用率%ではなく絶対残量で張る。",
                             OWN_MEASUREMENT, VECTOR_APPLIES))
    dec = _num(text, "decrease_ratio")
    if dec is not None and not (0 < dec < 1):
        f.append(Finding("V005", "medium", "decrease_ratio が値域外（公式: 0<値<1）",
                         "公式値域外だが vector validate は通る（0.64.0 実測）。前身実験のストール症状は 0.64.0 の再現テスト（500リトライ／レイテンシ増加、0 と 1.5）では再現しなかった。未定義動作のリスクとして残す。",
                         "decrease_ratio を 0<値<1 に収める（既定0.9）。CIで値域チェックを入れる。",
                         VECTOR_REQUEST + "（値域・既定値）／" + OWN_MEASUREMENT_064 + "（validate通過・症状未再現）",
                         VECTOR_APPLIES))
    alpha = _num(text, "ewma_alpha")
    if alpha is not None and not (0 < alpha < 1):
        f.append(Finding("V006", "high", "ewma_alpha が値域外（公式: 0<値<1）",
                         "ewma_alpha=1.5＋レイテンシ変動で Duration 変換 panic（cannot convert float seconds to Duration: NaN）し、終了コード0で停止した（0.64.0 実測、300件中3件のみ配送）。終了コード監視をすり抜ける。alpha=0 では同条件で panic しなかったが公式値域外。",
                         "ewma_alpha を 0<値<1 に収める（既定0.4）。ERRORログと配送レートで監視する。",
                         VECTOR_REQUEST + "（値域・既定値）／" + OWN_MEASUREMENT_064 + "（panic・終了コード0）",
                         VECTOR_APPLIES))
    init = _num(text, "initial_concurrency")
    if init is not None and init == 0:
        f.append(Finding("V007", "high", "initial_concurrency = 0",
                         "並行度上限0でデッドロックする。正常な送信先でも配送0件、シャットダウンも完了せず SIGTERM が必要だった（0.64.0 実測）。vector validate は通る。",
                         "initial_concurrency を1以上にする（未指定時の既定は1）。",
                         VECTOR_REQUEST + "（既定値）／" + OWN_MEASUREMENT_064 + "（デッドロック）",
                         "Vector 0.32-0.64（initial_concurrency は0.32で追加）"))
    if _has(text, r"retry_max_duration_secs"):
        f.append(_v008_finding())
    attempts = _num(text, "retry_attempts")
    if _has(text, r"retry_strategy\s*[:=]\s*\{[^}]*type\s*[:=]\s*\"?none"):
        f.append(Finding(
            "V017", "high", "retry_strategy = none（リトライなしで破棄）",
            "5xx・接続失敗・timeout でもリトライされずバッチが1回で"
            "破棄される（0.64.0 実測）。",
            "意図的な best-effort でなければ外す（既定 default）。",
            VECTOR_REQUEST + "（retry_strategy）／" + OWN_MEASUREMENT_RETRY_GRACE,
            "Vector 0.56-0.64（retry_strategy は0.56で追加）"))
    elif attempts is not None and attempts <= 1000:
        wait = _retry_wait_estimate(int(attempts), 1.0, 30.0)
        if wait <= 60:
            f.append(Finding(
                "V017", "high" if wait <= 10 else "medium",
                "retry_attempts が有限で小さい（障害が窓を超えると破棄）",
                f"retry_attempts={int(attempts)} の総バックオフ待ちは"
                f"最大でも約{wait:.0f}秒（既定 backoff 前提）。既定は"
                "実質無限なので、窓を超える送信先障害ではバッチが"
                "破棄される（0.64.0 実測）。",
                "意図的な上限か確認し、そうでなければ外すか窓を"
                "想定障害時間より長くする。",
                VECTOR_REQUEST + "（retry_attempts）／"
                + OWN_MEASUREMENT_RETRY_GRACE, VECTOR_APPLIES))
    if _has(text, r"type\s*[:=]\s*\"?reduce\"?") and not _has(
            text, r"end_every_period_ms|max_events"):
        expire_ms = _num(text, "expire_after_ms")
        f.append(_v009_finding(expire_ms,
                               _has(text, r"expire_after_ms")))
    return f


# --------------------------------------------------------------------------
# Fluent Bit rules
# --------------------------------------------------------------------------


def _f005_finding(throttle_on: bool, component: str = "",
                  output: str = "") -> Finding:
    """4xx handling + Retry-After, per output (measured 2026-12-22).

    Retry-After: ignored by default on 5.1.5 and 5.2.2 alike; on 5.2.2
    honoured (exactly, to the second) only with the per-output opt-in
    `throttle On` -- measured for http, es, opensearch and
    opentelemetry outputs (throttle.base/cap alone do not enable it).

    4xx: http (400/403/413) and opentelemetry (400/403) drop the chunk
    after one attempt even with Retry_Limit 5. es / opensearch instead
    RETRY 400/403/413 up to Retry_Limit, and also retry per-item bulk
    errors inside a 200 response (errors:true) -- so for those outputs
    the loss point is retry exhaustion, not instant discard. The
    earlier wording claimed instant discard for every output; the
    12:30 session measurement corrected that."""
    es_family = output in ("es", "elasticsearch", "opensearch")
    if es_family:
        head = ("この出力（es/opensearch）は 400/403/413 でも即破棄せず、"
                "Retry_Limit の範囲で再試行する（5.2.2 実測）。bulk 応答の"
                " item 単位エラー（HTTP 200 + errors:true）も失敗レコード"
                "だけ再試行される（同実測）。損失点は即破棄ではなく、"
                "認証切れ・ペイロード過大が長引いて Retry_Limit を"
                "使い切ること。408/429/5xx もリトライされる。")
        monitor = ("Retry_Limit の使い切りと「bulk response reported "
                   "errors」ログを監視する。")
    elif output in ("http", "opentelemetry"):
        head = ("408/429 以外の4xx（http は 400/403/413、opentelemetry は"
                " 400/403 で実測）は Retry_Limit を大きくしても1回で恒久"
                "エラーとして破棄される。認証切れ・ペイロード過大の間、"
                "ログは戻らない。408/429/5xx はリトライされる。")
        monitor = ("4xx破棄を dropped_records_total と「chunk will not be "
                   "retried」ログで監視する。")
    else:  # fragment fallback: output kind not recovered
        head = ("4xx の扱いは出力で違う: http / opentelemetry は 408/429 "
                "以外の4xxを1回で破棄するが、es / opensearch は "
                "Retry_Limit の範囲で再試行する（いずれも 5.2.2 実測）。"
                "408/429/5xx はリトライされる。")
        monitor = ("4xx破棄・Retry_Limit の使い切りを "
                   "dropped_records_total とエラーログで監視する。")
    if throttle_on:
        ra = ("この出力は throttle が有効なので、5.2 以降では Retry-After 等の"
              "再試行ヒントでクールダウンし、その間リトライ回数を消費しない"
              "（公式＋5.2.2 実測: http / es / opensearch / opentelemetry "
              "いずれも Retry-After どおりの秒数で再開）。")
        fix = "throttle 有効化は確認できた。" + monitor
    else:
        ra = ("Retry-After は既定では無視される（5.1.5 でも 5.2.2 でも実測。"
              "5.2 の destination-aware throttling は出力ごとの `throttle On` "
              "明示が必須で、throttle.base/cap だけでは有効化されない）。"
              "この設定には throttle の明示がない。")
        fix = ("Fluent Bit 5.2 以降の HTTP / OpenTelemetry / Elasticsearch / "
               "OpenSearch 出力なら `throttle On` を明示して Retry-After を"
               "尊重させる。5.2 未満・対象外出力では受信側のフロー制御を"
               "Retry-After に頼らない。") + monitor
    return Finding(
        "F005", "info", "4xx 破棄と Retry-After の扱い",
        head + ra,
        fix,
        FLUENT_5_2 + "（5.2の throttling）／" + OWN_MEASUREMENT_FLUENT,
        "Fluent Bit <=5.2（Retry-After 尊重は5.2以降＋throttle On 明示時のみ）",
        component)


# --- 2026-12-24 22:30 session rules (F101-F104) ---
# Measured on Fluent Bit 5.2.2 (dummy input, dead http /
# stdout outputs, filesystem storage under /tmp):
# - F101: SERVICE storage.type filesystem WITHOUT
#   storage.inherit on leaves inputs that have no own
#   storage.type on memory (log: storage_strategy='memory',
#   no chunk files under storage.path while a dead output
#   backed up); with storage.inherit on the same config
#   runs filesystem and chunk files appear. The SERVICE
#   line alone does nothing for inputs.
# - F102: storage.delete_irrecoverable_chunks on deletes a
#   corrupt chunk file at startup ("discarding
#   irrecoverable chunk"); off keeps the file (error log
#   only), leaving manual recovery / forensics possible.
# - F103: storage.max_chunks_up 0 and "abc" both silently
#   fall back to the default 128 (startup log line
#   max_chunks_up=128, delivery normal, --dry-run passes);
#   1 is honoured. A dead setting, not a cap.
# - F104: with storage.keep.rejected on, chunks that
#   exhaust Retry_Limit are quarantined under
#   storage.path/rejected/ ("quarantined rejected chunk
#   into DLQ stream"); default off deletes them with no
#   copy left. Only flagged as info when a filesystem
#   input meets an explicitly finite Retry_Limit, i.e.
#   the operator already paid for disk buffering but the
#   final discard leaves nothing.
OWN_MEASUREMENT_2230 = ("自社実測（2026-12-24、Fluent Bit 5.2.2 "
                        "実バイナリ再現）")
FLUENT_BUFFERING = ("https://docs.fluentbit.io/manual/"
                    "administration/buffering-and-storage")


def _f101_f104_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    service = next((c for c in comps if c.kind == "service"),
                   None)
    if service is None:
        return f
    inputs = [c for c in comps if c.kind == "input"]
    outputs = [c for c in comps if c.kind == "output"]
    svc_type = (service.get("storage.type") or "").strip().lower()
    inherit_raw = service.get("storage.inherit")
    inherit_on = inherit_raw is not None and _truthy(inherit_raw)
    # F101: SERVICE storage.type does not reach inputs
    # without storage.inherit on (measured).
    if svc_type == "filesystem" and not inherit_on:
        for c in inputs:
            if c.get("storage.type"):
                continue
            placeholder = _is_placeholder(inherit_raw)
            f.append(Finding(
                "F101", "info" if placeholder else "medium",
                "SERVICE の storage.type filesystem が入力に"
                "継承されていない",
                "SERVICE に storage.type filesystem と書いても、"
                "storage.inherit on が無いと storage.type 未指定の"
                "入力はメモリバッファのままである（5.2.2 実測: "
                "storage_strategy='memory' で、宛先不達でも "
                "storage.path 配下にチャンクファイルは作られ"
                "なかった。inherit on では filesystem になり"
                "チャンクが残った）。「ディスクバッファ有効化"
                "したつもり」で再起動・OOM 時に消える。",
                "storage.inherit on を SERVICE に追加するか、"
                "各 INPUT に storage.type filesystem を明示する。"
                "起動ログの storage_strategy 行で実効値を確認"
                "すること。",
                FLUENT_BUFFERING + "（storage.inherit）／"
                + OWN_MEASUREMENT_2230,
                FLUENT_APPLIES, c.label))
    # F102: delete_irrecoverable_chunks deletes corrupt
    # chunks at startup (measured).
    dic = service.get("storage.delete_irrecoverable_chunks")
    if dic is not None and (_truthy(dic)
                            or _is_placeholder(dic)):
        f.append(Finding(
            "F102", "info" if _is_placeholder(dic) else "low",
            "storage.delete_irrecoverable_chunks 有効"
            "（破損チャンクが起動時に削除される）",
            "storage.delete_irrecoverable_chunks on では、"
            "レイアウト／ヘッダが壊れたチャンクは起動時スキャン"
            "で削除される（5.2.2 実測: 破損チャンクファイルが"
            "off では残り、on では discarding irrecoverable "
            "chunk とともに消えた）。壊れたチャンクは元々配送"
            "されないが、削除すると手動復旧と原因調査の材料が"
            "無くなる。ディスク障害・部分書き込みの兆候を"
            "消してしまう点にも注意。",
            "意図的な運用（破損チャンクで起動を止めたくない）"
            "なら、削除ログの監視と storage.checksum の検討を"
            "セットにする。復旧余地を残したいなら off にする。",
            FLUENT_BUFFERING
            + "（storage.delete_irrecoverable_chunks）／"
            + OWN_MEASUREMENT_2230,
            FLUENT_APPLIES, service.label))
    # F103: max_chunks_up 0 / non-numeric silently falls
    # back to 128 (measured).
    mcu = service.get("storage.max_chunks_up")
    if mcu is not None and not _is_placeholder(mcu):
        raw = str(mcu).strip().strip("\"'")
        try:
            val = int(raw)
            dead = val == 0
        except ValueError:
            val = None
            dead = True
        if val is not None and val < 0:
            # Measured 2026-12-24: -1 is honoured as-is in the
            # startup log (max_chunks_up=-1), i.e. the cap is
            # effectively disabled, not a fallback to 128.
            f.append(Finding(
                "F103", "low",
                "storage.max_chunks_up が負数（上限が実質無効）",
                f"storage.max_chunks_up={raw} は既定128への"
                "フォールバックではなく、そのまま効く（5.2.2 "
                "実測: 起動ログ max_chunks_up=-1）。メモリに"
                "上がるチャンク数の上限が実質無効になり、"
                "backlog が大きい再起動時にメモリを圧迫する。",
                "上限を絞る意図なら 1 以上の整数にする。"
                "無制限でよい設計なら抑制設定に理由を残す。",
                FLUENT_BUFFERING + "（storage.max_chunks_up）／"
                + OWN_MEASUREMENT_2230,
                FLUENT_APPLIES, service.label))
        elif dead:
            f.append(Finding(
                "F103", "low",
                "storage.max_chunks_up が無効値で既定128に"
                "無言フォールバック",
                f"storage.max_chunks_up={raw} は効いていない。"
                "5.2.2 実測では 0 でも abc でも起動ログは "
                "max_chunks_up=128 になり、--dry-run も警告なく"
                "通る（1 は正しく効く）。上限を絞ったつもりでも"
                "実際は既定の128チャンクまでメモリに上がるため、"
                "メモリ見積もりが外れる。",
                "1 以上の整数にする。絞る意図が無いなら行自体を"
                "消して既定128であることを明示する。",
                FLUENT_BUFFERING + "（storage.max_chunks_up）／"
                + OWN_MEASUREMENT_2230,
                FLUENT_APPLIES, service.label))
    # F104: no DLQ for retry-exhausted chunks (info, only
    # filesystem input + explicitly finite Retry_Limit).
    keep_rej = service.get("storage.keep.rejected")
    if keep_rej is None or not _truthy(keep_rej):
        def _fs_input(c):
            own = (c.get("storage.type") or "").strip().lower()
            if own:
                return own == "filesystem"
            return inherit_on and svc_type == "filesystem"
        finite = []
        for o in outputs:
            rl = o.get("retry_limit")
            if rl is None or _is_placeholder(rl):
                continue
            raw = str(rl).strip().strip("\"'").lower()
            if raw in ("no_limits", "false", "off", "no"):
                continue
            try:
                int(raw)
                finite.append(o)
            except ValueError:
                continue
        if finite and any(_fs_input(c) for c in inputs):
            f.append(Finding(
                "F104", "info",
                "リトライ枯渇チャンクの DLQ が無い"
                "（storage.keep.rejected 未有効）",
                "filesystem バッファと有限の Retry_Limit の"
                "組み合わせでは、リトライを使い切ったチャンクは"
                "どこにも残らず削除される。storage.keep.rejected "
                "on なら storage.path/rejected/ 配下に隔離保存"
                "される（5.2.2 実測: quarantined rejected chunk "
                "into DLQ stream）。ディスクバッファの費用を"
                "払っている構成では、最後の破棄だけ無言なのが"
                "惜しい。",
                "storage.keep.rejected on と storage.path の"
                "容量管理（storage.rejected.limit）を検討する。"
                "破棄でよい設計なら抑制設定に理由を残す。",
                FLUENT_BUFFERING + "（storage.keep.rejected）／"
                + OWN_MEASUREMENT_2230,
                FLUENT_APPLIES, finite[0].label))
    return f



# --- 2026-12-24 23:30 session rules (F105-F109, V058-V059) ---
# Measured on Fluent Bit 5.2.2 / Vector 0.64.0:
# - F105: storage.backlog.mem_limit 0 -> queue memory limit 0b;
#   pre-existing filesystem chunks are registered but never
#   queued/delivered (0/20 delivered, fresh input flowed);
#   5M control delivered 20/20. Non-numeric "abc" -> queue
#   memory limit inf(null): the intended cap becomes unlimited.
#   1 -> 1b honoured.
# - F106: storage.checksum abc -> checksum=off in startup log,
#   no warning, --dry-run passes; "on" -> checksum=on.
# - F107: SERVICE storage.type bogus + storage.inherit on ->
#   warn "invalid global storage type 'bogus', using default
#   'memory'" and inputs run memory. (INPUT-level bogus is a
#   startup error, so only the SERVICE line is silent.)
# - F108: storage.keep.rejected on + storage.rejected.limit
#   10K with a ~120KB chunk -> "DLQ size limit exceeded ...
#   rejected chunk copy skipped", 0 files; 100M quarantined.
#   abc / 0 -> "invalid DLQ size limit" at reject time and the
#   copy is skipped. The DLQ the operator enabled saves nothing.
# - F109: record_modifier Allowlist_key level delivered
#   {"level":"info"} with the log body gone; allowlist matching
#   no field delivered 0 records. Counts can look normal while
#   the body is gone.
# - V058/V059: aws_s3 batch_encoding parquet validates on
#   0.64.0 with schema_mode unset (relaxed default: extra fields
#   silently dropped per official docs) and with compression:
#   gzip alongside (docs: top-level compression is bypassed
#   when batch_encoding is used). Bogus schema_mode is a load
#   error, so only the silent defaults are flagged.
OWN_MEASUREMENT_2330B = ("自社実測（2026-12-24、Fluent Bit 5.2.2 / "
                         "Vector 0.64.0 実バイナリ再現）")
VECTOR_S3 = "https://vector.dev/docs/reference/configuration/sinks/aws_s3/"


def _f105_f109_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    service = next((c for c in comps if c.kind == "service"),
                   None)
    inputs = [c for c in comps if c.kind == "input"]
    if service is not None:
        has_fs = any((c.get("storage.type") or "").strip().lower()
                     == "filesystem" for c in inputs) or \
            (service.get("storage.type") or "").strip().lower() \
            == "filesystem"
        # F105: backlog.mem_limit 0 / tiny / non-numeric.
        raw = service.get("storage.backlog.mem_limit")
        if raw is not None and not _is_placeholder(raw):
            val = _parse_size_value(str(raw).strip().strip("\"'"))
            if val is None:
                f.append(Finding(
                    "F105", "low",
                    "storage.backlog.mem_limit が無効値で無制限化",
                    f"storage.backlog.mem_limit={raw} は数値として"
                    "読めず、上限が無制限になる（5.2.2 実測: "
                    "queue memory limit: inf(null)、警告なし、"
                    "--dry-run 通過）。絞ったつもりでも再起動時の"
                    "backlog 昇格でメモリを圧迫しうる。",
                    "5M のようなサイズ表記にする。既定（5M）で"
                    "よいなら行自体を消す。",
                    FLUENT_BUFFERING
                    + "（storage.backlog.mem_limit）／"
                    + OWN_MEASUREMENT_2330B,
                    FLUENT_APPLIES, service.label))
            elif val == 0:
                f.append(Finding(
                    "F105", "medium" if has_fs else "info",
                    "storage.backlog.mem_limit 0（backlog が"
                    "配送されない）",
                    "storage.backlog.mem_limit 0 では、前回実行の"
                    "未配送 filesystem チャンクは登録されるだけで"
                    "メモリへ昇格せず、一切配送されない（5.2.2 "
                    "実測: 既存20件中0件配送、新規入力は通常配送。"
                    "5M では20件全て配送）。障害復旧・再起動の"
                    "たびに滞留分だけが静かに取り残される。",
                    "既定の 5M 以上にする。意図的に backlog 配送を"
                    "止める運用なら抑制設定に理由を残す。",
                    FLUENT_BUFFERING
                    + "（storage.backlog.mem_limit）／"
                    + OWN_MEASUREMENT_2330B,
                    FLUENT_APPLIES, service.label))
            elif val < 256 * 1024:
                f.append(Finding(
                    "F105", "low",
                    "storage.backlog.mem_limit が極小"
                    "（backlog 回復が極端に遅い）",
                    f"storage.backlog.mem_limit={raw} はチャンク"
                    "1個分（平均約2MB）よりはるかに小さい。"
                    "backlog チャンクは1個ずつ昇格・配送の直列"
                    "ドレインになり、再起動後の回復が極端に"
                    "遅くなる（0 では全く配送されないことを"
                    "5.2.2 で実測）。",
                    "既定の 5M 以上を目安にする。メモリ制約で"
                    "絞る場合もチャンクサイズより大きくする。",
                    FLUENT_BUFFERING
                    + "（storage.backlog.mem_limit）／"
                    + OWN_MEASUREMENT_2330B,
                    FLUENT_APPLIES, service.label))
        # F106: storage.checksum invalid value -> off.
        raw = service.get("storage.checksum")
        if raw is not None and not _is_placeholder(raw):
            v = str(raw).strip().strip("\"'").lower()
            if v not in ("on", "off", "true", "false", "yes",
                         "no", "1", "0"):
                f.append(Finding(
                    "F106", "low",
                    "storage.checksum が無効値で off 扱い",
                    f"storage.checksum={raw} は有効な真偽値では"
                    "なく、checksum=off として起動する（5.2.2 "
                    "実測: abc で起動ログ checksum=off、警告なし、"
                    "--dry-run 通過。on では checksum=on）。"
                    "整合性検査を有効化したつもりでも、化けた"
                    "チャンクを検出できない。",
                    "on / off のどちらかを正確に書く。起動ログの "
                    "checksum= 行で実効値を確認すること。",
                    FLUENT_BUFFERING + "（storage.checksum）／"
                    + OWN_MEASUREMENT_2330B,
                    FLUENT_APPLIES, service.label))
        # F107: SERVICE storage.type invalid -> memory default.
        raw = service.get("storage.type")
        if raw is not None and not _is_placeholder(raw):
            v = str(raw).strip().strip("\"'").lower()
            if v and v not in ("memory", "filesystem", "memrb"):
                f.append(Finding(
                    "F107", "medium",
                    "SERVICE の storage.type が無効値で memory "
                    "扱い",
                    f"SERVICE の storage.type={raw} は無効値で、"
                    "既定の memory として扱われる（5.2.2 実測: "
                    "invalid global storage type の warn のみで"
                    "起動し、storage.inherit on でも入力は "
                    "memory のまま）。INPUT 側の無効値は起動"
                    "エラーになるが、SERVICE 側は静かに"
                    "メモリバッファへ倒れるため、"
                    "filesystem 化したつもりで再起動・OOM 時に"
                    "滞留分が消える。",
                    "filesystem / memory / memrb のどれかを正確に"
                    "書く。起動ログの storage_strategy 行で"
                    "実効値を確認すること。",
                    FLUENT_BUFFERING + "（storage.type）／"
                    + OWN_MEASUREMENT_2330B,
                    FLUENT_APPLIES, service.label))
        # F108: rejected.limit invalid / tiny with DLQ enabled.
        keep = service.get("storage.keep.rejected")
        raw = service.get("storage.rejected.limit")
        if (keep is not None and _truthy(keep)
                and raw is not None
                and not _is_placeholder(raw)):
            val = _parse_size_value(str(raw).strip().strip("\"'"))
            if val is None or val == 0:
                f.append(Finding(
                    "F108", "medium",
                    "storage.rejected.limit が無効値で DLQ が"
                    "何も保存しない",
                    f"storage.keep.rejected on でも "
                    f"storage.rejected.limit={raw} は無効値で、"
                    "リトライ枯渇時に invalid DLQ size limit の "
                    "warn とともに隔離コピーがスキップされる"
                    "（5.2.2 実測: abc でも 0 でも rejected "
                    "配下にファイルは残らなかった）。DLQ を"
                    "有効化したつもりで救済が無い。",
                    "100M のようなサイズ表記にする。DLQ の"
                    "容量管理が不要なら行自体を消す。",
                    FLUENT_BUFFERING
                    + "（storage.rejected.limit）／"
                    + OWN_MEASUREMENT_2330B,
                    FLUENT_APPLIES, service.label))
            elif val < 1024 * 1024:
                f.append(Finding(
                    "F108", "low",
                    "storage.rejected.limit が極小（DLQ が"
                    "チャンクを保存できない）",
                    f"storage.rejected.limit={raw} はチャンク"
                    "1個分（平均約2MB）未満で、最初の rejected "
                    "チャンクから上限超過でコピーがスキップ"
                    "されうる（5.2.2 実測: 10K 制限に約120KB の"
                    "チャンクで DLQ size limit exceeded、保存"
                    "0件。100M では隔離保存された）。古いものの"
                    "追い出しではなく、新規保存の拒否である点に"
                    "注意。",
                    "チャンク数個分（10M 以上を目安）にする。"
                    "小さいレコード専用で意図的なら抑制設定に"
                    "理由を残す。",
                    FLUENT_BUFFERING
                    + "（storage.rejected.limit）／"
                    + OWN_MEASUREMENT_2330B,
                    FLUENT_APPLIES, service.label))
    # F109: record_modifier allowlist without a body key.
    body_keys = {"log", "message", "msg", "event",
                 "original_message", "text", "body"}
    for c in comps:
        if c.kind != "filter":
            continue
        if (c.get("name") or "").strip().lower() \
                != "record_modifier":
            continue
        keys = []
        for raw in _prop_values(c, "allowlist_key",
                                "whitelist_key"):
            if _is_placeholder(raw):
                keys = None
                break
            value = raw.strip()
            if value.startswith("[") and value.endswith("]"):
                keys.extend(k.strip().strip("\"'")
                            for k in value[1:-1].split(",")
                            if k.strip())
            elif value:
                keys.append(value.strip("\"'"))
        if keys and not (set(k.lower() for k in keys)
                         & body_keys):
            f.append(Finding(
                "F109", "low",
                "record_modifier allowlist に本文キーが無い",
                f"allowlist_key は {sorted(keys)} 以外を全て"
                "除去する。本文キー（log / message 等）が"
                "含まれていないため、レコードは配送されても"
                "本文が消えた空同然のレコードになる（5.2.2 "
                "実測: allowlist_key level で {\"level\":"
                "\"info\"} のみ配送され log 本文は消えた。"
                "どのキーにも一致しない allowlist では0件"
                "配送）。件数メトリクスは正常に見えるため"
                "気づきにくい。",
                "本文キーを allowlist_key に加える。意図的な"
                "フィールド絞り込み（コスト削減・PII 除去）"
                "なら抑制設定に理由を残す。",
                FLUENT_FILTERS + "record-modifier／"
                + OWN_MEASUREMENT_2330B,
                FLUENT_APPLIES, c.label))
    return f


def _v058_v059_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        if c.kind != "sink":
            continue
        codec = (c.get("batch_encoding.codec") or "") \
            .strip().strip("\"'").lower()
        if codec != "parquet":
            continue
        mode = c.get("batch_encoding.schema_mode")
        mode_v = (str(mode).strip().strip("\"'").lower()
                  if mode is not None else None)
        if mode_v is None or mode_v == "relaxed":
            if mode is not None and _is_placeholder(mode):
                continue
            f.append(Finding(
                "V058", "low",
                "Parquet batch_encoding の schema_mode relaxed"
                "（余分フィールドが無言破棄）",
                "batch_encoding.codec parquet で schema_mode が"
                + ("未指定（既定 relaxed）" if mode_v is None
                   else "relaxed")
                + " の場合、スキーマに無いフィールドは無言で"
                "破棄され、欠落フィールドは null 化される"
                "（公式ドキュメント明記。0.64.0 実測: "
                "validate は警告なく通過）。上流が新フィールドを"
                "追加しても Parquet には永遠に現れず、"
                "エラーも出ない。",
                "schema_mode: strict にして余分フィールドを"
                "エラーとして検出するか、relaxed が設計意図"
                "なら明示して抑制設定に理由を残す。",
                VECTOR_S3 + "（batch_encoding.schema_mode）／"
                + OWN_MEASUREMENT_2330B,
                VECTOR_APPLIES, c.label))
        comp = c.get("compression")
        if comp is not None and not _is_placeholder(comp):
            comp_v = str(comp).strip().strip("\"'").lower()
            if comp_v and comp_v != "none":
                f.append(Finding(
                    "V059", "info",
                    "batch_encoding 使用時は compression が"
                    "無効（bypass）",
                    f"batch_encoding 使用時はトップレベルの "
                    f"compression={comp} が bypass され、"
                    "圧縮は Parquet 側の codec 設定に従う"
                    "（公式ドキュメント明記。0.64.0 実測: "
                    "compression gzip 併記でも validate 通過）。"
                    "「gzip 圧縮されているはず」という前提の"
                    "読み手・ライフサイクル設計と実態がずれる。",
                    "compression 行を消し、圧縮は batch_encoding "
                    "側（parquet compression codec）で明示する。",
                    VECTOR_S3 + "（batch_encoding / compression）／"
                    + OWN_MEASUREMENT_2330B,
                    VECTOR_APPLIES, c.label))
    return f


# --- 2026-12-25 00:30 session rules (V060-V065, F110-F113) ---
# Measured on Vector 0.64.0 / Fluent Bit 5.2.2:
# - V060: log_to_metric with metrics: [] (or no metrics key)
#   validates and exits 0 delivering nothing; a numeric-field
#   counter control delivered. all_metrics is the exception.
# - V061: filter condition 'false' validates, exits 0, 0
#   delivered ('true' control delivered).
# - V062: exec source include_stderr: false (schema default
#   true) drops stderr lines entirely; true delivered both.
# - V063: schema defaults -- mqtt quality_of_service default
#   atleastonce, redis data_type default list, nats jetstream
#   default {enabled: false}. atmostonce / channel / core NATS
#   are fire-and-forget pub/sub: no subscriber, no delivery,
#   no error back to the sender.
# - V064: datadog_logs truncate_oversized_logs is an options
#   object (bool is rejected by validate); schema text says
#   untruncated oversized logs can be truncated by the Datadog
#   intake, max_payload_bytes default 5,000,000, and single
#   events still over max_payload_bytes are dropped.
# - V065: aws_cloudwatch_logs batch.max_bytes 5,000,000 /
#   max_events 50,000 validates silently; PutLogEvents limits
#   are 1,048,576 bytes / 10,000 events per batch (AWS docs).
# - F110: splunk event_key $log delivered {"event":"hello"}
#   only -- level/host dropped, HEC 200/204. A missing event_key
#   field falls back to the whole record (measured), so the
#   finding is about the other fields, not empty events.
# - F111: counter output alone delivered nothing anywhere
#   (counts only); it also drew bogus F001 retry findings, so
#   it is treated like null (F010): info + skip retry rules.
# - F112: file format template {level} {message} {log}
#   delivered "info {message} hello": unreferenced fields are
#   dropped and a missing key stays literal in the output.
# - F113: kinesis log_key/data_keys whitelist (official docs;
#   AWS endpoint not measured locally).
# Rejected after measurement: influxdb without sequence_tag
# still emits _seq=0,1,2 on 5.2.2 (auto sequence tag), and
# exec input buf_size 32k delivered a 100k line in full -- no
# rules for either.
OWN_MEASUREMENT_0030 = ("自社実測（2026-12-25、Vector 0.64.0 / "
                        "Fluent Bit 5.2.2 実バイナリ再現）")
VECTOR_DATADOG = ("https://vector.dev/docs/reference/configuration/"
                  "sinks/datadog_logs/")
VECTOR_LOG_TO_METRIC = ("https://vector.dev/docs/reference/"
                        "configuration/transforms/log_to_metric/")
FLUENT_SPLUNK = "https://docs.fluentbit.io/manual/pipeline/outputs/splunk"
FLUENT_KINESIS = "https://docs.fluentbit.io/manual/pipeline/outputs/kinesis"
AWS_PUT_LOG_EVENTS = ("https://docs.aws.amazon.com/AmazonCloudWatchLogs/"
                      "latest/APIReference/API_PutLogEvents.html")



def _is_constant_false(cond) -> bool:
    """True only for VRL conditions that are constant false with
    no field reference: `false`, `!true`, `(false)`,
    `false || false`, `true && false`, numeric `1 == 2`.
    Measured 2026-12-26 on Vector 0.64.0 (stdin -> filter ->
    console): every such form validated (exit 0) and delivered
    0/2, while `true` delivered 2/2. Anything referencing a
    field (`.x == false`, `false || .x`) is not constant and
    returns False here."""
    if cond is None:
        return False
    text = str(cond).strip().strip("\"'").strip()
    if not text or _is_placeholder(text):
        return False
    m = re.fullmatch(
        r"(-?\d+(?:\.\d+)?)\s*(==|!=|<=|>=|<|>)"
        r"\s*(-?\d+(?:\.\d+)?)", text)
    if m:
        left, op, right = float(m.group(1)), m.group(2), \
            float(m.group(3))
        return {"==": left == right, "!=": left != right,
                "<": left < right, "<=": left <= right,
                ">": left > right, ">=": left >= right}[op] \
            is False
    tokens = re.findall(r"true|false|&&|\|\||!|\(|\)", text)
    if not tokens or "".join(tokens) != re.sub(r"\s+", "", text):
        return False
    expr = " ".join(
        {"true": "True", "false": "False", "&&": "and",
         "||": "or", "!": "not"}.get(t, t) for t in tokens)
    try:
        return eval(expr, {"__builtins__": {}}, {}) is False
    except Exception:
        return False


def _v060_v065_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        if c.kind == "transform" and ctype == "log_to_metric":
            metrics = c.get("metrics")
            has_entries = any(k.startswith("metrics.")
                              for k in c.props)
            empty = (metrics is None
                     or str(metrics).strip() in ("[]", ""))
            if empty and not has_entries and not _truthy(
                    c.get("all_metrics") or "") \
                    and not _is_placeholder(metrics):
                f.append(Finding(
                    "V060", "high",
                    "log_to_metric に metrics 定義がない"
                    "（入力が消費され何も出ない）",
                    "metrics が空／未指定で all_metrics も有効で"
                    "ない log_to_metric は、入力ログを消費して"
                    "メトリクスを1件も生成しない（0.64.0 実測: "
                    "validate 通過、終了コード0、配送0件。"
                    "metrics を1件定義した対照では配送された）。"
                    "下流 sink が空のまま正常稼働に見える。",
                    "metrics に生成するメトリクスを定義するか、"
                    "入力自体がメトリクス構造なら all_metrics: "
                    "true にする。不要な transform なら削除する。",
                    VECTOR_LOG_TO_METRIC + "／"
                    + OWN_MEASUREMENT_0030,
                    VECTOR_APPLIES, c.label))
        if c.kind == "transform" and ctype == "filter":
            cond = c.get("condition.source") or c.get("condition")
            cond_v = (str(cond).strip().strip("\"'").strip()
                      if cond is not None else "")
            if _is_constant_false(cond_v):
                f.append(Finding(
                    "V061", "high",
                    "filter の condition が定数 false"
                    "（全イベント破棄）",
                    "condition が定数 false（" + cond_v + "）の filter は"
                    "全イベントを破棄する（0.64.0 実測: validate "
                    "通過、終了コード0、配送0件。true の対照では"
                    "配送された）。一時停止のつもりで残した設定"
                    "や条件書き換えミスが、エラーなく全量喪失に"
                    "なる。",
                    "意図した全量破棄なら blackhole / 削除で明示"
                    "し、そうでなければ condition を実条件に"
                    "直す。",
                    VECTOR_ROUTE + "（filter）／"
                    + OWN_MEASUREMENT_0030,
                    VECTOR_APPLIES, c.label))
        if c.kind == "source" and ctype == "exec":
            inc = c.get("include_stderr")
            if inc is not None and str(inc).strip().strip(
                    "\"'").lower() == "false":
                f.append(Finding(
                    "V062", "low",
                    "exec source の include_stderr: false"
                    "（標準エラーが消える）",
                    "include_stderr の既定は true（0.64.0 "
                    "generate-schema で確認）。false では"
                    "コマンドの標準エラー出力がイベント化され"
                    "ず捨てられる（実測: stdout のみ配送、"
                    "true では stderr も配送）。障害時の"
                    "エラーメッセージほど消える。",
                    "stderr も拾うなら include_stderr を外す／"
                    "true にする。意図的に捨てるなら抑制設定に"
                    "理由を残す。",
                    "https://vector.dev/docs/reference/"
                    "configuration/sources/exec/／"
                    + OWN_MEASUREMENT_0030,
                    VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype == "mqtt":
            qos = (c.get("quality_of_service") or "").strip() \
                .strip("\"'").lower()
            if qos == "atmostonce":
                f.append(Finding(
                    "V063", "low",
                    "mqtt quality_of_service: atmostonce"
                    "（QoS0、配送確認なし）",
                    "quality_of_service の既定は atleastonce"
                    "（0.64.0 generate-schema で確認）。"
                    "atmostonce（QoS0）は fire-and-forget で、"
                    "購読者がいない・切断中のメッセージは"
                    "保存されず消え、送信側にエラーも返らない。",
                    "atleastonce（既定）に戻すか、リアルタイム"
                    "用途で欠落許容なら抑制設定に理由を残す。",
                    "https://vector.dev/docs/reference/"
                    "configuration/sinks/mqtt/／"
                    + OWN_MEASUREMENT_0030,
                    VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype == "redis":
            dtype = (c.get("data_type") or "").strip() \
                .strip("\"'").lower()
            if dtype == "channel":
                f.append(Finding(
                    "V063", "low",
                    "redis data_type: channel"
                    "（Pub/Sub、購読者不在で消える）",
                    "data_type の既定は list（0.64.0 "
                    "generate-schema で確認）。channel は"
                    "Redis Pub/Sub で、今つながっている購読者"
                    "にしか届かず、購読者不在・切断中の"
                    "メッセージは保存されず消える。送信側は"
                    "成功扱いになる。",
                    "永続化が要るなら data_type: list（既定）に"
                    "する。Pub/Sub が設計意図なら抑制設定に"
                    "理由を残す。",
                    "https://vector.dev/docs/reference/"
                    "configuration/sinks/redis/／"
                    + OWN_MEASUREMENT_0030,
                    VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype == "nats":
            if not _truthy(c.get("jetstream.enabled") or ""):
                f.append(Finding(
                    "V063", "info",
                    "nats sink は JetStream 無効"
                    "（Core NATS、購読者不在で消える）",
                    "jetstream の既定は {enabled: false}"
                    "（0.64.0 generate-schema で確認）。"
                    "Core NATS は購読者がいない subject への"
                    "publish を保存せず、切断中の購読者分も"
                    "消える。送信側にエラーは返らない。",
                    "永続化・再送が要るなら jetstream.enabled: "
                    "true（stream 必須）にする。リアルタイム"
                    "用途なら対応不要。",
                    "https://vector.dev/docs/reference/"
                    "configuration/sinks/nats/／"
                    + OWN_MEASUREMENT_0030,
                    VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype == "datadog_logs":
            trunc = c.get("truncate_oversized_logs")
            has_trunc = trunc is not None or any(
                k.startswith("truncate_oversized_logs")
                for k in c.props)
            payload = _to_float(c.get("max_payload_bytes"))
            if not has_trunc or (payload is not None
                                 and payload > 5000000):
                over = payload is not None and payload > 5000000
                f.append(Finding(
                    "V064", "medium" if over else "low",
                    "datadog_logs の巨大ログ切り捨て対策がない"
                    if not over else
                    "datadog_logs max_payload_bytes が"
                    "Datadog API 上限超",
                    ("max_payload_bytes=" + str(int(payload))
                     + " は Datadog API の標準上限 5,000,000 を"
                     "超える（公式: 上限超は推奨されない。"
                     "互換エンドポイント向け）。通常の Datadog "
                     "宛ではバッチ拒否・切り捨ての対象になる。"
                     if over else
                     "truncate_oversized_logs 未設定では、"
                     "Datadog の1ログ上限（既定 max_log_bytes "
                     "1,000,000）を超えたログが無加工で送られ、"
                     "Datadog 側で切り捨てられ得る（公式スキーマ"
                     "明記: intake がさらに切り捨てる場合がある）。"
                     "max_payload_bytes（既定 5,000,000）を超えた"
                     "単体イベントは Vector 側で破棄される。"
                     "送信成功に見えて本文末尾が欠ける。"),
                    "truncate_oversized_logs: {} を有効化して"
                    "Vector 側で切り捨てを明示化する（bool では"
                    "なくオブジェクト形式。true は validate で"
                    "拒否される、0.64.0 実測）。"
                    + ("max_payload_bytes は 5,000,000 以下に"
                       "戻す（互換エンドポイントなら抑制）。"
                       if over else ""),
                    VECTOR_DATADOG + "／" + OWN_MEASUREMENT_0030,
                    VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype == "aws_cloudwatch_logs":
            mb = _to_float(c.get("batch.max_bytes"))
            me = _to_float(c.get("batch.max_events"))
            over = []
            if mb is not None and mb > 1048576:
                over.append(f"batch.max_bytes={int(mb)}"
                            "（上限 1,048,576）")
            if me is not None and me > 10000:
                over.append(f"batch.max_events={int(me)}"
                            "（上限 10,000）")
            if over:
                f.append(Finding(
                    "V065", "medium",
                    "aws_cloudwatch_logs の batch が"
                    "PutLogEvents 上限超",
                    "、".join(over) + " は CloudWatch Logs "
                    "PutLogEvents の1バッチ上限を超える"
                    "（AWS 公式）。Vector 0.64.0 の validate "
                    "は警告なく通過する（実測）ため、実行時に"
                    "バッチ全体が拒否され、リトライ枯渇後に"
                    "まとめて落ちる形になり得る。",
                    "batch.max_bytes を 1,048,576 以下、"
                    "batch.max_events を 10,000 以下にする"
                    "（未設定の既定は上限内）。",
                    AWS_PUT_LOG_EVENTS + "／"
                    + OWN_MEASUREMENT_0030,
                    VECTOR_APPLIES, c.label))
    return f


def _f110_f113_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        if c.kind != "output":
            continue
        name = (c.get("name") or "").strip().lower()
        if name == "splunk":
            event_key = c.get("event_key")
            if event_key and not _is_placeholder(event_key):
                has_field = c.get("event_field") is not None
                f.append(Finding(
                    "F110", "info" if has_field else "low",
                    "splunk event_key で他フィールドが落ちる",
                    f"event_key {event_key} を付けると、その値"
                    "だけが HEC の event になり、level / host "
                    "等の他フィールドは送られない（5.2.2 実測: "
                    "{log, level, host} が event=log値のみ "
                    "のみで配送、HEC は成功応答）。指定キーが"
                    "レコードに無い場合はレコード全体に"
                    "フォールバックする（実測）ため、空イベント"
                    "にはならないが、パーサで log を分解した後"
                    "に event_key $log が残っていると構造化"
                    "フィールドが黙って消える。"
                    + ("event_field 併記があるため info とした。"
                       if has_field else ""),
                    "他フィールドも要るなら event_field で明示"
                    "するか event_key を外す（全体が event に"
                    "ネストされる）。意図的なら抑制設定に理由を"
                    "残す。",
                    FLUENT_SPLUNK + "（event_key）／"
                    + OWN_MEASUREMENT_0030,
                    FLUENT_APPLIES, c.label))
        if name in ("file", "http", "tcp", "stdout"):
            fmt = (c.get("format") or "").strip().lower()
            template = c.get("template")
            if fmt == "template" and template:
                f.append(Finding(
                    "F112", "low",
                    "format template で参照外フィールドが"
                    "落ちる",
                    f"format template（{template}）は参照した"
                    "キーだけを出力し、他フィールドは落ちる。"
                    "存在しないキーは空文字ではなく {key} の"
                    "リテラルのまま出力される（5.2.2 実測: "
                    "{level} {message} {log} が "
                    "\"info {message} hello\" になった）。"
                    "フィールド改名・追加に追随しないと、"
                    "出力は成功したまま中身が欠ける／化ける。",
                    "必要なフィールドを template に列挙し、"
                    "上流パーサの生成キーと一致させる。"
                    "全フィールドが要るなら format json 等に"
                    "戻す。",
                    FLUENT_MANUAL + "（File output: format "
                    "template）／" + OWN_MEASUREMENT_0030,
                    FLUENT_APPLIES, c.label))
        if name in ("kinesis_streams", "kinesis_firehose"):
            keys = [k for k in ("log_key", "data_keys")
                    if c.get(k)]
            if keys:
                f.append(Finding(
                    "F113", "low",
                    "kinesis " + "/".join(keys)
                    + " で送信フィールドが絞られる",
                    "log_key を指定するとそのキーの値だけ、"
                    "data_keys を指定するとそのキーだけが"
                    "送られる（公式ドキュメント明記。AWS "
                    "エンドポイントでの実測は未実施）。後から"
                    "追加されたフィールド（kubernetes "
                    "メタデータ等）や改名されたキーは黙って"
                    "落ち、配送自体は成功する。",
                    "送るべきフィールドを data_keys に列挙し"
                    "直すか、全体送信に戻す。意図的な絞り込み"
                    "なら抑制設定に理由を残す。",
                    FLUENT_KINESIS + "（log_key / data_keys）",
                    FLUENT_APPLIES, c.label))
    return f


# --- 2026-12-25 01:30 session rules (V066-V068, F114-F117) ---
# Measured on Vector 0.64.0 / Fluent Bit 5.2.2:
# - V066: route branch condition 'false' validates, exits 0, the
#   branch sink receives nothing ('true' control delivered both).
#   exclusive_route first branch 'false' likewise. Parser fix in
#   the same session: repeated keys under routes:/metrics: list
#   items were misread as duplicate definitions (G002 high false
#   positive on a normal two-route exclusive_route).
# - V067: remap source 'del(.)' delivers {} per event, exit 0.
#   '. = {}' also validates.
# - V068: azure_blob schema: blob_type block (default) has
#   blob_append_uuid default true / blob_time_format default %s;
#   append type appends batches to one blob keyed by prefix+time.
#   validate passes blob_append_uuid=false + blob_time_format %F
#   and append + %F. Official docs: append blobs cap at 50,000
#   blocks, one block per flush.
# - F114: loki tenant_id_key_error_handling default
#   partial_success (official): failed tenants' records are
#   dropped and the chunk counts as success. --dry-run passes
#   both partial_success (implicit) and partial_error.
# - F115: tail exclude_path superset of path delivered 0 files;
#   no-exclude and unrelated-exclude controls delivered both
#   lines. Conservative glob-superset shapes only.
# - F116: syslog UDP buffer size is buffer_chunk_size only
#   (default 32,768, official); buffer_max_size alone does not
#   raise the UDP message cap. --dry-run passes the trap shape.
# - F117: http body_key $log + headers_key $hdrs delivered body
#   "hello" only; level/host dropped, HTTP 200. Without body_key
#   the whole record was delivered. body_key without headers_key
#   fails init (loud), so only the pair is flagged.
# Extensions: F044 now covers gcs static_file_path (official gcs
# page, --dry-run passes), F047 covers opensearch
# drop_unrecoverable_records (--dry-run passes), V018 no longer
# flags bulk.index templates when bulk.fallback_index is set
# (validate accepts that spelling; top-level fallback_index is
# rejected). Rejected: http body_key alone (init failure, loud),
# csv_column_names is a boolean in 5.2.2, not a field whitelist.
OWN_MEASUREMENT_0130 = ("自社実測（2026-12-25、Vector 0.64.0 / "
                        "Fluent Bit 5.2.2 実バイナリ再現）")
VECTOR_AZURE_BLOB = ("https://vector.dev/docs/reference/"
                     "configuration/sinks/azure_blob/")
FLUENT_LOKI = ("https://docs.fluentbit.io/manual/data-pipeline/"
               "outputs/loki")
FLUENT_TAIL = ("https://docs.fluentbit.io/manual/data-pipeline/"
               "inputs/tail")
FLUENT_SYSLOG_IN = ("https://docs.fluentbit.io/manual/"
                    "data-pipeline/inputs/syslog")
FLUENT_HTTP_OUT = ("https://docs.fluentbit.io/manual/"
                   "data-pipeline/outputs/http")


def _v066_v068_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        if c.kind == "transform" and ctype == "route":
            for key, val in sorted(c.props.items()):
                if not key.startswith("route."):
                    continue
                branch = key[len("route."):]
                cond = None
                if "." not in branch:
                    cond = val
                elif branch.endswith(".source"):
                    branch = branch[:-len(".source")]
                    cond = val
                if cond is not None and _is_constant_false(cond):
                    f.append(Finding(
                        "V066", "medium",
                        "route 分岐 " + branch
                        + " の condition が定数 false"
                        "（分岐先に何も届かない）",
                        "route の分岐 condition がリテラル false "
                        "だと、その分岐出力には1件も流れず、"
                        "接続先 sink は空のまま正常稼働に見える"
                        "（0.64.0 実測: validate 通過、終了"
                        "コード0、分岐先配送0件。true の対照では"
                        "配送）。全イベントは _unmatched 側へ"
                        "回るため、破棄ではなく宛先の取り違え"
                        "として静かに残る。一時停止のつもりで"
                        "残した設定や条件書き換えミスが典型。",
                        "意図した無効化なら分岐と接続先を削除"
                        "して明示し、そうでなければ condition "
                        "を実条件に直す。",
                        VECTOR_ROUTE + "／" + OWN_MEASUREMENT_0130,
                        VECTOR_APPLIES, c.label))
        if c.kind == "transform" and ctype == "exclusive_route":
            conds = []
            raw = c.get("routes.conditions")
            if raw:
                conds = raw.split("\x1f")
            elif c.get("routes"):
                conds = re.findall(
                    r"'condition':\s*'([^']*)'", c.props["routes"])
            names = (c.props.get("routes.names", "").split(",")
                     if c.get("routes.names") else [])
            for i, cond in enumerate(conds):
                if _is_constant_false(cond):
                    branch = names[i] if i < len(names) and names[i] \
                        else str(i)
                    f.append(Finding(
                        "V066", "medium",
                        "exclusive_route 分岐 " + branch
                        + " の condition が定数 false"
                        "（分岐先に何も届かない）",
                        "exclusive_route の分岐 condition が"
                        "リテラル false だと、その分岐には1件も"
                        "流れず接続先 sink は空のままになる"
                        "（0.64.0 実測: validate 通過、終了"
                        "コード0、分岐先配送0件）。後続分岐が"
                        "受けるため全損ではないが、宛先別に"
                        "分けたはずの経路が死んでいることに"
                        "気づきにくい。",
                        "意図した無効化なら分岐を削除して明示"
                        "し、そうでなければ condition を実条件"
                        "に直す。",
                        VECTOR_ROUTE + "／" + OWN_MEASUREMENT_0130,
                        VECTOR_APPLIES, c.label))
        if c.kind == "transform" and ctype == "remap":
            src = c.get("source") or ""
            lines = [ln.strip().rstrip(";") for ln in
                     str(src).splitlines() if ln.strip()
                     and not ln.strip().startswith("#")]
            wipe = [ln for ln in lines
                    if re.fullmatch(r"del\(\s*\.\s*\)", ln)
                    or re.fullmatch(r"\.\s*=\s*\{\s*\}", ln)]
            # Only when nothing after the wipe rebuilds fields:
            # a later assignment makes it a deliberate rebuild.
            if wipe:
                last_wipe = max(lines.index(ln) for ln in wipe)
                rebuilds = any(
                    re.match(r"\.[A-Za-z_@]", ln)
                    for ln in lines[last_wipe + 1:])
                if not rebuilds:
                    f.append(Finding(
                        "V067", "high",
                        "remap がイベント全体を空にする"
                        "（del(.) / . = {}）",
                        "remap source の " + wipe[-1] + " は"
                        "イベントの全フィールドを消し、後段で"
                        "再構築もされていない。0.64.0 実測では"
                        "validate 通過・終了コード0で、配送"
                        "されるのは {} の空イベントだけだった。"
                        "配送件数は正常に見えるため、件数監視"
                        "では気づけない。本文だけ消すつもりの"
                        "del(.message) との書き間違いが典型。",
                        "特定フィールドだけ消すなら del(.field) "
                        "に直す。全体置換が意図なら置換後の"
                        "フィールド代入を明示する。",
                        "https://vector.dev/docs/reference/"
                        "configuration/transforms/remap/／"
                        + OWN_MEASUREMENT_0130,
                        VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype == "azure_blob":
            blob_type = (c.get("blob_type") or "block").strip() \
                .strip("\"'").lower()
            fmt = c.get("blob_time_format")
            fmt_eff = "%s" if fmt is None else str(fmt).strip() \
                .strip("\"'")
            prefix = c.get("blob_prefix") or "blob/%F/"
            gran = _key_time_granularity(prefix + fmt_eff)
            if blob_type == "append":
                if gran == "coarse":
                    f.append(Finding(
                        "V068", "medium",
                        "azure_blob append の blob_time_format が"
                        "粗く 50,000 ブロック上限に当たる",
                        "blob_type: append は blob_prefix＋"
                        "blob_time_format で決まる同一 blob へ"
                        "バッチごとに1ブロック追記する。append "
                        "blob の上限は 50,000 ブロック（公式）"
                        "で、時刻粒度が日以下／時刻なしだと"
                        "同一 blob への追記が続き、上限到達後は"
                        "キー切替まで書き込みが拒否され続ける。"
                        "日粒度では約2.3MiB/s の流量で到達する"
                        "計算になる。validate は警告なく通る"
                        "（0.64.0 実測）。",
                        "blob_time_format を時間粒度（既定相当）"
                        "以上に細かくするか、流量に対して"
                        "50,000 ブロック／期間に収まることを"
                        "確認する。",
                        VECTOR_AZURE_BLOB + "（blob_type: append / "
                        "50,000 blocks）／" + OWN_MEASUREMENT_0130,
                        VECTOR_APPLIES, c.label))
            else:
                uuid_v = c.get("blob_append_uuid")
                if uuid_v is not None and not _truthy(uuid_v):
                    templated = "{{" in (prefix + fmt_eff)
                    if _is_placeholder(uuid_v) or \
                            _is_placeholder(fmt):
                        sev = "info"
                    elif templated:
                        sev = "medium"
                    elif gran == "coarse":
                        sev = "high"
                    elif gran == "minute":
                        sev = "medium"
                    else:
                        sev = "low"
                    f.append(Finding(
                        "V068", sev,
                        "azure_blob blob_append_uuid 無効で"
                        "blob キーが衝突し上書きされる",
                        "blob_type: block（既定）では "
                        "blob_append_uuid の既定は true、"
                        "blob_time_format の既定は %s（0.64.0 "
                        "generate-schema で確認）。false では"
                        "キーは blob_prefix＋blob_time_format "
                        "だけで決まるため、同じ粒度バケット内"
                        "の後続バッチが同一 blob を上書きし、"
                        "前バッチが無言で消える。日粒度でも "
                        "validate は通る（実測）。aws_s3 / "
                        "gcp_cloud_storage の V026 と同型。",
                        "blob_append_uuid を true（既定）に"
                        "戻す。決定的キーが必須ならバッチごと"
                        "に一意になる要素を入れ、抑制設定で"
                        "明示する。",
                        VECTOR_AZURE_BLOB + "（blob_append_uuid / "
                        "blob_time_format）／"
                        + OWN_MEASUREMENT_0130,
                        VECTOR_APPLIES, c.label))
    return f


def _glob_superset(exclude: str, path: str) -> bool:
    """Conservative: True only for provable superset shapes --
    identical patterns, or exclude is a literal-prefix '/*' / '*'
    covering path's literal prefix, or exclude '*'. Partial
    overlaps (the normal self-exclusion use) return False."""
    e, p = exclude.strip().strip("\"'"), path.strip().strip("\"'")
    if not e or not p or _is_placeholder(e) or _is_placeholder(p):
        return False
    if e == p or e == "*":
        return True
    p_lit = p.split("*")[0]
    if e.endswith("/*") and p_lit.startswith(e[:-1]):
        return True
    if e.endswith("*") and "*" not in e[:-1] and \
            p_lit.startswith(e[:-1]):
        return True
    return False


def _f114_f117_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        name = (c.get("name") or "").strip().lower()
        if c.kind == "output" and name == "loki":
            tenant_key = c.get("tenant_id_key")
            handling = (c.get("tenant_id_key_error_handling")
                        or "").strip().lower()
            if tenant_key and handling != "partial_error":
                f.append(Finding(
                    "F114", "info" if _is_placeholder(tenant_key)
                    else "medium",
                    "loki tenant_id_key の失敗テナント分が"
                    "破棄される（partial_success 既定）",
                    "tenant_id_key_error_handling の既定は "
                    "partial_success で、公式定義は「成功と"
                    "失敗が混在したら成功扱いとし、失敗した"
                    "テナントのレコードは破棄する」。一部"
                    "テナントへの送信が失敗しても chunk 全体"
                    "が成功として完了し、再送されない。"
                    "tenant_id_key を使う構成では、テナント"
                    "単位の障害がそのテナントのログだけを"
                    "静かに欠けさせる。--dry-run は通る"
                    "（5.2.2 実測）。",
                    "破棄より重複を許容できるなら "
                    "tenant_id_key_error_handling: "
                    "partial_error にする（成功テナント側に"
                    "重複が出うる）。partial_success を維持"
                    "するならテナント別 dropped メトリクス"
                    "を監視し、抑制設定に理由を残す。",
                    FLUENT_LOKI + "（tenant_id_key / "
                    "tenant_id_key_error_handling）／"
                    + OWN_MEASUREMENT_0130,
                    FLUENT_APPLIES, c.label))
        if c.kind == "input" and name == "tail":
            paths = [x.strip() for x in
                     str(c.get("path") or "").split(",") if x.strip()]
            excludes = [x.strip() for x in
                        str(c.get("exclude_path") or "").split(",")
                        if x.strip()]
            hit = [(e, p) for e in excludes for p in paths
                   if _glob_superset(e, p)]
            if hit and len(hit) >= len(paths):
                f.append(Finding(
                    "F115", "high",
                    "tail exclude_path が path を包含し"
                    "対象ファイルが収集されない",
                    "exclude_path " + hit[0][0] + " は path "
                    + hit[0][1] + " の対象を全て含むため、"
                    "一致するファイルは1つも監視されない"
                    "（5.2.2 実測: 包含形では配送0件、"
                    "exclude なし／無関係な exclude の対照"
                    "では全行配送）。自己除外（fluent-bit* "
                    "等）のつもりで広げすぎた形が典型で、"
                    "エラーなくゼロ件になる。",
                    "exclude_path を自己ログ等の狭いパターン"
                    "に絞るか、path 側を対象ファイルに"
                    "限定する。",
                    FLUENT_TAIL + "（path / exclude_path）／"
                    + OWN_MEASUREMENT_0130,
                    FLUENT_APPLIES, c.label))
        if c.kind == "input" and name == "syslog":
            mode = (c.get("mode") or "unix_udp").strip().lower()
            if mode in ("udp", "unix_udp") and \
                    c.get("buffer_max_size") is not None and \
                    c.get("buffer_chunk_size") is None:
                f.append(Finding(
                    "F116", "low",
                    "syslog UDP の buffer_max_size は"
                    "メッセージ上限を上げない",
                    "syslog 入力の UDP 系（mode=" + mode
                    + "）では、受信バッファ＝最大メッセージ"
                    "サイズは buffer_chunk_size（既定 "
                    "32,768 バイト）だけで決まり、"
                    "buffer_max_size を大きくしても効かない"
                    "（公式明記）。32KB 超の syslog メッセージ"
                    "（大きな JSON・スタックトレース）は"
                    "送信側に通知なく切り捨て／破棄される。"
                    "buffer_max_size だけ設定した形は"
                    "--dry-run を通る（5.2.2 実測）。",
                    "上限を上げるなら buffer_chunk_size を"
                    "設定する。あわせて receive_buffer_size "
                    "（OS 受信バッファ）も流量に見合うか"
                    "確認する。",
                    FLUENT_SYSLOG_IN + "（buffer_chunk_size / "
                    "buffer_max_size）／" + OWN_MEASUREMENT_0130,
                    FLUENT_APPLIES, c.label))
        if c.kind == "output" and name == "http":
            body_key = c.get("body_key")
            if body_key and c.get("headers_key"):
                f.append(Finding(
                    "F117", "low",
                    "http body_key で他フィールドが落ちる",
                    f"body_key {body_key} を付けると、その値"
                    "だけがリクエスト本文になり、level / "
                    "host / trace_id 等の他フィールドは"
                    "送られない（5.2.2 実測: {log, level, "
                    "host} が本文 log値のみで配送、HTTP "
                    "200。body_key なしの対照ではレコード"
                    "全体が配送）。headers_key 併記が必須"
                    "（単独では初期化失敗）なため、意図的な"
                    "生ログ転送も多いが、構造化フィールドを"
                    "後から追加しても届かない。",
                    "他フィールドも要るなら body_key を外す"
                    "（format json で全体送信）。生ログ転送"
                    "が意図なら抑制設定に理由を残す。",
                    FLUENT_HTTP_OUT + "（body_key / "
                    "headers_key）／" + OWN_MEASUREMENT_0130,
                    FLUENT_APPLIES, c.label))
    return f


# --- 2026-12-25 02:30 session rules (V069-V072, F118-F123) ---
# Measured on Vector 0.64.0 / Fluent Bit 5.2.2:
# - V069: file source exclude glob identical to include delivered
#   0 lines; unrelated exclude and no-exclude controls delivered
#   both lines. Conservative glob-superset shapes only (as F115).
# - V070: journald include_units/exclude_units overlap validates
#   (exit 0); schema: include matches _SYSTEMD_UNIT, a name
#   without a dot gets ".service" appended, so "api" in include
#   and "api.service" in exclude are the same unit.
# - V071: clickhouse skip_unknown_fields schema text: ClickHouse
#   discards fields not present in the table schema; validate
#   passes skip_unknown_fields=true.
# - V072: loki remove_label_fields default false (schema);
#   validate passes true with a templated label.
# - F118: grep Logical_Op and with Regex level error + Regex
#   level warn delivered 0/1 (classic and YAML duplicate-key);
#   or delivered 1/1, and across two fields delivered 1/1.
# - F119: forward input buffer_max_size=100 dropped a ~500B
#   record ("invalid frame or MessagePack allocation budget
#   exceeded", 0 delivered); 1M delivered. Help defaults:
#   buffer_chunk_size 1,024,000 / buffer_max_size 6,144,000.
# - F120: kafka message_key / message_key_field (help: "which
#   record key to use as the message data", default sentinel
#   "default"); --dry-run passes message_key_field log.
# - F121: bigquery skip_invalid_rows / ignore_unknown_values
#   default false (help); --dry-run passes both true.
# - F122: loki remove_keys $log delivered a body without log
#   ({"level":"info"} only) to a local listener; remove_keys
#   $level likewise dropped only level, label_keys+remove_keys
#   kept the label and dropped the body field.
# - F123: exec buf_size=10 split a 52-char line into 9-char
#   records; buf_size=100000 delivered it whole. Help default
#   buf_size is 4096.
# Rejected after measurement: Vector http batch.max_bytes=10
# still delivered oversized single events (2 requests);
# dedupe cache.num_events=0 is a validate error; Fluent Bit
# throttle rate=0 delivered everything; tcp input
# buffer_size/chunk_size=100 delivered a 500B record whole;
# tail refresh_interval=0 fails init; parser skip_empty_values
# kept an empty-string field; loki drop_single_key alone did
# not change a multi-key body.
OWN_MEASUREMENT_0230 = ("自社実測（2026-12-25、Vector 0.64.0 / "
                        "Fluent Bit 5.2.2 実バイナリ再現）")
VECTOR_CLICKHOUSE = ("https://vector.dev/docs/reference/"
                     "configuration/sinks/clickhouse/")
FLUENT_GREP = ("https://docs.fluentbit.io/manual/pipeline/"
               "filters/grep")
FLUENT_FORWARD_IN = ("https://docs.fluentbit.io/manual/"
                     "data-pipeline/inputs/forward")
FLUENT_BIGQUERY = ("https://docs.fluentbit.io/manual/"
                   "data-pipeline/outputs/bigquery")
FLUENT_EXEC_IN = ("https://docs.fluentbit.io/manual/"
                  "data-pipeline/inputs/exec")


def _split_list_prop(value):
    if value is None:
        return []
    # List props arrive comma-joined from the mapping parser and
    # as "['a', 'b']" from the fallback parser; strip both forms.
    return [x.strip().strip("[]\"'") for x in
            str(value).split(",") if x.strip("[]\"' ")]


def _v069_v072_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        if c.kind == "source" and ctype == "file":
            includes = _split_list_prop(c.get("include"))
            excludes = _split_list_prop(c.get("exclude"))
            hit = [(e, i) for e in excludes for i in includes
                   if _glob_superset(e, i)]
            covered = {i for _, i in hit}
            if includes and len(covered) >= len(includes):
                f.append(Finding(
                    "V069", "high",
                    "file source の exclude が include を包含し"
                    "対象ファイルが収集されない",
                    "exclude " + hit[0][0] + " は include "
                    + hit[0][1] + " の対象を全て含むため、"
                    "一致するファイルは1つも監視されない"
                    "（0.64.0 実測: 包含形では配送0件、"
                    "exclude なし／無関係な exclude の対照"
                    "では全行配送）。自己除外のつもりで"
                    "広げすぎた形が典型で、validate は通り"
                    "エラーなくゼロ件になる。",
                    "exclude を自己ログ等の狭いパターンに"
                    "絞るか、include 側を対象ファイルに"
                    "限定する。",
                    VECTOR_FILE + "（include / exclude）／"
                    + OWN_MEASUREMENT_0230,
                    VECTOR_APPLIES, c.label))
        if c.kind == "source" and ctype == "journald":
            def _unit(name):
                n = name.strip().strip("\"'")
                return n if "." in n else n + ".service"
            inc = {_unit(x) for x in
                   _split_list_prop(c.get("include_units"))}
            exc = {_unit(x) for x in
                   _split_list_prop(c.get("exclude_units"))}
            both = sorted(inc & exc)
            if both:
                f.append(Finding(
                    "V070", "medium",
                    "journald の include_units と "
                    "exclude_units が重なる（対象ユニットが"
                    "収集されない）",
                    "include_units と exclude_units の両方に "
                    + ", ".join(both) + " がある。ドットなし"
                    "の名前には .service が補われるため、"
                    "api と api.service の表記違いも同一"
                    "ユニットとして重なる。validate は通る"
                    "（0.64.0 実測）が、除外側が勝ちその"
                    "ユニットのログは収集されない。",
                    "収集したいユニットは exclude_units から"
                    "外す。除外が意図なら include_units から"
                    "外して意図を明確にする。",
                    VECTOR_JOURNALD + "（include_units / "
                    "exclude_units）／" + OWN_MEASUREMENT_0230,
                    VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype == "clickhouse":
            if _truthy(c.get("skip_unknown_fields") or ""):
                f.append(Finding(
                    "V071", "low",
                    "clickhouse skip_unknown_fields で"
                    "テーブルに無いフィールドが破棄される",
                    "skip_unknown_fields=true は ClickHouse "
                    "側でテーブルスキーマに無いフィールドを"
                    "黙って捨てる（generate-schema の公式"
                    "説明、validate 通過を 0.64.0 実測）。"
                    "後から追加されたフィールドや改名された"
                    "キーは配送成功のまま落ち、スキーマ変更"
                    "の漏れに気づきにくい。",
                    "フィールド追加時はテーブル側も同時に"
                    "更新する運用にするか、未知フィールドで"
                    "失敗させて気づける形に戻す。意図的なら"
                    "抑制設定に理由を残す。",
                    VECTOR_CLICKHOUSE
                    + "（skip_unknown_fields）／"
                    + OWN_MEASUREMENT_0230,
                    VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype == "loki":
            has_labels = any(k == "labels" or
                             k.startswith("labels.")
                             for k in c.props)
            if has_labels and _truthy(
                    c.get("remove_label_fields") or ""):
                f.append(Finding(
                    "V072", "low",
                    "loki remove_label_fields でラベル元"
                    "フィールドが本文から消える",
                    "remove_label_fields の既定は false だが、"
                    "true にすると labels に使ったフィールド"
                    "がイベント本文から削除される"
                    "（generate-schema 既定値確認、validate "
                    "通過を 0.64.0 実測）。level 等をラベル化"
                    "しつつ本文でも検索したい場合に、本文側"
                    "だけ静かに欠ける。",
                    "本文にも残すなら remove_label_fields を"
                    "外す（既定 false）。ラベル専用が意図なら"
                    "抑制設定に理由を残す。",
                    VECTOR_LOKI + "（remove_label_fields）／"
                    + OWN_MEASUREMENT_0230,
                    VECTOR_APPLIES, c.label))
    return f


def _f118_f123_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        name = (c.get("name") or "").strip().lower()
        if c.kind == "filter" and name == "grep":
            op = (c.get("logical_op") or "").strip().lower()
            if op == "and":
                conds = []
                for entry in _prop_values(c, "regex"):
                    parts = str(entry).strip().split(None, 1)
                    if len(parts) == 2:
                        conds.append((parts[0], parts[1].strip()))
                hit = None
                for i in range(len(conds)):
                    for j in range(i + 1, len(conds)):
                        if conds[i][0] != conds[j][0]:
                            continue
                        lits = []
                        anchored = True
                        ok = True
                        for _, pat in (conds[i], conds[j]):
                            body = pat
                            if body.startswith("^"):
                                body = body[1:]
                            else:
                                anchored = False
                            if body.endswith("$"):
                                body = body[:-1]
                            else:
                                anchored = False
                            if not re.fullmatch(
                                    r"[A-Za-z0-9_.\-]+", body):
                                ok = False
                                break
                            lits.append(body)
                        if not ok or lits[0] == lits[1]:
                            continue
                        if anchored:
                            hit = (conds[i], conds[j], "high")
                            break
                        if lits[0] not in lits[1] and \
                                lits[1] not in lits[0]:
                            hit = (conds[i], conds[j], "medium")
                            break
                    if hit:
                        break
                if hit:
                    (f1, p1), (f2, p2), sev = hit
                    f.append(Finding(
                        "F118", sev,
                        "grep Logical_Op and で同一フィールドの"
                        "排他的な Regex が矛盾する",
                        f"Regex {f1} {p1} と Regex {f2} {p2} "
                        "を Logical_Op and で結合すると、単一値"
                        "フィールドでは両方を同時に満たせず、"
                        "対象レコードが全て除外される"
                        "（5.2.2 実測: and では配送0件、or と"
                        "異フィールド and の対照では配送）。"
                        "「error か warn」のつもりで and にした"
                        "形が典型。",
                        "どちらか一方でよいなら Logical_Op or "
                        "にするか、Regex を1本の選択肢"
                        "（^(error|warn)$ 等）にまとめる。",
                        FLUENT_GREP + "（Logical_Op / Regex）／"
                        + OWN_MEASUREMENT_0230,
                        FLUENT_APPLIES, c.label))
        if c.kind == "input" and name == "forward":
            raw = c.get("buffer_max_size")
            size = _parse_size_value(raw)
            if size is not None and size < 65536 and \
                    not _is_placeholder(raw):
                f.append(Finding(
                    "F119", "medium",
                    "forward 入力 buffer_max_size が小さく"
                    "受信チャンクが破棄される",
                    f"buffer_max_size={raw}（{size}バイト）は"
                    "既定 6,144,000 バイトに対して極端に"
                    "小さい。5.2.2 実測では buffer_max_size="
                    "100 で約500バイトのレコードが invalid "
                    "frame 警告とともに破棄され配送0件、"
                    "1M の対照では配送された。送信側は"
                    "chunk 単位で送るため、通常のバッチでも"
                    "上限を超えて静かに欠ける。",
                    "buffer_max_size を既定級（数MB）に戻す"
                    "か、送信側 chunk サイズより十分大きく"
                    "する。",
                    FLUENT_FORWARD_IN
                    + "（buffer_max_size）／"
                    + OWN_MEASUREMENT_0230,
                    FLUENT_APPLIES, c.label))
        if c.kind == "output" and name == "kafka":
            keys = [k for k in ("message_key",
                                "message_key_field")
                    if (c.get(k) or "").strip().strip("\"'")
                    not in ("", "default")]
            if keys:
                f.append(Finding(
                    "F120", "low",
                    "kafka " + "/".join(keys)
                    + " で送信フィールドが絞られる",
                    "message_key / message_key_field を"
                    "指定すると、そのキーの値だけが Kafka "
                    "メッセージ本文になる（公式ヘルプ明記、"
                    "--dry-run 通過を 5.2.2 実測）。後から"
                    "追加されたフィールド（kubernetes "
                    "メタデータ等）や改名されたキーは黙って"
                    "落ち、配送自体は成功する。",
                    "全体送信に戻すか、送るべき内容がその"
                    "キーに全て入っているか確認する。"
                    "意図的な絞り込みなら抑制設定に理由を"
                    "残す。",
                    FLUENT_KAFKA
                    + "（message_key / message_key_field）／"
                    + OWN_MEASUREMENT_0230,
                    FLUENT_APPLIES, c.label))
        if c.kind == "output" and name == "bigquery":
            if _truthy(c.get("skip_invalid_rows") or ""):
                f.append(Finding(
                    "F121", "medium",
                    "bigquery skip_invalid_rows で不正行が"
                    "破棄され成功扱いになる",
                    "skip_invalid_rows の既定は false だが、"
                    "true にすると BigQuery が受け付けない"
                    "行だけを捨てて残りを成功として完了する"
                    "（公式ヘルプ既定値確認、--dry-run 通過"
                    "を 5.2.2 実測）。型不一致や必須列欠落の"
                    "行が再送されず静かに欠ける。",
                    "破棄より失敗で気づきたいなら "
                    "skip_invalid_rows を外す。維持するなら"
                    "BigQuery 側のエラー件数を監視し、抑制"
                    "設定に理由を残す。",
                    FLUENT_BIGQUERY
                    + "（skip_invalid_rows）／"
                    + OWN_MEASUREMENT_0230,
                    FLUENT_APPLIES, c.label))
            if _truthy(c.get("ignore_unknown_values") or ""):
                f.append(Finding(
                    "F121", "low",
                    "bigquery ignore_unknown_values で"
                    "未知フィールドが破棄される",
                    "ignore_unknown_values の既定は false "
                    "だが、true にするとテーブルスキーマに"
                    "無いフィールドが黙って捨てられる"
                    "（公式ヘルプ既定値確認、--dry-run 通過"
                    "を 5.2.2 実測）。後から追加された"
                    "フィールドや改名されたキーは配送成功の"
                    "まま落ちる。",
                    "フィールド追加時はテーブル側も同時に"
                    "更新する運用にするか、未知フィールドで"
                    "失敗させて気づける形に戻す。意図的なら"
                    "抑制設定に理由を残す。",
                    FLUENT_BIGQUERY
                    + "（ignore_unknown_values）／"
                    + OWN_MEASUREMENT_0230,
                    FLUENT_APPLIES, c.label))
        if c.kind == "output" and name == "loki":
            removed = [x.strip().lstrip("$") for x in
                       str(c.get("remove_keys") or "").split(",")
                       if x.strip()]
            body_keys = [k for k in removed
                         if k in ("log", "message")]
            if body_keys:
                f.append(Finding(
                    "F122", "medium",
                    "loki remove_keys で本文フィールド "
                    + "/".join(body_keys) + " が消える",
                    "remove_keys に " + ", ".join(
                        "$" + k for k in body_keys)
                    + " を含めると、Loki へ送る本文から"
                    "そのフィールドが削除される（5.2.2 実測: "
                    "remove_keys $log では本文が level のみ"
                    "で配送、HTTP 204）。ラベル化に伴う"
                    "整理のつもりでも、本文検索の対象が"
                    "静かに欠ける。",
                    "本文に残すなら remove_keys から外す。"
                    "ラベル専用が意図なら抑制設定に理由を"
                    "残す。",
                    FLUENT_LOKI + "（remove_keys）／"
                    + OWN_MEASUREMENT_0230,
                    FLUENT_APPLIES, c.label))
        if c.kind == "input" and name == "exec":
            raw = c.get("buf_size")
            size = _parse_size_value(raw)
            if size is not None and size < 4096 and \
                    not _is_placeholder(raw):
                f.append(Finding(
                    "F123", "low",
                    "exec 入力 buf_size が小さく長い行が"
                    "分割される",
                    f"buf_size={raw}（{size}バイト）は既定 "
                    "4,096 バイト未満。5.2.2 実測では "
                    "buf_size=10 で52文字の行が9文字ごとの"
                    "レコードに分割され、100000 の対照では"
                    "1行のまま配送された。スタックトレース"
                    "等の長い行が断片化し、後段のパースや"
                    "検索が静かに壊れる。",
                    "buf_size を既定級（4KB以上、長い行が"
                    "あるならそれ以上）に戻す。",
                    FLUENT_EXEC_IN + "（buf_size）／"
                    + OWN_MEASUREMENT_0230,
                    FLUENT_APPLIES, c.label))
    return f



# --- 2026-12-25 03:30 session rules (V073-V076, F124-F132) ---
# Measured on Vector 0.64.0 / Fluent Bit 5.2.2:
# - V073: mqtt sink max_packet_size defaults to 10240 (schema).
#   With a fake broker, a ~20KB event (default) and a ~500B event
#   at max_packet_size=100 were never published; the sink looped
#   on MQTT serialization/connection errors. A 100B event at the
#   default published fine (QoS1).
# - V074: mqtt retain=true reached the broker as PUBLISH flags
#   QoS1+retain (fake broker capture); schema default false.
#   Retained messages keep only the last message per topic.
# - V075: websocket_server message_buffering default is unset
#   (schema: buffering "enables message replay for clients that
#   connect later"); validate passes without it.
# - V076: azure_logs_ingestion batch is the realtime batch
#   config, max_bytes default 10,000,000 (schema), while the
#   Logs Ingestion API accepts up to 1MB per call (Microsoft
#   docs); validate passes batch.max_bytes=10485760.
# - F124: gelf output without gelf_short_message_key dropped
#   every record ("missing short_message key", 0 packets) even
#   when the record had message/host fields; setting the key
#   to log delivered. gelf_host_key alone did not help, and
#   short-message key alone delivered (host is optional).
# - F125: gelf packet_size=100 with a ~22KB compressed record
#   logged "message too big: 22689 bytes, skipping record"
#   (128-chunk GELF cap); default packet_size 1420 delivered
#   it as 32 chunks. Help: mode default udp, packet_size 1420.
# - F126: udp input dropped a 40KB JSON datagram silently at
#   defaults; buffer_size 64 + chunk_size 64 (KB units)
#   delivered it whole. Docs: buffer_size defaults to the
#   chunk_size value, 32 (KB).
# - F127: http input tag_key with output Match app.* returned
#   201 for a record whose tag was other.x and delivered
#   nothing; the matching tag delivered.
# - F128/F129: azure_blob/azure_kusto help: *_buffer_key
#   "needs to be specified when using multiple instances ...
#   and buffering is enabled" (default "key", buffer_dir
#   default shared per plugin); delete_on_max_upload_error
#   default false deletes the buffer file on max upload errors.
# - F130: chronicle api default legacy (help: "deprecated
#   Ingestion API"); official docs give the legacy shutdown
#   schedule (unavailable for instances provisioned after
#   2026-10-26, stops 2027-07-20). --dry-run passes unset.
# - F131: azure_kusto log_key defaults to "log" (help: "key
#   name of event payload"); chronicle log_key unset sends the
#   whole record. --dry-run passes both.
# - F132: http input buffer_max_size=100 answered 413 and
#   delivered nothing for a ~500B JSON body; default (4M)
#   answered 201 and delivered.
# Rejected after measurement: prometheus_exporter
# flush_period_secs=2 still exposed the series 22s after a
# single event (expiry not reproduced); udp input
# chunk_size/buffer_size=100 delivered a 500B record (KB
# units, not bytes); checklist filter delivered non-matching
# records (no drop); statsd mode has no default (validate
# rejects unset) and V001 already notes its fire-and-forget
# nature; azure_blob x2 buffering --dry-run crashed (exit -6)
# with a dummy shared_key, not claimed as evidence.
OWN_MEASUREMENT_0330 = ("自社実測（2026-12-25、Vector 0.64.0 / "
                        "Fluent Bit 5.2.2 実バイナリ再現）")
VECTOR_MQTT = ("https://vector.dev/docs/reference/"
               "configuration/sinks/mqtt/")
VECTOR_WEBSOCKET_SERVER = ("https://vector.dev/docs/reference/"
                           "configuration/sinks/"
                           "websocket_server/")
VECTOR_AZURE_LOGS = ("https://vector.dev/docs/reference/"
                     "configuration/sinks/"
                     "azure_logs_ingestion/")
MS_LOGS_INGESTION_LIMIT = (
    "https://learn.microsoft.com/en-us/azure/azure-monitor/"
    "logs/custom-logs-migrate")
FLUENT_GELF = ("https://docs.fluentbit.io/manual/pipeline/"
               "outputs/gelf")
FLUENT_UDP_IN = ("https://docs.fluentbit.io/manual/pipeline/"
                 "inputs/udp")
FLUENT_HTTP_IN = ("https://docs.fluentbit.io/manual/pipeline/"
                  "inputs/http")
FLUENT_AZURE_BLOB = ("https://docs.fluentbit.io/manual/"
                     "pipeline/outputs/azure_blob")
FLUENT_AZURE_KUSTO = ("https://docs.fluentbit.io/manual/"
                      "pipeline/outputs/azure_kusto")
FLUENT_CHRONICLE = ("https://docs.fluentbit.io/manual/"
                    "pipeline/outputs/chronicle")


def _v073_v076_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        if c.kind == "sink" and ctype == "mqtt":
            raw = c.get("max_packet_size")
            size = _parse_size_value(raw)
            if raw is None or (size is not None
                               and size <= 10240
                               and not _is_placeholder(raw)):
                sev = ("medium" if size is not None
                       and size < 10240 else "low")
                shown = ("未設定（既定 10,240 バイト）"
                         if raw is None
                         else f"max_packet_size={raw}")
                f.append(Finding(
                    "V073", sev,
                    "mqtt max_packet_size が小さく大きい"
                    "イベントが配送されない",
                    shown + "。max_packet_size の既定は "
                    "10,240 バイトで、それを超えるイベントは"
                    "publish されず、sink は接続エラーを"
                    "繰り返す（0.64.0 実測: 既定で約20KBの"
                    "イベント、max_packet_size=100 で約500Bの"
                    "イベントとも配送0件、小さいイベントは"
                    "配送）。スタックトレース等の長いログが"
                    "混ざると、そのイベントだけ静かに欠ける"
                    "うえ再接続ループで後続も詰まる。",
                    "想定する最大イベント長より十分大きく"
                    "max_packet_size を設定する（ブローカー側"
                    "の上限も確認する）。小さいイベントしか"
                    "流れない経路なら抑制設定に理由を残す。",
                    VECTOR_MQTT + "（max_packet_size）／"
                    + OWN_MEASUREMENT_0330,
                    VECTOR_APPLIES, c.label))
            topic = (c.get("topic") or "").strip().strip("\"'")
            if _truthy(c.get("retain") or "") and topic \
                    and "{{" not in topic:
                f.append(Finding(
                    "V074", "low",
                    "mqtt retain=true で静的 topic の"
                    "最後の1件だけが保持される",
                    "retain の既定は false だが、true では"
                    "ブローカーが topic ごとに最後の1件だけ"
                    "を保持し、新規・再接続した購読者には"
                    "それだけが届く（0.64.0 実測: retain "
                    "フラグ付き PUBLISH を確認）。静的 topic "
                    + topic + " へのログストリームでは、"
                    "購読者が離れている間の経過が全て欠け、"
                    "最新1件に上書きされたように見える。",
                    "ログストリームなら retain を外す。"
                    "状態通知（last known good）が意図なら"
                    "抑制設定に理由を残す。",
                    VECTOR_MQTT + "（retain）／"
                    + OWN_MEASUREMENT_0330,
                    VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype == "websocket_server":
            has_buffering = any(
                k == "message_buffering"
                or k.startswith("message_buffering.")
                for k in c.props)
            if not has_buffering:
                f.append(Finding(
                    "V075", "low",
                    "websocket_server に message_buffering "
                    "がなく遅れて接続したクライアントに"
                    "届かない",
                    "message_buffering 未設定（既定）では、"
                    "接続中クライアントがいない間・切断中の"
                    "イベントは保持されず、後から接続しても"
                    "再生されない（generate-schema: "
                    "buffering は後から接続するクライアント"
                    "への再生を有効化する設定。validate "
                    "通過を 0.64.0 実測）。ライブ表示用途"
                    "以外では、再接続のたびに欠落が残る。",
                    "欠落が困る経路では message_buffering "
                    "を設定するか、配送型 sink を併用する。"
                    "ライブ表示専用なら抑制設定に理由を残す。",
                    VECTOR_WEBSOCKET_SERVER
                    + "（message_buffering）／"
                    + OWN_MEASUREMENT_0330,
                    VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype == "azure_logs_ingestion":
            raw = c.get("batch.max_bytes")
            size = _parse_size_value(raw)
            if raw is None or (size is not None
                               and size > 1048576
                               and not _is_placeholder(raw)):
                shown = ("batch.max_bytes 未設定（既定 "
                         "10,000,000 バイト）" if raw is None
                         else f"batch.max_bytes={raw}")
                f.append(Finding(
                    "V076", "medium",
                    "azure_logs_ingestion の batch 上限が"
                    "Logs Ingestion API の1MB/回を超える",
                    shown + "。Logs Ingestion API は1回の"
                    "呼び出しで最大1MBまでしか受け付けない"
                    "（Microsoft 公式）が、この sink の "
                    "batch.max_bytes 既定は 10,000,000 "
                    "バイトで、明示的に大きくしても "
                    "validate は通る（0.64.0 実測）。1MBを"
                    "超えるバッチは 413 で拒否され、同じ"
                    "サイズの再送では成功しないため、"
                    "滞留・破棄につながる。",
                    "batch.max_bytes を 1,000,000 以下に"
                    "明示する。1イベント自体が1MBを超える"
                    "場合は分割が必要。",
                    VECTOR_AZURE_LOGS + "（batch.max_bytes）／"
                    + MS_LOGS_INGESTION_LIMIT
                    + "（1MB/回）／" + OWN_MEASUREMENT_0330,
                    VECTOR_APPLIES, c.label))
    return f


def _f124_f132_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    outputs = [c for c in comps if c.kind == "output"]
    for c in comps:
        name = (c.get("name") or "").strip().lower()
        if c.kind == "output" and name == "gelf":
            if not (c.get("gelf_short_message_key")
                    or "").strip():
                f.append(Finding(
                    "F124", "high",
                    "gelf gelf_short_message_key 未設定で"
                    "全レコードが破棄される",
                    "gelf_short_message_key を設定しないと、"
                    "レコードに message / host フィールドが"
                    "あっても missing short_message key "
                    "エラーで全件破棄される（5.2.2 実測: "
                    "未設定では配送0件、log を指定すると"
                    "配送。gelf_host_key だけでは解消しない）。"
                    "GELF の必須フィールド short_message の"
                    "マッピングが無い形で、エラーはログに"
                    "出るが配送はゼロのままになる。",
                    "gelf_short_message_key に本文フィールド"
                    "（log 等）を明示する。host も送るなら "
                    "gelf_host_key を併せて設定する。",
                    FLUENT_GELF
                    + "（gelf_short_message_key）／"
                    + OWN_MEASUREMENT_0330,
                    FLUENT_APPLIES, c.label))
            mode = (c.get("mode") or "udp").strip().lower()
            raw = c.get("packet_size")
            size = _parse_size_value(raw)
            if mode == "udp" and size is not None \
                    and size < 1420 \
                    and not _is_placeholder(raw):
                f.append(Finding(
                    "F125", "medium" if size < 512 else "low",
                    "gelf packet_size が小さく大きい"
                    "レコードが破棄される",
                    f"packet_size={raw}（既定 1,420）。"
                    "GELF の UDP チャンクは最大128個のため、"
                    "圧縮後サイズが 128 × packet_size を"
                    "超えるレコードは message too big で"
                    "そのレコードだけ破棄される（5.2.2 実測: "
                    "packet_size=100 で圧縮後約22KBの"
                    "レコードが破棄、既定では32チャンクで"
                    "配送）。mode の既定も udp で到達確認は"
                    "ない。",
                    "packet_size を既定級（1,420）に戻すか、"
                    "到達確認が要る経路では mode tcp を使う。",
                    FLUENT_GELF + "（mode / packet_size）／"
                    + OWN_MEASUREMENT_0330,
                    FLUENT_APPLIES, c.label))
        if c.kind == "input" and name == "udp":
            def _kb(v):
                if v is None or _is_placeholder(v):
                    return None
                text = str(v).strip()
                if re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", text):
                    return float(text)
                parsed = _parse_size_value(text)
                return parsed / 1024 if parsed else None
            cap = _kb(c.get("buffer_size"))
            if cap is None:
                cap = _kb(c.get("chunk_size"))
            explicit = cap is not None
            if cap is None:
                cap = 32.0
            if cap <= 32:
                f.append(Finding(
                    "F126", "medium" if cap < 16 else "low",
                    "udp 入力の受信上限が小さく大きい"
                    "データグラムが欠落する",
                    ("buffer_size / chunk_size 未設定"
                     "（既定 32KB）" if not explicit
                     else f"受信上限 {cap:g}KB")
                    + "。上限を超える JSON データグラムは"
                    "警告なく欠落する（5.2.2 実測: 既定で"
                    "40KBのデータグラムは配送0件、"
                    "buffer_size 64 + chunk_size 64 では"
                    "全体が配送。単位はバイトではなくKB）。"
                    "送信側は UDP のためエラーを受け取らない。",
                    "想定する最大メッセージより大きく "
                    "buffer_size / chunk_size（KB単位）を"
                    "設定する。小さいメッセージ前提なら"
                    "抑制設定に理由を残す。",
                    FLUENT_UDP_IN
                    + "（buffer_size / chunk_size）／"
                    + OWN_MEASUREMENT_0330,
                    FLUENT_APPLIES, c.label))
        if c.kind == "input" and name == "http":
            tag_key = (c.get("tag_key") or "").strip()
            if tag_key and outputs:
                wildcard = False
                for o in outputs:
                    match = (o.get("match") or "").strip()
                    if match in ("*", "**") or \
                            (o.get("match_regex")
                             or "").strip():
                        wildcard = True
                if not wildcard:
                    f.append(Finding(
                        "F127", "medium",
                        "http 入力 tag_key でタグが上書きされ"
                        "出力に一致しないレコードが消える",
                        "tag_key=" + tag_key + " を設定すると"
                        "レコード内のそのキー値でタグが"
                        "上書きされる。出力側に Match * が"
                        "ないため、送信側が想定外の値（空・"
                        "別系統）を入れるとどの出力にも"
                        "一致せず、201 を返したまま破棄される"
                        "（5.2.2 実測: Match app.* に対して "
                        "tag=other.x は 201・配送0件、"
                        "tag=app.x は配送）。",
                        "受け皿として Match * の出力（破棄用"
                        "でも可）を置くか、tag_key を外して"
                        "入力側 Tag で固定する。",
                        FLUENT_HTTP_IN + "（tag_key）／"
                        + OWN_MEASUREMENT_0330,
                        FLUENT_APPLIES, c.label))
            raw = c.get("http_server.buffer_max_size",
                        "buffer_max_size")
            size = _parse_size_value(raw)
            if size is not None and size < 65536 \
                    and not _is_placeholder(raw):
                f.append(Finding(
                    "F132", "medium",
                    "http 入力 buffer_max_size が小さく"
                    "大きいリクエストが拒否される",
                    f"buffer_max_size={raw}（{size}バイト）は"
                    "既定 4M に対して極端に小さい。5.2.2 "
                    "実測では buffer_max_size=100 で約500Bの"
                    "JSON が 413・配送0件、既定では 201・"
                    "配送された。送信側が 413 を無視・再送"
                    "しない実装だと、そのまま欠落になる。",
                    "buffer_max_size を既定級（数MB）に戻す"
                    "か、送信側の最大リクエストより十分"
                    "大きくする。",
                    FLUENT_HTTP_IN
                    + "（buffer_max_size）／"
                    + OWN_MEASUREMENT_0330,
                    FLUENT_APPLIES, c.label))
        if c.kind == "output" and name in ("azure_blob",
                                           "azure_kusto"):
            src = (FLUENT_AZURE_BLOB if name == "azure_blob"
                   else FLUENT_AZURE_KUSTO)
            if _truthy(c.get("delete_on_max_upload_error")
                       or ""):
                f.append(Finding(
                    "F129", "medium",
                    name + " delete_on_max_upload_error で"
                    "バッファファイルが削除される",
                    "delete_on_max_upload_error の既定は "
                    "false だが、true ではアップロード失敗が"
                    "上限に達したバッファファイルが削除され、"
                    "その分のレコードは再送されず消える"
                    "（公式ヘルプ明記）。宛先障害が長引く"
                    "ほど、古い分から静かに欠ける。",
                    "削除より滞留で気づきたいなら "
                    "delete_on_max_upload_error を外し、"
                    "buffer_dir の容量と scheduler の失敗を"
                    "監視する。",
                    src + "（delete_on_max_upload_error）／"
                    + OWN_MEASUREMENT_0330,
                    FLUENT_APPLIES, c.label))
            if name == "azure_kusto":
                log_key = (c.get("log_key") or "").strip()
                f.append(Finding(
                    "F131", "low",
                    "azure_kusto log_key で送信フィールドが"
                    "絞られる",
                    ("log_key 未設定でも既定は log で、"
                     if not log_key else
                     "log_key=" + log_key + " で、")
                    + "そのキーの値だけがイベントペイロード"
                    "になる（公式ヘルプ既定値確認、--dry-run "
                    "通過を 5.2.2 実測）。level / host / "
                    "kubernetes メタデータ等、後から追加された"
                    "フィールドは配送成功のまま落ちる。",
                    "送るべき内容がそのキーに全て入っている"
                    "か確認する。意図的な絞り込みなら抑制"
                    "設定に理由を残す。",
                    FLUENT_AZURE_KUSTO + "（log_key）／"
                    + OWN_MEASUREMENT_0330,
                    FLUENT_APPLIES, c.label))
        if c.kind == "output" and name == "chronicle":
            api = (c.get("api") or "").strip().lower()
            if api in ("", "legacy"):
                f.append(Finding(
                    "F130", "info",
                    "chronicle api が legacy（廃止予定の"
                    "Ingestion API）のまま",
                    "api の既定は legacy で、これは廃止予定の"
                    "Ingestion API（公式ヘルプ明記、--dry-run "
                    "通過を 5.2.2 実測）。公式ドキュメント"
                    "では 2026-10-26 以降にプロビジョニング"
                    "されたインスタンスでは使えず、"
                    "2027-07-20 に停止する。移行しないと"
                    "その時点で全ログが届かなくなる。",
                    "api chronicle（Chronicle API）への移行を"
                    "計画する。既に移行済みの環境では抑制"
                    "設定に理由を残す。",
                    FLUENT_CHRONICLE + "（api）／"
                    + OWN_MEASUREMENT_0330,
                    FLUENT_APPLIES, c.label))
            log_key = (c.get("log_key") or "").strip()
            if log_key:
                f.append(Finding(
                    "F131", "low",
                    "chronicle log_key で送信フィールドが"
                    "絞られる",
                    "log_key=" + log_key + " を指定すると、"
                    "そのキーの値だけが送信対象になる"
                    "（公式ヘルプ、--dry-run 通過を 5.2.2 "
                    "実測）。後から追加されたフィールドは"
                    "配送成功のまま落ちる。",
                    "全体送信に戻すか、送るべき内容がその"
                    "キーに全て入っているか確認する。",
                    FLUENT_CHRONICLE + "（log_key）／"
                    + OWN_MEASUREMENT_0330,
                    FLUENT_APPLIES, c.label))
    # F128: multiple buffering instances of the same azure
    # output sharing the default buffer key and directory.
    for plugin, key_prop, default_dir, src in (
            ("azure_blob", "azure_blob_buffer_key",
             "/tmp/fluent-bit/azure-blob/", FLUENT_AZURE_BLOB),
            ("azure_kusto", "azure_kusto_buffer_key",
             "/tmp/fluent-bit/azure-kusto/",
             FLUENT_AZURE_KUSTO)):
        groups = {}
        for c in outputs:
            if (c.get("name") or "").strip().lower() != plugin:
                continue
            if not _truthy(c.get("buffering_enabled") or ""):
                continue
            key = (c.get(key_prop) or "key").strip()
            buf_dir = (c.get("buffer_dir")
                       or default_dir).strip()
            groups.setdefault((key, buf_dir), []).append(c)
        for (key, buf_dir), members in groups.items():
            if len(members) >= 2:
                f.append(Finding(
                    "F128", "medium",
                    plugin + " の複数インスタンスが同じ"
                    "バッファキー／ディレクトリを共有する",
                    f"buffering_enabled の {plugin} 出力が"
                    f"{len(members)}個あり、{key_prop}="
                    + key + "、buffer_dir=" + buf_dir
                    + " が共通。公式ヘルプは複数インスタンス"
                    "＋バッファリング時に buffer_key の指定が"
                    "必要と明記し、既定はどちらも key で"
                    "buffer_dir も同一既定パスになる。"
                    "バッファファイルを共有・競合し、片方の"
                    "ファイルが上書き・誤配送されうる。",
                    "インスタンスごとに " + key_prop
                    + " と buffer_dir を分ける。",
                    src + "（" + key_prop
                    + " / buffer_dir）／"
                    + OWN_MEASUREMENT_0330,
                    FLUENT_APPLIES, members[0].label))
    return f


# --- 2026-12-25 04:30 session rules (V077-V082, F133-F140) ---
# Measured on Vector 0.64.0 / Fluent Bit 5.2.2:
# - V077: pulsar non-persistent:// topic validates (exit 0);
#   Pulsar docs: non-persistent topics are not stored, only
#   connected subscribers receive messages.
# - V078: nats jetstream.headers.message_id fixed string
#   validates; JetStream dedupes on Nats-Msg-Id within the
#   duplicate window (official docs), so distinct events with
#   one fixed id collapse to the first.
# - V079: postgres on_conflict do_nothing validates; schema
#   text: skipped rows are intentionally discarded, and with
#   the default error a single conflicting row fails the whole
#   batch (jsonb_populate_recordset).
# - V080: delay overflow_strategy drop_newest queue_capacity 2
#   delay_ms 1000 delivered 2 of 10 stdin lines, exit 0.
#   Schema defaults: overflow block, queue_capacity 500.
# - V081: amqp properties.expiration_ms=1000 validates;
#   per-message TTL expiry in queue is broker-side discard
#   (RabbitMQ docs). Schema exposes no mandatory / publisher
#   confirms key for the amqp sink (checked generate-schema).
# - V082: amqp exchange/routing_key are templates, routing_key
#   optional; with no mandatory flag an unroutable publish is
#   silently discarded by the broker (RabbitMQ confirms docs).
# - F133: file format template with no template wrote
#   "<ts> msgtext" for {log,message,level} (help default
#   template "{time} {message}"); with log only it wrote the
#   literal "{message}".
# - F134: file on_missing_field/on_limit_reached drop
#   (help: error/drop/fallback, default error, max_dynamic_
#   files default 1024); --dry-run passes. Dynamic file
#   without fallback_file fails init (measured), so drop is
#   only reachable with a fallback configured.
# - F135: file rotate defaults rotate_max_size 100M,
#   rotate_max_files 7 (help); small explicit values delete
#   rotated history early. --dry-run passes.
# - F136: tcp raw_message_key log delivered the literal bytes
#   "log\n" (message likewise "message\n") for a record
#   {log:hello,message:msgtext,level:error}, format
#   json_lines and msgpack alike; without it the full JSON
#   record was delivered. udp shares the option (help).
# - F137: stackdriver text_payload_key (help: key for
#   extracting text payload); --dry-run passes.
# - F138: http parser.max_records=2 accepted a 2-record array
#   (201) and rejected 3 records with 413 "request exceeds
#   parser limits", delivering none of the batch. Help
#   defaults max_records 64KiB, max_json_tokens 1MiB.
# - F139: multiline partial_message.max_pending default 1024
#   (help: beyond it fragments pass through unconcatenated,
#   0 disables); --dry-run passes max_pending 1.
# - F140: s3/gcs upload_timeout default 10m, azure_blob/
#   azure_kusto 30m (help); s3 --dry-run passes. Buffered
#   data waits that long (or upload_file_size) before upload.
# Rejected / not claimed: azure_blob buffering --dry-run with
# a dummy shared_key crashed again (exit -6), not evidence;
# sensu/oracle/postgresql outputs do not exist in 5.2.2;
# nightfall sampling_rate only samples scanning, not delivery.
OWN_MEASUREMENT_0430 = ("自社実測（2026-12-25、Vector 0.64.0 / "
                        "Fluent Bit 5.2.2 実バイナリ再現）")
VECTOR_PULSAR = ("https://vector.dev/docs/reference/"
                 "configuration/sinks/pulsar/")
PULSAR_NONPERSISTENT = ("https://pulsar.apache.org/docs/"
                        "cookbooks-non-persistent/")
VECTOR_NATS = ("https://vector.dev/docs/reference/"
               "configuration/sinks/nats/")
VECTOR_POSTGRES = ("https://vector.dev/docs/reference/"
                   "configuration/sinks/postgres/")
VECTOR_DELAY = ("https://vector.dev/docs/reference/"
                "configuration/transforms/delay/")
VECTOR_AMQP = ("https://vector.dev/docs/reference/"
               "configuration/sinks/amqp/")
RABBITMQ_CONFIRMS = "https://www.rabbitmq.com/docs/confirms"
FLUENT_FILE_OUT = ("https://docs.fluentbit.io/manual/"
                   "pipeline/outputs/file")
FLUENT_TCP_OUT = ("https://docs.fluentbit.io/manual/"
                  "pipeline/outputs/tcp")
FLUENT_STACKDRIVER = ("https://docs.fluentbit.io/manual/"
                      "pipeline/outputs/stackdriver")
FLUENT_MULTILINE = ("https://docs.fluentbit.io/manual/"
                    "pipeline/filters/multiline-stacktrace")
FLUENT_S3_OUT = ("https://docs.fluentbit.io/manual/"
                 "pipeline/outputs/s3")


def _v077_v082_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        if c.kind == "sink" and ctype == "pulsar":
            topic = (c.get("topic") or "").strip().strip("\"'")
            if topic.lower().startswith("non-persistent://"):
                f.append(Finding(
                    "V077", "medium",
                    "pulsar non-persistent topic は購読者が"
                    "いない間のイベントが保存されない",
                    f"topic={topic}。non-persistent topic "
                    "のメッセージはディスクに保存されず、"
                    "接続中の購読者へ即時配信されるだけ"
                    "（Pulsar 公式）。購読者の再接続・"
                    "broker 障害の間のイベントは欠け、"
                    "validate は通る（0.64.0 実測）。",
                    "ログの欠落が困る経路では persistent://"
                    "topic を使う。ライブ配信専用なら抑制"
                    "設定に理由を残す。",
                    VECTOR_PULSAR + "（topic）／"
                    + PULSAR_NONPERSISTENT + "／"
                    + OWN_MEASUREMENT_0430,
                    VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype == "nats":
            mid = c.get("jetstream.headers.message_id")
            if mid is not None:
                value = str(mid).strip().strip("\"'")
                if value and "{{" not in value \
                        and not _is_placeholder(value):
                    f.append(Finding(
                        "V078", "high",
                        "nats jetstream message_id が固定値で"
                        "別イベントが重複排除される",
                        f"jetstream.headers.message_id="
                        f"{value} はテンプレートでない固定値。"
                        "JetStream は Nats-Msg-Id で重複排除"
                        "ウィンドウ内の同一 ID を duplicate "
                        "として保存しない（公式）ため、"
                        "2件目以降の別イベントが静かに消える。"
                        "validate は通る（0.64.0 実測）。",
                        "message_id にはイベントごとの一意な"
                        "ID（{{ event_id }} 等）をテンプレート"
                        "で入れるか、設定自体を外す。",
                        VECTOR_NATS
                        + "（jetstream.headers.message_id）／"
                        + OWN_MEASUREMENT_0430,
                        VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype == "postgres":
            on_conflict = (c.get("on_conflict") or "") \
                .strip().strip("\"'").lower()
            max_events = _to_float(c.get("batch.max_events"))
            if on_conflict == "do_nothing":
                f.append(Finding(
                    "V079", "low",
                    "postgres on_conflict=do_nothing で"
                    "競合行が破棄される",
                    "on_conflict=do_nothing は一意制約に"
                    "競合した行をスキップして残りを挿入"
                    "する（schema 明記: スキップ行は"
                    "意図的破棄として報告）。再送の重複"
                    "対策のつもりでも、ID の衝突や"
                    "テンプレート誤りで別イベントが"
                    "競合するとその行だけ消える。"
                    "validate は通る（0.64.0 実測）。",
                    "競合が本当に重複だけか（キー設計）を"
                    "確認し、破棄メトリクスを監視する。",
                    VECTOR_POSTGRES + "（on_conflict）／"
                    + OWN_MEASUREMENT_0430,
                    VECTOR_APPLIES, c.label))
            elif on_conflict in ("", "error") \
                    and not _is_placeholder(
                        c.get("batch.max_events")):
                sev = ("medium" if max_events is not None
                       and max_events >= 1000 else "low")
                shown = ("on_conflict 未設定（既定 error）"
                         if not on_conflict
                         else "on_conflict=error")
                if max_events is not None:
                    shown += (f"、batch.max_events="
                              f"{max_events:g}")
                f.append(Finding(
                    "V079", sev,
                    "postgres の1行の制約違反でバッチ"
                    "全体が失敗する",
                    shown + "。挿入は jsonb_populate_"
                    "recordset でバッチ単位のため、1行でも"
                    "一意制約等に違反するとバッチ全体が"
                    "失敗する（schema 明記）。同じバッチの"
                    "再送では成功しないため、毒行1件で"
                    "後続が滞留・破棄につながる。",
                    "batch.max_events を小さくする、"
                    "on_conflict=do_nothing（競合行破棄と"
                    "引き換え）を検討する、または投入前に"
                    "制約違反行を弾く。",
                    VECTOR_POSTGRES
                    + "（on_conflict / batch）／"
                    + OWN_MEASUREMENT_0430,
                    VECTOR_APPLIES, c.label))
        if c.kind == "transform" and ctype == "delay":
            strategy = (c.get("overflow_strategy") or "") \
                .strip().strip("\"'").lower()
            if strategy == "drop_newest":
                queue = _to_float(c.get("queue_capacity"))
                sev = ("high" if queue is not None
                       and queue <= 10 else "medium")
                shown = ("queue_capacity 未設定（既定 500）"
                         if queue is None
                         else f"queue_capacity={queue:g}")
                f.append(Finding(
                    "V080", sev,
                    "delay overflow_strategy=drop_newest で"
                    "キュー溢れ分が破棄される",
                    shown + "。delay キューが満杯の間、"
                    "新規イベントは待たずに破棄される"
                    "（0.64.0 実測: queue_capacity=2、"
                    "delay_ms=1000 で10行中2行だけ配送、"
                    "終了コード0）。遅延を入れるほど"
                    "バースト時に欠ける。",
                    "欠落が困る経路では overflow_strategy "
                    "を既定の block に戻すか、queue_capacity "
                    "と delay_ms から想定バースト量を"
                    "見積もる。破棄が意図なら抑制設定に"
                    "理由を残す。",
                    VECTOR_DELAY
                    + "（overflow_strategy）／"
                    + OWN_MEASUREMENT_0430,
                    VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype == "amqp":
            raw_exp = c.get("properties.expiration_ms")
            exp = _to_float(raw_exp)
            if exp is not None and exp < 3600000 \
                    and not _is_placeholder(raw_exp):
                f.append(Finding(
                    "V081",
                    "medium" if exp < 60000 else "low",
                    "amqp properties.expiration_ms が短く"
                    "キュー滞留分が期限切れ破棄される",
                    f"properties.expiration_ms={exp:g}。"
                    "per-message TTL を過ぎてキューに"
                    "残ったメッセージは broker 側で"
                    "期限切れ破棄される（RabbitMQ 公式）。"
                    "購読側の停止・遅延がこの時間を超える"
                    "と、その間のログが静かに消える。"
                    "validate は通る（0.64.0 実測）。",
                    "想定する購読側停止時間より十分長く"
                    "するか、expiration_ms を外す。",
                    VECTOR_AMQP
                    + "（properties.expiration_ms）／"
                    + RABBITMQ_CONFIRMS + "／"
                    + OWN_MEASUREMENT_0430,
                    VECTOR_APPLIES, c.label))
            exchange = (c.get("exchange") or "").strip()
            routing = c.get("routing_key")
            templated = "{{" in exchange or (
                routing is not None and "{{" in str(routing))
            if templated or routing is None:
                sev = "medium" if templated else "low"
                shown = ("exchange / routing_key が"
                         "テンプレート" if templated
                         else "routing_key 未設定")
                f.append(Finding(
                    "V082", sev,
                    "amqp は unroutable な publish を"
                    "検知できない",
                    shown + "。この sink には mandatory / "
                    "publisher confirms 相当の設定キーが"
                    "なく（0.64.0 generate-schema 確認）、"
                    "binding のない exchange・routing_key "
                    "への publish は broker に黙って"
                    "捨てられても成功扱いになる"
                    "（RabbitMQ 公式）。テンプレートの"
                    "値が想定外だと宛先ごと消える。",
                    "exchange / routing_key の値域と"
                    "queue binding を固定・検証し、"
                    "alternate exchange や broker 側の"
                    "unroutable 監視を併用する。",
                    VECTOR_AMQP + "（exchange / "
                    "routing_key）／" + RABBITMQ_CONFIRMS
                    + "／" + OWN_MEASUREMENT_0430,
                    VECTOR_APPLIES, c.label))
    return f


def _f133_f140_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        name = (c.get("name") or "").strip().lower()
        if c.kind == "output" and name == "file":
            fmt = (c.get("format") or "").strip().lower()
            if fmt == "template":
                tmpl = c.get("template")
                if tmpl is None:
                    f.append(Finding(
                        "F133", "medium",
                        "file format template の既定"
                        "テンプレートで他フィールドが消える",
                        "format template で template 未設定"
                        "（既定 {time} {message}）。5.2.2 "
                        "実測では {log,message,level} が"
                        "時刻と message だけになり、message "
                        "が無いレコードは literal な "
                        "{message} が書かれた。level 等の"
                        "フィールドはファイルに残らない。",
                        "template に残したいフィールドを"
                        "全て書くか、format json_lines 等の"
                        "全フィールド形式にする。",
                        FLUENT_FILE_OUT
                        + "（format / template）／"
                        + OWN_MEASUREMENT_0430,
                        FLUENT_APPLIES, c.label))
                else:
                    f.append(Finding(
                        "F133", "low",
                        "file format template で"
                        "テンプレート外フィールドが消える",
                        f"template={tmpl} に書かれた"
                        "フィールド以外はファイルに"
                        "残らない。後から必要になる"
                        "フィールド（level、trace id 等）が"
                        "含まれているか確認が要る。",
                        "残したいフィールドを template に"
                        "全て書くか、全フィールド形式に"
                        "する。意図的な絞り込みなら抑制"
                        "設定に理由を残す。",
                        FLUENT_FILE_OUT
                        + "（format / template）／"
                        + OWN_MEASUREMENT_0430,
                        FLUENT_APPLIES, c.label))
            drop_actions = [
                k for k in ("on_missing_field",
                            "on_limit_reached")
                if (c.get(k) or "").strip().lower() == "drop"]
            if drop_actions:
                f.append(Finding(
                    "F134", "medium",
                    "file の動的宛先 drop 設定で"
                    "レコードが破棄される",
                    " / ".join(drop_actions)
                    + " が drop。動的宛先の値が欠けた"
                    "レコード、または max_dynamic_files"
                    "（既定 1,024）を超えた宛先の"
                    "レコードは fallback にも書かれず"
                    "破棄される（ヘルプ明記、--dry-run "
                    "通過を 5.2.2 実測）。カーディナリティ"
                    "の高い宛先では上限到達後が全滅する。",
                    "fallback へ書く設定にするか、"
                    "max_dynamic_files と宛先の値域を"
                    "見積もる。drop が意図なら破棄数を"
                    "監視する。",
                    FLUENT_FILE_OUT
                    + "（on_missing_field / "
                    "on_limit_reached）／"
                    + OWN_MEASUREMENT_0430,
                    FLUENT_APPLIES, c.label))
            if _truthy(c.get("rotate") or ""):
                max_files = _to_float(
                    c.get("rotate_max_files"))
                max_size = _parse_size_value(
                    c.get("rotate_max_size"))
                small_files = (max_files is not None
                               and max_files <= 2)
                small_size = (max_size is not None
                              and max_size <= 10 * 1024**2)
                if small_files or small_size:
                    f.append(Finding(
                        "F135", "medium" if small_files
                        and small_size else "low",
                        "file rotate の保持量が小さく"
                        "古いログが早く削除される",
                        "rotate 有効で "
                        + (f"rotate_max_files="
                           f"{max_files:g} " if small_files
                           else "")
                        + (f"rotate_max_size="
                           f"{c.get('rotate_max_size')} "
                           if small_size else "")
                        + "（既定は 100M × 7 ファイル）。"
                        "保持量を超えた分はローテーション"
                        "で削除されるため、障害調査時に"
                        "必要な期間が残らない。",
                        "保持したい期間と流量から "
                        "rotate_max_size × rotate_max_files "
                        "を見積もる。別途集約しているなら"
                        "抑制設定に理由を残す。",
                        FLUENT_FILE_OUT
                        + "（rotate_max_size / "
                        "rotate_max_files）／"
                        + OWN_MEASUREMENT_0430,
                        FLUENT_APPLIES, c.label))
        if c.kind == "output" and name in ("tcp", "udp"):
            raw_key = (c.get("raw_message_key") or "").strip()
            if raw_key:
                f.append(Finding(
                    "F136", "high",
                    f"{name} raw_message_key でキー名の"
                    "文字列だけが送信される",
                    f"raw_message_key={raw_key}。5.2.2 "
                    "実測では tcp 出力でレコード "
                    "{log:hello,message:msgtext,level:error}"
                    " に対して literal な "
                    f'"{raw_key}" だけが送信され、本文も'
                    "他フィールドも届かなかった"
                    "（format json_lines / msgpack とも）。"
                    "未設定では全フィールドの JSON が"
                    "届く。udp も同じオプションを持つ。",
                    "raw_message_key を外す。本文だけ"
                    "送りたい場合は record_modifier 等で"
                    "絞ってから通常形式で送る。",
                    FLUENT_TCP_OUT
                    + "（raw_message_key）／"
                    + OWN_MEASUREMENT_0430,
                    FLUENT_APPLIES, c.label))
        if c.kind == "output" and name == "stackdriver":
            payload_key = (c.get("text_payload_key")
                           or "").strip()
            if payload_key:
                f.append(Finding(
                    "F137", "low",
                    "stackdriver text_payload_key で"
                    "送信が本文フィールドに絞られる",
                    f"text_payload_key={payload_key} は"
                    "text payload として抽出するキー"
                    "（ヘルプ明記、--dry-run 通過を "
                    "5.2.2 実測）。構造化フィールドが"
                    "jsonPayload に残る形と違い、"
                    "level や trace id 等の検索可能な"
                    "フィールドが落ちる。",
                    "構造化ログとして残したいなら "
                    "text_payload_key を外す。意図的な"
                    "絞り込みなら抑制設定に理由を残す。",
                    FLUENT_STACKDRIVER
                    + "（text_payload_key）／"
                    + OWN_MEASUREMENT_0430,
                    FLUENT_APPLIES, c.label))
        if c.kind == "input" and name == "http":
            for key, default in (
                    ("parser.max_records", "64KiB"),
                    ("parser.max_json_tokens", "1MiB")):
                raw = c.get(key)
                size = _parse_size_value(raw)
                if size is not None and size < 10000 \
                        and not _is_placeholder(raw):
                    f.append(Finding(
                        "F138",
                        "medium" if size < 1000 else "low",
                        f"http 入力 {key} が小さく"
                        "バッチ全体が 413 で拒否される",
                        f"{key}={raw}（既定 {default}）。"
                        "上限超過はレコード単位でなく"
                        "リクエスト全体が 413 で拒否される"
                        "（5.2.2 実測: max_records=2 で"
                        "3件配列は 413、配送0件。2件は "
                        "201）。送信側が 413 を再送しない"
                        "とバッチ丸ごと消える。",
                        f"{key} を送信側の最大バッチより"
                        "大きくするか、送信側で分割と "
                        "413 時の再送を実装する。",
                        FLUENT_HTTP_IN + f"（{key}）／"
                        + OWN_MEASUREMENT_0430,
                        FLUENT_APPLIES, c.label))
                    break
        if c.kind == "filter" and name == "multiline":
            mode = (c.get("mode") or "").strip().lower()
            if mode == "partial_message":
                raw = c.get("partial_message.max_pending")
                pending = _to_float(raw)
                if raw is None or (pending is not None
                                   and 0 < pending < 1024):
                    sev = ("medium" if pending is not None
                           and pending < 100 else "low")
                    shown = ("partial_message.max_pending "
                             "未設定（既定 1,024）"
                             if raw is None else
                             f"partial_message.max_pending="
                             f"{pending:g}")
                    f.append(Finding(
                        "F139", sev,
                        "multiline partial_message の"
                        "待機上限で断片が未結合のまま流れる",
                        shown + "。同時待機できる部分"
                        "メッセージが上限に達すると、"
                        "他の断片は結合されず到着時のまま"
                        "下流へ流れる（ヘルプ明記、"
                        "--dry-run 通過を 5.2.2 実測）。"
                        "壊れた形で届くため下流パース"
                        "失敗として無言化しやすい。",
                        "同時断片数の想定より大きく"
                        "設定する（0 で無制限）。emitter "
                        "側のメモリ上限も併せて確認する。",
                        FLUENT_MULTILINE
                        + "（partial_message.max_pending）／"
                        + OWN_MEASUREMENT_0430,
                        FLUENT_APPLIES, c.label))
        if c.kind == "output" and name in (
                "s3", "gcs", "azure_blob", "azure_kusto"):
            buffering = name in ("s3", "gcs") or _truthy(
                c.get("buffering_enabled") or "")
            if buffering:
                raw = c.get("upload_timeout")
                secs = _parse_duration_secs(raw)
                default_secs = (1800 if name.startswith(
                    "azure") else 600)
                effective = (default_secs if raw is None
                             else secs)
                if effective is not None \
                        and effective >= 600 \
                        and not _is_placeholder(raw):
                    shown = ("upload_timeout 未設定（既定 "
                             + ("30m" if default_secs == 1800
                                else "10m") + "）"
                             if raw is None else
                             f"upload_timeout={raw}")
                    f.append(Finding(
                        "F140",
                        "medium" if effective >= 1800
                        else "low",
                        f"{name} upload_timeout が長く"
                        "未アップロード分が滞留する",
                        shown + "。バッファは "
                        "upload_timeout か upload_file_size"
                        "（azure 系既定 200M）に達するまで"
                        "アップロードされず、ローカル"
                        "（既定 /tmp 配下）に滞留する。"
                        "Pod 再作成・ノード再起動で"
                        "未アップロード分が消える窓が"
                        "そのまま開く。",
                        "upload_timeout を短くするか、"
                        "バッファ置き場を永続ボリュームに"
                        "する。遅延が許容範囲なら抑制"
                        "設定に理由を残す。",
                        FLUENT_S3_OUT
                        + "（upload_timeout）／"
                        + OWN_MEASUREMENT_0430,
                        FLUENT_APPLIES, c.label))
    return f



# --- 2026-12-25 05:30 session rules (V083-V088, F141-F142) ---
# Measured on Vector 0.64.0 / Fluent Bit 5.2.2:
# - V083/V084: doris headers.max_filter_ratio="1" +
#   strict_mode="true" + headers.where validate (exit 0);
#   headers are passed through to Doris Stream Load, where
#   filtered rows up to the ratio still succeed (Doris docs,
#   default ratio 0) and where-unselected rows are not even
#   counted in the ratio.
# - V085: greptimedb_logs extra_params.skip_error/ignore_errors
#   ="true" validate; GreptimeDB docs: failing lines are
#   skipped and the rest succeed (their own Vector example
#   sets skip_error=true).
# - V086: aws_sns message_deduplication_id="fixed-id"
#   validates; schema says it should be unique per event,
#   SNS FIFO dedupes identical ids within 5 minutes.
# - V087: nats source subscriber_capacity=10 validates;
#   schema: messages are dropped once the subscriber buffer
#   (default 65536) fills.
# - V088: dnstap max_frame_length=1024 validates (mode tcp);
#   schema: frames longer than this are discarded
#   (default 102400).
# - F141: kubernetes filter K8S-Logging.Exclude On passes
#   --dry-run; help: Pods can exclude themselves via the
#   fluentbit.io/exclude annotation (default false).
#   namespace_exclude is the namespace-level twin.
# - F142: pgsql output accepts ANY property silently:
#   bogus_key_xyz, dbname and username all pass --dry-run
#   (exit 0), while stdout rejects bogus keys (exit 1).
#   Legacy Fluentd-style keys (dbname/username/time_column)
#   are therefore ignored, and missing host/database/table/
#   user fall back to libpq environment/defaults.
# Rejected: exec maximum_buffer_size_bytes=100 still
# delivered a 500-char line intact (no truncation);
# http max_decoded_body_size ratio already F036; throttle/
# rewrite_tag/sampling/influx sequence_tag already covered
# or previously rejected after measurement.
OWN_MEASUREMENT_0530 = ("自社実測（2026-12-25、Vector 0.64.0 / "
                        "Fluent Bit 5.2.2 実バイナリ再現）")
VECTOR_DORIS = ("https://vector.dev/docs/reference/"
                "configuration/sinks/doris/")
DORIS_MESSY = ("https://doris.apache.org/docs/3.x/data-operate/"
               "import/handling-messy-data/")
VECTOR_GREPTIME = ("https://vector.dev/docs/reference/"
                   "configuration/sinks/greptimedb_logs/")
GREPTIME_PIPELINE = ("https://docs.greptime.com/reference/"
                     "pipeline/write-log-api/")
VECTOR_SNS = ("https://vector.dev/docs/reference/"
              "configuration/sinks/aws_sns/")
VECTOR_NATS_SRC = ("https://vector.dev/docs/reference/"
                   "configuration/sources/nats/")
VECTOR_DNSTAP = ("https://vector.dev/docs/reference/"
                 "configuration/sources/dnstap/")
FLUENT_K8S_FILTER = ("https://docs.fluentbit.io/manual/"
                     "pipeline/filters/kubernetes")
FLUENT_PGSQL = ("https://docs.fluentbit.io/manual/"
                "pipeline/outputs/postgresql")


def _v083_v088_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        if c.kind == "sink" and ctype == "doris":
            ratio = _to_float(c.get("headers.max_filter_ratio"))
            if ratio is not None and ratio > 0:
                sev = ("high" if ratio >= 0.5 else
                       "medium" if ratio > 0.1 else "low")
                strict = (c.get("headers.strict_mode") or "") \
                    .strip().strip("\"'").lower()
                note = ("strict_mode=true のため型変換失敗行も"
                        "filtered 扱いになる。" if strict == "true"
                        else "")
                f.append(Finding(
                    "V083", sev,
                    "doris max_filter_ratio で不良行が"
                    "成功扱いのまま捨てられる",
                    f"headers.max_filter_ratio={ratio:g}。"
                    "Stream Load は filtered 行の比率が"
                    "この閾値以下ならジョブ成功を返し、"
                    "Vector は ack する（Doris 公式、既定0）。"
                    + note
                    + "型崩れ・長さ超過・パーティション無しの"
                    "行が最大でこの比率まで無言で消える。"
                    "validate は通る（0.64.0 実測）。",
                    "max_filter_ratio は 0 に戻し、不良行で"
                    "ロードを失敗させて気づけるようにする。"
                    "許容するなら filtered 行数を監視する。",
                    VECTOR_DORIS + "（headers）／" + DORIS_MESSY
                    + "／" + OWN_MEASUREMENT_0530,
                    VECTOR_APPLIES, c.label))
            where = c.get("headers.where")
            if where is not None and str(where).strip() \
                    and not _is_placeholder(where):
                f.append(Finding(
                    "V084", "medium",
                    "doris headers.where で条件外の行が"
                    "取り込まれない",
                    f"headers.where={where}。Stream Load の "
                    "where 条件に合わない行は unselected "
                    "として数えられるだけでロードは成功し、"
                    "max_filter_ratio の計算からも除外される"
                    "（Doris 公式）。移行時の仮条件や"
                    "コピペ残りだと恒常的に一部が消える。"
                    "validate は通る（0.64.0 実測）。",
                    "where が意図的な絞り込みか確認し、"
                    "不要なら外す。意図的なら抑制設定に"
                    "理由を残し unselected 行数を監視する。",
                    VECTOR_DORIS + "（headers.where）／"
                    + DORIS_MESSY + "／" + OWN_MEASUREMENT_0530,
                    VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype == "greptimedb_logs":
            keys = [k for k in ("extra_params.skip_error",
                                "extra_params.ignore_errors")
                    if _truthy(str(c.get(k) or "")
                               .strip().strip("\"'"))]
            if keys:
                f.append(Finding(
                    "V085", "medium",
                    "greptimedb_logs の skip_error / "
                    "ignore_errors で失敗行が捨てられる",
                    " / ".join(keys) + " が有効。pipeline "
                    "実行や NDJSON パースに失敗した行だけが"
                    "スキップされ、残りは成功として返る"
                    "（GreptimeDB 公式。公式の Vector 例自体が "
                    "skip_error=true を書いている）。型不一致"
                    "（同一フィールドに数値と文字列等）で"
                    "静かに欠ける。validate は通る"
                    "（0.64.0 実測）。",
                    "skip_error / ignore_errors を外して"
                    "失敗を顕在化させるか、スキップ行数を"
                    "サーバ側で監視する。",
                    VECTOR_GREPTIME + "（extra_params）／"
                    + GREPTIME_PIPELINE + "／"
                    + OWN_MEASUREMENT_0530,
                    VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype == "aws_sns":
            dedup = c.get("message_deduplication_id")
            if dedup is not None:
                value = str(dedup).strip().strip("\"'")
                if value and "{{" not in value \
                        and not _is_placeholder(value):
                    f.append(Finding(
                        "V086", "high",
                        "aws_sns message_deduplication_id が"
                        "固定値で別イベントが重複排除される",
                        f"message_deduplication_id={value} は"
                        "テンプレートでない固定値。schema は"
                        "イベントごとに一意な値を要求し、SNS "
                        "FIFO は同一 ID を5分間重複として"
                        "配信しないため、2件目以降の別"
                        "イベントが静かに消える。validate は"
                        "通る（0.64.0 実測）。",
                        "message_deduplication_id には"
                        "イベントごとの一意な ID を"
                        "テンプレートで入れるか、コンテンツ"
                        "ベース重複排除に任せて設定を外す。",
                        VECTOR_SNS
                        + "（message_deduplication_id）／"
                        + OWN_MEASUREMENT_0530,
                        VECTOR_APPLIES, c.label))
        if c.kind == "source" and ctype == "nats":
            cap = _to_float(c.get("subscriber_capacity"))
            if cap is not None and cap < 65536:
                sev = ("high" if cap <= 100 else
                       "medium" if cap <= 1000 else "low")
                f.append(Finding(
                    "V087", sev,
                    "nats source subscriber_capacity が"
                    "小さい（溢れた分が破棄される）",
                    f"subscriber_capacity={cap:g}（既定 "
                    "65,536）。購読バッファが満杯になると"
                    "受信メッセージは破棄される（schema "
                    "明記）。下流が詰まった瞬間にまとめて"
                    "欠ける。validate は通る（0.64.0 実測）。",
                    "subscriber_capacity を既定以上に戻すか、"
                    "JetStream の永続購読で再送可能にする。",
                    VECTOR_NATS_SRC
                    + "（subscriber_capacity）／"
                    + OWN_MEASUREMENT_0530,
                    VECTOR_APPLIES, c.label))
        if c.kind == "source" and ctype == "dnstap":
            limit = _to_float(c.get("max_frame_length"))
            if limit is not None and limit < 102400:
                sev = ("high" if limit <= 4096 else
                       "medium" if limit < 16384 else "low")
                f.append(Finding(
                    "V088", sev,
                    "dnstap max_frame_length が小さい"
                    "（長いフレームが破棄される）",
                    f"max_frame_length={limit:g} バイト"
                    "（既定 102,400）。これより長いフレームは"
                    "破棄される（schema 明記）。大きい DNS "
                    "応答ほど欠けるため、欠落が偏る。"
                    "validate は通る（0.64.0 実測）。",
                    "max_frame_length を既定以上に戻す。"
                    "意図的な制限なら破棄数を監視する。",
                    VECTOR_DNSTAP + "（max_frame_length）／"
                    + OWN_MEASUREMENT_0530,
                    VECTOR_APPLIES, c.label))
    return f


def _f141_f142_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        name = (c.get("name") or "").strip().lower()
        if c.kind == "filter" and name == "kubernetes":
            keys = [k for k in ("k8s-logging.exclude",
                                "namespace_exclude")
                    if _truthy(c.get(k) or "")]
            if keys:
                f.append(Finding(
                    "F141", "medium",
                    "kubernetes フィルタの exclude 許可で"
                    "Pod 側 annotation により全件除外できる",
                    " / ".join(keys) + " が有効。Pod（または "
                    "namespace）の fluentbit.io/exclude "
                    "annotation で、その Pod のログ全体が"
                    "パイプラインから除外される（ヘルプ明記、"
                    "既定 false）。設定ファイルだけ見ても"
                    "「特定 Pod だけ出ない」理由が見えない。"
                    "--dry-run は通る（5.2.2 実測）。",
                    "exclude が意図的か確認し、annotation を"
                    "付けられる主体を把握する。不要なら"
                    "無効に戻す。",
                    FLUENT_K8S_FILTER
                    + "（k8s-logging.exclude）／"
                    + OWN_MEASUREMENT_0530,
                    FLUENT_APPLIES, c.label))
        if c.kind == "output" and name == "pgsql":
            legacy = [k for k in ("dbname", "username",
                                  "time_column", "user_name")
                      if c.get(k) is not None]
            missing = [k for k in ("host", "database",
                                   "table", "user")
                       if c.get(k) is None]
            if legacy or missing:
                sev = "high" if legacy else "medium"
                parts = []
                if legacy:
                    parts.append(
                        "旧式キー " + " / ".join(legacy)
                        + " は pgsql の documented keys"
                        "（database / user / timestamp_key）"
                        "ではなく無言で無視される")
                if missing:
                    parts.append(
                        " / ".join(missing) + " が未設定で、"
                        "接続先は libpq の環境変数・既定値に"
                        "寄るため設定ファイルだけでは"
                        "実際の保存先を確定できない")
                f.append(Finding(
                    "F142", sev,
                    "pgsql 出力の接続先が確定できない"
                    "（旧式キーは無言で無視される）",
                    "。".join(parts) + "。pgsql は未知の"
                    "プロパティもエラーにしない（5.2.2 実測: "
                    "bogus キーでも --dry-run 成功、stdout "
                    "出力は失敗）。誤った DB へ書かれれば"
                    "本来の保存先からは消失に見える。",
                    "host / port / user / database / table / "
                    "timestamp_key を documented keys で"
                    "明示し、旧式キーを置き換える。",
                    FLUENT_PGSQL + "／" + OWN_MEASUREMENT_0530,
                    FLUENT_APPLIES, c.label))
    return f


# --- 2026-12-25 06:30 session rules (V089-V094, F143-F146) ---
# Measured on Vector 0.64.0 / Fluent Bit 5.2.2:
# - V089: docker_logs exclude_containers=[app] validates;
#   schema: matching is prefix-first, so "app" also excludes
#   "app-worker" and any container whose name starts with it.
# - V090: kubernetes_logs exclude_paths_glob_patterns
#   validates; matching log files are never read.
# - V091/V092: windows_event_log ignore_event_ids /
#   max_event_age_secs / max_event_data_length validate
#   (channels required); schema: ignored ids and old events
#   are filtered out, long values are truncated.
# - V093: opentelemetry source max_concurrent_requests=1
#   validates; schema: requests beyond the limit are
#   rejected (no limit when omitted).
# - V094: fluent source connection_limit=1 validates;
#   schema: caps simultaneous TCP connections.
# - F143: mqtt input Buffer_Size default 2048 (help);
#   larger payloads are dropped. --dry-run passes.
# - F144: splunk Splunk_Send_Raw On passes --dry-run; help:
#   record keys go to the top level instead of under event,
#   so unknown keys make Splunk reject the batch (docs).
# - F145: cloudwatch_logs Log_Key passes --dry-run; help:
#   only that key's value is sent (kinesis twin is F113).
# - F146: rewrite_tag Emitter_Mem_Buf_Limit default 10M
#   (help); a tiny limit passes --dry-run, and a full
#   emitter buffer leaves records on the original tag.
OWN_MEASUREMENT_0630 = ("自社実測（2026-12-25、Vector 0.64.0 / "
                        "Fluent Bit 5.2.2 実バイナリ再現）")
VECTOR_DOCKER_LOGS = ("https://vector.dev/docs/reference/"
                      "configuration/sources/docker_logs/")
VECTOR_K8S_LOGS = ("https://vector.dev/docs/reference/"
                   "configuration/sources/kubernetes_logs/")
VECTOR_WIN_EVENT = ("https://vector.dev/docs/reference/"
                    "configuration/sources/windows_event_log/")
VECTOR_OTEL_SRC = ("https://vector.dev/docs/reference/"
                   "configuration/sources/opentelemetry/")
VECTOR_FLUENT_SRC = ("https://vector.dev/docs/reference/"
                     "configuration/sources/fluent/")
VECTOR_LOGSTASH_SRC = ("https://vector.dev/docs/reference/"
                       "configuration/sources/logstash/")
FLUENT_MQTT_IN = ("https://docs.fluentbit.io/manual/"
                  "pipeline/inputs/mqtt")
FLUENT_SPLUNK_OUT = ("https://docs.fluentbit.io/manual/"
                     "pipeline/outputs/splunk")
FLUENT_CLOUDWATCH = ("https://docs.fluentbit.io/manual/"
                     "pipeline/outputs/cloudwatch")
FLUENT_REWRITE_TAG = ("https://docs.fluentbit.io/manual/"
                      "pipeline/filters/rewrite-tag")


def _v089_v094_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        if c.kind == "source" and ctype == "docker_logs":
            excluded = [x for x in _split_list_prop(
                c.get("exclude_containers"))
                if not _is_placeholder(x)]
            if excluded:
                short = [x for x in excluded if len(x) <= 3]
                sev = "high" if short else "medium"
                f.append(Finding(
                    "V089", sev,
                    "docker_logs exclude_containers は前方一致で"
                    "別コンテナまで除外する",
                    "exclude_containers=" + ", ".join(excluded)
                    + "。照合は前方一致が先に効くため、"
                    "例えば app は app-worker など app で"
                    "始まる全コンテナを除外する（schema 明記）。"
                    "除外対象のつもりでない新規コンテナが"
                    "名前の偶然で静かに収集対象から外れる。"
                    "validate は通る（0.64.0 実測）。",
                    "除外名は完全なコンテナ名まで書き、"
                    "前方一致で巻き込む名前が無いか確認する。"
                    "短い接頭辞は特に避ける。",
                    VECTOR_DOCKER_LOGS
                    + "（exclude_containers）／"
                    + OWN_MEASUREMENT_0630,
                    VECTOR_APPLIES, c.label))
        if c.kind == "source" and ctype == "kubernetes_logs":
            patterns = [x for x in _split_list_prop(
                c.get("exclude_paths_glob_patterns"))
                if not _is_placeholder(x)]
            if patterns:
                broad = [x for x in patterns
                         if x.count("**") >= 2 or x.endswith("/*.log")
                         or x == "**"]
                sev = "high" if broad else "medium"
                f.append(Finding(
                    "V090", sev,
                    "kubernetes_logs exclude_paths_glob_patterns で"
                    "対象ファイルが読まれない",
                    "exclude_paths_glob_patterns="
                    + ", ".join(patterns)
                    + "。一致するログファイルは一切読まれず、"
                    "該当 Pod のログが丸ごと欠ける。glob の"
                    "書き間違いや移行時の仮パターンが残ると、"
                    "特定ワークロードだけ静かに消える。"
                    "validate は通る（0.64.0 実測）。",
                    "除外パターンが意図的な範囲だけに一致するか"
                    "実パスで確認し、不要なら外す。",
                    VECTOR_K8S_LOGS
                    + "（exclude_paths_glob_patterns）／"
                    + OWN_MEASUREMENT_0630,
                    VECTOR_APPLIES, c.label))
        if c.kind == "source" and ctype == "windows_event_log":
            ignored = [x for x in _split_list_prop(
                c.get("ignore_event_ids"))
                if not _is_placeholder(x)]
            age = _to_float(c.get("max_event_age_secs"))
            if ignored or (age is not None and age > 0):
                parts = []
                if ignored:
                    parts.append(
                        "ignore_event_ids=" + ", ".join(ignored)
                        + " のイベントは下流へ送られない")
                if age is not None and age > 0:
                    parts.append(
                        f"max_event_age_secs={age:g} より古い"
                        "イベントは無視される（停止中に溜まった"
                        "分が再開時に捨てられる）")
                f.append(Finding(
                    "V091", "medium",
                    "windows_event_log の除外条件でイベントが"
                    "収集されない",
                    "。".join(parts)
                    + "（schema 明記）。監査対象の ID や"
                    "障害時の滞留分が静かに欠ける。"
                    "validate は通る（0.64.0 実測）。",
                    "除外 ID と年齢上限が意図的か確認し、"
                    "セキュリティ監査に必要な ID は外す。",
                    VECTOR_WIN_EVENT
                    + "（ignore_event_ids / "
                    "max_event_age_secs）／"
                    + OWN_MEASUREMENT_0630,
                    VECTOR_APPLIES, c.label))
            trunc = _to_float(c.get("max_event_data_length"))
            if trunc is not None and trunc > 0:
                sev = ("high" if trunc <= 256 else
                       "medium" if trunc <= 2048 else "low")
                f.append(Finding(
                    "V092", sev,
                    "windows_event_log max_event_data_length で"
                    "値が切り捨てられる",
                    f"max_event_data_length={trunc:g}（既定 0="
                    "無制限）。これより長い値は末尾に"
                    "切り捨てマーカーを付けて短縮される"
                    "（schema 明記）。コマンドラインや"
                    "メッセージ本文の後半が静かに欠ける。"
                    "validate は通る（0.64.0 実測）。",
                    "max_event_data_length は 0（無制限）に"
                    "戻すか、実イベント長より十分大きくする。",
                    VECTOR_WIN_EVENT
                    + "（max_event_data_length）／"
                    + OWN_MEASUREMENT_0630,
                    VECTOR_APPLIES, c.label))
        if c.kind == "source" and ctype == "opentelemetry":
            limit = _to_float(c.get("max_concurrent_requests"))
            if limit is not None and limit > 0:
                sev = ("high" if limit <= 4 else
                       "medium" if limit <= 32 else "low")
                f.append(Finding(
                    "V093", sev,
                    "opentelemetry source max_concurrent_requests "
                    "が小さい（超過リクエストが拒否される）",
                    f"max_concurrent_requests={limit:g}。"
                    "上限を超えたリクエストは拒否される"
                    "（schema 明記。未設定なら無制限）。"
                    "送信側が再送しなければバースト時に"
                    "まとめて欠ける。validate は通る"
                    "（0.64.0 実測）。",
                    "上限を外すか、送信側の並行数より"
                    "十分大きくし、拒否数を監視する。",
                    VECTOR_OTEL_SRC
                    + "（max_concurrent_requests）／"
                    + OWN_MEASUREMENT_0630,
                    VECTOR_APPLIES, c.label))
        if c.kind == "source" and ctype in ("fluent", "logstash"):
            limit = _to_float(c.get("connection_limit"))
            if limit is not None and limit > 0:
                sev = ("high" if limit <= 4 else
                       "medium" if limit <= 32 else "low")
                f.append(Finding(
                    "V094", sev,
                    f"{ctype} source connection_limit が小さい"
                    "（同時接続が頭打ちになる）",
                    f"connection_limit={limit:g}。同時 TCP "
                    "接続数の上限で、超えた送信元は接続"
                    "できない（schema 明記）。送信元が"
                    "増えた瞬間に一部ホストのログだけ"
                    "静かに止まる。validate は通る"
                    "（0.64.0 実測）。",
                    "connection_limit を送信元数より十分"
                    "大きくするか外し、接続拒否を監視する。",
                    (VECTOR_FLUENT_SRC if ctype == "fluent"
                     else VECTOR_LOGSTASH_SRC)
                    + "（connection_limit）／"
                    + OWN_MEASUREMENT_0630,
                    VECTOR_APPLIES, c.label))
    return f


def _f143_f146_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        name = (c.get("name") or "").strip().lower()
        if c.kind == "input" and name == "mqtt":
            raw = c.get("buffer_size")
            size = _parse_size_value(raw)
            if raw is None or (size is not None
                               and size <= 65536):
                if raw is None:
                    sev = "medium"
                    detail = ("buffer_size 未設定のため既定 "
                              "2,048 バイトが上限になる")
                else:
                    sev = ("high" if size <= 2048 else
                           "medium" if size <= 16384 else "low")
                    detail = f"buffer_size={raw}（{size}バイト）"
                f.append(Finding(
                    "F143", sev,
                    "mqtt 入力 buffer_size が小さく大きい"
                    "メッセージが破棄される",
                    detail + "。上限を超えた MQTT "
                    "メッセージはドロップされる（公式・"
                    "ヘルプ既定値 2048）。JSON ペイロードは"
                    "容易に 2KB を超えるため、大きい"
                    "メッセージだけ偏って欠ける。"
                    "--dry-run は通る（5.2.2 実測）。",
                    "buffer_size を実ペイロードより十分"
                    "大きく（64K 以上）設定する。",
                    FLUENT_MQTT_IN + "（buffer_size）／"
                    + OWN_MEASUREMENT_0630,
                    FLUENT_APPLIES, c.label))
        if c.kind == "output" and name == "splunk":
            if _truthy(c.get("splunk_send_raw") or ""):
                f.append(Finding(
                    "F144", "medium",
                    "splunk splunk_send_raw で未知キーが"
                    "バッチ拒否の原因になる",
                    "splunk_send_raw が有効。レコードの"
                    "キーが event 配下ではなくトップレベルに"
                    "出るため、Splunk が知らないキーが"
                    "混ざると HTTP 400 で拒否される"
                    "（公式・ヘルプ明記）。後から増えた"
                    "フィールドで突然欠け始める。"
                    "--dry-run は通る（5.2.2 実測）。",
                    "raw 送信が必須でなければ無効に戻す。"
                    "使う場合は送るキーを Splunk の"
                    "受け付ける集合に固定する。",
                    FLUENT_SPLUNK_OUT
                    + "（splunk_send_raw）／"
                    + OWN_MEASUREMENT_0630,
                    FLUENT_APPLIES, c.label))
        if c.kind == "output" and name == "cloudwatch_logs":
            key = (c.get("log_key") or "").strip().strip("\"'")
            if key and key.lower() != "default" \
                    and not _is_placeholder(key):
                f.append(Finding(
                    "F145", "low",
                    "cloudwatch_logs log_key で他フィールドが"
                    "落ちる",
                    f"log_key={key}。そのキーの値だけが"
                    "CloudWatch へ送られ、他の全フィールド"
                    "（構造化メタデータ含む）は落ちる"
                    "（ヘルプ明記）。キー名が変われば"
                    "本文ごと欠ける。--dry-run は通る"
                    "（5.2.2 実測）。",
                    "全体送信に戻すか、送るべき内容が"
                    "そのキーに全て入っているか確認する。",
                    FLUENT_CLOUDWATCH + "（log_key）／"
                    + OWN_MEASUREMENT_0630,
                    FLUENT_APPLIES, c.label))
        if c.kind == "filter" and name == "rewrite_tag":
            raw = c.get("emitter_mem_buf_limit")
            size = _parse_size_value(raw)
            if size is not None and 0 < size < 10485760:
                sev = ("high" if size <= 65536 else
                       "medium" if size <= 1048576 else "low")
                f.append(Finding(
                    "F146", sev,
                    "rewrite_tag emitter_mem_buf_limit が小さく"
                    "再書き込みが止まる",
                    f"emitter_mem_buf_limit={raw}（{size}バイト、"
                    "既定 10M）。emitter バッファが満杯だと"
                    "レコードは新タグへ再書き込みされず"
                    "元タグのまま流れるため、元タグに"
                    "出力が無ければ行き先を失う（公式）。"
                    "--dry-run は通る（5.2.2 実測）。",
                    "emitter_mem_buf_limit を既定級に戻すか、"
                    "emitter_storage.type filesystem で"
                    "永続化する。",
                    FLUENT_REWRITE_TAG
                    + "（emitter_mem_buf_limit）／"
                    + OWN_MEASUREMENT_0630,
                    FLUENT_APPLIES, c.label))
    return f


# --- 2026-12-25 07:30 session rules (F147-F152) ---
# Measured on Fluent Bit 5.2.2:
# - F147: dummy input Routable false passes --dry-run and at
#   runtime produced 0 stdout records in 4s, while Routable
#   true produced 4; help: false means data is discarded.
# - F148: blob input Upload_Failure_Action delete passes
#   --dry-run; help lists delete/emit_log/add_suffix.
# - F149: log_to_metrics Discard_Logs true passes --dry-run;
#   help: all logs discarded whether metrics emitted or not.
# - F150: kmsg Prio_Level 2 passes --dry-run; help: kernel
#   log dropped if priority > prio_level, default 8.
# - F151: head input passes --dry-run; help Buf_Size
#   default 256 bytes.
# - F152: forward output Tag fixed.tag passes --dry-run;
#   help: custom Tag for outgoing records.
OWN_MEASUREMENT_0730 = ("自社実測（2026-12-25、Fluent Bit 5.2.2 "
                        "実バイナリ再現）")
FLUENT_INPUTS = ("https://docs.fluentbit.io/manual/pipeline/"
                 "inputs/")
FLUENT_BLOB = ("https://docs.fluentbit.io/manual/data-pipeline/"
               "inputs/blob")
FLUENT_LOG_TO_METRICS = ("https://docs.fluentbit.io/manual/"
                         "pipeline/filters/log-to-metrics")
FLUENT_KMSG = ("https://docs.fluentbit.io/manual/pipeline/"
               "inputs/kernel-log")
FLUENT_HEAD = ("https://docs.fluentbit.io/manual/pipeline/"
               "inputs/head")


def _f147_f152_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        name = (c.get("name") or "").strip().lower()
        if c.kind == "input":
            routable = (c.get("routable") or "").strip().lower()
            if routable in ("false", "off", "no", "0"):
                f.append(Finding(
                    "F147", "high",
                    "入力 routable=false で全レコードが破棄される",
                    f"{name or 'input'} 入力に routable=false。"
                    "ヘルプ明記で false のデータは破棄され、"
                    "出力へ一切届かない。入力自体は正常に"
                    "動くため、テンプレート残骸や誤設定でも"
                    "エラーなく全損する。--dry-run は通り、"
                    "実測でも stdout 0件（true では出力あり、"
                    "5.2.2）。",
                    "routable を外すか true に戻す。意図的な"
                    "破棄なら入力ごと削除する。",
                    FLUENT_INPUTS + "（routable）／"
                    + OWN_MEASUREMENT_0730,
                    FLUENT_APPLIES, c.label))
            if name == "blob":
                action = (c.get("upload_failure_action")
                          or "").strip().lower()
                if action == "delete":
                    f.append(Finding(
                        "F148", "high",
                        "blob upload_failure_action=delete で"
                        "失敗時に原本が消える",
                        "upload_failure_action=delete。"
                        "アップロードに失敗したファイルが"
                        "削除されるため、再送できず原本ごと"
                        "消失する（ヘルプ: delete/emit_log/"
                        "add_suffix）。成功時削除と違い、"
                        "障害時にだけ不可逆に消える。"
                        "--dry-run は通る（5.2.2 実測）。",
                        "add_suffix か emit_log に変え、"
                        "失敗ファイルを残して再送できる"
                        "ようにする。",
                        FLUENT_BLOB
                        + "（upload_failure_action）／"
                        + OWN_MEASUREMENT_0730,
                        FLUENT_APPLIES, c.label))
            if name == "kmsg":
                prio = _to_float(c.get("prio_level"))
                if prio is not None and prio < 8:
                    sev = ("high" if prio <= 3 else
                           "medium" if prio <= 5 else "low")
                    f.append(Finding(
                        "F150", sev,
                        "kmsg prio_level が低く通常のカーネル"
                        "ログが破棄される",
                        f"prio_level={prio:g}（既定 8）。"
                        "priority が prio_level より大きい"
                        "カーネルログは drop される"
                        "（ヘルプ明記）。低くするほど"
                        "通常レベルのログが静かに消える。"
                        "--dry-run は通る（5.2.2 実測）。",
                        "prio_level を 8（全件）に戻すか、"
                        "捨ててよい priority だけに絞る。",
                        FLUENT_KMSG + "（prio_level）／"
                        + OWN_MEASUREMENT_0730,
                        FLUENT_APPLIES, c.label))
            if name == "head":
                raw = c.get("buf_size")
                size = _parse_size_value(raw)
                if raw is None or (size is not None
                                   and size <= 8192):
                    if raw is None:
                        sev = "low"
                        detail = ("buf_size 未設定のため既定 "
                                  "256 バイトが読み取り"
                                  "バッファになる")
                    else:
                        sev = ("medium" if size <= 256
                               else "low")
                        detail = f"buf_size={raw}（{size}バイト）"
                    f.append(Finding(
                        "F151", sev,
                        "head buf_size が小さく長い行が"
                        "分割・切り捨てされ得る",
                        detail + "（ヘルプ既定値 256）。"
                        "長い行はバッファ単位で分割され、"
                        "1レコードとして扱われなくなる。"
                        "--dry-run は通る（5.2.2 実測）。",
                        "buf_size を実ログ行長より十分"
                        "大きく（64K 以上）設定する。",
                        FLUENT_HEAD + "（buf_size）／"
                        + OWN_MEASUREMENT_0730,
                        FLUENT_APPLIES, c.label))
        if c.kind == "filter" and name == "log_to_metrics":
            if _truthy(c.get("discard_logs") or ""):
                f.append(Finding(
                    "F149", "medium",
                    "log_to_metrics discard_logs で全ログが"
                    "破棄される",
                    "discard_logs が有効。メトリクス化した"
                    "か否かによらず全ログが破棄され、"
                    "後段の出力へ届かない（ヘルプ明記）。"
                    "Match 範囲が広いと意図せず全損する。"
                    "--dry-run は通る（5.2.2 実測）。",
                    "ログも残すなら discard_logs を外す。"
                    "使う場合は Match をメトリクス専用"
                    "タグに絞る。",
                    FLUENT_LOG_TO_METRICS
                    + "（discard_logs）／"
                    + OWN_MEASUREMENT_0730,
                    FLUENT_APPLIES, c.label))
        if c.kind == "output" and name == "forward":
            tag = (c.get("tag") or "").strip().strip("\"'")
            if tag and not _is_placeholder(tag):
                f.append(Finding(
                    "F152", "low",
                    "forward tag 固定で下流の match に"
                    "一致しない分が破棄される",
                    f"tag={tag}。全レコードのタグが固定値に"
                    "上書きされる（ヘルプ明記）。下流の"
                    "Fluentd/Fluent Bit 側 match に一致"
                    "しない分はエラーなく破棄され、"
                    "元のタグでの振り分けも失われる。"
                    "--dry-run は通る（5.2.2 実測）。",
                    "tag 固定が必須でなければ外し、"
                    "元のタグを保持する。使う場合は"
                    "下流 match と一致するか確認する。",
                    FLUENT_FORWARD + "（tag）／"
                    + OWN_MEASUREMENT_0730,
                    FLUENT_APPLIES, c.label))
    return f


# --- 2026-12-25 07:30 session rules (V095-V100) ---
# Measured on Vector 0.64.0 (validate --no-environment):
# - V095: datadog_agent enabled_data_types=[] and
#   [logs]+disable_logs=true both validate; schema says
#   disabled types are removed from the accepted list.
# - V096: prometheus_scrape endpoints=[] validates
#   (omitting the key is a validate error).
# - V097: host_metrics collectors=[] validates; schema
#   default is the full collector list.
# - V098: opentelemetry sink batch.max_bytes=10 validates;
#   schema: an individual event larger than the limit is
#   rejected (unlike http, measured earlier).
# - V099: loki remove_structured_metadata_fields=true
#   validates; schema default false (twin of V072).
# - V100: splunk_hec_logs / humio_logs timestamp_key=""
#   validate; schema: no timestamp is set on sent events,
#   and a local HTTP capture showed no time field (splunk).
OWN_MEASUREMENT_0730_V = ("自社実測（2026-12-25、Vector 0.64.0 "
                          "実バイナリ再現）")
VECTOR_DD_AGENT = ("https://vector.dev/docs/reference/"
                   "configuration/sources/datadog_agent/")
VECTOR_PROM_SCRAPE = ("https://vector.dev/docs/reference/"
                      "configuration/sources/"
                      "prometheus_scrape/")
VECTOR_HOST_METRICS = ("https://vector.dev/docs/reference/"
                       "configuration/sources/host_metrics/")
VECTOR_OTEL_SINK = ("https://vector.dev/docs/reference/"
                    "configuration/sinks/opentelemetry/")
VECTOR_SPLUNK_HEC = ("https://vector.dev/docs/reference/"
                     "configuration/sinks/splunk_hec_logs/")
VECTOR_HUMIO = ("https://vector.dev/docs/reference/"
                "configuration/sinks/humio_logs/")


def _is_empty_list_prop(value) -> bool:
    return (value is not None
            and str(value).strip().strip("\"'") in ("[]", "")
            and not _split_list_prop(value))


def _v095_v100_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        if c.kind == "source" and ctype == "datadog_agent":
            raw = c.get("enabled_data_types")
            enabled = [x.lower() for x in
                       _split_list_prop(raw)]
            disabled = [t for t in ("logs", "metrics",
                                    "traces", "apm_stats")
                        if _truthy(c.get("disable_" + t)
                                   or "")]
            effective = [t for t in enabled
                         if t not in disabled]
            if raw is not None and not effective:
                f.append(Finding(
                    "V095", "high",
                    "datadog_agent の受け付けるデータ型が"
                    "ゼロ（入口で全て破棄）",
                    f"enabled_data_types={raw}"
                    + (f"、disable_*={disabled}"
                       if disabled else "")
                    + "。受け付けるデータ型が空のため、"
                    "Agent から送られた logs/metrics/"
                    "traces が入口で捨てられる（schema: "
                    "disable_* で無効化された型はリスト"
                    "から除かれる）。validate は通る"
                    "（0.64.0 実測）。",
                    "enabled_data_types に必要な型を残し、"
                    "disable_* と矛盾しないようにする。",
                    VECTOR_DD_AGENT
                    + "（enabled_data_types）／"
                    + OWN_MEASUREMENT_0730_V,
                    VECTOR_APPLIES, c.label))
            elif raw is not None and enabled and disabled:
                f.append(Finding(
                    "V095", "low",
                    "datadog_agent disable_* で一部データ型が"
                    "入口で破棄される",
                    f"enabled_data_types={enabled} に対し "
                    f"disable_*={disabled} が交差し、"
                    f"実効は {effective} のみ。無効化された"
                    "型は入口で捨てられる（schema）。"
                    "validate は通る（0.64.0 実測）。",
                    "disable_* を外し enabled_data_types "
                    "だけで表現する（disable_* は廃止予定）。",
                    VECTOR_DD_AGENT
                    + "（enabled_data_types）／"
                    + OWN_MEASUREMENT_0730_V,
                    VECTOR_APPLIES, c.label))
        if c.kind == "source" and ctype == "prometheus_scrape":
            if _is_empty_list_prop(c.get("endpoints")) \
                    and not _split_list_prop(c.get("targets")):
                f.append(Finding(
                    "V096", "high",
                    "prometheus_scrape endpoints が空"
                    "（スクレイプ対象ゼロ）",
                    "endpoints=[] で targets も空。対象が"
                    "ゼロのためメトリクスが一切入らないが、"
                    "キー省略と違い明示的な空リストは "
                    "validate を通る（0.64.0 実測）。"
                    "テンプレート生成の失敗が静かな"
                    "ゼロ件になる。",
                    "endpoints か targets に実対象を"
                    "設定する。生成元で空リストを"
                    "エラーにする。",
                    VECTOR_PROM_SCRAPE + "（endpoints）／"
                    + OWN_MEASUREMENT_0730_V,
                    VECTOR_APPLIES, c.label))
        if c.kind == "source" and ctype == "host_metrics":
            if _is_empty_list_prop(c.get("collectors")):
                f.append(Finding(
                    "V097", "medium",
                    "host_metrics collectors が空"
                    "（何も収集されない）",
                    "collectors=[]。収集器がゼロのため"
                    "何も出力されない（schema 既定は全"
                    "収集器）。validate は通る"
                    "（0.64.0 実測）。",
                    "collectors を外して既定に戻すか、"
                    "必要な収集器を列挙する。",
                    VECTOR_HOST_METRICS + "（collectors）／"
                    + OWN_MEASUREMENT_0730_V,
                    VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype == "opentelemetry":
            mb = _to_float(c.get("batch.max_bytes"))
            if mb is not None and 0 < mb < 1048576:
                sev = ("high" if mb <= 1024 else
                       "medium" if mb <= 65536 else "low")
                f.append(Finding(
                    "V098", sev,
                    "opentelemetry batch.max_bytes が小さい"
                    "（大きい単一イベントが拒否される）",
                    f"batch.max_bytes={mb:g}。上限を超える"
                    "単一イベントは単体配送されず拒否"
                    "される（schema 明記）。大きい"
                    "イベントだけ偏って欠ける。validate は"
                    "通る（0.64.0 実測）。",
                    "batch.max_bytes を最大イベントより"
                    "十分大きくする。",
                    VECTOR_OTEL_SINK
                    + "（batch.max_bytes）／"
                    + OWN_MEASUREMENT_0730_V,
                    VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype == "loki":
            has_sm = any(k == "structured_metadata" or
                         k.startswith("structured_metadata.")
                         for k in c.props)
            if has_sm and _truthy(c.get(
                    "remove_structured_metadata_fields")
                    or ""):
                f.append(Finding(
                    "V099", "low",
                    "loki remove_structured_metadata_fields で"
                    "本文からフィールドが消える",
                    "remove_structured_metadata_fields が"
                    "有効（既定 false）。structured "
                    "metadata に使ったフィールドが本文から"
                    "削除される（schema）。本文でも検索"
                    "したい項目が静かに消える。validate は"
                    "通る（0.64.0 実測）。",
                    "本文にも残すなら "
                    "remove_structured_metadata_fields を"
                    "外す。",
                    VECTOR_LOKI
                    + "（remove_structured_metadata_"
                    "fields）／" + OWN_MEASUREMENT_0730_V,
                    VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype in (
                "splunk_hec_logs", "humio_logs"):
            raw = c.get("timestamp_key")
            if raw is not None and str(raw).strip() \
                    .strip("\"'") == "":
                f.append(Finding(
                    "V100", "low",
                    f"{ctype} timestamp_key が空"
                    "（イベントに時刻が付かない）",
                    "timestamp_key=\"\"。送信イベントに "
                    "timestamp が設定されない（schema "
                    "明記、splunk はローカル受信で time "
                    "欠落を実測）。取込時刻で索引化され、"
                    "バックフィルや遅延ログが現在時刻に"
                    "寄って検索から消えたように見える。"
                    "validate は通る（0.64.0 実測）。",
                    "timestamp_key に実時刻フィールドを"
                    "指定する。受信側抽出に委ねる場合は"
                    "その旨を明記する。",
                    (VECTOR_SPLUNK_HEC
                     if ctype == "splunk_hec_logs"
                     else VECTOR_HUMIO)
                    + "（timestamp_key）／"
                    + OWN_MEASUREMENT_0730_V,
                    VECTOR_APPLIES, c.label))
    return f


# --- 2026-12-25 08:30 session rules (V101-V106) ---
# Measured on Vector 0.64.0 (validate --no-environment +
# generate-schema):
# - V101: file sink truncate.after_secs=1 validates; schema:
#   files are truncated after the set seconds regardless of
#   state (after_modified/after_close variants likewise).
# - V102: websocket_server message_buffering.max_events=1
#   validates; schema default 1000, ring buffer, oldest lost.
# - V103: sample max_state_bytes=10 validates; schema default
#   128MiB, LRU eviction of per-group sampling state.
# - V104: gcp_stackdriver_logs severity_key validates; schema:
#   the named field is removed from the log event.
# - V105: aws_s3 source sqs.max_number_of_messages=0
#   validates; schema default 10 (messages polled per batch).
# - V106: aws_s3 source sqs.delete_failed_message=true
#   validates; schema default true, non-retryable messages
#   are deleted from the queue.
# Rejected: databricks_zerobus batch.max_bytes>10MB is a
# validate error (exit 78), so no silent-loss rule is needed.
OWN_MEASUREMENT_0830_V = ("自社実測（2026-12-25、Vector 0.64.0 "
                          "実バイナリ再現）")
VECTOR_FILE_SINK = ("https://vector.dev/docs/reference/"
                    "configuration/sinks/file/")
VECTOR_WS_SERVER = ("https://vector.dev/docs/reference/"
                    "configuration/sinks/websocket_server/")
VECTOR_GCP_STACKDRIVER = ("https://vector.dev/docs/reference/"
                          "configuration/sinks/"
                          "gcp_stackdriver_logs/")
VECTOR_AWS_S3_SOURCE = ("https://vector.dev/docs/reference/"
                        "configuration/sources/aws_s3/")


def _v101_v106_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        if c.kind == "sink" and ctype == "file":
            for key in ("truncate.after_secs",
                        "truncate.after_modified_time_secs",
                        "truncate.after_close_time_secs"):
                secs = _to_float(c.get(key))
                if secs is not None and 0 < secs <= 86400:
                    sev = ("high" if secs <= 60 else
                           "medium" if secs <= 3600 else "low")
                    f.append(Finding(
                        "V101", sev,
                        "file sink " + key + " が短く"
                        "未読データごと切り捨てられる",
                        f"{key}={secs:g}秒。期限を過ぎた"
                        "ファイルは状態によらず truncate "
                        "される（schema 明記）。下流の"
                        "収集・ローテーションが間に合わない"
                        "分は、読まれる前に消える。"
                        "validate は通る（0.64.0 実測）。",
                        "truncate 期限を下流の収集間隔と"
                        "障害復旧時間より十分長くするか、"
                        "truncate 自体を外して"
                        "ローテーション側に任せる。",
                        VECTOR_FILE_SINK + "（truncate）／"
                        + OWN_MEASUREMENT_0830_V,
                        VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype == "websocket_server":
            me = _to_float(c.get("message_buffering.max_events"))
            if me is not None and 0 < me < 1000:
                sev = ("high" if me <= 10 else
                       "medium" if me <= 100 else "low")
                f.append(Finding(
                    "V102", sev,
                    "websocket_server message_buffering."
                    "max_events が小さい（再接続時の"
                    "リプレイがほぼ残らない）",
                    f"max_events={me:g}（既定 1000）。"
                    "バッファはリングバッファで、上限に"
                    "達すると最古のメッセージから失われる"
                    "（schema 明記）。遅れて接続した"
                    "クライアントへのリプレイが"
                    f"直近 {me:g} 件しか残らない。"
                    "validate は通る（0.64.0 実測）。",
                    "max_events を既定級（1000以上）に"
                    "戻すか、リプレイ不要なら"
                    "message_buffering 自体を外す。",
                    VECTOR_WS_SERVER
                    + "（message_buffering.max_events）／"
                    + OWN_MEASUREMENT_0830_V,
                    VECTOR_APPLIES, c.label))
        if c.kind == "transform" and ctype == "sample":
            msb = _to_float(c.get("max_state_bytes"))
            if (msb is not None and 0 < msb < 1048576
                    and c.get("group_by")):
                sev = "medium" if msb <= 65536 else "low"
                f.append(Finding(
                    "V103", sev,
                    "sample max_state_bytes が小さく"
                    "グループ状態が追い出される",
                    f"max_state_bytes={msb:g}（既定 "
                    "134217728）。上限に達すると LRU で"
                    "グループのサンプリング状態が"
                    "破棄され、再登場したグループは"
                    "カウンタが初期化されて保持率が"
                    "崩れる（schema 明記）。group_by の"
                    "カーディナリティが高いほど偏る。"
                    "validate は通る（0.64.0 実測）。",
                    "max_state_bytes を既定級に戻すか、"
                    "group_by のカーディナリティを下げる。",
                    VECTOR_SAMPLE + "（max_state_bytes）／"
                    + OWN_MEASUREMENT_0830_V,
                    VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype == "gcp_stackdriver_logs":
            key = (c.get("severity_key") or "").strip().strip("\"'")
            if key and not _is_placeholder(key):
                sev = ("medium" if key.lower() in
                       ("message", "msg", "log") else "low")
                f.append(Finding(
                    "V104", sev,
                    "gcp_stackdriver_logs severity_key の"
                    "フィールドが本文から削除される",
                    f"severity_key={key}。指定フィールドは"
                    " severity へ移されたうえでイベント"
                    "から削除される（schema 明記）。"
                    "本文でも検索したい項目が静かに"
                    "消える。validate は通る"
                    "（0.64.0 実測）。",
                    "本文にも残すなら上流 remap で"
                    "複製してから severity_key に渡す。",
                    VECTOR_GCP_STACKDRIVER
                    + "（severity_key）／"
                    + OWN_MEASUREMENT_0830_V,
                    VECTOR_APPLIES, c.label))
        if c.kind == "source" and ctype == "aws_s3":
            mnm = _to_float(c.get("sqs.max_number_of_messages"))
            if mnm is not None and mnm == 0:
                f.append(Finding(
                    "V105", "high",
                    "aws_s3 sqs.max_number_of_messages=0"
                    "（ポーリング対象ゼロ）",
                    "max_number_of_messages=0（既定 10）。"
                    "1回のポーリングで取得するメッセージ"
                    "数の上限がゼロのため、キューに"
                    "溜まるだけでオブジェクトが一切"
                    "処理されない。validate は通る"
                    "（0.64.0 実測）。",
                    "max_number_of_messages を既定級"
                    "（10）に戻す。",
                    VECTOR_AWS_S3_SOURCE
                    + "（sqs.max_number_of_messages）／"
                    + OWN_MEASUREMENT_0830_V,
                    VECTOR_APPLIES, c.label))
            if _truthy(c.get("sqs.delete_failed_message")
                       or ""):
                f.append(Finding(
                    "V106", "low",
                    "aws_s3 sqs.delete_failed_message で"
                    "失敗メッセージが削除される",
                    "delete_failed_message が有効"
                    "（既定も true）。sink に拒否され"
                    "再試行不能なメッセージはキューから"
                    "削除される（schema 明記）ため、"
                    "DLQ へ逃がさないと失敗分が"
                    "回収できない。明示設定はその判断の"
                    "確認として指摘する。validate は通る"
                    "（0.64.0 実測）。",
                    "失敗分を残すなら "
                    "delete_failed_message=false とし、"
                    "キューの DLQ（redrive）で回収する。",
                    VECTOR_AWS_S3_SOURCE
                    + "（sqs.delete_failed_message）／"
                    + OWN_MEASUREMENT_0830_V,
                    VECTOR_APPLIES, c.label))
    return f


# --- 2026-12-25 08:30 session rules (F153-F158) ---
# Measured on Fluent Bit 5.2.2:
# - F153: kubernetes_events kube_watch_timeout=0 passes
#   --dry-run; official docs: 0 disables the watch/idle
#   timeouts and a hung watch connection then never
#   delivers again (default 10m since 5.1).
# - F154: kube_retention_time=5m / kube_request_limit=10
#   pass --dry-run; help defaults 1h / 0 (no limit).
# - F155: docker_events against a fake unix socket:
#   reconnect.retry_limits=2, interval=1 logged
#   "Failed to retry. Giving up..." and never reconnected
#   after the socket came back, process still alive.
#   Help defaults: limits 5, interval 1.
# - F156: docker_events buffer_size=100 passes --dry-run;
#   help default 8k.
# - F157: datadog dd_message_key=nosuchkey passes --dry-run;
#   local HTTP capture: no message remap happened (log key
#   sent as-is), while dd_message_key=log produced
#   message=... . Help default log.
# - F158: azure log_type=my-app.logs passes --dry-run;
#   help: log_type_key value overwrites log_type, missing
#   key falls back to log_type (default fluentbit).
#   Microsoft Log-Type allows alphanumerics and _ only.
# Rejected: type_converter same-name conversion works as
# in-place conversion (measured: n "42" -> 42, failed id
# kept original with error log), so no rule.
OWN_MEASUREMENT_0830_F = ("自社実測（2026-12-25、Fluent Bit 5.2.2 "
                          "実バイナリ再現）")
FLUENT_K8S_EVENTS = ("https://docs.fluentbit.io/manual/"
                     "pipeline/inputs/kubernetes-events")
FLUENT_DOCKER_EVENTS = ("https://docs.fluentbit.io/manual/"
                        "pipeline/inputs/docker-events")
FLUENT_DATADOG = ("https://docs.fluentbit.io/manual/"
                  "pipeline/outputs/datadog")
FLUENT_AZURE = ("https://docs.fluentbit.io/manual/"
                "pipeline/outputs/azure")


def _f153_f158_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        name = (c.get("name") or "").strip().lower()
        if c.kind == "input" and name == "kubernetes_events":
            wt = c.get("kube_watch_timeout")
            wt_secs = _parse_duration_secs(wt)
            if wt is not None and wt_secs == 0:
                f.append(Finding(
                    "F153", "medium",
                    "kubernetes_events kube_watch_timeout=0"
                    "（ハングした watch が二度と復帰しない）",
                    "kube_watch_timeout=0（既定 10m）。"
                    "watch と読み取りアイドルの両"
                    "タイムアウトが無効化され、配送だけ"
                    "止まった接続を保持し続ける（公式"
                    "明記）。イベントが無警告で止まり"
                    "続ける。--dry-run は通る"
                    "（5.2.2 実測）。",
                    "kube_watch_timeout を既定級（10m）に"
                    "戻し、ハング時に再接続させる。",
                    FLUENT_K8S_EVENTS
                    + "（kube_watch_timeout）／"
                    + OWN_MEASUREMENT_0830_F,
                    FLUENT_APPLIES, c.label))
            ret = _parse_duration_secs(
                c.get("kube_retention_time"))
            if ret is not None and 0 < ret < 3600:
                sev = "high" if ret <= 600 else "medium"
                f.append(Finding(
                    "F154", sev,
                    "kubernetes_events kube_retention_time"
                    " が短く停止中のイベントを取りこぼす",
                    f"kube_retention_time="
                    f"{c.get('kube_retention_time')}"
                    "（既定 1h）。保持期間より古い"
                    "イベントは取得対象にならないため、"
                    "停止・再起動がこの期間を超えると"
                    "その間のイベントが静かに欠ける。"
                    "--dry-run は通る（5.2.2 実測）。",
                    "kube_retention_time を想定停止時間"
                    "より長く（既定 1h 以上）する。",
                    FLUENT_K8S_EVENTS
                    + "（kube_retention_time）／"
                    + OWN_MEASUREMENT_0830_F,
                    FLUENT_APPLIES, c.label))
            limit = _to_float(c.get("kube_request_limit"))
            if limit is not None and 0 < limit <= 100:
                f.append(Finding(
                    "F154", "low",
                    "kubernetes_events kube_request_limit"
                    " が小さく一覧が切り捨てられ得る",
                    f"kube_request_limit={limit:g}"
                    "（既定 0=無制限）。list クエリの"
                    "上限が小さいと、イベントが多い"
                    "期間の分が取得から漏れ得る。"
                    "--dry-run は通る（5.2.2 実測）。",
                    "kube_request_limit を外して無制限に"
                    "戻すか、十分大きくする。",
                    FLUENT_K8S_EVENTS
                    + "（kube_request_limit）／"
                    + OWN_MEASUREMENT_0830_F,
                    FLUENT_APPLIES, c.label))
        if c.kind == "input" and name == "docker_events":
            limits_raw = c.get("reconnect.retry_limits")
            interval_raw = c.get("reconnect.retry_interval")
            limits = _to_float(limits_raw)
            interval = _parse_duration_secs(interval_raw)
            eff_limits = limits if limits is not None else 5
            eff_interval = interval if interval is not None else 1
            window = eff_limits * eff_interval
            explicit = limits_raw is not None or \
                interval_raw is not None
            if window <= 5 or (explicit and window <= 30):
                sev = ("medium" if explicit and window <= 5
                       else "low")
                f.append(Finding(
                    "F155", sev,
                    "docker_events の再接続猶予が短く"
                    "諦めた後は無言で止まる",
                    f"再接続猶予は約{window:g}秒"
                    f"（retry_limits={eff_limits:g} × "
                    f"retry_interval={eff_interval:g}秒、"
                    "既定 5×1秒）。猶予を超えると"
                    "再接続を諦め、プロセスは生き続けた"
                    "まま以降のイベントが全損する"
                    "（5.2.2 実測: Giving up 後、"
                    "socket 復帰後も再接続なし）。"
                    "Docker デーモン再起動は容易に"
                    "この猶予を超える。",
                    "reconnect.retry_limits と "
                    "reconnect.retry_interval を"
                    "デーモン再起動時間より長く"
                    "（例: 60×5秒）設定する。",
                    FLUENT_DOCKER_EVENTS
                    + "（reconnect.retry_limits）／"
                    + OWN_MEASUREMENT_0830_F,
                    FLUENT_APPLIES, c.label))
            buf = _parse_size_value(c.get("buffer_size"))
            if buf is not None and buf < 8192:
                sev = "medium" if buf <= 1024 else "low"
                f.append(Finding(
                    "F156", sev,
                    "docker_events buffer_size が小さく"
                    "大きいイベントが切り捨てられ得る",
                    f"buffer_size={c.get('buffer_size')}"
                    f"（{buf}バイト、既定 8k）。"
                    "ラベル・属性の多いコンテナ"
                    "イベント JSON は容易に超え、"
                    "分割・パース失敗で欠け得る。"
                    "--dry-run は通る（5.2.2 実測）。",
                    "buffer_size を既定級（8k以上、"
                    "余裕を持って 64k）に"
                    "設定する。",
                    FLUENT_DOCKER_EVENTS
                    + "（buffer_size）／"
                    + OWN_MEASUREMENT_0830_F,
                    FLUENT_APPLIES, c.label))
        if c.kind == "output" and name == "datadog":
            key = (c.get("dd_message_key") or "").strip() \
                .strip("\"'")
            if key and key.lower() not in ("log", "message") \
                    and not _is_placeholder(key):
                f.append(Finding(
                    "F157", "low",
                    "datadog dd_message_key 指定キー不在時"
                    "は message へリマップされない",
                    f"dd_message_key={key}（既定 log）。"
                    "指定キーがレコードに無いと "
                    "message へのリマップが起きず、"
                    "本文が別フィールドに埋もれたまま"
                    "送られる（5.2.2 ローカル受信で"
                    "実測: 不在キーは log のまま、"
                    "log 指定では message 化）。",
                    "上流が全レコードに "
                    f"{key} を付ける保証を確認するか、"
                    "dd_message_key を実本文キーに"
                    "合わせる。",
                    FLUENT_DATADOG + "（dd_message_key）／"
                    + OWN_MEASUREMENT_0830_F,
                    FLUENT_APPLIES, c.label))
        if c.kind == "output" and name == "azure":
            log_type = (c.get("log_type") or "").strip() \
                .strip("\"'")
            if log_type and not _is_placeholder(log_type) \
                    and not re.fullmatch(
                        r"[A-Za-z0-9_]{1,100}", log_type):
                f.append(Finding(
                    "F158", "medium",
                    "azure log_type に使えない文字が"
                    "含まれリクエストが拒否され得る",
                    f"log_type={log_type}。Log Analytics "
                    "の Log-Type は英数字と _ のみ"
                    "（100文字以内）で、- や . を含むと"
                    "不正な Log-Type として拒否され"
                    "得る。--dry-run は通る"
                    "（5.2.2 実測）。",
                    "log_type を英数字と _ のみに"
                    "書き換える（例: my_app_logs）。",
                    FLUENT_AZURE + "（log_type）／"
                    + OWN_MEASUREMENT_0830_F,
                    FLUENT_APPLIES, c.label))
            elif c.get("log_type_key") and not log_type:
                f.append(Finding(
                    "F158", "low",
                    "azure log_type_key 不在時は既定"
                    "テーブル fluentbit へ誤配送される",
                    "log_type_key 設定済みだが log_type "
                    "未設定。キーがレコードに無い分は"
                    "既定 log_type=fluentbit"
                    "（fluentbit_CL）へ送られ、"
                    "探しても見つからない（ヘルプ明記）。"
                    "値に - や . が含まれると Log-Type "
                    "として拒否もされ得る。",
                    "log_type にフォールバック先を"
                    "明示し、log_type_key の値が"
                    "英数字と _ のみになるよう"
                    "上流で整える。",
                    FLUENT_AZURE + "（log_type_key）／"
                    + OWN_MEASUREMENT_0830_F,
                    FLUENT_APPLIES, c.label))
    return f



# --- 2026-12-25 09:30 session rules (V107-V112) ---
# Measured on Vector 0.64.0 (validate --no-environment +
# generate-schema):
# - V107: syslog source max_length=0/100 validates; schema:
#   messages larger than the limit are dropped, TCP/Unix
#   stream default 100 KiB, UDP only when set.
# - V108: aws_cloudwatch_logs retention.enabled=true with
#   days=1/7/30 validates (days=0/2/4/31 are validate
#   errors: only AWS discrete values pass). Schema: the
#   policy is set when creating a new Log Group.
# - V109: gcp_stackdriver_logs without severity_key
#   validates; schema: outgoing severity is 0 (DEFAULT).
# - V110: databricks_zerobus batch.max_bytes=9M/10M
#   validates, 11M is a validate error (<=10MB). Schema
#   default max_bytes=10,000,000 (pre-Arrow size);
#   Databricks docs recommend 8,000,000 because Arrow
#   encoding can expand past the 10MB SDK limit.
# - V111: create_missing_group=false validates; schema
#   defaults true for group and stream.
# - V112: stream_options flush/ack timeouts of 10ms
#   validate; schema defaults 30000/60000ms.
OWN_MEASUREMENT_0930_V = ("自社実測（2026-12-25、Vector 0.64.0 "
                          "実バイナリ再現）")
VECTOR_SYSLOG_SRC = ("https://vector.dev/docs/reference/"
                     "configuration/sources/syslog/")
VECTOR_CW_LOGS = ("https://vector.dev/docs/reference/"
                  "configuration/sinks/aws_cloudwatch_logs/")
VECTOR_DATABRICKS = ("https://vector.dev/docs/reference/"
                     "configuration/sinks/databricks_zerobus/")
DATABRICKS_VECTOR_DOC = (
    "https://docs.databricks.com/aws/en/ingestion/"
    "zerobus-integrations/vector")


def _v107_v112_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        if c.kind == "source" and ctype == "syslog":
            ml = _to_float(c.get("max_length"))
            mode = (c.get("mode") or "").strip().strip("\"'").lower()
            if ml is not None and ml < 16384:
                sev = ("high" if ml <= 2048 else
                       "medium" if ml <= 8192 else "low")
                f.append(Finding(
                    "V107", sev,
                    "syslog max_length が小さく長い"
                    "メッセージが破棄される",
                    f"max_length={ml:g}バイト。上限を"
                    "超えたメッセージは切り詰めではなく"
                    "破棄される（schema 明記）。"
                    "スタックトレース入り JSON syslog "
                    "等が静かに欠ける。validate は通る"
                    "（0.64.0 実測、0でも通る）。",
                    "max_length を想定最大メッセージ長"
                    "より十分大きくする（既定級 "
                    "102400 以上）。",
                    VECTOR_SYSLOG_SRC + "（max_length）／"
                    + OWN_MEASUREMENT_0930_V,
                    VECTOR_APPLIES, c.label))
            elif ml is None and mode in ("tcp", "unix_stream",
                                         "unix"):
                f.append(Finding(
                    "V107", "low",
                    "syslog max_length 未設定でも TCP は"
                    "既定100KiBで破棄される",
                    "max_length 未設定。TCP / Unix "
                    "stream では既定 100 KiB が上限で、"
                    "超えたメッセージは破棄される"
                    "（schema 明記）。UDP は設定時のみ"
                    "上限が効く。validate は通る"
                    "（0.64.0 実測）。",
                    "100KiB超のメッセージがあり得る"
                    "経路では max_length を明示的に"
                    "大きくする。",
                    VECTOR_SYSLOG_SRC + "（max_length）／"
                    + OWN_MEASUREMENT_0930_V,
                    VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype == "aws_cloudwatch_logs":
            if _truthy(c.get("retention.enabled") or ""):
                days = _to_float(c.get("retention.days"))
                if days is not None and days <= 30:
                    sev = ("high" if days <= 7 else
                           "medium" if days <= 14 else "low")
                    f.append(Finding(
                        "V108", sev,
                        "aws_cloudwatch_logs retention が"
                        "短く新規ロググループのログが"
                        "早期削除される",
                        f"retention.days={days:g}日。"
                        "保持ポリシーは新規ロググループ"
                        "作成時に適用される（schema "
                        "明記）ため、テンプレートで"
                        "グループが増える構成では短い"
                        "保持が次々適用され、調査時に"
                        "消えている。validate は通る"
                        "（0.64.0 実測。許容値外の days "
                        "は validate エラー）。",
                        "retention.days を調査・監査の"
                        "必要期間より長くするか、"
                        "retention 自体を外して AWS 側で"
                        "管理する。",
                        VECTOR_CW_LOGS + "（retention）／"
                        + OWN_MEASUREMENT_0930_V,
                        VECTOR_APPLIES, c.label))
            for key, name_key in (
                    ("create_missing_group", "group_name"),
                    ("create_missing_stream", "stream_name")):
                raw = (c.get(key) or "").strip().strip("\"'").lower()
                name = c.get(name_key) or ""
                if raw == "false" and "{{" in name:
                    f.append(Finding(
                        "V111", "medium",
                        f"aws_cloudwatch_logs {key}=false "
                        "＋テンプレート名で新規名が"
                        "作成されず配送できない",
                        f"{key}=false（既定 true）だが "
                        f"{name_key} はテンプレート"
                        f"（{name}）。展開で生まれる"
                        "新しいグループ／ストリームは"
                        "事前に存在せず、作成もされない"
                        "ため配送エラーになる。"
                        "validate は通る（0.64.0 実測）。",
                        f"{key} を true（既定）に戻すか、"
                        "展開され得る全名を事前に"
                        "作成しておく。",
                        VECTOR_CW_LOGS + f"（{key}）／"
                        + OWN_MEASUREMENT_0930_V,
                        VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype == "gcp_stackdriver_logs":
            if not (c.get("severity_key") or "").strip():
                f.append(Finding(
                    "V109", "low",
                    "gcp_stackdriver_logs severity_key "
                    "未設定で全件 DEFAULT になる",
                    "severity_key 未設定。送信レコード"
                    "の severity は 0（DEFAULT）に"
                    "なる（schema 明記）ため、"
                    "severity>=ERROR のフィルタ・"
                    "アラート・Error Reporting 連携が"
                    "空振りする。ログ自体は届くので"
                    "気付きにくい。validate は通る"
                    "（0.64.0 実測）。",
                    "severity を持つフィールドを "
                    "severity_key に指定する（本文から"
                    "削除される点は V104 参照、必要なら"
                    "上流で複製する）。",
                    VECTOR_GCP_STACKDRIVER
                    + "（severity_key）／"
                    + OWN_MEASUREMENT_0930_V,
                    VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype == "databricks_zerobus":
            raw = c.get("batch.max_bytes")
            size = _parse_size_value(raw)
            if raw is None or (size is not None
                               and size > 8000000
                               and not _is_placeholder(raw)):
                sev = ("medium" if size is not None
                       and size >= 10000000 else "low")
                shown = ("batch.max_bytes 未設定（既定 "
                         "10,000,000 バイト）" if raw is None
                         else f"batch.max_bytes={raw}")
                f.append(Finding(
                    "V110", sev,
                    "databricks_zerobus batch 上限が"
                    "Arrow 膨張で SDK 10MB 上限に"
                    "触れ得る",
                    shown + "。batch は Arrow "
                    "エンコード前のサイズで切られ、"
                    "数値列の多いスキーマは Arrow 化で"
                    "膨らんで SDK の 10MB 上限を超え、"
                    "バッチ全体がサイズエラーになり"
                    "得る。Databricks 公式は "
                    "8,000,000 への低減を推奨。"
                    "validate は 10M まで通る"
                    "（0.64.0 実測、11M はエラー）。",
                    "batch.max_bytes を 8,000,000 以下に"
                    "明示する。",
                    VECTOR_DATABRICKS + "（batch.max_bytes）／"
                    + DATABRICKS_VECTOR_DOC
                    + "（Troubleshooting）／"
                    + OWN_MEASUREMENT_0930_V,
                    VECTOR_APPLIES, c.label))
            for key, default in (
                    ("stream_options.flush_timeout_ms", 30000),
                    ("stream_options."
                     "server_lack_of_ack_timeout_ms", 60000)):
                val = _to_float(c.get(key))
                if val is not None and val < 5000:
                    sev = "medium" if val < 1000 else "low"
                    f.append(Finding(
                        "V112", sev,
                        "databricks_zerobus stream_options "
                        "タイムアウトが短すぎる",
                        f"{key}={val:g}ms（既定 "
                        f"{default}ms）。flush／サーバ "
                        "ack 待ちがこの時間で打ち切られ、"
                        "遅いバッチが配送完了前に"
                        "失敗扱いになり得る。validate は"
                        "通る（0.64.0 実測、10msでも通る）。",
                        f"{key} を既定級（{default}ms）"
                        "に戻す。",
                        VECTOR_DATABRICKS
                        + "（stream_options）／"
                        + OWN_MEASUREMENT_0930_V,
                        VECTOR_APPLIES, c.label))
    return f


# --- 2026-12-25 09:30 session rules (F159-F164) ---
# Measured on Fluent Bit 5.2.2:
# - F159: azure_logs_ingestion table_name=MyLogs passes
#   --dry-run; help: "including '_CL' suffix". Built-in
#   tables (Syslog etc.) correctly have no _CL.
# - F160: checklist record status flagged overwrote the
#   existing status=orig on match (live run); help:
#   record adds a key/value, lookup_key default log.
# - F161/F163: winlog/winevtlog are Windows-only plugins
#   absent from this Linux build (invalid input plugin),
#   so these rest on official docs: winevtlog without db
#   tails on startup (downtime loss), winlog without db
#   re-reads from channel head (duplicates),
#   ignore_missing_channels skips typo'd channels.
# - F162: azure log_type=MyLogs_CL passes --dry-run;
#   Data Collector API appends _CL automatically.
# - F164: splunk splunk_send_raw + time_key passes
#   --dry-run; help: time_key ignored when
#   splunk_send_raw is enabled.
OWN_MEASUREMENT_0930_F = ("自社実測（2026-12-25、Fluent Bit 5.2.2 "
                          "実バイナリ再現）")
FLUENT_AZURE_INGESTION = ("https://docs.fluentbit.io/manual/"
                          "pipeline/outputs/azure_logs_ingestion")
FLUENT_CHECKLIST = ("https://docs.fluentbit.io/manual/"
                    "pipeline/filters/checklist")
FLUENT_WINLOG = ("https://docs.fluentbit.io/manual/"
                 "pipeline/inputs/windows-event-log")
FLUENT_WINEVTLOG = ("https://docs.fluentbit.io/manual/"
                    "pipeline/inputs/windows-event-log-winevtlog")
FLUENT_SPLUNK_OUT2 = ("https://docs.fluentbit.io/manual/"
                      "pipeline/outputs/splunk")
_AZURE_BUILTIN_TABLES = frozenset({
    "syslog", "commonsecuritylog", "windowsevent",
    "securityevent", "heartbeat", "perf", "event",
    "azureactivity", "auditlogs", "signinlogs"})


def _f159_f164_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        name = (c.get("name") or "").strip().lower()
        if c.kind == "output" and name == "azure_logs_ingestion":
            table = (c.get("table_name") or "").strip() \
                .strip("\"'")
            if table and not _is_placeholder(table):
                if table.lower().startswith(("custom-",
                                             "microsoft-")):
                    f.append(Finding(
                        "F159", "high",
                        "azure_logs_ingestion table_name に"
                        "ストリーム接頭辞が付いている",
                        f"table_name={table}。Custom- / "
                        "Microsoft- は DCR ストリーム名の"
                        "接頭辞で、table_name に付けると"
                        "ストリーム宣言と不一致になり"
                        "Azure に拒否され得る。"
                        "--dry-run は通る（5.2.2 実測）。",
                        "table_name にはテーブル名のみ"
                        "（カスタムなら _CL 付き）を書く。",
                        FLUENT_AZURE_INGESTION
                        + "（table_name）／"
                        + OWN_MEASUREMENT_0930_F,
                        FLUENT_APPLIES, c.label))
                elif (not table.endswith("_CL")
                        and table.lower()
                        not in _AZURE_BUILTIN_TABLES):
                    f.append(Finding(
                        "F159", "medium",
                        "azure_logs_ingestion table_name に"
                        "_CL が無くカスタムテーブルと"
                        "不一致になり得る",
                        f"table_name={table}。カスタム"
                        "ログテーブルは _CL サフィックス"
                        "込みが正式名で（ヘルプ明記）、"
                        "欠けると DCR の "
                        "Custom-<table>_CL ストリームと"
                        "不一致になり拒否され得る。"
                        "組み込みテーブル（Syslog 等）は"
                        "_CL なしが正のため除外済み。"
                        "--dry-run は通る（5.2.2 実測）。",
                        "カスタムテーブルなら "
                        f"{table}_CL と書く。組み込み"
                        "テーブルなら抑制設定に理由を残す。",
                        FLUENT_AZURE_INGESTION
                        + "（table_name）／"
                        + OWN_MEASUREMENT_0930_F,
                        FLUENT_APPLIES, c.label))
        if c.kind == "filter" and name == "checklist":
            lookup = ((c.get("lookup_key") or "log").strip()
                      .strip("\"'").lstrip("$").lower())
            for rec in _prop_values(c, "record"):
                parts = rec.strip().strip("\"'").split()
                if not parts:
                    continue
                key = parts[0].lstrip("$")
                kl = key.lower()
                if kl == lookup:
                    sev = "high"
                elif kl in ("log", "message", "msg", "level",
                            "severity", "host", "status",
                            "service", "tag", "time",
                            "timestamp"):
                    sev = "medium"
                else:
                    continue
                f.append(Finding(
                    "F160", sev,
                    "checklist record が既存フィールドを"
                    "上書きする",
                    f"record {key} ...。checklist は"
                    "マッチしたレコードに record の"
                    "キー／値を書き込み、同名の既存"
                    "フィールドは置換される（5.2.2 "
                    "実測: status=orig が flagged に"
                    "上書き）。"
                    + ("lookup_key 自体の上書きは照合"
                       "対象の証拠を消す。" if sev == "high"
                       else "汎用キー名は上流の値を"
                       "静かに消し得る。"),
                    "record には専用キー名"
                    "（例: checklist_match）を使う。",
                    FLUENT_CHECKLIST + "（record）／"
                    + OWN_MEASUREMENT_0930_F,
                    FLUENT_APPLIES, c.label))
        if c.kind == "input" and name in ("winlog", "winevtlog"):
            if not (c.get("db") or "").strip():
                if name == "winevtlog":
                    f.append(Finding(
                        "F161", "high",
                        "winevtlog db 未設定で停止中の"
                        "イベントが欠落する",
                        "db 未設定。winevtlog は "
                        "ブックマークが無いと起動時に"
                        "末尾から読み始め、停止中の"
                        "イベントは永久に欠落する"
                        "（公式ドキュメント。Windows "
                        "専用プラグインのため Linux 版"
                        "バイナリでは実測不可）。",
                        "db に永続パスを設定する。",
                        FLUENT_WINEVTLOG + "（db）",
                        FLUENT_APPLIES, c.label))
                else:
                    f.append(Finding(
                        "F161", "medium",
                        "winlog db 未設定で起動のたびに"
                        "再読され重複する",
                        "db 未設定。winlog は起動のたびに"
                        "チャネル先頭から再読するため"
                        "大量の重複が送られる"
                        "（公式ドキュメント。Windows "
                        "専用プラグインのため Linux 版"
                        "バイナリでは実測不可）。",
                        "db に永続パスを設定する。",
                        FLUENT_WINLOG + "（db）",
                        FLUENT_APPLIES, c.label))
            if name == "winevtlog" and _truthy(
                    c.get("ignore_missing_channels") or ""):
                f.append(Finding(
                    "F163", "medium",
                    "winevtlog ignore_missing_channels で"
                    "タイプミスのチャネルが黙って"
                    "スキップされる",
                    "ignore_missing_channels が有効。"
                    "存在しないチャネル名（タイプミス"
                    "含む）はエラーにならず黙って"
                    "読み飛ばされる（公式"
                    "ドキュメント）。",
                    "チャネル名を確定させたら "
                    "ignore_missing_channels を外す。",
                    FLUENT_WINEVTLOG
                    + "（ignore_missing_channels）",
                    FLUENT_APPLIES, c.label))
        if c.kind == "output" and name == "azure":
            log_type = (c.get("log_type") or "").strip() \
                .strip("\"'")
            if log_type.endswith("_CL"):
                f.append(Finding(
                    "F162", "medium",
                    "azure log_type の _CL 終端で"
                    "_CL_CL テーブルへ誤配送される",
                    f"log_type={log_type}。Data "
                    "Collector API は _CL を自動付与"
                    "するため、実際のテーブルは "
                    f"{log_type}_CL になり、探しても"
                    "見つからない。--dry-run は通る"
                    "（5.2.2 実測）。",
                    "log_type から _CL を外す"
                    f"（{log_type[:-3]}）。",
                    FLUENT_AZURE + "（log_type）／"
                    + OWN_MEASUREMENT_0930_F,
                    FLUENT_APPLIES, c.label))
        if c.kind == "output" and name == "splunk":
            if _truthy(c.get("splunk_send_raw") or "") and (
                    (c.get("time_key") or "").strip()
                    or _truthy(
                        c.get("auto_extract_timestamp")
                        or "")):
                f.append(Finding(
                    "F164", "medium",
                    "splunk splunk_send_raw 有効時は "
                    "time_key 等が無視され時刻がずれる",
                    "splunk_send_raw 有効＋time_key／"
                    "auto_extract_timestamp 設定。"
                    "time_key は raw 有効時に無視"
                    "される（ヘルプ明記）ため、意図した"
                    "イベント時刻ではなく受信時刻等に"
                    "なり、時系列検索で静かにずれる。"
                    "--dry-run は通る（5.2.2 実測）。",
                    "時刻制御が要るなら splunk_send_raw "
                    "を外す。raw が必須なら time を"
                    "レコード側で組み立てる。",
                    FLUENT_SPLUNK_OUT2
                    + "（splunk_send_raw／time_key）／"
                    + OWN_MEASUREMENT_0930_F,
                    FLUENT_APPLIES, c.label))
    return f


# --- 2026-12-25 10:30 session rules (V113-V118) ---
# Measured on Vector 0.64.0 (validate --no-environment +
# generate-schema):
# - V113/V114: datadog_events validates without site /
#   endpoint; schema: DD_SITE env or default
#   datadoghq.com (US). datadog_traces shares the schema
#   (log input is a type mismatch, traces only).
# - V115: mezmo validates without default_env /
#   default_app (hostname is required); schema defaults
#   production / vector.
# - V116: sematext_logs validates without region;
#   schema default region us (logs and metrics).
# - V117: new_relic validates without region
#   (api: logs); schema region unset.
# - V118: databend validates with defaults; schema
#   missing_field_as default NULL.
# Rejected: aws_cloudwatch_metrics without
# default_namespace is a validate error (required);
# gcp_chronicle_unstructured minimal configs failed
# coercion in every variant tried, so no rule until a
# valid shape is measured.
OWN_MEASUREMENT_1030_V = ("自社実測（2026-12-25、Vector 0.64.0 "
                          "実バイナリ再現）")
VECTOR_DD_EVENTS = ("https://vector.dev/docs/reference/"
                    "configuration/sinks/datadog_events/")
VECTOR_DD_TRACES = ("https://vector.dev/docs/reference/"
                    "configuration/sinks/datadog_traces/")
VECTOR_MEZMO = ("https://vector.dev/docs/reference/"
                "configuration/sinks/mezmo/")
VECTOR_SEMATEXT = ("https://vector.dev/docs/reference/"
                   "configuration/sinks/sematext_logs/")
VECTOR_NEW_RELIC = ("https://vector.dev/docs/reference/"
                    "configuration/sinks/new_relic/")
VECTOR_DATABEND = ("https://vector.dev/docs/reference/"
                   "configuration/sinks/databend/")


def _v113_v118_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        if c.kind != "sink":
            continue
        if ctype in ("datadog_events", "datadog_traces"):
            if not (c.get("site") or "").strip() and \
                    not (c.get("endpoint") or "").strip():
                rule = "V113" if ctype == "datadog_events" else "V114"
                src = (VECTOR_DD_EVENTS if ctype == "datadog_events"
                       else VECTOR_DD_TRACES)
                f.append(Finding(
                    rule, "low",
                    ctype + " site 未設定で既定の US "
                    "(datadoghq.com) へ送られる",
                    "site も endpoint も未設定。schema 明記: "
                    "DD_SITE 環境変数が無ければ既定 "
                    "datadoghq.com（US）になる。EU / AP 等の"
                    "アカウントでは別リージョンへ送られ、"
                    "認証エラーか別組織への誤配送で静かに"
                    "見えなくなる。validate は通る"
                    "（0.64.0 実測）。",
                    "アカウントのリージョンに合わせて site "
                    "（例 datadoghq.eu）を明示する。"
                    "DD_SITE で運用している場合は抑制設定に"
                    "理由を残す。",
                    src + "（site）／" + OWN_MEASUREMENT_1030_V,
                    VECTOR_APPLIES, c.label))
        if ctype == "mezmo":
            missing = [k for k in ("default_env", "default_app")
                       if not (c.get(k) or "").strip()]
            if missing:
                f.append(Finding(
                    "V115", "low",
                    "mezmo default_env / default_app 未設定で"
                    " production / vector と誤表示される",
                    "、".join(missing) + " 未設定。schema 既定は "
                    "default_env=production、"
                    "default_app=vector で、env / app / file "
                    "フィールドの無いイベントは本番・vector "
                    "として記録される。開発・検証環境のログが"
                    "本番に混ざり、障害調査で誤認する。"
                    "validate は通る（0.64.0 実測、"
                    "hostname は必須）。",
                    "環境に合わせて default_env / default_app "
                    "を明示するか、上流で env / app を付ける。",
                    VECTOR_MEZMO + "（default_env／default_app）／"
                    + OWN_MEASUREMENT_1030_V,
                    VECTOR_APPLIES, c.label))
        if ctype in ("sematext_logs", "sematext_metrics"):
            region = (c.get("region") or "").strip().strip("\"'").lower()
            if region in ("", "us") and \
                    not (c.get("endpoint") or "").strip():
                f.append(Finding(
                    "V116", "low",
                    ctype + " region 未設定で既定 us へ送られる",
                    "region " + ("未設定" if not region else "=us")
                    + " で endpoint も未設定。schema 既定は "
                    "region=us。EU アカウントでは別リージョン"
                    "へ送られ、ログが見えなくなる。"
                    "validate は通る（0.64.0 実測）。",
                    "アカウントのリージョン（eu 等）を明示する。"
                    "us が正しい場合は抑制設定に理由を残す。",
                    VECTOR_SEMATEXT + "（region）／"
                    + OWN_MEASUREMENT_1030_V,
                    VECTOR_APPLIES, c.label))
        if ctype == "new_relic":
            if not (c.get("region") or "").strip():
                f.append(Finding(
                    "V117", "low",
                    "new_relic region 未設定で既定リージョンへ"
                    "送られる",
                    "region 未設定。EU アカウントでは既定の"
                    "送信先と合わず、認証エラーや別リージョン"
                    "への誤配送でデータが見えなくなる。"
                    "validate は通る（0.64.0 実測、api: logs）。",
                    "アカウントのリージョンに合わせて region "
                    "を明示する。",
                    VECTOR_NEW_RELIC + "（region）／"
                    + OWN_MEASUREMENT_1030_V,
                    VECTOR_APPLIES, c.label))
        if ctype == "databend":
            mfa = (c.get("missing_field_as") or "").strip() \
                .strip("\"'").upper()
            if mfa in ("", "NULL"):
                f.append(Finding(
                    "V118", "low",
                    "databend missing_field_as が NULL 既定で"
                    "欠落フィールドが静かに NULL 化される",
                    "missing_field_as "
                    + ("未設定（既定 NULL）" if not mfa else "=NULL")
                    + "。NDJson 取り込みでテーブル列に対応する"
                    "フィールドが欠けたイベントはエラーにならず"
                    "NULL で入り、フィールド名のタイプミスや"
                    "スキーマドリフトが静かにデータ欠落になる"
                    "（schema 明記）。validate は通る"
                    "（0.64.0 実測）。",
                    "欠落を検知したい列は上流で必須化し、"
                    "NULL 率を監視する。厳格にしたい場合は"
                    "Databend 側の file format options を確認する。",
                    VECTOR_DATABEND + "（missing_field_as）／"
                    + OWN_MEASUREMENT_1030_V,
                    VECTOR_APPLIES, c.label))
    return f


# --- 2026-12-25 10:30 session rules (F165-F170) ---
# Measured on Fluent Bit 5.2.2 (--dry-run + plugin help):
# - F165: oracle_log_analytics oci_config_in_record=true
#   passes --dry-run; help: oci_la_* configs are read
#   from the record. Official docs: chunks without the
#   mandatory oci_la_log_source_name /
#   oci_la_log_group_id in the record are dropped.
# - F166: nrlogs passes --dry-run without base_uri;
#   help default https://log-api.newrelic.com/log/v1 (US).
# - F167: td passes --dry-run without Region; help:
#   Region us or jp. Official docs default us.
# - F168: chronicle api=chronicle passes --dry-run
#   without region; help: region default us.
# - F169: collectd input passes --dry-run without
#   typesdb; help default /usr/share/collectd/types.db.
# - F170: kafka-rest topic help default fluent-bit.
#   NOTE: kafka-rest --dry-run segfaults in
#   cb_kafka_exit on 5.2.2 (measured, upstream bug);
#   the rule rests on the help default + official docs.
OWN_MEASUREMENT_1030_F = ("自社実測（2026-12-25、Fluent Bit 5.2.2 "
                          "実バイナリ再現）")
FLUENT_ORACLE = ("https://docs.fluentbit.io/manual/"
                 "pipeline/outputs/oci-logging-analytics")
FLUENT_NRLOGS = ("https://docs.fluentbit.io/manual/"
                 "pipeline/outputs/new-relic")
FLUENT_TD = ("https://docs.fluentbit.io/manual/"
             "pipeline/outputs/treasure-data")
FLUENT_COLLECTD = ("https://docs.fluentbit.io/manual/"
                   "pipeline/inputs/collectd")
FLUENT_KAFKA_REST = ("https://docs.fluentbit.io/manual/"
                     "pipeline/outputs/kafka-rest-proxy")


def _f165_f170_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    # F165 needs whole-config view: does any filter inject
    # both oci_la_* keys?
    injected = set()
    for c in comps:
        if c.kind == "filter":
            blob = " ".join(str(v) for v in c.props.values())
            for key in ("oci_la_log_source_name",
                        "oci_la_log_group_id"):
                if key in blob:
                    injected.add(key)
    for c in comps:
        name = (c.get("name") or "").strip().lower()
        if c.kind == "output" and name == "oracle_log_analytics":
            if _truthy(c.get("oci_config_in_record") or ""):
                missing = [k for k in ("oci_la_log_source_name",
                                       "oci_la_log_group_id")
                           if k not in injected]
                if missing:
                    f.append(Finding(
                        "F165", "high",
                        "oracle_log_analytics "
                        "oci_config_in_record 有効だがレコードへ"
                        "の oci_la_* 注入が見えない",
                        "oci_config_in_record=true では必須の "
                        "oci_la_log_source_name / "
                        "oci_la_log_group_id を出力設定ではなく"
                        "各レコードから読む（help 明記）。"
                        "フィルタで " + "、".join(missing)
                        + " を注入する設定が見えないため、"
                        "公式ドキュメント通り該当チャンクは"
                        "破棄される。--dry-run は通る"
                        "（5.2.2 実測）。",
                        "modify / lua フィルタで両キーを全レコード"
                        "へ注入するか、oci_config_in_record を"
                        "切って出力設定に書く。",
                        FLUENT_ORACLE + "（oci_config_in_record）／"
                        + OWN_MEASUREMENT_1030_F,
                        FLUENT_APPLIES, c.label))
        if c.kind == "output" and name == "nrlogs":
            if not (c.get("base_uri") or "").strip():
                f.append(Finding(
                    "F166", "low",
                    "nrlogs base_uri 未設定で既定の US "
                    "エンドポイントへ送られる",
                    "base_uri 未設定。help 既定は "
                    "https://log-api.newrelic.com/log/v1（US）。"
                    "EU アカウントでは別リージョンへ送られ、"
                    "データが見えなくなる。--dry-run は通る"
                    "（5.2.2 実測）。",
                    "EU の場合は base_uri に "
                    "https://log-api.eu.newrelic.com/log/v1 "
                    "を明示する。",
                    FLUENT_NRLOGS + "（base_uri）／"
                    + OWN_MEASUREMENT_1030_F,
                    FLUENT_APPLIES, c.label))
        if c.kind == "output" and name == "td":
            if not (c.get("region") or "").strip():
                f.append(Finding(
                    "F167", "medium",
                    "td Region 未設定で既定 us へ送られる"
                    "（jp アカウントは誤配送）",
                    "Region 未設定。help は us / jp の選択で、"
                    "公式ドキュメントの既定は us。Treasure "
                    "Data の jp アカウントでは別リージョンへ"
                    "送られ、テーブルに何も入らない。"
                    "--dry-run は通る（5.2.2 実測）。",
                    "アカウントに合わせて Region jp / us を"
                    "明示する。",
                    FLUENT_TD + "（Region）／"
                    + OWN_MEASUREMENT_1030_F,
                    FLUENT_APPLIES, c.label))
        if c.kind == "output" and name == "chronicle":
            if not (c.get("region") or "").strip():
                f.append(Finding(
                    "F168", "low",
                    "chronicle region 未設定で既定 us へ送られる",
                    "region 未設定。help 明記: 既定 us"
                    "（legacy は US / EU / UK / ASIA、"
                    "Chronicle API は us / europe 等）。"
                    "EU 等のテナントでは別リージョンへ送られ"
                    "るか失敗し、ログが見えなくなる。"
                    "--dry-run は通る（5.2.2 実測）。",
                    "テナントのリージョンを明示する。",
                    FLUENT_CHRONICLE + "（region）／"
                    + OWN_MEASUREMENT_1030_F,
                    FLUENT_APPLIES, c.label))
        if c.kind == "input" and name == "collectd":
            if not (c.get("typesdb") or "").strip():
                f.append(Finding(
                    "F169", "low",
                    "collectd typesdb 未設定で既定 types.db を"
                    "使う（カスタム型は解釈不能で落ちる）",
                    "typesdb 未設定。help 既定は "
                    "/usr/share/collectd/types.db。送信側 "
                    "collectd がカスタム types.db を使う場合、"
                    "未知の型のデータセットは解釈できず静かに"
                    "欠ける。--dry-run は通る（5.2.2 実測）。",
                    "送信側と同一の types.db を typesdb に"
                    "明示する。標準型のみなら抑制設定に理由を"
                    "残す。",
                    FLUENT_COLLECTD + "（typesdb）／"
                    + OWN_MEASUREMENT_1030_F,
                    FLUENT_APPLIES, c.label))
        if c.kind == "output" and name in ("kafka-rest",
                                           "kafka_rest"):
            if not (c.get("topic") or "").strip():
                f.append(Finding(
                    "F170", "medium",
                    "kafka-rest topic 未設定で既定 fluent-bit "
                    "トピックへ送られる",
                    "topic 未設定。help 既定は fluent-bit。"
                    "意図したトピックではなく fluent-bit "
                    "トピックへ入り続け、消費側からはログが"
                    "来ないように見える。",
                    "topic を明示する。",
                    FLUENT_KAFKA_REST + "（topic）／"
                    + OWN_MEASUREMENT_1030_F,
                    FLUENT_APPLIES, c.label))
    return f


# --- 2026-12-25 11:30 session rules (V119-V124) ---
# Measured on Vector 0.64.0 (validate --no-environment +
# generate-schema defaults):
# - V119: honeycomb validates without endpoint; schema
#   default https://api.honeycomb.io/ (US; EU is
#   api.eu1.honeycomb.io, keys are instance-specific).
# - V120: papertrail validates without process; schema
#   default process=vector.
# - V121: axiom validates without region/url; regional
#   datasets need region (https://{region}/v1/ingest/...).
# - V122: keep validates with only api_key; schema
#   endpoint default http://localhost:8080/...provider_id=test.
# - V123: datadog_logs tls.verify_certificate=false
#   validates; verification off accepts wrong-host certs.
# - V124: webhdfs validates without endpoint; schema
#   default http://127.0.0.1:9870/.
OWN_MEASUREMENT_1130_V = ("自社実測（2026-12-25、Vector 0.64.0 "
                          "実バイナリ再現）")
VECTOR_HONEYCOMB = ("https://vector.dev/docs/reference/"
                    "configuration/sinks/honeycomb/")
VECTOR_PAPERTRAIL = ("https://vector.dev/docs/reference/"
                     "configuration/sinks/papertrail/")
VECTOR_AXIOM = ("https://vector.dev/docs/reference/"
                "configuration/sinks/axiom/")
VECTOR_KEEP = ("https://vector.dev/docs/reference/"
               "configuration/sinks/keep/")
VECTOR_TLS = ("https://vector.dev/docs/reference/"
              "configuration/tls/")
VECTOR_WEBHDFS = ("https://vector.dev/docs/reference/"
                  "configuration/sinks/webhdfs/")


def _v119_v124_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        for key in ("tls.verify_certificate",
                    "tls.verify_hostname"):
            val = (c.get(key) or "").strip().strip("\"'").lower()
            if val in ("false", "off", "no", "0"):
                f.append(Finding(
                    "V123", "medium",
                    key + "=false で TLS 証明書検証が無効",
                    key + " が明示的に無効化されている。"
                    "不正・別ホストの証明書でも接続が成立し、"
                    "誤った送信先へログと認証情報が流れる"
                    "経路になる。validate は通る"
                    "（0.64.0 実測、datadog_logs）。",
                    "検証を有効に戻し、自己署名 CA は "
                    "tls.ca_file で明示する。",
                    VECTOR_TLS + "（" + key + "）／"
                    + OWN_MEASUREMENT_1130_V,
                    VECTOR_APPLIES, c.label))
                break
        if c.kind != "sink":
            continue
        if ctype == "honeycomb" and \
                not (c.get("endpoint") or "").strip():
            f.append(Finding(
                "V119", "low",
                "honeycomb endpoint 未設定で既定の US "
                "(api.honeycomb.io) へ送られる",
                "endpoint 未設定。schema 既定は "
                "https://api.honeycomb.io/（US）。"
                "EU インスタンス（api.eu1.honeycomb.io）"
                "のアカウントではキーが合わず認証エラーか"
                "別環境への誤配送でデータが見えなくなる。"
                "validate は通る（0.64.0 実測）。",
                "EU の場合は endpoint に "
                "https://api.eu1.honeycomb.io を明示する。",
                VECTOR_HONEYCOMB + "（endpoint）／"
                + OWN_MEASUREMENT_1130_V,
                VECTOR_APPLIES, c.label))
        if ctype == "papertrail" and \
                not (c.get("process") or "").strip():
            f.append(Finding(
                "V120", "low",
                "papertrail process 未設定で既定 vector と"
                "誤表示される",
                "process 未設定。schema 既定は vector で、"
                "全サービス・全ホストのログが Papertrail 上"
                "process=vector として記録され、障害調査で"
                "出所を誤認する。validate は通る"
                "（0.64.0 実測）。",
                "サービス名を process に明示する"
                "（テンプレート可）。",
                VECTOR_PAPERTRAIL + "（process）／"
                + OWN_MEASUREMENT_1130_V,
                VECTOR_APPLIES, c.label))
        if ctype == "axiom" and \
                not (c.get("region") or "").strip() and \
                not (c.get("url") or "").strip():
            f.append(Finding(
                "V121", "low",
                "axiom region / url 未設定で既定エンドポイント"
                "へ送られる",
                "region も url も未設定。リージョナル"
                "データセット（例 eu-central-1）では "
                "region 指定が無いと既定エンドポイントへ"
                "送られ、拒否か別リージョン誤配送で"
                "データが見えなくなる。validate は通る"
                "（0.64.0 実測）。",
                "データセットのリージョンに合わせて "
                "region（ドメインのみ）を明示する。",
                VECTOR_AXIOM + "（region／url）／"
                + OWN_MEASUREMENT_1130_V,
                VECTOR_APPLIES, c.label))
        if ctype == "keep":
            ep = (c.get("endpoint") or "").strip()
            if not ep or "localhost" in ep or \
                    "127.0.0.1" in ep:
                f.append(Finding(
                    "V122", "medium",
                    "keep endpoint 未設定で既定の localhost:8080"
                    "（provider_id=test）へ送られる",
                    "endpoint " + ("未設定" if not ep else
                    "が localhost") + "。schema 既定は "
                    "http://localhost:8080/alerts/event/"
                    "vectordev?provider_id=test で、本番の "
                    "Keep へは届かず test プロバイダ扱いに"
                    "なる。validate は通る（0.64.0 実測、"
                    "api_key のみ）。",
                    "本番 Keep の endpoint を明示する。",
                    VECTOR_KEEP + "（endpoint）／"
                    + OWN_MEASUREMENT_1130_V,
                    VECTOR_APPLIES, c.label))
        if ctype == "webhdfs":
            ep = (c.get("endpoint") or "").strip()
            if not ep or "127.0.0.1" in ep or \
                    "localhost" in ep:
                f.append(Finding(
                    "V124", "medium",
                    "webhdfs endpoint 未設定で既定の "
                    "127.0.0.1:9870 へ送られる",
                    "endpoint " + ("未設定" if not ep else
                    "が localhost") + "。schema 既定は "
                    "http://127.0.0.1:9870/ で、HDFS が同一"
                    "ホストに無い構成では接続失敗か別クラスタ"
                    "への誤配送になる。validate は通る"
                    "（0.64.0 実測）。",
                    "NameNode の WebHDFS endpoint を明示する。",
                    VECTOR_WEBHDFS + "（endpoint）／"
                    + OWN_MEASUREMENT_1130_V,
                    VECTOR_APPLIES, c.label))
    return f


# --- 2026-12-25 11:30 session rules (F171-F176) ---
# Measured on Fluent Bit 5.2.2 (--dry-run + plugin help);
# defaults/consequences from official docs:
# - F171: es/opensearch pass --dry-run without
#   suppress_type_name; help: removes mapping types
#   (for v7+). Default sends _type=_doc, rejected by
#   ES 8+ / OpenSearch 2+.
# - F172: azure_kusto passes --dry-run without
#   ingestion_mapping_reference (default *none*:
#   log/tag/timestamp 3-column schema assumed).
# - F173: azure (Data Collector API) passes --dry-run;
#   Microsoft: support ended 2026-09-14 (ingestion
#   continues for TLS 1.2+ clients, unsupported).
# - F174: opentelemetry passes --dry-run with host only;
#   defaults port 80, grpc off (4318 HTTP / 4317 gRPC).
# - F175: azure_blob auto_create_container default true
#   (official docs; --dry-run aborted on 5.2.2 with the
#   minimal auth shape, so docs+help based).
# - F176: gcs passes --dry-run without
#   google_service_credentials; falls back to metadata
#   server identity.
OWN_MEASUREMENT_1130_F = ("自社実測（2026-12-25、Fluent Bit 5.2.2 "
                          "実バイナリ再現）")
FLUENT_ES = ("https://docs.fluentbit.io/manual/"
             "pipeline/outputs/elasticsearch")
FLUENT_KUSTO = ("https://docs.fluentbit.io/manual/"
                "pipeline/outputs/azure_kusto")
FLUENT_AZURE = ("https://docs.fluentbit.io/manual/"
                "pipeline/outputs/azure")
MS_DC_MIGRATE = ("https://learn.microsoft.com/en-us/azure/"
                 "azure-monitor/logs/custom-logs-migrate")
FLUENT_OTEL = ("https://docs.fluentbit.io/manual/"
               "pipeline/outputs/opentelemetry")
FLUENT_AZURE_BLOB = ("https://docs.fluentbit.io/manual/"
                     "pipeline/outputs/azure_blob")
FLUENT_GCS = ("https://docs.fluentbit.io/manual/"
              "pipeline/outputs/gcs")


def _f171_f176_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        name = (c.get("name") or "").strip().lower()
        if c.kind != "output":
            continue
        if name in ("es", "opensearch") and \
                not _truthy(c.get("suppress_type_name") or ""):
            f.append(Finding(
                "F171", "medium",
                name + " suppress_type_name 未設定で "
                "_type=_doc を送る（ES 8+ / OpenSearch 2+ "
                "で拒否）",
                "suppress_type_name が有効でない。既定では "
                "bulk に _type=_doc が付き、Elasticsearch 8+ / "
                "OpenSearch 2+ は未知パラメータとして拒否し"
                "何もインデックスされない（help: v7 以降向け"
                "に mapping type を除去）。--dry-run は通る"
                "（5.2.2 実測）。",
                "suppress_type_name on を明示する"
                "（ES 6 以前宛の場合のみ抑制設定に理由を残す）。",
                FLUENT_ES + "（suppress_type_name）／"
                + OWN_MEASUREMENT_1130_F,
                FLUENT_APPLIES, c.label))
        if name == "azure_kusto" and not (
                c.get("ingestion_mapping_reference")
                or "").strip():
            f.append(Finding(
                "F172", "low",
                "azure_kusto ingestion_mapping_reference "
                "未設定で既定3列スキーマ前提になる",
                "ingestion_mapping_reference 未設定"
                "（既定 *none*）。取り込みは "
                "log:dynamic / tag:string / "
                "timestamp:datetime の3列テーブル前提で、"
                "カスタム列テーブルでは想定列に入らないか"
                "取り込み失敗になる。--dry-run は通る"
                "（5.2.2 実測）。",
                "カスタム列ならマッピング名を明示する。"
                "既定3列テーブルなら抑制設定に理由を残す。",
                FLUENT_KUSTO
                + "（ingestion_mapping_reference）／"
                + OWN_MEASUREMENT_1130_F,
                FLUENT_APPLIES, c.label))
        if name == "azure":
            f.append(Finding(
                "F173", "medium",
                "azure 出力はサポート終了した Data Collector "
                "API を使用（2026-09-14 終了）",
                "azure 出力は旧 Data Collector API 向け。"
                "Microsoft 公式: サポートは 2026-09-14 に"
                "終了（TLS 1.2+ クライアントの取り込み自体は"
                "継続するがサポート外、旧 TLS は 2026-03-01 "
                "停止）。予告なく止まる前提で移行が必要。"
                "--dry-run は通る（5.2.2 実測）。",
                "azure_logs_ingestion（Logs Ingestion API / "
                "DCR）へ移行する。",
                FLUENT_AZURE + "／" + MS_DC_MIGRATE + "／"
                + OWN_MEASUREMENT_1130_F,
                FLUENT_APPLIES, c.label))
        if name == "opentelemetry":
            port = (c.get("port") or "").strip()
            grpc = (c.get("grpc") or "").strip().lower()
            if not port:
                f.append(Finding(
                    "F174", "low",
                    "opentelemetry port 未設定で既定 80 番へ "
                    "OTLP/HTTP を送る",
                    "port 未設定。既定は 80 で、標準の "
                    "4318（OTLP/HTTP）ではない。コレクタが "
                    "4318 で待つ構成では届かず静かに消える。"
                    "--dry-run は通る（5.2.2 実測）。",
                    "port 4318 を明示する（gRPC なら "
                    "port 4317 + grpc on）。",
                    FLUENT_OTEL + "（port／grpc）／"
                    + OWN_MEASUREMENT_1130_F,
                    FLUENT_APPLIES, c.label))
            elif port == "4317" and grpc not in (
                    "on", "true", "yes", "1", "force"):
                f.append(Finding(
                    "F174", "medium",
                    "opentelemetry port 4317 だが grpc 未有効"
                    "（gRPC ポートへ HTTP を送る）",
                    "port=4317 は gRPC の標準ポートだが "
                    "grpc が有効でないため OTLP/HTTP を送る。"
                    "http2 on だけでも gRPC にはならない。"
                    "コレクタ側で拒否され静かに消える。",
                    "grpc on を併記するか、HTTP なら "
                    "port 4318 にする。",
                    FLUENT_OTEL + "（port／grpc）／"
                    + OWN_MEASUREMENT_1130_F,
                    FLUENT_APPLIES, c.label))
        if name == "azure_blob":
            acc = (c.get("auto_create_container")
                   or "").strip().lower()
            if acc not in ("false", "off", "no", "0"):
                f.append(Finding(
                    "F175", "low",
                    "azure_blob auto_create_container 既定 true"
                    "（コンテナ名タイプミスでも新規作成され"
                    "誤配送）",
                    "auto_create_container "
                    + ("未設定（既定 true）" if not acc
                       else "有効")
                    + "。container_name をタイプミスしても"
                    "エラーにならず新規コンテナが作られ、"
                    "意図したコンテナからはログが消えたように"
                    "見える（公式ドキュメント既定）。",
                    "auto_create_container false にして"
                    "タイプミスを起動時エラーにする。",
                    FLUENT_AZURE_BLOB
                    + "（auto_create_container）／"
                    + OWN_MEASUREMENT_1130_F,
                    FLUENT_APPLIES, c.label))
        if name == "gcs" and not (
                c.get("google_service_credentials")
                or "").strip():
            f.append(Finding(
                "F176", "low",
                "gcs google_service_credentials 未設定で"
                "メタデータサーバの ID にフォールバックする",
                "google_service_credentials 未設定。"
                "認証はメタデータサーバ"
                "（metadata.google.internal）のサービス"
                "アカウントにフォールバックし、想定外の ID で"
                "書くか書けずに静かに失敗する。--dry-run は"
                "通る（5.2.2 実測）。",
                "サービスアカウント JSON を明示するか、"
                "メタデータサーバ ID が意図通りなら抑制設定に"
                "理由を残す。",
                FLUENT_GCS
                + "（google_service_credentials）／"
                + OWN_MEASUREMENT_1130_F,
                FLUENT_APPLIES, c.label))
    return f



# --- 2026-12-25 12:30 session rules (V125-V130) ---
# Measured on Vector 0.64.0 (validate --no-environment +
# generate-schema defaults):
# - V125: humio_logs validates without endpoint; schema
#   default https://cloud.humio.com/ (US cloud; EU /
#   self-hosted LogScale needs its own endpoint).
# - V126: elasticsearch validates with endpoints only;
#   schema bulk.index default vector-%Y.%m.%d, mode bulk.
# - V127: elasticsearch suppress_type_name default false,
#   doc_type default _doc; schema notes the type field
#   was removed in Elasticsearch 8.x.
# - V128: greptimedb_logs validates without dbname;
#   schema default public (GreptimeCloud dbname comes
#   from the instance connection info).
# - V129: pulsar validates with topic app-logs; Pulsar
#   resolves short names to persistent://public/default/.
# - V130: loki validates with labels {"*": ...} expansion
#   and no expanded_key_case; schema default lowercase.
OWN_MEASUREMENT_1230_V = ("自社実測（2026-12-25、Vector 0.64.0 "
                          "実バイナリ再現）")
VECTOR_HUMIO_LOGS = ("https://vector.dev/docs/reference/"
                     "configuration/sinks/humio_logs/")
VECTOR_ES_1230 = ("https://vector.dev/docs/reference/"
                  "configuration/sinks/elasticsearch/")
VECTOR_GREPTIME = ("https://vector.dev/docs/reference/"
                   "configuration/sinks/greptimedb_logs/")
VECTOR_PULSAR_1230 = ("https://vector.dev/docs/reference/"
                      "configuration/sinks/pulsar/")
PULSAR_TOPIC = ("https://pulsar.apache.org/docs/"
                "concepts-messaging/#topics")
VECTOR_LOKI_1230 = ("https://vector.dev/docs/reference/"
                    "configuration/sinks/loki/")


def _v125_v130_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        if c.kind != "sink":
            continue
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        if ctype in ("humio_logs", "humio_metrics") and \
                not (c.get("endpoint") or "").strip():
            f.append(Finding(
                "V125", "low",
                ctype + " endpoint 未設定で既定の "
                "cloud.humio.com（US）へ送られる",
                "endpoint 未設定。schema 既定は "
                "https://cloud.humio.com/（US クラウド）。"
                "EU クラウドや自社 LogScale のトークンでは"
                "認証エラーか別環境への誤配送でデータが"
                "見えなくなる。validate は通る"
                "（0.64.0 実測、humio_logs）。",
                "利用リージョン／自社クラスタの endpoint "
                "を明示する。",
                VECTOR_HUMIO_LOGS + "（endpoint）／"
                + OWN_MEASUREMENT_1230_V,
                VECTOR_APPLIES, c.label))
        if ctype in ("elasticsearch", "opensearch"):
            mode = (c.get("mode") or "").strip().lower()
            has_ds = any(k.startswith("data_stream.")
                         for k in c.props)
            if mode in ("", "bulk") and not has_ds and \
                    not (c.get("bulk.index") or "").strip():
                f.append(Finding(
                    "V126", "low",
                    ctype + " bulk.index 未設定で既定 "
                    "vector-%Y.%m.%d インデックスへ入る",
                    "bulk.index 未設定（mode は bulk 既定）。"
                    "schema 既定は vector-%Y.%m.%d で、"
                    "意図したインデックス／ILM ポリシーでは"
                    "なく vector-* 日次インデックスに蓄積し、"
                    "検索・保持ポリシーの対象から外れる。"
                    "validate は通る（0.64.0 実測）。",
                    "bulk.index を明示するか、data_stream "
                    "モードへ切り替える。",
                    VECTOR_ES_1230 + "（bulk.index）／"
                    + OWN_MEASUREMENT_1230_V,
                    VECTOR_APPLIES, c.label))
            if not _truthy(c.get("suppress_type_name") or ""):
                f.append(Finding(
                    "V127", "medium",
                    ctype + " suppress_type_name 未設定で "
                    "doc_type=_doc を送る形（ES 8+ で削除済み）",
                    "suppress_type_name が有効でない"
                    "（既定 false、doc_type 既定 _doc）。"
                    "schema 明記: type フィールドは "
                    "Elasticsearch 7.x で非推奨、8.x で削除。"
                    "ES 8+ / OpenSearch 2+ 宛では拒否され"
                    "何もインデックスされない形になる。"
                    "validate は通る（0.64.0 実測）。",
                    "suppress_type_name: true を明示する"
                    "（ES 6 以前宛の場合のみ抑制設定に理由を"
                    "残す）。",
                    VECTOR_ES_1230
                    + "（suppress_type_name）／"
                    + OWN_MEASUREMENT_1230_V,
                    VECTOR_APPLIES, c.label))
        if ctype == "greptimedb_logs" and \
                not (c.get("dbname") or "").strip():
            f.append(Finding(
                "V128", "low",
                "greptimedb_logs dbname 未設定で既定 public "
                "データベースへ入る",
                "dbname 未設定。schema 既定は public。"
                "GreptimeCloud では dbname はインスタンスの"
                "接続情報で決まるため、未設定だと想定外の"
                "データベースへ書くか書けずに失敗する"
                "（schema 明記）。validate は通る"
                "（0.64.0 実測）。",
                "接続情報の dbname を明示する。public が"
                "意図通りなら抑制設定に理由を残す。",
                VECTOR_GREPTIME + "（dbname）／"
                + OWN_MEASUREMENT_1230_V,
                VECTOR_APPLIES, c.label))
        if ctype == "pulsar":
            topic = (c.get("topic") or "").strip().strip("\"'")
            if topic and "{{" not in topic and \
                    "://" not in topic and \
                    topic.count("/") < 2:
                f.append(Finding(
                    "V129", "low",
                    "pulsar topic 短縮名は "
                    "persistent://public/default/ 配下に解決"
                    "される",
                    "topic=" + topic + " は tenant/namespace "
                    "を含まない短縮名。Pulsar は "
                    "persistent://public/default/" + topic
                    + " に解決するため、本番 namespace の"
                    "consumer からはログが来ないように見える。"
                    "validate は通る（0.64.0 実測）。",
                    "persistent://tenant/namespace/topic "
                    "形式で明示する。public/default が意図"
                    "通りなら抑制設定に理由を残す。",
                    VECTOR_PULSAR_1230 + "（topic）／"
                    + PULSAR_TOPIC + "／"
                    + OWN_MEASUREMENT_1230_V,
                    VECTOR_APPLIES, c.label))
        if ctype == "loki":
            case = (c.get("expanded_key_case")
                    or "").strip().lower()
            expands = any(
                k.startswith(("labels.",
                              "structured_metadata."))
                and "*" in k.split(".", 1)[1]
                for k in c.props)
            if expands and case in ("", "lowercase"):
                f.append(Finding(
                    "V130", "low",
                    "loki 展開ラベルキーが既定 lowercase 化"
                    "される（expanded_key_case 未設定）",
                    "labels / structured_metadata の * 展開"
                    "があり、expanded_key_case "
                    + ("未設定（既定 lowercase）"
                       if not case else "lowercase")
                    + "。展開されたキー名は小文字化され、"
                    "大文字を含む元フィールド（例 HostName）"
                    "は hostname になり、クエリ側の想定と"
                    "ずれて検索で見つからなくなる。validate "
                    "は通る（0.64.0 実測）。",
                    "元の大文字小文字を保つなら "
                    "expanded_key_case: exact を明示する。",
                    VECTOR_LOKI_1230
                    + "（expanded_key_case）／"
                    + OWN_MEASUREMENT_1230_V,
                    VECTOR_APPLIES, c.label))
    return f


# --- 2026-12-25 12:30 session rules (F177-F182) ---
# Measured on Fluent Bit 5.2.2 (--dry-run + plugin help);
# defaults from official docs / help:
# - F177: kafka passes --dry-run without topics; official
#   docs: topics defaults to fluent-bit.
# - F178: loki passes --dry-run without labels; help:
#   default label is job=fluent-bit.
# - F179: es passes --dry-run without index; help default
#   index fluent-bit.
# - F180: tcp passes --dry-run without format; help
#   default format msgpack (binary).
# - F181: kinesis_streams passes --dry-run without
#   time_key; help: timestamp is not added by default.
# - F182: s3 passes --dry-run without region; help
#   default region us-east-1.
OWN_MEASUREMENT_1230_F = ("自社実測（2026-12-25、Fluent Bit 5.2.2 "
                          "実バイナリ再現）")
FLUENT_KAFKA_1230 = ("https://docs.fluentbit.io/manual/"
                     "pipeline/outputs/kafka")
FLUENT_LOKI_1230 = ("https://docs.fluentbit.io/manual/"
                    "pipeline/outputs/loki")
FLUENT_ES_1230 = ("https://docs.fluentbit.io/manual/"
                  "pipeline/outputs/elasticsearch")
FLUENT_TCP_1230 = ("https://docs.fluentbit.io/manual/"
                   "pipeline/outputs/tcp")
FLUENT_KINESIS = ("https://docs.fluentbit.io/manual/"
                  "pipeline/outputs/kinesis")
FLUENT_S3_1230 = ("https://docs.fluentbit.io/manual/"
                  "pipeline/outputs/s3")


def _f177_f182_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        if c.kind != "output":
            continue
        name = (c.get("name") or "").strip().lower()
        if name == "kafka" and \
                not (c.get("topics") or "").strip() and \
                not (c.get("topic_key") or "").strip():
            f.append(Finding(
                "F177", "medium",
                "kafka topics 未設定で既定 fluent-bit "
                "トピックへ送られる",
                "topics も topic_key も未設定。公式"
                "ドキュメント既定は fluent-bit トピックで、"
                "意図したトピックの consumer からはログが"
                "来ないように見える。--dry-run は通る"
                "（5.2.2 実測）。",
                "topics を明示する。",
                FLUENT_KAFKA_1230 + "（topics）／"
                + OWN_MEASUREMENT_1230_F,
                FLUENT_APPLIES, c.label))
        if name == "loki" and \
                not (c.get("labels") or "").strip() and \
                not (c.get("label_keys") or "").strip():
            f.append(Finding(
                "F178", "low",
                "loki labels 未設定で既定 job=fluent-bit "
                "のみになる",
                "labels も label_keys も未設定。help 明記: "
                "既定ラベルは job=fluent-bit のみで、全"
                "サービス・全ホストのログが同一ストリームに"
                "混ざり、サービス単位の検索・保持ができ"
                "なくなる。--dry-run は通る（5.2.2 実測）。",
                "labels に job 等の識別ラベルを明示する。",
                FLUENT_LOKI_1230 + "（labels）／"
                + OWN_MEASUREMENT_1230_F,
                FLUENT_APPLIES, c.label))
        if name in ("es", "opensearch") and \
                not (c.get("index") or "").strip() and \
                not (c.get("index_key") or "").strip() and \
                not _truthy(c.get("logstash_format") or ""):
            f.append(Finding(
                "F179", "low",
                name + " index 未設定で既定 fluent-bit "
                "インデックスへ入る",
                "index 未設定（logstash_format も無効）。"
                "help 既定は fluent-bit で、意図した"
                "インデックス／ILM の対象から外れて蓄積"
                "する。--dry-run は通る（5.2.2 実測）。",
                "index を明示するか logstash_format 等の"
                "日次命名を有効にする。",
                FLUENT_ES_1230 + "（index）／"
                + OWN_MEASUREMENT_1230_F,
                FLUENT_APPLIES, c.label))
        if name == "tcp" and \
                not (c.get("format") or "").strip():
            f.append(Finding(
                "F180", "low",
                "tcp format 未設定で既定 msgpack"
                "（バイナリ）で送られる",
                "format 未設定。help 既定は msgpack で、"
                "JSON lines / テキスト前提の受信側では"
                "パースできず静かに捨てられる。--dry-run "
                "は通る（5.2.2 実測）。",
                "受信側に合わせて format json_lines 等を"
                "明示する。msgpack 前提なら抑制設定に理由"
                "を残す。",
                FLUENT_TCP_1230 + "（format）／"
                + OWN_MEASUREMENT_1230_F,
                FLUENT_APPLIES, c.label))
        if name == "kinesis_streams" and \
                not (c.get("time_key") or "").strip():
            f.append(Finding(
                "F181", "low",
                "kinesis_streams time_key 未設定で"
                "レコードにタイムスタンプが付かない",
                "time_key 未設定。help 明記: 既定では "
                "Fluent Bit のタイムスタンプはレコードに"
                "追加されない。下流は到着時刻でしか並べ"
                "られず、遅延・リトライ時に時系列がずれる。"
                "--dry-run は通る（5.2.2 実測）。",
                "time_key を明示してイベント時刻を残す。",
                FLUENT_KINESIS + "（time_key）／"
                + OWN_MEASUREMENT_1230_F,
                FLUENT_APPLIES, c.label))
        if name == "s3" and \
                not (c.get("region") or "").strip():
            f.append(Finding(
                "F182", "low",
                "s3 region 未設定で既定 us-east-1 前提に"
                "なる",
                "region 未設定。help 既定は us-east-1 で、"
                "他リージョンのバケットでは署名・"
                "リダイレクトで失敗し続け、spool に滞留"
                "したまま静かに消える形になる。--dry-run "
                "は通る（5.2.2 実測）。",
                "バケットのリージョンを region に明示する。",
                FLUENT_S3_1230 + "（region）／"
                + OWN_MEASUREMENT_1230_F,
                FLUENT_APPLIES, c.label))
    return f


# --- 2026-12-25 13:30 session rules (V131-V136) ---
# Measured on Vector 0.64.0 (validate --no-environment +
# generate-schema defaults):
# - V131: greptimedb_logs validates without pipeline_name;
#   schema default greptime_identity (identity pipeline
#   auto-creates columns from the JSON structure).
# - V132: doris validates without max_retries; schema
#   default -1 = unlimited sink-level retries (label_prefix
#   default vector; final label is uniquified, so the
#   retry layer is the finding).
# - V133: prometheus_exporter validates with inputs only;
#   schema address default 0.0.0.0:9598 (all interfaces,
#   no auth on /metrics).
# - V134: gcp_stackdriver_metrics validates without
#   default_namespace; schema default is the literal
#   string "namespace".
# - V135: clickhouse validates with endpoint+table only;
#   without database the server default database (usually
#   "default") receives the writes.
# - V136: vector sink validates with address 127.0.0.1:6000;
#   schema: no scheme means https (since 0.61), so a plain
#   aggregator gets TLS connection failures forever.
# Rejected: http uri and file path are required (validate
# exit 78 without them), no default trap exists.
OWN_MEASUREMENT_1330_V = ("自社実測（2026-12-25、Vector 0.64.0 "
                          "実バイナリ再現）")
VECTOR_GREPTIME_1330 = ("https://vector.dev/docs/reference/"
                        "configuration/sinks/greptimedb_logs/")
VECTOR_DORIS_1330 = ("https://vector.dev/docs/reference/"
                     "configuration/sinks/doris/")
VECTOR_PROMEXP = ("https://vector.dev/docs/reference/"
                  "configuration/sinks/prometheus_exporter/")
VECTOR_GCP_METRICS = ("https://vector.dev/docs/reference/"
                      "configuration/sinks/"
                      "gcp_stackdriver_metrics/")
VECTOR_CLICKHOUSE_1330 = ("https://vector.dev/docs/reference/"
                          "configuration/sinks/clickhouse/")
VECTOR_VECTOR_SINK = ("https://vector.dev/docs/reference/"
                      "configuration/sinks/vector/")


def _v131_v136_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        if c.kind != "sink":
            continue
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        if ctype == "greptimedb_logs" and \
                not (c.get("pipeline_name") or "").strip():
            f.append(Finding(
                "V131", "low",
                "greptimedb_logs pipeline_name 未設定で既定 "
                "greptime_identity（自動列化）になる",
                "pipeline_name 未設定。schema 既定は "
                "greptime_identity で、JSON フィールドを"
                "そのまま列化・型推論して自動作成する。"
                "カスタムパイプライン（パース・型付け・"
                "全文索引）を用意したつもりでも使われず、"
                "意図と違うスキーマで静かに入り続ける。"
                "validate は通る（0.64.0 実測）。",
                "用意したパイプライン名を明示する。"
                "identity が意図通りなら抑制設定に理由を"
                "残す。",
                VECTOR_GREPTIME_1330 + "（pipeline_name）／"
                + OWN_MEASUREMENT_1330_V,
                VECTOR_APPLIES, c.label))
        if ctype == "doris":
            retries = (c.get("max_retries") or "").strip()
            if retries in ("", "-1"):
                f.append(Finding(
                    "V132", "low",
                    "doris max_retries 未設定で既定 -1"
                    "（無制限リトライ）になる",
                    "max_retries " + ("未設定" if not retries
                                      else "-1")
                    + "。schema 既定は -1 = sink レベルで"
                    "無制限リトライ。恒常エラー（毒バッチ）"
                    "では ack が返らずバッファ滞留・背圧が"
                    "続く。汎用 request.retry_attempts を"
                    "有限化してもこちらは別レイヤーで残る。"
                    "validate は通る（0.64.0 実測、"
                    "encoding 必須）。",
                    "max_retries に有限値を明示する。",
                    VECTOR_DORIS_1330 + "（max_retries）／"
                    + OWN_MEASUREMENT_1330_V,
                    VECTOR_APPLIES, c.label))
        if ctype == "prometheus_exporter" and \
                not (c.get("address") or "").strip():
            f.append(Finding(
                "V133", "low",
                "prometheus_exporter address 未設定で既定 "
                "0.0.0.0:9598（全インターフェース公開）",
                "address 未設定。schema 既定は "
                "0.0.0.0:9598 で、認証なしに /metrics を"
                "全インターフェースへ公開する。内部"
                "メトリクス用 9598 と競合すれば起動失敗、"
                "競合しなければ意図せぬ外部公開になる。"
                "validate は通る（0.64.0 実測）。",
                "address に bind 先（例 127.0.0.1:9598）を"
                "明示する。",
                VECTOR_PROMEXP + "（address）／"
                + OWN_MEASUREMENT_1330_V,
                VECTOR_APPLIES, c.label))
        if ctype == "gcp_stackdriver_metrics":
            ns = (c.get("default_namespace") or "") \
                .strip().strip("\"'")
            if ns in ("", "namespace"):
                f.append(Finding(
                    "V134", "low",
                    "gcp_stackdriver_metrics "
                    "default_namespace 未設定で既定 "
                    "リテラル \"namespace\" 配下に入る",
                    "default_namespace "
                    + ("未設定" if not ns else "namespace")
                    + "。schema 既定は文字通り \"namespace\""
                    "で、namespace を持たないメトリクスが"
                    "全てそこへ入り、複数サービス・複数 "
                    "Vector で同名メトリクスが衝突・混線"
                    "する。validate は通る（0.64.0 実測）。",
                    "default_namespace にサービス名等を"
                    "明示する。",
                    VECTOR_GCP_METRICS
                    + "（default_namespace）／"
                    + OWN_MEASUREMENT_1330_V,
                    VECTOR_APPLIES, c.label))
        if ctype == "clickhouse":
            table = (c.get("table") or "").strip().strip("\"'")
            if not (c.get("database") or "").strip() and \
                    table and "." not in table and \
                    "{{" not in table:
                f.append(Finding(
                    "V135", "low",
                    "clickhouse database 未設定でサーバ既定 "
                    "DB（通常 default）へ入る",
                    "database 未設定で table=" + table
                    + " に DB 修飾もない。書き込み先は"
                    "サーバ既定 DB（通常 default）の同名"
                    "テーブルになり、意図した DB からは"
                    "見えない／無ければエラーで滞留する。"
                    "validate は通る（0.64.0 実測）。",
                    "database を明示するか table を "
                    "db.table 形式にする。",
                    VECTOR_CLICKHOUSE_1330 + "（database）／"
                    + OWN_MEASUREMENT_1330_V,
                    VECTOR_APPLIES, c.label))
        if ctype == "vector":
            addrs = []
            for key in ("address", "routing.endpoints"):
                val = (c.get(key) or "").strip()
                if val:
                    addrs.append(val.strip("[]\"' "))
            bare = [a for a in addrs
                    if "://" not in a and "{{" not in a
                    and "${" not in a]
            if bare:
                f.append(Finding(
                    "V136", "medium",
                    "vector sink スキームなし address は "
                    "https 既定（平文 aggregator へ TLS "
                    "接続し続ける）",
                    "address=" + bare[0] + " にスキームが"
                    "ない。schema 明記: スキームなしは "
                    "https（0.61 以降）。平文前提の "
                    "aggregator へ TLS で接続し続けて失敗・"
                    "リトライ・背圧になり、ログが届かない。"
                    "validate は通る（0.64.0 実測）。",
                    "http:// または https:// を明示する"
                    "（address は非推奨、routing.endpoints "
                    "推奨）。",
                    VECTOR_VECTOR_SINK + "（address）／"
                    + OWN_MEASUREMENT_1330_V,
                    VECTOR_APPLIES, c.label))
    return f


# --- 2026-12-25 14:30 session rules (V137-V142) ---
# Measured on Vector 0.64.0 (validate --no-environment +
# generate-schema):
# - V137/V138: datadog_logs / datadog_metrics validate
#   without site / endpoint; shared schema: DD_SITE env or
#   default datadoghq.com (US), same as V113/V114.
# - V139: prometheus_remote_write validates with a
#   scheme-less endpoint; schema/docs: a missing scheme
#   defaults to https (0.58 breaking change), so a plain
#   Prometheus/Mimir gets TLS connection failures.
# - V140: greptimedb_metrics validates without dbname;
#   schema default public (same trap as V128 logs side).
# - V141: socket sink mode udp validates; UDP has no
#   delivery confirmation (same class as V063).
# - V142: aws_cloudwatch_metrics validates without
#   region; the AWS default credential/region chain
#   decides, so metrics can land in another region.
# Rejected: kafka key_field unset (null key is a common
# legitimate shape) and redis source data_type unset
# (list default is the usual intent) -- too noisy.
OWN_MEASUREMENT_1430_V = ("自社実測（2026-12-25、Vector 0.64.0 "
                          "実バイナリ再現）")
VECTOR_DD_LOGS_1430 = ("https://vector.dev/docs/reference/"
                       "configuration/sinks/datadog_logs/")
VECTOR_DD_METRICS_1430 = ("https://vector.dev/docs/reference/"
                          "configuration/sinks/"
                          "datadog_metrics/")
VECTOR_PROM_RW = ("https://vector.dev/docs/reference/"
                  "configuration/sinks/"
                  "prometheus_remote_write/")
VECTOR_GREPTIME_METRICS = ("https://vector.dev/docs/reference/"
                           "configuration/sinks/"
                           "greptimedb_metrics/")
VECTOR_SOCKET_SINK = ("https://vector.dev/docs/reference/"
                      "configuration/sinks/socket/")
VECTOR_CW_METRICS = ("https://vector.dev/docs/reference/"
                     "configuration/sinks/"
                     "aws_cloudwatch_metrics/")


def _v137_v142_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        if c.kind != "sink":
            continue
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        if ctype in ("datadog_logs", "datadog_metrics"):
            if not (c.get("site") or "").strip() and \
                    not (c.get("endpoint") or "").strip():
                rule = "V137" if ctype == "datadog_logs" else "V138"
                src = (VECTOR_DD_LOGS_1430
                       if ctype == "datadog_logs"
                       else VECTOR_DD_METRICS_1430)
                f.append(Finding(
                    rule, "low",
                    ctype + " site 未設定で既定の US "
                    "(datadoghq.com) へ送られる",
                    "site も endpoint も未設定。schema 明記: "
                    "DD_SITE 環境変数が無ければ既定 "
                    "datadoghq.com（US）になる。EU / AP 等の"
                    "アカウントでは別リージョンへ送られ、"
                    "認証エラーか別組織への誤配送で静かに"
                    "見えなくなる。validate は通る"
                    "（0.64.0 実測）。",
                    "アカウントのリージョンに合わせて site "
                    "（例 datadoghq.eu）を明示する。"
                    "DD_SITE で運用している場合は抑制設定に"
                    "理由を残す。",
                    src + "（site）／" + OWN_MEASUREMENT_1430_V,
                    VECTOR_APPLIES, c.label))
        if ctype == "prometheus_remote_write":
            endpoint = (c.get("endpoint") or "").strip() \
                .strip("\"'")
            if endpoint and "://" not in endpoint and \
                    "{{" not in endpoint and \
                    "${" not in endpoint:
                f.append(Finding(
                    "V139", "medium",
                    "prometheus_remote_write スキームなし "
                    "endpoint は https 既定（平文先へ TLS "
                    "接続し続ける）",
                    "endpoint=" + endpoint + " にスキームが"
                    "ない。schema 明記: スキームなしは https"
                    "（0.58 以降の破壊的変更）。平文前提の "
                    "Prometheus / Mimir へ TLS で接続し続け"
                    "て失敗・リトライ・背圧になり、"
                    "メトリクスが届かない。validate は通る"
                    "（0.64.0 実測）。",
                    "http:// または https:// を明示する。",
                    VECTOR_PROM_RW + "（endpoint）／"
                    + OWN_MEASUREMENT_1430_V,
                    VECTOR_APPLIES, c.label))
        if ctype == "greptimedb_metrics":
            dbname = (c.get("dbname") or "").strip() \
                .strip("\"'")
            if dbname in ("", "public"):
                f.append(Finding(
                    "V140", "low",
                    "greptimedb_metrics dbname 未設定で既定 "
                    "public DB へ入る",
                    "dbname " + ("未設定" if not dbname
                                 else "=public")
                    + "。schema 既定は public。専用 DB を"
                    "用意したつもりでも public へ入り、"
                    "意図した DB からは見えない／"
                    "GreptimeCloud では認証・権限で失敗する。"
                    "validate は通る（0.64.0 実測）。",
                    "dbname に書き込み先 DB を明示する。"
                    "public が意図通りなら抑制設定に理由を"
                    "残す。",
                    VECTOR_GREPTIME_METRICS + "（dbname）／"
                    + OWN_MEASUREMENT_1430_V,
                    VECTOR_APPLIES, c.label))
        if ctype == "socket":
            mode = (c.get("mode") or "").strip() \
                .strip("\"'").lower()
            if mode == "udp":
                f.append(Finding(
                    "V141", "low",
                    "socket sink mode: udp（配送確認なし）",
                    "mode=udp は fire-and-forget で、受信側"
                    "停止・輻輳・経路障害でも送信成功扱いに"
                    "なり、データグラムは保存されず消える。"
                    "validate は通る（0.64.0 実測）。",
                    "配送確認が要るなら mode: tcp にする。"
                    "リアルタイム用途で欠落許容なら抑制設定"
                    "に理由を残す。",
                    VECTOR_SOCKET_SINK + "（mode）／"
                    + OWN_MEASUREMENT_1430_V,
                    VECTOR_APPLIES, c.label))
        if ctype == "aws_cloudwatch_metrics":
            region = (c.get("region") or "").strip() or \
                (c.get("auth.region") or "").strip()
            if not region and \
                    not (c.get("endpoint") or "").strip():
                f.append(Finding(
                    "V142", "low",
                    "aws_cloudwatch_metrics region 未設定で"
                    "AWS 既定チェーン依存になる",
                    "region 未設定。送信先リージョンは環境"
                    "変数・設定ファイル・IMDS 等の AWS 既定"
                    "チェーンで決まり、意図しないリージョン"
                    "へ発行されるとダッシュボード側では"
                    "欠落に見える。validate は通る"
                    "（0.64.0 実測、default_namespace は必須）。",
                    "region を明示する。環境側で固定して"
                    "いる場合は抑制設定に理由を残す。",
                    VECTOR_CW_METRICS + "（region）／"
                    + OWN_MEASUREMENT_1430_V,
                    VECTOR_APPLIES, c.label))
    return f


# --- 2026-12-25 13:30 session rules (F183-F188) ---
# Measured on Fluent Bit 5.2.2 (--dry-run + plugin help +
# real startup / local capture):
# - F183: kafka topic_key without dynamic_topic: official
#   docs, a value not in topics falls back to the first
#   topic silently; --dry-run passes.
# - F184: s3 without store_dir defaults to
#   /tmp/fluent-bit/s3 and store_dir_limit_size default 0
#   = unlimited; --dry-run passes.
# - F185: slack without webhook passes --dry-run but real
#   startup fails to initialize the plugin.
# - F186: logdna without api_key passes --dry-run but real
#   startup fails (mandatory property).
# - F187: influxdb without database writes db=fluentbit
#   (local HTTP capture); org default fluent.
# - F188: blob input without database_file and without a
#   success action re-emits the same file on every restart
#   (measured twice).
# Rejected: s3 upload_timeout is already F140.
OWN_MEASUREMENT_1330_F = ("自社実測（2026-12-25、Fluent Bit 5.2.2 "
                          "実バイナリ再現）")
FLUENT_KAFKA_1330 = ("https://docs.fluentbit.io/manual/"
                     "pipeline/outputs/kafka")
FLUENT_S3_1330 = ("https://docs.fluentbit.io/manual/"
                  "pipeline/outputs/s3")
FLUENT_SLACK = ("https://docs.fluentbit.io/manual/"
                "pipeline/outputs/slack")
FLUENT_LOGDNA = ("https://docs.fluentbit.io/manual/"
                 "pipeline/outputs/logdna")
FLUENT_INFLUXDB = ("https://docs.fluentbit.io/manual/"
                   "pipeline/outputs/influxdb")
FLUENT_BLOB = ("https://docs.fluentbit.io/manual/"
               "pipeline/inputs/blob")


def _f183_f188_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        name = (c.get("name") or "").strip().lower()
        if c.kind == "output" and name == "kafka" and \
                (c.get("topic_key") or "").strip() and \
                not _truthy(c.get("dynamic_topic") or ""):
            f.append(Finding(
                "F183", "medium",
                "kafka topic_key の値が topics 一覧外だと"
                "先頭トピックへ無言フォールバックする",
                "topic_key 指定で dynamic_topic 無効"
                "（既定 false）。公式明記: レコード値が "
                "topics 一覧に無い／欠落すると先頭"
                "トピックへ送られ、意図しない consumer "
                "へ誤配送される。--dry-run は通る"
                "（5.2.2 実測）。",
                "dynamic_topic on にするか、想定値を全て "
                "topics に列挙しフォールバック先を意図"
                "通りか確認する。",
                FLUENT_KAFKA_1330 + "（topic_key）／"
                + OWN_MEASUREMENT_1330_F,
                FLUENT_APPLIES, c.label))
        if c.kind == "output" and name == "s3":
            store = (c.get("store_dir") or "").strip()
            limit = (c.get("store_dir_limit_size")
                     or "").strip()
            volatile = (not store or store.startswith(
                ("/tmp", "/run")))
            if volatile and limit in ("", "0"):
                f.append(Finding(
                    "F184", "medium",
                    "s3 store_dir 既定 /tmp/fluent-bit/s3 "
                    "＋上限無制限で未送信分が揮発領域に滞留",
                    "store_dir " + ("未設定（既定 "
                                     "/tmp/fluent-bit/s3）"
                                     if not store else store)
                    + " で store_dir_limit_size "
                    + ("未設定" if not limit else "0")
                    + "（既定 0 = 無制限）。未アップロード"
                    "分が揮発領域に無制限滞留し、Pod "
                    "再作成で消失＋ディスク圧迫になる。"
                    "公式は永続ストレージ推奨。--dry-run "
                    "は通る（5.2.2 実測）。",
                    "store_dir に永続パス、"
                    "store_dir_limit_size に上限を明示する。",
                    FLUENT_S3_1330 + "（store_dir）／"
                    + OWN_MEASUREMENT_1330_F,
                    FLUENT_APPLIES, c.label))
        if c.kind == "output" and name == "slack" and \
                not (c.get("webhook") or "").strip():
            f.append(Finding(
                "F185", "medium",
                "slack webhook 未設定（--dry-run は通るが"
                "起動時に初期化失敗）",
                "webhook 未設定。--dry-run は通るが実起動"
                "では webhook 未定義で slack プラグイン"
                "初期化に失敗し、全件届かない（5.2.2 "
                "実測）。",
                "webhook URL を明示する（秘密情報は環境"
                "変数経由で）。",
                FLUENT_SLACK + "（webhook）／"
                + OWN_MEASUREMENT_1330_F,
                FLUENT_APPLIES, c.label))
        if c.kind == "output" and name == "logdna" and \
                not (c.get("api_key") or "").strip():
            f.append(Finding(
                "F186", "medium",
                "logdna api_key 未設定（--dry-run は通るが"
                "起動時に初期化失敗）",
                "api_key 未設定。--dry-run は通るが実起動"
                "では必須プロパティ未設定で初期化に失敗"
                "し、全件届かない（5.2.2 実測）。",
                "api_key を明示する（秘密情報は環境変数"
                "経由で）。",
                FLUENT_LOGDNA + "（api_key）／"
                + OWN_MEASUREMENT_1330_F,
                FLUENT_APPLIES, c.label))
        if c.kind == "output" and name == "influxdb":
            has_db = (c.get("database") or "").strip()
            has_bucket = (c.get("bucket") or "").strip()
            has_org = (c.get("org") or "").strip()
            if not has_db and not has_bucket:
                f.append(Finding(
                    "F187", "low",
                    "influxdb database 未設定で既定 "
                    "fluentbit DB へ書かれる",
                    "database も bucket も未設定。help 既定"
                    "は database=fluentbit で、意図した DB "
                    "からは見えない（ローカル HTTP 捕捉で "
                    "POST /write?db=fluentbit を確認、"
                    "5.2.2 実測）。",
                    "database（v1）または bucket+org（v2）"
                    "を明示する。",
                    FLUENT_INFLUXDB + "（database）／"
                    + OWN_MEASUREMENT_1330_F,
                    FLUENT_APPLIES, c.label))
            elif has_bucket and not has_org:
                f.append(Finding(
                    "F187", "low",
                    "influxdb bucket 指定で org 未設定だと"
                    "既定 fluent org 前提になる",
                    "bucket 指定で org 未設定。help 既定は "
                    "org=fluent で、実 org と違えば書き込み"
                    "が失敗し続ける。--dry-run は通る"
                    "（5.2.2 実測）。",
                    "org を明示する。",
                    FLUENT_INFLUXDB + "（org）／"
                    + OWN_MEASUREMENT_1330_F,
                    FLUENT_APPLIES, c.label))
        if c.kind == "input" and name == "blob":
            action = (c.get("upload_success_action")
                      or "").strip().lower()
            if not (c.get("database_file") or "").strip() \
                    and action not in ("delete", "add_suffix"):
                f.append(Finding(
                    "F188", "medium",
                    "blob database_file 未設定＋成功時"
                    "アクション未設定で再起動のたびに"
                    "同一ファイルを再送する",
                    "database_file 未設定で "
                    "upload_success_action も delete / "
                    "add_suffix でない。処理済み追跡がなく"
                    "ファイルも残るため、再起動のたびに"
                    "同一ファイルが再 emit／再アップロード"
                    "される（2回起動で両回 emit を実測、"
                    "5.2.2）。",
                    "database_file を明示するか "
                    "upload_success_action delete / "
                    "add_suffix を設定する。冪等な宛先なら"
                    "抑制設定に理由を残す。",
                    FLUENT_BLOB + "（database_file）／"
                    + OWN_MEASUREMENT_1330_F,
                    FLUENT_APPLIES, c.label))
    return f

# --- 2026-12-25 14:30 session rules (F189-F194) ---
# Measured on Fluent Bit 5.2.2 (--dry-run + plugin help +
# real startup):
# - F189: logdna app help default is "Fluent Bit".
# - F190: gcs store_dir help default /tmp/fluent-bit/gcs,
#   store_dir_limit_size default 0 = unlimited (F184 twin).
# - F191: splunk without splunk_token passes --dry-run
#   but real startup fails to initialize (host alone also
#   fails; token alone starts, host defaults local).
# - F192: syslog syslog_message_key help: mandatory,
#   otherwise the message will be empty; --dry-run and
#   startup both pass without it.
# - F193: azure_blob tls help default off; official docs
#   require tls on for Azure services. --dry-run crashed
#   (SIGABRT) in measurement; real startup attempted a
#   plain connection to <account>.blob.core.windows.net.
# - F194: kinesis_firehose without delivery_stream or
#   without region passes --dry-run but real startup
#   fails to initialize (each measured separately).
# Rejected: bigquery dataset/table (init also fails on
# credentials, could not isolate), stackdriver resource
# global (low signal), kafka/redis Vector-side noise.
OWN_MEASUREMENT_1430_F = ("自社実測（2026-12-25、Fluent Bit 5.2.2 "
                          "実バイナリ再現）")
FLUENT_LOGDNA_1430 = ("https://docs.fluentbit.io/manual/"
                      "pipeline/outputs/logdna")
FLUENT_GCS_1430 = ("https://docs.fluentbit.io/manual/"
                   "pipeline/outputs/gcs")
FLUENT_SPLUNK_1430 = ("https://docs.fluentbit.io/manual/"
                      "pipeline/outputs/splunk")
FLUENT_SYSLOG_OUT = ("https://docs.fluentbit.io/manual/"
                     "pipeline/outputs/syslog")
FLUENT_AZURE_BLOB_1430 = ("https://docs.fluentbit.io/manual/"
                          "pipeline/outputs/azure_blob")
FLUENT_FIREHOSE = ("https://docs.fluentbit.io/manual/"
                   "pipeline/outputs/firehose")


def _f189_f194_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        name = (c.get("name") or "").strip().lower()
        if c.kind != "output":
            continue
        if name == "logdna" and \
                not (c.get("app") or "").strip():
            f.append(Finding(
                "F189", "low",
                "logdna app 未設定で既定 \"Fluent Bit\" "
                "として記録される",
                "app 未設定。help 既定は app=Fluent Bit で、"
                "全アプリのログが同一 app に集約され、"
                "アプリ単位の検索・絞り込みが効かなく"
                "なる。--dry-run は通る（5.2.2 実測）。",
                "app にサービス名を明示する。レコード側で"
                "app を付けている場合は抑制設定に理由を"
                "残す。",
                FLUENT_LOGDNA_1430 + "（app）／"
                + OWN_MEASUREMENT_1430_F,
                FLUENT_APPLIES, c.label))
        if name == "gcs":
            store = (c.get("store_dir") or "").strip()
            limit = (c.get("store_dir_limit_size")
                     or "").strip()
            volatile = (not store or store.startswith(
                ("/tmp", "/run")))
            if volatile and limit in ("", "0"):
                f.append(Finding(
                    "F190", "medium",
                    "gcs store_dir 既定 /tmp/fluent-bit/gcs "
                    "＋上限無制限で未送信分が揮発領域に滞留",
                    "store_dir " + ("未設定（既定 "
                                     "/tmp/fluent-bit/gcs）"
                                     if not store else store)
                    + " で store_dir_limit_size "
                    + ("未設定" if not limit else "0")
                    + "（既定 0 = 無制限）。未アップロード"
                    "分が揮発領域に無制限滞留し、Pod "
                    "再作成で消失＋ディスク圧迫になる。"
                    "--dry-run は通る（5.2.2 実測）。",
                    "store_dir に永続パス、"
                    "store_dir_limit_size に上限を明示する。",
                    FLUENT_GCS_1430 + "（store_dir）／"
                    + OWN_MEASUREMENT_1430_F,
                    FLUENT_APPLIES, c.label))
        if name == "splunk" and \
                not (c.get("splunk_token") or "").strip():
            f.append(Finding(
                "F191", "medium",
                "splunk splunk_token 未設定（--dry-run は"
                "通るが起動時に初期化失敗）",
                "splunk_token 未設定。--dry-run は通るが"
                "実起動では splunk プラグイン初期化に"
                "失敗し、全件届かない（host だけでは失敗、"
                "token だけで起動することを 5.2.2 実測）。",
                "splunk_token を明示する（秘密情報は環境"
                "変数経由で）。",
                FLUENT_SPLUNK_1430 + "（splunk_token）／"
                + OWN_MEASUREMENT_1430_F,
                FLUENT_APPLIES, c.label))
        if name == "syslog" and \
                not (c.get("syslog_message_key")
                     or "").strip():
            f.append(Finding(
                "F192", "medium",
                "syslog syslog_message_key 未設定で本文が"
                "空のまま送られる",
                "syslog_message_key 未設定。help 明記: "
                "必須項目で、無ければメッセージは空になる。"
                "--dry-run も起動も通り、本文なしの "
                "syslog が送られ続ける（5.2.2 実測）。",
                "syslog_message_key に本文フィールド名"
                "（例 log / message）を明示する。",
                FLUENT_SYSLOG_OUT + "（syslog_message_key）／"
                + OWN_MEASUREMENT_1430_F,
                FLUENT_APPLIES, c.label))
        if name == "azure_blob":
            tls = (c.get("tls") or "").strip().lower()
            if tls not in ("on", "true", "yes") and \
                    not _truthy(c.get("emulator_mode")
                                or ""):
                f.append(Finding(
                    "F193", "medium",
                    "azure_blob tls 未設定で既定 off"
                    "（平文 HTTP で Azure へ接続を試みる）",
                    "tls " + ("未設定" if not tls else tls)
                    + "。help 既定は tls=off で、公式は "
                    "Azure サービスでは tls on が必須と"
                    "明記する。平文接続は拒否され配送失敗が"
                    "続く（実起動で接続試行を 5.2.2 実測）。",
                    "tls on を明示する。ローカルエミュレータ"
                    "専用なら emulator_mode を明示する。",
                    FLUENT_AZURE_BLOB_1430 + "（tls）／"
                    + OWN_MEASUREMENT_1430_F,
                    FLUENT_APPLIES, c.label))
        if name == "kinesis_firehose":
            missing = [k for k in ("delivery_stream",
                                   "region")
                       if not (c.get(k) or "").strip()]
            if missing:
                f.append(Finding(
                    "F194", "medium",
                    "kinesis_firehose " + " / ".join(missing)
                    + " 未設定（--dry-run は通るが起動時に"
                    "初期化失敗）",
                    " / ".join(missing) + " 未設定。"
                    "--dry-run は通るが実起動では "
                    "kinesis_firehose プラグイン初期化に"
                    "失敗し、全件届かない（どちらか一方の"
                    "欠落でも失敗することを 5.2.2 実測）。",
                    "delivery_stream と region の両方を"
                    "明示する。",
                    FLUENT_FIREHOSE
                    + "（delivery_stream / region）／"
                    + OWN_MEASUREMENT_1430_F,
                    FLUENT_APPLIES, c.label))
    return f



# --- 2026-12-25 16:30 session rules (V143-V147) ---
# Measured on Vector 0.64.0 (validate --no-environment +
# generate-schema):
# - V143: datadog_metrics validates without
#   default_namespace (schema default null); metrics with
#   no namespace are sent bare and can collide/aggregate
#   with other services (twin of V134).
# - V144: mqtt source validates without topic; schema
#   default topic is "vector", so it subscribes to a
#   topic nobody publishes to and delivers nothing.
# - V145: amqp source validates without queue; schema
#   default queue is "vector".
# - V146: eventstoredb_metrics validates without
#   endpoint; schema default https://localhost:2113/stats
#   (twin of V122/V124 localhost defaults).
# - V147: elasticsearch/opensearch data_stream mode
#   validates without dataset/namespace; schema defaults
#   dataset=generic, namespace=default, so streams land
#   in logs-generic-default.
# Rejected: doris label_prefix default "vector" (final
# label carries timestamp+uuid, no collision), nats
# connection_name / amqp consumer defaults (cosmetic).
OWN_MEASUREMENT_1630_V = ("自社実測（2026-12-25、Vector 0.64.0 "
                          "実バイナリ再現）")
VECTOR_DD_METRICS_1630 = ("https://vector.dev/docs/reference/"
                          "configuration/sinks/"
                          "datadog_metrics/")
VECTOR_MQTT_SRC = ("https://vector.dev/docs/reference/"
                   "configuration/sources/mqtt/")
VECTOR_AMQP_SRC = ("https://vector.dev/docs/reference/"
                   "configuration/sources/amqp/")
VECTOR_ESDB = ("https://vector.dev/docs/reference/"
               "configuration/sources/"
               "eventstoredb_metrics/")
VECTOR_ES_1630 = ("https://vector.dev/docs/reference/"
                  "configuration/sinks/elasticsearch/")


def _v143_v147_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        if c.kind == "sink" and ctype == "datadog_metrics" and \
                not (c.get("default_namespace") or "").strip():
            f.append(Finding(
                "V143", "low",
                "datadog_metrics default_namespace 未設定で"
                "namespace 無しメトリクスが裸の名前で送られる",
                "default_namespace 未設定（schema 既定 "
                "null）。namespace を持たないメトリクスは"
                "接頭辞なしで送信され、同名・同タグの別"
                "サービスと同一系列に集約される／prefix "
                "前提のダッシュボードからは見えない。"
                "validate は通る（0.64.0 実測）。",
                "default_namespace にサービス名を明示する。"
                "上流が全メトリクスに namespace を付ける"
                "場合は抑制設定に理由を残す。",
                VECTOR_DD_METRICS_1630
                + "（default_namespace）／"
                + OWN_MEASUREMENT_1630_V,
                VECTOR_APPLIES, c.label))
        if c.kind == "source" and ctype == "mqtt" and \
                not (c.get("topic") or "").strip():
            f.append(Finding(
                "V144", "medium",
                "mqtt source topic 未設定で既定 topic "
                "\"vector\" を購読する（何も届かない）",
                "topic 未設定。schema 既定は topic=vector "
                "で、誰も publish しないトピックを購読し"
                "続け、エラーなく無データになる。"
                "validate は通る（0.64.0 実測）。",
                "topic に購読対象を明示する。",
                VECTOR_MQTT_SRC + "（topic）／"
                + OWN_MEASUREMENT_1630_V,
                VECTOR_APPLIES, c.label))
        if c.kind == "source" and ctype == "amqp" and \
                not (c.get("queue") or "").strip():
            f.append(Finding(
                "V145", "medium",
                "amqp source queue 未設定で既定 queue "
                "\"vector\" を消費する",
                "queue 未設定。schema 既定は queue=vector "
                "で、意図したキューではなく vector キュー"
                "を消費する（無ければ無データ、あれば別"
                "用途のメッセージを奪う）。validate は"
                "通る（0.64.0 実測）。",
                "queue に消費対象を明示する。",
                VECTOR_AMQP_SRC + "（queue）／"
                + OWN_MEASUREMENT_1630_V,
                VECTOR_APPLIES, c.label))
        if c.kind == "source" and \
                ctype == "eventstoredb_metrics" and \
                not (c.get("endpoint") or "").strip():
            f.append(Finding(
                "V146", "medium",
                "eventstoredb_metrics endpoint 未設定で"
                "既定 https://localhost:2113/stats を"
                "スクレイプする",
                "endpoint 未設定。schema 既定は "
                "https://localhost:2113/stats で、同一"
                "ホストに EventStoreDB が無ければメトリ"
                "クスは一切取れない。validate は通る"
                "（0.64.0 実測）。",
                "endpoint に実サーバを明示する。同一"
                "ホスト同居が意図通りなら抑制設定に理由"
                "を残す。",
                VECTOR_ESDB + "（endpoint）／"
                + OWN_MEASUREMENT_1630_V,
                VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype in (
                "elasticsearch", "opensearch"):
            mode = (c.get("mode") or "").strip().lower()
            has_ds = any(k.startswith("data_stream.")
                         for k in c.props)
            if (mode == "data_stream" or has_ds) and \
                    (not (c.get("data_stream.dataset")
                          or "").strip()
                     or not (c.get("data_stream.namespace")
                             or "").strip()):
                f.append(Finding(
                    "V147", "low",
                    ctype + " data_stream dataset / "
                    "namespace 未設定で既定 generic / "
                    "default に集約される",
                    "data_stream モードで dataset / "
                    "namespace の少なくとも一方が未設定。"
                    "schema 既定は dataset=generic、"
                    "namespace=default で、ストリーム名は "
                    "logs-generic-default 等になり、"
                    "dataset/namespace 前提の ILM・検索・"
                    "保持ポリシーから外れる。validate は"
                    "通る（0.64.0 実測）。",
                    "data_stream.dataset と "
                    "data_stream.namespace を明示する。",
                    VECTOR_ES_1630 + "（data_stream）／"
                    + OWN_MEASUREMENT_1630_V,
                    VECTOR_APPLIES, c.label))
    return f


# --- 2026-12-25 16:30 session rules (F195-F201) ---
# Measured on Fluent Bit 5.2.2 (real startup / local
# capture, no external connections):
# - F195: datadog tls help default off; official docs
#   default host http-intake.logs.datadoghq.com (US) and
#   recommend tls on. Local capture confirmed the API
#   key travels as a plain HTTP header when tls is off.
#   Localhost hosts (local proxy/agent) are exempt.
# - F196: loki without host starts and logs
#   hostname=127.0.0.1:3100 (official default too).
# - F197: opentelemetry without host/port tries
#   127.0.0.1:80 -- not the Collector standard 4318.
# - F198: http without host tries 127.0.0.1:80.
# - F199: bigquery dataset_id/table_id official default
#   none, dataset/table must pre-exist; Fluent Bit does
#   not create them.
# - F200: bigquery has no ADC support (official);
#   google_service_credentials defaults to the
#   $GOOGLE_SERVICE_CREDENTIALS env var (not the usual
#   GOOGLE_APPLICATION_CREDENTIALS).
# - F201: stackdriver resource help/official default
#   global; k8s/GCE attribution is lost.
OWN_MEASUREMENT_1630_F = ("自社実測（2026-12-25、Fluent Bit 5.2.2 "
                          "実バイナリ再現）")
FLUENT_DATADOG_1630 = ("https://docs.fluentbit.io/manual/"
                       "data-pipeline/outputs/datadog")
FLUENT_LOKI_1630 = ("https://docs.fluentbit.io/manual/"
                    "data-pipeline/outputs/loki")
FLUENT_OTEL_1630 = ("https://docs.fluentbit.io/manual/"
                    "data-pipeline/outputs/opentelemetry")
FLUENT_HTTP_1630 = ("https://docs.fluentbit.io/manual/"
                    "data-pipeline/outputs/http")
FLUENT_BIGQUERY_1630 = ("https://docs.fluentbit.io/manual/"
                        "data-pipeline/outputs/bigquery")
FLUENT_STACKDRIVER_1630 = ("https://docs.fluentbit.io/manual/"
                           "data-pipeline/outputs/stackdriver")


def _f195_f201_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        name = (c.get("name") or "").strip().lower()
        if c.kind != "output":
            continue
        host = (c.get("host") or "").strip().strip("\"'")
        if name == "datadog":
            tls = (c.get("tls") or "").strip().lower()
            local = host.lower() in (
                "127.0.0.1", "localhost", "::1") or \
                host.lower().endswith(".local")
            if tls not in ("on", "true", "yes") and not local \
                    and (not host or "datadoghq" in host.lower()):
                f.append(Finding(
                    "F195", "high",
                    "datadog tls 未設定で既定 off（APIキーと"
                    "ログ本文が平文 HTTP で公開 intake へ）",
                    "tls " + ("未設定" if not tls else tls)
                    + "、host "
                    + ("未設定（公式既定 http-intake.logs."
                       "datadoghq.com、US）" if not host
                       else host)
                    + "。help 既定は tls=off で、公式は "
                    "tls on 推奨。ローカル受信実測では "
                    "APIキーが平文 HTTP ヘッダで送られた"
                    "（5.2.2）。経路上でキーと本文が読める。",
                    "tls on を明示する。ローカルプロキシ"
                    "経由なら host をローカル宛に明示する。",
                    FLUENT_DATADOG_1630 + "（tls / host）／"
                    + OWN_MEASUREMENT_1630_F,
                    FLUENT_APPLIES, c.label))
        if name == "loki" and not host:
            f.append(Finding(
                "F196", "medium",
                "loki host 未設定で既定 127.0.0.1:3100 へ"
                "送られる",
                "host 未設定。公式既定は 127.0.0.1:3100 "
                "で、実起動ログでも hostname=127.0.0.1:"
                "3100 を確認（5.2.2 実測）。同一ホストに "
                "Loki が無ければ接続失敗→リトライ枯渇で"
                "消失する。コンテナ内では自分自身を指す。",
                "host（と port）に実 Loki を明示する。"
                "サイドカー同居が意図通りなら抑制設定に"
                "理由を残す。",
                FLUENT_LOKI_1630 + "（host）／"
                + OWN_MEASUREMENT_1630_F,
                FLUENT_APPLIES, c.label))
        if name == "opentelemetry" and not host:
            port = (c.get("port") or "").strip()
            f.append(Finding(
                "F197", "low" if port else "medium",
                "opentelemetry host 未設定で既定 "
                "127.0.0.1" + (":" + port if port
                               else ":80（Collector 標準 "
                                    "4318 ではない）")
                + " へ送られる",
                "host 未設定。公式既定は 127.0.0.1、"
                "port 既定は 80 で、実起動でも "
                "127.0.0.1:80 への接続失敗を確認"
                "（5.2.2 実測）。Collector 標準は "
                "4318/4317 のため、ローカルに Collector "
                "があっても既定のままでは届かない。",
                "host と port を別々に明示する"
                "（例 host collector、port 4318）。",
                FLUENT_OTEL_1630 + "（host / port）／"
                + OWN_MEASUREMENT_1630_F,
                FLUENT_APPLIES, c.label))
        if name == "http" and not host:
            f.append(Finding(
                "F198", "medium",
                "http host 未設定で既定 127.0.0.1:80 へ"
                "送られる",
                "host 未設定。実起動で 127.0.0.1:80 への"
                "接続失敗を確認（5.2.2 実測）。同一"
                "ホストに受信先が無ければリトライ枯渇で"
                "消失する。",
                "host（と port / uri）に実宛先を明示"
                "する。ローカル宛が意図通りなら抑制設定"
                "に理由を残す。",
                FLUENT_HTTP_1630 + "（host）／"
                + OWN_MEASUREMENT_1630_F,
                FLUENT_APPLIES, c.label))
        if name == "bigquery":
            missing = [k for k in ("dataset_id", "table_id")
                       if not (c.get(k) or "").strip()]
            if missing:
                f.append(Finding(
                    "F199", "medium",
                    "bigquery " + " / ".join(missing)
                    + " 未設定（宛先が定まらず挿入できない）",
                    " / ".join(missing) + " 未設定。公式: "
                    "既定は none で、dataset/table は事前"
                    "作成必須、Fluent Bit は作らない。"
                    "宛先が定まらないままでは挿入は成功"
                    "しない。",
                    "dataset_id と table_id の両方を明示"
                    "し、事前に作成しておく。",
                    FLUENT_BIGQUERY_1630
                    + "（dataset_id / table_id）／"
                    + OWN_MEASUREMENT_1630_F,
                    FLUENT_APPLIES, c.label))
            cred_keys = ("google_service_credentials",
                         "service_account_email",
                         "service_account_secret")
            if not any((c.get(k) or "").strip()
                       for k in cred_keys):
                f.append(Finding(
                    "F200", "low",
                    "bigquery 認証情報未設定（ADC 未対応・"
                    "環境変数名は GOOGLE_SERVICE_"
                    "CREDENTIALS）",
                    "google_service_credentials / "
                    "service_account_* がいずれも未設定。"
                    "公式明記: ADC（Application Default "
                    "Credentials）は未対応で、既定は環境"
                    "変数 $GOOGLE_SERVICE_CREDENTIALS"
                    "（通常の GOOGLE_APPLICATION_"
                    "CREDENTIALS ではない）。GKE Workload "
                    "Identity 前提や変数名取り違えでは認証"
                    "失敗で全件届かない。",
                    "google_service_credentials を明示する"
                    "か、$GOOGLE_SERVICE_CREDENTIALS を"
                    "設定している場合は抑制設定に理由を"
                    "残す。",
                    FLUENT_BIGQUERY_1630
                    + "（google_service_credentials）／"
                    + OWN_MEASUREMENT_1630_F,
                    FLUENT_APPLIES, c.label))
        if name == "stackdriver":
            resource = (c.get("resource") or "").strip() \
                .lower()
            if resource in ("", "global"):
                f.append(Finding(
                    "F201", "low",
                    "stackdriver resource 未設定で既定 "
                    "global に集約される",
                    "resource "
                    + ("未設定" if not resource else resource)
                    + "。help/公式既定は global で、"
                    "k8s_container / gce_instance 等の帰属"
                    "情報が付かず、resource 絞り込みの"
                    "クエリ・アラートから漏れる。",
                    "実行環境に合わせて resource"
                    "（k8s_container 等）と resource_labels "
                    "を明示する。global が意図通りなら抑制"
                    "設定に理由を残す。",
                    FLUENT_STACKDRIVER_1630
                    + "（resource）／"
                    + OWN_MEASUREMENT_1630_F,
                    FLUENT_APPLIES, c.label))
    return f



# --- 2026-12-25 17:30 session rules (V148-V149) ---
# Measured on Vector 0.64.0 (validate --no-environment):
# - V148: opentelemetry sink with encoding.codec json
#   validates; official docs warn the json path emits
#   newline-delimited JSON, not a valid OTLP body, so
#   batching must be max_events 1 (or codec otlp).
# - V149: splunk_hec_logs validates with
#   indexer_acknowledgements_enabled false; HTTP success
#   then counts as delivered before indexing.
# Rejected as already covered: opensearch sink ES rules
# (V014/V126/V127/V147 include opensearch), nats
# jetstream, kafka auto_offset_reset, redis channel,
# parquet schema_mode, new_relic region.
OWN_MEASUREMENT_1730_V = ("自社実測（2026-12-25、Vector 0.64.0 "
                          "実バイナリ再現）")
VECTOR_OTEL_SINK = ("https://vector.dev/docs/reference/"
                    "configuration/sinks/opentelemetry/")
VECTOR_SPLUNK_HEC = ("https://vector.dev/docs/reference/"
                     "configuration/sinks/splunk_hec_logs/")


def _v148_v149_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        if c.kind == "sink" and ctype == "opentelemetry":
            codec = (c.get("encoding.codec")
                     or c.get("protocol.encoding.codec")
                     or "").strip().strip("\"'").lower()
            max_events = _to_float(c.get("batch.max_events"))
            wrapped = any(k.endswith("payload_prefix")
                          or k.endswith("payload_suffix")
                          for k in c.props)
            if codec == "json" and max_events != 1 \
                    and not wrapped:
                f.append(Finding(
                    "V148", "medium",
                    "opentelemetry sink codec json でバッチ送信"
                    "（OTLP ボディとして不正）",
                    "encoding.codec が json で batch.max_events "
                    "が 1 でない（未指定含む）。公式警告: json "
                    "経路は改行区切り JSON になり有効な OTLP "
                    "リクエストボディではないため、バッチ単位で"
                    "受信側に拒否されうる。validate は通る"
                    "（0.64.0 実測）。",
                    "encoding.codec を otlp にするか、"
                    "batch.max_events を 1 にする。",
                    VECTOR_OTEL_SINK + "（encoding / batch）／"
                    + OWN_MEASUREMENT_1730_V,
                    VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype in (
                "splunk_hec_logs", "splunk_hec_metrics"):
            ack = c.get(
                "acknowledgements."
                "indexer_acknowledgements_enabled")
            if ack is not None and not _truthy(ack) \
                    and not _is_placeholder(ack):
                f.append(Finding(
                    "V149", "low",
                    ctype + " indexer acknowledgements 無効"
                    "（HTTP 成功＝配送完了扱い）",
                    "indexer_acknowledgements_enabled が "
                    "false。HEC の HTTP 成功時点で配送完了と"
                    "みなしてバッファから消すため、Splunk 側で"
                    "インデックス前に落ちても再送されない。"
                    "既定は有効。validate は通る"
                    "（0.64.0 実測）。",
                    "indexer acknowledgements を有効に戻す"
                    "（HEC トークン側の有効化も必要）。"
                    "意図的なら抑制設定に理由を残す。",
                    VECTOR_SPLUNK_HEC
                    + "（acknowledgements）／"
                    + OWN_MEASUREMENT_1730_V,
                    VECTOR_APPLIES, c.label))
    return f


# --- 2026-12-25 17:30 session rules (F202-F207) ---
# Measured on Fluent Bit 5.2.2 (--dry-run + plugin help,
# no external connections): forward / cloudwatch_logs /
# azure / gelf outputs all pass --dry-run with the
# destination fields below unset. Official defaults:
# forward host 127.0.0.1:24224, cloudwatch_logs region /
# log_group_name none + auto_create_group false, azure
# customer_id / shared_key none + log_type fluentbit,
# gelf host 127.0.0.1 + mode udp (help default udp).
# Rejected as already covered: forward retain_metadata /
# require_ack (F042/F043), gelf short_message key (F124),
# kafka input group_id (F066), opensearch suppress_type
# (F-rule family), systemd db (F075).
OWN_MEASUREMENT_1730_F = ("自社実測（2026-12-25、Fluent Bit "
                          "5.2.2 実バイナリ再現）")
FLUENT_FORWARD_1730 = ("https://docs.fluentbit.io/manual/"
                       "data-pipeline/outputs/forward")
FLUENT_CLOUDWATCH_1730 = ("https://docs.fluentbit.io/manual/"
                          "data-pipeline/outputs/cloudwatch")
FLUENT_AZURE_1730 = ("https://docs.fluentbit.io/manual/"
                     "data-pipeline/outputs/azure")
FLUENT_GELF_1730 = ("https://docs.fluentbit.io/manual/"
                    "data-pipeline/outputs/gelf")


def _f202_f207_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        if c.kind != "output":
            continue
        name = (c.get("name") or "").strip().lower()
        if name == "forward" and \
                not (c.get("host") or "").strip():
            f.append(Finding(
                "F202", "medium",
                "forward 出力 host 未設定で既定 127.0.0.1:24224 "
                "へ送る",
                "host 未設定。公式既定は 127.0.0.1:24224 で、"
                "同一ホスト／同一 Pod 内の受信側へ誤配送され"
                "うる（居なければ再試行の末に破棄）。"
                "--dry-run は通る（5.2.2 実測）。",
                "host に集約先を明示する。sidecar 等ローカル"
                "集約が意図通りなら抑制設定に理由を残す。",
                FLUENT_FORWARD_1730 + "（host）／"
                + OWN_MEASUREMENT_1730_F,
                FLUENT_APPLIES, c.label))
        if name == "cloudwatch_logs":
            missing = []
            if not (c.get("region") or "").strip():
                missing.append("region")
            if not (c.get("log_group_name") or "").strip() \
                    and not (c.get("log_group_template")
                             or "").strip():
                missing.append("log_group_name")
            if missing:
                f.append(Finding(
                    "F203", "medium",
                    "cloudwatch_logs " + " / ".join(missing)
                    + " 未設定で宛先が確定しない",
                    " / ".join(missing) + " が未設定（公式既定 "
                    "none）。宛先リージョン／ロググループが"
                    "設定から確定できず、auto_create_group "
                    "既定 false のため存在しないグループは"
                    "作られない。flush 失敗後の再試行も"
                    "既定 retry_limit 1 で破棄されうる。"
                    "--dry-run は通る（5.2.2 実測）。",
                    "region と log_group_name を明示し、"
                    "グループの事前作成か auto_create_group "
                    "を決める。",
                    FLUENT_CLOUDWATCH_1730
                    + "（region / log_group_name）／"
                    + OWN_MEASUREMENT_1730_F,
                    FLUENT_APPLIES, c.label))
        if name == "azure":
            missing = [k for k in ("customer_id", "shared_key")
                       if not (c.get(k) or "").strip()]
            if missing:
                f.append(Finding(
                    "F204", "medium",
                    "azure 出力 " + " / ".join(missing)
                    + " 未設定で認証できない",
                    " / ".join(missing) + " が未設定（公式既定 "
                    "none）。Workspace ID／共有キーが無いと"
                    "認証失敗し、再試行上限後に破棄される。"
                    "--dry-run は通る（5.2.2 実測）。",
                    "customer_id と shared_key を明示する"
                    "（環境変数展開でも可）。",
                    FLUENT_AZURE_1730
                    + "（customer_id / shared_key）／"
                    + OWN_MEASUREMENT_1730_F,
                    FLUENT_APPLIES, c.label))
            if not (c.get("log_type") or "").strip() \
                    and not (c.get("log_type_key")
                             or "").strip():
                f.append(Finding(
                    "F205", "low",
                    "azure 出力 log_type 未設定で既定 fluentbit "
                    "種別に入る",
                    "log_type / log_type_key ともに未設定。"
                    "既定 log_type は fluentbit（ヘルプ明記）で、"
                    "想定テーブル側では届いていないように"
                    "見える誤配送になる。--dry-run は通る"
                    "（5.2.2 実測）。",
                    "log_type に想定種別を明示する。",
                    FLUENT_AZURE_1730 + "（log_type）／"
                    + OWN_MEASUREMENT_1730_F,
                    FLUENT_APPLIES, c.label))
        if name == "gelf":
            if not (c.get("host") or "").strip():
                f.append(Finding(
                    "F206", "medium",
                    "gelf 出力 host 未設定で既定 127.0.0.1:12201 "
                    "へ送る",
                    "host 未設定。公式既定は 127.0.0.1:12201 で、"
                    "同一ホストに Graylog が無ければ届かない。"
                    "--dry-run は通る（5.2.2 実測）。",
                    "host に Graylog 宛先を明示する。",
                    FLUENT_GELF_1730 + "（host）／"
                    + OWN_MEASUREMENT_1730_F,
                    FLUENT_APPLIES, c.label))
            mode = (c.get("mode") or "udp").strip().lower()
            if mode == "udp":
                f.append(Finding(
                    "F207", "low",
                    "gelf 出力 mode udp（到達確認なし）",
                    "mode は udp（既定 udp、ヘルプ明記）。"
                    "パケットロスがそのまま欠落になり、"
                    "送信側にエラーは返らない。",
                    "到達確認が要る経路では mode tcp / tls "
                    "を使う。LAN 内 UDP が意図的なら抑制設定に"
                    "理由を残す。",
                    FLUENT_GELF_1730 + "（mode）／"
                    + OWN_MEASUREMENT_1730_F,
                    FLUENT_APPLIES, c.label))
    return f


# --- 2026-12-25 18:30 session rules (V150-V153) ---
# Measured on Vector 0.64.0 (validate --no-environment):
# azure_blob append + blob_append_uuid, aws_s3 without
# key_prefix, http retry_strategy custom status_codes
# [400], and socket gelf decoding without validation all
# validate clean. Official defaults: azure append shares
# one blob name across batches (uuid splits per flush),
# aws_s3 key_prefix defaults to "date=%F" with no trailing
# slash added, retry_strategy custom retries only the
# listed status codes, gelf validation defaults to strict.
# Rejected: opentelemetry source signal_types partial
# shape did not validate as written (needs schema check),
# kafka input group_id already F066, console target
# default unconfirmed for 0.64.
OWN_MEASUREMENT_1830_V = ("自社実測（2026-12-25、Vector 0.64.0 "
                          "実バイナリ再現）")
VECTOR_AZURE_BLOB_1830 = ("https://vector.dev/docs/reference/"
                          "configuration/sinks/azure_blob/")
VECTOR_AWS_S3_1830 = ("https://vector.dev/docs/reference/"
                      "configuration/sinks/aws_s3/")
VECTOR_RETRY_1830 = ("https://vector.dev/docs/reference/"
                     "configuration/sinks/http/")
VECTOR_GELF_1830 = ("https://vector.dev/docs/reference/"
                    "configuration/sources/socket/")


def _v150_v153_findings(comps) -> list[Finding]:
    import re as _re
    f: list[Finding] = []
    for c in comps:
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        if c.kind == "sink" and ctype == "azure_blob":
            blob_type = (c.get("blob_type") or "block") \
                .strip().strip("\"'").lower()
            uuid = c.get("blob_append_uuid")
            if blob_type == "append" and uuid is not None \
                    and _truthy(uuid) \
                    and not _is_placeholder(uuid):
                f.append(Finding(
                    "V150", "medium",
                    "azure_blob append + blob_append_uuid "
                    "有効（flush ごとに別 blob）",
                    "blob_type append は複数バッチが同じ "
                    "blob 名を共有して追記する前提だが、"
                    "blob_append_uuid 有効では flush ごとに"
                    "別 append blob になる。下流が想定 blob "
                    "だけを読むと大部分が見えなくなる。"
                    "validate は通る（0.64.0 実測）。",
                    "append で1ファイル追記が意図なら "
                    "blob_append_uuid を無効にする。flush "
                    "ごとの独立 blob が意図的なら抑制設定に"
                    "理由を残す。",
                    VECTOR_AZURE_BLOB_1830
                    + "（blob_type / blob_append_uuid）／"
                    + OWN_MEASUREMENT_1830_V,
                    VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype == "aws_s3" \
                and not (c.get("key_prefix") or "").strip():
            f.append(Finding(
                "V151", "low",
                "aws_s3 key_prefix 未設定で既定 date=%F"
                "（末尾スラッシュなし）",
                "key_prefix 未設定。公式既定は date=%F で"
                "末尾 / は自動追加されないため、キー形は "
                "date=YYYY-MM-DD<時刻>-<uuid> のようになり、"
                "date=YYYY-MM-DD/ 前提の partition "
                "discovery（Athena / Glue 等）から外れうる。"
                "validate は通る（0.64.0 実測）。",
                "partition 前提なら key_prefix に "
                "date=%F/ のように末尾 / まで明示する。"
                "prefix 文字列検索で読む運用なら抑制設定に"
                "理由を残す。",
                VECTOR_AWS_S3_1830 + "（key_prefix）／"
                + OWN_MEASUREMENT_1830_V,
                VECTOR_APPLIES, c.label))
        if c.kind == "sink":
            stype = (c.get("retry_strategy.type") or "") \
                .strip().strip("\"'").lower()
            if stype == "custom":
                raw = c.get("retry_strategy.status_codes") or ""
                codes = [int(x) for x in
                         _re.findall(r"\d{3}", raw)]
                has_429 = 429 in codes
                has_5xx = any(500 <= x <= 599 for x in codes)
                if not (has_429 and has_5xx):
                    sev = "medium" if not (has_429 or has_5xx) \
                        else "low"
                    missing = []
                    if not has_429:
                        missing.append("429")
                    if not has_5xx:
                        missing.append("5xx")
                    f.append(Finding(
                        "V152", sev,
                        "retry_strategy custom に "
                        + " / ".join(missing)
                        + " が無い（一時失敗で破棄）",
                        "retry_strategy custom は列挙した "
                        "status_codes だけ再送する。"
                        + " / ".join(missing)
                        + " が含まれないため、throttling / "
                        "サーバ一時エラーでもバッチが破棄され"
                        "うる。validate は通る"
                        "（0.64.0 実測、[400] のみで確認）。",
                        "status_codes に 429 と代表的な 5xx "
                        "（500/502/503/504 等）を加えるか、"
                        "retry_strategy 自体を外して既定に戻す。"
                        "即破棄が意図的なら抑制設定に理由を"
                        "残す。",
                        VECTOR_RETRY_1830
                        + "（retry_strategy）／"
                        + OWN_MEASUREMENT_1830_V,
                        VECTOR_APPLIES, c.label))
        if c.kind == "source":
            codec = (c.get("decoding.codec") or "") \
                .strip().strip("\"'").lower()
            validation = (c.get("decoding.gelf.validation")
                          or "").strip().strip("\"'").lower()
            if codec == "gelf" and validation in ("", "strict"):
                f.append(Finding(
                    "V153", "low",
                    "GELF decoding validation strict 既定"
                    "（緩い GELF は decode で落ちる）",
                    "decoding.codec gelf で validation が "
                    "strict（既定）。version 違い・"
                    "underscore なし追加フィールド・"
                    "bool/object 値など緩い GELF は decode "
                    "error でイベントが落ちる。validate は"
                    "通る（0.64.0 実測）。",
                    "送信元が GELF 仕様準拠でない可能性が"
                    "あれば validation を relaxed にする。"
                    "strict な入力検証が意図的なら抑制設定に"
                    "理由を残す。",
                    VECTOR_GELF_1830 + "（decoding.gelf）／"
                    + OWN_MEASUREMENT_1830_V,
                    VECTOR_APPLIES, c.label))
    return f


# --- 2026-12-25 18:30 session rules (F208-F213) ---
# Measured on Fluent Bit 5.2.2 (--dry-run + plugin help,
# no external connections): es / opensearch / kafka / s3 /
# kinesis_streams / datadog outputs all pass --dry-run
# with the destination fields below unset; azure_blob
# without account/container crashes in --dry-run
# (exit 134, same class as F193). Help marks azure_blob
# account_name / container_name mandatory. Official
# defaults: es host 127.0.0.1:9200, kafka brokers none,
# s3 bucket none, kinesis stream/region none, datadog
# apikey none.
OWN_MEASUREMENT_1830_F = ("自社実測（2026-12-25、Fluent Bit "
                          "5.2.2 実バイナリ再現）")
FLUENT_ES_1830 = ("https://docs.fluentbit.io/manual/"
                  "data-pipeline/outputs/elasticsearch")
FLUENT_KAFKA_1830 = ("https://docs.fluentbit.io/manual/"
                     "data-pipeline/outputs/kafka")
FLUENT_S3_1830 = ("https://docs.fluentbit.io/manual/"
                  "data-pipeline/outputs/s3")
FLUENT_KINESIS_1830 = ("https://docs.fluentbit.io/manual/"
                       "data-pipeline/outputs/kinesis")
FLUENT_DATADOG_1830 = ("https://docs.fluentbit.io/manual/"
                       "data-pipeline/outputs/datadog")
FLUENT_AZURE_BLOB_1830 = ("https://docs.fluentbit.io/manual/"
                          "data-pipeline/outputs/azure_blob")


def _f208_f213_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        if c.kind != "output":
            continue
        name = (c.get("name") or "").strip().lower()
        if name in ("es", "elasticsearch", "opensearch") \
                and not (c.get("host") or "").strip() \
                and not (c.get("cloud_id") or "").strip() \
                and not (c.get("upstream") or "").strip():
            f.append(Finding(
                "F208", "medium",
                name + " 出力 host 未設定で既定 "
                "127.0.0.1:9200 へ送る",
                "host / cloud_id / upstream いずれも"
                "未設定。公式既定は 127.0.0.1:9200 で、"
                "意図したクラスタへ届かず再試行枯渇で"
                "消えるか、ローカルの別クラスタへ誤配送"
                "される。--dry-run は通る（5.2.2 実測）。",
                "host に宛先クラスタを明示する（cloud_id "
                "利用時も可）。sidecar 等ローカル宛が意図"
                "通りなら抑制設定に理由を残す。",
                FLUENT_ES_1830 + "（host）／"
                + OWN_MEASUREMENT_1830_F,
                FLUENT_APPLIES, c.label))
        if name == "kafka" \
                and not (c.get("brokers") or "").strip() \
                and not (c.get("rdkafka.bootstrap.servers")
                         or "").strip():
            f.append(Finding(
                "F209", "medium",
                "kafka 出力 brokers 未設定で接続先が無い",
                "brokers（rdkafka.bootstrap.servers 代替"
                "含む）が未設定（公式既定 none）。接続先"
                "ブローカーが設定から確定できず、この出力"
                "へ一切届かない。--dry-run は通る"
                "（5.2.2 実測）。",
                "brokers にブローカー一覧を明示する。",
                FLUENT_KAFKA_1830 + "（brokers）／"
                + OWN_MEASUREMENT_1830_F,
                FLUENT_APPLIES, c.label))
        if name == "s3" \
                and not (c.get("bucket") or "").strip():
            f.append(Finding(
                "F210", "medium",
                "s3 出力 bucket 未設定で保存先が無い",
                "bucket 未設定（公式既定 none）。保存先"
                "バケットが設定から確定できない。"
                "--dry-run は通る（5.2.2 実測）。",
                "bucket に保存先バケットを明示する。",
                FLUENT_S3_1830 + "（bucket）／"
                + OWN_MEASUREMENT_1830_F,
                FLUENT_APPLIES, c.label))
        if name == "kinesis_streams":
            missing = [k for k in ("stream", "region")
                       if not (c.get(k) or "").strip()]
            if missing:
                f.append(Finding(
                    "F211", "medium",
                    "kinesis_streams " + " / ".join(missing)
                    + " 未設定で宛先が確定しない",
                    " / ".join(missing) + " が未設定"
                    "（公式既定 none）。宛先ストリーム／"
                    "リージョンが設定から確定できない"
                    "（firehose 側は F194）。--dry-run は"
                    "通る（5.2.2 実測）。",
                    "stream と region を明示する。region を"
                    "環境側解決に任せる運用なら抑制設定に"
                    "理由を残す。",
                    FLUENT_KINESIS_1830
                    + "（stream / region）／"
                    + OWN_MEASUREMENT_1830_F,
                    FLUENT_APPLIES, c.label))
        if name == "datadog" \
                and not (c.get("apikey") or "").strip():
            f.append(Finding(
                "F212", "medium",
                "datadog 出力 apikey 未設定で認証できない",
                "apikey 未設定（公式既定 none、必須）。"
                "API キーが無いと intake に拒否され、"
                "再試行上限後に破棄される。--dry-run は"
                "通る（5.2.2 実測）。",
                "apikey を明示する（環境変数展開でも可）。",
                FLUENT_DATADOG_1830 + "（apikey）／"
                + OWN_MEASUREMENT_1830_F,
                FLUENT_APPLIES, c.label))
        if name == "azure_blob":
            missing = [k for k in
                       ("account_name", "container_name")
                       if not (c.get(k) or "").strip()]
            if missing:
                f.append(Finding(
                    "F213", "medium",
                    "azure_blob " + " / ".join(missing)
                    + " 未設定で宛先が確定しない",
                    " / ".join(missing) + " が未設定"
                    "（ヘルプで mandatory 明記）。宛先"
                    "アカウント／コンテナが設定から確定"
                    "できない。--dry-run はクラッシュした"
                    "（5.2.2 実測、exit 134）。",
                    "account_name と container_name を"
                    "明示する。",
                    FLUENT_AZURE_BLOB_1830
                    + "（account_name / container_name）／"
                    + OWN_MEASUREMENT_1830_F,
                    FLUENT_APPLIES, c.label))
    return f




# --- 2026-12-25 19:30 session rules (V154-V155) ---
# Measured on Vector 0.64.0 (validate --no-environment):
# opentelemetry source with decoding.signal_types
# ["traces"] and console sink without target validate
# clean. Official: signal_types lists the signals decoded
# as OTLP; unlisted signals use the Vector native format.
# Console target defaults to stdout (Vector's own logs go
# to stderr). Rejected: tag_cardinality_limit
# tracking_scope (schema shape needs more checking;
# V038 already covers drop_event).
OWN_MEASUREMENT_1930_V = ("自社実測（2026-12-25、Vector 0.64.0 "
                          "実バイナリ再現）")
VECTOR_OTEL_SRC_1930 = ("https://vector.dev/docs/reference/"
                        "configuration/sources/opentelemetry/")
VECTOR_CONSOLE_1930 = ("https://vector.dev/docs/reference/"
                       "configuration/sinks/console/")


def _v154_v155_findings(comps) -> list[Finding]:
    import re as _re
    f: list[Finding] = []
    for c in comps:
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        if c.kind == "source" and ctype == "opentelemetry":
            raw = c.get("decoding.signal_types") or ""
            listed = {w for w in _re.findall(r"[a-z]+", raw.lower())
                      if w in ("logs", "metrics", "traces")}
            if listed and len(listed) < 3:
                native = ", ".join(sorted(
                    {"logs", "metrics", "traces"} - listed))
                f.append(Finding(
                    "V154", "low",
                    "opentelemetry source signal_types 部分指定"
                    "（" + native + " は native 形式）",
                    "decoding.signal_types に "
                    + ", ".join(sorted(listed))
                    + " だけが列挙されている。列挙外の "
                    + native + " は OTLP 形式ではなく Vector "
                    "native 形式で出るため、下流が全 signal "
                    "OTLP 構造（resourceLogs 等）前提だとその"
                    "分だけフィールド欠落・誤ルーティングに"
                    "なる。validate は通る（0.64.0 実測）。",
                    "全 signal を OTLP 形式にするなら "
                    "signal_types を外すか3種すべて列挙する。"
                    "部分指定が意図的なら抑制設定に理由を"
                    "残す。",
                    VECTOR_OTEL_SRC_1930
                    + "（decoding.signal_types）／"
                    + OWN_MEASUREMENT_1930_V,
                    VECTOR_APPLIES, c.label))
        sink_count = sum(1 for x in comps
                         if x.kind == "sink")
        if c.kind == "sink" and ctype == "console" \
                and sink_count == 1 \
                and not (c.get("target") or "").strip():
            f.append(Finding(
                "V155", "low",
                "console が唯一の sink で target 未設定（stdout 既定）",
                "target 未設定。公式既定は stdout で、"
                "Vector 自身のログ（stderr）とは別経路。"
                "systemd / コンテナ側で stdout を破棄・別"
                "収集している環境では sink 成功のまま"
                "どこにも残らず、stdout が journal に入る"
                "構成では自己再取り込みの種になる。"
                "validate は通る（0.64.0 実測）。",
                "本番の恒常 sink なら target を明示するか"
                "永続 sink へ替える。デバッグ用途なら"
                "抑制設定に理由を残す。",
                VECTOR_CONSOLE_1930 + "（target）／"
                + OWN_MEASUREMENT_1930_V,
                VECTOR_APPLIES, c.label))
    return f


# --- 2026-12-25 19:30 session rules (F214-F222) ---
# Measured on Fluent Bit 5.2.2 (--dry-run, no external
# connections): td / datadog / syslog / splunk /
# chronicle / oracle_log_analytics / influxdb / tcp
# outputs all pass --dry-run with the fields below
# unset; nats without host crashes in --dry-run
# (exit 134). Official defaults: td api/database/table
# none, datadog host http-intake.logs.datadoghq.com
# (US), syslog 127.0.0.1:514 mode udp, splunk
# 127.0.0.1:8088, chronicle customer_id/log_type none,
# oracle oci_la_log_group_id/oci_la_log_source_name
# required none, influxdb 127.0.0.1:8086, tcp
# 127.0.0.1:5170, nats 127.0.0.1:4222. Rejected: lua
# filter without script/code/call fails --dry-run
# (exit 1), so startup catches it; not silent.
OWN_MEASUREMENT_1930_F = ("自社実測（2026-12-25、Fluent Bit "
                          "5.2.2 実バイナリ再現）")
FLUENT_TD_1930 = ("https://docs.fluentbit.io/manual/"
                  "data-pipeline/outputs/treasure-data")
FLUENT_DATADOG_1930 = ("https://docs.fluentbit.io/manual/"
                       "data-pipeline/outputs/datadog")
FLUENT_SYSLOG_1930 = ("https://docs.fluentbit.io/manual/"
                      "data-pipeline/outputs/syslog")
FLUENT_SPLUNK_1930 = ("https://docs.fluentbit.io/manual/"
                      "data-pipeline/outputs/splunk")
FLUENT_CHRONICLE_1930 = ("https://docs.fluentbit.io/manual/"
                         "data-pipeline/outputs/chronicle")
FLUENT_ORACLE_1930 = ("https://docs.fluentbit.io/manual/"
                      "data-pipeline/outputs/oci-logging-analytics")
FLUENT_INFLUXDB_1930 = ("https://docs.fluentbit.io/manual/"
                        "data-pipeline/outputs/influxdb")
FLUENT_TCP_1930 = ("https://docs.fluentbit.io/manual/"
                   "data-pipeline/outputs/tcp-and-tls")
FLUENT_NATS_1930 = ("https://docs.fluentbit.io/manual/"
                    "data-pipeline/outputs/nats")

# (plugin, rule, default destination, doc, extra note)
_F1930_HOST_RULES = (
    ("syslog", "F216", "127.0.0.1:514", FLUENT_SYSLOG_1930,
     "mode 既定 udp で到達確認もない。"),
    ("splunk", "F217", "127.0.0.1:8088", FLUENT_SPLUNK_1930, ""),
    ("influxdb", "F220", "127.0.0.1:8086",
     FLUENT_INFLUXDB_1930, ""),
    ("tcp", "F221", "127.0.0.1:5170", FLUENT_TCP_1930, ""),
    ("nats", "F222", "127.0.0.1:4222", FLUENT_NATS_1930,
     "--dry-run はクラッシュした（5.2.2 実測、exit 134）。"),
)


def _f214_f222_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        if c.kind != "output":
            continue
        name = (c.get("name") or "").strip().lower()
        if name == "td":
            missing = [k for k in ("api", "database", "table")
                       if not (c.get(k) or "").strip()]
            if missing:
                f.append(Finding(
                    "F214", "medium",
                    "td " + " / ".join(missing)
                    + " 未設定で宛先・認証が確定しない",
                    " / ".join(missing) + " が未設定"
                    "（公式既定 none。キーは api_key では"
                    "なく api）。Treasure Data の宛先"
                    "データベース／テーブルと API キーが"
                    "設定から確定できない。--dry-run は"
                    "通る（5.2.2 実測）。Region 既定 us は"
                    " F167。",
                    "api / database / table を明示する。",
                    FLUENT_TD_1930
                    + "（api / database / table）／"
                    + OWN_MEASUREMENT_1930_F,
                    FLUENT_APPLIES, c.label))
        if name == "datadog" \
                and not (c.get("host") or "").strip():
            f.append(Finding(
                "F215", "low",
                "datadog 出力 host 未設定で US intake 既定",
                "host 未設定。公式既定は "
                "http-intake.logs.datadoghq.com（US "
                "サイト）。EU / AP1 / US3 / US5 等の非US"
                "サイト契約では US intake へ送られ拒否"
                "される。--dry-run は通る（5.2.2 実測）。",
                "契約サイトの intake host を明示する。"
                "US サイトなら抑制設定に理由を残す。",
                FLUENT_DATADOG_1930 + "（host）／"
                + OWN_MEASUREMENT_1930_F,
                FLUENT_APPLIES, c.label))
        if name == "chronicle":
            missing = [k for k in ("customer_id", "log_type")
                       if not (c.get(k) or "").strip()]
            if missing:
                f.append(Finding(
                    "F218", "medium",
                    "chronicle " + " / ".join(missing)
                    + " 未設定で宛先が確定しない",
                    " / ".join(missing) + " が未設定"
                    "（公式既定 none）。Chronicle の"
                    "テナント／ログ種別が設定から確定"
                    "できない。--dry-run は通る"
                    "（5.2.2 実測）。region 既定 us は"
                    " F168、api legacy は F130。",
                    "customer_id と log_type を明示する。",
                    FLUENT_CHRONICLE_1930
                    + "（customer_id / log_type）／"
                    + OWN_MEASUREMENT_1930_F,
                    FLUENT_APPLIES, c.label))
        if name in ("oracle_log_analytics", "oci_logan"):
            missing = [k for k in ("oci_la_log_group_id",
                                   "oci_la_log_source_name")
                       if not (c.get(k) or "").strip()]
            if missing:
                f.append(Finding(
                    "F219", "medium",
                    "oracle_log_analytics "
                    + " / ".join(missing)
                    + " 未設定で宛先が確定しない",
                    " / ".join(missing) + " が未設定"
                    "（公式 Required、既定 none）。"
                    "OCI Logging Analytics のロググループ／"
                    "ソースが設定から確定できない。"
                    "--dry-run は通る（5.2.2 実測）。",
                    "oci_la_log_group_id と "
                    "oci_la_log_source_name を明示する。",
                    FLUENT_ORACLE_1930
                    + "（oci_la_log_group_id / "
                    "oci_la_log_source_name）／"
                    + OWN_MEASUREMENT_1930_F,
                    FLUENT_APPLIES, c.label))
        for plugin, rule, dest, doc, note in _F1930_HOST_RULES:
            if name == plugin \
                    and not (c.get("host") or "").strip():
                f.append(Finding(
                    rule, "medium",
                    plugin + " 出力 host 未設定で既定 "
                    + dest + " へ送る",
                    "host 未設定。公式既定は " + dest
                    + " で、意図した宛先へ届かず再試行"
                    "枯渇で消えるか、ローカルの別サービス"
                    "へ誤配送される。" + note
                    + ("--dry-run は通る（5.2.2 実測）。"
                       if plugin != "nats" else ""),
                    "host に宛先を明示する。ローカル宛が"
                    "意図通りなら抑制設定に理由を残す。",
                    doc + "（host）／" + OWN_MEASUREMENT_1930_F,
                    FLUENT_APPLIES, c.label))
    return f




# --- 2026-12-25 20:30 session rules (V156-V158) ---
# Measured on Vector 0.64.0: sample rate 10 with exclude
# .level=="error" delivered the error event WITHOUT
# sample_rate while the sampled info event carried
# sample_rate "10" (runtime, stdin json -> console json).
# aggregate without interval_ms validates; schema default
# interval_ms 10000. gcp_cloud_storage with only api_key
# (no credentials_path) validates; official deprecations
# page says GCS does not support API-key auth, so the key
# is recognised but not used for authentication.
# Rejected as already covered: sample ratio_field fallback
# (V036), sample max_state_bytes (V103), aggregate
# event_time defaults, tag_cardinality tracking_scope,
# scheme-less https endpoints.
OWN_MEASUREMENT_2030_V = ("自社実測（2026-12-25、Vector 0.64.0 "
                          "実バイナリ再現）")
VECTOR_SAMPLE_2030 = ("https://vector.dev/docs/reference/"
                      "configuration/transforms/sample/")
VECTOR_AGGREGATE_2030 = ("https://vector.dev/docs/reference/"
                         "configuration/transforms/aggregate/")
VECTOR_GCS_2030 = ("https://vector.dev/docs/reference/"
                   "configuration/sinks/gcp_cloud_storage/")


def _v156_v158_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        if c.kind == "transform" and ctype == "sample":
            has_exclude = bool(
                (c.get("_present.exclude") or "").strip()
                or any(k.startswith("exclude.")
                       for k in c.props))
            srk = c.get("sample_rate_key")
            srk_disabled = srk is not None and not srk.strip() \
                .strip("\"'")
            if has_exclude and not srk_disabled:
                key = (srk or "sample_rate").strip().strip("\"'")
                f.append(Finding(
                    "V156", "low",
                    "sample exclude 対象にだけ " + key
                    + " 注釈が付かない",
                    "exclude が設定されている。サンプリング"
                    "対象イベントには sample_rate_key（既定 "
                    "sample_rate）注釈が付くが、exclude で"
                    "除外されたイベントには付かない（0.64.0 "
                    "実測: rate 10 で error 側に注釈なし、"
                    "info 側に sample_rate=10）。下流で "
                    "SUM(sample_rate) 推定や重み付け集計を"
                    "すると、除外したはずの重要ログが0件"
                    "扱いになる。",
                    "下流の重み付けが exclude 対象を別扱い"
                    "できるか確認する。注釈自体が不要なら "
                    "sample_rate_key を空文字にして無効化"
                    "する。非対称が意図的なら抑制設定に"
                    "理由を残す。",
                    VECTOR_SAMPLE_2030
                    + "（exclude / sample_rate_key）／"
                    + OWN_MEASUREMENT_2030_V,
                    VECTOR_APPLIES, c.label))
        if c.kind == "transform" and ctype == "aggregate" \
                and not (c.get("interval_ms") or "").strip():
            f.append(Finding(
                "V157", "low",
                "aggregate interval_ms 未設定で10秒"
                "フラッシュ既定",
                "interval_ms 未設定。公式／スキーマ既定は "
                "10000ms で、60秒集計のつもりでも10秒"
                "ごとにフラッシュされる。下流が同一"
                "タイムスタンプ上書き型だと値が潰れる。"
                "validate は通る（0.64.0 実測）。",
                "集計窓に合わせて interval_ms を明示"
                "する。10秒が意図通りなら抑制設定に"
                "理由を残す。",
                VECTOR_AGGREGATE_2030
                + "（interval_ms）／"
                + OWN_MEASUREMENT_2030_V,
                VECTOR_APPLIES, c.label))
        if c.kind == "sink" and ctype == "gcp_cloud_storage" \
                and (c.get("api_key") or "").strip():
            has_creds = bool(
                (c.get("credentials_path") or "").strip())
            f.append(Finding(
                "V158", "low" if has_creds else "medium",
                "gcp_cloud_storage api_key は認証に"
                "使われない",
                "api_key が設定されているが、GCS は API"
                "キー認証をサポートせず、この値は認証に"
                "使われない（公式 deprecations）。"
                + ("credentials_path 併記があるため実害は"
                   "小さいが、誤解を招く設定が残る。"
                   if has_creds else
                   "credentials_path も無いため、実際は "
                   "ADC／メタデータサーバの別IDで書くか、"
                   "認証情報なしで失敗する。")
                + "validate は通る（0.64.0 実測）。",
                "api_key を削除し、credentials_path か "
                "ADC（GOOGLE_APPLICATION_CREDENTIALS 等）"
                "で認証する。",
                VECTOR_GCS_2030 + "（api_key）／"
                "https://vector.dev/deprecations/／"
                + OWN_MEASUREMENT_2030_V,
                VECTOR_APPLIES, c.label))
    return f


# --- 2026-12-25 20:30 session rules (F223-F229) ---
# Measured on Fluent Bit 5.2.2 --dry-run: websocket,
# arvancloud_cloudlogs, udp, gcs, azure_kusto and
# prometheus_remote_write all pass without the keys below;
# kafka-rest crashes (exit 134, as in F170). Host defaults
# are the official docs defaults (plugin help shows empty
# host / port 0, so the docs value is what the HTTP client
# layer falls back to). Rejected: arvancloud (old name) is
# not a plugin in 5.2.2; collectd listen/port is a weak
#提示型 signal already partly covered by F169.
OWN_MEASUREMENT_2030_F = ("自社実測（2026-12-25、Fluent Bit "
                          "5.2.2 実バイナリ再現）")
FLUENT_WEBSOCKET_2030 = ("https://docs.fluentbit.io/manual/"
                         "data-pipeline/outputs/websocket")
FLUENT_ARVAN_2030 = ("https://docs.fluentbit.io/manual/"
                     "data-pipeline/outputs/"
                     "arvancloud_cloudlogs")
FLUENT_PRW_2030 = ("https://docs.fluentbit.io/manual/"
                   "data-pipeline/outputs/"
                   "prometheus-remote-write")
FLUENT_KAFKA_REST_2030 = ("https://docs.fluentbit.io/manual/"
                          "data-pipeline/outputs/"
                          "kafka-rest-proxy")
FLUENT_UDP_2030 = ("https://docs.fluentbit.io/manual/"
                   "data-pipeline/outputs/udp")
FLUENT_GCS_2030 = ("https://docs.fluentbit.io/manual/"
                   "data-pipeline/outputs/gcs")
FLUENT_KUSTO_2030 = ("https://docs.fluentbit.io/manual/"
                     "data-pipeline/outputs/azure_kusto")

_F2030_HOST_RULES = (
    ("websocket", "F223", "127.0.0.1:80",
     FLUENT_WEBSOCKET_2030, ""),
    ("prometheus_remote_write", "F225", "127.0.0.1:80",
     FLUENT_PRW_2030,
     "uri 未設定だと POST 先パスも既定になる。"),
    ("kafka-rest", "F226", "127.0.0.1:8082",
     FLUENT_KAFKA_REST_2030,
     "--dry-run はクラッシュした（5.2.2 実測、"
     "exit 134）。topic 既定は F170。"),
    ("kafka_rest", "F226", "127.0.0.1:8082",
     FLUENT_KAFKA_REST_2030,
     "--dry-run はクラッシュした（5.2.2 実測、"
     "exit 134）。topic 既定は F170。"),
    ("udp", "F227", "127.0.0.1:5170", FLUENT_UDP_2030,
     "UDP は到達確認がなく、宛先不在でも送信成功"
     "扱いになり得る。"),
)


def _f223_f229_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        if c.kind != "output":
            continue
        name = (c.get("name") or "").strip().lower()
        for plugin, rule, dest, doc, note in _F2030_HOST_RULES:
            if name == plugin \
                    and not (c.get("host") or "").strip():
                f.append(Finding(
                    rule, "medium",
                    plugin + " 出力 host 未設定で既定 "
                    + dest + " へ送る",
                    "host 未設定。公式既定は " + dest
                    + " で、意図した宛先へ届かず再試行"
                    "枯渇で消えるか、ローカルの別サービス"
                    "へ誤配送される。" + note
                    + ("--dry-run は通る（5.2.2 実測）。"
                       if "クラッシュ" not in note else ""),
                    "host に宛先を明示する。ローカル宛が"
                    "意図通りなら抑制設定に理由を残す。",
                    doc + "（host）／" + OWN_MEASUREMENT_2030_F,
                    FLUENT_APPLIES, c.label))
        if name == "arvancloud_cloudlogs" \
                and not (c.get("apikey") or "").strip():
            f.append(Finding(
                "F224", "medium",
                "arvancloud_cloudlogs apikey 未設定で"
                "認証不可",
                "apikey 未設定（公式 Required、既定 "
                "none）。宛先は固定エンドポイントのため"
                "認証なしでは 401/403 で再送されず消える。"
                "log_type 未設定だと全レコードが既定 "
                "fluentbit 種別に集約される点も併せて"
                "確認する。--dry-run は通る（5.2.2 実測）。",
                "apikey を明示する（秘密情報は環境変数"
                "参照）。log_type も用途に合わせて明示"
                "する。",
                FLUENT_ARVAN_2030 + "（apikey / log_type）／"
                + OWN_MEASUREMENT_2030_F,
                FLUENT_APPLIES, c.label))
        if name == "gcs" \
                and not (c.get("bucket") or "").strip():
            f.append(Finding(
                "F228", "medium",
                "gcs bucket 未設定で保存先がない",
                "bucket 未設定（公式既定 none。Fluent Bit "
                "はバケットを作成しない）。アップロード"
                "先が確定せず、store_dir（F190）に滞留"
                "して破棄される。--dry-run は通る"
                "（5.2.2 実測）。",
                "bucket に保存先バケットを明示する。",
                FLUENT_GCS_2030 + "（bucket）／"
                + OWN_MEASUREMENT_2030_F,
                FLUENT_APPLIES, c.label))
        if name == "azure_kusto":
            missing = [k for k in ("ingestion_endpoint",
                                   "database_name",
                                   "table_name")
                       if not (c.get(k) or "").strip()]
            if missing:
                f.append(Finding(
                    "F229", "medium",
                    "azure_kusto " + " / ".join(missing)
                    + " 未設定で宛先が確定しない",
                    " / ".join(missing) + " が未設定"
                    "（公式既定 none）。Kusto の取り込み"
                    "先クラスタ／データベース／テーブルが"
                    "設定から確定できない。--dry-run は"
                    "通る（5.2.2 実測）。log_key 既定は "
                    "F131、mapping は F172。",
                    "ingestion_endpoint / database_name / "
                    "table_name を明示する。",
                    FLUENT_KUSTO_2030
                    + "（ingestion_endpoint / database_name"
                    " / table_name）／"
                    + OWN_MEASUREMENT_2030_F,
                    FLUENT_APPLIES, c.label))
    return f



# --- 2026-12-25 21:30 session rules (V159-V161) ---
# Measured on Vector 0.64.0 with a local fake MQTT broker:
# the mqtt source CONNECTs with clean_session=false and
# SUBSCRIBEs at QoS 1, but without client_id it generates a
# random client id per start (vectorSourceXXXXXX, differed
# across two runs), so the broker-side persistent session
# queue is orphaned on every restart. There is no
# quality_of_service / clean_session option on the source
# (validate exit 78 unknown field). nats source without
# jetstream validates (connection_name is required);
# core NATS has no persistence. internal_metrics schema:
# emit_incremental defaults false and its description says
# datadog_metrics drops the first value of each series.
# Rejected as already covered / not silent: kafka source
# group_id is required (validate exit 78), most parallel-
# research candidates (V019/V028/V035/V044/V045/V053/V054/
# V063/V071/V081/V082, F004/F009/F013/F046/F066/F171/F178/
# F184) already have rules.
OWN_MEASUREMENT_2130_V = ("自社実測（2026-12-25、Vector 0.64.0 "
                          "実バイナリ再現）")
VECTOR_MQTT_2130 = ("https://vector.dev/docs/reference/"
                    "configuration/sources/mqtt/")
VECTOR_NATS_2130 = ("https://vector.dev/docs/reference/"
                    "configuration/sources/nats/")
VECTOR_IM_2130 = ("https://vector.dev/docs/reference/"
                  "configuration/sources/internal_metrics/")


def _v159_v161_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    has_dd_metrics = any(
        c.kind == "sink"
        and (c.get("type") or "").strip().strip("\"'").lower()
        == "datadog_metrics" for c in comps)
    for c in comps:
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        if c.kind == "source" and ctype == "mqtt" \
                and not (c.get("client_id") or "").strip():
            f.append(Finding(
                "V159", "medium",
                "mqtt source client_id 未設定で再起動のたびに"
                "セッションが孤立する",
                "client_id 未設定。Vector 0.64.0 は "
                "clean_session=false・購読 QoS 1 で接続する"
                "（ローカル偽ブローカーで実測）が、client_id "
                "は起動ごとにランダム生成されるため、停止中に"
                "ブローカーが旧セッションへ溜めた QoS 1 "
                "メッセージは再起動後に受け取れず消える。"
                "source 側に quality_of_service / "
                "clean_session の設定項目自体が無い。",
                "client_id にデプロイごとに安定した一意な値を"
                "明示する（複数レプリカで共有すると互いを"
                "蹴り合うためレプリカごとに分ける）。揮発で"
                "よい用途なら抑制設定に理由を残す。",
                VECTOR_MQTT_2130 + "（client_id）／"
                + OWN_MEASUREMENT_2130_V,
                VECTOR_APPLIES, c.label))
        if c.kind == "source" and ctype == "nats":
            has_js = any(k == "jetstream" or
                         k.startswith("jetstream.")
                         for k in c.props)
            if not has_js:
                f.append(Finding(
                    "V160", "low",
                    "nats source JetStream なしは停止中の"
                    "メッセージが消える",
                    "jetstream 未設定のコア NATS 購読は永続化"
                    "されず、Vector 停止・再接続中に publish "
                    "された分は届かない（validate は通る、"
                    "0.64.0 実測）。queue group は負荷分散で"
                    "あって永続化ではない。",
                    "欠落が困るなら jetstream を有効化し、"
                    "stream / consumer を明示する。揮発でよい"
                    "メトリクス等なら抑制設定に理由を残す。",
                    VECTOR_NATS_2130 + "（jetstream）／"
                    + OWN_MEASUREMENT_2130_V,
                    VECTOR_APPLIES, c.label))
        if c.kind == "source" and ctype == "internal_metrics" \
                and has_dd_metrics \
                and not _truthy(c.get("emit_incremental")
                                or ""):
            f.append(Finding(
                "V161", "low",
                "internal_metrics emit_incremental 無効＋"
                "datadog_metrics で各系列の初回値が落ちる",
                "emit_incremental 未設定（既定 false）の"
                "絶対値を datadog_metrics へ送ると、増分変換"
                "のため各系列の最初の値が破棄される（公式"
                "スキーマ明記）。再起動のたびに初回サンプル"
                "が欠ける。validate は通る（0.64.0 実測）。",
                "emit_incremental: true にするか、初回欠落が"
                "許容範囲なら抑制設定に理由を残す。",
                VECTOR_IM_2130 + "（emit_incremental）／"
                + OWN_MEASUREMENT_2130_V,
                VECTOR_APPLIES, c.label))
    return f


# --- 2026-12-25 21:30 session rules (F230-F235) ---
# Measured on Fluent Bit 5.2.2: plugin help defaults
# k8s-logging.exclude / k8s-logging.parser false,
# file mkdir false, s3 file_delivery_attempt_limit 1,
# loki auto_kubernetes_labels false; --dry-run passes all
# shapes below. Runtime: dummy -> file with a nonexistent
# Path dir errors "error opening" and writes nothing;
# dummy -> file with no Path/File writes ./<tag> in the
# working directory. Rejected as already covered: tail
# long lines / DB (F004/F009/F013), parser reserve_data
# (F046), kafka group_id (F066), es suppress_type_name
# (F171), s3 store_dir (F184), loki labels (F178),
# null output (F010).
OWN_MEASUREMENT_2130_F = ("自社実測（2026-12-25、Fluent Bit "
                          "5.2.2 実バイナリ再現）")
FLUENT_K8S_2130 = ("https://docs.fluentbit.io/manual/"
                   "pipeline/filters/kubernetes")
FLUENT_FILE_2130 = ("https://docs.fluentbit.io/manual/"
                    "pipeline/outputs/file")
FLUENT_S3_2130 = ("https://docs.fluentbit.io/manual/"
                  "pipeline/outputs/s3")
FLUENT_LOKI_2130 = ("https://docs.fluentbit.io/manual/"
                    "pipeline/outputs/loki")


def _f230_f235_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        name = (c.get("name") or "").strip().lower()
        if c.kind == "filter" and name == "kubernetes":
            if _truthy(c.get("k8s-logging.exclude") or ""):
                f.append(Finding(
                    "F230", "low",
                    "kubernetes K8S-Logging.Exclude 有効で Pod "
                    "側アノテーションが収集を止められる",
                    "K8S-Logging.Exclude が有効。Pod に "
                    "fluentbit.io/exclude: \"true\" "
                    "アノテーションが付くと、その Pod のログは"
                    "収集対象から外れる（既定 off、5.2.2 "
                    "help 実測）。Helm chart 既定で有効化され"
                    "ている構成では、アプリ側の付け忘れ・"
                    "コピペで監査ログまで静かに消えうる。",
                    "除外を許す範囲を把握し、必須ログの Pod "
                    "にアノテーションが付かない運用にする。"
                    "意図的なら抑制設定に理由を残す。",
                    FLUENT_K8S_2130
                    + "（k8s-logging.exclude）／"
                    + OWN_MEASUREMENT_2130_F,
                    FLUENT_APPLIES, c.label))
            if _truthy(c.get("k8s-logging.parser") or ""):
                f.append(Finding(
                    "F231", "low",
                    "kubernetes K8S-Logging.Parser 有効で Pod "
                    "側がパーサを選べる",
                    "K8S-Logging.Parser が有効。Pod の "
                    "fluentbit.io/parser アノテーションで"
                    "適用パーサが決まるため、誤ったパーサ名・"
                    "形式違いでフィールド化に失敗し、構造化"
                    "フィールドが欠けたまま流れる（既定 off、"
                    "5.2.2 help 実測）。",
                    "許可するパーサ名を運用で固定し、"
                    "アノテーションの付け間違いを検知できる"
                    "ようにする。意図的なら抑制設定に理由を"
                    "残す。",
                    FLUENT_K8S_2130
                    + "（k8s-logging.parser）／"
                    + OWN_MEASUREMENT_2130_F,
                    FLUENT_APPLIES, c.label))
        if c.kind != "output":
            continue
        if name == "file":
            path = (c.get("path") or "").strip()
            file_ = (c.get("file") or "").strip()
            if path and not _truthy(c.get("mkdir") or ""):
                f.append(Finding(
                    "F232", "low",
                    "file 出力 mkdir 無効で Path ディレクトリ"
                    "が無いと書けない",
                    "Path が設定されているが mkdir は無効"
                    "（既定 off、5.2.2 help 実測）。"
                    "ディレクトリが存在しない環境では "
                    "--dry-run は通るのに実行時に error "
                    "opening で書けず、再試行枯渇で消える"
                    "（実測）。",
                    "mkdir On にするか、デプロイ側で "
                    "Path ディレクトリの存在を保証する。",
                    FLUENT_FILE_2130 + "（path / mkdir）／"
                    + OWN_MEASUREMENT_2130_F,
                    FLUENT_APPLIES, c.label))
            if not path and not file_:
                f.append(Finding(
                    "F235", "low",
                    "file 出力 Path/File 未設定で作業"
                    "ディレクトリのタグ名ファイルへ書く",
                    "Path も File も未設定。作業ディレクトリ"
                    "直下にタグ名のファイルが作られる"
                    "（5.2.2 実測: Tag app.logs で ./app.logs）。"
                    "意図した保存先でない場所に溜まり、"
                    "ローテーション・回収の対象から外れて"
                    "実質失われる。",
                    "Path と File を明示する。作業"
                    "ディレクトリ宛が意図通りなら抑制設定に"
                    "理由を残す。",
                    FLUENT_FILE_2130 + "（path / file）／"
                    + OWN_MEASUREMENT_2130_F,
                    FLUENT_APPLIES, c.label))
        if name == "s3" and not (
                c.get("file_delivery_attempt_limit")
                or "").strip():
            f.append(Finding(
                "F233", "low",
                "s3 file_delivery_attempt_limit 未設定で"
                "ファイル配送は1回だけ試行",
                "file_delivery_attempt_limit 未設定"
                "（既定 1、5.2.2 help 実測）。通常の "
                "retry_limit とは別系統のファイル配送で、"
                "一時的なアップロード失敗でも再試行されず"
                "そのファイル分が欠ける。--dry-run は通る。",
                "file_delivery_attempt_limit を 2 以上に"
                "明示する。1回でよいなら抑制設定に理由を"
                "残す。",
                FLUENT_S3_2130
                + "（file_delivery_attempt_limit）／"
                + OWN_MEASUREMENT_2130_F,
                FLUENT_APPLIES, c.label))
        if name == "loki" and _truthy(
                c.get("auto_kubernetes_labels") or ""):
            f.append(Finding(
                "F234", "low",
                "loki auto_kubernetes_labels 有効で全 "
                "Kubernetes ラベルがストリームラベル化",
                "auto_kubernetes_labels が有効（既定 "
                "false、5.2.2 help 実測）。Pod の全ラベルが "
                "Loki ストリームラベルになり、"
                "カーディナリティ爆発で取り込み上限に"
                "当たって拒否・欠落しうる。",
                "label_keys で必要なラベルだけに絞る。"
                "ラベルが少ない環境で意図的なら抑制設定に"
                "理由を残す。",
                FLUENT_LOKI_2130
                + "（auto_kubernetes_labels）／"
                + OWN_MEASUREMENT_2130_F,
                FLUENT_APPLIES, c.label))
    return f


# --- 2026-12-25 22:30 session rules (V162) ---
# Measured on Vector 0.64.0: exec source mode=streaming whose
# command prints one line and exits; Vector kept running
# (other source kept delivering, no WARN/ERROR about the
# exec command, no restart), so that input silently stops.
# Rejected as already covered: dedupe low-cardinality match
# (V019), journald current_boot_only (V055), kafka
# auto_offset_reset (V054), loki out_of_order_action (V021),
# filename_append_uuid (V026), tag_cardinality_limit scope
# note (V038), es id_key (V053), read_from=end (V052).
OWN_MEASUREMENT_2230_V = ("自社実測（2026-12-25、Vector 0.64.0 "
                          "実バイナリ再現）")
VECTOR_EXEC_2230 = ("https://vector.dev/docs/reference/"
                    "configuration/sources/exec/")


def _v162_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        mode = (c.get("mode") or "").strip().strip("\"'").lower()
        if c.kind == "source" and ctype == "exec" \
                and mode == "streaming":
            f.append(Finding(
                "V162", "low",
                "exec source streaming はコマンド終了後に"
                "再起動されず入力だけ止まる",
                "mode: streaming の収集コマンドが終了しても"
                "Vector は再起動せず、他 source が生きて"
                "いればプロセス自体は正常に見えたまま"
                "この入力だけが止まる（0.64.0 実測: 1行"
                "出して終了するコマンドで警告なし・他 "
                "source は配送継続）。",
                "コマンド側で再起動ループを持つか、"
                "scheduled モード＋interval にするか、"
                "exec の終了を監視・アラートする。",
                VECTOR_EXEC_2230 + "（mode）／"
                + OWN_MEASUREMENT_2230_V,
                VECTOR_APPLIES, c.label))
    return f


# --- 2026-12-25 22:30 session rules (F236-F243) ---
# Measured on Fluent Bit 5.2.2: plugin help defaults
# vivo stream_queue_size 20M, skywalking svc_name sw-service
# / svc_inst_name fluent-bit, elasticsearch input hostname
# localhost, collectd listen 0.0.0.0, statsd metrics off;
# --dry-run passes every shape below. Runtime: health
# without Host fails init (exit 255) despite dry-run pass;
# prometheus_textfile with a non-matching glob keeps
# fluentbit_textfile_scrape_error=0 and collects nothing.
# Rejected: splunk input tag derivation (measured tag was
# splunk.0, not services_collector), most Vector candidates
# already covered (see V162 note).
OWN_MEASUREMENT_2230_F = ("自社実測（2026-12-25、Fluent Bit "
                          "5.2.2 実バイナリ再現）")
FLUENT_VIVO_2230 = ("https://docs.fluentbit.io/manual/"
                    "data-pipeline/outputs/vivo-exporter")
FLUENT_PTF_2230 = ("https://docs.fluentbit.io/manual/"
                   "data-pipeline/inputs/prometheus-textfile")
FLUENT_HEALTH_2230 = ("https://docs.fluentbit.io/manual/"
                      "data-pipeline/inputs/health")
FLUENT_ESIN_2230 = ("https://docs.fluentbit.io/manual/"
                    "data-pipeline/inputs/elasticsearch")
FLUENT_SKY_2230 = ("https://docs.fluentbit.io/manual/"
                   "data-pipeline/outputs/skywalking")
FLUENT_COLLECTD_2230 = ("https://docs.fluentbit.io/manual/"
                        "data-pipeline/inputs/collectd")
FLUENT_WS_2230 = ("https://docs.fluentbit.io/manual/"
                  "data-pipeline/outputs/websocket")
FLUENT_PRW_2230 = ("https://docs.fluentbit.io/manual/"
                   "data-pipeline/outputs/"
                   "prometheus-remote-write")


def _f236_f243_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    outputs = [c for c in comps if c.kind == "output"]
    for c in comps:
        name = (c.get("name") or "").strip().lower()
        def missing(*keys):
            return [k for k in keys
                    if not (c.get(k) or "").strip()]
        if c.kind == "output" and name == "vivo_exporter":
            sole = len(outputs) == 1
            f.append(Finding(
                "F236", "medium" if sole else "low",
                "vivo_exporter は揮発キューで閲覧者がいない"
                "間の分が消える",
                "vivo_exporter の flush 成功はローカル"
                "メモリキュー（stream_queue_size 既定 "
                "20M、5.2.2 help 実測）への投入に過ぎず、"
                "満杯時は最古分が追い出され、終了でも"
                "消える。" + ("唯一の OUTPUT のため、"
                "閲覧者がいない間のログは保存先なく"
                "消える。" if sole else
                "並行する保存先が無いタグ分は同様に消える。"),
                "保存が要る分は file / 外部 OUTPUT を"
                "併設し、vivo は閲覧用と割り切る。",
                FLUENT_VIVO_2230 + "（stream_queue_size）／"
                + OWN_MEASUREMENT_2230_F,
                FLUENT_APPLIES, c.label))
        if c.kind == "input" and name == "prometheus_textfile" \
                and missing("path"):
            f.append(Finding(
                "F237", "medium",
                "prometheus_textfile path 未設定で収集ゼロが"
                "正常に見える",
                "path 未設定でも --dry-run は通る（5.2.2 "
                "実測）。無一致 glob でも "
                "fluentbit_textfile_scrape_error は 0 の"
                "ままで何も収集されなかった（実測）ため、"
                "path の付け忘れ・typo は監視でも気づけない。",
                "path に実在する .prom ファイル／glob を"
                "明示し、収集系列数の変化も監視する。",
                FLUENT_PTF_2230 + "（path）／"
                + OWN_MEASUREMENT_2230_F,
                FLUENT_APPLIES, c.label))
        if c.kind == "input" and name == "health" \
                and missing("host", "port"):
            f.append(Finding(
                "F238", "medium",
                "health 入力 host/port 欠落で dry-run 通過後に"
                "初期化失敗する",
                "host / port が欠けていても --dry-run は"
                "通るが、実起動では no input 'Host' "
                "provided で初期化失敗し終了した（5.2.2 "
                "実測、exit 255）。監視用入力のつもりが"
                "プロセス全体を落とす。",
                "host と port の両方を明示する。",
                FLUENT_HEALTH_2230 + "（host / port）／"
                + OWN_MEASUREMENT_2230_F,
                FLUENT_APPLIES, c.label))
        if c.kind == "input" and name == "elasticsearch" \
                and missing("hostname"):
            f.append(Finding(
                "F239", "low",
                "elasticsearch 入力 hostname 未設定で"
                "sniffing 応答が localhost になる",
                "hostname 未設定（既定 localhost、5.2.2 "
                "help 実測）。sniffing で接続先を学ぶ "
                "Beats 等のクライアントは自分の "
                "localhost へ切り替わり、bulk が届かなく"
                "なる／別ノードへ誤配送しうる。",
                "hostname にクライアントから到達できる"
                "ホスト名／FQDN を明示する。",
                FLUENT_ESIN_2230 + "（hostname）／"
                + OWN_MEASUREMENT_2230_F,
                FLUENT_APPLIES, c.label))
        if c.kind == "output" and name == "skywalking" \
                and missing("host", "svc_name",
                            "svc_inst_name"):
            miss = missing("host", "svc_name",
                           "svc_inst_name")
            f.append(Finding(
                "F240", "low",
                "skywalking 宛先／サービス名の既定値で"
                "誤配送・集約される",
                " / ".join(miss) + " が未設定。svc_name "
                "既定 sw-service・svc_inst_name 既定 "
                "fluent-bit（5.2.2 help 実測）で全"
                "デプロイが同一サービスに集約され、"
                "host 未設定ではローカル既定宛になる。",
                "host / svc_name / svc_inst_name を"
                "デプロイごとに明示する。",
                FLUENT_SKY_2230
                + "（host / svc_name / svc_inst_name）／"
                + OWN_MEASUREMENT_2230_F,
                FLUENT_APPLIES, c.label))
        if c.kind == "input" and name == "collectd" \
                and missing("listen"):
            f.append(Finding(
                "F241", "low",
                "collectd 入力 listen 未設定で全 IF 待ち受け"
                "になる",
                "listen 未設定（既定 0.0.0.0、5.2.2 help "
                "実測）。送信側が特定 IF・別ポート前提"
                "だと受信ゼロのまま正常起動し、逆に"
                "意図しない送信元も受ける。",
                "listen と port を送信側と合わせて明示する。",
                FLUENT_COLLECTD_2230 + "（listen / port）／"
                + OWN_MEASUREMENT_2230_F,
                FLUENT_APPLIES, c.label))
        if c.kind == "output" and name == "websocket" \
                and missing("format"):
            f.append(Finding(
                "F242", "low",
                "websocket 出力 format 未設定で実効"
                "フォーマットが不明",
                "format 未設定（help 既定は default 表記、"
                "5.2.2 実測）。公式例は format: json "
                "明示が前提で、JSON 前提の受信側が"
                "解釈できないペイロードを破棄しうる。",
                "format を受信側と合わせて明示する"
                "（通常は json）。",
                FLUENT_WS_2230 + "（format）／"
                + OWN_MEASUREMENT_2230_F,
                FLUENT_APPLIES, c.label))
        if c.kind == "output" \
                and name == "prometheus_remote_write" \
                and missing("uri"):
            f.append(Finding(
                "F243", "low",
                "prometheus_remote_write uri 未設定で"
                "POST 先が既定パスになる",
                "uri 未設定（help 既定は default 表記、"
                "5.2.2 実測）。/api/v1/write 等を前提と"
                "する受信側では 404 になり、4xx 破棄で"
                "メトリクスが消えうる。host 未設定は "
                "F225。",
                "uri に受信側の remote write パスを明示する。",
                FLUENT_PRW_2230 + "（uri）／"
                + OWN_MEASUREMENT_2230_F,
                FLUENT_APPLIES, c.label))
    return f


# --- 2026-12-25 23:30 session rules (V163) ---
# Measured on Vector 0.64.0: aws_sqs delete_message=false
# validates clean; generate-schema default is true and the
# description itself frames false as a debugging/setup aid.
# Undeleted messages become visible again after the
# visibility timeout and are redelivered (duplicates, and
# eventually DLQ), so a debug leftover silently multiplies
# downstream records. Rejected this session: udp
# raw_message_key (already F136), prometheus_remote_write
# stale expiration (no such config option in 5.2.2 help),
# most parallel-research candidates already covered
# (V011/V022 bool shorthand, V051 ${VAR}, V013 exclusive
# route, V042 window, V045 reduce, V019/V044 throttle,
# V034 batch timeout, F046 reserve_data, F060/F109
# allowlist, F025 acks=0, F183 topic_key).
OWN_MEASUREMENT_2330_V = ("自社実測（2026-12-25、Vector 0.64.0 "
                          "validate／generate-schema）")
VECTOR_SQS_2330 = ("https://vector.dev/docs/reference/"
                   "configuration/sources/aws_sqs/")


def _v163_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        delete = (c.get("delete_message") or "").strip() \
            .strip("\"'").lower()
        if c.kind == "source" and ctype == "aws_sqs" \
                and delete == "false":
            f.append(Finding(
                "V163", "medium",
                "aws_sqs delete_message=false で処理済み"
                "メッセージが再配信され続ける",
                "delete_message=false（既定 true、0.64.0 "
                "generate-schema 実測。公式説明もデバッグ／"
                "初期設定用と明記）。処理後もメッセージが"
                "削除されず、可視性タイムアウト後に再配信"
                "されて下流で重複し、最終的に DLQ へ移る。"
                "validate は無警告で通る（実測）。",
                "delete_message を外す（既定 true）か true "
                "にする。デバッグで意図的に残すなら抑制設定"
                "に理由と期限を残す。",
                VECTOR_SQS_2330 + "（delete_message）／"
                + OWN_MEASUREMENT_2330_V,
                VECTOR_APPLIES, c.label))
    return f


# --- 2026-12-25 23:30 session rules (F244-F250) ---
# Measured on Fluent Bit 5.2.2, local only: statsd input
# with metrics off (the help default) feeding only
# prometheus_exporter produced no series and no warning,
# metrics on produced the series; dummy log input feeding
# only prometheus_exporter / prometheus_remote_write
# produced nothing (no scrape series, no POST, no
# warning); cpu metrics input to stdout also produced
# nothing while file output converted metrics to records,
# so only the log->metrics-only direction is ruled here.
# record_modifier allowlist+remove_key dropped the whole
# record (allowlist alone delivered it). lua without
# script/code or call and wasm without path/function fail
# --dry-run (exit 1). health_check on with http_server off
# passes --dry-run and opens no listener. grep
# Logical_Op+Regex+Exclude passes --dry-run and the
# Exclude still drops (official manual calls the
# combination an error). rewrite_tag whose new tag matches
# its own Match is rejected at runtime with an emitter
# cycle error.
OWN_MEASUREMENT_2330_F = ("自社実測（2026-12-25、Fluent Bit "
                          "5.2.2 実バイナリ再現）")
FLUENT_STATSD_2330 = ("https://docs.fluentbit.io/manual/"
                      "data-pipeline/inputs/statsd")
FLUENT_PE_2330 = ("https://docs.fluentbit.io/manual/"
                  "data-pipeline/outputs/prometheus-exporter")
FLUENT_RM_2330 = ("https://docs.fluentbit.io/manual/"
                  "pipeline/filters/record-modifier")
FLUENT_LUA_2330 = ("https://docs.fluentbit.io/manual/"
                   "pipeline/filters/lua")
FLUENT_WASM_2330 = ("https://docs.fluentbit.io/manual/"
                    "pipeline/filters/wasm")
FLUENT_SVC_2330 = ("https://docs.fluentbit.io/manual/"
                   "administration/configuring-fluent-bit/"
                   "yaml/service-section")
FLUENT_GREP_2330 = ("https://docs.fluentbit.io/manual/"
                    "pipeline/filters/grep")
FLUENT_RWT_2330 = ("https://docs.fluentbit.io/manual/"
                   "pipeline/filters/rewrite-tag")
_METRICS_ONLY_OUTPUTS_2330 = frozenset({
    "prometheus_exporter", "prometheus_remote_write"})
_LOG_INPUTS_2330 = frozenset({
    "dummy", "tail", "syslog", "tcp", "udp", "http",
    "forward", "exec", "systemd", "docker", "winlog",
    "kafka", "mqtt", "splunk", "elasticsearch", "stdin"})


def _f244_f250_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    inputs = [c for c in comps if c.kind == "input"]
    outputs = [c for c in comps if c.kind == "output"]
    filters = [c for c in comps if c.kind == "filter"]
    service = next((c for c in comps if c.kind == "service"),
                   None)

    def name_of(c):
        return (c.get("name") or "").strip().lower()

    def match_state(out, tag):
        """True definite match, False definite no-match,
        None unknown (placeholder / missing Match)."""
        match = (out.get("match") or "").strip().strip("\"'")
        regex = (out.get("match_regex") or "").strip() \
            .strip("\"'")
        if not match and not regex:
            return None
        states = []
        if match:
            if _is_placeholder(match):
                states.append(None)
            elif tag:
                states.append(_glob_intersects(match, tag))
            else:
                states.append(match == "*")
        if regex:
            if _is_placeholder(regex) or not tag \
                    or "*" in tag:
                states.append(None)
            else:
                try:
                    states.append(
                        re.search(regex, tag) is not None)
                except re.error:
                    states.append(None)
        if True in states:
            return True
        if None in states:
            return None
        return False

    # F244/F245: signal-type mismatch into metrics-only
    # outputs. Conservative: skip when rewrite_tag can
    # retag or processors can convert, and require a
    # definite metrics-only match with no definite or
    # unknown log-capable match.
    retag = any(name_of(c) == "rewrite_tag" for c in filters)
    processors = any(
        any(k.startswith("processors") for k in c.props)
        for c in comps)
    if outputs and not retag and not processors:
        for c in inputs:
            iname = name_of(c)
            tag = (c.get("tag") or "").strip().strip("\"'")
            if _is_placeholder(tag):
                continue
            metrics_hit = any(
                name_of(o) in _METRICS_ONLY_OUTPUTS_2330
                and match_state(o, tag) is True
                for o in outputs)
            log_hit = any(
                name_of(o) not in _METRICS_ONLY_OUTPUTS_2330
                and match_state(o, tag) is not False
                for o in outputs)
            if not metrics_hit or log_hit:
                continue
            if iname == "statsd" and not _truthy(
                    c.get("metrics") or ""):
                f.append(Finding(
                    "F244", "medium",
                    "statsd metrics 未有効のままメトリクス"
                    "専用 OUTPUT だけに届いている",
                    "statsd 入力の metrics は既定 off"
                    "（5.2.2 help 実測）でイベントはログ型に"
                    "なる。行き先が prometheus_exporter / "
                    "prometheus_remote_write 等のメトリクス"
                    "専用 OUTPUT だけだと、系列は一切出ず"
                    "警告も出ない（5.2.2 実測: metrics off "
                    "で scrape に系列なし、on で出現）。",
                    "statsd 入力に Metrics On を付けるか、"
                    "ログ型のまま受ける OUTPUT を併設する。",
                    FLUENT_STATSD_2330 + "（metrics）／"
                    + OWN_MEASUREMENT_2330_F,
                    FLUENT_APPLIES, c.label))
            elif iname in _LOG_INPUTS_2330:
                f.append(Finding(
                    "F245", "medium",
                    "ログ入力の行き先がメトリクス専用 "
                    "OUTPUT だけで全件消える",
                    f"{iname} 入力はログ型イベントを出すが、"
                    "一致する OUTPUT が prometheus_exporter"
                    " / prometheus_remote_write 等の"
                    "メトリクス専用だけのため、ログは"
                    "配送されず警告も出ない（5.2.2 実測: "
                    "dummy→prometheus_exporter は scrape "
                    "系列なし、dummy→prometheus_remote_"
                    "write は POST なし）。",
                    "ログを受ける OUTPUT を併設するか、"
                    "Match を分けてメトリクス入力だけを"
                    "メトリクス専用 OUTPUT へ向ける。",
                    FLUENT_PE_2330 + "／"
                    + OWN_MEASUREMENT_2330_F,
                    FLUENT_APPLIES, c.label))

    for c in filters:
        fname = name_of(c)
        if fname == "record_modifier":
            allow = _prop_values(c, "allowlist_key",
                                 "whitelist_key")
            remove = _prop_values(c, "remove_key")
            if allow and remove:
                f.append(Finding(
                    "F246", "high",
                    "record_modifier allowlist_key と "
                    "remove_key の併用でレコード全体が消える",
                    "allowlist_key と remove_key は公式に"
                    "排他とされる組み合わせ。5.2.2 実測では"
                    "--dry-run は通るが、allowlist 単独では"
                    "届いたレコードが併用時は1件も届か"
                    "なかった（フィールド削減ではなく全件"
                    "消失）。",
                    "allowlist_key だけで残すキーを決めるか、"
                    "remove_key だけで落とすキーを決める。"
                    "併用しない。",
                    FLUENT_RM_2330 + "（allowlist_key / "
                    "remove_key）／" + OWN_MEASUREMENT_2330_F,
                    FLUENT_APPLIES, c.label))
        if fname == "lua":
            has_code = bool((c.get("script") or "").strip()
                            or (c.get("code") or "").strip())
            has_call = bool((c.get("call") or "").strip())
            if not has_code or not has_call:
                miss = []
                if not has_code:
                    miss.append("script / code")
                if not has_call:
                    miss.append("call")
                f.append(Finding(
                    "F247", "medium",
                    "lua フィルタの必須項目欠落で起動失敗する",
                    " / ".join(miss) + " が未設定。5.2.2 "
                    "実測では --dry-run の時点で filter "
                    "cannot be loaded となり終了コード1で"
                    "起動しない（パイプライン全体が止まる）。",
                    "script か code と、呼び出す関数名 call "
                    "の両方を明示する。",
                    FLUENT_LUA_2330 + "（script / code / "
                    "call）／" + OWN_MEASUREMENT_2330_F,
                    FLUENT_APPLIES, c.label))
        if fname == "wasm":
            miss = [k for k in ("wasm_path", "function_name")
                    if not (c.get(k) or "").strip()]
            if miss:
                f.append(Finding(
                    "F247", "medium",
                    "wasm フィルタの必須項目欠落で起動失敗する",
                    " / ".join(miss) + " が未設定。5.2.2 "
                    "実測では --dry-run の時点で初期化に"
                    "失敗し終了コード1で起動しない"
                    "（パイプライン全体が止まる）。",
                    "WASM_Path と Function_Name の両方を"
                    "明示する。",
                    FLUENT_WASM_2330 + "（WASM_Path / "
                    "Function_Name）／"
                    + OWN_MEASUREMENT_2330_F,
                    FLUENT_APPLIES, c.label))
        if fname == "grep" and (c.get("logical_op")
                                or "").strip():
            if _prop_values(c, "regex") \
                    and _prop_values(c, "exclude"):
                f.append(Finding(
                    "F249", "low",
                    "grep Logical_Op と Regex / Exclude "
                    "併用の実効条件が公式と食い違う",
                    "公式は Logical_Op 設定時の Regex と "
                    "Exclude 併用をエラーとするが、5.2.2 "
                    "実測では --dry-run は通り、Exclude に"
                    "一致したレコードは Regex 一致でも"
                    "落とされた。意図した論理条件になって"
                    "いない可能性がある。",
                    "Logical_Op を使うなら Regex だけに"
                    "寄せるか、Exclude を外して条件を"
                    "明示し直す。",
                    FLUENT_GREP_2330 + "（Logical_Op）／"
                    + OWN_MEASUREMENT_2330_F,
                    FLUENT_APPLIES, c.label))
        if fname == "rewrite_tag":
            match = (c.get("match") or "").strip() \
                .strip("\"'")
            regex = (c.get("match_regex") or "").strip() \
                .strip("\"'")
            for raw in _prop_values(c, "rule"):
                parts = raw.split()
                if len(parts) < 3:
                    continue
                new_tag = parts[2].strip("\"'")
                keep = len(parts) > 3 and _truthy(parts[3])
                if "$" in new_tag or "<" in new_tag \
                        or _is_placeholder(new_tag):
                    continue
                hit = False
                if match and not _is_placeholder(match):
                    hit = _glob_intersects(match, new_tag)
                if regex and not _is_placeholder(regex):
                    try:
                        hit = hit or re.search(
                            regex, new_tag) is not None
                    except re.error:
                        pass
                if hit:
                    f.append(Finding(
                        "F250",
                        "low" if keep else "medium",
                        "rewrite_tag の新タグが自フィルタの "
                        "Match に再一致して再発行が拒否される",
                        f"新タグ {new_tag} が自フィルタの "
                        "Match に一致する。5.2.2 実測では"
                        "emitter cycle detected エラーで"
                        "再発行が拒否され、"
                        + ("KEEP 有効のため元レコードだけが"
                           "残る。" if keep else
                           "KEEP 無効のため書き換え分は"
                           "届かず消える。"),
                        "新タグが自フィルタの Match に一致"
                        "しない接頭辞に変えるか、Match を"
                        "入力タグだけに絞る。",
                        FLUENT_RWT_2330 + "（Rule / Match）／"
                        + OWN_MEASUREMENT_2330_F,
                        FLUENT_APPLIES, c.label))
                    break

    if service is not None and _truthy(
            service.get("health_check") or "") \
            and not _truthy(service.get("http_server")
                            or ""):
        f.append(Finding(
            "F248", "low",
            "health_check 有効だが http_server 無効で"
            "ヘルスエンドポイントが開かない",
            "health_check は http_server 有効が前提"
            "（公式）。5.2.2 実測では http_server off の"
            "まま --dry-run は通り、起動しても"
            "ヘルスエンドポイントのポートは開かなかった"
            "ため、probe や監視が機能しないままログだけ"
            "流れる。",
            "HTTP_Server On と HTTP_Listen / HTTP_Port を"
            "明示するか、health_check を外す。",
            FLUENT_SVC_2330 + "（health_check / "
            "http_server）／" + OWN_MEASUREMENT_2330_F,
            FLUENT_APPLIES, service.label))
    return f



# --- 2026-12-26 00:30 session rules (V164-V168) ---
# Measured on Vector 0.64.0, local only: api.enabled with
# address 0.0.0.0:18686 validates and /health answers 200
# with no credentials; schema default address is
# 127.0.0.1:8686 and the schema itself warns the API has
# no authentication. api.playground / api.graphql are
# unknown fields (validate exit 78, expected enabled or
# address) -- the GraphQL API was removed in 0.55.
# aws_sqs visibility_timeout_secs=0 validates (schema
# default 300, minimum 0). memory enrichment ttl=5 with
# flush_interval=60 validates; schema ttl default 600,
# flush_interval makes writes visible only at that
# interval (default immediate), reload_behavior default
# clear-state. datadog_agent multiple_outputs=true with
# only .logs consumed validates with "has no consumers"
# warnings for metrics/traces/llmobs.
OWN_MEASUREMENT_0030_V = ("自社実測（2026-12-26、Vector 0.64.0 "
                          "validate／generate-schema／実起動）")
VECTOR_API_0030 = ("https://vector.dev/docs/reference/"
                   "configuration/api/")
VECTOR_SQS_0030 = ("https://vector.dev/docs/reference/"
                   "configuration/sources/aws_sqs/")
VECTOR_ENRICH_0030 = ("https://vector.dev/docs/reference/"
                      "configuration/enrichment-tables/memory/")
VECTOR_DD_0030 = ("https://vector.dev/docs/reference/"
                  "configuration/sources/datadog_agent/")


def _v164_v168_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        if c.kind == "api":
            legacy = [k for k in ("playground", "graphql")
                      if k in c.props]
            if legacy:
                f.append(Finding(
                    "V165", "medium",
                    "api." + " / api.".join(legacy)
                    + " は削除済み項目で起動が拒否される",
                    "api." + ", api.".join(legacy)
                    + " がある。GraphQL API は 0.55 で削除"
                    "され、0.64.0 実測では validate が "
                    "unknown field（expected enabled or "
                    "address）で終了コード78となり、"
                    "パイプライン全体が起動しない。"
                    "リロード時は旧設定のまま動き続け、"
                    "変更が反映されない形で静かに残る。",
                    "api.playground / api.graphql を削除する"
                    "（api は enabled と address のみ）。",
                    VECTOR_API_0030 + "／"
                    + OWN_MEASUREMENT_0030_V,
                    "Vector 0.55-0.64（実測）", c.label))
            address = (c.get("address") or "").strip() \
                .strip("\"'")
            host = address.rsplit(":", 1)[0].strip("[]") \
                if address else ""
            loopback = host in ("127.0.0.1", "::1",
                                "localhost")
            if _truthy(c.get("enabled") or "") \
                    and address and not loopback \
                    and not _is_placeholder(address):
                f.append(Finding(
                    "V164", "high",
                    "api が無認証のまま非ループバックに"
                    "公開されている",
                    f"api.enabled=true、address={address}。"
                    "Vector API には認証がなく（schema "
                    "自体が警告、既定は 127.0.0.1:8686）、"
                    "0.64.0 実測では 0.0.0.0 bind で "
                    "/health が認証なしに 200 を返した。"
                    "到達できる第三者は tap 相当で通過中"
                    "ログ本文を読める。",
                    "address を 127.0.0.1 に戻すか、到達"
                    "範囲をネットワーク側で隔離したうえで"
                    "理由を記録して抑制する。コンテナ外"
                    "公開が要る場合も公開範囲を最小にする。",
                    VECTOR_API_0030 + "（enabled / address）／"
                    + OWN_MEASUREMENT_0030_V,
                    VECTOR_APPLIES, c.label))
        ctype = (c.get("type") or "").strip().strip("\"'") \
            .lower()
        if c.kind == "source" and ctype in ("aws_sqs",
                                            "aws_s3"):
            raw = c.get("visibility_timeout_secs",
                        "sqs.visibility_timeout_secs")
            secs = _to_float(raw)
            if secs is not None and secs <= 30 \
                    and not _is_placeholder(raw):
                f.append(Finding(
                    "V166",
                    "medium" if secs == 0 else "low",
                    "visibility_timeout_secs が極小で"
                    "処理中に再配信される",
                    f"visibility_timeout_secs={secs:g}秒"
                    "（既定300秒、0.64.0 schema 実測。"
                    "0 でも validate は通る）。ack（削除）"
                    "前に可視性が切れると同じメッセージが"
                    "再配信されて下流で重複し、受信回数"
                    "上限で DLQ へ移ればパイプラインから"
                    "静かに消える。下流 batch / 再試行の"
                    "最悪時間より短いと常態化する。",
                    "visibility_timeout_secs を下流の"
                    "batch.timeout_secs＋再試行最悪時間"
                    "より長くする（通常は既定300秒以上）。",
                    VECTOR_SQS_0030
                    + "（visibility_timeout_secs）／"
                    + OWN_MEASUREMENT_0030_V,
                    VECTOR_APPLIES, c.label))
        if c.kind == "enrichment_table" \
                and ctype == "memory":
            ttl = _to_float(c.get("ttl"))
            flush = _to_float(c.get("flush_interval"))
            if ttl is not None and flush is not None \
                    and flush >= ttl and ttl > 0:
                f.append(Finding(
                    "V167", "medium",
                    "memory enrichment の flush_interval "
                    "が ttl 以上で書き込みが参照できない",
                    f"ttl={ttl:g}秒、flush_interval="
                    f"{flush:g}秒。flush_interval は書き"
                    "込みが参照可能になる間隔（既定は即時、"
                    "0.64.0 schema 実測）で、ttl（既定600秒）"
                    "以上だと可視化前に失効し、enrichment "
                    "参照が常にミスになる。validate は通る"
                    "（実測）。後段 filter がミスで落とす"
                    "構成ではログが静かに欠ける。",
                    "flush_interval を ttl より十分短く"
                    "するか外す（既定は即時可視化）。",
                    VECTOR_ENRICH_0030
                    + "（ttl / flush_interval）／"
                    + OWN_MEASUREMENT_0030_V,
                    VECTOR_APPLIES, c.label))
        if c.kind == "source" and ctype == "datadog_agent" \
                and _truthy(c.get("multiple_outputs")
                            or ""):
            name = c.label.split(".", 1)[-1]
            consumed = set()
            for other in comps:
                if other.kind in ("transform", "sink"):
                    for inp in _vector_inputs(other) or []:
                        inp = inp.strip().strip("\"'[]")
                        if inp == name:
                            consumed.update(
                                ("logs", "metrics",
                                 "traces", "llmobs"))
                        elif inp.startswith(name + "."):
                            consumed.add(
                                inp[len(name) + 1:])
            enabled_raw = c.get("enabled_data_types")
            enabled = [x.lower() for x in
                       _split_list_prop(enabled_raw)] \
                if enabled_raw else ["logs", "metrics",
                                     "traces", "llmobs"]
            disabled = [t for t in ("logs", "metrics",
                                    "traces", "llmobs",
                                    "apm_stats")
                        if _truthy(c.get("disable_" + t)
                                   or "")]
            effective = [t for t in enabled
                         if t not in disabled]
            missing = [t for t in effective
                       if t not in consumed]
            if missing and consumed:
                f.append(Finding(
                    "V168", "medium",
                    "datadog_agent multiple_outputs の"
                    "一部出力が未接続で破棄される",
                    "multiple_outputs=true で有効な型 "
                    + ", ".join(effective)
                    + " のうち " + ", ".join(missing)
                    + " を消費する transform / sink が"
                    "ない。0.64.0 実測では validate は "
                    "has no consumers の警告付きで通り、"
                    "未接続ポートのイベントは静かに捨て"
                    "られる。",
                    "未接続の型も接続するか、"
                    "enabled_data_types で受け付け自体を"
                    "止めて意図を明示する。",
                    VECTOR_DD_0030
                    + "（multiple_outputs）／"
                    + OWN_MEASUREMENT_0030_V,
                    VECTOR_APPLIES, c.label))
    return f

# --- 2026-12-26 02:30 session rule (V169) ---
# Vector 0.64.0 generate-schema (measured this session): memory
# enrichment ttl minimum is 0 (default 600) and max_byte_size
# minimum is 0 (default: no limit); the schema text states every
# insertion that would exceed max_byte_size is rejected, so
# max_byte_size=0 rejects all insertions and ttl=0 gives entries
# zero lifetime. `vector validate` accepts both (exit 0, measured).
# Runtime confirmed 2026-12-26 03:30 session (http_server
# writer -> enrichment_tables.cache.inputs, remap reader):
# control hit, max_byte_size=0 read MISS with no warning,
# and ttl=0 was still readable 1s after the write (ttl shown
# as 0) -- expiry happens at the next scan (scan_interval,
# default 30s), so ttl=0 retains only until that scan.
OWN_MEASUREMENT_0230_V = ("自社実測（2026-12-26、Vector 0.64.0 "
                          "generate-schema／validate）")
VECTOR_ENRICH_0230 = ("https://vector.dev/docs/reference/"
                      "configuration/enrichment-tables/memory/")


def _v169_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        is_memory = (
            (c.kind == "enrichment_table" and ctype == "memory")
            or (c.kind == "sink"
                and ctype == "memory_enrichment_table"))
        if not is_memory:
            continue
        bad = []
        ttl_raw = c.get("ttl")
        if _to_float(ttl_raw) == 0 \
                and not _is_placeholder(ttl_raw):
            bad.append("ttl=0（既定600秒）でエントリは次の"
                       "期限切れscan（scan_interval既定30秒）"
                       "で消える")
        max_raw = c.get("max_byte_size")
        if _to_float(max_raw) == 0 \
                and not _is_placeholder(max_raw):
            bad.append("max_byte_size=0（既定は無制限）で"
                       "全挿入が拒否される")
        if bad:
            f.append(Finding(
                "V169", "medium",
                "memory enrichment が ttl=0 / "
                "max_byte_size=0 で何も保持できない",
                "、".join(bad) + "。0.64.0 実測ではどちらも"
                "validate を通り（終了コード0）、"
                "max_byte_size=0 は書き込み後の参照が警告"
                "なしでミスになった。ttl=0 は書いた直後は"
                "読めるが次のscanで消えるため実質保持でき"
                "ない。後段 filter がミスで落とす構成では"
                "ログが静かに欠ける。",
                "ttl は想定保持期間（既定600秒）に、"
                "max_byte_size はエントリ総量より大きく"
                "設定するか、どちらも外して既定に戻す。",
                VECTOR_ENRICH_0230
                + "（ttl / max_byte_size）／"
                + OWN_MEASUREMENT_0230_V,
                VECTOR_APPLIES, c.label))
    return f



# --- 2026-12-26 00:30 session rules (F251-F253) ---
# Measured on Fluent Bit 5.2.2, local only:
# content_modifier action update/bogus passes --dry-run
# but real startup exits 255 (unknown action); valid
# actions measured: insert, upsert, delete, rename
# (value=new key), hash, extract (pattern required --
# without it startup exits 255). A metrics-signal
# processor on a dummy log input ran as a no-op (records
# delivered unchanged, no warning). hot_reload on with
# hot_reload.ensure_thread_safety off passes --dry-run
# and runs; the official service section warns disabling
# thread safety can cause instability. Rejected:
# streams_file SELECT shapes (stream processor init
# failed on both syntaxes tried here, syntax unverified),
# content_modifier insert on existing key (static audit
# cannot know key presence), service grace (F018 covers).
OWN_MEASUREMENT_0030_F = ("自社実測（2026-12-26、Fluent Bit "
                          "5.2.2 実バイナリ再現）")
FLUENT_CM_0030 = ("https://docs.fluentbit.io/manual/"
                  "pipeline/processors/content-modifier")
FLUENT_PROC_0030 = ("https://docs.fluentbit.io/manual/"
                    "pipeline/processors")
FLUENT_SVC_0030 = ("https://docs.fluentbit.io/manual/"
                   "administration/configuring-fluent-bit/"
                   "yaml/service-section")
_CM_ACTIONS_0030 = frozenset({
    "insert", "upsert", "delete", "rename", "hash",
    "extract", "convert"})
# Measured 2026-12-26 (10:30 session) on Fluent Bit 5.2.2:
# `action: convert` + converted_type int is valid and delivers
# (F251 used to flag it -- false positive, fixed here). The
# neighbouring value typos all pass --dry-run and fail real
# startup with exit 255: context `attribute` / `log_body` /
# `span_attributes` under logs: ("unknown logs context"),
# converted_type `float` / `integer` / `bool` ("unsupported
# converted_type"; valid string/boolean/int/double), convert
# without converted_type, and context otel_scope_name /
# otel_scope_version with a key other than name / version.
# Valid logs contexts measured: attributes, body, metadata,
# otel_resource_attributes, otel_scope_name,
# otel_scope_version, otel_scope_attributes,
# otel_log_attributes (case-insensitive).
_CM_LOG_CONTEXTS_1030 = frozenset({
    "attributes", "body", "metadata",
    "otel_resource_attributes", "otel_scope_name",
    "otel_scope_version", "otel_scope_attributes",
    "otel_log_attributes"})
_CM_CONVERTED_TYPES_1030 = frozenset({
    "string", "boolean", "int", "double"})
# Measured 2026-12-26 (11:30 session) on Fluent Bit 5.2.2:
# traces contexts span_name / span_kind / span_status /
# span_attributes start normally; attributes / body /
# metadata / otel_* under traces: fail startup (unknown
# traces context). Metrics contexts attributes / name /
# otel_resource_attributes / otel_scope_attributes /
# otel_scope_name (key must be name) start normally --
# despite the manual presenting content_modifier as
# logs/traces -- while metadata / otel_scope_version /
# otel_log_attributes / span_attributes / body under
# metrics: fail startup (unknown metrics context).
# Case-insensitive. All pass --dry-run.
_CM_TRACE_CONTEXTS_1130 = frozenset({
    "span_name", "span_kind", "span_status",
    "span_attributes"})
_CM_METRIC_CONTEXTS_1130 = frozenset({
    "attributes", "name", "otel_resource_attributes",
    "otel_scope_attributes", "otel_scope_name"})
_CM_CONTEXTS_1130 = {
    "logs": _CM_LOG_CONTEXTS_1030,
    "traces": _CM_TRACE_CONTEXTS_1130,
    "metrics": _CM_METRIC_CONTEXTS_1130}
_METRIC_INPUTS_0030 = frozenset({
    "cpu", "mem", "disk", "netif", "thermal",
    "node_exporter_metrics", "prometheus_scrape",
    "fluentbit_metrics", "process_exporter_metrics"})


def _f251_f253_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        raw_procs = c.props.get("_processors") or ""
        for entry_idx, entry in enumerate(
                raw_procs.split(";")):
            parts = [x for x in entry.split("|") if x]
            if not parts:
                continue
            pname = parts[0].strip().lower()
            if pname != "content_modifier":
                continue
            kv = {}
            for part in parts[1:]:
                if "=" in part:
                    k, v = part.split("=", 1)
                    kv.setdefault(k.strip().lower(),
                                  v.strip())
            action = kv.get("action", "").lower()
            if action and action not in _CM_ACTIONS_0030 \
                    and not _is_placeholder(action):
                f.append(Finding(
                    "F251", "medium",
                    "content_modifier の未知 action で"
                    "実起動が失敗する",
                    f"action={action} は有効な action"
                    "（insert / upsert / delete / rename / "
                    "hash / extract、5.2.2 実測）にない。"
                    "--dry-run は通るが実起動は unknown "
                    "action で終了コード255となり、"
                    "パイプライン全体が止まる。",
                    "action を有効な値に直す（上書きは "
                    "upsert、キー名変更は rename＋value）。",
                    FLUENT_CM_0030 + "（action）／"
                    + OWN_MEASUREMENT_0030_F,
                    FLUENT_APPLIES, c.label))
            elif action == "extract" \
                    and not kv.get("pattern"):
                f.append(Finding(
                    "F251", "medium",
                    "content_modifier extract に pattern "
                    "がなく実起動が失敗する",
                    "action=extract だが pattern がない。"
                    "5.2.2 実測では --dry-run は通るが"
                    "実起動は pattern required で終了"
                    "コード255となり、パイプライン全体"
                    "が止まる。",
                    "extract には正規表現 pattern を明示"
                    "する。",
                    FLUENT_CM_0030 + "（extract / pattern）／"
                    + OWN_MEASUREMENT_0030_F,
                    FLUENT_APPLIES, c.label))
            # F251 extension (2026-12-26 10:30): context /
            # converted_type value typos and convert without
            # converted_type -- same dry-run-passes,
            # startup-255 shape. Signal comes from the
            # parallel _processor_signals list; context is
            # only judged under logs: (the measured set),
            # other signals are left alone to avoid FPs.
            signals = [x.split(":", 1)[0].strip().lower()
                       for x in (c.props.get(
                           "_processor_signals") or "")
                       .split(";") if ":" in x]
            signal = (signals[entry_idx]
                      if entry_idx < len(signals) else "")
            context = kv.get("context", "").strip() \
                .strip("\"'").lower()
            valid_contexts = _CM_CONTEXTS_1130.get(signal)
            if valid_contexts is not None and context \
                    and context not in valid_contexts \
                    and not _is_placeholder(context):
                f.append(Finding(
                    "F251", "medium",
                    "content_modifier の context 値ミスで"
                    "実起動が失敗する（--dry-run は通る）",
                    f"context={context} は {signal} の正規値"
                    "（" + " / ".join(sorted(valid_contexts))
                    + "、大文字小文字不問）にない。5.2.2 "
                    "実測では信号種別に合わない context"
                    "（logs の span_attributes、traces の "
                    "body / attributes、metrics の "
                    "otel_scope_version 等）は --dry-run "
                    "成功だが実起動で unknown " + signal
                    + " context となり終了コード255で"
                    "パイプライン全体が止まった。metrics の"
                    "正規値に otel_scope_version が無い等の"
                    "非対称にも注意。",
                    "context をその信号種別の正規値に直す"
                    "（logs 本体は body、traces は "
                    "span_attributes、metrics は attributes "
                    "/ name）。",
                    FLUENT_CM_0030 + "（context）／"
                    + OWN_MEASUREMENT_1130,
                    FLUENT_APPLIES, c.label))
            scope_key = ({"otel_scope_name": "name",
                          "otel_scope_version": "version"}.get(
                              context)
                         if valid_contexts is not None
                         and context in valid_contexts
                         else None)
            cm_key = kv.get("key", "").strip().strip("\"'")
            if scope_key and cm_key \
                    and cm_key.lower() != scope_key \
                    and not _is_placeholder(cm_key):
                f.append(Finding(
                    "F251", "medium",
                    "content_modifier の otel_scope context "
                    "と key が食い違い実起動が失敗する",
                    f"context={context} では key は "
                    f"{scope_key} でなければならないが "
                    f"key={cm_key} になっている。5.2.2 "
                    "実測では --dry-run は通るが実起動で "
                    "requires the name of the key to be "
                    f"'{scope_key}' と終了コード255に"
                    "なった。",
                    f"key を {scope_key} にするか、context "
                    "を対象に合う値に直す。",
                    FLUENT_CM_0030 + "（context / key）／"
                    "自社実測（2026-12-26、Fluent Bit 5.2.2 "
                    "実バイナリ再現）",
                    FLUENT_APPLIES, c.label))
            converted = kv.get("converted_type", "").strip() \
                .strip("\"'").lower()
            if converted \
                    and converted not in \
                    _CM_CONVERTED_TYPES_1030 \
                    and not _is_placeholder(converted):
                f.append(Finding(
                    "F251", "medium",
                    "content_modifier の converted_type "
                    "値ミスで実起動が失敗する"
                    "（--dry-run は通る）",
                    f"converted_type={converted} は正規値"
                    "（string / boolean / int / double）に"
                    "ない。5.2.2 実測では float / integer / "
                    "bool は --dry-run 成功だが実起動で "
                    "unsupported converted_type と終了"
                    "コード255になった。",
                    "converted_type を string / boolean / "
                    "int / double のいずれかに直す（浮動"
                    "小数は double、整数は int）。",
                    FLUENT_CM_0030 + "（converted_type）／"
                    "自社実測（2026-12-26、Fluent Bit 5.2.2 "
                    "実バイナリ再現）",
                    FLUENT_APPLIES, c.label))
            elif action == "convert" and not converted:
                f.append(Finding(
                    "F251", "medium",
                    "content_modifier convert に "
                    "converted_type がなく実起動が失敗する",
                    "action=convert だが converted_type が"
                    "ない。5.2.2 実測では --dry-run は通る"
                    "が実起動は processor 初期化失敗で終了"
                    "コード255となり、パイプライン全体が"
                    "止まる。",
                    "converted_type（string / boolean / "
                    "int / double）を明示する。",
                    FLUENT_CM_0030
                    + "（convert / converted_type）／"
                    "自社実測（2026-12-26、Fluent Bit 5.2.2 "
                    "実バイナリ再現）",
                    FLUENT_APPLIES, c.label))
        # F253: processor signal vs input signal mismatch.
        if c.kind == "input":
            iname = (c.get("name") or "").strip().lower()
            for entry in (c.props.get("_processor_signals")
                          or "").split(";"):
                if ":" not in entry:
                    continue
                signal, pname = entry.split(":", 1)
                signal = signal.strip().lower()
                pname = pname.strip()
                mismatch = (
                    (signal == "metrics"
                     and iname in _LOG_INPUTS_2330)
                    or (signal == "logs"
                        and iname in _METRIC_INPUTS_0030))
                if mismatch:
                    f.append(Finding(
                        "F253", "medium",
                        "processor の信号種別が入力と違い"
                        "一切実行されない",
                        f"{iname} 入力に {signal} 信号の "
                        f"{pname} processor が付いている。"
                        "入力の信号種別と違う processor は"
                        "実行されず、変換・削除・付与が"
                        "効かないまま配送される（5.2.2 "
                        "実測: dummy ログ入力＋metrics "
                        "processor は無警告で素通り）。",
                        "processor を入力の信号種別"
                        "（logs / metrics / traces）の下へ"
                        "移す。",
                        FLUENT_PROC_0030 + "／"
                        + OWN_MEASUREMENT_0030_F,
                        FLUENT_APPLIES, c.label))
                    break
        if c.kind == "service" and _truthy(
                c.get("hot_reload") or ""):
            safety = (c.get("hot_reload.ensure_thread_safety")
                      or "").strip().lower()
            if safety in ("off", "false", "no"):
                f.append(Finding(
                    "F252", "low",
                    "hot_reload の thread safety が無効化"
                    "されている",
                    "hot_reload 有効で "
                    "hot_reload.ensure_thread_safety=off。"
                    "公式は thread safety 無効化が不安定化"
                    "を招き得ると警告する。5.2.2 実測では "
                    "--dry-run は通り通常起動もするが、"
                    "reload 時のクラッシュでその間のログが"
                    "欠けうる。",
                    "ensure_thread_safety を外す（既定 "
                    "on）か、無効化の理由と reload 時の"
                    "欠落許容を記録して抑制する。",
                    FLUENT_SVC_0030
                    + "（hot_reload.ensure_thread_safety）／"
                    + OWN_MEASUREMENT_0030_F,
                    FLUENT_APPLIES, c.label))
            # F254: hot_reload.timeout small positive. Measured
            # 2026-12-26 on Fluent Bit 5.2.2 (dummy -> stdout,
            # SIGHUP reload): timeout=1 abort()s the whole
            # process (exit 134, watchdog log "aborting to
            # prevent indefinite hang") even idle, because an
            # idle reload itself takes ~1s; timeout=2 reloads
            # cleanly idle, timeout=0 (default, watchdog off)
            # and 30 also clean. Official docs describe a
            # cancelled reload, but the implementation aborts,
            # losing in-memory chunks; under load (chunks to
            # drain, retries) even a few seconds is short.
            hr_timeout = _to_float(
                c.get("hot_reload.timeout"))
            if hr_timeout is not None and 0 < hr_timeout <= 15:
                sev = "medium" if hr_timeout <= 5 else "low"
                f.append(Finding(
                    "F254", sev,
                    "hot_reload.timeout が小さく reload で"
                    "プロセスが abort しうる",
                    f"hot_reload 有効で hot_reload.timeout="
                    f"{hr_timeout:g}秒（既定0=watchdog無効）。"
                    "公式は「reload がキャンセルされる」と"
                    "書くが、5.2.2 実測では watchdog が"
                    "プロセス全体を abort する（timeout=1 は"
                    "アイドル時でも終了コード134。アイドル"
                    "reload 自体が約1秒かかる）。在庫チャンク"
                    "やリトライがある実運用では数秒では"
                    "drain が終わらず、メモリ内チャンクを"
                    "失って落ちる。",
                    "timeout を外す（既定0）か、drain に"
                    "十分な長さ（目安30秒以上）にする。"
                    "fail-fast が意図的なら abort 時の欠落"
                    "許容と再起動手段を記録して抑制する。",
                    FLUENT_SVC_0030
                    + "（hot_reload.timeout）／"
                    "自社実測（2026-12-26、Fluent Bit 5.2.2 "
                    "実バイナリ再現）",
                    FLUENT_APPLIES, c.label))
    return f


# --- 2026-12-26 05:30 session rules (V171, F255) ---
# Measured on Vector 0.64.0 / Fluent Bit 5.2.2, local only:
# - V171: lua timer interval_seconds=0 passes validate but the
#   runtime task panics ("period must be non-zero"), is aborted,
#   and even hooks.process events deliver 0/2 (exit 0 overall).
#   interval_seconds=31536000 (1 year) validates and process
#   events deliver, but the timer effectively never fires; a
#   timer that is the only emit path (aggregation flush) then
#   produces nothing. Negative values are rejected by validate
#   (exit 78), so no rule for them.
# - F255: an unknown classic section ([OUTPT] typo, or
#   [STREAM_TASK] written in the main config instead of a
#   streams_file) only warns "unknown configuration section
#   ... it has been ignored"; --dry-run succeeds and the
#   section does nothing (0 delivered where the stream/output
#   was the only path). [CUSTOM] is a real section (unknown
#   plugin name inside it is a load error). A streams_file
#   itself consists of [STREAM_TASK] sections, and a tag-less
#   CREATE STREAM there defaults its tag to the stream name
#   (measured: Match agg received the stream output), so
#   tag-less streams are NOT a finding.
OWN_MEASUREMENT_0530 = ("自社実測（2026-12-26、Vector 0.64.0 / "
                        "Fluent Bit 5.2.2 実バイナリ再現）")
VECTOR_LUA_0530 = ("https://vector.dev/docs/reference/"
                   "configuration/transforms/lua/")
FLUENT_STREAMS_0530 = ("https://docs.fluentbit.io/manual/"
                       "stream-processing/overview")
FLUENT_CLASSIC_0530 = ("https://docs.fluentbit.io/manual/"
                       "administration/configuring-fluent-bit/"
                       "classic-mode/configuration-file")


def _v171_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        if c.kind != "transform" or ctype != "lua":
            continue
        raw = c.get("timers.interval_seconds") or ""
        values = [v.strip() for v in str(raw).split(",")
                  if v.strip()]
        if not values and c.get("timers"):
            # Flow style: timers: [{interval_seconds: 0, ...}]
            values = re.findall(
                r"interval_seconds\s*[:=]\s*([\d.]+)",
                str(c.get("timers")))
        for value in values:
            if _is_placeholder(value):
                continue
            secs = _to_float(value)
            if secs is None:
                continue
            if secs == 0:
                f.append(Finding(
                    "V171", "high",
                    "lua timer interval_seconds=0 でタスクが"
                    "panic し全イベントが止まる",
                    "interval_seconds=0 の lua timer は "
                    "validate を通る（終了コード0）が、実起動"
                    "では timer タスクが panic（period must be "
                    "non-zero）して abort され、hooks.process "
                    "を通るイベントも配送されなかった"
                    "（0.64.0 実測: 2件中0件、プロセス自体は"
                    "終了コード0）。",
                    "interval_seconds を正の値にする。timer "
                    "が不要なら timers 自体を削除する。",
                    VECTOR_LUA_0530 + "（timers）／"
                    + OWN_MEASUREMENT_0530,
                    VECTOR_APPLIES, c.label))
            elif secs >= 2592000:
                sev = "medium" if secs >= 31536000 else "low"
                f.append(Finding(
                    "V171", sev,
                    "lua timer interval_seconds が極端に長く"
                    "事実上発火しない",
                    f"interval_seconds={secs:g}秒"
                    f"（約{secs / 86400:g}日）。validate は"
                    "通り process イベントは配送されるが、"
                    "timer は事実上発火しない（0.64.0 実測: "
                    "31536000秒で tick なし）。集計 flush など"
                    "timer が唯一の emit 経路なら、結果は"
                    "一切出ない。ミリ秒との単位取り違えが典型。",
                    "秒単位で意図した間隔か確認する。日次・"
                    "週次集計など意図的なら理由を記録して"
                    "抑制する。",
                    VECTOR_LUA_0530 + "（timers）／"
                    + OWN_MEASUREMENT_0530,
                    VECTOR_APPLIES, c.label))
    return f


def _f255_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    unknown = [c for c in comps if c.kind == "unknown_section"
               and not c.props.get("_yaml_shape")
               and not c.props.get("_yaml_pipeline")]
    # [STREAM_TASK] is dead only in the main config. Tasks that
    # arrived via streams_file (followed by audit_files), tasks in
    # an explicitly audited streams file, and a streams_file
    # audited on its own are legitimate (see _legit_stream_tasks).
    _, illegit = _stream_task_split(comps)
    unknown = unknown + illegit
    if not unknown:
        return f
    for c in unknown:
        section = ((c.get("section") or "STREAM_TASK").upper()
                   if c.kind == "stream_task"
                   else (c.get("section") or "").upper())
        if section == "STREAM_TASK":
            detail = (
                "[STREAM_TASK] をメイン設定に書いても "
                "Fluent Bit 5.2.2 は unknown configuration "
                "section として警告のみで無視し、--dry-run "
                "も成功する（実測: 集計ストリームは作られず"
                "宛先 Match へ0件）。stream task は "
                "streams_file 側に書く形式で、そちらでは"
                "タグ未指定の CREATE STREAM でもストリーム名"
                "が既定タグになり配送される（実測）。")
            fix = ("[STREAM_TASK] を streams_file へ移し、"
                   "[SERVICE] に Streams_File を指定する。")
        else:
            detail = (
                f"[{section}] は Fluent Bit の既知セクション"
                "（SERVICE / INPUT / OUTPUT / FILTER / "
                "PARSER / MULTILINE_PARSER / CUSTOM）になく、"
                "5.2.2 は unknown configuration section と"
                "警告するだけで無視し、--dry-run も成功する"
                "（実測: [OUTPT] では出力自体が存在せず0件"
                "配送）。セクション名のタイプミスが典型。")
            fix = ("セクション名を既知の名前に直す。不要な"
                   "セクションなら削除して死に設定を残さない。")
        f.append(Finding(
            "F255", "high",
            f"未知の classic セクション [{section}] が"
            "無視される",
            detail, fix,
            FLUENT_CLASSIC_0530 + "／" + FLUENT_STREAMS_0530
            + "／" + OWN_MEASUREMENT_0530,
            FLUENT_APPLIES, c.label))
    return f


# --- 2026-12-26 06:30 session rules (F256, F257) + streams routing ---
# Measured on Fluent Bit 5.2.2, local only:
# - SERVICE Flush 3600: dummy x3 delivered nothing for 4s, all 3
#   flushed only at SIGTERM shutdown; SIGKILL delivered 0/3.
#   Flush 0 aborts at startup ("invalid flush value"), so no rule
#   for 0. Official service table: flush default 1s, no upper
#   bound or warning; adaptive flush (5.1+, default off) clamps
#   the interval to flush.adaptive.max_interval (default 2s).
# - Streams: Tag app + streams_file CREATE STREAM agg AS SELECT *
#   FROM TAG:'app' + Match agg only delivered 3/3 under agg (the
#   tag-less stream name is the emitted tag, measured; the docs
#   only document WITH (tag='...'), which also delivered 3/3
#   under the explicit tag). Match app only delivered the
#   original 3/3 and the agg copy vanished with no warning.
#   A missing streams_file only logs errors; the process keeps
#   running and the stream is never created.
OWN_MEASUREMENT_0630 = ("自社実測（2026-12-26、Fluent Bit 5.2.2 "
                        "実バイナリ再現）")
FLUENT_SERVICE_0630 = ("https://docs.fluentbit.io/manual/"
                       "administration/configuring-fluent-bit/"
                       "yaml/service-section")


def _stream_task_split(comps):
    """(legit, illegit) stream_task components.

    Legit: arrived via a followed streams_file, in a file whose
    name matches the SERVICE streams_file reference (explicitly
    audited together), or no pipeline at all (a streams_file
    audited on its own). Anything else is a [STREAM_TASK] written
    in the main config, which Fluent Bit ignores (F255)."""
    tasks = [c for c in comps if c.kind == "stream_task"]
    if not tasks:
        return [], []
    has_pipeline = any(
        c.kind in ("service", "input", "output", "filter",
                   "parser", "multiline_parser", "custom")
        for c in comps)
    if not has_pipeline:
        return tasks, []
    service = next((c for c in comps if c.kind == "service"), None)
    ref = ""
    if service is not None:
        ref = (service.get("streams_file") or "").strip().strip("\"'")
    ref_base = ref.replace("\\", "/").rsplit("/", 1)[-1]
    legit, illegit = [], []
    for c in tasks:
        label_file = c.label.split(": ", 1)[0] if ": " in c.label \
            else ""
        if c.props.get("_from_streams_file") or \
                c.props.get("_from_yaml_stream_processor") or (
                ref_base and label_file == ref_base):
            legit.append(c)
        else:
            illegit.append(c)
    return legit, illegit


def _legit_stream_tasks(comps):
    """(streams, streams_unknown).

    streams: [{"emitted": tag, "source": tag pattern or None,
    "label": str}] for CREATE STREAM tasks that are legitimate.
    The emitted tag is WITH (tag='...') when present, else the
    stream name (measured 5.2.2). Bare SELECT tasks emit to
    stdout, not to routing, so they are not listed.
    streams_unknown: a streams_file is referenced but was not
    followed into this audit, so its tasks may consume Tags."""
    legit, _ = _stream_task_split(comps)
    streams = []
    for c in legit:
        exec_sql = c.get("exec") or ""
        m = re.search(
            r"CREATE\s+STREAM\s+([\w.-]+)\s*"
            r"(?:WITH\s*\(([^)]*)\)\s*)?AS\s+SELECT\b(.*)",
            exec_sql, re.IGNORECASE | re.DOTALL)
        if not m:
            continue
        emitted = m.group(1)
        if m.group(2):
            tm = re.search(r"tag\s*=\s*['\"]([^'\"]+)['\"]",
                           m.group(2), re.IGNORECASE)
            if tm:
                emitted = tm.group(1)
        sm = re.search(r"FROM\s+TAG\s*:\s*['\"]([^'\"]+)['\"]",
                       m.group(3), re.IGNORECASE)
        entry = {
            "emitted": emitted,
            "source": sm.group(1) if sm else None,
            "label": c.label}
        # The same streams file can be read twice (explicit root
        # plus followed streams_file); judge each task once.
        if not any(e["emitted"] == entry["emitted"]
                   and e["source"] == entry["source"]
                   for e in streams):
            streams.append(entry)
    service = next((c for c in comps if c.kind == "service"), None)
    streams_unknown = bool(
        service is not None
        and (service.get("streams_file") or "").strip()
        and not service.props.get("_streams_followed")
        and not legit)
    return streams, streams_unknown


def _tag_reaches_output(tag, outputs):
    """(definite, unknown) for a concrete tag vs OUTPUT Match."""
    definite, unknown = False, False
    for out in outputs:
        regex, match = out.get("match_regex"), out.get("match")
        if regex:
            if _is_placeholder(regex):
                unknown = True
            else:
                try:
                    if re.search(regex, tag):
                        definite = True
                except re.error:
                    unknown = True
        if match:
            if _is_placeholder(match):
                unknown = True
            elif _glob_intersects(tag, match):
                definite = True
        elif not regex:
            unknown = True
    return definite, unknown


def _f257_findings(comps, streams, outputs) -> list[Finding]:
    """Stream-emitted tag that no OUTPUT can match is deleted."""
    f: list[Finding] = []
    for st in streams:
        emitted = st["emitted"]
        if _is_placeholder(emitted) or "$" in emitted:
            continue
        definite, unknown = _tag_reaches_output(emitted, outputs)
        if definite:
            continue
        # Chained stream: another task consumes the emitted tag
        # and its own emitted tag reaches an OUTPUT.
        chained = any(
            other is not st and other["source"]
            and _glob_intersects(emitted, other["source"])
            and _tag_reaches_output(other["emitted"], outputs)[0]
            for other in streams)
        if chained:
            continue
        patterns = ", ".join(
            (o.get("match_regex") or o.get("match") or "(Match なし)")
            for o in outputs)
        if unknown:
            f.append(Finding(
                "F257", "info",
                "stream の発行タグの行き先を確認できない",
                f"stream task はタグ {emitted} で再発行するが、"
                f"一致する OUTPUT の Match が監査対象内で確認"
                f"できなかった（{patterns}）。プレースホルダ・"
                "Match_Regex・Match 欠落があり実効値次第では"
                "一致しうるため info とした。一致しないタグの"
                "データはルーティング時に削除される（公式）。",
                "展開後の Match がこのタグを拾うか確認する。",
                FLUENT_STREAMS_0530 + "／" + FLUENT_MANUAL
                + "（Router）／" + OWN_MEASUREMENT_0630,
                FLUENT_APPLIES, st["label"]))
            continue
        # Total loss when the source Tag also has no direct
        # OUTPUT; otherwise only the stream copy vanishes.
        source = st["source"] or ""
        source_routed = bool(source) and any(
            (o.get("match")
             and _glob_intersects(source, o.get("match")))
            for o in outputs)
        f.append(Finding(
            "F257", "medium" if source_routed else "high",
            "stream の発行タグに一致する OUTPUT がない",
            f"stream task はタグ {emitted} で再発行するが、"
            f"どの OUTPUT の Match（{patterns}）にも一致し得"
            "ない。一致しないタグのデータはルーティング時に"
            "削除される（公式）。5.2.2 実測では CREATE STREAM "
            "agg（タグ未指定＝ストリーム名が発行タグ）＋Match "
            "app のみで原本3/3配送・agg の複製は警告なく消えた。"
            + ("原本は通常経路に残るが、集計結果など stream "
               "側の複製は無言で消える。" if source_routed else
               "元タグ側の受け口も無いため、この経路のデータは"
               "全て消える。"),
            f"発行タグ {emitted} に Match を合わせた OUTPUT を"
            "追加するか、WITH (tag='...') を既存 Match に"
            "合わせる。別ファイルの OUTPUT で拾っているなら、"
            "そのファイルも一緒に監査する。",
            FLUENT_STREAMS_0530 + "／" + FLUENT_MANUAL
            + "（Router）／" + OWN_MEASUREMENT_0630,
            FLUENT_APPLIES, st["label"]))
    return f


def _f256_findings(comps) -> list[Finding]:
    """SERVICE Flush so large that delivery waits that long."""
    f: list[Finding] = []
    for c in comps:
        if c.kind != "service":
            continue
        raw = c.get("flush")
        if raw is None:
            continue
        if _is_placeholder(raw):
            f.append(Finding(
                "F256", "info", "SERVICE Flush はプレースホルダ",
                "Flush の実効値が不明。公式既定は1秒で上限の"
                "記載はない。展開後の値が極端に大きいと、その"
                "間配送されず滞留分は異常終了で消える"
                "（5.2.2 実測: Flush 3600 は終了時まで0件、"
                "SIGKILL で全消失）。",
                "展開後の Flush を確認する。分単位以上なら"
                "意図的バッチか記録する。",
                FLUENT_SERVICE_0630 + "（flush）／"
                + OWN_MEASUREMENT_0630,
                FLUENT_APPLIES, c.label))
            continue
        secs = _parse_duration_secs(raw)
        if secs is None:
            continue
        effective = secs
        adaptive_note = ""
        if _truthy(c.get("flush.adaptive") or ""):
            cap = _parse_duration_secs(
                c.get("flush.adaptive.max_interval")) or 2.0
            effective = min(secs, cap)
            adaptive_note = (
                f"flush.adaptive 有効のため実効上限は"
                f"max_interval={cap:g}秒に clamp される（公式）。")
        if effective < 300:
            continue
        sev = "medium" if effective >= 3600 else "low"
        f.append(Finding(
            "F256", sev,
            "SERVICE Flush が大きく配送が最大その時間遅れる",
            f"Flush={secs:g}秒（公式既定1秒、上限の記載なし）。"
            + adaptive_note
            + "Fluent Bit 5.2.2 実測では Flush 3600 のとき"
            "4秒間で0件配送され、SIGTERM 終了時にまとめて"
            "出た。SIGKILL では滞留分が全て消えた。つまり"
            "可視化が最大 Flush 分遅れ、その間の異常終了・"
            "OOM・強制再起動で滞留分を失う窓が同じだけ開く。"
            "ミリ秒との単位取り違え（3600000 等）も典型。",
            "秒単位で意図した間隔か確認する。意図的な"
            "バッチ集約なら、遅延と異常終了時の消失窓を"
            "記録して抑制する。通常は1〜5秒程度にする。",
            FLUENT_SERVICE_0630 + "（flush）／"
            + OWN_MEASUREMENT_0630,
            FLUENT_APPLIES, c.label))
    return f



# --- 2026-12-26 07:30 session rules (F258, F259) ---
# Measured on Fluent Bit 5.2.2, local only:
# - tail + Mem_Buf_Limit 10K + http output to a dead port:
#   Retry_Limit False paused the input ("mem buf overlimit")
#   and kept retrying every ~1s with no resume; the chunk is
#   never discarded, so the pause lasts as long as the outage.
#   Official Backpressure: pause-time loss is input-dependent
#   (tail rotation, HTTP connection close). F003/F002 cover
#   memory storage and a missing limit; neither names this
#   combination, where the operator explicitly chose both
#   "never discard" and a memory cap.
# - SERVICE flush_interval / event_flush_interval /
#   grace_period / flush_timeout / shutdown_timeout are
#   unknown service properties: one warn line, ignored,
#   --dry-run exit 0. The real keys are Flush and Grace.
#   F034 covers misplaced limit keys; these near-miss names
#   for Flush/Grace were not covered.
OWN_MEASUREMENT_0730 = ("自社実測（2026-12-26、Fluent Bit 5.2.2 "
                        "実バイナリ再現）")
FLUENT_RETRIES_0730 = ("https://docs.fluentbit.io/manual/"
                       "administration/scheduling-and-retries")


def _f258_f259_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    inputs = [c for c in comps if c.kind == "input"]
    outputs = [c for c in comps if c.kind == "output"]
    service = next((c for c in comps if c.kind == "service"), None)
    inherit_storage = None
    if service is not None and _truthy(
            service.get("storage.inherit") or ""):
        inherit_storage = (service.get("storage.type") or "") \
            .strip().lower() or None

    def effective_storage(c) -> str:
        own = (c.get("storage.type") or "").strip().lower()
        return own or inherit_storage or "memory"

    # F259: near-miss SERVICE keys for Flush / Grace, ignored.
    if service is not None:
        near_miss = {
            "flush_interval": ("Flush", "low"),
            "event_flush_interval": ("Flush", "low"),
            "grace_period": ("Grace", "medium"),
            "flush_timeout": ("Grace", "medium"),
            "shutdown_timeout": ("Grace", "medium"),
        }
        found = [(k, v) for k, v in near_miss.items()
                 if service.get(k) is not None]
        if found:
            sev = "medium" if any(s == "medium"
                                  for _, (_, s) in found) else "low"
            desc = "、".join(
                f"{k}（{service.get(k)}、意図は {real} か）"
                for k, (real, _) in found)
            f.append(Finding(
                "F259", sev,
                "SERVICE の近似キーが未知プロパティとして無視される",
                "SERVICE の " + desc + " は Fluent Bit の"
                "キーではなく、unknown service property と"
                "警告1行だけ出て無視される（5.2.2 実測、"
                "--dry-run 終了コード0）。実効値は既定の"
                "まま（Flush 既定1秒、Grace 既定5秒）で、"
                "Grace 系の取り違えでは終了時の猶予を"
                "延ばしたつもりでも既定5秒で打ち切られ、"
                "滞留分を失いうる。",
                "Flush / Grace の正しいキー名に書き換える。",
                FLUENT_SERVICE_0630 + "（flush / grace）／"
                + OWN_MEASUREMENT_0730,
                FLUENT_APPLIES, service.label))

    # F258: unlimited retry + memory input + Mem_Buf_Limit.
    unlimited = [o for o in outputs
                 if (o.get("name") or "").lower()
                 not in ("null", "stdout")
                 and (o.get("retry_limit") or "").strip().lower()
                 in ("false", "no_limits")]
    if not unlimited:
        return f
    for c in inputs:
        if effective_storage(c) != "memory":
            continue
        if _is_placeholder(c.get("storage.type")):
            continue
        raw_limit = c.get("mem_buf_limit")
        if raw_limit is None or _is_placeholder(raw_limit):
            continue
        limit = _parse_size_value(str(raw_limit).strip()
                                  .strip("\"'"))
        if not limit:
            continue
        tag = (c.get("tag") or "").strip()
        routed = []
        for o in unlimited:
            match = o.get("match")
            if o.get("match_regex") or not match \
                    or _is_placeholder(match) or not tag \
                    or _is_placeholder(tag) \
                    or _glob_intersects(tag, match):
                routed.append(o)
        if not routed:
            continue
        f.append(Finding(
            "F258", "medium",
            "無制限リトライ＋memory＋Mem_Buf_Limit で入力が"
            "障害中ずっと pause する",
            f"入力 {c.label} は memory バッファ＋"
            f"Mem_Buf_Limit {raw_limit} で、宛先 "
            + "、".join(o.label for o in routed)
            + " は Retry_Limit 無制限（False / no_limits）。"
            "宛先障害が長引くとチャンクは破棄されず積み"
            "上がり、上限到達で入力が pause したまま復旧"
            "まで戻らない（5.2.2 実測: tail＋10K＋到達不能"
            "http で paused のまま再試行が続き resume "
            "しなかった。公式 Backpressure でも pause 中の"
            "損失は入力依存で、tail はローテーション、"
            "HTTP 系は接続クローズで送信側リトライ依存）。"
            "「捨てない」と「メモリ上限」を両方選んだ"
            "組み合わせで、有限 Retry_Limit なら破棄後に"
            "入力は再開する点が異なる。",
            "filesystem バッファ（storage.type filesystem "
            "＋ storage.path＋storage.total_limit_size）へ"
            "移すか、pause 中の保持（ローテーション期間・"
            "送信側リトライ）が障害想定時間に足りるか"
            "確認して記録する。paused ログ／メトリクス監視も。",
            FLUENT_RETRIES_0730 + "（Retry_Limit）／"
            + FLUENT_MANUAL + "（Backpressure）／"
            + OWN_MEASUREMENT_0730,
            FLUENT_APPLIES, c.label))
    return f


# --- 2026-12-26 08:30 session (F260 + YAML structure G002) ---
# Measured on Fluent Bit 5.2.2, local only:
# - Top-level YAML `stream_processor:` is the real direct stream
#   definition (name/exec items; delivered 3/3 under the stream
#   tag, and Match app only left the agg copy silently deleted,
#   same as streams_file). `streams:` (list or nested mapping)
#   and pipeline `streams:` abort the load; the official YAML
#   service page says "streams section" but the binary wants
#   stream_processor. Parser now reads stream_processor tasks so
#   F011 no longer false-fires on stream-consumed Tags and F257
#   covers the emitted tag.
# - Unknown top-level YAML section with a flat mapping value
#   (servce:/envv:/include:/default:/foo:/streams: foo: bar)
#   only warns "unknown configuration section ... it has been
#   ignored"; --dry-run exits 0 and the settings inside (e.g. a
#   mistyped service flush) silently do nothing. List / scalar /
#   empty / nested values abort the load instead.
# - Unknown pipeline component (streams/input/customs/foo)
#   aborts: "the pipeline component 'X' is not valid. Try one of
#   these values: customs, inputs, filters or outputs" -- and
#   customs itself is rejected in 5.2.2 despite being listed.
OWN_MEASUREMENT_0830 = ("自社実測（2026-12-26、Fluent Bit 5.2.2 "
                        "実バイナリ再現）")
FLUENT_YAML_0830 = ("https://docs.fluentbit.io/manual/"
                    "administration/configuring-fluent-bit/yaml/")


def _f260_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    known_top = ("service", "pipeline", "env", "defaults",
                 "parsers", "multiline_parsers", "stream_processor",
                 "includes", "plugins")
    for c in comps:
        if c.kind != "unknown_section":
            continue
        name = c.get("section") or ""
        if c.props.get("_yaml_pipeline"):
            f.append(Finding(
                "G002", "high",
                f"pipeline 配下の未知コンポーネント {name}: で"
                "Fluent Bit が読み込みを中止する",
                f"pipeline: の直下に書けるのは inputs / filters / "
                f"outputs だけで、{name}: があると Fluent Bit "
                "5.2.2 は YAML エラー（the pipeline component "
                f"'{name}' is not valid）で読み込みを中止する"
                "（実測、--dry-run 終了コード1）。stream task を"
                "YAML に直接書くなら pipeline の外、トップレベル"
                "の stream_processor: に name/exec のリストで"
                "書く形式が正規で、そちらは配送まで確認した。"
                "customs: もエラーメッセージには候補として出る"
                "が 5.2.2 実測では同じく拒否された。",
                "inputs / filters / outputs のどれかに直すか、"
                "stream task ならトップレベル stream_processor: "
                "へ移す。",
                FLUENT_YAML_0830 + "／" + FLUENT_STREAMS_0530
                + "／" + OWN_MEASUREMENT_0830,
                FLUENT_APPLIES, c.label))
            continue
        shape = c.props.get("_yaml_shape")
        if not shape:
            continue
        if shape == "mapping":
            near = any(
                name in k or k in name
                or difflib.SequenceMatcher(
                    None, name, k).ratio() >= 0.72
                for k in known_top)
            f.append(Finding(
                "F260", "medium" if near else "low",
                f"未知の YAML トップレベルセクション {name}: が"
                "無視される",
                f"{name}: は Fluent Bit の既知セクション（"
                + " / ".join(known_top)
                + "）になく、5.2.2 は unknown configuration "
                "section と警告するだけで無視し、--dry-run も"
                "成功する（実測: servce: の下の flush は効かず"
                "既定のまま、envv: / include: / default: も"
                "同様）。中身の設定は一切効かないため、"
                "セクション名のタイプミスだと意図した設定が"
                "静かに欠落する。",
                "既知のセクション名に直す。不要なら削除して"
                "死に設定を残さない。stream task は "
                "stream_processor:、外部ファイル参照は "
                "service: の streams_file / includes: が正規。",
                FLUENT_YAML_0830 + "／" + OWN_MEASUREMENT_0830,
                FLUENT_APPLIES, c.label))
        else:
            f.append(Finding(
                "G002", "high",
                f"未知の YAML トップレベルセクション {name}: で"
                "Fluent Bit が読み込みを中止する",
                f"{name}: は既知セクション（"
                + " / ".join(known_top)
                + "）になく、値がリスト／スカラー／空／"
                "入れ子マッピングの形だと Fluent Bit 5.2.2 は "
                "YAML エラーで読み込みを中止する（実測: "
                "streams: のリスト形式、parserss:、foo: bar、"
                "空セクションはいずれも --dry-run 終了コード"
                "1）。フラットなマッピング値のときだけ警告"
                "のみで無視される（F260）。",
                "既知のセクション名に直す。stream task は "
                "stream_processor:（name/exec のリスト）、"
                "パーサは parsers: / multiline_parsers: が正規。",
                FLUENT_YAML_0830 + "／" + OWN_MEASUREMENT_0830,
                FLUENT_APPLIES, c.label))
    return f


# --- 2026-12-26 09:30 session (F261-F263) ---
# Measured on Fluent Bit 5.2.2, local only:
# - F261: a top-level YAML `defaults:` anchor that nothing merges
#   (`<<: *durable` forgotten) is never applied: --dry-run exits 0,
#   no warning, and with storage.type filesystem inside the anchor
#   no storage directory was created, while the merged form
#   created it and delivered 3/3. Bogus keys inside an unreferenced
#   anchor (storage.typo) also pass --dry-run untouched. Anchors do
#   cross `includes:` (5.2.1+), so references are collected across
#   every audited file before judging an anchor unused.
# - F262: metrics_selector `action: includ` passes --dry-run but
#   the runtime fails to initialise the processor ("unknown action
#   type") and the whole input dies (0 metrics). Valid actions are
#   include/exclude case-insensitively (Include/INCLUDE/Exclude
#   measured working; missing action defaults to include).
#   operation_type accepts prefix/substring with an optional
#   _match suffix, case-insensitively; regex_match / exact_match /
#   suffix_match / contains_match / bogus values fail the same way
#   at runtime while --dry-run still succeeds. Field-name typos
#   (actoin/metric_nam) are rejected by --dry-run already, so they
#   are not this rule.
# - F263: memrb input + Retry_Limit False output to an unreachable
#   http sink: 2000 records / 1.84MB in, the ring retained one
#   1.8K chunk (~31 records retried), dropped_records stayed 0,
#   no pause/drop log, and no memrb_dropped metric appeared in
#   /api/v1/metrics or the Prometheus endpoint. The ring size is
#   mem_buf_limit, defaulting to ~9.8K measured via /api/v1/storage
#   even when mem_buf_limit is unset -- so "unlimited retry" is
#   silently overridden by oldest-chunk discard. Mirror image of
#   F258 (memory + limit + unlimited = pause forever).
OWN_MEASUREMENT_0930 = ("自社実測（2026-12-26、Fluent Bit 5.2.2 "
                        "実バイナリ再現）")
FLUENT_PROCESSORS_0930 = ("https://docs.fluentbit.io/manual/"
                          "pipeline/processors/metrics_selector")


def _f261_f263_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    inputs = [c for c in comps if c.kind == "input"]
    outputs = [c for c in comps if c.kind == "output"]
    service = next((c for c in comps if c.kind == "service"), None)
    inherit_storage = None
    if service is not None and _truthy(
            service.get("storage.inherit") or ""):
        inherit_storage = (service.get("storage.type") or "") \
            .strip().lower() or None

    def effective_storage(c) -> str:
        own = (c.get("storage.type") or "").strip().lower()
        return own or inherit_storage or "memory"

    # F261: defaults: anchor referenced nowhere.
    refs = set()
    for c in comps:
        if c.kind == "anchor_refs":
            refs.update((c.get("refs") or "").split(";"))
    durable_keys = {"storage.type", "storage.path", "db",
                    "retry_limit"}
    for c in comps:
        if c.kind != "defaults_anchor":
            continue
        name = c.get("anchor") or ""
        if name in refs:
            continue
        keys = [k for k in (c.props.get("_keys") or "").split(",")
                if k]
        sev = "high" if durable_keys.intersection(keys) else "medium"
        f.append(Finding(
            "F261", sev,
            f"defaults: のアンカー &{name} がどこからも参照されず"
            "適用されない",
            f"defaults: 配下の &{name}"
            + (f"（{', '.join(keys)}）" if keys else "")
            + " は、監査した全ファイルのどこからも "
            f"<<: *{name} や *{name} で参照されていない。"
            "defaults: は YAML アンカーの置き場で、書いただけでは"
            "どのコンポーネントにも自動適用されない（公式 YAML "
            "composition、5.2.1+）。5.2.2 実測では storage.type "
            "filesystem を入れた未参照アンカーは --dry-run 成功・"
            "警告なしで、ストレージディレクトリも作られずメモリ"
            "保持のままだった（参照した形では作られた）。中身の"
            "キー名ミスも未参照なら検証されず素通りする。",
            f"適用したいコンポーネントに <<: *{name} を書くか、"
            "不要なら defaults: から削除して死に設定を残さない。"
            "include 先で参照する場合はそのファイルも監査対象に"
            "含める。",
            FLUENT_YAML_0830 + "（defaults）／"
            + OWN_MEASUREMENT_0930,
            FLUENT_APPLIES, c.label))

    # F262: metrics_selector action / operation_type values that
    # pass --dry-run but kill the input at runtime.
    for c in inputs + outputs:
        raw = c.props.get("_processors") or ""
        for entry in raw.split(";"):
            if not entry.lower().startswith("metrics_selector"):
                continue
            bad = []
            for key, valid in (
                    ("action", r"include|exclude"),
                    ("context",
                     r"metric_name|delete_label_value"),
                    ("operation_type",
                     r"(prefix|substring)(_match)?")):
                m = re.search(r"(?:^|\|)" + key + r"=([^|]*)",
                              entry)
                if not m:
                    continue
                value = m.group(1).strip().strip("\"'")
                if not value or _is_placeholder(value):
                    continue
                if not re.fullmatch(valid, value, re.IGNORECASE):
                    bad.append(f"{key}: {value}")
            if bad:
                f.append(Finding(
                    "F262", "high",
                    "metrics_selector の値ミスで入力が起動時に死ぬ"
                    "（--dry-run は通る）",
                    "metrics_selector の " + "、".join(bad)
                    + " は正規値ではない（action は include / "
                    "exclude、context は metric_name / "
                    "delete_label_value、operation_type は "
                    "prefix / substring（_match 付き可）、"
                    "いずれも大文字小文字は問わない）。5.2.2 "
                    "実測では --dry-run は成功するのに、実起動で "
                    "unknown action type / unknown context と"
                    "なって processor 初期化に失敗し、入力全体が"
                    "死んでメトリクスが1件も出なかった"
                    "（context: delete_label で実測、"
                    "METRIC_NAME / DELETE_LABEL_VALUE の大文字"
                    "形は正常）。フィールド名ミスは --dry-run "
                    "で弾かれるが、値ミスは弾かれない。",
                    "action を include / exclude、context を "
                    "metric_name / delete_label_value、"
                    "operation_type を prefix / substring に"
                    "直す。デプロイ前の"
                    "--dry-run だけでは検出できないため、起動"
                    "ログの unknown action type も監視する。",
                    FLUENT_PROCESSORS_0930 + "／"
                    + OWN_MEASUREMENT_0930,
                    FLUENT_APPLIES, c.label))

    # F263: memrb + unlimited retry silently overwrites.
    unlimited = [o for o in outputs
                 if (o.get("name") or "").lower()
                 not in ("null", "stdout")
                 and (o.get("retry_limit") or "").strip().lower()
                 in ("false", "no_limits")]
    if unlimited:
        for c in inputs:
            if effective_storage(c) != "memrb":
                continue
            if _is_placeholder(c.get("storage.type")):
                continue
            tag = (c.get("tag") or "").strip()
            routed = []
            for o in unlimited:
                match = o.get("match")
                if o.get("match_regex") or not match \
                        or _is_placeholder(match) or not tag \
                        or _is_placeholder(tag) \
                        or _glob_intersects(tag, match):
                    routed.append(o)
            if not routed:
                continue
            limit = c.get("mem_buf_limit")
            size = (f"Mem_Buf_Limit {limit}" if limit
                    else "Mem_Buf_Limit 未設定（実測の既定リング"
                         "サイズは約9.8K）")
            f.append(Finding(
                "F263", "high",
                "memrb＋無制限リトライで「捨てない」設定が無言で"
                "上書き破棄する",
                f"入力 {c.label} は storage.type memrb（{size}）"
                "で、宛先 " + "、".join(o.label for o in routed)
                + " は Retry_Limit 無制限（False / no_limits）。"
                "宛先障害中、再試行待ちのチャンクはリングが満杯"
                "になると最古から上書き破棄され、無制限リトライ"
                "でも戻らない。5.2.2 実測では到達不能 http 宛に"
                "2000件/1.84MB 入れて保持は1チャンク1.8K"
                "（再試行対象約31件）だけ、dropped_records は "
                "0 のまま、pause/破棄ログもメトリクスAPIの"
                "破棄カウンタも出なかった。F258（memory＋上限＋"
                "無制限＝pause し続ける）の裏返しで、こちらは"
                "止まらずに消える。",
                "捨てたくないなら storage.type filesystem ＋ "
                "storage.path（＋storage.total_limit_size）に"
                "する。最新優先の破棄が意図的なら Retry_Limit "
                "無制限を外して設計を明示し、リングサイズを"
                "障害想定時間×流量から逆算する。",
                FLUENT_MANUAL + "（Buffering and storage）／"
                + FLUENT_RETRIES_0730 + "（Retry_Limit）／"
                + OWN_MEASUREMENT_0930,
                FLUENT_APPLIES, c.label))
    return f


# --- 2026-12-26 10:30 session (F264-F265) ---
# Measured on Fluent Bit 5.2.2, local only:
# - F264: grep Logical_Op with an invalid value (andd / xor)
#   passes --dry-run and silently falls back to legacy
#   semantics: with two Regex conditions of which one matches,
#   `and` delivered 0/3 while `andd` / `xor` / `legacy`
#   delivered 3/3. and/or are case-insensitive (AND/And/OR
#   measured). A typo meant as AND therefore lets records
#   through that the filter was written to drop.
# - F265: modify Condition with an unknown condition name
#   (Key_exist) passes --dry-run but real startup exits 255
#   ("Invalid config for condition"). Condition names are
#   case-insensitive (key_exists / KEY_EXISTS measured). Rule
#   name typos (Removee/Addd) and labels processor key typos
#   (delet) are rejected by --dry-run already, so they need
#   no rule. Vector wasm transform is removed since 0.17
#   (validate: unknown variant, exit 78) -- nothing to add.
OWN_MEASUREMENT_1030 = ("自社実測（2026-12-26、Fluent Bit 5.2.2 "
                        "実バイナリ再現）")
_MODIFY_CONDITIONS_1030 = frozenset({
    "key_exists", "key_does_not_exist", "a_key_matches",
    "no_key_matches", "key_value_equals",
    "key_value_does_not_equal", "key_value_matches",
    "key_value_does_not_match",
    "matching_keys_have_matching_values",
    "matching_keys_do_not_have_matching_values"})


def _f264_f265_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        if c.kind != "filter":
            continue
        name = (c.get("name") or "").strip().lower()
        if name == "grep":
            op = (c.get("logical_op") or "").strip() \
                .strip("\"'")
            if op and op.lower() not in ("and", "or",
                                         "legacy") \
                    and not _is_placeholder(op):
                f.append(Finding(
                    "F264", "high",
                    "grep Logical_Op の値ミスで legacy "
                    "意味論に無言フォールバックする",
                    f"Logical_Op={op} は正規値（and / or / "
                    "legacy、大文字小文字不問）にない。"
                    "5.2.2 実測では --dry-run は成功し、"
                    "実起動でもエラーにならず legacy として"
                    "動いた: Regex 2条件のうち1つだけ一致"
                    "するレコードは and では配送0件、"
                    "andd / xor / legacy では3件全て配送"
                    "された。and のつもりのタイプミスだと、"
                    "落とすはずだったレコードが素通りする"
                    "（秘匿フィールドの除外条件なら漏洩に"
                    "なる）。",
                    "Logical_Op を and / or / legacy の"
                    "いずれかに直す。legacy が意図的なら"
                    "明示し、Regex の本数と Exclude 併用の"
                    "実効条件を確認する。",
                    FLUENT_GREP + "（Logical_Op）／"
                    + OWN_MEASUREMENT_1030,
                    FLUENT_APPLIES, c.label))
        if name == "modify":
            bad = []
            for entry in _prop_values(c, "condition"):
                parts = str(entry).strip().split()
                if not parts:
                    continue
                cond = parts[0].strip("\"'")
                if cond.lower() not in \
                        _MODIFY_CONDITIONS_1030 \
                        and not _is_placeholder(cond):
                    bad.append(cond)
            if bad:
                f.append(Finding(
                    "F265", "medium",
                    "modify Condition の条件名ミスで実起動が"
                    "失敗する（--dry-run は通る）",
                    "Condition " + "、".join(bad)
                    + " は正規の条件名（Key_exists / "
                    "Key_does_not_exist / A_key_matches / "
                    "No_key_matches / Key_value_equals / "
                    "Key_value_does_not_equal / "
                    "Key_value_matches / "
                    "Key_value_does_not_match / "
                    "Matching_keys_have_matching_values / "
                    "Matching_keys_do_not_have_matching_"
                    "values、大文字小文字不問）にない。"
                    "5.2.2 実測では Key_exist は --dry-run "
                    "成功だが実起動で Invalid config for "
                    "condition と終了コード255になり、"
                    "パイプライン全体が止まった。ルール名"
                    "ミス（Removee 等）は --dry-run で"
                    "弾かれるが、条件名ミスは弾かれない。",
                    "条件名を正規値に直す。デプロイ前の "
                    "--dry-run だけでは検出できないため、"
                    "起動ログの Invalid config for "
                    "condition も監視する。",
                    FLUENT_MODIFY + "（Condition）／"
                    + OWN_MEASUREMENT_1030,
                    FLUENT_APPLIES, c.label))
    return f


# --- 2026-12-26 11:30 session (F266-F267) ---
# Measured on Fluent Bit 5.2.2, local only:
# - F266: sql processor query without the terminating
#   semicolon, or no query at all, passes --dry-run but
#   real startup exits 255 (failed to parse SQL query /
#   no SQL query provided). With the semicolon the same
#   query delivers; a WHERE/SELECT field typo then drops
#   every record silently (0/3, no warning) -- statically
#   indistinguishable from a real field, so only the
#   parse-shape failures are ruled here.
# - F267: sampling processor type missing or unknown
#   (probabilistc / head / status_code) passes --dry-run
#   but real startup exits 255 (no sampling 'type'
#   defined / unknown sampling type). Valid: probabilistic
#   / tail, case-insensitive. F056 used to assume a
#   probabilistic default for a missing type; fixed.
FLUENT_SQL_1130 = ("https://docs.fluentbit.io/manual/"
                   "data-pipeline/processors/sql")
FLUENT_SAMPLING_1130 = ("https://docs.fluentbit.io/manual/"
                        "data-pipeline/processors/sampling")


def _f266_f267_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        raw_procs = c.props.get("_processors") or ""
        for entry in raw_procs.split(";"):
            parts = [x for x in entry.split("|") if x]
            if not parts:
                continue
            pname = parts[0].strip().lower()
            kv = {}
            for part in parts[1:]:
                if "=" in part:
                    k, v = part.split("=", 1)
                    kv.setdefault(
                        k.strip().lower(),
                        v.replace("\x1e", ";").strip())
            if pname == "sql":
                # \x1e is Python whitespace: unescape before
                # any strip() or the terminator vanishes.
                query = kv.get("query", "") \
                    .replace("\x1e", ";").strip() \
                    .strip("\"'").strip()
                if not query:
                    detail = ("sql processor に query がない。"
                              "5.2.2 実測では --dry-run は"
                              "通るが実起動は no SQL query "
                              "provided で終了コード255と"
                              "なり、パイプライン全体が"
                              "止まった。")
                elif not query.endswith(";") \
                        and not _is_placeholder(query):
                    detail = ("query「" + query + "」が "
                              "セミコロンで終わっていない。"
                              "5.2.2 実測では --dry-run は"
                              "通るが実起動は failed to "
                              "parse SQL query で終了コード"
                              "255となり、パイプライン全体"
                              "が止まった。同じクエリに ; を"
                              "付けると正常配送された。")
                else:
                    detail = ""
                if detail:
                    f.append(Finding(
                        "F266", "medium",
                        "sql processor の query 欠落／"
                        "セミコロン欠落で実起動が失敗する"
                        "（--dry-run は通る）",
                        detail + "なお ; 付きでも WHERE / "
                        "SELECT のフィールド名ミスは警告"
                        "なく全件破棄された（5.2.2 実測 "
                        "0/3）。静的監査では実フィールドと"
                        "区別できないため、フィールド名は"
                        "実レコードで確認すること。",
                        "query を ; 終端で明示する（例: "
                        "SELECT message FROM STREAM;）。"
                        "WHERE / SELECT のフィールド名が"
                        "実レコードに存在するかも確認する。",
                        FLUENT_SQL_1130 + "（query）／"
                        + OWN_MEASUREMENT_1130,
                        FLUENT_APPLIES, c.label))
            if pname == "sampling":
                stype = kv.get("type", "").strip() \
                    .strip("\"'").lower()
                if stype not in ("probabilistic", "tail") \
                        and not _is_placeholder(stype):
                    f.append(Finding(
                        "F267", "medium",
                        "sampling processor の type 欠落／"
                        "値ミスで実起動が失敗する"
                        "（--dry-run は通る）",
                        ("type が未設定" if not stype else
                         f"type={stype}")
                        + "。正規値は probabilistic / tail"
                        "（大文字小文字不問）のみで、既定値"
                        "はない。5.2.2 実測では未設定は no "
                        "sampling 'type' defined、"
                        "probabilistc / head は unknown "
                        "sampling type で、いずれも "
                        "--dry-run 成功のまま実起動が終了"
                        "コード255となりパイプライン全体"
                        "が止まった。",
                        "type を probabilistic（head "
                        "sampling）か tail（条件付き保持）"
                        "に直す。OTel Collector の head は"
                        "ここでは使えない。",
                        FLUENT_SAMPLING_1130 + "（type）／"
                        + OWN_MEASUREMENT_1130,
                        FLUENT_APPLIES, c.label))
    return f



# --- 2026-12-26 12:30 session (F268, V173-V174) ---
# Measured on Fluent Bit 5.2.2 / Vector 0.64.0, local only:
# - F268: sampling tail conditions are a flat list of 7 types
#   (status_code / latency / string_attribute /
#   numeric_attribute / boolean_attribute / span_count /
#   trace_state). Unknown or missing condition type, missing
#   required keys (status_codes, threshold_ms_low/high, key,
#   values, min/max_value, boolean value, min/max_spans),
#   invalid enum values (status code other than UNSET/OK/
#   ERROR, match_type other than strict/exists/regex),
#   scalar status_codes, numeric status code values, and
#   inverted min/max ranges all pass --dry-run but real
#   startup exits 255. latency has no threshold_ms key
#   (OTel spelling): threshold_ms alone leaves low/high
#   unset and fails the same way. Empty status_codes /
#   values arrays start cleanly but can never match.
#   numeric min==max and match_type strict/exists are valid.
# - V173: sample ratio=13.0 (percent spelling) validates and
#   delivered 20/20; rate=1 / ratio=1.0 also keep everything.
#   rate=0 / ratio=0 / both / neither are validate errors.
# - V174: aggregate interval_ms=0 validates but runtime
#   exits 78 (must be greater than 0); 10 and 3600000 both
#   validate (seconds-spelling and hour-long flush delay).
OWN_MEASUREMENT_1230 = ("自社実測（2026-12-26、Vector 0.64.0 / "
                        "Fluent Bit 5.2.2 実バイナリ再現）")
VECTOR_SAMPLE_1230 = ("https://vector.dev/docs/reference/"
                      "configuration/transforms/sample/")
VECTOR_AGGREGATE_1230 = ("https://vector.dev/docs/reference/"
                         "configuration/transforms/aggregate/")
FLUENT_SAMPLING_1230 = ("https://docs.fluentbit.io/manual/"
                        "data-pipeline/processors/sampling")

_TAIL_COND_TYPES = ("status_code", "latency", "string_attribute",
                    "numeric_attribute", "boolean_attribute",
                    "span_count", "trace_state")


def _tail_condition_problems(cond):
    """cond: dict of flattened keys for one tail condition."""
    ctype = (cond.get("type") or "").strip().strip("\"'").lower()
    if not ctype:
        return ["type のない条件（condition must have a "
                "'type' key）"]
    if ctype not in _TAIL_COND_TYPES:
        return [f"未知の条件 type={ctype}（unknown condition "
                "type。正規は " + " / ".join(_TAIL_COND_TYPES)
                + " のみで、OTel の rate_limiting / composite "
                "等は使えない）"]
    probs = []
    mt = (cond.get("match_type") or "").strip().strip("\"'").lower()
    if mt and mt not in ("strict", "exists", "regex"):
        probs.append(f"{ctype} の match_type={mt}（正規は "
                     "strict / exists / regex のみ。exact / "
                     "contains / gt 等は invalid match_type）")
    if ctype == "status_code":
        raw = (cond.get("status_codes") or "").strip()
        if not raw:
            probs.append("status_code に status_codes がない"
                         "（missing 'status_codes'）")
        elif not (raw.startswith("[") and raw.endswith("]")):
            probs.append("status_codes が配列でない"
                         "（status_codes must be an array）")
        else:
            vals = [x.strip().strip("\"'")
                    for x in raw[1:-1].split(",") if x.strip()]
            if not vals:
                probs.append("status_codes が空配列で決して"
                             "一致しない")
            bad = [v for v in vals
                   if v.lower() not in ("unset", "ok", "error")]
            if bad:
                probs.append(
                    "status_codes の値 " + ", ".join(bad)
                    + "（正規は UNSET / OK / ERROR のみで、"
                    "500 や \"500\" のような HTTP ステータス"
                    "コードは invalid status code）")
    elif ctype == "latency":
        low = _to_float(cond.get("threshold_ms_low"))
        high = _to_float(cond.get("threshold_ms_high"))
        if not ((low or 0) > 0 or (high or 0) > 0):
            extra = ("threshold_ms は存在しないキーで無視"
                     "される。" if cond.get("threshold_ms")
                     else "")
            probs.append(
                "latency に threshold_ms_low / "
                "threshold_ms_high のどちらも正の値で"
                "設定されていない（either threshold_ms_low "
                "or threshold_ms_high must be set）。" + extra)
    elif ctype == "string_attribute":
        if not (cond.get("key") or "").strip():
            probs.append("string_attribute に key がない"
                         "（missing 'key'）")
        raw = (cond.get("values") or "").strip()
        if mt != "exists" and not raw:
            probs.append("string_attribute に values がない"
                         "（missing 'values'）")
        elif raw in ("[]", "[ ]"):
            probs.append("string_attribute の values が空配列"
                         "で決して一致しない")
    elif ctype == "numeric_attribute":
        if not (cond.get("key") or "").strip():
            probs.append("numeric_attribute に key がない")
        mn = _to_float(cond.get("min_value"))
        mx = _to_float(cond.get("max_value"))
        if cond.get("min_value") is None:
            probs.append("numeric_attribute に min_value が"
                         "ない（match_type: exists でも両方"
                         "必須）")
        if cond.get("max_value") is None:
            probs.append("numeric_attribute に max_value が"
                         "ない（match_type: exists でも両方"
                         "必須）")
        if mn is not None and mx is not None and mn > mx:
            probs.append("numeric_attribute の min_value > "
                         "max_value（'min_value' must be less "
                         "than 'max_value'）")
    elif ctype == "boolean_attribute":
        if not (cond.get("key") or "").strip():
            probs.append("boolean_attribute に key がない")
        if cond.get("value") is None:
            probs.append("boolean_attribute に value がない"
                         "（missing boolean 'value'）")
    elif ctype == "span_count":
        mn = _to_float(cond.get("min_spans"))
        mx = _to_float(cond.get("max_spans"))
        if cond.get("min_spans") is None:
            probs.append("span_count に min_spans がない")
        if cond.get("max_spans") is None:
            probs.append("span_count に max_spans がない"
                         "（missing 'max_spans'）")
        if mn is not None and mx is not None and mn > mx:
            probs.append("span_count の min_spans > max_spans")
    elif ctype == "trace_state":
        raw = (cond.get("values") or "").strip()
        if not raw:
            probs.append("trace_state に values がない"
                         "（missing 'values'。値は "
                         "\"vendor=sampled\" 形式の文字列配列）")
        elif raw in ("[]", "[ ]"):
            probs.append("trace_state の values が空配列で"
                         "決して一致しない")
    return probs


def _f268_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        raw_procs = c.props.get("_processors") or ""
        for entry in raw_procs.split(";"):
            parts = [x for x in entry.split("|") if x]
            if not parts or parts[0].strip().lower() != "sampling":
                continue
            pairs = []
            for part in parts[1:]:
                if "=" in part:
                    k, v = part.split("=", 1)
                    pairs.append((k.strip().lower(), v.strip()))
            stype = ""
            for k, v in pairs:
                if k == "type":
                    stype = v.strip().strip("\"'").lower()
                    break
            if stype != "tail":
                continue
            # Group condition items after the conditions marker.
            conds = []
            cur = None
            in_conds = False
            for k, v in pairs:
                if k == "conditions":
                    in_conds = True
                    continue
                if not in_conds:
                    continue
                if k == "type":
                    cur = {"type": v}
                    conds.append(cur)
                elif cur is None:
                    cur = {k: v}
                    conds.append(cur)
                else:
                    cur.setdefault(k, v)
            problems = []
            for cond in conds:
                if any(_is_placeholder(str(x))
                       for x in cond.values()):
                    continue
                problems.extend(_tail_condition_problems(cond))
            if problems:
                f.append(Finding(
                    "F268", "medium",
                    "sampling tail conditions の不正形で実起動が"
                    "失敗する／決して一致しない"
                    "（--dry-run は通る）",
                    "；".join(problems)
                    + "。5.2.2 実測ではこれらは --dry-run "
                    "成功のまま実起動が終了コード255となり"
                    "パイプライン全体が止まった（空配列のみ"
                    "起動は通るが条件が決して一致しない）。"
                    "conditions は variant property で "
                    "--dry-run では中身が検証されない。",
                    "条件を正規形に直す（status_codes は "
                    "[ERROR] 形式、latency は "
                    "threshold_ms_low/high、match_type は "
                    "strict/exists/regex）。デプロイ前の "
                    "--dry-run だけでは検出できないため、"
                    "起動ログの failed to create conditions "
                    "も監視する。",
                    FLUENT_SAMPLING_1230 + "（conditions）／"
                    + OWN_MEASUREMENT_1230,
                    FLUENT_APPLIES, c.label))
    return f


def _v173_v174_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        if c.kind == "transform" and ctype == "sample":
            ratio = _to_float(c.get("ratio"))
            rate = _to_float(c.get("rate"))
            if ratio is not None and ratio > 1:
                f.append(Finding(
                    "V173", "medium",
                    "sample ratio が1を超え全量保持になる"
                    "（パーセント表記の取り違え）",
                    f"ratio={c.get('ratio')}。ratio は保持率"
                    "そのもの（0.13 で13%）で、13 のような"
                    "パーセント表記は validate を通過し"
                    "全量保持になる（0.64.0 実測: ratio=13.0 "
                    "で20件全て配送、警告なし）。13% の"
                    "つもりなら意図と逆に全量が下流へ流れ、"
                    "コストと負荷が跳ねる。",
                    "ratio を 0〜1 の保持率に直すか、rate"
                    "（N件に1件保持）で書き直す。",
                    VECTOR_SAMPLE_1230 + "（ratio / rate）／"
                    + OWN_MEASUREMENT_1230,
                    VECTOR_APPLIES, c.label))
            elif rate == 1 or ratio == 1:
                field = "rate" if rate == 1 else "ratio"
                f.append(Finding(
                    "V173", "low",
                    "sample " + field + "=1 でサンプリングが"
                    "無効（全量保持）",
                    field + "=1 は保持率100%で、sample を"
                    "置いても何も落ちない（0.64.0 実測: "
                    "20件全て配送）。1% のつもりなら "
                    "rate=100 / ratio=0.01 が正しく、"
                    "全量通過に気づけない。",
                    "意図した保持率か確認する。全量保持が"
                    "意図通りなら sample 自体を外すか、"
                    "抑制設定に理由を残す。",
                    VECTOR_SAMPLE_1230 + "（ratio / rate）／"
                    + OWN_MEASUREMENT_1230,
                    VECTOR_APPLIES, c.label))
        if c.kind == "transform" and ctype == "aggregate":
            iv = _to_float(c.get("interval_ms"))
            if iv is not None and iv == 0:
                sev, title, detail = (
                    "medium",
                    "aggregate interval_ms=0 は validate を"
                    "通るが実起動で失敗する",
                    "interval_ms=0。validate は通過するが"
                    "実起動は interval_ms must be greater "
                    "than 0 で終了コード78となる"
                    "（0.64.0 実測）。")
            elif iv is not None and iv >= 900000:
                sev, title, detail = (
                    "medium",
                    "aggregate interval_ms が15分以上で"
                    "フラッシュが大きく遅れる",
                    f"interval_ms={c.get('interval_ms')}"
                    f"（約{iv / 60000:g}分）。フラッシュは "
                    "interval_ms が唯一の契機で、その間"
                    "メトリクスは見えず、異常終了時は"
                    "未フラッシュ分が失われる。秒や分の"
                    "つもりで桁を誤るとこの形になる"
                    "（3600000=1時間も validate 通過を実測）。")
            elif iv is not None and 300000 <= iv < 900000:
                sev, title, detail = (
                    "low",
                    "aggregate interval_ms が5分以上で"
                    "フラッシュが遅れる",
                    f"interval_ms={c.get('interval_ms')}"
                    f"（約{iv / 60000:g}分）。その間"
                    "メトリクスは見えず、異常終了時は"
                    "未フラッシュ分が失われる。")
            elif iv is not None and 0 < iv < 1000:
                sev, title, detail = (
                    "low",
                    "aggregate interval_ms が1秒未満で集約が"
                    "ほぼ効かない",
                    f"interval_ms={c.get('interval_ms')}。"
                    "ミリ秒単位のため、10秒のつもりの 10 は "
                    "10ms ごとのフラッシュになり集約が"
                    "ほぼ効かず下流へ細切れメトリクスが"
                    "流れる（interval_ms=10 も validate "
                    "通過を実測）。")
            else:
                sev = None
            if sev:
                f.append(Finding(
                    "V174", sev, title, detail,
                    "集計窓に合わせて interval_ms を"
                    "ミリ秒で明示する（既定10000）。"
                    "意図通りなら抑制設定に理由を残す。",
                    VECTOR_AGGREGATE_1230
                    + "（interval_ms）／"
                    + OWN_MEASUREMENT_1230,
                    VECTOR_APPLIES, c.label))
    return f


# --- 2026-12-26 13:30 session (F269-F270, V175-V176) ---
# Measured on Fluent Bit 5.2.2 / Vector 0.64.0, local only:
# - F269: sampling_settings is a variant property whose inner
#   keys --dry-run does not validate. probabilistic accepts
#   only sampling_percentage; tail accepts only decision_wait /
#   max_traces / legacy_reconcile. Any other key inside
#   sampling_settings (decision_wait under probabilistic,
#   sampling_percentage under tail, OTel num_traces, typos)
#   passes --dry-run but real startup exits 255. An empty
#   sampling_settings block fails the same way ("rules must
#   be a map"), as do non-boolean debug / legacy_reconcile.
#   Flat sampling_percentage / decision_wait directly under
#   the processor IS caught by --dry-run, so it is not ruled.
#   max_traces 0/-5 and decision_wait 0s/abc start cleanly.
# - F270: cumulative_to_delta initial_value accepts only
#   auto / keep / drop (case-insensitive); kept / preserve /
#   kepp pass --dry-run but startup exits 255. Non-boolean
#   drop_first / drop_on_reset and negative max_series /
#   max_staleness fail the same way (defaults max_series
#   65536, max_staleness 3600 from the error message).
#   drop_first is used only when initial_value is unset, so
#   setting both silently ignores drop_first. Unknown keys
#   are caught by --dry-run and are not ruled.
# - V175: sample key_field is a bare field name, not a
#   template (group_by is the template). key_field
#   "{{ level }}" validates and samples independently per
#   event (10/100 proportional), silently losing the
#   per-key consistency. A low-cardinality key_field makes
#   the rate apply to buckets all-or-nothing: ratio 0.1
#   key_field level delivered 0/100, ratio 0.5 key_field
#   service (one bucket) delivered 100/100.
# - V176: sample group_by is a template; a bare
#   group_by: service renders as the constant "service"
#   for every event, silently collapsing all groups into
#   one (validate passes).
OWN_MEASUREMENT_1330 = ("自社実測（2026-12-26、Vector 0.64.0 / "
                        "Fluent Bit 5.2.2 実バイナリ再現）")
FLUENT_SAMPLING_1330 = ("https://docs.fluentbit.io/manual/"
                        "data-pipeline/processors/sampling")
FLUENT_CTD_1330 = ("https://docs.fluentbit.io/manual/"
                   "data-pipeline/processors/cumulative-to-delta")
VECTOR_SAMPLE_1330 = ("https://vector.dev/docs/reference/"
                      "configuration/transforms/sample/")

_FB_BOOL = frozenset(("true", "false", "on", "off", "yes",
                      "no", "1", "0"))


def _proc_pairs(entry):
    parts = [x for x in entry.split("|") if x]
    if not parts:
        return "", []
    pairs = []
    for part in parts[1:]:
        if "=" in part:
            k, v = part.split("=", 1)
            pairs.append((k.strip().lower(), v.strip()))
    return parts[0].strip().lower(), pairs


def _f269_f270_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        raw_procs = c.props.get("_processors") or ""
        for entry in raw_procs.split(";"):
            pname, pairs = _proc_pairs(entry)
            if not pname:
                continue
            kv = {}
            for k, v in pairs:
                kv.setdefault(k, v)
            if pname == "sampling":
                stype = kv.get("type", "").strip() \
                    .strip("\"'").lower()
                if stype not in ("probabilistic", "tail"):
                    continue  # F267 covers missing/unknown type
                allowed = (("sampling_percentage",)
                           if stype == "probabilistic" else
                           ("decision_wait", "max_traces",
                            "legacy_reconcile"))
                problems = []
                in_settings = False
                saw_settings = False
                settings_keys = []
                for k, v in pairs:
                    if k == "sampling_settings":
                        in_settings = True
                        saw_settings = True
                        continue
                    if k == "conditions":
                        in_settings = False
                        continue
                    if in_settings:
                        settings_keys.append(k)
                        if k not in allowed and \
                                not _is_placeholder(v):
                            problems.append(
                                "sampling_settings 内の "
                                + k + "（" + stype
                                + " で有効なのは "
                                + " / ".join(allowed)
                                + " のみ。OTel Collector の "
                                "num_traces 等も使えない）")
                if saw_settings and not settings_keys:
                    problems.append(
                        "sampling_settings が空（rules must "
                        "be a map）")
                for bkey in ("debug", "legacy_reconcile"):
                    bval = kv.get(bkey)
                    if bval is not None and \
                            bval.strip().strip("\"'").lower() \
                            not in _FB_BOOL and \
                            not _is_placeholder(bval):
                        problems.append(
                            bkey + "=" + bval
                            + " は真偽値でない（invalid "
                            "value for boolean property）")
                if problems:
                    f.append(Finding(
                        "F269", "medium",
                        "sampling_settings の中身が不正で実起動が"
                        "失敗する（--dry-run は通る）",
                        "；".join(problems)
                        + "。5.2.2 実測ではこれらは "
                        "--dry-run 成功のまま実起動が終了"
                        "コード255となりパイプライン全体が"
                        "止まった。sampling_settings は "
                        "variant property で --dry-run では"
                        "中身が検証されない（直下に書いた "
                        "sampling_percentage / decision_wait "
                        "は --dry-run で弾かれる）。",
                        "sampling_settings の中を " + stype
                        + " 用の正規キー（"
                        + " / ".join(allowed)
                        + "）だけにする。空の "
                        "sampling_settings は削除する。",
                        FLUENT_SAMPLING_1330
                        + "（sampling_settings）／"
                        + OWN_MEASUREMENT_1330,
                        FLUENT_APPLIES, c.label))
            if pname == "cumulative_to_delta":
                problems = []
                iv = kv.get("initial_value")
                if iv is not None and \
                        iv.strip().strip("\"'").lower() \
                        not in ("auto", "keep", "drop") and \
                        not _is_placeholder(iv):
                    problems.append(
                        "initial_value=" + iv
                        + "（正規は auto / keep / drop のみ、"
                        "大文字小文字不問。invalid "
                        "'initial_value' option）")
                for bkey in ("drop_first", "drop_on_reset"):
                    bval = kv.get(bkey)
                    if bval is not None and \
                            bval.strip().strip("\"'").lower() \
                            not in _FB_BOOL and \
                            not _is_placeholder(bval):
                        problems.append(
                            bkey + "=" + bval
                            + " は真偽値でない（invalid "
                            "value for boolean property）")
                for nkey in ("max_series", "max_staleness"):
                    nval = _to_float(kv.get(nkey))
                    if nval is not None and nval < 0:
                        problems.append(
                            nkey + "=" + kv[nkey]
                            + " が負（invalid limits。既定は "
                            "max_series 65536 / "
                            "max_staleness 3600）")
                if problems:
                    f.append(Finding(
                        "F270", "medium",
                        "cumulative_to_delta の値ミスで実起動が"
                        "失敗する（--dry-run は通る）",
                        "；".join(problems)
                        + "。5.2.2 実測ではこれらは "
                        "--dry-run 成功のまま実起動が終了"
                        "コード255となりパイプライン全体が"
                        "止まった。未知キー自体は "
                        "--dry-run で弾かれるが、値の中身は"
                        "検証されない。",
                        "initial_value は auto / keep / drop、"
                        "drop_first / drop_on_reset は真偽値、"
                        "max_series / max_staleness は 0 以上"
                        "に直す。初回サンプルを残すなら "
                        "initial_value: keep（累積総量が一発"
                        "delta として出る点に注意）。",
                        FLUENT_CTD_1330 + "／"
                        + OWN_MEASUREMENT_1330,
                        FLUENT_APPLIES, c.label))
                elif iv is not None and \
                        kv.get("drop_first") is not None:
                    f.append(Finding(
                        "F270", "low",
                        "cumulative_to_delta で initial_value と "
                        "drop_first を両方指定し drop_first が"
                        "無視される",
                        "drop_first は initial_value 未設定時"
                        "の互換オプションで、両方書くと "
                        "drop_first は使われない（5.2.2 "
                        "ヘルプ明記・実起動確認）。初回"
                        "サンプルの扱いが意図と逆でも警告は"
                        "出ない。",
                        "initial_value に一本化し drop_first "
                        "を削除する。",
                        FLUENT_CTD_1330 + "／"
                        + OWN_MEASUREMENT_1330,
                        FLUENT_APPLIES, c.label))
    return f


def _v175_v176_findings(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        ctype = (c.get("type") or "").strip().strip("\"'").lower()
        if c.kind != "transform" or ctype != "sample":
            continue
        ratio = _to_float(c.get("ratio"))
        rate = _to_float(c.get("rate"))
        keep_all = (ratio is not None and ratio >= 1) or rate == 1
        key_field = (c.get("key_field") or "").strip() \
            .strip("\"'")
        helm = "{{ ." in key_field or "{{." in key_field
        if key_field and not helm and \
                "${" not in key_field:
            if "{{" in key_field or "${" in key_field:
                f.append(Finding(
                    "V175", "medium",
                    "sample key_field がテンプレート表記で"
                    "キー別一貫性が失われる",
                    f"key_field = {key_field!r}。key_field "
                    "はテンプレートではなく裸のフィールド名"
                    "で（group_by がテンプレート）、この表記"
                    "では同名フィールドが見つからずイベント"
                    "単位の独立サンプリングにフォールバック"
                    "する（0.64.0 実測: key_field "
                    "'{{ level }}' ratio 0.1 で100件中10件が"
                    "比例配分で配送、validate 通過）。"
                    "同一トランザクションを揃えて残す／落とす"
                    "一貫性だけが静かに失われる。",
                    "key_field は裸のフィールド名にする"
                    "（例: key_field: transaction_id）。",
                    VECTOR_SAMPLE_1330 + "（key_field）／"
                    + OWN_MEASUREMENT_1330,
                    VECTOR_APPLIES, c.label))
            elif not keep_all and key_field.lower() \
                    .rsplit(".", 1)[-1] in _LOW_CARDINALITY:
                f.append(Finding(
                    "V175", "medium",
                    "sample key_field が低カーディナリティ項目で"
                    "バケット単位の全滅／全通過になる",
                    f"key_field = {key_field!r}。率はバケット"
                    "（キーの相異なる値）単位に適用されるため、"
                    "level / service 等の分類項目では保持率が"
                    "比例にならず、バケットごとに全滅か全通過"
                    "かが決定的に決まる（0.64.0 実測: ratio "
                    "0.1 key_field level で100件中0件、ratio "
                    "0.5 key_field service で100件全て配送、"
                    "いずれも validate 通過・警告なし）。",
                    "key_field には transaction_id / "
                    "request_id 等の高カーディナリティ項目を"
                    "使う。分類項目ごとに公平に間引きたい"
                    "場合は group_by テンプレートを使う。",
                    VECTOR_SAMPLE_1330 + "（key_field）／"
                    + OWN_MEASUREMENT_1330,
                    VECTOR_APPLIES, c.label))
        group_by = (c.get("group_by") or "").strip().strip("\"'")
        if group_by and "{{" not in group_by and \
                not _is_placeholder(group_by):
            f.append(Finding(
                "V176", "low",
                "sample group_by が裸の文字列で全イベント"
                "1グループになる",
                f"group_by = {group_by!r}。group_by は"
                "テンプレートで、裸の文字列は全イベントで"
                "定数としてレンダリングされ、グループ別の"
                "公平な間引きが静かに無効化される"
                "（0.64.0 実測: group_by service は "
                "validate 通過で単一グループとして配送）。"
                "key_field（裸のフィールド名）との非対称が"
                "事故源。",
                "group_by はテンプレート表記にする"
                "（例: group_by: '{{ service }}'）。",
                VECTOR_SAMPLE_1330 + "（group_by）／"
                + OWN_MEASUREMENT_1330,
                VECTOR_APPLIES, c.label))
    return f


def _audit_fluent_components(comps) -> list[Finding]:
    f: list[Finding] = []
    for c in comps:
        if c.props.get("_merge_unresolved"):
            f.append(Finding(
                "G002", "high",
                "未解決の YAML アンカー参照（Fluent Bit が読み込み拒否）",
                "アンカー *" + c.props["_merge_unresolved"] + " が設定内の"
                "どこにも定義されていない。Fluent Bit 5.2.2 は "
                "unresolved alias として読み込みを中止する（2026-12-23"
                "実測）ため、この設定はそのままでは起動しない。継承値を"
                "不明として黙ると、起動しない設定が「問題なし」に"
                "見えるため監査不完全として high にする。",
                "アンカー定義を追加するか、参照を実値に書き換えてから"
                "再監査する。",
                OWN_MEASUREMENT_FLUENT, "Fluent Bit 5.2（実測）", c.label))
    f.extend(_f078_f081_findings(comps))
    f.extend(_f082_f083_findings(comps))
    f.extend(_f084_f085_findings(comps))
    f.extend(_f086_findings(comps))
    f.extend(_f087_f089_findings(comps))
    f.extend(_f090_f092_findings(comps))
    f.extend(_f093_f094_findings(comps))
    f.extend(_f095_f100_findings(comps))
    f.extend(_f101_f104_findings(comps))
    f.extend(_f105_f109_findings(comps))
    f.extend(_f110_f113_findings(comps))
    f.extend(_f114_f117_findings(comps))
    f.extend(_f118_f123_findings(comps))
    f.extend(_f124_f132_findings(comps))
    f.extend(_f133_f140_findings(comps))
    f.extend(_f141_f142_findings(comps))
    f.extend(_f143_f146_findings(comps))
    f.extend(_f147_f152_findings(comps))
    f.extend(_f153_f158_findings(comps))
    f.extend(_f159_f164_findings(comps))
    f.extend(_f165_f170_findings(comps))
    f.extend(_f171_f176_findings(comps))
    f.extend(_f177_f182_findings(comps))
    f.extend(_f183_f188_findings(comps))
    f.extend(_f189_f194_findings(comps))
    f.extend(_f195_f201_findings(comps))
    f.extend(_f202_f207_findings(comps))
    f.extend(_f208_f213_findings(comps))
    f.extend(_f214_f222_findings(comps))
    f.extend(_f223_f229_findings(comps))
    f.extend(_f230_f235_findings(comps))
    f.extend(_f236_f243_findings(comps))
    f.extend(_f244_f250_findings(comps))
    f.extend(_f251_f253_findings(comps))
    f.extend(_f255_findings(comps))
    f.extend(_f256_findings(comps))
    f.extend(_f258_f259_findings(comps))
    f.extend(_f260_findings(comps))
    f.extend(_f261_f263_findings(comps))
    f.extend(_f264_f265_findings(comps))
    f.extend(_f266_f267_findings(comps))
    f.extend(_f268_findings(comps))
    f.extend(_f269_f270_findings(comps))
    inputs = [c for c in comps if c.kind == "input"]
    outputs = [c for c in comps if c.kind == "output"]
    service = next((c for c in comps if c.kind == "service"), None)
    # storage.inherit (official manual, service section; default off):
    # inputs without their own storage.type inherit the SERVICE-level
    # storage.type. Without this, the documented "filesystem for all
    # inputs" shape drew a false F003 high on every input.
    inherit_storage = None
    if service is not None and _truthy(service.get("storage.inherit") or ""):
        inherit_storage = (service.get("storage.type") or "").strip().lower() \
            or None

    def effective_storage(c) -> str:
        own = (c.get("storage.type") or "").strip().lower()
        if own:
            return own
        return inherit_storage or "memory"

    any_filesystem = any(effective_storage(c) == "filesystem"
                         for c in inputs)

    # F026: classic-format inline comments. There is no inline
    # comment in classic format -- the rest of the line is the
    # value. Measured 5.2.2: `Match app # comment` delivered 0/3
    # events with no error (the pattern includes the comment),
    # `Retry_Limit False # unlimited` warns once and falls back to
    # the default 1, and `storage.type filesystem # durable` is a
    # startup error. The first two are silent loss; the third at
    # least fails loudly, hence the severity split.
    for c in comps:
        keys = (c.props.get("_inline_comment") or "").split(",")
        keys = [k for k in keys if k]
        if not keys:
            continue
        silent = any(k in ("match", "retry_limit", "tag") for k in keys)
        f.append(Finding(
            "F026", "high" if silent else "medium",
            "classic 形式の行内コメントは値として読まれる",
            "Fluent Bit classic 形式に行内コメントはない。"
            + "、".join(keys) + " の値は「 #」以降も含めて読まれる"
            "（5.2.2 実測: Match に付けるとパターン不一致で全件削除、"
            "Retry_Limit に付けると警告のみで既定1に戻る、"
            "storage.type に付けると起動エラー）。YAML 形式では"
            "行内コメントは正常に処理される。",
            "コメントを独立行に移すか、YAML 形式に移行する。",
            OWN_MEASUREMENT_INLINE, FLUENT_APPLIES, c.label))


    # F045: systemd_filter_type and + same single-valued key with
    # different values can never match (official: default or, and
    # requires all filters). Dry-run passes it (5.2.2 measured).
    # Keys limited to fields journald sets once per entry; repeatable
    # or free-form keys are not judged.
    for c in inputs:
        if (c.get("name") or "").lower() != "systemd":
            continue
        if (c.get("systemd_filter_type") or "").strip().lower() != "and":
            continue
        by_key = {}
        for entry in (c.get("systemd_filter") or "").split(","):
            if "=" not in entry:
                continue
            k, v = entry.split("=", 1)
            by_key.setdefault(k.strip().upper(), set()).add(v.strip())
        single = {"_SYSTEMD_UNIT", "_EXE", "SYSLOG_IDENTIFIER",
                  "_HOSTNAME", "PRIORITY"}
        bad = {k: sorted(v) for k, v in by_key.items()
               if k in single and len(v) > 1}
        if bad:
            desc = "、".join(f"{k}=" + "／".join(v)
                              for k, v in sorted(bad.items()))
            placeholder = any(_is_placeholder(x)
                              for v in bad.values() for x in v)
            f.append(Finding(
                "F045", "info" if placeholder else "high",
                "systemd_filter_type and で同一キーの異値が矛盾"
                "（収集ゼロ）",
                "systemd_filter に " + desc + " があり、結合は and"
                "（既定は or、公式）。and では全フィルタ一致が必須"
                "だが、これらの journal フィールドは1エントリに"
                "1値しか持たないため同時一致は不可能で、対象は"
                "常時ゼロになる。複数ユニットを列挙する典型設定は"
                "既定の or で初めて両方拾える。5.2.2 --dry-run は"
                "この矛盾設定を通す（実測）ため、エラーではなく"
                "「ログが来ない」だけになる。",
                "複数ユニットの列挙が目的なら systemd_filter_type "
                "を or（既定）に戻す。絞り込みが目的なら同一キー"
                "の異値を1つにし、別キーとの組み合わせで書く。",
                FLUENT_SYSTEMD + "（systemd_filter / "
                "systemd_filter_type）／" + OWN_MEASUREMENT_FB_SYSTEMD,
                FLUENT_APPLIES, c.label))

    # F075: systemd Read_From_Tail On without a cursor DB. Official
    # docs: read_from_tail skips entries already stored in journald
    # and the cursor is persisted only via db, so every restart
    # seeks to the tail again and downtime entries are skipped for
    # good. Explicit On can be an intentional latest-only design,
    # hence medium (the tail analogue F004 is high because it is
    # the default). A DB on a volatile path (/tmp, /run) decays to
    # the same behaviour after recreation, hence low. Restart
    # behaviour is docs-based; --dry-run passing both shapes was
    # measured 2026-12-24 (no synthetic journal available).
    for c in inputs:
        if (c.get("name") or "").lower() != "systemd":
            continue
        rft = c.get("read_from_tail")
        db = (c.get("db") or "").strip().strip("\"'")
        if _is_placeholder(rft) and not db:
            f.append(Finding(
                "F075", "info",
                "systemd 入力に DB がなく Read_From_Tail は"
                "プレースホルダ",
                "DB が無く Read_From_Tail の実効値が不明。有効なら"
                "再起動のたびに journal 末尾へシークし、停止中の"
                "エントリが毎回スキップされる（公式: read_from_tail "
                "は格納済みエントリをスキップし、カーソル永続化は "
                "db のみ）。",
                "DB ファイルを指定してカーソルを永続化するか、"
                "展開後の値を確認する。",
                FLUENT_SYSTEMD + "（read_from_tail / db）／"
                + OWN_MEASUREMENT_1030,
                FLUENT_APPLIES, c.label))
        elif _truthy(rft or "") and not db:
            f.append(Finding(
                "F075", "medium",
                "systemd 入力 Read_From_Tail 有効で DB なし"
                "（再起動ごとに停止中分が消える）",
                "Read_From_Tail 有効では格納済み journal エントリを"
                "スキップして新規分から読む（公式）が、カーソルを"
                "永続化する DB が無いため、初回だけでなく再起動の"
                "たびに末尾へシークし、停止中に書かれたエントリが"
                "恒久的に欠落する。5.2.2 --dry-run はこの構成を通す"
                "（2026-12-24 実測）。「初回だけ過去分を捨てたい」"
                "意図でも毎回同じことが起きる。",
                "DB ファイル（永続ボリューム上）を指定してカーソル"
                "を永続化する。常に最新のみでよい設計なら理由を"
                "記録して抑制する。",
                FLUENT_SYSTEMD + "（read_from_tail / db）／"
                + OWN_MEASUREMENT_1030,
                FLUENT_APPLIES, c.label))
        elif _truthy(rft or "") and (
                db.startswith("/tmp/") or db.startswith("/run/")
                or db in ("/tmp", "/run")):
            f.append(Finding(
                "F075", "low",
                "systemd 入力の DB が揮発領域（/tmp・/run 配下）",
                f"DB={db} は再作成で消えうる場所にあり、消えた"
                "再起動では Read_From_Tail により停止中エントリが"
                "スキップされる（公式: カーソル永続化は db のみ）。"
                "hostPath 等で実は永続化されている場合は誤検知。",
                "DB を永続ボリューム上に置く。永続化済みなら理由を"
                "記録して抑制する。",
                FLUENT_SYSTEMD + "（read_from_tail / db）／"
                + OWN_MEASUREMENT_1030,
                FLUENT_APPLIES, c.label))

    # F076: kubernetes filter Kube_Tag_Prefix vs the tag a tail
    # input actually produces (Tag head + dotted Path directory).
    # Measured 2026-12-24 on 5.2.2: a tag that does not fit the
    # prefix logs "skip filter" / "invalid pattern for given tag"
    # per record and is delivered without kubernetes metadata
    # (Merge_Log not applied), so downstream grep/routing on
    # $kubernetes fields drops it. The prefix is consumed by
    # length, so a same-length different string can still work
    # (info), while a length difference truncates or pads the pod
    # name (medium). Suppressed when the shape is intentionally
    # custom: Regex_Parser / Tag_Regex / use_journal, a rewrite_tag
    # filter anywhere (tag at filter time is then unknown), dynamic
    # <field> tags, placeholders, or a Match that cannot reach the
    # tail tag at all.
    kube_filters = [c for c in comps if c.kind == "filter"
                    and (c.get("name") or "").lower() == "kubernetes"]
    has_rewrite = any(c.kind == "filter"
                      and (c.get("name") or "").lower()
                      == "rewrite_tag" for c in comps)
    if kube_filters and not has_rewrite:
        tails = [c for c in inputs
                 if (c.get("name") or "").lower() == "tail"]
        for kf in kube_filters:
            if (kf.get("regex_parser") or kf.get("tag_regex")
                    or _truthy(kf.get("use_journal") or "")):
                continue
            prefix = (kf.get("kube_tag_prefix")
                      or "kube.var.log.containers.").strip().strip("\"'")
            if _is_placeholder(prefix):
                continue
            match = (kf.get("match") or "").strip().strip("\"'")
            if not match or kf.get("match_regex") is not None:
                continue
            for tail in tails:
                tag = (tail.get("tag") or "").strip().strip("\"'")
                path = (tail.get("path") or "").strip().strip("\"'")
                if (not tag or not path or "<" in tag
                        or _is_placeholder(tag)
                        or _is_placeholder(path)):
                    continue
                if "*" not in tag:
                    # Static tag: filename never enters the tag, so
                    # pod/namespace extraction has nothing to parse
                    # unless the tag itself carries the full name.
                    if tag.startswith(prefix) and "_" in tag[len(prefix):]:
                        continue
                    if not _glob_intersects(match, tag):
                        continue
                    f.append(Finding(
                        "F076", "medium",
                        "kubernetes フィルタに届く tail Tag が静的"
                        "（Pod 名を抽出できない）",
                        f"tail Tag={tag} に * が無く、ファイル名が"
                        f"タグに入らないため、Kube_Tag_Prefix="
                        f"{prefix} の後ろに Pod 名／namespace を"
                        "含む文字列が残らず、メタデータ付与は常に"
                        "失敗する（5.2.2 実測: skip filter / invalid "
                        "pattern のログとともにメタデータなしで配送"
                        "され、Merge_Log も適用されない）。下流が "
                        "$kubernetes フィールドで絞ると実質全件落ちる。",
                        "Tag を kube.* 形式（* にパスが展開される形）"
                        "にし、Kube_Tag_Prefix と対応させる。カスタム"
                        "形式なら Regex_Parser を明示する。",
                        FLUENT_KUBERNETES + "（Kube_Tag_Prefix）／"
                        + OWN_MEASUREMENT_1030,
                        FLUENT_APPLIES, kf.label))
                    continue
                head = tag.split("*", 1)[0]
                first_path = path.split(",")[0].strip()
                static_dir = first_path.split("*")[0]
                if not static_dir.endswith("/"):
                    static_dir = static_dir.rsplit("/", 1)[0] + "/"
                if "*" in static_dir or not static_dir.startswith("/"):
                    continue
                expected = head + static_dir.strip("/").replace(
                    "/", ".") + "."
                if expected == prefix:
                    continue
                if not _glob_intersects(match, expected + "*"):
                    continue
                same_len = len(expected) == len(prefix)
                f.append(Finding(
                    "F076", "info" if same_len else "medium",
                    "Kube_Tag_Prefix が tail Tag/Path と不一致"
                    "（kubernetes メタデータが付かない）",
                    f"tail Tag={tag} / Path={path} から展開される"
                    f"タグ接頭部は {expected} だが、Kube_Tag_Prefix"
                    f"は {prefix}。"
                    + ("長さが同じため現行実装では偶然動作する可能"
                       "性が高いが、保守性と将来の実装変更リスクと"
                       "して記録する。" if same_len else
                       "プレフィックスは長さ分だけ読み飛ばされる"
                       "ため Pod 名が切り取られる／余分な接頭部が"
                       "残り、API 照会が失敗してメタデータが付か"
                       "ない（5.2.2 実測: skip filter / invalid "
                       "pattern ログ、メタデータなしで配送、"
                       "Merge_Log 未適用）。下流が $kubernetes "
                       "フィールドで絞ると実質的なログ消失になる。"),
                    f"Kube_Tag_Prefix を {expected} に合わせるか、"
                    "Tag / Path 側を既定プレフィックスに合わせる。"
                    "カスタム形式なら Regex_Parser を明示する。",
                    FLUENT_KUBERNETES + "（Kube_Tag_Prefix）／"
                    + OWN_MEASUREMENT_1030,
                    FLUENT_APPLIES, kf.label))

    # F077: nats output publishes under the tag as subject, and
    # 5.2 rejects tags that are not valid subjects (measured
    # 5.2.2: space / * / > / empty segment / leading or trailing
    # dot -> "invalid NATS publish subject in tag" per chunk,
    # nothing published, no retry). invalid_subject_action
    # encode publishes under _flb_encoded.<hex> instead; reject
    # is the only other valid value and anything else fails
    # plugin init at startup (exit 255, measured). Literal tags
    # only: tail's * expands to the file path (not a literal *),
    # dynamic <field> tags and placeholders are unknown, and a
    # rewrite_tag filter makes the input tag stale, so then only
    # its literal New_Tag is judged.
    for c in outputs:
        if (c.get("name") or "").lower() != "nats":
            continue
        action_raw = c.get("invalid_subject_action")
        action = (action_raw or "").strip().strip("\"'").lower()
        if action_raw is not None and _is_placeholder(action_raw):
            f.append(Finding(
                "F077", "info",
                "nats invalid_subject_action はプレースホルダ",
                "実効値不明。有効値は reject（既定、無効 subject の"
                "タグは配送されず chunk ごと破棄、5.2.2 実測）と "
                "encode（_flb_encoded.<hex> 宛に発行）のみで、"
                "他の値は起動時に初期化失敗する。展開後の値を"
                "確認すること。",
                "展開後の invalid_subject_action が encode か、"
                "reject なら全タグが有効な subject か確認する。",
                FLUENT_NATS + "（invalid_subject_action）／"
                + OWN_MEASUREMENT_1230_FB,
                "Fluent Bit 5.2（5.2.2 実測）", c.label))
            continue
        if action and action not in ("reject", "encode"):
            f.append(Finding(
                "F077", "high",
                "nats invalid_subject_action が不正値"
                "（起動時に初期化失敗）",
                f"invalid_subject_action={action} は有効値 "
                "reject / encode のどちらでもない。5.2.2 実測では "
                "drop 等の値は「invalid value for "
                "invalid_subject_action」でプラグイン初期化に"
                "失敗し、終了コード255で起動しない。",
                "invalid_subject_action を reject か encode に"
                "直す。タグが有効な subject でない構成では "
                "encode が必要。",
                FLUENT_NATS + "（invalid_subject_action）／"
                + OWN_MEASUREMENT_1230_FB,
                "Fluent Bit 5.2（5.2.2 実測）", c.label))
            continue
        if action == "encode":
            continue
        match = (c.get("match") or "").strip().strip("\"'")
        if c.get("match_regex") is not None:
            continue
        candidates = []  # (tag, star_is_expansion, label)
        rewrites = [x for x in comps if x.kind == "filter"
                    and (x.get("name") or "").lower()
                    == "rewrite_tag"]
        if rewrites:
            for rw in rewrites:
                nt = (rw.get("new_tag") or "").strip().strip("\"'")
                if nt:
                    candidates.append((nt, False, rw.label))
        else:
            for inp in inputs:
                tag = (inp.get("tag") or "").strip().strip("\"'")
                if tag:
                    candidates.append(
                        (tag,
                         (inp.get("name") or "").lower() == "tail",
                         inp.label))
        for tag, star_expands, label in candidates:
            if "<" in tag or "$" in tag or _is_placeholder(tag):
                continue
            probe = tag.replace("*", "x") if star_expands else tag
            invalid = (
                any(ch in probe for ch in " \t*>")
                or probe.startswith(".") or probe.endswith(".")
                or ".." in probe)
            if not invalid:
                continue
            if match and not _glob_intersects(match, probe):
                continue
            f.append(Finding(
                "F077", "medium",
                "nats 出力に届くタグが有効な subject でない"
                "（chunk ごと破棄）",
                f"タグ {tag} は NATS publish subject として"
                "無効（空白・*・>・空セグメント・先頭/末尾ドット"
                "のいずれか）。5.2.2 実測では invalid_subject_"
                "action 未設定（reject）だと「invalid NATS "
                "publish subject in tag」のエラーログとともに"
                "chunk 全体が配送されず、リトライもされない。"
                "タグが全件この形なら全件消える。",
                "タグを有効な subject（ドット区切り、空白・*・> "
                "なし）に直すか、invalid_subject_action encode "
                "で _flb_encoded.<hex> 宛発行に切り替え、購読側"
                "も追随させる。",
                FLUENT_NATS + "（invalid_subject_action）／"
                + OWN_MEASUREMENT_1230_FB,
                "Fluent Bit 5.2（5.2.2 実測）", label))

    # F048: opentelemetry input tag_key is silently ignored
    # (measured 5.2.2; upstream #13174). The tag comes from the URI
    # (v1_logs) or a static tag, so Match patterns written against
    # the record value never match and routing drops everything
    # without a catch-all.
    for c in inputs:
        if (c.get("name") or "").lower() != "opentelemetry":
            continue
        tag_key = c.get("tag_key")
        if tag_key is None:
            continue
        f.append(Finding(
            "F048", "info" if _is_placeholder(tag_key) else "high",
            "opentelemetry 入力の tag_key は無視される"
            "（タグは v1_logs 等になる）",
            "tag_key=" + str(tag_key) + " が設定されているが、"
            "Fluent Bit 5.2.2 実測では警告なく無視され、OTLP "
            "レコードの属性値が app.foo でもタグは v1_logs に"
            "なった（--dry-run は通る）。上流 Issue #13174"
            "（2026-12-18 起票、対象 5.1.3）で未実装と報告され、"
            "5.2.2 は起票前のリリースのため修正は入っていない。"
            "レコード値からタグが付く前提で Match を書くと一致"
            "せず、catch-all がなければ全件がルーティングで"
            "消える。あっても誤配送先へ行く。",
            "tag_key に頼らず、静的 Tag か tag_from_uri 前提の"
            "Match に書き換えるか、rewrite_tag フィルタで"
            "レコード値からタグを付け直す。修正版が出たら"
            "この指摘は外す。",
            FLUENT_OTEL_ISSUE + "／" + OWN_MEASUREMENT_OTEL_TAG,
            "Fluent Bit <=5.2.2（実測＋上流 Issue）", c.label))

    # F027/F028: processor condition absent-field semantics (measured
    # 5.2.2, see OWN_MEASUREMENT_FB_CONDITION). Negation operators
    # treat a missing field as a match, so a typo'd field name -- or
    # records that simply lack the field -- widen a destructive
    # processor (content_modifier delete/hash, sql projection, grep
    # exclude) to every such record, silently. A field written
    # without the $ record-accessor prefix is always absent.
    for c in comps:
        raw_procs = c.props.get("_processors") or ""
        for entry in raw_procs.split(";"):
            parts = [x for x in entry.split("|") if x]
            if not parts:
                continue
            pname = parts[0].strip().lower()
            kv = {}
            ops = []
            fields = []
            for part in parts[1:]:
                if "=" not in part:
                    continue
                k, v = part.split("=", 1)
                k, v = k.strip().lower(), v.strip()
                kv.setdefault(k, v)
                if k == "op":
                    ops.append(v.lower())
                elif k == "field":
                    fields.append(v)
            destructive = (
                (pname == "content_modifier"
                 and kv.get("action", "").lower() in ("delete", "hash"))
                or pname == "sql"
                or (pname == "grep" and "exclude" in kv))
            neg_ops = [o for o in ops
                       if o in ("neq", "not_in", "not_regex")]
            if destructive and neg_ops:
                f.append(Finding(
                    "F027", "medium",
                    "否定条件付き破壊的 processor は欠けたフィールドにも"
                    "適用される",
                    pname + " processor の condition に否定演算子（"
                    + "、".join(sorted(set(neg_ops)))
                    + "）がある。Fluent Bit 5.2.2 実測では、条件の"
                    "フィールドがレコードに無い場合（綴り間違い、"
                    "一部のレコードにだけ無い等）に否定条件は真になり、"
                    "削除・ハッシュ化・射影がその全レコードに無言で"
                    "適用された（--dry-run も通過、警告なし）。"
                    "限定したつもりの範囲が全件に広がりうる。",
                    "フィールド名の綴りを確認し、対象レコードに必ず"
                    "存在するフィールドで条件を書く。欠落レコードを"
                    "除外したい場合は eq/in 等の肯定条件に書き換える"
                    "か、意図的であれば抑制設定で明示する。",
                    FLUENT_PROCESSORS + "（conditional processing）／"
                    + OWN_MEASUREMENT_FB_CONDITION,
                    FLUENT_APPLIES, c.label))
            if "operator" in kv:
                # Measured 5.2.2: condition-level operator: is not
                # read; op defaults to AND, so operator: OR silently
                # becomes AND (mixed true/false rules did not apply),
                # while operator: AND works by accident. Rule-level
                # operator: is a load error (missing 'op'), no rule.
                f.append(Finding(
                    "F029", "medium",
                    "processor condition の operator: は読まれない"
                    "（OR のつもりが AND になる）",
                    pname + " processor の condition に公式外の "
                    "operator: " + kv["operator"] + " がある。"
                    "Fluent Bit 5.2.2 実測では condition の結合演算子は "
                    "op: and|or で、operator: は無視されて既定の AND "
                    "になる。OR のつもりだと条件が狭まり、processor が"
                    "想定より実行されない（警告なし、--dry-run 通過）。"
                    "AND の場合は偶然一致して動く。",
                    "operator: を op: and / op: or に書き換える。",
                    FLUENT_PROCESSORS + "（conditional processing）／"
                    + OWN_MEASUREMENT_FB_CONDITION,
                    FLUENT_APPLIES, c.label))
            bad_fields = [x for x in fields if x and not x.startswith("$")]
            if bad_fields:
                f.append(Finding(
                    "F028", "medium",
                    "processor condition の field に $ がない",
                    pname + " processor の condition field「"
                    + "、".join(bad_fields)
                    + "」は record accessor 形式（$field）ではない。"
                    "Fluent Bit 5.2.2 実測では $ なしの field は"
                    "存在しないフィールドとして扱われ、eq では決して"
                    "一致せず（processor が一切実行されない）、neq "
                    "では常に一致した（全件適用）。どちらも警告なしで"
                    "--dry-run を通過する。",
                    "field を $field 形式（ネストは $field['child']）"
                    "に直す。",
                    FLUENT_PROCESSORS + "（conditional processing）／"
                    + OWN_MEASUREMENT_FB_CONDITION,
                    FLUENT_APPLIES, c.label))

    # F030/F031: processor condition value typing (measured 5.2.2 and
    # 5.1.5, see OWN_MEASUREMENT_FB_CONDITION). Rules are reconstructed
    # in field/op/value order; a processor's own value: (before any
    # condition field:) is not a rule and is ignored here.
    for c in comps:
        raw_procs = c.props.get("_processors") or ""
        for entry in raw_procs.split(";"):
            parts = [x for x in entry.split("|") if x]
            if not parts:
                continue
            pname = parts[0].strip().lower()
            rules = []
            cur = None
            for part in parts[1:]:
                if "=" not in part:
                    continue
                k, v = part.split("=", 1)
                k, v = k.strip().lower(), v.strip()
                if k == "field":
                    cur = {"field": v}
                    rules.append(cur)
                elif cur is not None and k in (
                        "op", "value", "value_unquoted_numeric"):
                    cur[k] = v.lower() if k == "op" else v
            for rule in rules:
                rop = rule.get("op", "")
                if rop in ("eq", "neq", "regex", "not_regex") and \
                        "value_unquoted_numeric" in rule:
                    f.append(Finding(
                        "F030", "medium",
                        "processor condition の引用なし数値 value は"
                        "一致しない",
                        pname + " processor の condition（" + rop
                        + " value: " + rule["value_unquoted_numeric"]
                        + "）は引用なしの数値である。Fluent Bit 5.2.2 /"
                        " 5.1.5 実測では eq/regex は数値フィールドにも"
                        "文字列フィールドにも決して一致せず、neq/"
                        "not_regex は常に一致した（警告なし、--dry-run"
                        " 通過）。引用した \"200\" は数値 200 にも文字列"
                        " \"200\" にも一致する。条件が常時不成立／常時"
                        "成立に倒れるため、processor が実行されない、"
                        "または全件に適用される。",
                        "value を引用して文字列にする（例: value: \""
                        + rule["value_unquoted_numeric"] + "\"）。",
                        FLUENT_PROCESSORS + "（conditional processing）／"
                        + OWN_MEASUREMENT_FB_CONDITION,
                        "Fluent Bit 5.1-5.2（実測）", c.label))
                if rop in ("gt", "lt", "gte", "lte"):
                    f.append(Finding(
                        "F031", "medium",
                        "processor condition の閾値演算子（gt/lt/gte/lte）"
                        "は閾値として働かない",
                        pname + " processor の condition に閾値演算子 "
                        + rop + " がある。Fluent Bit 5.2.2 / 5.1.5 "
                        "実測では、正の数値フィールド（数値文字列・"
                        "小数含む）に対して gt/gte は閾値（100〜"
                        "10^15 で確認、引用有無によらない）によらず"
                        "常に真、lt/lte は常に偽だった。0・欠落・"
                        "非数値フィールドは 0 として振る舞い、負の"
                        "閾値では4演算子とも偽になった。つまり閾値で"
                        "絞ったつもりの条件が、数値が正のレコード"
                        "全件に適用される／一切適用されない形に倒れる"
                        "（警告なし、--dry-run 通過）。",
                        "境界値サンプルレコードで実挙動を確認する。"
                        "閾値判定が必須なら、processor の前段で真偽"
                        "フラグを計算して eq で判定する形に置き換える"
                        "か、意図的であれば抑制設定で明示する。",
                        FLUENT_PROCESSORS + "（conditional processing）／"
                        + OWN_MEASUREMENT_FB_CONDITION,
                        "Fluent Bit 5.1-5.2（実測）", c.label))

    for c in inputs:
        storage = effective_storage(c)
        if storage == "memrb":
            # Explicit discard-by-design (like F016): medium, not high.
            # memrb_dropped_chunks/bytes metrics exist, so it is only
            # silent if nobody watches them.
            f.append(Finding("F006", "medium", "storage.type = memrb（最古チャンク破棄）",
                             "memrb は固定サイズのメモリリングバッファで、満杯になると入力を pause する代わりに最古のチャンクを捨てて読み続ける（公式 Buffering and storage、設計仕様）。明示的な破棄ポリシーだが、2026-12-26 実測では破棄が起きても /api/v1/metrics と Prometheus 形式のどちらにも memrb_dropped 系は現れず、output の dropped_records も 0 のままだった。監視で気づく前提にしないこと。",
                             "最新データ優先の意図的設計か確認し、破棄メトリクスを監視する。許容しないなら storage.type filesystem ＋ storage.path にする。",
                             FLUENT_MANUAL + "（Buffering and storage）", FLUENT_APPLIES, c.label))
        elif storage != "filesystem":
            storage_placeholder = _is_placeholder(
                c.get("storage.type") or inherit_storage)
            f.append(Finding("F003", "info" if storage_placeholder else "high",
                             "storage.type = memory",
                             "storage.type既定はmemoryで、未設定でもメモリ保持になる。SIGKILL/再起動で滞留分が消える。"
                             + ("ただし値はプレースホルダで実効値は不明なため info とした。展開後の値が filesystem か確認すること。"
                                if storage_placeholder else ""),
                             "storage.type filesystem ＋ storage.path を設定する。",
                             FLUENT_MANUAL + "（Buffering and storage）", FLUENT_APPLIES, c.label))
        if ("mem_buf_limit" not in c.props
                and storage not in ("filesystem", "memrb")):
            f.append(Finding("F002", "medium", "Mem_Buf_Limit 未設定",
                             "Mem_Buf_Limit は既定で無効。入力側の上限がないとメモリ膨張し、上限を設定した場合は到達時に入力が一時停止して、ローテーションで未読分が消えうる。",
                             "Mem_Buf_Limit を明示し、入力停止（paused ログ）を監視する。filesystem バッファ時は Mem_Buf_Limit は効かない点に注意。",
                             FLUENT_MANUAL + "（Backpressure）", FLUENT_APPLIES, c.label))
        if (c.get("name") or "").lower() == "tail" and not (
                "db" in c.props or c.has_suffix("db.sync") or "db.sync" in c.props):
            # Measured 5.2.2: without DB the restart position is decided
            # by Read_From_Head alone. Default (off): resume at EOF, so
            # lines appended while down are skipped. On: re-read from
            # the head, so downtime lines arrive but everything else
            # duplicates. The earlier wording claimed head re-read
            # unconditionally; that was wrong for the default.
            if _truthy(c.get("read_from_head") or ""):
                f.append(Finding(
                    "F004", "medium",
                    "tail 入力に DB がなく Read_From_Head 有効（再起動で重複）",
                    "DB が無いためオフセットが永続化されず、Read_From_Head "
                    "有効では再起動のたびに各ファイルを先頭から読み直す"
                    "（5.2.2 実測: 既存行が再配送された）。停止中の行は"
                    "拾えるが、重複を下流で吸収できないと二重計上になる。",
                    "DB ファイルを指定してオフセットを永続化する（置き場所は"
                    "再起動後も残るボリューム）。重複を許容する設計なら"
                    "下流の dedup を確認する。",
                    FLUENT_MANUAL + "（Tail input: DB / Read_From_Head）／"
                    + OWN_MEASUREMENT_TAIL_DB,
                    FLUENT_APPLIES, c.label))
            elif _is_placeholder(c.get("read_from_head")):
                f.append(Finding(
                    "F004", "info", "tail 入力に DB 未設定",
                    "DB が無く Read_From_Head はプレースホルダで実効値不明。"
                    "無効なら再起動時に末尾から再開し停止中の行が消え、"
                    "有効なら先頭から読み直して重複する（5.2.2 実測）。",
                    "DB ファイルを指定してオフセットを永続化する。",
                    FLUENT_MANUAL + "（Tail input: DB / Read_From_Head）／"
                    + OWN_MEASUREMENT_TAIL_DB,
                    FLUENT_APPLIES, c.label))
            else:
                f.append(Finding(
                    "F004", "high",
                    "tail 入力に DB がない（停止中の行が消える）",
                    "DB が無いとオフセットが永続化されず、Read_From_Head "
                    "既定（無効）では再起動時にファイル末尾から再開する"
                    "ため、停止中に追記された行はスキップされる"
                    "（5.2.2 実測: DB なしでは停止中の行が配送されず、"
                    "DB ありでは配送された）。再起動・アップグレード・"
                    "ノードドレインのたびに発生する。",
                    "DB ファイルを指定してオフセットを永続化する（置き場所は"
                    "再起動後も残るボリューム。揮発領域の DB は実質同じ"
                    "損失になる）。",
                    FLUENT_MANUAL + "（Tail input: DB / Read_From_Head）／"
                    + OWN_MEASUREMENT_TAIL_DB,
                    FLUENT_APPLIES, c.label))
        if storage == "filesystem" and "mem_buf_limit" in c.props:
            # Official backpressure docs: mem_buf_limit does not affect
            # filesystem-buffered inputs; pausing is governed by
            # storage.pause_on_chunks_overlimit. False assurance, low.
            f.append(Finding(
                "F015", "low",
                "filesystem 入力の Mem_Buf_Limit は効かない",
                "Mem_Buf_Limit は memory バッファ専用の上限で、"
                "storage.type filesystem の入力では pause せず、"
                "チャンクは down としてディスクへ書き続けられる"
                "（公式 Backpressure）。意図したメモリ上限は効いて"
                "おらず、実際の損失境界は出力側 "
                "storage.total_limit_size の到達（最古チャンク破棄）。",
                "メモリ上限のつもりなら外すか、pause させたいなら "
                "storage.pause_on_chunks_overlimit を検討する"
                "（pause 中のローテーション損失とトレードオフ）。"
                "ディスク上限は storage.total_limit_size で明示する。",
                FLUENT_MANUAL + "（Backpressure / Buffering and storage）",
                FLUENT_APPLIES, c.label))
        if (c.get("name") or "").lower() == "tail":
            # F023: Ignore_Older judges by mtime. A value shorter than a
            # plausible downtime makes the restart skip unread files;
            # with ignore_active_older_files the monitored file itself
            # is dropped and rotation then skips the new file's head
            # (fluent-bit#11406, 60s + active-ignore + DB present).
            # Thresholds are judgement calls, stated as such: <5m
            # medium, <1h low, active-ignore raises one notch.
            ignore_older = _parse_duration_secs(c.get("ignore_older"))
            if ignore_older is not None and ignore_older < 3600:
                active = _truthy(c.get("ignore_active_older_files") or "")
                severity = "medium" if (ignore_older < 300 or active) else "low"
                f.append(Finding(
                    "F023", severity,
                    "Ignore_Older が短く未読ファイルを捨てうる",
                    f"Ignore_Older は{ignore_older:g}秒で、mtime がそれより"
                    "古いファイルは無視される。停止・障害がこの時間を超えると"
                    "復旧時に未読分が古いと判定されて捨てられ得る"
                    + ("。ignore_active_older_files 有効では監視中ファイル"
                       "自体も対象から外れ、その後のローテーションで新"
                       "ファイル冒頭がスキップされた実測報告がある"
                       "（fluent-bit#11406、DB 指定ありでも発生）。"
                       if active else "。")
                    + "閾値（5分／1時間）は公式推奨ではなく、短い停止でも"
                    "超え得る時間からの目安。",
                    "想定する最大停止時間より長くする（FD 削減が目的でも "
                    "1d 等の長い値で足りることが多い）。"
                    "ignore_active_older_files の併用は特に慎重に。",
                    FLUENT_MANUAL + "（Tail input: Ignore_Older）／"
                    "https://github.com/fluent/fluent-bit/issues/11406",
                    FLUENT_APPLIES, c.label))
            # F024: pause_on_chunks_overlimit is a per-INPUT setting
            # (candidate-13 verification corrected the earlier note
            # that placed it on outputs). On = pause instead of writing
            # to filesystem past max_chunks_up; rotation during the
            # pause loses the rotated part. Off (default) trades that
            # for total_limit_size oldest-chunk discard. Info only.
            if storage == "filesystem" and _truthy(
                    c.get("storage.pause_on_chunks_overlimit") or ""):
                f.append(Finding(
                    "F024", "info",
                    "storage.pause_on_chunks_overlimit 有効（pause 中のローテーション損失）",
                    "入力側設定で、filesystem バッファの上限 "
                    "（storage.max_chunks_up、既定128）到達時に入力を "
                    "pause する。pause 中にログファイルがローテーション／"
                    "削除されるとその分は失われる。既定 off はディスクへ"
                    "積み続け、代わりに出力側 total_limit_size 到達で"
                    "最古チャンク破棄に転じる。どちらも損失経路であり、"
                    "ディスク有界化とのトレードオフ提示として info とした。",
                    "pause 中のローテーション保持期間と、宛先障害の想定"
                    "時間を見比べて選ぶ。pause ログの監視も確認する。",
                    FLUENT_MANUAL + "（Buffering and storage / Backpressure）",
                    FLUENT_APPLIES, c.label))
            paths = " ".join(str(v) for v in c.props.values())
            if "/var/log/containers" in paths:
                refresh = c.get("refresh_interval")
                secs = _to_float(refresh)
                if refresh is None or (secs is not None and secs > 5):
                    eff = "既定60秒" if refresh is None else f"{secs:g}秒"
                    f.append(Finding(
                        "F012", "medium",
                        "ファイル発見間隔が長くローテーションで消えうる",
                        f"tail の Refresh_Interval は{eff}。kubelet は約10MiBで"
                        "ローテーションし数ファイルしか保持しないため、忙しい Pod "
                        "では発見前にファイルが消える。実測では既定60秒で約85%が"
                        "エラーなく失われ、1〜2秒に下げると全量配送された。",
                        "Refresh_Interval を 1〜2 秒程度に下げる。CPU 負荷との"
                        "トレードオフは実測で確認する。",
                        FLUENT_MANUAL + "（Tail input: Refresh_Interval）／"
                        + DISCOVERY_MEASUREMENT,
                        FLUENT_APPLIES, c.label))
            if _truthy(c.get("truncate_long_lines") or ""):
                # F071: truncate rescues the file (so F013 does not
                # apply) but silently cuts the long line; measured
                # 5.2.2: 3/3 delivered, long JSON truncated at
                # Buffer_Max_Size, tail gone, parse failed to raw log.
                buf_max = _parse_size_value(c.get("buffer_max_size"))
                eff = ("既定32k" if buf_max is None
                       else f"{buf_max // 1024}KiB")
                parser = (c.get("parser") or "").lower()
                if buf_max is not None and buf_max >= 1024 * 1024:
                    sev = "info"
                elif "json" in parser:
                    sev = "medium"
                else:
                    sev = "low"
                f.append(Finding(
                    "F071", sev,
                    "truncate_long_lines で長行の後半が無言で切り捨てられる",
                    f"truncate_long_lines 有効・Buffer_Max_Size は{eff}。"
                    "上限を超える行はファイル全体が止まる代わりに"
                    "上限で切り詰めて配送され、後半は無言で消える"
                    "（5.2.2 実測: 短行・20k JSON・短行の3件とも配送"
                    "されたが、長行は約15kで切れて末尾が消え、JSON "
                    "parse に失敗して生の log フィールドになった。"
                    "警告なし。Skip_Long_Lines と併用しても truncate "
                    "が優先された）。"
                    + ("JSON parser 併用では切り詰めが parse 失敗と"
                       "フィールド欠落に直結する。" if sev == "medium"
                       else ""),
                    "想定最大行長に合わせて Buffer_Max_Size を上げるか、"
                    "切り捨てが意図的なら理由を記録して抑制する。"
                    "長行自体を捨てる方が安全なら Skip_Long_Lines "
                    "のみにする（F009）。",
                    FLUENT_MANUAL + "（Tail input: truncate_long_lines / "
                    "Buffer_Max_Size）／" + OWN_MEASUREMENT_0730,
                    FLUENT_APPLIES, c.label))
            elif not _truthy(c.get("skip_long_lines") or ""):
                buf_max = _parse_size_value(c.get("buffer_max_size"))
                if buf_max is None or buf_max < 1024 * 1024:
                    eff = ("既定32k" if buf_max is None
                           else f"{buf_max // 1024}KiB")
                    f.append(Finding(
                        "F013", "medium",
                        "長行でファイル全体の監視が止まりうる",
                        f"Skip_Long_Lines が有効でなく Buffer_Max_Size は{eff}。"
                        "上限を超える1行があると、その行だけでなくファイル全体が"
                        "監視対象から外れ、以降の全行が無言で消える（公式 Tail "
                        "input、5.2.2 実測でも後続行は配送されず、直前の行が"
                        "繰り返し配送された。Skip_Long_Lines On では短い行は"
                        "配送され長行だけが落ちた）。"
                        "長い行は例外・監査レコードであることが多い。",
                        "Skip_Long_Lines On にして長行だけを破棄する形にし、"
                        "Buffer_Max_Size も想定最大行長に合わせて上げる"
                        "（On でも長行自体は破棄される点は F009 参照）。",
                        FLUENT_MANUAL + "（Tail input: Skip_Long_Lines / "
                        "Buffer_Max_Size）／" + OWN_MEASUREMENT_TAIL_LONG,
                        FLUENT_APPLIES, c.label))
        if _truthy(c.get("skip_long_lines") or "") and not _truthy(
                c.get("truncate_long_lines") or ""):
            # truncate+skip measured as truncate (F071), not skip.
            f.append(Finding("F009", "low", "Skip_Long_Lines が有効",
                             "Buffer_Chunk_Size を超える行は読み飛ばされて破棄される。長いスタックトレースや1行JSONが無言で消える。",
                             "意図した破棄か確認。必要なら Buffer_Chunk_Size / Buffer_Max_Size を上げる。",
                             FLUENT_MANUAL + "（Tail input）", FLUENT_APPLIES, c.label))

    if not inputs and not (
            any(c.kind in ("parser", "multiline_parser") for c in comps)
            and not outputs):
        # No INPUT in this file (fragment or @INCLUDE elsewhere): the
        # storage default cannot be confirmed safe, so keep flagging it.
        # A parsers-only file (parsers.conf) is not a pipeline
        # fragment, though: storage defaults say nothing about it.
        f.append(Finding("F003", "high", "storage.type = memory",
                         "このファイルに INPUT が無く、storage.type が filesystem であることを確認できない（既定はmemory）。@INCLUDE 先にある場合はそのファイルも監査すること。",
                         "storage.type filesystem ＋ storage.path を設定する。",
                         FLUENT_MANUAL + "（Buffering and storage）", FLUENT_APPLIES))

    if any_filesystem and not (service and service.get("storage.path")):
        f.append(Finding("F007", "high", "filesystem バッファに storage.path がない",
                         "storage.type filesystem には SERVICE 側の storage.path が必須。無いとディスクにバッファできず、永続化したつもりでメモリ保持になる。",
                         "[SERVICE]（service）に storage.path を設定し、再起動後も残るボリュームに置く。",
                         FLUENT_MANUAL + "（Buffering and storage）", FLUENT_APPLIES,
                         "SERVICE"))

    # F014: several tail inputs sharing one DB file. Official docs say
    # the DB should be unique per plugin instance; measured on 5.2.2,
    # one side's downtime lines were lost on restart while --dry-run
    # passed. Placeholder paths may expand differently: info only.
    db_users: dict[str, list] = {}
    for c in inputs:
        if (c.get("name") or "").lower() == "tail" and c.get("db"):
            db_users.setdefault(c.get("db").strip(), []).append(c)
    for db_path, users in db_users.items():
        if len(users) < 2:
            continue
        labels = ", ".join(u.label for u in users)
        f.append(Finding(
            "F014", "info" if _is_placeholder(db_path) else "high",
            "複数の tail 入力が同じ DB ファイルを共有している",
            f"DB {db_path} を {len(users)} 個の tail 入力（{labels}）が"
            "共有している。公式は DB をプラグインインスタンスごとに"
            "一意にするよう明記している。5.2.2 実測では --dry-run は"
            "通過し通常配送もされたが、再起動時に片側の停止中行だけが"
            "配送されなかった（offset の競合）。",
            "tail 入力ごとに別々の DB ファイルを指定する。",
            FLUENT_MANUAL + "（Tail input: DB）／"
            + OWN_MEASUREMENT_TAIL_DB,
            FLUENT_APPLIES, users[0].label))

    for c in outputs:
        out_name = (c.get("name") or "").lower()
        if "mem_buf_limit" in c.props:
            # Input-only setting. Measured on stdout (5.2.2): unknown
            # configuration property, --dry-run exit 1, startup fails.
            f.append(Finding(
                "F015", "medium",
                "OUTPUT の Mem_Buf_Limit は入力専用設定（起動エラー）",
                "Mem_Buf_Limit は入力側の上限であり、OUTPUT に書いても"
                "出力のメモリ上限にはならない。5.2.2 実測（stdout）では"
                " unknown configuration property として --dry-run が"
                "失敗し、起動もできない。出力側の上限は "
                "storage.total_limit_size。",
                "Mem_Buf_Limit を OUTPUT から外し、必要なら入力側へ移す。"
                "出力の総量上限は storage.total_limit_size で指定する。",
                FLUENT_MANUAL + "（Buffering and storage）／"
                + OWN_MEASUREMENT_TAIL_DB,
                FLUENT_APPLIES, c.label))
        if out_name in ("counter", "flowcounter"):
            # Counts records/bytes only; nothing is stored or
            # delivered (5.2.2 measured: counter alone left no
            # record anywhere). Like null, retry rules are noise.
            f.append(Finding(
                "F111", "info",
                out_name + " output（数えるだけで配送しない）",
                out_name + " 出力は件数・サイズを数えるだけで、"
                "レコードを保持も配送もしない（5.2.2 実測: "
                "counter 単独ではどこにも残らなかった）。"
                "デバッグ用に一時的に置いたものが本番経路の"
                "唯一の出力になっていないか確認する。実配送"
                "出力と併設されているなら対応不要。",
                "意図した計数なら対応不要。本番経路なら実 output "
                "を併設／差し替える。",
                FLUENT_MANUAL + "（Counter output）／"
                + OWN_MEASUREMENT_0030,
                FLUENT_APPLIES, c.label))
            continue
        if out_name == "null":
            # Intentional discard by design ("just throws away events");
            # retry rules would be pure noise. Info only, in case it was
            # left in a production config by accident.
            f.append(Finding("F010", "info", "null output（意図的破棄）",
                             "null 出力はイベントを捨てるためのプラグイン。リトライのルールは適用しない。本番設定に残っていないかだけ確認する。",
                             "意図した破棄なら対応不要。本番経路なら実 output に差し替える。",
                             FLUENT_MANUAL + "（NULL output）", FLUENT_APPLIES, c.label))
            continue
        if out_name == "forward":
            retain = c.get("retain_metadata_in_forward_mode")
            if retain is None or _truthy(retain) \
                    or _is_placeholder(retain):
                f.append(Finding(
                    "F042", "info" if _is_placeholder(retain)
                    else "medium",
                    "forward 出力の拡張メタデータ形式が有効"
                    "（Fluentd 宛だと全損）",
                    "retain_metadata_in_forward_mode は 5.0.4 で"
                    "既定 true に変わり、未設定でも拡張メタデータ"
                    "形式で送信される（Fluent Bit 5.2.2 実測: "
                    "既定のワイヤ形式は true 明示と同一で、false "
                    "の古典形式とは異なる）。公式は、Fluentd は"
                    "この形式をサポートせず全レコードを破棄する"
                    "（skip invalid event）ため Fluentd へ送る"
                    "場合は false にせよと明記している。宛先が"
                    "Fluent Bit でメタデータを使う構成なら正しい"
                    "設定のため、宛先不明の前提で medium とした。",
                    "宛先が Fluentd（または拡張形式非対応の"
                    "レシーバ）なら "
                    "retain_metadata_in_forward_mode false を明示"
                    "する。Fluent Bit 宛でメタデータが必要なら、"
                    "抑制設定で意図を明示する。",
                    FLUENT_FORWARD + "／"
                    + OWN_MEASUREMENT_FB_FORWARD,
                    "Fluent Bit 5.0.4-5.2（既定変更は公式、"
                    "ワイヤ形式は 5.2.2 実測）", c.label))
            ack = c.get("require_ack_response")
            if ack is None or not _truthy(ack):
                f.append(Finding(
                    "F043", "info" if _is_placeholder(ack)
                    else "low",
                    "forward 出力に配送確認がない"
                    "（require_ack_response 未有効）",
                    "require_ack_response の既定は false で、"
                    "送信後に受信側で処理失敗・破棄されても"
                    "送信側は成功扱いになり再送の契機がない"
                    "（at-most-once 寄り）。true では chunk "
                    "オプションを送って ack を待ち、ack が来ない"
                    "と flush 失敗として再試行される（Fluent Bit "
                    "5.2.2 実測）。正当な best-effort 構成も多い"
                    "ため low とした。",
                    "配送保証が要る経路では require_ack_response "
                    "true にする（受信側 Fluentd は v0.14.0 以上が"
                    "必要、公式）。不要なら抑制設定で明示する。",
                    FLUENT_FORWARD + "／"
                    + OWN_MEASUREMENT_FB_FORWARD,
                    FLUENT_APPLIES, c.label))
        if out_name in ("s3", "gcs"):
            static_v = c.get("static_file_path")
            if static_v is not None and _truthy(static_v):
                key_fmt = (c.get("s3_key_format")
                           or c.get("gcs_key_format")
                           or "/fluent-bit-logs/$TAG/%Y/%m/%d/%H/%M/%S")
                if "$UUID" not in key_fmt and \
                        "$INDEX" not in key_fmt:
                    gran = _key_time_granularity(key_fmt)
                    if _is_placeholder(static_v) or \
                            _is_placeholder(key_fmt):
                        sev = "info"
                    elif gran == "coarse":
                        sev = "high"
                    elif gran == "minute":
                        sev = "medium"
                    else:
                        sev = "low"
                    f.append(Finding(
                        "F044", sev,
                        out_name + " static_file_path 有効で同一キーが"
                        "上書きされる",
                        "static_file_path（既定 false）は、"
                        "キー形式に $UUID が無いときに自動"
                        "付加される UUID を無効化する。公式はこの"
                        "自動付加を「後続アップロードが前回を決して"
                        "上書きしない」ための仕組みとし、分粒度キー"
                        "＋小さいアップロードでは同じ分に2回"
                        "アップロードされうることを理由に挙げる。"
                        "$UUID / $INDEX が無ければ、同じ時刻粒度"
                        "バケット内の後続アップロードが同一キーへ"
                        "書き込み、前オブジェクトを無言で上書き"
                        "する。static_file_path On＋日粒度キーでも "
                        "--dry-run は通る（5.2.2 実測）。"
                        + ("秒粒度のため同一秒・同一タグの複数"
                           "アップロードに限られ low とした。"
                           if gran == "second" else ""),
                        "static_file_path を外す（既定 false）か、"
                        "キー形式に $UUID（または $INDEX）を"
                        "入れる。決定的キーが必須なら上書きが意図"
                        "どおりか抑制設定で明示する。",
                        (FLUENT_S3 if out_name == "s3" else
                         "https://docs.fluentbit.io/manual/"
                         "data-pipeline/outputs/gcs")
                        + "（static_file_path / key_format）／"
                        + OWN_MEASUREMENT_OBJKEY,
                        FLUENT_APPLIES, c.label))
        if out_name in ("es", "opensearch", "elasticsearch"):
            drop_unrec = c.get("drop_unrecoverable_records")
            if drop_unrec is not None and (_truthy(drop_unrec)
                                           or _is_placeholder(
                                               drop_unrec)):
                f.append(Finding(
                    "F047", "info" if _is_placeholder(drop_unrec)
                    else "medium",
                    out_name + " drop_unrecoverable_records 有効"
                    "（部分失敗レコードを恒久破棄）",
                    "drop_unrecoverable_records（既定 off、"
                    "5.1.3+）が有効だと、_bulk が HTTP 200 の"
                    "まま item 単位で 4xx（408/409/429 を除く）"
                    "を返したレコードだけが再送対象から外れて"
                    "恒久破棄され、chunk は成功として完了する。"
                    "mapping 競合等で特定フィールドを持つ"
                    "レコードだけが静かに欠ける。5.2.2 実測"
                    "（モック _bulk、item 400）では有効時に"
                    "対象レコードは1回だけ送られて破棄され"
                    "（error ログ1行、リトライなし）、無効・"
                    "未設定では Retry_Limit まで再送された。"
                    "poison-pill 対策として意図的な場合も"
                    "あるため medium とした。opensearch 出力でも"
                    "同キーは受理される（5.2.2 --dry-run 実測、"
                    "公式も同仕様を明記）。",
                    "破棄してよいレコードだけが対象か、error "
                    "ログ／dropped records メトリクスを監視"
                    "しているか確認する。意図的なら理由を記録"
                    "して抑制する。",
                    FLUENT_ES + "（drop_unrecoverable_records）／"
                    + OWN_MEASUREMENT_ES_DROP,
                    "Fluent Bit 5.1.3-5.2（キー追加は公式"
                    "リリースノート、挙動は 5.2.2 実測）",
                    c.label))
        if out_name in ("es", "elasticsearch"):
            idx = c.get("index")
            if idx is not None and not _is_placeholder(idx):
                idx_clean = idx.strip().strip("\"'")
                # strftime / $TAG expansion can only grow the name;
                # a static part already over 255 bytes is certain.
                static_len = len(re.sub(r"%[a-zA-Z%]", "",
                                        idx_clean).encode())
                if static_len > 255:
                    f.append(Finding(
                        "F049", "high",
                        "es index 名が255バイト超（chunk 全体が"
                        "破棄される）",
                        "index の静的部分だけで " + str(static_len)
                        + " バイトあり、Elasticsearch の index 名"
                        "上限255バイトを超える。5.2.2 実測では"
                        "300文字の index で could not format Index "
                        "エラーとなり、_bulk へのリクエスト自体が"
                        "送られず chunk がリトライなしで破棄された"
                        "（正常なレコードも巻き添え）。--dry-run "
                        "では検出されない。logstash_format 等の"
                        "展開でさらに伸びる場合も同じ。",
                        "index 名を255バイト以内に短縮する。動的に"
                        "伸びる要素（prefix_key 等）がある場合は"
                        "展開後の最大長でも確認する。",
                        FLUENT_ES + "（index name formatting）／"
                        + OWN_MEASUREMENT_ES_INDEX,
                        "Fluent Bit 5.2.2（実測。検証は5.2.2の"
                        "新挙動）", c.label))
        if out_name in ("es", "elasticsearch"):
            buf_raw = c.get("buffer_size")
            buf = _parse_size_value(buf_raw)
            if buf_raw is not None and (
                    _is_placeholder(buf_raw)
                    or (buf is not None and buf < 512 * 1024)):
                if _is_placeholder(buf_raw):
                    sev = "info"
                elif buf < 4096:
                    sev = "high"
                elif buf <= 64 * 1024:
                    sev = "medium"
                else:
                    sev = "low"
                f.append(Finding(
                    "F050", sev,
                    "es buffer_size が小さい"
                    "（_bulk 応答が読めず全体リトライ→破棄）",
                    "buffer_size は " + str(buf_raw) + "（既定 "
                    "512k、False で無制限）。これは送信ではなく "
                    "_bulk 応答を読むバッファで、応答はレコード"
                    "数に応じて伸びる。5.2.2 実測では Buffer_Size "
                    "8k＋約27kB の errors:false 応答でも http_do=-1 "
                    "となり chunk 全体がリトライされ、Retry_Limit "
                    "到達で破棄された（公式の「切り捨て応答でも "
                    "errors:false が見えれば成功」は HTTP 層で"
                    "成立しなかった）。1k は最小4096未満で毎回"
                    "エラーになる。部分失敗時は切り分けもできず"
                    "全体再送になるため、id_key / generate_id が"
                    "無いと重複も起きる。閾値（64KiB／512KiB）は"
                    "公式推奨ではなく、既定からの目安。",
                    "buffer_size を既定512k以上に戻すか False"
                    "（無制限）にする。メモリ制約で下げるなら"
                    "バッチ件数上限と応答サイズを見積もる。",
                    FLUENT_ES + "（buffer_size）／"
                    + OWN_MEASUREMENT_ES_BUFFER,
                    FLUENT_APPLIES, c.label))
        retry = c.get("retry_limit")
        unlimited = retry is not None and retry.strip().lower() in ("false", "no_limits")
        rl = _to_float(retry)
        if not unlimited and (rl is None or rl <= 1):
            # stdout is usually a debug side-output next to a real one;
            # same downgrade rationale as Vector's console sink.
            debug_out = out_name == "stdout"
            retry_placeholder = _is_placeholder(retry)
            f.append(Finding("F001", "info" if (debug_out or retry_placeholder) else "high",
                             "Retry_Limit が小さい",
                             "Retry_Limit既定は1で、未設定でも1回再試行して破棄される。送信先の短い障害でも失われる。"
                             + ("stdout 出力はデバッグ併用が多いため info に格下げした。"
                                "プラットフォームが stdout を回収する本番経路なら high として扱うこと。"
                                if debug_out else "")
                             + ("ただし値はプレースホルダで実効値は不明なため info とした。展開後の値を確認すること。"
                                if retry_placeholder else ""),
                             "Retry_Limit を十分大きく（または False / no_limits = 無制限＋バッファ設計）する。",
                             FLUENT_MANUAL + "（Scheduling and retries）", FLUENT_APPLIES, c.label))
        if unlimited and any_filesystem and "storage.total_limit_size" not in c.props:
            f.append(Finding("F008", "medium", "無制限リトライ＋filesystem で総量上限がない",
                             "Retry_Limit 無制限では送信先障害中チャンクが溜まり続ける。storage.total_limit_size が無いとディスクを食い潰し、設定した場合は上限超過で最古チャンクが破棄される。",
                             "storage.total_limit_size をディスク容量から逆算して明示し、破棄とディスク残量を監視する。",
                             FLUENT_MANUAL + "（Buffering and storage）", FLUENT_APPLIES, c.label))
        total_limit = c.get("storage.total_limit_size")
        if total_limit is not None:
            # Candidate 6 (verified 2026-12-22 against official docs):
            # the limit is an explicit discard policy, not a safety net:
            # at the cap the oldest filesystem chunks are dropped.
            # S3 ignores it entirely (store_dir_limit_size governs).
            size = _parse_size_value(total_limit)
            if out_name == "s3" and "store_dir_limit_size" not in c.props:
                f.append(Finding(
                    "F016", "medium",
                    "S3 出力の storage.total_limit_size は効かない",
                    "S3 出力では storage.total_limit_size は意味を持たず、"
                    "上限は store_dir_limit_size（既定0＝無制限）が決める"
                    "（公式 S3 output）。上限を設定したつもりで無制限に"
                    "蓄積する false assurance になっている。",
                    "store_dir_limit_size を明示し、total_limit_size は"
                    "外すか残す理由をコメントする。",
                    "https://docs.fluentbit.io/manual/data-pipeline/outputs/s3.md",
                    FLUENT_APPLIES, c.label))
            elif _is_placeholder(total_limit):
                f.append(Finding(
                    "F016", "info",
                    "storage.total_limit_size はプレースホルダ",
                    "実効値不明。上限到達時は最古チャンクが破棄される"
                    "明示的破棄ポリシーである点だけ確認すること。",
                    "展開後の値が流量×想定障害時間に見合うか確認する。",
                    FLUENT_MANUAL + "（Buffering and storage）",
                    FLUENT_APPLIES, c.label))
            elif size is not None and size <= 4 * 1024**2:
                f.append(Finding(
                    "F016", "medium",
                    "storage.total_limit_size が極端に小さい",
                    f"上限 {total_limit} はチャンク（平均約2MB）数個分しか"
                    "なく、短い送信先障害でも上限到達で最古チャンクが"
                    "破棄され始める（公式 Buffering and storage）。"
                    "流量次第では実質常時破棄になる。",
                    "流量×想定障害時間から上限を逆算し直す。破棄を"
                    "許容する設計ならその旨を明記する。",
                    FLUENT_MANUAL + "（Buffering and storage）",
                    FLUENT_APPLIES, c.label))
            else:
                f.append(Finding(
                    "F016", "info",
                    "storage.total_limit_size は明示的破棄ポリシー",
                    f"上限 {total_limit} に達すると最古の filesystem "
                    "チャンクが破棄されて新しいデータの場所が作られる"
                    "（公式 Buffering and storage）。送信先障害が上限分"
                    "の滞留を超えれば、古いログから無言で消える。"
                    "破棄件数がメトリクスに計上されない報告もある"
                    "（fluent-bit#7887、現行版での現況は未確認）。",
                    "意図した破棄ポリシーか確認し、上限到達と破棄を"
                    "監視する。流量×想定障害時間と見合うか定期的に見直す。",
                    FLUENT_MANUAL + "（Buffering and storage）／"
                    "https://github.com/fluent/fluent-bit/issues/7887",
                    FLUENT_APPLIES, c.label))
        if (c.get("name") or "").lower() in ("http", "opentelemetry", "es",
                                             "elasticsearch", "opensearch"):
            f.append(_f005_finding(_truthy(c.get("throttle") or ""), c.label, out_name))
        if out_name == "kafka":
            # rdkafka.{property} is a librdkafka pass-through (official
            # kafka output docs). acks=0 voids the durability the
            # Retry_Limit / storage rules just verified, exactly like
            # Vector's V020; the documented recommended example is
            # acks=1, so 1 is info, not medium. Default is -1 (all ISR).
            acks = c.get("rdkafka.request.required.acks", "rdkafka.acks")
            acks_val = (acks or "").strip().strip("\"'")
            if _is_placeholder(acks):
                f.append(Finding(
                    "F025", "info",
                    "kafka rdkafka acks はプレースホルダ",
                    "実効値不明。acks=0 だとブローカーが応答を一切"
                    "返さず、Retry_Limit や filesystem バッファが"
                    "あっても配送失敗が見えない（既定 -1 = 全 ISR）。",
                    "展開後の値が 0 でないことを確認する。",
                    FLUENT_KAFKA + "（rdkafka.{property}）／"
                    + LIBRDKAFKA_CONFIG + "（acks）",
                    FLUENT_APPLIES, c.label))
            elif acks_val == "0":
                f.append(Finding(
                    "F025", "medium",
                    "kafka rdkafka.request.required.acks=0（配送確認なし）",
                    "acks=0 ではブローカーが応答を一切返さない（既定 "
                    "-1 = 全 ISR コミット待ち）。ブローカー未達・"
                    "リーダー障害でも成功扱いになり、Retry_Limit の"
                    "再送も効かない。--dry-run は通る（5.2.2 実測）。",
                    "acks を -1（all）に戻す。喪失許容の用途なら理由を"
                    "記録して抑制する。",
                    FLUENT_KAFKA + "（rdkafka.{property}）／"
                    + LIBRDKAFKA_CONFIG + "（acks）／"
                    + OWN_MEASUREMENT_FB_KAFKA,
                    FLUENT_APPLIES, c.label))
            elif acks_val == "1":
                f.append(Finding(
                    "F025", "info",
                    "kafka rdkafka.request.required.acks=1（リーダーのみ確認）",
                    "acks=1 は公式ドキュメントの推奨例だが、確認は"
                    "リーダーブローカーの書き込みまでで、レプリケー"
                    "ション前にリーダーが落ちると確認済み分が消え"
                    "うる（既定 -1 = 全 ISR）。",
                    "損失を許容しないなら -1（all）にする。",
                    FLUENT_KAFKA + "（rdkafka.{property}）／"
                    + LIBRDKAFKA_CONFIG + "（acks）",
                    FLUENT_APPLIES, c.label))
            mtimeout = c.get("rdkafka.message.timeout.ms",
                             "rdkafka.delivery.timeout.ms")
            mt = _to_float(mtimeout)
            if mt is not None and 0 < mt < 30000:
                f.append(Finding(
                    "F025", "low",
                    "kafka rdkafka.message.timeout.ms が短い",
                    f"message.timeout.ms={mt:g}（既定 300000 = 5分）。"
                    "リトライ込みの配信待ち上限が短いため、短い"
                    "ブローカー障害でも delivery error で諦める。",
                    "想定ブローカー障害時間より長くする（既定 300000 "
                    "が目安）。",
                    FLUENT_KAFKA + "（rdkafka.{property}）／"
                    + LIBRDKAFKA_CONFIG + "（message.timeout.ms）",
                    FLUENT_APPLIES, c.label))

    # F055: opentelemetry output logs_body_key without attributes.
    for c in comps:
        if c.kind != "output" or (c.get("name") or "").lower() \
                != "opentelemetry":
            continue
        body_key = c.get("logs_body_key")
        if not body_key:
            continue
        attrs = c.get("logs_body_key_attributes")
        if _is_placeholder(attrs):
            f.append(Finding(
                "F055", "info",
                "logs_body_key_attributes はプレースホルダ",
                "実効値不明。logs_body_key 指定時は既定 false で、"
                "body 以外のフィールドは属性として送られない"
                "（5.2.2 実測）。展開後の値を確認すること。",
                "展開後の値が true か確認する。",
                FLUENT_OTEL_OUTPUT
                + "（logs_body_key / logs_body_key_attributes）／"
                + OWN_MEASUREMENT_2130,
                FLUENT_APPLIES, c.label))
        elif not _truthy(attrs or ""):
            f.append(Finding(
                "F055", "medium",
                "opentelemetry 出力で body 以外のフィールドが落ちる",
                f"logs_body_key = {body_key} だが "
                "logs_body_key_attributes が未設定／false（既定 "
                "false）。body に選んだフィールドだけが送られ、"
                "level・service・request_id・kubernetes.* 等の"
                "構造化コンテキストは属性として付かない（5.2.2 "
                "実測: body 5件中5件到着、level/service/"
                "request_id は0件。attributes: true では全て到着）。"
                "レコード自体は届くためダッシュボードは生きて見え、"
                "フィールド欠落に気づきにくい。",
                "logs_body_key_attributes: true にする。body だけで"
                "十分な設計なら理由を記録して抑制する。",
                FLUENT_OTEL_OUTPUT
                + "（logs_body_key / logs_body_key_attributes）／"
                + OWN_MEASUREMENT_2130,
                FLUENT_APPLIES, c.label))

    # F056/F058: sampling percentage truncation/default and fts
    # error_mode default (measured 5.2.2, see OWN_MEASUREMENT_2230).
    for c in comps:
        raw_procs = c.props.get("_processors") or ""
        for entry in raw_procs.split(";"):
            parts = [x for x in entry.split("|") if x]
            if not parts:
                continue
            pname = parts[0].strip().lower()
            kv = {}
            for part in parts[1:]:
                if "=" in part:
                    k, v = part.split("=", 1)
                    kv.setdefault(k.strip().lower(), v.strip())
            if pname == "sampling" and kv.get("type", "") \
                    .strip().strip("\"'").lower() \
                    == "probabilistic":
                raw = kv.get("sampling_percentage")
                if _is_placeholder(raw):
                    severity = "info"
                    detail = ("sampling_percentage はプレースホルダで"
                              "実効値不明。整数パーセントとして解釈"
                              "されるため、0.1 のような小数表記は0%に"
                              "切り捨てられ、省略時は既定10%になる"
                              "（5.2.2 実測）。展開後の値を確認すること。")
                elif raw is None:
                    severity = "medium"
                    detail = ("sampling_percentage が未設定で、既定"
                              "10%保持（90%破棄）になる（5.2.2 実測: "
                              "1000件中102件配送、--dry-run 通過）。"
                              "sampling を置いただけでは全件保持に"
                              "ならない。")
                else:
                    value = _to_float(raw)
                    if value is None:
                        severity = "info"
                        detail = ("sampling_percentage = " + raw
                                  + " は数値として読めない。整数"
                                  "パーセント設定のため、実効値を確認"
                                  "すること。")
                    elif value < 0:
                        severity = "high"
                        detail = ("sampling_percentage = " + raw
                                  + " は0以下として全件破棄される"
                                  "（5.2.2 実測: -1 で0件、--dry-run "
                                  "通過）。")
                    elif value == 0:
                        severity = "medium"
                        detail = ("sampling_percentage = 0 で全件破棄"
                                  "される（5.2.2 実測: 1000件中0件、"
                                  "--dry-run 通過）。意図的な無効化か"
                                  "確認すること。")
                    elif value < 1:
                        severity = "high"
                        detail = ("sampling_percentage = " + raw
                                  + " は整数パーセントへ切り捨てられ"
                                  "0%になり全件破棄される（5.2.2 実測: "
                                  "0.1／0.5 とも1000件中0件、--dry-run "
                                  "通過）。比率表記（0.1＝10%）や0.1%の"
                                  "つもりでも救済されない。")
                    elif value > 100:
                        severity = "low"
                        detail = ("sampling_percentage = " + raw
                                  + " は100%超で全件保持になり、"
                                  "サンプリングが効かない（5.2.2 実測: "
                                  "101 で全件配送、--dry-run 通過）。")
                    elif re.search(r"[.eE]", raw):
                        severity = "high" if value == 1 else (
                            "medium" if value <= 10 else "low")
                        detail = ("sampling_percentage = " + raw
                                  + " は整数パーセントへ切り捨てられ"
                                  f"{int(value)}%として扱われる（5.2.2 "
                                  "実測: 1.0／1.5 は1000件中7件、2.5 は"
                                  "19件配送）。1.0 を比率1.0＝全件の"
                                  "つもりで書くと1%だけ残る。")
                    else:
                        severity = None
                        detail = ""
                if severity:
                    f.append(Finding(
                        "F056", severity,
                        "sampling_percentage の整数解釈・既定値で"
                        "想定より間引かれる",
                        detail,
                        "sampling_percentage は整数パーセントで明示"
                        "する（例: 10%なら 10）。1%未満はこの設定では"
                        "表現できないため、tail sampling 等の別方式を"
                        "検討する。全件保持なら sampling 自体を外すか"
                        "100にする。",
                        FLUENT_SAMPLING + "（sampling processor）／"
                        + OWN_MEASUREMENT_2230,
                        FLUENT_APPLIES, c.label))
            elif pname == "fts":
                mode = kv.get("error_mode")
                if _is_placeholder(mode):
                    severity = "info"
                    detail = ("error_mode はプレースホルダで実効値"
                              "不明。未設定／drop ではポリシーエラー時"
                              "に対象レコードが破棄され、keep では原文"
                              "が転送される（5.2.2 実測）。展開後の値を"
                              "確認すること。")
                elif mode is None:
                    severity = "low"
                    detail = ("fts processor に error_mode がなく、"
                              "既定 drop でポリシーエラー時の対象"
                              "レコードが破棄される（5.2.2 実測: "
                              "エラーになるポリシーで未設定／drop は"
                              "3件中0件、keep は3件配送）。Lua filter "
                              "の実行時エラーも対象レコードを破棄する"
                              "（5.2.2 実測、F061）ため、エラー時の"
                              "欠落は移行前後で共通する。エラー"
                              "ログは出るが、欠落に気づくとは限らない。")
                else:
                    severity = None
                    detail = ""
                if severity:
                    f.append(Finding(
                        "F058", severity,
                        "fts error_mode 未明示（既定 drop）",
                        detail,
                        "error_mode を明示する。秘匿化ポリシーでは "
                        "drop が安全側だが、通常の整形では keep の"
                        "方が欠落を防げる。keep は未秘匿の原文を"
                        "流し得るため、ポリシーの目的で選ぶ。",
                        FLUENT_FTS + "（error handling）／"
                        + OWN_MEASUREMENT_2230,
                        "Fluent Bit 5.2（FTS、5.2.2実測）", c.label))

    # F057: dynamic CloudWatch log group template without
    # auto_create_group. The group is not created by Fluent Bit, so
    # a newly rendered group name fails at stream creation /
    # PutLogEvents until retries are exhausted; template failures
    # fall back to log_group_name and mix into that group.
    for c in comps:
        if c.kind != "output" or (c.get("name") or "").lower() \
                != "cloudwatch_logs":
            continue
        template = c.get("log_group_template")
        if not template or "$" not in template:
            continue
        auto = c.get("auto_create_group")
        if _truthy(auto or ""):
            continue
        retention = _to_float(c.get("log_retention_days"))
        retention_note = (
            "log_retention_days も新規作成 group にしか効かないため、"
            "事前作成 group には適用されない。"
            if retention and retention > 0 else "")
        if _is_placeholder(auto) or _is_placeholder(template):
            severity = "info"
            detail = ("log_group_template／auto_create_group は"
                      "プレースホルダで実効値不明。動的 group 名では"
                      "auto_create_group が真でない限り Fluent Bit は"
                      "group を作成しない。展開後の値を確認すること。")
        else:
            severity = "medium" if auto is None else "low"
            detail = ("log_group_template = " + template
                      + " はレコード値で group 名を生成するが、"
                      "auto_create_group が"
                      + ("未設定（既定 false）" if auto is None
                         else "false")
                      + " のため、新しく現れた group は作成されない。"
                      "stream 作成／PutLogEvents が失敗し続け、"
                      "Retry_Limit 到達で破棄され得る（--dry-run は"
                      "通過、5.2.2 実測）。template 変換に失敗した"
                      "レコードは必須フォールバックの log_group_name "
                      "へ送られ、別 group へ混入する。"
                      + retention_note
                      + "Terraform 等で全 group を事前作成している"
                      "運用なら問題ない。")
        f.append(Finding(
            "F057", severity,
            "cloudwatch_logs の動的 log group が作成されない",
            detail,
            "auto_create_group: true にするか、template が生成し得る"
            "全 group を IaC 等で事前作成し、ResourceNotFound 系"
            "エラーとリトライ枯渇を監視する。フォールバック先 "
            "log_group_name の実在と混入許容も確認する。",
            FLUENT_CLOUDWATCH + "（logGroupTemplate / "
            "autoCreateGroup）／" + OWN_MEASUREMENT_2230,
            FLUENT_APPLIES, c.label))


    # F059-F062 (measured 5.2.2, see OWN_MEASUREMENT_2330): expect
    # action exit shuts the service down; record_modifier allowlist
    # starving a later grep; Lua runtime errors drop records; nest
    # lift without prefix overwrites same-name top-level fields.
    allowlist = None  # (match, set of kept keys, label)
    for c in comps:
        if c.kind != "filter":
            continue
        fname = (c.get("name") or "").lower()
        fmatch = (c.get("match") or "*").strip() or "*"
        if fname == "expect":
            action = (c.get("action") or "").strip().lower()
            if action == "exit":
                f.append(Finding(
                    "F059", "medium",
                    "expect フィルタの action exit が本番経路にある",
                    "expect は条件不一致でプロセスを終了させる"
                    "テスト用フィルタで、action exit では最初の"
                    "不一致レコードでサービス全体が停止し以降が"
                    "全て失われる（5.2.2 実測: --dry-run 通過、"
                    "実行時は終了コード255で shutdown）。入力形式"
                    "の変化1件で全停止する。",
                    "本番設定から expect を外す。テスト用途なら"
                    "別設定に分離し、残す場合は理由を記録して"
                    "抑制する。",
                    FLUENT_FILTERS + "expect／" + OWN_MEASUREMENT_2330,
                    FLUENT_APPLIES, c.label))
            continue
        if fname == "lua":
            f.append(Finding(
                "F061", "low",
                "Lua フィルタの実行時エラーでレコードが破棄される",
                "Lua スクリプトの実行時エラー（nil 参照等）では"
                "対象レコードが破棄される（5.2.2 実測: "
                "record[\"missing\"][\"deep\"] で error code 2、"
                "3件中0件配送）。欠落フィールドを前提にしない"
                "スクリプトは、入力変化で該当分が無言に消える"
                "経路になる。スクリプト本文は静的監査の対象外"
                "のため、存在自体を低く提示する。",
                "nil ガードと pcall 等でエラー時に原文を返すか、"
                "破棄を意図するならエラーログと破棄件数を監視"
                "する。確認済みなら抑制する。",
                FLUENT_FILTERS + "lua／" + OWN_MEASUREMENT_2330,
                FLUENT_APPLIES, c.label))
            continue
        if fname == "nest":
            op = (c.get("operation") or "").strip().lower()
            prefix = c.get("add_prefix")
            if op == "lift" and not prefix:
                f.append(Finding(
                    "F062", "low",
                    "nest lift（Add_prefix なし）が同名フィールドを"
                    "上書きする",
                    "Operation lift で Add_prefix がないと、持ち上げた"
                    "キーが既存トップレベルと同名の場合に元の値が"
                    "上書きされる（5.2.2 実測: namespace_name=top "
                    "が kubernetes 配下の nested に置き換わった）。"
                    "kubernetes メタデータの lift では namespace_name "
                    "等が衝突しやすい。",
                    "Add_prefix を付けるか、衝突し得るトップレベル"
                    "キーを事前に rename／削除する。衝突が無いと"
                    "確認できれば抑制する。",
                    FLUENT_FILTERS + "nest／" + OWN_MEASUREMENT_2330,
                    FLUENT_APPLIES, c.label))
            continue
        if fname == "record_modifier":
            # F069: comma-joined whitelist is one literal key name,
            # not a list (measured 5.2.2: Whitelist_key level,message
            # alone dropped 3/3 even for records carrying level).
            # Separate whitelist_key lines accumulate as a union
            # (measured 2026-12-24: level,message plus a message
            # line delivered message only; plus level and message
            # lines nothing is lost), so severity depends on which
            # intended keys other lines actually keep. The YAML list
            # form arrives bracketed and is a real list.
            effective, comma_values, pattern_values = set(), [], []
            def _is_pattern(token):
                return ("*" in token or "|" in token
                        or token.startswith("^")
                        or token.endswith("$"))
            for raw in _prop_values(c, "allowlist_key",
                                    "whitelist_key"):
                if _is_placeholder(raw):
                    continue
                value = raw.strip()
                if value.startswith("[") and value.endswith("]"):
                    for k in value[1:-1].split(","):
                        k = k.strip().strip("\"'")
                        if not k:
                            continue
                        if _is_pattern(k):
                            pattern_values.append(k)
                        else:
                            effective.add(k.lower())
                elif "," in value:
                    comma_values.append(value)
                else:
                    for k in value.split():
                        if _is_pattern(k):
                            pattern_values.append(k)
                        else:
                            effective.add(k.lower())
            for raw in comma_values:
                intended = {k.strip().lower() for k in raw.split(",")
                            if k.strip()}
                missing = sorted(intended - effective)
                if not missing:
                    continue
                f.append(Finding(
                    "F069", "high" if not effective else "medium",
                    "record_modifier の whitelist がカンマ区切り"
                    "（単一キー名として扱われる）",
                    f"whitelist_key の値 {raw} はカンマ区切り"
                    "リストではなく、カンマを含む単一のキー名として"
                    "扱われる（5.2.2 実測: Whitelist_key level,message"
                    " のみでは level を持つレコードも3件中0件配送、"
                    "警告なし）。"
                    + ("有効な whitelist_key が他に無いため、その名前"
                       "のキーを持たないレコードは全フィールド除去"
                       "され破棄され、対象はほぼ全て消える。"
                       if not effective else
                       f"他の whitelist_key 行で {sorted(effective)} "
                       f"は残るため全件破棄ではないが、{missing} は"
                       "除去される（5.2.2 実測: level,message に"
                       "message 行を足すと message のみ配送）。"),
                    "キーごとに whitelist_key 行を分けて書く"
                    "（YAML ではリスト形式）。",
                    FLUENT_FILTERS + "record-modifier／"
                    + OWN_MEASUREMENT_0330 + "／" + OWN_MEASUREMENT_0430,
                    FLUENT_APPLIES, c.label))
            # F070: whitelist values are literal key names, not
            # regex/glob patterns (measured 5.2.2: Whitelist_key
            # lev.* and .* both delivered 0/3 with no warning, while
            # the exact key level delivered 3/3; the official docs
            # example Mem.* therefore keeps nothing). A Record or
            # UUID_key in the same filter is added after the
            # whitelist pass, so the record survives with only the
            # added field (measured: tenant default / req_id only).
            if pattern_values:
                rescued = bool(_prop_values(c, "record")
                               or _prop_values(c, "uuid_key"))
                for raw in pattern_values:
                    f.append(Finding(
                        "F070",
                        "high" if not effective and not rescued
                        else "medium",
                        "record_modifier の whitelist がパターン表記"
                        "（リテラルキー名として扱われる）",
                        f"whitelist_key の値 {raw} は正規表現／glob "
                        "ではなく、その文字列そのもののキー名として"
                        "扱われる（5.2.2 実測: Whitelist_key lev.* "
                        "でも .* でも配送0件・警告なし、完全一致の "
                        "level では3件配送）。"
                        + ("有効な whitelist_key が他に無く、同一"
                           "フィルタの Record／UUID_key による救済も"
                           "無いため、対象レコードは空になって破棄"
                           "される。" if not effective and not rescued
                           else "他のキー／Record／UUID_key でレコード"
                           "自体は残るが、パターンで残すつもりの"
                           "フィールドは除去される。"),
                        "残すキー名を完全一致で1行ずつ書く"
                        "（YAML ではリスト形式）。接頭辞でまとめて"
                        "残す機能は無い。",
                        FLUENT_FILTERS + "record-modifier／"
                        + OWN_MEASUREMENT_0630,
                        FLUENT_APPLIES, c.label))
            if effective and not any(_is_placeholder(k)
                                     for k in effective):
                allowlist = (fmatch, effective, c.label)
            continue
        if fname == "grep" and allowlist:
            value = (_first_prop_value(c, "regex") or "").strip()
            m = re.match(r"\$?(\w+)", value)
            if not m:
                continue
            field = m.group(1).lower()
            amatch, keys, alabel = allowlist
            if field not in keys and _glob_intersects(amatch, fmatch):
                f.append(Finding(
                    "F060", "medium",
                    "record_modifier allowlist の後段 grep が除外"
                    "済みフィールドを参照",
                    f"allowlist_key は {sorted(keys)} 以外を全て"
                    f"除去するが、後段 grep Regex は {field} を"
                    "参照している。欠落フィールドへの Regex は"
                    "不一致として破棄されるため、対象は全て落ちる"
                    "（5.2.2 実測: allowlist_key=message の後段で "
                    "grep level は3件中0件、level を allowlist に"
                    "加えると3件配送、--dry-run 通過）。",
                    f"allowlist_key に {field} を加えるか、grep を "
                    "record_modifier より前に置く。",
                    FLUENT_FILTERS + "record-modifier／"
                    + OWN_MEASUREMENT_2330,
                    FLUENT_APPLIES, c.label))

    # F063/F064 (measured 5.2.2, see OWN_MEASUREMENT_0030): modify
    # deleting a field a later grep Regex still requires, and the
    # kubernetes filter Buffer_Size default (32k) dropping pod
    # metadata for large pod specs. Remove_wildcard is a literal
    # key-prefix match, not a glob: k_* removes nothing.
    deleted = []  # [match, exact set, prefix list, conditional, label, readded set]
    k8s_filters = []  # [match, buffer_bytes or None, placeholder, label, grep_ref]
    for c in comps:
        if c.kind != "filter":
            continue
        fname = (c.get("name") or "").lower()
        fmatch = (c.get("match") or "*").strip() or "*"
        if fname == "kubernetes":
            raw_buf = c.get("buffer_size")
            k8s_filters.append([fmatch, _parse_size_value(raw_buf),
                                _is_placeholder(raw_buf), c.label, False])
            for entry in deleted:
                entry[5].add("kubernetes")
            continue
        if fname == "modify":
            exact, prefixes = set(), []
            for raw in (c.get("remove") or "").split(","):
                key = raw.strip().split()[0].lower() if raw.strip() else ""
                if key and not _is_placeholder(key):
                    exact.add(key)
            for raw in (c.get("remove_wildcard") or "").split(","):
                pat = raw.strip().split()[0].lower() if raw.strip() else ""
                if pat and "*" not in pat and not _is_placeholder(pat):
                    prefixes.append(pat)
            readded = set()
            for raw in (c.get("rename") or "").split(","):
                parts = raw.strip().split()
                if len(parts) >= 2 and not _is_placeholder(parts[0]):
                    exact.add(parts[0].lower())
                    readded.add(parts[1].lower())
            for prop in ("set", "add", "copy"):
                for raw in (c.get(prop) or "").split(","):
                    parts = raw.strip().split()
                    if parts:
                        # copy source dest: dest is last token
                        readded.add(parts[-1].lower() if prop == "copy"
                                    else parts[0].lower())
            for entry in deleted:
                entry[5].update(readded)
            if exact or prefixes:
                deleted.append([fmatch, exact, prefixes,
                                bool(c.get("condition")), c.label,
                                set(readded)])
            continue
        if fname != "grep":
            continue
        value = (_first_prop_value(c, "regex") or "").strip()
        m = re.match(r"\$?(\w+)", value)
        if not m:
            continue
        field = m.group(1).lower()
        if field == "kubernetes":
            for entry in k8s_filters:
                if _glob_intersects(entry[0], fmatch):
                    entry[4] = True
        for dmatch, exact, prefixes, conditional, dlabel, readded in deleted:
            if field in readded or not _glob_intersects(dmatch, fmatch):
                continue
            hit = field if field in exact else next(
                (pat for pat in prefixes if field.startswith(pat)), None)
            if hit is None:
                continue
            f.append(Finding(
                "F063", "medium" if conditional else "high",
                "modify で削除したフィールドを後段 grep が参照",
                f"前段 modify（{dlabel}）が {hit} を削除／改名する"
                f"が、後段 grep Regex は {field} を参照している。"
                "欠落フィールドへの Regex は不一致として破棄され"
                "るため、対象は全て落ちる（5.2.2 実測: Remove／"
                "Rename 旧名／Remove_wildcard 前方一致のいずれでも"
                "0件、Set で再付与すると配送。Remove_wildcard は"
                "glob でなくキー前方一致で、k_* のような * 付きは"
                "何も消さない）。"
                + ("Condition 付きのため条件成立時のみ。" if conditional else ""),
                "grep を modify より前に置くか、参照先を残る"
                "フィールド名に変える。削除が意図的なら grep 側の"
                "条件も合わせて外す。",
                FLUENT_FILTERS + "modify／" + OWN_MEASUREMENT_0030,
                FLUENT_APPLIES, c.label))
    for kmatch, buf, placeholder, klabel, grep_ref in k8s_filters:
        if placeholder:
            sev, why = "info", "Buffer_Size はプレースホルダで実効値不明"
        elif buf is None:
            sev, why = "low", "Buffer_Size 未設定（既定32k）"
        elif buf == 0 or buf >= 256 * 1024:
            continue
        elif buf <= 32 * 1024:
            sev, why = "low", f"Buffer_Size={buf}バイト"
        else:
            sev, why = "info", f"Buffer_Size={buf}バイト（256k未満）"
        if grep_ref and sev == "low":
            sev = "medium"
        f.append(Finding(
            "F064", sev,
            "kubernetes フィルタ Buffer_Size でメタデータが欠落しうる",
            f"{why}。Pod spec（annotations 等）が大きいと API "
            "応答が上限を超えて破棄され、kubernetes メタデータが"
            "付かない（5.2.2 実測: 約40KBの Pod 応答で32kでは"
            "メタデータなし＋cannot increase buffer 警告、0"
            "（無制限）では付与）。"
            + ("後段 grep が kubernetes を参照しているため、"
               "欠落したレコードはそのまま全件破棄される。"
               if grep_ref else
               "後段がメタデータに依存すると欠落が破棄に転化する。"),
            "Buffer_Size 0（無制限）か十分大きい値（256k以上）"
            "にする。メモリ上限とのトレードオフは Pod spec の"
            "実サイズで判断する。",
            FLUENT_FILTERS + "kubernetes／" + OWN_MEASUREMENT_0030,
            FLUENT_APPLIES, klabel))

    # F065: service multiline_buffer_limit set far below the 2MB
    # default while multiline assembly is in use. Measured 5.2.2:
    # limit=200 split one 21-line message into 19 records, the
    # truncation flag lives in metadata (dropped by many outputs)
    # and continuations arrive headerless. Unset (2MB) and 0
    # (disabled) are not flagged.
    multiline_used = any(
        (c.kind == "input" and (c.get("multiline.parser")
                                or _truthy(c.get("multiline") or "")
                                or _truthy(c.get("docker_mode") or "")))
        or (c.kind == "filter"
            and (c.get("name") or "").lower() == "multiline")
        for c in comps)
    raw_mbl = service.get("multiline_buffer_limit") if service else None
    if multiline_used and raw_mbl is not None:
        mbl = _parse_size_value(raw_mbl)
        if _is_placeholder(raw_mbl):
            sev_mbl, why_mbl = "info", "multiline_buffer_limit はプレースホルダで実効値不明"
        elif mbl is None or mbl == 0 or mbl > 256 * 1024:
            sev_mbl = None
        elif mbl <= 32 * 1024:
            sev_mbl, why_mbl = "medium", f"multiline_buffer_limit={mbl}バイト"
        else:
            sev_mbl, why_mbl = "low", f"multiline_buffer_limit={mbl}バイト（256KiB以下）"
        if sev_mbl:
            f.append(Finding(
                "F065", sev_mbl,
                "multiline_buffer_limit が小さく組み立て途中で分割される",
                f"{why_mbl}（既定は2MB）。連結後の論理メッセージが"
                "上限を超えると途中で flush され、継続行は見出しの"
                "ない断片レコードとして届く。切り捨てフラグ"
                "multiline_truncated はメタデータ側にだけ付くため、"
                "メタデータを落とす出力では切れたこと自体が見えない"
                "（5.2.2 実測: 上限200で21行1件が19レコードに分割、"
                "警告1行のみ。0は無効化、未設定は既定2MB）。",
                "最大のスタックトレース／論理メッセージより十分"
                "大きくするか、メモリが許すなら 0（無効化）にする。"
                "上限を残すなら multiline_truncated メタデータの"
                "監視を付ける。",
                "https://docs.fluentbit.io/manual/administration/"
                "configuring-fluent-bit/yaml/service-section / "
                + OWN_MEASUREMENT_0130,
                FLUENT_APPLIES, "SERVICE"))

    # F066: kafka input consumer identity / start position defaults.
    # group_id unset falls back to "fluent-bit" in fluent-bit
    # source, so unrelated deployments (or every DaemonSet node
    # with a different intent) share one consumer group and split
    # partitions between them. rdkafka.auto.offset.reset unset
    # inherits librdkafka's largest/latest, so a new group or an
    # expired offset silently skips everything already in the
    # topic. Docs/source-based; no broker measurement.
    for c in comps:
        if c.kind != "input" or (c.get("name") or "").lower() != "kafka":
            continue
        group = (c.get("group_id") or "").strip()
        if _is_placeholder(group):
            continue
        offset = (c.get("rdkafka.auto.offset.reset") or "").strip().lower()
        group_default = group in ("", "fluent-bit")
        offset_latest = offset in ("", "latest", "largest", "end")
        if not group_default and not offset_latest:
            continue
        sev_k = "medium" if group_default else "low"
        reasons = []
        if group_default:
            reasons.append(
                "group_id " + ("未設定（既定 fluent-bit）" if not group
                               else "=fluent-bit（既定値）")
                + "のため、同じ既定値を使う無関係なデプロイ／"
                  "ノードと同一コンシューマグループに入り、"
                  "パーティションを取り合って想定外の宛先へ"
                  "流れたり届かなかったりする")
        if offset_latest:
            reasons.append(
                "rdkafka.auto.offset.reset "
                + ("未設定（librdkafka 既定 largest/latest）"
                   if not offset else f"={offset}")
                + "のため、新規グループや offset 失効時に"
                  "トピック内の既存メッセージを無言で読み飛ばす")
        f.append(Finding(
            "F066", sev_k,
            "kafka 入力の group_id／offset 開始位置が既定値のまま",
            "。".join(reasons) + "。",
            "用途ごとに一意な group_id を明示し、履歴も読む"
            "必要があるなら rdkafka.auto.offset.reset earliest、"
            "末尾開始が仕様なら latest と明示して意図を残す。",
            "https://docs.fluentbit.io/manual/pipeline/inputs/kafka / "
            "https://docs.confluent.io/platform/current/clients/"
            "confluent-kafka-dotnet/_site/api/"
            "Confluent.Kafka.ConsumerConfig.html（auto.offset.reset "
            "既定 largest）",
            FLUENT_APPLIES, c.label))

    # F067: multiline filter with Buffer explicitly off. Measured
    # 5.2.2: Buffer unset defaults to ON (emitter exists, late
    # continuation in a later chunk joins the group), while Buffer
    # off splits at the chunk boundary and the continuation arrives
    # as a headerless orphan -- which later grep/parser stages then
    # drop. Docs warn buffer off does not work for most non-tail
    # inputs; the tail case split too in measurement.
    for c in comps:
        if c.kind != "filter" or (c.get("name") or "").lower() != "multiline":
            continue
        raw_buf = c.get("buffer")
        if _is_placeholder(raw_buf):
            sev_buf = "info"
        elif raw_buf is not None and str(raw_buf).strip().strip(
                "\"'").lower() in ("off", "false", "no", "0"):
            sev_buf = "medium"
        else:
            continue
        f.append(Finding(
            "F067", sev_buf,
            "multiline フィルタ Buffer off で chunk 境界で分割される",
            ("Buffer はプレースホルダで実効値不明。未設定の既定は "
             "on（5.2.2 実測: emitter が生成され、後着の継続行も"
             "結合）だが、off に展開されると chunk 境界で分割"
             "される。展開後の値を確認すること。"
             if sev_buf == "info" else
             f"Buffer={raw_buf}。chunk をまたぐ buffering が無効な"
             "ため、複数 chunk に分かれて届いた論理メッセージは"
             "境界で切れ、継続行は見出しのない孤立レコードになる"
             "（5.2.2 実測: tail でも後着の継続行が孤立。未設定／"
             "on では結合し、既定は on）。後段の grep・parser・"
             "レベル判定が継続行を捨てれば実質的な欠落になる。"
             "公式ドキュメントも buffer off は Tail 以外のほとんどの"
             "入力で動作しないと明記している。"),
            "Buffer on（既定）にし、継続行の到着間隔より長い "
            "flush_ms を合わせる。emitter 経路の耐久性は F017 を"
            "参照。1レコードに改行込みで入る入力だけなら理由を"
            "記録して抑制する。",
            FLUENT_MULTILINE + "（buffer）／" + OWN_MEASUREMENT_0230,
            FLUENT_APPLIES, c.label))

    # F051: throttle filter at an extreme effective rate. Defaults
    # measured on 5.2.2 are Rate=1 / Interval=1 / Window=5, so merely
    # adding the filter caps the matched stream at ~1 record/sec and
    # drops the excess with no dropped-side output; a non-numeric Rate
    # silently falls back to 1. Intentional rate limiting is legitimate,
    # so only extreme rates (or the unset-Rate trap) are flagged.
    for c in comps:
        if c.kind != "filter" or (c.get("name") or "").lower() != "throttle":
            continue
        rate_raw = c.get("rate")
        interval_raw = c.get("interval")
        if _is_placeholder(rate_raw) or _is_placeholder(interval_raw):
            f.append(Finding(
                "F051", "info", "throttle の Rate/Interval はプレースホルダ",
                "実効レート不明。Rate 未設定・非数値では既定1（Interval "
                "既定1）に落ち、対象ストリームが約1件/秒に制限されて"
                "超過分が破棄される（5.2.2 実測）。展開後の値を確認する"
                "こと。",
                "展開後の Rate/Interval が想定流量に見合うか確認する。",
                FLUENT_THROTTLE + "（Rate / Interval）／"
                + OWN_MEASUREMENT_THROTTLE, FLUENT_APPLIES, c.label))
            continue
        rate = _to_float(rate_raw)
        rate_unset = rate_raw is None
        rate_invalid = rate_raw is not None and rate is None
        if rate is None:
            rate = 1.0  # measured default / invalid fallback
        interval = 1.0
        if interval_raw:
            m = re.fullmatch(r"([0-9.]+)\s*(s|sec|m|min|h)?",
                             interval_raw.strip().lower())
            if m:
                interval = float(m.group(1)) * {
                    None: 1, "s": 1, "sec": 1, "m": 60, "min": 60,
                    "h": 3600}[m.group(2)]
        eff = rate / interval if interval > 0 else None
        if eff is None or eff > 1:
            continue
        match_all = (c.get("match") or "").strip().strip("\"'") in ("*", "")
        if eff <= 1 / 60:
            sev = "medium" if match_all else "low"
        elif rate_unset or rate_invalid:
            sev = "medium" if match_all else "low"
        else:
            sev = "low" if match_all else "info"
        if _truthy(c.get("print_status") or ""):
            sev = {"medium": "low", "low": "info"}.get(sev, sev)
        why = ("Rate 未設定のため既定1が効いている" if rate_unset else
               "Rate が非数値のため既定1に落ちている" if rate_invalid else
               f"Rate={rate:g} / Interval={interval_raw or '1（既定）'}")
        f.append(Finding(
            "F051", sev, "throttle フィルタの許容レートが極端に小さい",
            f"{why}ため、対象タグ全体で約{eff:g}件/秒しか通らず超過分は"
            "破棄される（落ちた側の出力はない）。5.2.2 実測では既定の"
            "まま（Rate=1/Interval=1/Window=5）20件中5件しか配送され"
            "ず、警告も出なかった。障害時に流量が増えるほど、要る"
            "ログの大半がここで消える形になる。Print_Status 既定"
            "false では破棄がログにも出ない。",
            "想定流量に見合う Rate/Interval を明示する。意図的な制限"
            "なら Match を騒がしいタグに絞り、Print_Status と破棄"
            "メトリクスで可視化する。",
            FLUENT_THROTTLE + "（Rate / Interval / Window）／"
            + OWN_MEASUREMENT_THROTTLE, FLUENT_APPLIES, c.label))

    # F072: rate_gate on udp / syslog inputs. rate_gate (5.1+,
    # per-input) pauses the input past the limit; for udp the
    # paused datagrams are lost with nothing back to the sender
    # (5.2.2 measured: max_records 5, 60 datagrams at 50/s ->
    # 18 delivered, pause warn + append errors in the agent log
    # only). syslog registers no pause callback (upstream
    # #13180), so it keeps reading and the chunk append is
    # rejected instead -- same loss, even over tcp/unix modes.
    # Gate without a positive limit is inactive (measured
    # 60/60), and tail/HTTP inputs pause into delay/retry, so
    # only udp/syslog are flagged. backpressure defaults on and
    # divides the effective limit under downstream pressure, so
    # loss peaks exactly during a downstream outage.
    for c in inputs:
        in_name = (c.get("name") or "").lower()
        if in_name not in ("udp", "syslog"):
            continue
        gate_raw = c.get("rate_gate")
        if gate_raw is None or not _truthy(gate_raw):
            if not _is_placeholder(gate_raw):
                continue
        max_rec_raw = c.get("rate_gate.max_records")
        max_bytes_raw = c.get("rate_gate.max_bytes")
        placeholder = any(_is_placeholder(x) for x in
                          (gate_raw, max_rec_raw, max_bytes_raw))
        max_rec = _to_float(max_rec_raw)
        max_bytes = _parse_size_value(max_bytes_raw)
        has_limit = (max_rec is not None and max_rec > 0) or \
            (max_bytes is not None and max_bytes > 0)
        if not has_limit and not placeholder:
            continue
        mode = (c.get("mode") or "").strip().lower()
        if placeholder:
            sev = "info"
        elif in_name == "udp" or mode in ("udp", "unix_udp"):
            sev = "medium"
        else:
            sev = "low"
        bp_raw = c.get("rate_gate.backpressure")
        bp_note = ("" if bp_raw is not None and not _truthy(bp_raw)
                   else "rate_gate.backpressure は既定で有効で、"
                   "下流が詰まるほど実効上限が設定値より下がるため、"
                   "宛先障害時ほど落ちやすくなる。")
        f.append(Finding(
            "F072", sev,
            "rate_gate 有効な udp/syslog 入力は pause 中の"
            "データグラムが無言で消える",
            "rate_gate（5.1以降の入力共通設定）は上限超過で入力を"
            "pause するが、udp には送信者への通知も再送もない。"
            "5.2.2 実測では rate_gate.max_records 5 で毎秒50件・"
            "60件送ると18件しか配送されず、pause 警告と append "
            "エラーはエージェント側ログにだけ出た。syslog は "
            "pause callback 自体が無く（upstream #13180）、"
            "読み続けたレコードが chunk append で拒否される。"
            + bp_note
            + ("値はプレースホルダで実効上限は不明なため info "
               "とした。展開後の値を確認すること。"
               if placeholder else ""),
            "意図的な shed でなければ rate_gate を外すか上限を"
            "想定ピーク以上に上げる。残すなら "
            "fluentbit_input_rate_gate_limited メトリクスと pause "
            "警告を監視し、送信側が再送できる経路（forward / "
            "HTTP 等）への切替も検討する。",
            FLUENT_RATE_GATE + "（rate gate / backpressure）／"
            + OWN_MEASUREMENT_0830,
            "Fluent Bit 5.1-5.2（rate_gate は5.1以降、挙動は "
            "5.2.2 実測）", c.label))

    # F073: s3 retry_exhausted_action (5.0.7+). Default is
    # quarantine (measured: chunk moved under
    # store_dir/<bucket>/quarantine/); explicit delete removes
    # the stored chunk permanently once retries are exhausted,
    # with no delete-specific log line (measured with
    # no_retries against an unreachable endpoint: no file left).
    # An invalid value such as leave passes --dry-run but fails
    # plugin init at startup (measured). A finite
    # quarantine_dir_limit_size turns quarantine back into
    # deletion for newly exhausted chunks once the limit is
    # reached (official docs; measured 2026-12-24: limit 1
    # deleted the first chunk with a warn line, existing
    # quarantined files are not evicted). Unset alone is not
    # flagged.
    for c in outputs:
        if (c.get("name") or "").lower() != "s3":
            continue
        action_raw = c.get("retry_exhausted_action")
        qlimit_raw = c.get("quarantine_dir_limit_size")
        if action_raw is None and qlimit_raw is None:
            continue
        if _is_placeholder(action_raw) or _is_placeholder(qlimit_raw):
            f.append(Finding(
                "F073", "info",
                "s3 retry_exhausted_action はプレースホルダ",
                "実効値不明。既定は quarantine（隔離保存）で、"
                "delete だとリトライ枯渇チャンクが恒久削除される"
                "（5.2.2 実測）。展開後の値を確認すること。",
                "展開後の retry_exhausted_action が delete でない"
                "か確認する。",
                FLUENT_S3 + "（retry_exhausted_action）／"
                + OWN_MEASUREMENT_0830,
                "Fluent Bit 5.0.7-5.2（キー追加は公式リリース"
                "ノート、挙動は 5.2.2 実測）", c.label))
            continue
        action = (action_raw or "").strip().strip("\"'").lower()
        retry_raw = (c.get("retry_limit") or "").strip().lower()
        if action and action not in ("delete", "quarantine"):
            f.append(Finding(
                "F073", "high",
                "s3 retry_exhausted_action が不正値"
                "（起動時に初期化失敗）",
                "retry_exhausted_action は delete / quarantine "
                "のみで、leave 等の値は存在しない。5.2.2 実測"
                "では不正値は --dry-run を通過するが実起動で "
                "invalid retry_exhausted_action value となり "
                "s3 プラグイン初期化に失敗する。保持のつもりの"
                "設定が、そもそも起動しない設定になっている。",
                "保持したいなら quarantine（既定）にする。"
                "delete は恒久削除を意図する場合のみ。",
                FLUENT_S3 + "（retry_exhausted_action）／"
                + OWN_MEASUREMENT_0830,
                "Fluent Bit 5.0.7-5.2（キー追加は公式リリース"
                "ノート、挙動は 5.2.2 実測）", c.label))
        elif action == "delete":
            rl = _to_float(c.get("retry_limit"))
            if retry_raw == "no_retries" or rl == 0:
                sev = "high"
                why = ("Retry_Limit no_retries/0 との併用で、"
                       "初回失敗で即座に恒久削除される")
            elif rl is not None and rl <= 1:
                sev = "medium"
                why = "Retry_Limit が小さいため数回の失敗で恒久削除される"
            else:
                sev = "low"
                why = ("リトライ枯渇（s3 の Retry_Limit 既定は5）"
                       "で恒久削除される")
            f.append(Finding(
                "F073", sev,
                "s3 retry_exhausted_action delete"
                "（枯渇チャンクを恒久削除）",
                "retry_exhausted_action delete では" + why + "。"
                "5.2.2 実測（到達不能エンドポイント＋no_retries）"
                "では store_dir にファイルが残らず、削除専用の"
                "ログ行も出なかった。既定の quarantine なら"
                "store_dir 配下の quarantine/ に隔離保存され、"
                "後から回収できる。poison chunk や multipart "
                "部品の課金停止を意図した正当な選択もありうる"
                "ため、即削除の組合せ以外は低めに置いた。",
                "回収可能性が要るなら quarantine に戻し、"
                "quarantine_dir_limit_size と store_dir の永続性"
                "を設計する。delete を残すなら理由を記録して"
                "抑制する。",
                FLUENT_S3 + "（retry_exhausted_action / "
                "retry_limit）／" + OWN_MEASUREMENT_0830,
                "Fluent Bit 5.0.7-5.2（キー追加は公式リリース"
                "ノート、挙動は 5.2.2 実測）", c.label))
        else:
            qlimit = _parse_size_value(qlimit_raw)
            if qlimit is not None and qlimit > 0:
                f.append(Finding(
                    "F073", "low",
                    "s3 quarantine_dir_limit_size 有限"
                    "（上限到達後は削除に切り替わる）",
                    "quarantine（既定）でも "
                    "quarantine_dir_limit_size に到達すると、"
                    "新規の枯渇チャンクは隔離されず削除される"
                    "（公式ドキュメント明記。5.2.2 実測でも"
                    "上限1バイトで初回チャンクから削除され、"
                    "quarantine limit reached の warn が出た。"
                    "既存の隔離分は追い出されない）。"
                    "「quarantine だから安全」と思っていると、"
                    "長期障害の後半で静かに削除へ切り替わる。"
                    "store_dir が /tmp 配下（既定 "
                    "/tmp/fluent-bit/s3）なら隔離自体も再起動で"
                    "消える。",
                    "上限を想定障害時間×流量から逆算し、隔離量"
                    "を監視する。store_dir は永続ボリュームに"
                    "置く。",
                    FLUENT_S3 + "（quarantine_dir_limit_size / "
                    "store_dir）／" + OWN_MEASUREMENT_0830,
                    "Fluent Bit 5.0.7-5.2（キー追加は公式"
                    "リリースノート、隔離挙動は 5.2.2 実測）",
                    c.label))

    # F074: throttle filter budget is shared across every tag
    # the instance matches (tag is ignored by the plugin;
    # measured: app.a+app.b 40 each behind one Match * throttle
    # Rate 5 delivered 25 total with no warning, per-tag
    # instances delivered 50). F051 covers the extreme-rate
    # case; this covers the broad-match starvation shape at
    # otherwise plausible rates. Intentional flood protection
    # is legitimate, hence low/info.
    for c in comps:
        if c.kind != "filter" or (c.get("name") or "").lower() != "throttle":
            continue
        match = (c.get("match") or "").strip().strip("\"'")
        broad = "*" in match or c.get("match_regex") is not None
        if not broad:
            continue
        rate = _to_float(c.get("rate"))
        if rate is None or rate <= 1:
            continue  # F051 territory (unset/invalid/extreme)
        sev = "info" if _truthy(c.get("print_status") or "") else "low"
        f.append(Finding(
            "F074", sev,
            "throttle フィルタの枠は Match 全タグで共有"
            "（騒がしいタグが他を飢餓させる）",
            "throttle の制限はタグ単位ではなくフィルタ"
            "インスタンス単位で、Match に一致する全タグ・"
            "全サービスが1つの枠を奪い合う。5.2.2 実測では "
            "app.a / app.b 各40件を Match * の throttle "
            "（Rate 5 / Window 5 / Interval 1）に通すと合計"
            "25件（12+13）しか配送されず警告も出なかった"
            "（タグ別インスタンスでは合計50件）。超過分は"
            "破棄され、Print_Status（既定 false）でも破棄件数"
            "は出ない。障害時に騒がしくなった1サービスが、"
            "静かな重要ログの枠まで食う形になる。",
            "タグ／サービスごとに throttle インスタンスを"
            "分けるか、Match を騒がしいタグに絞る。意図的な"
            "全体制限なら Print_Status と drop_records "
            "メトリクスで可視化し、理由を記録して抑制する。",
            FLUENT_THROTTLE + "（Rate / Window / Interval）／"
            + OWN_MEASUREMENT_0830, FLUENT_APPLIES, c.label))

    # F052: direct routes without a pure default route. Measured on
    # 5.2.2: unmatched records are dropped even when a separate
    # match="*" output exists (routes bypass tag routing), a route
    # with no condition delivers nothing, and --dry-run passes.
    # Intentional selective routing is legitimate, hence medium.
    for c in comps:
        if c.kind != "input" or not c.props.get("_routes"):
            continue
        entries = []
        for part in c.props["_routes"].split(";"):
            m = re.match(r"(\w*):(.*):cond=(\d):default=(\d):rules=(\d)"
                         r"(?::to=(.*))?$", part)
            if m and m.group(1) in ("logs", "any", ""):
                entries.append(m.groups()[:5])
        if not entries:
            continue
        if any(d == "1" and r == "0" for _, _, _, d, r in entries):
            continue
        names = ", ".join(n for _, n, _, _, _ in entries)
        extra = ""
        if any(cond == "0" for _, _, cond, _, _ in entries):
            extra = ("condition の無いルートも catch-all にはならず、"
                     "実測では何も配送されなかった。")
        elif any(d == "1" for _, _, _, d, _ in entries):
            extra = ("default: true に rules が併記されたルートは純粋な"
                     "catch-all ではなく「他ルート未一致かつ rules 一致」"
                     "の積集合として振る舞い、rules に一致しない未一致分が"
                     "消える（5.2.2 実測: INFO 5件破棄・警告なし）。"
                     "rules を外すか純 default を別に足すこと。")
        f.append(Finding(
            "F052", "medium",
            "routes に default ルートがなく未一致レコードが消える",
            f"この入力の routes（{names}）には condition.default: true"
            " の catch-all が無い。条件に一致しないレコードはどの"
            "出力にも送られず破棄され、別途 match=\"*\" の OUTPUT が"
            "あっても救済されない（routes はタグ経路を迂回する）。"
            + extra
            + "5.2.2 実測では INFO レコードが警告なしで消え、"
            "--dry-run も通過した。routing drop メトリクスにのみ現れる。",
            "残すレコードがあるなら condition.default: true のルートを"
            "追加する。意図的な選別なら破棄メトリクスを監視し、理由を"
            "記録して抑制する。",
            FLUENT_ROUTES + "（Direct Routing）／"
            + OWN_MEASUREMENT_ROUTES,
            "Fluent Bit >=4.2（routes 導入、YAML 設定。5.2.2 実測）",
            c.label))

    # F053/F054: route signal coverage and destination validity.
    # Measured on 5.2.2 (2026-12-23): with routes.logs present on a
    # multi-signal input, metrics/traces vanish silently (OTLP POST
    # still returns 201) unless each signal routes to a *separate*
    # output instance than the logs route -- writing all three signal
    # routes to the same output does not rescue them, and a match="*"
    # output does not either. A route destination naming no output
    # alias (and no alias-less output plugin) is accepted silently:
    # records routed there are dropped, --dry-run passes.
    outputs = [c for c in comps if c.kind == "output"]
    valid_dests = set()
    for o in outputs:
        alias = o.get("alias")
        if alias:
            valid_dests.add(alias)
        elif o.get("name"):
            # Plugin-name reference is valid only for alias-less
            # outputs (measured: with aliases present, `to: file`
            # dropped the records).
            valid_dests.add(o.get("name"))
    for c in comps:
        if c.kind != "input" or not c.props.get("_routes"):
            continue
        routes = []
        for part in c.props["_routes"].split(";"):
            m = re.match(r"(\w*):(.*):cond=(\d):default=(\d):rules=(\d)"
                         r"(?::to=(.*))?$", part)
            if m:
                dests = [d for d in (m.group(6) or "").split(",") if d]
                routes.append((m.group(1), m.group(2), m.group(4) == "1",
                               dests))
        if not routes:
            continue
        # F054: destination typo / dangling reference.
        if outputs:
            tag = c.get("tag")
            tag_rescued = bool(tag) and not _is_placeholder(tag) and any(
                o.get("match") and not _is_placeholder(o.get("match"))
                and _glob_intersects(tag, o.get("match"))
                for o in outputs)
            for sig, name, is_default, dests in routes:
                for dest in dests:
                    if dest in valid_dests or _is_placeholder(dest):
                        continue
                    only = sum(1 for r in routes if r[0] == sig) == 1
                    has_other_valid = any(
                        d in valid_dests
                        for r in routes if r[1] != name for d in r[3])
                    if is_default and has_other_valid:
                        sev = "high"
                    elif only and not tag_rescued:
                        sev = "high"
                    elif only and tag_rescued:
                        sev = "low"
                    else:
                        sev = "medium"
                    f.append(Finding(
                        "F054", sev,
                        "routes の宛先が存在しない出力参照",
                        f"ルート {name} の宛先 {dest} は監査対象内のどの"
                        "出力 alias にも、alias なし出力のプラグイン名にも"
                        "一致しない。存在しない宛先は警告なく受理され、"
                        "そこへルーティングされたレコードは破棄される"
                        "（5.2.2 実測: default 宛先 typo で INFO 5件破棄・"
                        "--dry-run 通過・警告なし。alias あり出力への"
                        "プラグイン名参照も無効）。",
                        "宛先を実在する alias（または alias なし出力の"
                        "プラグイン名）に直す。出力が別ファイルにあるなら"
                        "そのファイルも一緒に監査する。",
                        FLUENT_ROUTES + "（Direct Routing）／"
                        + OWN_MEASUREMENT_ROUTES,
                        "Fluent Bit >=4.2（routes 導入、YAML 設定。5.2.2 実測）",
                        c.label))
        # F053: metrics/traces silently dropped beside routes.logs.
        iname = (c.get("name") or "").lower()
        signals = {"opentelemetry": ("metrics", "traces"),
                   "node_exporter_metrics": ("metrics",)}.get(iname)
        logs_routes = [r for r in routes if r[0] == "logs"]
        if not signals or not logs_routes:
            continue
        logs_dests = {d for r in logs_routes for d in r[3]}
        missing, same_dest = [], []
        for sig in signals:
            sig_routes = [r for r in routes if r[0] == sig]
            if not sig_routes:
                missing.append(sig)
            else:
                dests = {d for r in sig_routes for d in r[3]}
                if dests and not (dests - logs_dests) \
                        and not any(_is_placeholder(d) for d in dests):
                    same_dest.append(sig)
        if same_dest:
            f.append(Finding(
                "F053", "high",
                "routes の metrics/traces が logs と同一出力宛で消える",
                f"{'/'.join(same_dest)} ルートの宛先が logs ルートと"
                "同一出力のため、その信号は配送されず無言で消える"
                "（5.2.2 実測: 全信号ルートを同一出力宛に書いても"
                "metrics/traces は0件、OTLP 送信側には 201 が返る。"
                "信号ごとに別 OUTPUT インスタンスへ分けた場合のみ"
                "配送された）。",
                "信号ごとに別 OUTPUT インスタンスを用意してルートを"
                "分ける（match がタグを覆うことも確認。metrics/traces"
                " ルートは match を迂回しない）。または入力インスタンス"
                "を信号ごとに分ける。",
                FLUENT_ROUTES + "（Direct Routing）／"
                + OWN_MEASUREMENT_ROUTES,
                "Fluent Bit >=4.2（routes 導入、YAML 設定。5.2.2 実測）",
                c.label))
        if missing:
            f.append(Finding(
                "F053", "medium",
                "routes.logs のみで metrics/traces が消える",
                f"この {iname} 入力には routes.logs があるが "
                f"{'/'.join(missing)} ルートがない。routes.logs が"
                "存在すると他信号は match=\"*\" の出力があっても救済"
                "されず無言で消える（5.2.2 実測: OTLP metrics/traces "
                "0件・警告なし、node_exporter_metrics でも0行）。",
                "その信号も使うなら信号ごとに別 OUTPUT インスタンスへの"
                "ルートを追加する。logs 専用運用が意図的なら理由を"
                "記録して抑制する。",
                FLUENT_ROUTES + "（Direct Routing）／"
                + OWN_MEASUREMENT_ROUTES,
                "Fluent Bit >=4.2（routes 導入、YAML 設定。5.2.2 実測）",
                c.label))

    # F017: rewrite_tag / multiline (Buffer on) re-emit records through
    # an internal emitter input whose storage defaults to memory
    # (emitter_mem_buf_limit default 10M). Hardening the real inputs to
    # filesystem leaves this leg volatile: restart loses emitter-held
    # records, and backpressure keeps records on the original tag
    # (current docs; v5.0.9+), which may have no output or misroute.
    # Multiline Buffer default is undocumented but measured ON on
    # 5.2.2 (2026-12-24 02:30: emitter exists and joins across
    # chunks when Buffer is unset), so only an explicit off/false
    # (or an unknown placeholder) skips the emitter check.
    for c in comps:
        if c.kind != "filter":
            continue
        fname = (c.get("name") or "").lower()
        if fname == "multiline":
            raw_buf = c.get("buffer")
            if _is_placeholder(raw_buf) or (
                    raw_buf is not None and str(raw_buf).strip().strip(
                        "\"'").lower() in ("off", "false", "no", "0")):
                continue
        if fname not in ("rewrite_tag", "multiline"):
            continue
        emitter = (c.get("emitter_storage.type") or "").strip().lower()
        source = FLUENT_REWRITE_TAG if fname == "rewrite_tag" else FLUENT_MULTILINE
        if _is_placeholder(emitter):
            f.append(Finding(
                "F017", "info", "emitter_storage.type はプレースホルダ",
                "実効値不明。既定は memory で、emitter 内レコードは"
                "再起動で消えるため、展開後の値を確認すること。",
                "展開後の値が filesystem か確認する。",
                source + "（emitter_storage.type）", FLUENT_APPLIES, c.label))
        elif emitter == "filesystem":
            if not (service and service.get("storage.path")):
                f.append(Finding(
                    "F017", "medium",
                    "emitter は filesystem だが storage.path がない",
                    "emitter_storage.type filesystem には SERVICE 側の"
                    "storage.path が必要で、無いとディスクにバッファ"
                    "できない。永続化したつもりで実効しない形。",
                    "[SERVICE] に storage.path を設定し、再起動後も残る"
                    "ボリュームに置く。",
                    source + "（emitter_storage.type）／" + FLUENT_MANUAL
                    + "（Buffering and storage）", FLUENT_APPLIES, c.label))
        elif emitter in ("", "memory"):
            limit = c.get("emitter_mem_buf_limit") or "10M（既定）"
            # rewrite_tag Rule ... true (KEEP) retains the original
            # record on its normal path; only the re-emitted copy is
            # volatile (real-world shape: error-notification copies).
            # With multiple Rules the downgrade applies only when
            # every Rule keeps (a KEEP=false Rule loses its original
            # into the volatile emitter leg).
            rules = (_prop_values(c, "rule")
                     if fname == "rewrite_tag" else [])
            keep = bool(rules) and all(
                rule.strip().lower().endswith(" true")
                for rule in rules)
            f.append(Finding(
                "F017", ("low" if any_filesystem else "info") if keep
                else ("medium" if any_filesystem else "low"),
                "emitter だけメモリ（再発行経路が揮発する）",
                f"{fname} はレコードを内部 emitter 入力から再発行するが、"
                f"emitter_storage.type 既定は memory（上限 {limit}）。"
                + ("入力側は filesystem 化されているのに、この経路だけ"
                   "再起動で消える耐久性の穴になっている。"
                   if any_filesystem else
                   "再起動・出力障害時に emitter 内レコードが消える。")
                + "上限到達時は入力 pause を試み、現行仕様（v5.0.9以降）"
                "では受け付けられないレコードは KEEP 値によらず元タグで"
                "保持されるため、元タグに一致する出力がなければ実質"
                "未配送、catch-all があれば誤配送になる。"
                + ("ただし Rule の KEEP=true で原本は通常経路に残るため、"
                   "揮発するのは再発行された複製だけとして格下げした。"
                   if keep else ""),
                "emitter_storage.type filesystem にし、storage.path が"
                "再起動後も残るボリュームにあることを確認する。"
                "元タグ側の受け口（隔離先）も設計する。",
                source + "（emitter_storage.type / emitter_mem_buf_limit）",
                FLUENT_APPLIES, c.label))

    # F021: grep after kubernetes Merge_Log On + Keep_Log Off. The
    # merge deletes the `log` field on success, so a later grep Regex
    # on log drops exactly the successfully-merged records (measured
    # 5.2.2: grep Regex on a missing field drops, Exclude passes --
    # so Exclude log silently stops excluding). Non-JSON records keep
    # log and pass, which makes the loss partial and hard to notice.
    log_deleted = False
    for c in comps:
        if c.kind != "filter":
            continue
        fname = (c.get("name") or "").lower()
        if fname == "kubernetes" and _truthy(c.get("merge_log") or "") \
                and (c.get("keep_log") or "").strip().lower() \
                in ("off", "false", "no"):
            log_deleted = True
            continue
        if fname != "grep" or not log_deleted:
            continue
        for key, severity, outcome in (
                ("regex", "medium",
                 "マージ成功分（log が消えた分）が全て落ちる"),
                ("exclude", "low",
                 "除外が一切効かなくなる")):
            # First Regex decides inclusion; any Exclude can
            # drop (measured 5.2.2, 2026-12-24).
            values = ([_first_prop_value(c, "regex")]
                      if key == "regex"
                      else _prop_values(c, "exclude"))
            if any(re.match(r"\$?(\w+)\s+", (value or "").strip())
                   and re.match(r"\$?(\w+)\s+",
                                (value or "").strip())
                   .group(1).lower() == "log"
                   for value in values):
                f.append(Finding(
                    "F021", severity,
                    f"kubernetes Keep_Log Off の後段で grep {key} が log を参照",
                    "Merge_Log On + Keep_Log Off ではマージ成功時に "
                    "log フィールドが削除される。後段の grep "
                    f"{key} log は欠落フィールド参照になり、{outcome}"
                    "（5.2.2 実測: grep Regex は欠落で破棄、Exclude は"
                    "欠落で通過）。非JSONでマージ失敗した分だけ log が"
                    "残るため、一部だけ通る形になり気づきにくい。",
                    "grep を kubernetes フィルタより前に置くか、"
                    "Keep_Log On にするか、マージ後のフィールド名で"
                    "参照する。",
                    FLUENT_MANUAL + "（Grep / Kubernetes filter、"
                    "Merge_Log / Keep_Log）／" + OWN_MEASUREMENT_DISCARD,
                    FLUENT_APPLIES, c.label))

    # F046: parser filter drops fields a later grep still references.
    # Only provable provenance is flagged: `kubernetes` added by an
    # earlier kubernetes filter (lost unless Reserve_Data On) and the
    # parser's own Key_Name (lost unless Preserve_Key On, measured
    # 5.2.2: default loses stream/kubernetes/log, Reserve_Data keeps
    # stream/kubernetes only, +Preserve_Key keeps log; a later grep
    # Regex on the lost field delivered 0/1). A bare Reserve_Data
    # warning would flag intentional drops, so a downstream grep
    # Regex (inclusion: missing field drops) or a second parser on
    # the same Key_Name is required. Exclude is not flagged (it only
    # stops excluding). A modify/record_modifier re-adding the field
    # between parser and grep cancels the finding.
    k8s_seen = False
    parser_loss = []  # (match, lost fields, reserve, preserve, key)
    for c in comps:
        if c.kind != "filter":
            continue
        fname = (c.get("name") or "").lower()
        if fname == "kubernetes":
            k8s_seen = True
            continue
        if fname in ("modify", "record_modifier"):
            props_text = " ".join(str(v) for v in c.props.values()).lower()
            for _m, lost, _r, _p, _k in parser_loss:
                lost.difference_update(
                    {x for x in list(lost) if x in props_text})
            continue
        if fname == "parser":
            key = (c.get("key_name") or "").strip()
            pmatch = (c.get("match") or "*").strip() or "*"
            for omatch, lost, _r, _p, _k in parser_loss:
                if key and key.lower() in lost and \
                        _glob_intersects(omatch, pmatch):
                    f.append(Finding(
                        "F046", "medium",
                        "parser フィルタで消えるフィールドを後段 "
                        "parser が参照",
                        f"前段 parser が {key} を削除する設定"
                        "（Reserve_Data / Preserve_Key の既定は"
                        "どちらも無効、公式＋5.2.2 実測）の後段で、"
                        f"別 parser が Key_Name {key} を読もうと"
                        "している。パース結果に同名キーが含まれ"
                        "ない限り、2段目は対象を失う。",
                        "前段 parser に Reserve_Data On（Key_Name "
                        "自体も要るなら Preserve_Key On も）を付ける"
                        "か、2段目の Key_Name をパース後の"
                        "フィールド名に変える。",
                        FLUENT_PARSER + "（Reserve_Data / "
                        "Preserve_Key）／" + OWN_MEASUREMENT_RESERVE,
                        FLUENT_APPLIES, c.label))
            reserve = _truthy(c.get("reserve_data") or "")
            preserve = _truthy(c.get("preserve_key") or "")
            lost = set()
            if not reserve and k8s_seen:
                lost.add("kubernetes")
            if not preserve and key and not _is_placeholder(key):
                lost.add(key.lower())
            if lost:
                parser_loss.append(
                    (pmatch, lost, reserve, preserve, key))
            continue
        if fname != "grep":
            continue
        value = (_first_prop_value(c, "regex") or "").strip()
        m = re.match(r"\$?(\w+)", value)
        if not m:
            continue
        field = m.group(1).lower()
        gmatch = (c.get("match") or "*").strip() or "*"
        for pmatch, lost, reserve, preserve, key in parser_loss:
            if field not in lost or not _glob_intersects(pmatch, gmatch):
                continue
            if field == "kubernetes":
                cause = ("kubernetes フィルタが付けた kubernetes "
                         "フィールドは、parser の Reserve_Data が"
                         "有効でないとパース成功時に消える")
                fix = ("parser に Reserve_Data On を付けるか、"
                       "grep を parser より前に置く。")
            else:
                cause = (f"parser の Key_Name {key} は Preserve_Key "
                         "が有効でないと消える（Reserve_Data On "
                         "だけでは残らない）")
                fix = ("parser に Preserve_Key On（他の元"
                       "フィールドも要るなら Reserve_Data On も）"
                       "を付けるか、grep を parser より前に置くか、"
                       "パース後のフィールド名で参照する。")
            f.append(Finding(
                "F046", "medium",
                "parser フィルタで消えるフィールドを後段 grep が参照",
                cause + "（公式＋5.2.2 実測: 既定では stream / "
                "kubernetes / log が全て消え、後段 grep Regex は"
                "欠落フィールドで破棄するため対象レコードが"
                "落ちる）。パース結果に同名キーが含まれる場合"
                "だけは参照が成立する。",
                fix,
                FLUENT_PARSER + "（Reserve_Data / Preserve_Key）／"
                + OWN_MEASUREMENT_RESERVE,
                FLUENT_APPLIES, c.label))

    # F018: explicit tiny Grace. Measured 5.2.2: Flush 15 / Grace 0-5
    # still delivered on SIGTERM (shutdown flush is immediate) and an
    # in-flight HTTP request outlived Grace 0/5 -- the engine stopped
    # with a pending task but the worker finished. So Flush > Grace
    # alone is not flagged; the risk is Grace so small that the
    # orchestrator's SIGKILL (or a slow destination) cuts the worker
    # off, compounded by the reported up-to-1s shortening (#13157).
    grace_raw = service.get("grace") if service else None
    grace = _to_float(grace_raw)
    if grace is not None and grace <= 2 and not _is_placeholder(grace_raw):
        network_out = any((c.get("name") or "").lower() not in
                          ("stdout", "file", "null") for c in outputs)
        if grace <= 1 or network_out:
            f.append(Finding(
                "F018", "medium" if grace <= 1 else "low",
                "Grace が極端に小さい（終了時に送信中分が切られうる）",
                f"Grace={grace:g}秒（既定5秒）。実効 grace は最大1秒"
                "短くなり得る報告があり（fluent-bit#13157、5.2.2）、"
                "Grace 1 ではほぼ0秒で停止しうる。5.2.2 実測では"
                "送信中リクエストは Grace 0/5 を超えて worker が"
                "完了・配送したが、それはプロセスが生き続けた場合の"
                "話で、オーケストレータの SIGKILL や遅い送信先では"
                "送信中・リトライ中チャンクが切られる。なお Flush が"
                "Grace より長いだけでは喪失しない（終了時 flush は"
                "即時、実測）ため、その形は指摘しない。",
                "Grace を送信先の応答・リトライ時間とオーケスト"
                "レータの終了猶予（terminationGracePeriod 等）に"
                "合わせて十分大きくする（AWS は30秒推奨）。",
                FLUENT_MANUAL + "（Service: Grace）／"
                "https://github.com/fluent/fluent-bit/issues/13157／"
                + OWN_MEASUREMENT_RETRY_GRACE,
                FLUENT_APPLIES, "SERVICE"))
    # F019: storage.backlog.flush_on_shutdown left at its default
    # (off). Officially, on makes shutdown try to flush backlog
    # filesystem chunks to their destinations and can lengthen
    # shutdown. A docs issue reports off discarding retrying chunks
    # after grace (#2350), but that did not reproduce on 5.2.2: off
    # and on both delivered 100/100 after a restart with the same
    # storage.path, and on did not shorten shutdown. So this is info:
    # it matters when storage.path is ephemeral (pod recreated, volume
    # lost) or the orchestrator SIGKILLs a shutdown that outlives its
    # grace period -- then shutdown is the last chance to deliver.
    network_outputs = [c for c in outputs
                       if (c.get("name") or "").lower()
                       not in ("stdout", "file", "null")]
    flush_raw = service.get("storage.backlog.flush_on_shutdown") if service else None
    if (any_filesystem and network_outputs
            and service and service.get("storage.path")
            and not _truthy(flush_raw or "")):
        placeholder = _is_placeholder(flush_raw)
        f.append(Finding(
            "F019", "info",
            "storage.backlog.flush_on_shutdown が無効（既定）",
            ("値はプレースホルダで実効値不明。既定は off。"
             if placeholder else
             "既定は off で、この設定でも有効化されていない。")
            + "on にすると終了処理中に backlog の filesystem チャンクを"
            "宛先へ flush しようとし、終了時間が延びうる（公式 Service）。"
            "off では grace 経過後にリトライ中チャンクが破棄されるという"
            "報告があるが（fluent-bit-docs#2350）、5.2.2 実測では再現"
            "せず、off / on とも同一 storage.path での再起動後に"
            "100/100 配送され、on でも終了は短縮しなかった（応答しない"
            "送信先では Grace 3 でも終了に21.6秒かかった）。"
            "したがって同一ボリュームで再開する前提なら実害は確認"
            "できていない。効いてくるのは storage.path が揮発する"
            "（Pod 再作成で消える）場合や、終了猶予を過ぎて SIGKILL"
            "される場合で、そのとき終了時 flush が最後の配送機会になる。",
            "storage.path が揮発する・終了猶予が短い運用なら "
            "storage.backlog.flush_on_shutdown On にし、Grace と"
            "オーケストレータの終了猶予（terminationGracePeriod 等）も"
            "合わせて延ばす。同一ボリューム再開が保証されるなら、"
            "理由を記録して抑制してよい。",
            FLUENT_MANUAL + "（Service: storage.backlog.flush_on_shutdown）／"
            "https://github.com/fluent/fluent-bit-docs/issues/2350／"
            + OWN_MEASUREMENT_BACKLOG,
            FLUENT_APPLIES, "SERVICE"))

    # F022: Log_Level error/off hides the warn-level signals other
    # rules rely on (input paused, chunk cannot be retried). Default
    # info. FLB_LOG_LEVEL (5.1.2+) overrides the file and is invisible
    # to static audit, so wording is limited to the config file.
    log_level = (service.get("log_level") or "").strip().lower() if service else ""
    if log_level in ("off", "error"):
        f.append(Finding(
            "F022", "low" if log_level == "off" else "info",
            f"Log_Level {log_level}（pause・破棄の警告が見えなくなる）",
            "設定ファイル上 Log_Level が"
            + ("off で、error 含め全ログが止まる。" if log_level == "off"
               else "error で、warn レベルの警告が消える。")
            + "入力 pause（mem buf overlimit）や再送不能チャンク破棄"
            "（chunk cannot be retried）は warn で出るため、喪失が"
            "起きてもログからは見えなくなる。既定は info。"
            "FLB_LOG_LEVEL 環境変数（5.1.2以降）が設定ファイルより"
            "優先される場合は実効値が異なる。",
            "info 以上に戻すか、pause・破棄をメトリクス"
            "（fluentbit_metrics 等）で監視していることを確認する。",
            FLUENT_MANUAL + "（Service: Log_Level）",
            FLUENT_APPLIES, "SERVICE"))

    # F020: scheduler.cap left large (default 2000s) while some output
    # retries without limit or at least 9 times, so the exponential
    # backoff actually reaches the cap: wait is uniform in
    # [base, min(base*2^N, cap)] (official Scheduling and retries).
    # After the destination recovers, a chunk that just failed can
    # still wait up to cap (~33 min at the default, ~17 min expected)
    # before its next attempt; the backlog that builds meanwhile is
    # what hits total_limit_size discard / input pause. Delay, not
    # direct loss, so low. Outputs with small finite Retry_Limit
    # never reach the cap and are not flagged.
    retry_heavy = []
    for c in outputs:
        if (c.get("name") or "").lower() in ("null", "stdout"):
            continue
        retry = c.get("retry_limit")
        if retry is not None and retry.strip().lower() in ("false", "no_limits"):
            retry_heavy.append(c.label)
        else:
            rl = _to_float(retry)
            if rl is not None and rl >= 9:
                retry_heavy.append(c.label)
    if retry_heavy:
        cap_raw = service.get("scheduler.cap") if service else None
        base_raw = service.get("scheduler.base") if service else None
        base = _to_float(base_raw) or 5.0
        if _is_placeholder(cap_raw):
            f.append(Finding(
                "F020", "info", "scheduler.cap はプレースホルダ",
                "実効値不明。既定は2000秒で、無制限／大きな Retry_Limit "
                "の出力（" + ", ".join(retry_heavy) + "）ではリトライ待ちが"
                "上限まで伸び、送信先復旧後も再送が遅れうる。",
                "展開後の値を確認し、復旧後の許容遅延から逆算する。",
                FLUENT_MANUAL + "（Scheduling and retries: scheduler.cap）",
                FLUENT_APPLIES, "SERVICE"))
        else:
            cap = _to_float(cap_raw)
            cap_eff = cap if cap is not None else 2000.0
            if cap_eff > 300:
                expected_min = (base + cap_eff) / 2 / 60
                f.append(Finding(
                    "F020", "low",
                    "scheduler.cap が大きく復旧後の再送が遅れうる",
                    f"scheduler.cap は{cap_eff:g}秒"
                    + ("（既定）" if cap is None else "")
                    + f"、scheduler.base は{base:g}秒。リトライ待ちは"
                    "[base, min(base×2^N, cap)] の一様乱数で（公式 "
                    "Scheduling and retries）、無制限／大きな Retry_Limit "
                    "の出力（" + ", ".join(retry_heavy) + "）では上限まで"
                    f"伸びる。送信先が復旧しても、直前に失敗したチャンクは"
                    f"次の試行まで最大約{cap_eff / 60:.0f}分"
                    f"（期待値約{expected_min:.0f}分）待つ。その間の滞留が "
                    "storage.total_limit_size の最古チャンク破棄や入力 "
                    "pause を招きうる。cap 自体は遅延であって直接の破棄"
                    "ではないため low とした。",
                    "復旧後の許容遅延から scheduler.cap を逆算する"
                    "（AWS の FireLens ガイドは cap 60 を推奨）。短くする"
                    "ほど復旧直後の宛先負荷・リトライ集中が増える点と"
                    "トレードオフ。",
                    FLUENT_MANUAL + "（Scheduling and retries: "
                    "scheduler.base / scheduler.cap）／"
                    "https://docs.aws.amazon.com/AmazonECS/latest/"
                    "developerguide/firelens-docker-buffer-limit.html",
                    FLUENT_APPLIES, "SERVICE"))

    # F032: storage.max_chunks_up is one up-chunk pool shared by every
    # filesystem-buffered input, with no per-destination reservation
    # (official Backpressure / Buffering docs). With 2+ destinations
    # and an unlimited-retry one, a long outage at low traffic fills
    # the pool with small up chunks and stalls healthy destinations
    # too (fluent/fluent-bit#11370: 126/128 occupied). The shape is
    # also a deliberate redundancy design, so info only. Corpus check
    # 2026-12-23: 0 of 6 decidable real configs fired.
    if service is not None:
        storage_path = service.get("storage.path")
        fs_inputs = [c for c in inputs
                     if effective_storage(c) == "filesystem"
                     and not _is_placeholder(c.get("storage.type"))]
        fs_emitters = [c for c in comps if c.kind == "filter"
                       and (c.get("name") or "").lower() in (
                           "rewrite_tag", "multiline")
                       and (c.get("emitter_storage.type") or "")
                       .strip().lower() == "filesystem"]
        # Suppression: when every filesystem source is a tail input
        # with pause_on_chunks_overlimit on, F024 already reports the
        # pool-limit loss path; do not double-report. (F024 currently
        # fires for tail inputs only, so other pause-on inputs keep
        # F032 rather than going silent.)
        pause_covered = bool(fs_inputs) and not fs_emitters and all(
            (c.get("name") or "").lower() == "tail" and _truthy(
                c.get("storage.pause_on_chunks_overlimit") or "")
            for c in fs_inputs)
        if storage_path and not _is_placeholder(storage_path) \
                and (fs_inputs or fs_emitters) and not pause_covered:
            fs_tags = [c.get("tag") for c in fs_inputs]
            unknown_tag = bool(fs_emitters) or any(
                not t or _is_placeholder(t) for t in fs_tags)

            def receives_fs_chunks(out) -> bool:
                if unknown_tag:
                    return True
                if out.get("match_regex"):
                    return True  # cannot prove disjointness
                match = out.get("match")
                if not match or _is_placeholder(match):
                    return True
                return any(_glob_intersects(t, match) for t in fs_tags)

            dests = [o for o in outputs
                     if (o.get("name") or "").lower() not in (
                         "null", "stdout")
                     and receives_fs_chunks(o)]
            unlimited = [o for o in dests
                         if (o.get("retry_limit") or "").strip().lower()
                         in ("false", "no_limits")]
            if len(dests) >= 2 and unlimited:
                raw_cap = service.get("storage.max_chunks_up")
                cap = _to_float(raw_cap)
                cap_text = (f"明示値{int(cap)}" if cap is not None
                            else "既定128")
                others = [o.label for o in dests if o not in unlimited]
                f.append(Finding(
                    "F032", "info",
                    "filesystem＋複数宛先＋無制限リトライで up chunk "
                    "pool（storage.max_chunks_up）を共有している",
                    f"storage.max_chunks_up（{cap_text}）は filesystem "
                    "buffering を使う全入力で共有される up chunk 数の"
                    "上限で、宛先ごとの予約はない。無制限リトライの宛先（"
                    + ", ".join(o.label for o in unlimited)
                    + "）が長時間不達になると、低流量時に生じる小さい "
                    "chunk が up のまま滞留して pool を占有し、正常な"
                    "宛先（" + (", ".join(others) if others else "他の宛先")
                    + "）向け chunk まで up できず遅延・滞留し、流量"
                    "急増時には損失につながりうる（fluent/fluent-bit"
                    "#11370 で 126/128 占有が報告）。storage."
                    "total_limit_size はバイト基準のため、小 chunk の"
                    "大量滞留には効かない。意図的な冗長構成でも起こり"
                    "うるため info とした。明示値を大きくしてある場合は"
                    "その分だけ猶予が延びるが上限自体は残る。",
                    "up/busy chunk 数（fluentbit_metrics 等）を監視し、"
                    "想定障害時間×chunk 生成速度に対して storage."
                    "max_chunks_up が足りるか見積もる。増やす場合は"
                    "メモリ増と交換になる。宛先ごとに分離したい場合は "
                    "Fluent Bit インスタンス分割を検討する。",
                    FLUENT_MANUAL + "（Backpressure / Buffering and "
                    "storage）／https://github.com/fluent/fluent-bit/"
                    "issues/11370",
                    FLUENT_APPLIES, "SERVICE"))

    # F033-F039: Fluent Bit 5.2.2 request/connection limits. Only
    # contradictions between settings (or a measured crash / silent
    # ignore) are reported; an unset limit alone is not, because the
    # client count and batch shape are not in the config file and
    # the defaults are fine for sidecar use. See
    # OWN_MEASUREMENT_FB_LIMITS for what was measured.
    _http_inputs = {"http", "opentelemetry", "elasticsearch",
                    "splunk", "prometheus_remote_write"}
    _stream_inputs = _http_inputs | {"forward", "tcp", "mqtt"}
    _non_network_inputs = {
        "tail", "dummy", "cpu", "mem", "disk", "netif", "thermal",
        "systemd", "exec", "stdin", "kubernetes_events",
        "fluentbit_metrics", "process_exporter_metrics",
        "node_exporter_metrics", "docker_events", "winlog",
        "winevtlog", "kmsg", "health"}

    def _int_value(raw):
        """Strict non-negative int or None (placeholder/invalid)."""
        if raw is None or _is_placeholder(raw):
            return None
        t = str(raw).strip().strip("\"'")
        return int(t) if re.fullmatch(r"[0-9]+", t) else None

    def _http_size(raw):
        """http_server.* size: decimal suffixes (4M = 4,000,000,
        official opentelemetry page); KiB/MiB read as binary."""
        if raw is None or _is_placeholder(raw):
            return None
        m = re.fullmatch(
            r"\s*([0-9]+(?:\.[0-9]+)?)\s*"
            r"(KiB|MiB|GiB|KB|MB|GB|K|M|G|bytes)?\s*",
            str(raw).strip().strip("\"'"), re.IGNORECASE)
        if not m:
            return None
        mult = {"kib": 1024, "mib": 1024**2, "gib": 1024**3,
                "kb": 1000, "mb": 1000**2, "gb": 1000**3,
                "k": 1000, "m": 1000**2, "g": 1000**3,
                "bytes": 1, None: 1}
        return int(float(m.group(1))
                   * mult[(m.group(2) or "").lower() or None])

    def _is_stream(c) -> bool:
        name = (c.get("name") or "").lower()
        if name in _stream_inputs:
            return True
        # syslog defaults to mode unix_udp: only tcp/unix_tcp
        # listeners are connection-capped (official syslog page).
        return name == "syslog" and (c.get("mode") or "").strip() \
            .lower() in ("tcp", "unix_tcp")

    # F034: limit keys written in SERVICE/service are ignored with
    # one warning line (measured 5.2.2, exit 0, classic and YAML).
    # The operator raised a cap that never applies, so the input
    # keeps the 64-connection default and closes new connections
    # without a server log.
    if service is not None:
        misplaced = [k for k in (
            "net.max_connections", "net.io_timeout",
            "http_server.max_connections",
            "http_server.max_decoded_body_size",
            "http_server.buffer_max_size",
            "http_server.idle_timeout",
            "parser.max_records", "parser.max_json_tokens",
            "parser.max_form_fields") if service.get(k) is not None]
        if misplaced:
            f.append(Finding(
                "F034", "medium",
                "接続・リクエスト上限キーが SERVICE に書かれて無視される",
                "SERVICE の " + "、".join(misplaced) + " は入力プラグイン"
                "側の設定で、SERVICE では unknown service property と"
                "警告1行だけ出て無視される（Fluent Bit 5.2.2 実測、"
                "終了コード0）。上げたつもりの上限は効かず、入力は"
                "既定（同時接続64等）のまま新規接続をサーバ側無ログで"
                "閉じうる。",
                "各入力（INPUT / pipeline.inputs）のセクションへ移す。",
                FLUENT_LIMITS_522 + "／" + OWN_MEASUREMENT_FB_LIMITS,
                "Fluent Bit 5.2.2（実測）", "SERVICE"))

    # F040/F041: unix_perm on syslog/forward unix sockets. Measured
    # 2026-12-23 on 5.2.2 (runtime, socket file stat): the value is
    # parsed as an octal prefix with no validation -- abc, 8, 09 and
    # rw-rw---- all become mode 0000 (nobody can write, senders get
    # EACCES, Fluent Bit itself logs nothing), -1 becomes 07777,
    # 0600x becomes 0600. Default (unset) is 0644. The 5.2 manual
    # documents the same octal-prefix parsing for unix_perm.
    for c in inputs:
        name = (c.get("name") or "").lower()
        if name not in ("syslog", "forward"):
            continue
        perm_raw = c.get("unix_perm")
        if perm_raw is None or _is_placeholder(perm_raw):
            continue
        t = str(perm_raw).strip().strip("\"'")
        m = re.match(r"([+-]?[0-7]+)", t)
        mode = int(m.group(1), 8) & 0o7777 if m else 0
        if mode & 0o222 == 0:
            f.append(Finding(
                "F040", "medium",
                "unix_perm の実効権限に書込ビットが無い"
                "（誰も送れない）",
                name + " 入力の unix_perm = " + t + " は8進数として"
                "読まれ、実効権限は " + format(mode, "04o") + " になる"
                "（Fluent Bit 5.2.2 実測: abc / 8 / 09 / rw-rw---- は"
                "いずれも 0000 で警告なしに起動）。書込ビットが無い"
                "ソケットには所有者含め誰も送れず、送信側だけが"
                "権限エラーになり、Fluent Bit 側には何も残らない。",
                "unix_perm を 8進表記で書き直す（例: 0660、"
                "送信側ユーザーと共有するなら 0666）。未設定時の"
                "既定は 0644。",
                FLUENT_LIMITS_522 + "／" + OWN_MEASUREMENT_FB_LIMITS,
                "Fluent Bit 5.2.2（実測）", c.label))
        elif mode & 0o002:
            f.append(Finding(
                "F041", "info",
                "unix_perm が全ローカルユーザー書込可",
                name + " 入力の unix_perm = " + t + " の実効権限は "
                + format(mode, "04o") + " で、ソケットに到達できる"
                "全ローカルユーザーが送信できる（-1 は 07777 になる"
                "ことを 5.2.2 で実測）。意図した共有でなければ、"
                "他ユーザーの偽装ログ混入経路になる。",
                "送信側を特定ユーザー／グループに絞れるなら "
                "0660 等に狭める。/dev/log 型の意図的な全員書込なら"
                "抑制設定で明示する。",
                FLUENT_LIMITS_522 + "／" + OWN_MEASUREMENT_FB_LIMITS,
                "Fluent Bit 5.2.2（実測）", c.label))

    for c in inputs:
        name = (c.get("name") or "").lower()
        net_raw = c.get("net.max_connections")
        net_val = _int_value(net_raw)
        # F038: net.max_connections on a non-network input aborts
        # the process (measured SIGABRT, --dry-run and runtime).
        # A defaults-anchor merge can carry the key onto tail.
        if net_raw is not None and name in _non_network_inputs:
            f.append(Finding(
                "F038", "medium",
                "ネットワーク入力でない入力への net.max_connections"
                "（異常終了）",
                name + " 入力に net.max_connections がある。Fluent "
                "Bit 5.2.2 実測では tail / dummy / cpu 入力でこの"
                "キーを付けると --dry-run でも実行時でもプロセスが"
                "異常終了（SIGABRT）した。未知キーとして弾かれる"
                "のではなく落ちるため、defaults アンカーのマージ等で"
                "混入すると全入力が止まる。",
                name + " 入力から net.max_connections を外す。"
                "接続上限は forward / tcp / mqtt / HTTP系など"
                "リスナー入力にだけ書く。",
                OWN_MEASUREMENT_FB_LIMITS,
                "Fluent Bit 5.2.2（実測）", c.label))
            continue
        if not _is_stream(c):
            continue
        # F039: a non-integer net.max_connections is accepted with
        # no warning (measured abc / -1 / 1.5); the effective cap
        # is then whatever the parser made of it, not the intent.
        if net_raw is not None and net_val is None \
                and not _is_placeholder(net_raw):
            f.append(Finding(
                "F039", "low",
                "net.max_connections の値が整数でない（無言で受理）",
                "net.max_connections = " + str(net_raw).strip()
                + " は整数ではない。Fluent Bit 5.2.2 実測では abc / "
                "-1 / 1.5 のいずれも警告なしで --dry-run を通過した。"
                "実効の接続上限が意図した値になっている保証はない"
                "（既定64のままか、無制限化しているかは設定からは"
                "分からない）。",
                "正の整数（0 は上限解除）で書き直す。",
                FLUENT_LIMITS_522 + "／" + OWN_MEASUREMENT_FB_LIMITS,
                "Fluent Bit 5.2.2（実測）", c.label))
        workers = _int_value(c.get("http_server.workers", "workers"))
        workers = workers if workers and workers > 0 else 1
        # F033: HTTP-layer cap above the effective net cap is
        # unreachable (official 5.2.2 warning; measured silent).
        if name in _http_inputs:
            http_cap = _int_value(c.get("http_server.max_connections",
                                        "max_connections"))
            if http_cap and net_val != 0:
                effective = (net_val if net_val is not None else 64) \
                    * workers
                if http_cap > effective:
                    f.append(Finding(
                        "F033", "medium",
                        "http_server.max_connections が下層の接続上限"
                        "を超えている（到達不能）",
                        f"http_server.max_connections = {http_cap} だが、"
                        f"実効の同時接続上限は net.max_connections"
                        f"（{'明示値' + str(net_val) if net_val is not None else '既定64'}"
                        f" × ワーカー{workers} = {effective}）で頭打ちに"
                        "なる。http_server 側は別レイヤーの上限で、"
                        "net 側を引き上げない（公式 5.2.2 注意喚起、"
                        "--dry-run は無言で通過することを実測）。上限"
                        "到達時は新規接続を受け付けて即閉じ、サーバ側"
                        "にはログが残らない。",
                        f"net.max_connections を {http_cap} 以上"
                        "（ワーカー数を考慮）に上げるか、"
                        "http_server.max_connections を実効上限以下に"
                        "合わせる。想定接続数の2倍以上が公式の目安"
                        "（半分超でアイドル間引きが始まるため）。",
                        FLUENT_LIMITS_522 + "／"
                        + OWN_MEASUREMENT_FB_LIMITS,
                        "Fluent Bit 5.2.2（公式＋実測）", c.label))
            # F035: parser.max_json_tokens above the 16Mi effective
            # cap does nothing (official); 2147483647 additionally
            # turns over-cap requests into 400 instead of 413.
            if name in ("http", "elasticsearch", "splunk"):
                tok_raw = c.get("parser.max_json_tokens")
                tok = _parse_size_value(
                    str(tok_raw).strip().strip("\"'")
                    if tok_raw is not None else None)
                if tok is not None and tok > 16 * 1024**2 \
                        and not _is_placeholder(tok_raw):
                    special = ("ちょうど 2147483647 の場合は上限超"
                               "リクエストが 413 でなく 400 になる"
                               "（公式）。" if tok == 2147483647 else "")
                    f.append(Finding(
                        "F035", "info",
                        "parser.max_json_tokens が実効上限 16Mi を"
                        "超えている（効かない）",
                        f"parser.max_json_tokens = {tok_raw} だが実効"
                        "上限は 16Mi（16,777,216 トークン）で、それ"
                        "より大きく設定しても効かない（公式）。"
                        + special
                        + "上限超のリクエストは全体が 413 で破棄"
                        "され、http / elasticsearch 入力ではサーバ側"
                        "無ログになる。",
                        "16Mi 以下に合わせるか、クライアント側で"
                        "リクエストを分割する前提を明示する。",
                        FLUENT_LIMITS_522,
                        "Fluent Bit 5.2.2（公式）", c.label))
            # F036: decoded-body cap vs wire buffer contradiction.
            decoded_raw = c.get("http_server.max_decoded_body_size")
            decoded = _http_size(decoded_raw)
            buffer_raw = c.get("http_server.buffer_max_size",
                               "buffer_max_size")
            buffer = _http_size(buffer_raw)
            if decoded:
                if name == "opentelemetry":
                    eff_buffer = buffer if buffer is not None \
                        else 64 * 1024**2
                    if decoded > eff_buffer:
                        f.append(Finding(
                            "F036", "info",
                            "opentelemetry の解凍後上限が buffer 上限を"
                            "超えている（到達不能）",
                            f"http_server.max_decoded_body_size = "
                            f"{decoded_raw} だが、opentelemetry 入力は"
                            "解凍後も buffer_max_size"
                            f"（{buffer_raw if buffer is not None else '既定64MiB'}）"
                            "との照合で弾かれるため、超えた分は効か"
                            "ない（公式）。大きい OTLP リクエストは"
                            "解凍後上限だけ上げても通らない。",
                            "buffer_max_size も併せて上げる。",
                            FLUENT_LIMITS_522,
                            "Fluent Bit 5.2.2（公式）", c.label))
                elif buffer is not None and decoded <= buffer:
                    f.append(Finding(
                        "F036", "info",
                        "解凍後上限がワイヤ上限以下（圧縮リクエストは"
                        "解凍後上限が先に効く）",
                        f"http_server.max_decoded_body_size = "
                        f"{decoded_raw} が buffer_max_size = "
                        f"{buffer_raw} 以下である。圧縮リクエストは"
                        "展開後に大きくなるため、実効の受付上限は"
                        "解凍後上限側で決まり、バッファを上げた分は"
                        "圧縮経路では効かない（超過は 413 で全体破棄、"
                        "http / elasticsearch は無ログ）。意図的な"
                        "厳格化なら問題ないため info とした。",
                        "意図的でなければ解凍後上限を buffer の"
                        "数倍（既定は4倍）に合わせる。",
                        FLUENT_LIMITS_522,
                        "Fluent Bit 5.2.2（公式）", c.label))
        # F037: idle timeout disabled under a finite connection
        # cap lets idle connections hold every slot (official
        # warning). HTTP inputs: idle_timeout 0 with no positive
        # net.io_timeout override. Other stream inputs:
        # net.io_timeout explicitly 0 (default is now 600s).
        io_timeout = _parse_duration_secs(c.get("net.io_timeout"))
        idle_disabled = False
        if name in _http_inputs:
            idle_raw = c.get("http_server.idle_timeout")
            idle_val = _parse_duration_secs(idle_raw)
            idle_disabled = idle_val == 0 and not (
                io_timeout and io_timeout > 0)
        elif c.get("net.io_timeout") is not None:
            idle_disabled = io_timeout == 0
        if idle_disabled and net_val != 0:
            f.append(Finding(
                "F037", "low",
                "アイドルタイムアウト無効＋有限の接続上限"
                "（アイドル接続が全スロットを占有しうる）",
                "アイドルタイムアウトが無効化されている一方、同時"
                "接続上限は有限"
                f"（{'明示値' + str(net_val) if net_val is not None else '既定64'}"
                "／ワーカー）である。公式は、アイドル接続が全"
                "スロットを占有して新規クライアントを締め出し"
                "うると警告している。上限到達時の切断はサーバ側"
                "無ログのため、締め出しに気づきにくい。",
                "アイドルタイムアウトを有効に戻すか、接続上限を"
                "想定同時接続数に対して十分大きくする。",
                FLUENT_LIMITS_522,
                "Fluent Bit 5.2.2（公式）", c.label))

    f.extend(_audit_fluent_routing(comps))
    return f


def audit_fluent_bit(text: str) -> list[Finding]:
    comps = _parse_fluent(text)
    if any(c.kind in ("input", "output", "parser",
                      "multiline_parser") for c in comps):
        findings = _audit_fluent_components(comps)
    else:
        findings = _audit_fluent_whole(text)
    refs = _fluent_include_refs(text)
    if refs:
        # Text-only API has no base directory, so includes cannot be
        # followed here. Say so instead of letting the result look
        # complete; audit_files() / the CLI follow them.
        findings.append(_g002(
            "include 先を追っていない（テキスト監査）",
            "@INCLUDE / includes: が " + str(len(refs)) + " 件あるが、"
            "テキスト単体の監査では include 先を読めない。指摘はこの"
            "ファイル分だけであり、全体が安全とは言えない。",
            "CLI で設定ファイルのパスを渡す（include 先まで再帰的に監査する）。"))
    return findings


def _audit_fluent_whole(text: str) -> list[Finding]:
    """Fallback for fragments with no INPUT/OUTPUT structure."""
    f: list[Finding] = []
    filesystem = _has(text, r"storage\.type\s+filesystem|storage\.type\s*[:=]\s*\"?filesystem")
    memrb = _has(text, r"storage\.type\s+memrb|storage\.type\s*[:=]\s*\"?memrb")
    unlimited_retry = _has(text, r"Retry_Limit\s*[:=\s]\s*\"?(False|no_limits)\"?\b")
    rl = _num(text, "Retry_Limit")
    if not unlimited_retry and (rl is None or rl <= 1):
        f.append(Finding("F001", "high", "Retry_Limit が小さい",
                         "Retry_Limit既定は1で、未設定でも1回再試行して破棄される。送信先の短い障害でも失われる。",
                         "Retry_Limit を十分大きく（または False / no_limits = 無制限＋バッファ設計）する。",
                         FLUENT_MANUAL + "（Scheduling and retries）", FLUENT_APPLIES))
    if (not _has(text, r"mem_buf_limit") and not filesystem
            and not memrb):
        f.append(Finding("F002", "medium", "Mem_Buf_Limit 未設定",
                         "Mem_Buf_Limit は既定で無効。入力側の上限がないとメモリ膨張し、上限を設定した場合は到達時に入力が一時停止して、ローテーションで未読分が消えうる。",
                         "Mem_Buf_Limit を明示し、入力停止（paused ログ）を監視する。filesystem バッファ時は Mem_Buf_Limit は効かない点に注意。",
                         FLUENT_MANUAL + "（Backpressure）", FLUENT_APPLIES))
    if memrb:
        f.append(Finding("F006", "high", "storage.type = memrb（最古チャンク破棄）",
                         "memrb は固定サイズのメモリリングバッファで、満杯になると最古のチャンクを捨てて読み続ける。入力停止ではなく無言の破棄になる。",
                         "損失を許容する設計か確認。許容しないなら storage.type filesystem ＋ storage.path にする。",
                         FLUENT_MANUAL + "（Buffering and storage）", FLUENT_APPLIES))
    elif not filesystem:
        f.append(Finding("F003", "high", "storage.type = memory",
                         "storage.type既定はmemoryで、未設定でもメモリ保持になる。SIGKILL/再起動で滞留分が消える。",
                         "storage.type filesystem ＋ storage.path を設定する。",
                         FLUENT_MANUAL + "（Buffering and storage）", FLUENT_APPLIES))
    if filesystem and not _has(text, r"storage\.path"):
        f.append(Finding("F007", "high", "filesystem バッファに storage.path がない",
                         "storage.type filesystem には SERVICE 側の storage.path が必須。無いとディスクにバッファできず、永続化したつもりでメモリ保持になる。",
                         "[SERVICE]（service）に storage.path を設定し、再起動後も残るボリュームに置く。",
                         FLUENT_MANUAL + "（Buffering and storage）", FLUENT_APPLIES))
    if filesystem and unlimited_retry and not _has(text, r"storage\.total_limit_size"):
        f.append(Finding("F008", "medium", "無制限リトライ＋filesystem で総量上限がない",
                         "Retry_Limit 無制限では送信先障害中チャンクが溜まり続ける。storage.total_limit_size が無いとディスクを食い潰し、設定した場合は上限超過で最古チャンクが破棄される。",
                         "storage.total_limit_size をディスク容量から逆算して明示し、破棄とディスク残量を監視する。",
                         FLUENT_MANUAL + "（Buffering and storage）", FLUENT_APPLIES))
    if _has(text, r"\[INPUT\]|name\s+tail|name\s*[:=]\s*\"?tail") and not _has(text, r"\bDB\b|db\s*[:=]"):
        if _has(text, r"read_from_head\s*[:=\s]\s*\"?([Oo]n|true|yes)"):
            f.append(Finding(
                "F004", "medium",
                "tail 入力に DB がなく Read_From_Head 有効（再起動で重複）",
                "DB が無いためオフセットが永続化されず、Read_From_Head "
                "有効では再起動のたびに各ファイルを先頭から読み直す"
                "（5.2.2 実測）。停止中の行は拾えるが重複する。",
                "DB ファイルを指定してオフセットを永続化する。",
                FLUENT_MANUAL + "（Tail input: DB / Read_From_Head）／"
                + OWN_MEASUREMENT_TAIL_DB, FLUENT_APPLIES))
        else:
            f.append(Finding(
                "F004", "high",
                "tail 入力に DB がない（停止中の行が消える）",
                "DB が無いとオフセットが永続化されず、Read_From_Head "
                "既定（無効）では再起動時にファイル末尾から再開する"
                "ため、停止中に追記された行はスキップされる"
                "（5.2.2 実測）。",
                "DB ファイルを指定してオフセットを永続化する（置き場所は"
                "再起動後も残るボリューム）。",
                FLUENT_MANUAL + "（Tail input: DB / Read_From_Head）／"
                + OWN_MEASUREMENT_TAIL_DB, FLUENT_APPLIES))
    if _has(text, r"Skip_Long_Lines\s*[:=\s]\s*\"?(On|true)\"?\b"):
        f.append(Finding("F009", "low", "Skip_Long_Lines が有効",
                         "Buffer_Chunk_Size を超える行は読み飛ばされて破棄される。長いスタックトレースや1行JSONが無言で消える。",
                         "意図した破棄か確認。必要なら Buffer_Chunk_Size / Buffer_Max_Size を上げる。",
                         FLUENT_MANUAL + "（Tail input）", FLUENT_APPLIES))
    if _has(text, r"Name\s+(http|opentelemetry|es|elasticsearch|opensearch)\b"
            r"|name\s*[:=]\s*\"?(http|opentelemetry|es|elasticsearch|opensearch)\b"):
        f.append(_f005_finding(_has(text, r"(?im)^\s*throttle\s*[:=\s]\s*\"?(On|true|yes)\"?\s*$")))
    return f


def tolerance(text: str, bytes_per_minute: float,
              kind: str | None = None) -> tuple[str, list[dict]]:
    """How long each buffer absorbs inflow while the destination is down.

    Capacity is the configured ceiling, not a promise: Vector disk buffers
    lose ~128MiB to the next-segment reservation (own measurement), memory
    buffers hold ~500 events by default (documented), and a Fluent Bit
    filesystem buffer without storage.total_limit_size is bounded only by
    the disk, which this tool cannot see.
    """
    if bytes_per_minute <= 0:
        raise ValueError("bytes_per_minute must be positive")
    kind = kind or detect_kind(text)
    if kind == "vector":
        parsed = _parse_vector(text)
        return kind, _tolerance_rows(kind, parsed[0] if parsed else [],
                                     bytes_per_minute)
    if kind == "fluent-bit":
        return kind, _tolerance_rows(kind, _parse_fluent(text),
                                     bytes_per_minute)
    return kind, []


def _tolerance_rows(kind, comps, bytes_per_minute):
    rows: list[dict] = []

    def row(component, buffer, capacity_bytes, note):
        minutes = (capacity_bytes / bytes_per_minute
                   if capacity_bytes is not None else None)
        rows.append({"component": component, "buffer": buffer,
                     "capacity_bytes": capacity_bytes,
                     "minutes": minutes, "note": note})

    if kind == "vector":
        if comps:
            for c in comps:
                if c.kind != "sink":
                    continue
                if (c.get("type") or "").lower() == "blackhole":
                    row(c.label, "blackhole", 0,
                        "意図的破棄 sink。耐える時間は0分（V012）")
                    continue
                stages = _vector_buffer_stages(c)
                if not stages:
                    row(c.label, "empty", None,
                        "buffer: [] で段がなく容量を計算できない（V023）")
                    continue
                reachable, still = [], True
                for stage in stages:
                    reachable.append(still)
                    if (stage.get("when_full") or "block").lower() != "overflow":
                        still = False
                disk_caps = []
                memory_events = 0
                unknown_disk = False
                for stage, ok in zip(stages, reachable):
                    if not ok:
                        continue
                    stype = (stage.get("type") or "memory").lower()
                    if stype == "disk":
                        max_size = _parse_size_value(stage.get("max_size"))
                        if max_size is None:
                            unknown_disk = True
                        else:
                            disk_caps.append(max(
                                max_size - VECTOR_SEGMENT_RESERVATION, 0))
                    elif stype == "memory":
                        max_events = _to_float(stage.get("max_events"))
                        memory_events += int(max_events) if max_events else 500
                if disk_caps and not unknown_disk:
                    note = ("到達可能な disk 段の実効容量合計"
                            "（各段 max_size - 128MiB、自社実測）")
                    if memory_events:
                        note += (f"。ほかにメモリ段約{memory_events}"
                                 "イベント分（揮発）")
                    if not all(reachable):
                        note += "。到達不能段は容量に含めていない（V023）"
                    row(c.label, "disk" if len(stages) == 1 else "topology",
                        sum(disk_caps), note)
                elif unknown_disk:
                    row(c.label, "disk", None,
                        "max_size が無く容量を計算できない（V010）")
                else:
                    events = memory_events or 500
                    note = (f"メモリバッファは約{events}イベント分。流量ではなく"
                            "イベント数で決まるため、平均イベントサイズから"
                            "換算すること")
                    if not all(reachable):
                        note += "。到達不能な後段は容量に含めていない（V023）"
                    row(c.label, "memory", None, note)
    elif kind == "fluent-bit":
        for c in comps:
            if c.kind != "output":
                continue
            if (c.get("name") or "").lower() == "null":
                row(c.label, "null", 0, "意図的破棄 output。耐える時間は0分（F010）")
                continue
            limit = _parse_size_value(c.get("storage.total_limit_size"))
            if limit is None:
                row(c.label, "filesystem?", None,
                    "storage.total_limit_size が無く、ディスク容量次第（F008 参照）")
            else:
                row(c.label, "filesystem", limit,
                    "storage.total_limit_size が上限。超過分は最古チャンクから破棄")
    return rows


_FLUENT_OPERATOR_CRD = re.compile(
    r"fluentbit\.fluent\.io|kind:\s*(Cluster)?(Input|Output|Filter|"
    r"Parser|FluentBit|Collector)\b")


def _unknown_kind_finding(text: str) -> Finding:
    # A Fluent Operator CRD is a recognized Fluent Bit configuration
    # shape that logpipe-audit does not parse yet. Reporting it as a mere
    # info G001 would let CI pass on a completely unaudited config --
    # the false-assurance failure G002 exists to prevent.
    if _FLUENT_OPERATOR_CRD.search(text):
        return Finding(
            "G002", "high", "Fluent Operator CRD は未対応（監査できていない）",
            "Fluent Operator の CRD（ClusterInput / ClusterOutput 等）は"
            "現時点で解析対象外で、この設定への指摘は一切出ていない。"
            "監査済みとして CI を通してはいけない。",
            "Operator が生成する Fluent Bit 設定（ConfigMap 等）を"
            "レンダリングしてそちらを監査する。",
            "logpipe-audit 本体の対応範囲（Fluent Operator CRD 未対応）", "—")
    return Finding("G001", "info", "設定種別を判定できない",
                   "Vector / Fluent Bit の特徴が見つからなかった。",
                   "--kind vector|fluent-bit で明示する。",
                   "logpipe-audit 本体の判定ロジック", "—")


def audit(text: str, kind: str | None = None) -> tuple[str, list[Finding]]:
    kind = kind or detect_kind(text)
    if kind == "vector":
        return kind, audit_vector(text)
    if kind == "fluent-bit":
        return kind, audit_fluent_bit(text)
    return kind, [_unknown_kind_finding(text)]


# --------------------------------------------------------------------------
# Multi-file configs: Fluent Bit includes, Vector merged files
# --------------------------------------------------------------------------
# Fluent Bit classic @INCLUDE (official manual, "Config include file",
# checked 2026-12-22): line-start only, wildcard supported, a relative
# path is tried as given first and then relative to the base config
# file's directory. YAML `includes:` (official manual, "Includes"
# section): relative paths are relative to the referencing file.
# Vector (official configuration docs, "Multiple files", checked
# 2026-12-22): several --config files (wildcards allowed) are merged
# into one topology; --config-dir groups components by type directory
# with the file name as the component id.

CONFIG_EXTENSIONS = (".conf", ".yaml", ".yml", ".toml", ".json")
_MAX_INCLUDE_FILES = 100
_MAX_FILE_BYTES = 2 * 1024**2


def _g002(title: str, detail: str, fix: str, component: str = "") -> Finding:
    return Finding("G002", "high", title, detail, fix,
                   FLUENT_MANUAL + "（Config include file / Includes）／"
                   "https://vector.dev/docs/reference/configuration/"
                   "（Multiple files）",
                   "Fluent Bit <=5.2 / Vector <=0.64"
                   "（2026-12-22 公式ドキュメント確認）", component)


def _fluent_include_refs(text: str) -> list[tuple[str, str]]:
    """[(ref, "classic"|"yaml"|"parsers"|"streams")] in file order.
    "parsers" is a SERVICE parsers_file reference: parser
    definitions live there, so not following it hid every
    [MULTILINE_PARSER] Flush_Timeout (F086) in the standard
    layout. Measured 5.2.2: relative parsers_file resolves
    against the config file's directory, a missing file aborts
    startup, repeated Parsers_File lines each load, and the
    YAML list form is a load error."""
    refs = []
    in_includes = False
    for raw in text.splitlines():
        line = raw.rstrip()
        stripped = line.strip()
        m = re.match(r"@INCLUDE\s+(\S+)", line)  # line-start only
        if m:
            refs.append((_strip_quotes(m.group(1)), "classic"))
            continue
        if stripped.startswith("#"):
            continue
        m = re.match(r"parsers_file\s*:\s*(\S+)", stripped,
                     re.IGNORECASE) or \
            re.match(r"parsers_file\s+(\S+)", stripped,
                     re.IGNORECASE)
        if m:
            refs.append((_strip_quotes(
                _strip_yaml_comment(m.group(1))), "parsers"))
            continue
        # streams_file: stream tasks live there, so not following
        # it made F011 flag stream-consumed Tags as deleted and
        # hid the emitted-tag routing (F257). Measured 5.2.2: a
        # relative streams_file resolves against the config
        # file's directory, and a missing file only logs errors
        # while the process keeps running without the stream.
        m = re.match(r"streams_file\s*:\s*(\S+)", stripped,
                     re.IGNORECASE) or \
            re.match(r"streams_file\s+(\S+)", stripped,
                     re.IGNORECASE)
        if m:
            refs.append((_strip_quotes(
                _strip_yaml_comment(m.group(1))), "streams"))
            continue
        if not line[:1].isspace():
            m = re.match(r"includes\s*:\s*(.*)$", stripped)
            in_includes = bool(m)
            if m and m.group(1).startswith("["):
                for item in m.group(1).strip("[]").split(","):
                    if item.strip():
                        refs.append((_strip_quotes(item.strip()), "yaml"))
                in_includes = False
            continue
        if in_includes and stripped.startswith("- "):
            refs.append((_strip_quotes(stripped[2:].strip()), "yaml"))
    return refs


def _resolve_include(ref: str, base_dir: Path, style: str):
    """-> (paths, problem or None). Mirrors the documented lookup."""
    if _is_placeholder(ref) or "${" in ref or "{{" in ref:
        return [], ("include 先がプレースホルダで実効パス不明: " + ref)
    candidates = []
    if os.path.isabs(ref):
        candidates = [Path(ref)]
    elif style == "classic":
        candidates = [Path(ref), base_dir / ref]
    elif style in ("parsers", "streams"):
        candidates = [base_dir / ref, Path(ref)]
    else:
        candidates = [base_dir / ref]
    if any(ch in ref for ch in "*?["):
        found = []
        for cand in candidates:
            found = sorted(Path(x) for x in _glob.glob(str(cand))
                           if Path(x).is_file())
            if found:
                break
        if not found:
            return [], ("include のワイルドカードに一致するファイルがない: "
                        + ref)
        return found, None
    for cand in candidates:
        if cand.is_file():
            return [cand], None
    return [], ("include 先ファイルが見つからない: " + ref
                + "（基準ディレクトリ: " + str(base_dir) + "）")


def _collect_fluent_files(roots):
    """Follow @INCLUDE / includes: recursively.
    Returns ([(path, text, via)], [problem strings]) where via is
    the reference style that reached the file ("root" for inputs).
    Cycle-safe; a file included twice through different branches
    is read twice, as Fluent Bit itself would load it twice."""
    collected, problems = [], []

    def visit(path: Path, stack: tuple, via: str = "root"):
        real = path.resolve()
        if real in stack:
            problems.append("include が循環している: " + str(path))
            return
        if len(collected) >= _MAX_INCLUDE_FILES:
            problems.append("include 先が多すぎる（上限 "
                            + str(_MAX_INCLUDE_FILES) + " ファイル）")
            return
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                problems.append("include 先が大きすぎて読まない: "
                                + str(path))
                return
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            problems.append("include 先を読めない: " + str(path)
                            + " (" + str(e) + ")")
            return
        collected.append((path, text, via))
        for ref, style in _fluent_include_refs(text):
            paths, problem = _resolve_include(ref, path.parent, style)
            if problem:
                problems.append(problem + "（" + path.name + " から）")
            for inc in paths:
                visit(inc, stack + (real,), style)

    for root in roots:
        visit(Path(root), ())
    return collected, problems


def _merge_fluent_components(collected):
    multi = len(collected) > 1
    comps, service_props = [], {}
    for path, text, via in collected:
        if via == "streams":
            service_props["_streams_followed"] = "1"
        for c in _parse_fluent(text):
            if c.kind == "service":
                service_props.update(c.props)
                continue
            if via == "streams":
                c.props["_from_streams_file"] = "1"
            if multi:
                c.label = path.name + ": " + c.label
            comps.append(c)
    if service_props:
        comps.insert(0, Component("service", "SERVICE", service_props))
    return comps


def _vector_globals(text: str):
    """(global_ack, global_ack_bool) from a globals-only fragment."""
    ack = bool(
        _has(text, r"acknowledgements[^\n]*\n(?:[^\n]*\n){0,3}?\s*enabled\s*[:=]\s*true")
        or _has(text, r"acknowledgements\s*[:=]\s*\{[^}]*enabled\s*[:=]\s*true")
        or _has(text, r"acknowledgements\.enabled\s*[:=]\s*true"))
    ack_bool = _has(text, r"(?m)^\s*acknowledgements\s*[:=]\s*(?:true|false)\s*$")
    ack = ack or _has(text, r"(?m)^\s*acknowledgements\s*[:=]\s*true\s*$")
    return ack, ack_bool


def _parse_vector_file(path: Path, text: str):
    """Parse one Vector file, including --config-dir namespaced files
    (sinks/<id>.yaml whose body is the component itself)."""
    parsed = _parse_vector(text)
    if parsed:
        return parsed
    section = path.parent.name
    if section not in ("sources", "transforms", "sinks"):
        return None
    name = re.sub(r"[^\w-]", "_", path.stem)
    suffix = path.suffix.lower()
    if suffix == ".toml":
        return _parse_vector(f"[{section}.{name}]\n" + text)
    if suffix == ".json":
        try:
            body = json.loads(text)
        except ValueError:
            return None
        return _vector_components_from_mapping({section: {name: body}})
    indented = "\n".join("    " + ln if ln.strip() else ln
                           for ln in text.splitlines())
    return _parse_vector(f"{section}:\n  {name}:\n" + indented)


def expand_config_paths(paths):
    """Directories expand to their config files (recursive, sorted),
    mirroring --config-dir / wildcard --config. Returns (files,
    problems). Duplicate files are kept once."""
    files, problems, seen = [], [], set()
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            # Skip hidden entries below the given directory (e.g.
            # .github/, .logpipe-audit.yaml), but not because an ancestor
            # is hidden or the path is relative: auditing
            # ~/.config/vector or ../configs must find its files.
            found = []
            for p in sorted(path.rglob("*")):
                if not p.is_file() \
                        or p.suffix.lower() not in CONFIG_EXTENSIONS:
                    continue
                try:
                    rel_parts = p.relative_to(path).parts
                except ValueError:
                    rel_parts = p.parts
                if any(part.startswith(".") and part not in (".", "..")
                       for part in rel_parts):
                    continue
                found.append(p)
            if not found:
                problems.append("ディレクトリに設定ファイルがない: "
                                + str(path))
            candidates = found
        elif path.is_file():
            candidates = [path]
        else:
            problems.append("設定ファイルが見つからない: " + str(path))
            candidates = []
        for cand in candidates:
            real = cand.resolve()
            if real not in seen:
                seen.add(real)
                files.append(cand)
    return files, problems


def _detect_kind_files(files, texts) -> str:
    for text in texts:
        kind = detect_kind(text)
        if kind != "unknown":
            return kind
    if any(_fluent_include_refs(t) for t in texts):
        return "fluent-bit"
    for path in files:
        if path.parent.name in ("sources", "transforms", "sinks") \
                or path.stem.lower().startswith("vector"):
            return "vector"
        if path.stem.lower().startswith(("fluent-bit", "fluentbit")):
            return "fluent-bit"
    if any(path.suffix.lower() == ".conf" for path in files):
        return "fluent-bit"
    return "unknown"


def _classify_files(files, texts):
    """Per-file kind for mixed inputs. Returns (groups, unknown_paths)
    where groups maps kind -> [paths]. A file with no strong markers
    falls back to filename/include hints; still-unknown files are
    returned separately so the caller can report them instead of
    silently dropping them (the pre-2026-12-23 behaviour audited only
    the first detected kind and skipped the rest without a word)."""
    groups, unknown = {}, []
    for path, text in zip(files, texts):
        kind = detect_kind(text)
        if kind == "unknown":
            kind = _detect_kind_files([path], [text])
        if kind == "unknown":
            unknown.append(path)
        else:
            groups.setdefault(kind, []).append(path)
    return groups, unknown


def audit_files(paths, kind: str | None = None) -> tuple[str, list[Finding]]:
    """Audit one or more config files (or directories) as one merged
    configuration, following Fluent Bit includes. Unresolved includes
    and unreadable inputs are G002 high findings, never a clean pass."""
    files, problems = expand_config_paths(paths)
    findings = [_g002("監査対象を読み切れていない", prob,
                      "パスを確認し、監査対象に含める。")
                for prob in problems]
    if not files:
        return kind or "unknown", findings

    texts = []
    for path in files:
        try:
            texts.append(path.read_text(encoding="utf-8",
                                        errors="replace"))
        except OSError as e:
            findings.append(_g002("設定ファイルを読めない",
                                  str(path) + " (" + str(e) + ")",
                                  "読み取り権限を確認する。"))
            texts.append("")
    if kind is None and len(files) > 1:
        groups, unknown = _classify_files(files, texts)
        if len(groups) > 1:
            # Mixed Vector + Fluent Bit inputs (e.g. a repo scan or a
            # MegaLinter-style file list): audit each kind as its own
            # merged configuration. Unknown files cannot be assigned
            # to either topology, so they are G002, never dropped.
            for group_kind in sorted(groups):
                _, group_findings = audit_files(
                    [str(p) for p in groups[group_kind]], group_kind)
                findings += group_findings
            for path in unknown:
                findings.append(_g002(
                    "異種混在入力で種別不明のファイルを監査できていない",
                    str(path) + " は Vector / Fluent Bit の特徴がなく、"
                    "どちらの設定として監査すべきか決められない。"
                    "このファイルへの指摘は出ていない。",
                    "ファイル単体で --kind を明示して監査するか、"
                    "監査対象から外す。", path.name))
            return "mixed", findings
    if kind is None:
        kind = _detect_kind_files(files, texts)

    if kind == "fluent-bit":
        collected, inc_problems = _collect_fluent_files(files)
        findings += [_g002("include 先を監査できていない", prob,
                           "include 先を監査対象に含めるか、パスを直す。"
                           "読めていない部分の指摘は出ていない。")
                     for prob in inc_problems]
        comps = _merge_fluent_components(collected)
        if any(c.kind in ("input", "output", "parser",
                          "multiline_parser") for c in comps):
            findings += _audit_fluent_components(comps)
        else:
            findings += _audit_fluent_whole(
                "\n".join(t for _, t, _via in collected))
        return kind, findings

    if kind == "vector":
        multi = len(files) > 1
        comps, global_ack, global_ack_bool = [], False, False
        for path, text in zip(files, texts):
            parsed = _parse_vector_file(path, text)
            if parsed:
                file_comps, ack, ack_bool = parsed
                global_ack = global_ack or ack
                global_ack_bool = global_ack_bool or ack_bool
                for c in file_comps:
                    if multi:
                        c.label = path.name + ": " + c.label
                    comps.append(c)
                continue
            ack, ack_bool = _vector_globals(text)
            global_ack = global_ack or ack
            global_ack_bool = global_ack_bool or ack_bool
            if _has(text, r"sinks|transforms"):
                # Looks like components but did not parse: whole-scan
                # it rather than silently skipping the file.
                for f in _audit_vector_whole(text):
                    f.component = path.name
                    findings.append(f)
        if comps:
            findings += _audit_vector_components(
                comps, global_ack, global_ack_bool,
                wildcard_relaxed=any(
                    _wildcard_relaxed(t) for t in texts))
        elif not findings:
            findings += _audit_vector_whole("\n".join(texts))
        return kind, findings

    findings.append(_unknown_kind_finding("\n".join(texts)))
    return kind, findings


def tolerance_files(paths, bytes_per_minute: float,
                    kind: str | None = None) -> tuple[str, list[dict]]:
    """tolerance() over merged multi-file configs / includes.

    Missing or unreadable inputs raise OSError instead of returning
    an empty estimate: a capacity number computed from part of the
    configuration is false assurance, the failure this tool exists
    to prevent."""
    if bytes_per_minute <= 0:
        raise ValueError("bytes_per_minute must be positive")
    files, problems = expand_config_paths(paths)
    if problems:
        raise FileNotFoundError("; ".join(problems))
    if not files:
        return kind or "unknown", []
    texts = [p.read_text(encoding="utf-8", errors="replace")
             for p in files]
    if kind is None and len(files) > 1:
        groups, _unknown = _classify_files(files, texts)
        if len(groups) > 1:
            rows = []
            for group_kind in sorted(groups):
                _, group_rows = tolerance_files(
                    [str(p) for p in groups[group_kind]],
                    bytes_per_minute, group_kind)
                rows += group_rows
            return "mixed", rows
    if kind is None:
        kind = _detect_kind_files(files, texts)
    if kind == "fluent-bit":
        collected, _ = _collect_fluent_files(files)
        comps = _merge_fluent_components(collected)
        return kind, _tolerance_rows(kind, comps, bytes_per_minute)
    if kind == "vector":
        comps = []
        for path, text in zip(files, texts):
            parsed = _parse_vector_file(path, text)
            if parsed:
                comps.extend(parsed[0])
        return kind, _tolerance_rows(kind, comps, bytes_per_minute)
    return kind, []

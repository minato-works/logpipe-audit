import tempfile
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from logpipe_audit.audit import audit, audit_files, tolerance, tolerance_files  # noqa: E402

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class TestAudit(unittest.TestCase):
    def test_vector_risky(self):
        kind, findings = audit((EXAMPLES / "vector-risky.toml").read_text())
        self.assertEqual(kind, "vector")
        rules = {f.rule for f in findings}
        self.assertTrue({"V001", "V002", "V003", "V005", "V006"} <= rules)

    def test_fluent_bit_risky(self):
        kind, findings = audit((EXAMPLES / "fluent-bit-risky.conf").read_text())
        self.assertEqual(kind, "fluent-bit")
        rules = {f.rule for f in findings}
        self.assertTrue({"F001", "F002", "F003", "F004"} <= rules)

    def test_vector_safer(self):
        text = """
[sources.in]
type = "http_server"
[sinks.out]
type = "http"
inputs = ["in"]
acknowledgements.enabled = true
[sinks.out.buffer]
type = "disk"
max_size = 2147483648
when_full = "block"
"""
        kind, findings = audit(text)
        self.assertEqual(kind, "vector")
        self.assertFalse([f for f in findings if f.severity == "high"])


    def test_defaults_are_flagged(self):
        # 設定がほぼ空でも既定値の罠を拾う
        _, vf = audit('[sinks.out]\ntype = "http"\ninputs = ["in"]\n')
        self.assertTrue({"V001", "V002"} <= {f.rule for f in vf})
        _, ff = audit("[OUTPUT]\n    Name http\n    Match *\n")
        self.assertTrue({"F001", "F003"} <= {f.rule for f in ff})


class TestSafeExamples(unittest.TestCase):
    """False-positive guard: safe configs must not raise high/medium."""

    def test_vector_safe_example(self):
        kind, findings = audit((EXAMPLES / "vector-safe.toml").read_text())
        self.assertEqual(kind, "vector")
        self.assertFalse([f for f in findings if f.severity in ("high", "medium")],
                         [f.rule for f in findings])

    def test_fluent_bit_safe_example(self):
        kind, findings = audit((EXAMPLES / "fluent-bit-safe.conf").read_text())
        self.assertEqual(kind, "fluent-bit")
        self.assertFalse([f for f in findings if f.severity in ("high", "medium")],
                         [f.rule for f in findings])
        # Pin the exact remaining set so the example header comment
        # (F009 low, F005/F016 info) cannot drift from reality.
        self.assertEqual({f.rule for f in findings}, {"F005", "F009", "F016"})


class TestRegressions(unittest.TestCase):
    def test_unlimited_retry_is_not_flagged(self):
        # Retry_Limit False / no_limits used to be read as "unset" -> F001.
        for value in ("False", "no_limits"):
            _, findings = audit(f"[OUTPUT]\n    Name http\n    Retry_Limit {value}\n")
            self.assertNotIn("F001", {f.rule for f in findings}, value)

    def test_filesystem_without_storage_path(self):
        text = "[INPUT]\n    Name tail\n    DB /tmp/x.db\n    storage.type filesystem\n"
        _, findings = audit(text)
        self.assertIn("F007", {f.rule for f in findings})

    def test_memrb_flagged_as_discard(self):
        text = "[INPUT]\n    Name tail\n    DB /tmp/x.db\n    storage.type memrb\n"
        _, findings = audit(text)
        rules = {f.rule for f in findings}
        self.assertIn("F006", rules)
        self.assertNotIn("F003", rules)

    def test_disk_buffer_below_official_minimum(self):
        text = ('[sinks.out]\ntype = "http"\ninputs = ["in"]\n'
                'acknowledgements.enabled = true\n'
                '[sinks.out.buffer]\ntype = "disk"\nmax_size = 134217728\n')
        _, findings = audit(text)
        v004 = [f for f in findings if f.rule == "V004"]
        self.assertTrue(v004 and v004[0].severity == "high")

    def test_every_finding_has_source_and_applies_to(self):
        texts = [(EXAMPLES / n).read_text() for n in
                 ("vector-risky.toml", "fluent-bit-risky.conf",
                  "vector-safe.toml", "fluent-bit-safe.conf")]
        texts += ["[OUTPUT]\n    Name http\n", "nonsense"]
        for text in texts:
            _, findings = audit(text)
            for f in findings:
                self.assertTrue(f.source, f.rule)
                self.assertTrue(f.applies_to, f.rule)


class TestComponentParsing(unittest.TestCase):
    """One safe component must not mask a risky sibling (the whole-text
    scan reported the mixed examples below as clean)."""

    def test_vector_mixed_example_flags_only_risky_sink(self):
        kind, findings = audit((EXAMPLES / "vector-mixed.toml").read_text())
        self.assertEqual(kind, "vector")
        flagged = {(f.rule, f.component) for f in findings}
        self.assertIn(("V001", "sinks.risky"), flagged)
        self.assertIn(("V002", "sinks.risky"), flagged)
        self.assertFalse([f for f in findings if f.component == "sinks.safe"])

    def test_fluent_bit_mixed_example_flags_only_risky_side(self):
        kind, findings = audit((EXAMPLES / "fluent-bit-mixed.conf").read_text())
        self.assertEqual(kind, "fluent-bit")
        by_rule = {}
        for f in findings:
            by_rule.setdefault(f.rule, []).append(f.component)
        self.assertEqual(len(by_rule.get("F001", [])), 1)
        self.assertIn("risky", by_rule["F001"][0])
        self.assertEqual(len(by_rule.get("F003", [])), 1)
        self.assertIn("risky", by_rule["F003"][0])
        self.assertEqual(len(by_rule.get("F004", [])), 1)
        self.assertFalse([f for f in findings
                          if f.severity in ("high", "medium")
                          and "safe" in f.component])

    def test_vector_yaml_per_sink(self):
        text = """
sources:
  in:
    type: file
sinks:
  safe:
    type: http
    inputs: ["in"]
    acknowledgements:
      enabled: true
    buffer:
      type: disk
      max_size: 2147483648
      when_full: block
  risky:
    type: http
    inputs: ["in"]
"""
        kind, findings = audit(text)
        self.assertEqual(kind, "vector")
        flagged = {(f.rule, f.component) for f in findings}
        self.assertIn(("V001", "sinks.risky"), flagged)
        self.assertIn(("V002", "sinks.risky"), flagged)
        self.assertFalse([f for f in findings if f.component == "sinks.safe"])

    def test_vector_json_and_inline_tables(self):
        text = ('{"sinks": {"out": {"type": "http", "inputs": ["in"],'
                ' "acknowledgements": {"enabled": true},'
                ' "buffer": {"type": "disk", "max_size": 2147483648}}}}')
        kind, findings = audit(text, "vector")
        self.assertEqual(kind, "vector")
        self.assertFalse([f for f in findings if f.severity in ("high", "medium")])
        toml_inline = ('[sinks.out]\ntype = "http"\ninputs = ["in"]\n'
                       'acknowledgements = {enabled = true}\n'
                       'buffer = {type = "disk", max_size = 2147483648}\n')
        _, findings = audit(toml_inline)
        self.assertFalse([f for f in findings if f.severity in ("high", "medium")])

    def test_vector_global_ack_covers_sinks(self):
        text = ('[acknowledgements]\nenabled = true\n'
                 '[sinks.out]\ntype = "http"\ninputs = ["in"]\n'
                 '[sinks.out.buffer]\ntype = "disk"\nmax_size = 2147483648\n')
        _, findings = audit(text)
        self.assertNotIn("V001", {f.rule for f in findings})

    def test_reduce_checked_per_transform(self):
        text = ('[transforms.good]\ntype = "reduce"\ninputs = ["in"]\n'
                'max_events = 100\n'
                '[transforms.bad]\ntype = "reduce"\ninputs = ["in"]\n'
                '[sinks.out]\ntype = "http"\ninputs = ["good", "bad"]\n'
                'acknowledgements.enabled = true\n'
                '[sinks.out.buffer]\ntype = "disk"\nmax_size = 2147483648\n')
        _, findings = audit(text)
        v009 = [f.component for f in findings if f.rule == "V009"]
        self.assertEqual(v009, ["transforms.bad"])

    def test_reduce_default_expire_is_low_not_medium(self):
        # Idle groups flush at the 30s default expiry (measured on
        # Vector 0.64.0); only a hot group is unbounded, so default
        # reduce is low, and the detail must say so honestly.
        text = ('[transforms.r]\ntype = "reduce"\ninputs = ["in"]\n'
                '[sinks.out]\ntype = "console"\ninputs = ["r"]\n')
        _, findings = audit(text)
        v009 = [f for f in findings if f.rule == "V009"]
        self.assertEqual(len(v009), 1)
        self.assertEqual(v009[0].severity, "low")
        self.assertIn("30,000", v009[0].detail)
        self.assertIn("ホットグループ", v009[0].detail)

    def test_reduce_large_expire_is_medium(self):
        text = ('[transforms.r]\ntype = "reduce"\ninputs = ["in"]\n'
                'expire_after_ms = 3600000\n'
                '[sinks.out]\ntype = "console"\ninputs = ["r"]\n')
        _, findings = audit(text)
        v009 = [f for f in findings if f.rule == "V009"]
        self.assertEqual(len(v009), 1)
        self.assertEqual(v009[0].severity, "medium")
        self.assertIn("3600000", v009[0].detail)

    def test_reduce_ends_when_alone_still_low(self):
        # ends_when does not bound a hot group; expiry bounds idle only.
        text = ('[transforms.r]\ntype = "reduce"\ninputs = ["in"]\n'
                'ends_when = ".done == true"\nexpire_after_ms = 2000\n'
                '[sinks.out]\ntype = "console"\ninputs = ["r"]\n')
        _, findings = audit(text)
        v009 = [f for f in findings if f.rule == "V009"]
        self.assertEqual(len(v009), 1)
        self.assertEqual(v009[0].severity, "low")

    def test_reduce_period_bound_is_clean(self):
        text = ('[transforms.r]\ntype = "reduce"\ninputs = ["in"]\n'
                'end_every_period_ms = 60000\n'
                '[sinks.out]\ntype = "console"\ninputs = ["r"]\n')
        _, findings = audit(text)
        self.assertNotIn("V009", {f.rule for f in findings})

    def test_v008_detail_carries_measurement(self):
        text = ('[sinks.out]\ntype = "http"\ninputs = ["in"]\n'
                'request.retry_max_duration_secs = 2\n')
        _, findings = audit(text)
        v008 = [f for f in findings if f.rule == "V008"]
        self.assertEqual(len(v008), 1)
        self.assertIn("12回", v008[0].detail)
        self.assertIn("実バイナリ再現", v008[0].source)

    def test_fluent_bit_yaml_per_component(self):
        text = """
service:
  flush: 1
  storage.path: /var/lib/fluent-bit/storage
pipeline:
  inputs:
    - name: tail
      path: /var/log/safe.log
      db: /var/lib/fluent-bit/safe.db
      storage.type: filesystem
    - name: tail
      path: /var/log/risky.log
  outputs:
    - name: http
      match: safe.*
      retry_limit: false
      storage.total_limit_size: 1G
    - name: http
      match: risky.*
"""
        kind, findings = audit(text)
        self.assertEqual(kind, "fluent-bit")
        f001 = [f.component for f in findings if f.rule == "F001"]
        self.assertEqual(len(f001), 1)
        self.assertIn("risky", f001[0])
        self.assertEqual(len([f for f in findings if f.rule == "F003"]), 1)

    def test_comments_do_not_satisfy_rules(self):
        # A commented-out safe setting must not silence the finding.
        text = ('[sinks.out]\ntype = "http"\ninputs = ["in"]\n'
                '# acknowledgements.enabled = true\n'
                '# [sinks.out.buffer]\n# type = "disk"\n')
        _, findings = audit(text)
        self.assertTrue({"V001", "V002"} <= {f.rule for f in findings})
        text = "[OUTPUT]\n    Name http\n    Match *\n#    Retry_Limit False\n"
        _, findings = audit(text)
        self.assertIn("F001", {f.rule for f in findings})


class TestTolerance(unittest.TestCase):
    def test_vector_disk_effective_capacity(self):
        # max_size 2GiB - 128MiB reservation = 1920MiB; at 32MiB/min = 60min.
        text = (EXAMPLES / "vector-safe.toml").read_text()
        kind, rows = tolerance(text, 32 * 1024**2)
        self.assertEqual(kind, "vector")
        self.assertEqual(len(rows), 1)
        self.assertAlmostEqual(rows[0]["minutes"], 60.0)

    def test_mixed_components_reported_separately(self):
        text = (EXAMPLES / "vector-mixed.toml").read_text()
        _, rows = tolerance(text, 32 * 1024**2)
        by_comp = {r["component"]: r for r in rows}
        self.assertAlmostEqual(by_comp["sinks.safe"]["minutes"], 60.0)
        self.assertIsNone(by_comp["sinks.risky"]["minutes"])  # memory buffer

    def test_fluent_total_limit_and_unbounded(self):
        text = (EXAMPLES / "fluent-bit-mixed.conf").read_text()
        kind, rows = tolerance(text, 16 * 1024**2)
        self.assertEqual(kind, "fluent-bit")
        self.assertEqual(len(rows), 2)
        bounded = [r for r in rows if r["minutes"] is not None]
        self.assertEqual(len(bounded), 1)
        self.assertAlmostEqual(bounded[0]["minutes"], 64.0)  # 1GiB / 16MiB

    def test_rejects_non_positive_rate(self):
        with self.assertRaises(ValueError):
            tolerance("[sinks.out]\ntype = \"http\"\n", 0)


class TestSession0430RepeatedProps(unittest.TestCase):
    """Repeated Fluent Bit properties + dedupe coarse key.

    Measured 2026-12-24: Fluent Bit 5.2.2 rewrite_tag fires only
    the first matching Rule (classic, YAML duplicate key and YAML
    list forms all lost the first Rule's records when its new tag
    had no receiver); whitelist_key lines accumulate as a union;
    grep's first Regex decides inclusion. Vector 0.64.0 dedupe
    match=[level,service,host] delivered 3/5 distinct events,
    [level] 2/5, [level,message] 5/5.
    """

    def _findings(self, text, rule):
        return [x for x in audit(text)[1] if x.rule == rule]

    def test_f068_first_rule_no_receiver_high(self):
        f = self._findings(
            "[INPUT]\n    Name dummy\n    Tag app.log\n"
            "[FILTER]\n    Name rewrite_tag\n    Match app.*\n"
            "    Rule $level ^error$ other.tag false\n"
            "    Rule $level ^info$ app.info false\n"
            "[OUTPUT]\n    Name stdout\n    Match app.*\n", "F068")
        self.assertEqual([x.severity for x in f], ["high"])

    def test_f068_yaml_duplicate_and_list_rules(self):
        head = ("pipeline:\n  inputs:\n    - name: dummy\n"
                "      tag: app.log\n  filters:\n"
                "    - name: rewrite_tag\n      match: app.*\n")
        tail = ("  outputs:\n    - name: stdout\n"
                "      match: app.*\n")
        duplicate = (head
                     + "      rule: $level ^error$ other.tag false\n"
                     + "      rule: $level ^info$ app.info false\n"
                     + tail)
        listed = (head + "      rule:\n"
                  + "        - $level ^error$ other.tag false\n"
                  + "        - $level ^info$ app.info false\n"
                  + tail)
        for text in (duplicate, listed):
            f = self._findings(text, "F068")
            self.assertEqual([x.severity for x in f], ["high"], text)

    def test_f017_mixed_keep_rules_not_downgraded(self):
        base = ("[SERVICE]\n    storage.path /var/lib/flb\n"
                "[INPUT]\n    Name tail\n    Path /var/log/app.log\n"
                "    DB /var/lib/flb/app.db\n"
                "    storage.type filesystem\n"
                "    Skip_Long_Lines On\n")
        mixed = (base + "[FILTER]\n    Name rewrite_tag\n"
                 "    Match app.*\n"
                 "    Rule $level ^error$ app.error true\n"
                 "    Rule $level ^warn$ app.warn false\n"
                 "[OUTPUT]\n    Name http\n    Match *\n"
                 "    Retry_Limit False\n")
        self.assertEqual(
            [x.severity for x in self._findings(mixed, "F017")],
            ["medium"])
        all_keep = mixed.replace("app.warn false", "app.warn true")
        self.assertEqual(
            [x.severity for x in self._findings(all_keep, "F017")],
            ["low"])

    def test_f069_comma_plus_other_whitelist_medium(self):
        text = ("[INPUT]\n    Name dummy\n    Tag app.log\n"
                "[FILTER]\n    Name record_modifier\n    Match *\n"
                "    Whitelist_key level,message\n"
                "    Whitelist_key message\n"
                "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual(
            [x.severity for x in self._findings(text, "F069")],
            ["medium"])
        covered = text.replace(
            "    Whitelist_key message\n",
            "    Whitelist_key level\n"
            "    Whitelist_key message\n")
        self.assertEqual(self._findings(covered, "F069"), [])

    def test_f060_allowlist_union_any_order(self):
        text = ("[INPUT]\n    Name dummy\n    Tag app.log\n"
                "[FILTER]\n    Name record_modifier\n    Match *\n"
                "    allowlist_key level\n"
                "    allowlist_key message\n"
                "[FILTER]\n    Name grep\n    Match *\n"
                "    Regex level ^ERROR$\n"
                "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual(self._findings(text, "F060"), [])

    def test_f063_first_regex_decides(self):
        head = ("[INPUT]\n    Name dummy\n    Tag app.log\n"
                "[FILTER]\n    Name modify\n    Match *\n"
                "    Remove level\n"
                "[FILTER]\n    Name grep\n    Match *\n")
        tail = "[OUTPUT]\n    Name stdout\n    Match *\n"
        first_deleted = head + ("    Regex level ^ERROR$\n"
                                "    Regex message ^x$\n") + tail
        first_kept = head + ("    Regex message ^x$\n"
                             "    Regex level ^ERROR$\n") + tail
        self.assertEqual(
            [x.severity for x in self._findings(first_deleted, "F063")],
            ["high"])
        self.assertEqual(self._findings(first_kept, "F063"), [])

    def test_v019_dedupe_all_low_cardinality_medium(self):
        def vector(match):
            return self._findings(
                "[sources.in]\ntype = \"stdin\"\n"
                "[transforms.dd]\ntype = \"dedupe\"\n"
                "inputs = [\"in\"]\n"
                f"fields.match = {match}\n"
                "[sinks.out]\ntype = \"console\"\n"
                "inputs = [\"dd\"]\n", "V019")
        self.assertEqual(
            [x.severity for x in vector(
                '["level", "service", "host"]')], ["medium"])
        self.assertEqual(
            [x.severity for x in vector('["level"]')], ["medium"])
        self.assertEqual(
            [x.severity for x in vector(
                '["level", "message"]')], ["low"])
        self.assertEqual(
            [x.severity for x in vector('["tenant"]')], ["low"])


if __name__ == "__main__":
    unittest.main()


class TestOfficialSources20261222(unittest.TestCase):
    """04:30 research: real adaptive_concurrency keys, official ranges,
    Fluent Bit 5.2 Retry-After change. Regression guard for all three."""

    def _vector_sink(self, adaptive):
        return ('[sinks.out]\ntype = "http"\ninputs = ["in"]\n'
                'acknowledgements.enabled = true\n'
                '[sinks.out.buffer]\ntype = "disk"\nmax_size = 2147483648\n'
                '[sinks.out.request.adaptive_concurrency]\n' + adaptive)

    def test_adaptive_concurrency_real_keys_and_boundaries(self):
        # 0 and 1 are both outside the documented 0<value<1 range.
        for key, rule in (("decrease_ratio", "V005"), ("ewma_alpha", "V006")):
            for bad in ("0", "1", "1.5"):
                _, findings = audit(self._vector_sink(f"{key} = {bad}\n"))
                hit = [f for f in findings if f.rule == rule]
                self.assertTrue(hit, (key, bad))
                self.assertIn("vector.dev", hit[0].source)
            _, findings = audit(self._vector_sink(f"{key} = 0.5\n"))
            self.assertNotIn(rule, {f.rule for f in findings}, key)

    def test_initial_concurrency_zero_applies_from_032(self):
        _, findings = audit(self._vector_sink("initial_concurrency = 0\n"))
        v007 = [f for f in findings if f.rule == "V007"]
        self.assertTrue(v007)
        self.assertIn("0.32", v007[0].applies_to)

    def test_f005_is_version_aware_and_covers_throttled_outputs(self):
        for name in ("http", "opensearch", "es"):
            text = f"[OUTPUT]\n    Name {name}\n    Match *\n    Retry_Limit False\n"
            _, findings = audit(text)
            f005 = [f for f in findings if f.rule == "F005"]
            self.assertTrue(f005, name)
            self.assertIn("5.2", f005[0].detail)
            self.assertIn("fluentbit.io/announcements/v5.2.0", f005[0].source)
        # Non-HTTP-family outputs stay quiet (no noise).
        _, findings = audit("[OUTPUT]\n    Name stdout\n    Match *\n"
                            "    Retry_Limit False\n")
        self.assertNotIn("F005", {f.rule for f in findings})


class TestVector064Reproduction20261222(unittest.TestCase):
    """Real Vector 0.64.0 binary reproduction (docs/logpipe-audit-repro-*):
    V006 panic+exit0 and V007 deadlock confirmed, V005 symptom not
    reproduced (downgraded to medium), bool shorthand rejected (V011)."""

    def _sink(self, extra):
        return ('[sinks.out]\ntype = "http"\ninputs = ["in"]\n' + extra +
                '[sinks.out.buffer]\ntype = "disk"\nmax_size = 2147483648\n')

    def test_bool_shorthand_flagged_not_as_missing_ack(self):
        for extra in ("acknowledgements = true\n", "healthcheck = false\n"):
            _, findings = audit(self._sink(
                extra if "acknowledgements" in extra
                else "acknowledgements.enabled = true\n" + extra))
            rules = {f.rule for f in findings}
            self.assertIn("V011", rules, extra)
            self.assertNotIn("V001", rules, extra)
        # Global bool shorthand, TOML and YAML spellings.
        for text in ("acknowledgements = true\n" + self._sink(""),
                     "acknowledgements: true\nsinks:\n  out:\n"
                     "    type: http\n    inputs: [\"in\"]\n"
                     "    buffer:\n      type: disk\n"
                     "      max_size: 2147483648\n"):
            _, findings = audit(text)
            rules = {f.rule for f in findings}
            self.assertIn("V011", rules, text)
            self.assertNotIn("V001", rules, text)

    def test_bool_shorthand_false_and_other_positions(self):
        # Measured 2026-12-23 on Vector 0.64.0: global false, splunk_hec
        # source bool and nats jetstream bool are all rejected at load
        # (exit 78, Expected object), like the sink forms in V011.
        _, findings = audit("acknowledgements = false\n" + self._sink(""))
        rules = {f.rule for f in findings}
        self.assertIn("V011", rules)
        # Intended-off must not suppress the missing-ack finding.
        self.assertIn("V001", rules)
        _, findings = audit("acknowledgements: false\nsinks:\n  out:\n"
                            "    type: http\n    inputs: [\"in\"]\n"
                            "    buffer:\n      type: disk\n"
                            "      max_size: 2147483648\n")
        rules = {f.rule for f in findings}
        self.assertIn("V011", rules)
        self.assertIn("V001", rules)
        splunk = ("[sources.in]\ntype = \"splunk_hec\"\n"
                  "address = \"0.0.0.0:8088\"\n")
        _, findings = audit(splunk + "acknowledgements = true\n"
                            + self._sink("acknowledgements.enabled = true\n"))
        rules = {f.rule for f in findings}
        self.assertIn("V011", rules)
        self.assertNotIn("V022", rules)
        # splunk_hec object form is the supported indexer-ack config.
        _, findings = audit(splunk + "[sources.in.acknowledgements]\n"
                            "enabled = true\n"
                            + self._sink("acknowledgements.enabled = true\n"))
        rules = {f.rule for f in findings}
        self.assertNotIn("V011", rules)
        self.assertNotIn("V022", rules)
        nats = ("[sources.in]\ntype = \"demo_logs\"\nformat = \"json\"\n"
                "[sinks.out]\ntype = \"nats\"\ninputs = [\"in\"]\n"
                "url = \"nats://127.0.0.1:4222\"\nsubject = \"x\"\n"
                "acknowledgements.enabled = true\n")
        for extra in ("jetstream = true\n", "jetstream = false\n"):
            _, findings = audit(nats + extra)
            self.assertIn("V011", {f.rule for f in findings}, extra)
        _, findings = audit(nats + "[sinks.out.jetstream]\nenabled = true\n")
        self.assertNotIn("V011", {f.rule for f in findings})

    def test_v022_source_side_acknowledgements_removed(self):
        # Measured 2026-12-23 on Vector 0.64.0: a non-splunk source
        # acknowledgements setting is rejected in bool and object form
        # alike (exit 78, removed setting).
        src = "[sources.in]\ntype = \"demo_logs\"\nformat = \"json\"\n"
        for extra in ("acknowledgements = true\n",
                      "acknowledgements = false\n",
                      "[sources.in.acknowledgements]\nenabled = true\n"):
            _, findings = audit(src + extra
                                + self._sink("acknowledgements.enabled = true\n"))
            rules = {f.rule for f in findings}
            self.assertIn("V022", rules, extra)
            self.assertNotIn("V011", rules, extra)
        _, findings = audit(src + self._sink("acknowledgements.enabled = true\n"))
        self.assertNotIn("V022", {f.rule for f in findings})

    def test_v005_downgraded_v006_v007_confirmed_wording(self):
        base = "acknowledgements.enabled = true\n"
        _, f5 = audit(self._sink(base + "[sinks.out.request.adaptive_concurrency]\n"
                                 "decrease_ratio = 1.5\n"))
        v005 = [f for f in f5 if f.rule == "V005"]
        self.assertTrue(v005 and v005[0].severity == "medium")
        self.assertIn("再現しなかった", v005[0].detail)
        _, f6 = audit(self._sink(base + "[sinks.out.request.adaptive_concurrency]\n"
                                 "ewma_alpha = 1.5\n"))
        v006 = [f for f in f6 if f.rule == "V006"]
        self.assertTrue(v006 and v006[0].severity == "high")
        self.assertIn("0.64.0", v006[0].source)
        _, f7 = audit(self._sink(base + "[sinks.out.request.adaptive_concurrency]\n"
                                 "initial_concurrency = 0\n"))
        v007 = [f for f in f7 if f.rule == "V007"]
        self.assertTrue(v007 and "配送0" in v007[0].detail)


class TestFluentBit52Reproduction20261222(unittest.TestCase):
    """Real Fluent Bit 5.2.2 / 5.1.5 reproduction (docs/logpipe-audit-repro-
    fluent-bit-5.2-20261222.md): 400/403/413 dropped after one attempt
    despite Retry_Limit 5; 408/429/5xx retried; Retry-After ignored by
    default on BOTH versions and honoured on 5.2.2 only with the
    per-output opt-in `throttle On` (throttle.base/cap alone: no)."""

    def _f005(self, extra):
        text = ("[OUTPUT]\n    Name http\n    Match *\n"
                "    Retry_Limit 5\n" + extra)
        _, findings = audit(text)
        hit = [f for f in findings if f.rule == "F005"]
        self.assertTrue(hit)
        return hit[0]

    def test_default_retry_after_ignored_even_on_52(self):
        f = self._f005("")
        self.assertIn("既定では無視", f.detail)
        self.assertIn("throttle On", f.fix)
        self.assertIn("5.2.2/5.1.5 実バイナリ再現", f.source)

    def test_throttle_base_cap_alone_do_not_enable(self):
        f = self._f005("    throttle.base 1\n    throttle.cap 60\n")
        self.assertIn("既定では無視", f.detail)

    def test_throttle_on_acknowledged(self):
        f = self._f005("    throttle On\n")
        self.assertIn("throttle が有効", f.detail)
        self.assertNotIn("既定では無視", f.detail)

    def test_throttle_yaml_true(self):
        text = ("pipeline:\n  outputs:\n    - name: http\n"
                "      match: '*'\n      retry_limit: 5\n"
                "      throttle: true\n")
        _, findings = audit(text)
        hit = [f for f in findings if f.rule == "F005"]
        self.assertTrue(hit)
        self.assertIn("throttle が有効", hit[0].detail)

    def _f005_for(self, name, extra=""):
        text = (f"[OUTPUT]\n    Name {name}\n    Match *\n"
                "    Retry_Limit 5\n" + extra)
        _, findings = audit(text)
        hit = [f for f in findings if f.rule == "F005"]
        self.assertTrue(hit, name)
        return hit[0]

    def test_es_opensearch_retry_4xx_not_instant_discard(self):
        # 12:30 session, 5.2.2: es/opensearch retry 400/403/413 up to
        # Retry_Limit and retry per-item bulk errors in a 200 response.
        # Claiming instant discard for them (the old wording) was wrong.
        for name in ("es", "opensearch"):
            f = self._f005_for(name)
            self.assertIn("即破棄せず", f.detail, name)
            self.assertIn("errors:true", f.detail, name)
            self.assertNotIn("1回で恒久", f.detail, name)
            self.assertIn("既定では無視", f.detail, name)

    def test_http_opentelemetry_discard_4xx(self):
        for name in ("http", "opentelemetry"):
            f = self._f005_for(name)
            self.assertIn("1回で恒久", f.detail, name)
            self.assertNotIn("即破棄せず", f.detail, name)

    def test_es_throttle_on_acknowledged(self):
        f = self._f005_for("es", "    throttle On\n")
        self.assertIn("throttle が有効", f.detail)
        self.assertIn("即破棄せず", f.detail)


class TestRealWorldShapes20261222(unittest.TestCase):
    """08:30 session: realistic public config shapes (official Helm chart
    defaults, vendor docs with a stdout/console debug side-output,
    ConfigMap/Helm-embedded Vector YAML). Before this, debug outputs
    raised high findings on safe configs, and an embedded Vector config
    fell back to the whole-text scan where one safe sink masked a risky
    sibling completely (zero findings)."""

    def test_console_debug_sink_downgraded_not_silenced(self):
        text = """
sinks:
  debug:
    type: console
    inputs: ["in"]
  prod:
    type: http
    inputs: ["in"]
    acknowledgements:
      enabled: true
    buffer:
      type: disk
      max_size: 1073741824
"""
        _, findings = audit(text)
        self.assertFalse([f for f in findings if f.severity == "high"])
        debug = [f for f in findings if f.component == "sinks.debug"]
        self.assertTrue(debug and all(f.severity == "info" for f in debug))
        self.assertIn("本番経路なら high", debug[0].detail)

    def test_blackhole_is_info_only(self):
        text = ('[sinks.discard]\ntype = "blackhole"\ninputs = ["in"]\n')
        _, findings = audit(text)
        self.assertEqual([(f.rule, f.severity) for f in findings],
                         [("V012", "info")])
        self.assertIn("vector.dev", findings[0].source)

    def test_stdout_debug_output_downgraded(self):
        text = """
service:
  storage.path: /var/lib/fluent-bit/buffer
pipeline:
  inputs:
    - name: tail
      path: /var/log/app.log
      db: /var/lib/fluent-bit/tail.db
      mem_buf_limit: 10MB
      storage.type: filesystem
  outputs:
    - name: stdout
      match: "*"
    - name: opentelemetry
      match: "*"
      retry_limit: no_limits
      storage.total_limit_size: 512M
"""
        _, findings = audit(text)
        self.assertFalse([f for f in findings if f.severity == "high"],
                         [(f.rule, f.component) for f in findings])
        f001 = [f for f in findings if f.rule == "F001"]
        self.assertTrue(f001 and f001[0].severity == "info")

    def test_null_output_is_info_only(self):
        text = ("[SERVICE]\n    storage.path /var/lib/fluent-bit/buffer\n"
                "[INPUT]\n    Name tail\n    DB /tmp/x.db\n"
                "    Mem_Buf_Limit 10MB\n    storage.type filesystem\n"
                "    Buffer_Max_Size 1M\n"
                "[OUTPUT]\n    Name null\n    Match *\n")
        _, findings = audit(text)
        # F015 low: Mem_Buf_Limit on a filesystem input does not pause
        # it (false assurance). F010 info: null output itself.
        self.assertEqual(sorted((f.rule, f.severity) for f in findings),
                         [("F010", "info"), ("F015", "low")])

    def test_fluent_helm_values_true_positives_kept(self):
        # Official-chart shape: classic config embedded in Helm values.
        # No storage.type and no Retry_Limit are real risks, keep high.
        text = """
config:
  inputs: |
    [INPUT]
        Name tail
        Path /var/log/containers/*.log
        Tag kube.*
        Mem_Buf_Limit 5MB
        Skip_Long_Lines On
        DB /var/log/flb_kube.db
  outputs: |
    [OUTPUT]
        Name loki
        Match *
        Host loki.logging.svc
"""
        kind, findings = audit(text)
        self.assertEqual(kind, "fluent-bit")
        high = {f.rule for f in findings if f.severity == "high"}
        self.assertTrue({"F001", "F003"} <= high)

    def test_vector_configmap_embedded_per_sink(self):
        # Safe sibling must not mask the risky one inside a ConfigMap.
        text = """
apiVersion: v1
kind: ConfigMap
data:
  vector.yaml: |
    sinks:
      safe:
        type: http
        inputs: ["in"]
        acknowledgements:
          enabled: true
        buffer:
          type: disk
          max_size: 1073741824
      risky:
        type: http
        inputs: ["in"]
"""
        kind, findings = audit(text)
        self.assertEqual(kind, "vector")
        flagged = {(f.rule, f.component) for f in findings}
        self.assertIn(("V001", "sinks.risky"), flagged)
        self.assertIn(("V002", "sinks.risky"), flagged)
        self.assertFalse([f for f in findings if f.component == "sinks.safe"])

    def test_vector_helm_custom_config_embedded(self):
        text = """
customConfig:
  sources:
    in:
      type: kubernetes_logs
  sinks:
    prod:
      type: http
      inputs: ["in"]
"""
        kind, findings = audit(text)
        self.assertEqual(kind, "vector")
        flagged = {(f.rule, f.component) for f in findings}
        self.assertIn(("V001", "sinks.prod"), flagged)
        self.assertIn(("V002", "sinks.prod"), flagged)


class TestPlaceholderValues20261222(unittest.TestCase):
    """Env-var / Helm-template placeholders: effective value unknown is
    not the same as unsafe, so downgrade to info instead of asserting
    the risky default. (Helm `{{ ... }}` also used to be misread as an
    inline table and dropped entirely.)"""

    def test_vector_placeholders_downgraded(self):
        for text in (
                '[sinks.out]\ntype = "http"\ninputs = ["in"]\n'
                'acknowledgements.enabled = ${ACK}\n'
                '[sinks.out.buffer]\ntype = "disk"\nmax_size = ${MAX}\n',
                'sinks:\n  out:\n    type: http\n    inputs: ["in"]\n'
                '    acknowledgements:\n      enabled: {{ .Values.ack }}\n'
                '    buffer:\n      type: disk\n'
                '      max_size: {{ .Values.maxSize }}\n'):
            _, findings = audit(text)
            self.assertTrue(findings, text)
            self.assertFalse([f for f in findings
                              if f.severity in ("high", "medium")],
                             [(f.rule, f.severity) for f in findings])
            self.assertTrue(any("プレースホルダ" in f.detail
                                for f in findings))

    def test_fluent_placeholders_downgraded(self):
        text = ("[SERVICE]\n    storage.path /tmp/buf\n"
                "[INPUT]\n    Name tail\n    DB /tmp/x.db\n"
                "    Mem_Buf_Limit 5MB\n    storage.type ${STORAGE}\n"
                "[OUTPUT]\n    Name http\n    Match *\n"
                "    Retry_Limit ${RETRY}\n")
        _, findings = audit(text)
        self.assertFalse([f for f in findings if f.severity == "high"],
                         [(f.rule, f.severity) for f in findings])


class TestMultiFile20261222(unittest.TestCase):
    """Split configs are the normal deployment shape. Before this,
    a safe Fluent Bit config split via @INCLUDE got high false
    positives (include targets unread), and a Vector global
    acknowledgements in a separate file was invisible."""

    def setUp(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, rel, text):
        path = self.dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return str(path)

    def test_fluent_include_safe_split_no_false_positive(self):
        main = self.write("main.conf",
                          "[SERVICE]\n    storage.path /var/lib/fb\n"
                          "@INCLUDE inputs.conf\n@INCLUDE outputs.conf\n")
        self.write("inputs.conf",
                   "[INPUT]\n    Name tail\n    Path /var/log/a.log\n"
                   "    DB /var/lib/fb/a.db\n"
                   "    storage.type filesystem\n"
                   "    Buffer_Max_Size 1M\n")
        self.write("outputs.conf",
                   "[OUTPUT]\n    Name http\n    Match *\n"
                   "    Host collector.internal\n"
                   "    Retry_Limit False\n"
                   "    storage.total_limit_size 1G\n")
        kind, findings = audit_files([main])
        self.assertEqual(kind, "fluent-bit")
        self.assertFalse([f for f in findings
                          if f.severity in ("high", "medium")],
                         [(f.rule, f.severity, f.component)
                          for f in findings])

    def test_fluent_include_risky_split_component_level(self):
        main = self.write("main.conf",
                          "[SERVICE]\n    Flush 1\n"
                          "@INCLUDE inputs.conf\n@INCLUDE outputs.conf\n")
        self.write("inputs.conf",
                   "[INPUT]\n    Name tail\n    Path /var/log/a.log\n")
        self.write("outputs.conf",
                   "[OUTPUT]\n    Name http\n    Match *\n")
        _, findings = audit_files([main])
        flagged = {(f.rule, f.component) for f in findings}
        self.assertTrue(any(r == "F003" and c.startswith("inputs.conf:")
                            for r, c in flagged), flagged)
        self.assertTrue(any(r == "F001" and c.startswith("outputs.conf:")
                            for r, c in flagged), flagged)

    def test_fluent_include_missing_is_g002_high(self):
        main = self.write("main.conf",
                          "[SERVICE]\n    Flush 1\n@INCLUDE nope.conf\n")
        _, findings = audit_files([main])
        g002 = [f for f in findings if f.rule == "G002"]
        self.assertTrue(g002 and all(f.severity == "high" for f in g002))

    def test_fluent_include_wildcard_and_cycle(self):
        main = self.write("main.conf", "@INCLUDE conf.d/*.conf\n")
        self.write("conf.d/a.conf",
                   "[INPUT]\n    Name tail\n    Path /var/log/a.log\n")
        self.write("conf.d/b.conf",
                   "[OUTPUT]\n    Name http\n    Match *\n")
        _, findings = audit_files([main])
        self.assertIn("F001", {f.rule for f in findings})
        self.assertNotIn("G002", {f.rule for f in findings})
        loop = self.write("loop.conf", "@INCLUDE loop.conf\n")
        _, findings = audit_files([loop])
        self.assertIn("G002", {f.rule for f in findings})

    def test_fluent_yaml_includes(self):
        main = self.write("fluent-bit.yaml",
                          "includes:\n  - inputs.yaml\n"
                          "service:\n  flush: 1\n")
        self.write("inputs.yaml",
                   "pipeline:\n  inputs:\n    - name: tail\n"
                   "      path: /var/log/a.log\n"
                   "  outputs:\n    - name: http\n"
                   "      match: '*'\n")
        kind, findings = audit_files([main])
        self.assertEqual(kind, "fluent-bit")
        self.assertIn("F001", {f.rule for f in findings})
        self.assertNotIn("G002", {f.rule for f in findings})

    def test_fluent_include_placeholder_is_g002(self):
        main = self.write("main.conf", "@INCLUDE ${CONF_DIR}/x.conf\n")
        _, findings = audit_files([main])
        self.assertIn("G002", {f.rule for f in findings})

    def test_text_audit_notes_unfollowed_include(self):
        _, findings = audit("[SERVICE]\n    Flush 1\n@INCLUDE x.conf\n")
        self.assertIn("G002", {f.rule for f in findings})

    def test_vector_global_ack_in_separate_file(self):
        globals_ = self.write("globals.yaml",
                              "acknowledgements:\n  enabled: true\n")
        sinks = self.write("sinks.yaml",
                           "sinks:\n  out:\n    type: http\n"
                           "    inputs: [\"in\"]\n    buffer:\n"
                           "      type: disk\n"
                           "      max_size: 2147483648\n"
                           "      when_full: block\n")
        _, findings = audit_files([globals_, sinks])
        self.assertNotIn("V001", {f.rule for f in findings})
        _, findings = audit_files([sinks])
        self.assertIn("V001", {f.rule for f in findings})

    def test_vector_config_dir_namespaced_and_directory_arg(self):
        self.write("vector.yaml", "data_dir: /var/lib/vector\n")
        self.write("sinks/out.yaml",
                   "type: http\ninputs: [\"in\"]\n")
        _, findings = audit_files([str(self.dir)])
        flagged = {(f.rule, f.component) for f in findings}
        self.assertTrue(any(r == "V001" and "sinks.out" in c
                            for r, c in flagged), flagged)
        self.assertTrue(any(r == "V002" and "sinks.out" in c
                            for r, c in flagged), flagged)

    def test_missing_path_and_empty_dir_are_g002(self):
        _, findings = audit_files([str(self.dir / "nope.yaml")])
        self.assertTrue(any(f.rule == "G002" and f.severity == "high"
                            for f in findings))
        empty = self.dir / "empty"
        empty.mkdir()
        _, findings = audit_files([str(empty)])
        self.assertIn("G002", {f.rule for f in findings})

    def test_tolerance_files_follows_include(self):
        main = self.write("main.conf", "@INCLUDE outputs.conf\n")
        self.write("outputs.conf",
                   "[OUTPUT]\n    Name http\n    Match *\n"
                   "    Retry_Limit False\n"
                   "    storage.total_limit_size 1G\n")
        kind, rows = tolerance_files([main], 1024**2)
        self.assertEqual(kind, "fluent-bit")
        self.assertEqual(len(rows), 1)
        self.assertIsNotNone(rows[0]["minutes"])


class TestRoutingDeadEnds20261222(unittest.TestCase):
    """11:30 session: configs that validate cleanly while a whole stream
    is deleted at routing time. Fluent Bit 5.2.2: Tag kube.app with only
    Match app.* delivered 0/3, --dry-run exit 0, no warning. Vector
    0.64.0: route _unmatched unwired dropped 2/3, validate warned
    "has no consumers" but exited 0. Before F011/V013 logpipe-audit also
    exited 0 on both."""

    FB = ("[SERVICE]\n    storage.path /tmp/buf\n"
          "[INPUT]\n    Name tail\n    Path /var/log/app.log\n"
          "    Tag {tag}\n    DB /tmp/app.db\n"
          "    storage.type filesystem\n"
          "[OUTPUT]\n    Name http\n    {match}\n"
          "    Retry_Limit False\n    storage.total_limit_size 1G\n")

    def fb(self, tag, match):
        _, findings = audit(self.FB.format(tag=tag, match=match))
        return [f for f in findings if f.rule == "F011"]

    def test_fluent_tag_with_no_matching_output_is_high(self):
        hit = self.fb("kube.app", "Match app.*")
        self.assertEqual([f.severity for f in hit], ["high"])
        self.assertIn("kube.app", hit[0].detail)
        # Wildcard tag pattern provably disjoint from every Match.
        self.assertEqual([f.severity for f in self.fb("kube.*", "Match app.*")],
                         ["high"])

    def test_fluent_matched_and_partial_overlap_not_flagged(self):
        self.assertEqual(self.fb("kube.app", "Match kube.*"), [])
        self.assertEqual(self.fb("kube.app", "Match *"), [])
        # Selective routing: some kube.* tags are picked up. Partial
        # overlap is a design choice, not provable total loss.
        self.assertEqual(self.fb("kube.*", "Match kube.prod.*"), [])
        self.assertEqual(self.fb("app.prod.log", "Match *.log"), [])

    def test_fluent_match_regex_and_unknowns_downgraded(self):
        self.assertEqual(self.fb("kube.app", "Match_Regex ^kube\\."), [])
        self.assertEqual(
            [f.severity for f in self.fb("kube.app", "Match_Regex ^app\\.")] ,
            ["high"])
        # Placeholder Match: effective pattern unknown -> info, not high.
        self.assertEqual(
            [f.severity for f in self.fb("kube.app", "Match ${MATCH}")],
            ["info"])
        # Match_Regex against a wildcard Tag cannot be decided here.
        self.assertEqual(
            [f.severity for f in self.fb("kube.*", "Match_Regex ^app\\.")] ,
            ["info"])

    def test_fluent_rewrite_tag_and_fragments_suppressed(self):
        text = self.FB.format(tag="kube.app", match="Match app.*").replace(
            "[OUTPUT]",
            "[FILTER]\n    Name rewrite_tag\n    Match kube.*\n"
            "    Rule $level ^error$ app.error false\n[OUTPUT]")
        _, findings = audit(text)
        self.assertNotIn("F011", {f.rule for f in findings})
        # No INPUT (fragment) or no Tag: do not guess.
        _, findings = audit("[OUTPUT]\n    Name http\n    Match app.*\n")
        self.assertNotIn("F011", {f.rule for f in findings})
        text = self.FB.format(tag="kube.app", match="Match app.*").replace(
            "    Tag kube.app\n", "")
        _, findings = audit(text)
        self.assertNotIn("F011", {f.rule for f in findings})

    def test_fluent_yaml_routing(self):
        text = """
service:
  storage.path: /tmp/buf
pipeline:
  inputs:
    - name: tail
      path: /var/log/app.log
      tag: kube.app
      db: /tmp/app.db
      storage.type: filesystem
  outputs:
    - name: http
      match: app.*
      retry_limit: false
      storage.total_limit_size: 1G
"""
        _, findings = audit(text)
        hit = [f for f in findings if f.rule == "F011"]
        self.assertEqual([f.severity for f in hit], ["high"])

    VEC_ROUTE = """
[sources.in]
type = "stdin"
[transforms.split]
type = "route"
inputs = ["in"]
{extra}
[transforms.split.route]
errors = '.level == "error"'
[sinks.out]
type = "console"
inputs = {sink_inputs}
encoding.codec = "json"
"""

    def vec_route(self, sink_inputs, extra=""):
        _, findings = audit(self.VEC_ROUTE.format(
            sink_inputs=sink_inputs, extra=extra))
        return [f for f in findings if f.rule == "V013"]

    def test_vector_unmatched_unwired_is_high(self):
        hit = self.vec_route('["split.errors"]')
        self.assertEqual([f.severity for f in hit], ["high"])
        self.assertIn("split._unmatched", hit[0].detail)

    def test_vector_unmatched_wired_or_wildcard_not_flagged(self):
        self.assertEqual(
            self.vec_route('["split.errors", "split._unmatched"]'), [])
        self.assertEqual(self.vec_route('["split.*"]'), [])
        self.assertEqual(self.vec_route('["*"]'), [])

    def test_vector_reroute_unmatched_false_is_info_only(self):
        hit = self.vec_route('["split.errors"]',
                             extra="reroute_unmatched = false")
        self.assertEqual([f.severity for f in hit], ["info"])

    def test_vector_branch_unwired_is_high(self):
        hit = self.vec_route('["split._unmatched"]')
        self.assertEqual([f.severity for f in hit], ["high"])
        self.assertIn("split.errors", hit[0].detail)

    def test_vector_exclusive_route_toml_and_yaml(self):
        toml = """
[sources.in]
type = "stdin"
[transforms.split]
type = "exclusive_route"
inputs = ["in"]
[[transforms.split.routes]]
name = "errors"
condition = '.level == "error"'
[sinks.out]
type = "console"
inputs = ["split.errors"]
encoding.codec = "json"
"""
        _, findings = audit(toml)
        hit = [f for f in findings if f.rule == "V013"]
        self.assertEqual([f.severity for f in hit], ["high"])
        self.assertIn("_unmatched", hit[0].detail)
        yaml = """
sources:
  in:
    type: stdin
transforms:
  split:
    type: exclusive_route
    inputs:
      - in
    routes:
      - name: errors
        condition: '.level == "error"'
sinks:
  out:
    type: console
    inputs:
      - split.errors
      - split._unmatched
    encoding:
      codec: json
"""
        _, findings = audit(yaml)
        self.assertNotIn("V013", {f.rule for f in findings})

    def test_vector_orphan_source_and_dead_transform(self):
        text = """
[sources.used]
type = "stdin"
[sources.orphan]
type = "demo_logs"
format = "json"
[transforms.dead]
type = "remap"
inputs = ["used"]
source = ".x = 1"
[sinks.out]
type = "console"
inputs = ["used"]
encoding.codec = "json"
"""
        _, findings = audit(text)
        hit = {(f.component, f.severity) for f in findings
               if f.rule == "V013"}
        self.assertEqual(hit, {("sources.orphan", "high"),
                               ("transforms.dead", "medium")})

    def test_vector_remap_dropped_unwired_is_high(self):
        text = """
[sources.in]
type = "stdin"
[transforms.parse]
type = "remap"
inputs = ["in"]
source = ". = parse_json!(.message)"
drop_on_error = true
reroute_dropped = true
[sinks.out]
type = "console"
inputs = ["parse"]
encoding.codec = "json"
"""
        _, findings = audit(text)
        hit = [f for f in findings if f.rule == "V013"]
        self.assertEqual([f.severity for f in hit], ["high"])
        self.assertIn("parse.dropped", hit[0].detail)

    def test_vector_fragment_without_sink_single_v013(self):
        # 2026-12-27 policy change (aligns with G001/G002): a
        # destination-less audited set is one explicit V013 high,
        # not silence. Fragment users audit the whole set or
        # suppress with a reason.
        text = """
[sources.in]
type = "stdin"
[transforms.split]
type = "route"
inputs = ["in"]
[transforms.split.route]
errors = '.level == "error"'
"""
        _, findings = audit(text)
        hits = [(f.rule, f.severity) for f in findings
                if f.rule == "V013"]
        self.assertEqual(hits, [("V013", "high")])

    def test_vector_yaml_block_list_inputs_consumed(self):
        # Block-list inputs used to be invisible to the YAML fallback
        # parser, which would have made every producer look orphaned.
        text = """
sources:
  in:
    type: stdin
sinks:
  out:
    type: console
    inputs:
      - in
    encoding:
      codec: json
"""
        _, findings = audit(text)
        self.assertNotIn("V013", {f.rule for f in findings})

    def test_glob_intersection(self):
        from logpipe_audit.audit import _glob_intersects
        self.assertTrue(_glob_intersects("kube.*", "kube.prod.*"))
        self.assertTrue(_glob_intersects("app.*", "*.log"))
        self.assertTrue(_glob_intersects("*", "anything"))
        self.assertTrue(_glob_intersects("a*", "*b"))
        self.assertFalse(_glob_intersects("kube.*", "app.*"))
        self.assertFalse(_glob_intersects("a*b", "a*c"))
        self.assertFalse(_glob_intersects("kube.app", "kube.*.log"))


class TestPrometheusExporter20261222(unittest.TestCase):
    """Official Vector Helm chart default pairs internal_metrics ->
    prometheus_exporter; scrape-type metrics sinks must not fail CI."""

    def test_prometheus_exporter_only_no_high_medium(self):
        text = """
[sources.internal]
type = "internal_metrics"
[sinks.prom]
type = "prometheus_exporter"
inputs = ["internal"]
"""
        _, findings = audit(text)
        self.assertFalse([f for f in findings if f.severity in ("high", "medium")])

    def test_safe_log_sink_plus_prometheus_exporter(self):
        text = """
[sources.in]
type = "stdin"
[sources.internal]
type = "internal_metrics"
[sinks.out]
type = "http"
inputs = ["in"]
uri = "https://example.com"
acknowledgements.enabled = true
buffer.type = "disk"
buffer.max_size = 1073741824
[sinks.prom]
type = "prometheus_exporter"
inputs = ["internal"]
"""
        _, findings = audit(text)
        self.assertFalse([f for f in findings if f.severity in ("high", "medium")])

    def test_risky_log_sink_still_flagged_with_prometheus_exporter(self):
        text = """
[sources.in]
type = "stdin"
[sources.internal]
type = "internal_metrics"
[sinks.out]
type = "http"
inputs = ["in"]
uri = "https://example.com"
[sinks.prom]
type = "prometheus_exporter"
inputs = ["internal"]
"""
        _, findings = audit(text)
        high = {f.rule for f in findings if f.severity == "high"}
        self.assertIn("V001", high)
        self.assertIn("V002", high)


class TestFalsePositiveClasses20261222(unittest.TestCase):
    """Parallel-research handoff: anchor inheritance, statsd,
    fluentbit_metrics, Fluent YAML lowercase keys."""

    def test_yaml_merge_key_inheritance_downgraded(self):
        text = """
sources:
  in:
    type: stdin
sinks:
  base: &base
    type: http
    inputs: ["in"]
    acknowledgements:
      enabled: true
    buffer:
      type: disk
      max_size: 1073741824
  out:
    <<: *base
    inputs: ["in"]
"""
        _, findings = audit(text)
        bad = [f for f in findings if f.severity in ("high", "medium")]
        self.assertFalse(bad, [(f.rule, f.component) for f in bad])

    def test_yaml_anchor_on_buffer_and_alias_sink(self):
        text = """
sources:
  in:
    type: stdin
sinks:
  out: &out
    type: http
    inputs: ["in"]
    acknowledgements:
      enabled: true
    buffer: &buf
      type: disk
      max_size: 1073741824
  out2: *out
"""
        _, findings = audit(text)
        bad = [f for f in findings if f.severity in ("high", "medium")]
        self.assertFalse(bad, [(f.rule, f.component) for f in bad])

    def test_statsd_downgraded_but_remote_write_not(self):
        text = """
[sources.internal]
type = "internal_metrics"
[sinks.sd]
type = "statsd"
inputs = ["internal"]
[sinks.rw]
type = "prometheus_remote_write"
inputs = ["internal"]
"""
        _, findings = audit(text)
        sd = [f for f in findings if f.component == "sinks.sd"]
        rw = [f for f in findings if f.component == "sinks.rw"
              and f.severity == "high"]
        self.assertFalse([f for f in sd if f.severity in ("high", "medium")])
        self.assertTrue(rw)

    def test_secret_reference_placeholder_downgraded(self):
        text = """
sources:
  in:
    type: stdin
sinks:
  out:
    type: http
    inputs: ["in"]
    acknowledgements:
      enabled: "SECRET[ext.ack]"
    buffer:
      type: "SECRET[ext.buf]"
"""
        _, findings = audit(text)
        self.assertFalse([f for f in findings
                          if f.severity in ("high", "medium")])

    def test_fluentbit_metrics_unmatched_is_info(self):
        text = """
[INPUT]
    Name fluentbit_metrics
    Tag internal_metrics
[INPUT]
    Name tail
    Path /var/log/app.log
    Tag app.log
    DB /var/lib/fb.db
    storage.type filesystem
    Skip_Long_Lines On
    Buffer_Max_Size 1M
[OUTPUT]
    Name http
    Match app.*
    Retry_Limit False
"""
        _, findings = audit(text)
        f011 = [f for f in findings if f.rule == "F011"]
        self.assertTrue(f011)
        self.assertTrue(all(f.severity == "info" for f in f011))

    def test_fluent_yaml_lowercase_keys_parsed(self):
        text = """
service:
  storage.path: /var/lib/fluent-bit/storage
pipeline:
  inputs:
    - name: tail
      path: /var/log/app.log
      tag: app.log
      db: /var/lib/fb.db
      storage.type: filesystem
      mem_buf_limit: 15MB
      skip_long_lines: On
      buffer_max_size: 1M
  outputs:
    - name: loki
      match: "*"
      host: loki.internal
      retry_limit: 10
      storage.total_limit_size: 1G
"""
        _, findings = audit(text)
        bad = [f for f in findings if f.severity in ("high", "medium")]
        self.assertFalse(bad, [(f.rule, f.component) for f in bad])


class TestNewRules20261222(unittest.TestCase):
    def test_es_retry_partial_unset_high_explicit_medium(self):
        base = """
[sources.in]
type = "stdin"
[sinks.es]
type = "elasticsearch"
inputs = ["in"]
acknowledgements.enabled = true
buffer.type = "disk"
buffer.max_size = 1073741824
"""
        _, f1 = audit(base)
        v014 = [f for f in f1 if f.rule == "V014"]
        self.assertEqual([f.severity for f in v014], ["high"])
        _, f2 = audit(base + "request_retry_partial = false\n")
        self.assertEqual([f.severity for f in f2 if f.rule == "V014"],
                         ["medium"])
        _, f3 = audit(base + "request_retry_partial = true\n"
                             "id_key = \"id\"\n")
        self.assertFalse([f for f in f3 if f.rule == "V014"])
        _, f4 = audit(base + "request_retry_partial = true\n")
        self.assertEqual([f.severity for f in f4 if f.rule == "V014"],
                         ["low"])

    def test_discovery_interval_vector(self):
        tmpl = """
[sources.kube]
type = "kubernetes_logs"
%s
[sinks.out]
type = "http"
inputs = ["kube"]
acknowledgements.enabled = true
buffer.type = "disk"
buffer.max_size = 1073741824
"""
        _, f1 = audit(tmpl % "")
        self.assertIn("V015", {f.rule for f in f1})
        _, f2 = audit(tmpl % "glob_minimum_cooldown_ms = 1000")
        self.assertNotIn("V015", {f.rule for f in f2})
        # plain file source defaults to 1000ms: no finding when unset
        _, f3 = audit((tmpl % "").replace("kubernetes_logs", "file")
                      + "")
        self.assertNotIn("V015", {f.rule for f in f3})

    def test_discovery_and_long_line_fluent(self):
        text = """
[SERVICE]
    storage.path /var/lib/fluent-bit/storage
[INPUT]
    Name tail
    Path /var/log/containers/*.log
    Tag kube.*
    DB /var/lib/fb.db
    storage.type filesystem
[OUTPUT]
    Name http
    Match *
    Retry_Limit False
    storage.total_limit_size 1G
"""
        _, findings = audit(text)
        rules = {f.rule for f in findings}
        self.assertIn("F012", rules)
        self.assertIn("F013", rules)
        fixed = text.replace("storage.type filesystem",
                             "storage.type filesystem\n"
                             "    Refresh_Interval 1\n"
                             "    Skip_Long_Lines On\n"
                             "    Buffer_Max_Size 1M")
        _, f2 = audit(fixed)
        self.assertFalse({"F012", "F013"} & {f.rule for f in f2})


class TestSession1630(unittest.TestCase):
    """F004 correction, F014 shared DB, F015 Mem_Buf_Limit false
    assurance, V016 remap drop paths. All measured 2026-12-22 against
    Fluent Bit 5.2.2 / Vector 0.64.0 real binaries."""

    FB_HEAD = ("[SERVICE]\n    storage.path /var/lib/fluent-bit/storage\n")
    FB_OUT = ("[OUTPUT]\n    Name http\n    Match *\n"
              "    Retry_Limit False\n    storage.total_limit_size 1G\n")

    def fb(self, inputs):
        return audit(self.FB_HEAD + inputs + self.FB_OUT)[1]

    def test_f004_no_db_default_high(self):
        findings = self.fb(
            "[INPUT]\n    Name tail\n    Path /var/log/app.log\n"
            "    storage.type filesystem\n    Skip_Long_Lines On\n"
            "    Buffer_Max_Size 1M\n")
        f004 = [f for f in findings if f.rule == "F004"]
        self.assertEqual([f.severity for f in f004], ["high"])
        self.assertIn("停止中", f004[0].title)

    def test_f004_no_db_read_from_head_medium(self):
        findings = self.fb(
            "[INPUT]\n    Name tail\n    Path /var/log/app.log\n"
            "    Read_From_Head On\n"
            "    storage.type filesystem\n    Skip_Long_Lines On\n"
            "    Buffer_Max_Size 1M\n")
        f004 = [f for f in findings if f.rule == "F004"]
        self.assertEqual([f.severity for f in f004], ["medium"])
        self.assertIn("重複", f004[0].title)

    def test_f014_shared_db_high_unique_ok(self):
        tail = ("[INPUT]\n    Name tail\n    Path /var/log/%s.log\n"
                "    DB %s\n    storage.type filesystem\n"
                "    Skip_Long_Lines On\n    Buffer_Max_Size 1M\n")
        shared = self.fb(tail % ("a", "/var/lib/shared.db")
                         + tail % ("b", "/var/lib/shared.db"))
        f014 = [f for f in shared if f.rule == "F014"]
        self.assertEqual([f.severity for f in f014], ["high"])
        unique = self.fb(tail % ("a", "/var/lib/a.db")
                         + tail % ("b", "/var/lib/b.db"))
        self.assertFalse([f for f in unique if f.rule == "F014"])
        placeholder = self.fb(tail % ("a", "${DB_PATH}")
                              + tail % ("b", "${DB_PATH}"))
        f014p = [f for f in placeholder if f.rule == "F014"]
        self.assertEqual([f.severity for f in f014p], ["info"])

    def test_f015_mem_buf_limit_placement(self):
        findings = self.fb(
            "[INPUT]\n    Name tail\n    Path /var/log/app.log\n"
            "    DB /var/lib/fb.db\n    Mem_Buf_Limit 10MB\n"
            "    storage.type filesystem\n    Skip_Long_Lines On\n"
            "    Buffer_Max_Size 1M\n")
        f015 = [f for f in findings if f.rule == "F015"]
        self.assertEqual([f.severity for f in f015], ["low"])
        # memory input: Mem_Buf_Limit is the real control, no F015
        mem = self.fb(
            "[INPUT]\n    Name tail\n    Path /var/log/app.log\n"
            "    DB /var/lib/fb.db\n    Mem_Buf_Limit 10MB\n"
            "    Skip_Long_Lines On\n    Buffer_Max_Size 1M\n")
        self.assertFalse([f for f in mem if f.rule == "F015"])
        # OUTPUT side: input-only setting, startup error (measured)
        out = audit(self.FB_HEAD
                    + "[INPUT]\n    Name tail\n    Path /var/log/app.log\n"
                      "    DB /var/lib/fb.db\n"
                      "    storage.type filesystem\n"
                      "    Skip_Long_Lines On\n    Buffer_Max_Size 1M\n"
                    + "[OUTPUT]\n    Name http\n    Match *\n"
                      "    Retry_Limit False\n    Mem_Buf_Limit 5MB\n")[1]
        f015o = [f for f in out if f.rule == "F015"]
        self.assertEqual([f.severity for f in f015o], ["medium"])

    def vec_remap(self, extra="", source=". = parse_json!(.message)",
                  sink_inputs='"parse"'):
        text = f"""
[sources.in]
type = "stdin"
[transforms.parse]
type = "remap"
inputs = ["in"]
source = '{source}'
{extra}
[sinks.out]
type = "http"
inputs = [{sink_inputs}]
acknowledgements.enabled = true
buffer.type = "disk"
buffer.max_size = 1073741824
"""
        return audit(text)[1]

    def test_v016_drop_on_error_medium(self):
        findings = self.vec_remap("drop_on_error = true")
        v016 = [f for f in findings if f.rule == "V016"]
        self.assertEqual([f.severity for f in v016], ["medium"])

    def test_v016_fallible_default_is_info_not_loss(self):
        findings = self.vec_remap()
        v016 = [f for f in findings if f.rule == "V016"]
        self.assertEqual([f.severity for f in v016], ["info"])

    def test_v016_abort_default_low_explicit_false_none(self):
        src = 'if .message == "x" { abort }'
        findings = self.vec_remap(source=src)
        v016 = [f for f in findings if f.rule == "V016"]
        self.assertEqual([f.severity for f in v016], ["low"])
        findings2 = self.vec_remap("drop_on_abort = false", source=src)
        self.assertFalse([f for f in findings2 if f.rule == "V016"])

    def test_v016_dlq_wired_none_unwired_is_v013(self):
        wired = self.vec_remap(
            "drop_on_error = true\nreroute_dropped = true",
            sink_inputs='"parse", "parse.dropped"')
        self.assertFalse([f for f in wired if f.rule == "V016"])
        self.assertFalse([f for f in wired if f.rule == "V013"])
        unwired = self.vec_remap(
            "drop_on_error = true\nreroute_dropped = true")
        self.assertFalse([f for f in unwired if f.rule == "V016"])
        v013 = [f for f in unwired if f.rule == "V013"]
        self.assertTrue(any(f.severity == "high" for f in v013))


class TestSarif(unittest.TestCase):
    def _log(self):
        from logpipe_audit.sarif import to_sarif
        _, findings = audit((EXAMPLES / "vector-risky.toml").read_text())
        return findings, to_sarif(findings, ["vector-risky.toml"], "vector")

    def test_sarif_structure(self):
        findings, log = self._log()
        self.assertEqual(log["version"], "2.1.0")
        run = log["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "logpipe-audit")
        self.assertEqual(len(run["results"]), len(findings))
        rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        self.assertEqual(rule_ids, {f.rule for f in findings})
        for r in run["results"]:
            self.assertIn(r["ruleId"], rule_ids)
            loc = r["locations"][0]["physicalLocation"]
            self.assertEqual(loc["artifactLocation"]["uri"],
                             "vector-risky.toml")
            self.assertGreaterEqual(loc["region"]["startLine"], 1)
            self.assertTrue(r["partialFingerprints"]["logpipe-audit/v1"])

    def test_sarif_levels_and_fingerprint_stability(self):
        from logpipe_audit.audit import Finding
        from logpipe_audit.sarif import to_sarif
        fs = [Finding("V001", sev, "t", "d", "fix",
                      source="https://example.com/", component="sinks.x")
              for sev in ("high", "medium", "low", "info")]
        log = to_sarif(fs, ["a.toml"], "vector")
        levels = [r["level"] for r in log["runs"][0]["results"]]
        self.assertEqual(levels, ["error", "warning", "note", "note"])
        # Same input -> same fingerprint (host-side dedup across runs).
        again = to_sarif(fs, ["a.toml"], "vector")
        fp = lambda lg: [r["partialFingerprints"]["logpipe-audit/v1"]
                         for r in lg["runs"][0]["results"]]
        self.assertEqual(fp(log), fp(again))
        rule = log["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertEqual(rule["helpUri"], "https://example.com/")

    def test_sarif_absolute_path_relativized_and_encoded(self):
        # CI commonly passes absolute paths; GitHub code scanning maps
        # alerts by repo-relative uri, and a raw space is not a URI.
        from pathlib import Path as _Path
        from logpipe_audit.audit import Finding
        from logpipe_audit.sarif import to_sarif
        fs = [Finding("V001", "high", "t", "d", "fix",
                      source="https://example.com/", component="sinks.x")]
        abs_path = _Path.cwd() / "config dir" / "vector.yaml"
        log = to_sarif(fs, [str(abs_path)], "vector")
        uri = (log["runs"][0]["results"][0]["locations"][0]
               ["physicalLocation"]["artifactLocation"]["uri"])
        self.assertFalse(uri.startswith("/"))
        self.assertTrue(uri.endswith("config%20dir/vector.yaml"))
        driver = log["runs"][0]["tool"]["driver"]
        self.assertEqual(
            driver["informationUri"],
            "https://github.com/minato-works/logpipe-audit")

    def test_sarif_mixed_files_anchor_to_originating_file(self):
        # Regression (2026-12-30): a mixed Vector + Fluent Bit audit
        # anchored every SARIF result (and errorformat line) to the
        # first argument, so GitHub code scanning alerts for the
        # second file pointed at the wrong file; a directory audit
        # anchored to the directory itself.
        from logpipe_audit.sarif import to_sarif
        vec = str(EXAMPLES / "vector-risky.toml")
        flu = str(EXAMPLES / "fluent-bit-risky.conf")
        kind, findings = audit_files([vec, flu])
        self.assertEqual(kind, "mixed")
        self.assertTrue(findings)
        self.assertTrue(all(f.file in (vec, flu) for f in findings))
        log = to_sarif(findings, [vec, flu], kind)
        uris = {r["locations"][0]["physicalLocation"]
                ["artifactLocation"]["uri"]
                for r in log["runs"][0]["results"]}
        self.assertTrue(any(u.endswith("vector-risky.toml")
                            for u in uris))
        self.assertTrue(any(u.endswith("fluent-bit-risky.conf")
                            for u in uris))
        # Same rule+component in two files must not share a
        # fingerprint now that the uri differs per finding.
        fps = [r["partialFingerprints"]["logpipe-audit/v1"]
               for r in log["runs"][0]["results"]]
        self.assertEqual(len(fps), len(findings))

    def test_sarif_empty_findings(self):
        from logpipe_audit.sarif import to_sarif
        log = to_sarif([], ["safe.toml"], "vector")
        self.assertEqual(log["runs"][0]["results"], [])
        self.assertEqual(log["runs"][0]["tool"]["driver"]["rules"], [])

    def test_cli_sarif_flag_and_format(self):
        import contextlib
        import io
        import json as _json
        from logpipe_audit.cli import main
        for extra in (["--sarif"], ["--format", "sarif"]):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main(["audit", str(EXAMPLES / "vector-risky.toml")]
                          + extra)
            self.assertEqual(rc, 1)  # high findings still fail CI
            self.assertEqual(_json.loads(buf.getvalue())["version"],
                             "2.1.0")


class TestF016TotalLimit(unittest.TestCase):
    def _out(self, extra, name="http"):
        text = ("[SERVICE]\n    storage.path /var/lib/flb\n"
                "[INPUT]\n    Name tail\n    Path /var/log/app.log\n"
                "    DB /var/lib/flb/app.db\n"
                "    storage.type filesystem\n"
                "    Skip_Long_Lines On\n"
                "[OUTPUT]\n    Name " + name + "\n    Match *\n"
                "    Retry_Limit False\n" + extra)
        _, findings = audit(text)
        return [f for f in findings if f.rule == "F016"]

    def test_normal_limit_is_info_policy_note(self):
        got = self._out("    storage.total_limit_size 1G\n")
        self.assertEqual([f.severity for f in got], ["info"])

    def test_tiny_limit_is_medium(self):
        got = self._out("    storage.total_limit_size 2M\n")
        self.assertEqual([f.severity for f in got], ["medium"])

    def test_s3_total_limit_is_false_assurance(self):
        got = self._out("    storage.total_limit_size 1G\n", name="s3")
        self.assertEqual([f.severity for f in got], ["medium"])
        got2 = self._out("    storage.total_limit_size 1G\n"
                         "    store_dir_limit_size 1G\n", name="s3")
        self.assertEqual([f.severity for f in got2], ["info"])

    def test_no_limit_no_f016(self):
        self.assertEqual(self._out(""), [])


class TestF017Emitter(unittest.TestCase):
    BASE = ("[SERVICE]\n    storage.path /var/lib/flb\n"
            "[INPUT]\n    Name tail\n    Path /var/log/app.log\n"
            "    DB /var/lib/flb/app.db\n    storage.type filesystem\n"
            "    Skip_Long_Lines On\n"
            "[OUTPUT]\n    Name http\n    Match *\n    Retry_Limit False\n")

    def _f017(self, text):
        _, findings = audit(text)
        return [f for f in findings if f.rule == "F017"]

    def test_rewrite_tag_memory_emitter_medium_when_filesystem(self):
        got = self._f017(self.BASE + "[FILTER]\n    Name rewrite_tag\n"
                         "    Match app.*\n    Rule $msg ^x$ newtag false\n")
        self.assertEqual([f.severity for f in got], ["medium"])

    def test_rewrite_tag_filesystem_emitter_clean(self):
        got = self._f017(self.BASE + "[FILTER]\n    Name rewrite_tag\n"
                         "    Match app.*\n"
                         "    Emitter_Storage.type filesystem\n")
        self.assertEqual(got, [])

    def test_multiline_needs_explicit_buffer(self):
        # Buffer default measured ON on 5.2.2 (2026-12-24 02:30):
        # unset multiline uses the emitter too; explicit off skips.
        got = self._f017(
            self.BASE + "[FILTER]\n    Name multiline\n    Match *\n")
        self.assertEqual([f.severity for f in got], ["medium"])
        self.assertEqual(self._f017(
            self.BASE + "[FILTER]\n    Name multiline\n    Match *\n"
            "    Buffer Off\n"), [])
        got = self._f017(self.BASE + "[FILTER]\n    Name multiline\n"
                         "    Match *\n    Buffer On\n")
        self.assertEqual([f.severity for f in got], ["medium"])

    def test_yaml_rewrite_tag(self):
        text = ("service:\n  storage.path: /var/lib/flb\n"
                "pipeline:\n  inputs:\n    - name: tail\n"
                "      path: /var/log/app.log\n      db: /var/lib/flb/a.db\n"
                "      storage.type: filesystem\n      skip_long_lines: on\n"
                "  filters:\n    - name: rewrite_tag\n      match: app.*\n"
                "  outputs:\n    - name: http\n      match: '*'\n"
                "      retry_limit: false\n")
        self.assertEqual([f.severity for f in self._f017(text)], ["medium"])


class TestF018Grace(unittest.TestCase):
    def _f018(self, grace_line):
        text = ("[SERVICE]\n    storage.path /var/lib/flb\n" + grace_line +
                "[INPUT]\n    Name tail\n    Path /var/log/app.log\n"
                "    DB /var/lib/flb/app.db\n    storage.type filesystem\n"
                "    Skip_Long_Lines On\n"
                "[OUTPUT]\n    Name http\n    Match *\n"
                "    Retry_Limit False\n")
        _, findings = audit(text)
        return [f for f in findings if f.rule == "F018"]

    def test_grace_0_and_1_medium_2_low(self):
        self.assertEqual([f.severity for f in self._f018("    Grace 0\n")],
                         ["medium"])
        self.assertEqual([f.severity for f in self._f018("    Grace 1\n")],
                         ["medium"])
        self.assertEqual([f.severity for f in self._f018("    Grace 2\n")],
                         ["low"])

    def test_default_and_large_grace_clean(self):
        self.assertEqual(self._f018(""), [])
        self.assertEqual(self._f018("    Grace 30\n"), [])


class TestV017RetryWindow(unittest.TestCase):
    def _v017(self, sink_extra):
        text = ("sources:\n  in:\n    type: http_server\n"
                "sinks:\n  out:\n    type: http\n    inputs: [in]\n"
                "    uri: http://example.invalid/\n"
                "    acknowledgements:\n      enabled: true\n"
                "    buffer:\n      type: disk\n"
                "      max_size: 2147483648\n      when_full: block\n"
                + sink_extra)
        _, findings = audit(text)
        return [f for f in findings if f.rule == "V017"]

    def test_strategy_none_high(self):
        got = self._v017("    retry_strategy:\n      type: none\n")
        self.assertEqual([f.severity for f in got], ["high"])

    def test_attempts_window_severity(self):
        self.assertEqual([f.severity for f in self._v017(
            "    request:\n      retry_attempts: 2\n")], ["high"])
        self.assertEqual([f.severity for f in self._v017(
            "    request:\n      retry_attempts: 5\n")], ["medium"])
        self.assertEqual(self._v017(
            "    request:\n      retry_attempts: 100\n"), [])
        self.assertEqual(self._v017(""), [])

    def test_ignored_request_strategy_low(self):
        got = self._v017("    request:\n      retry_strategy:\n"
                         "        type: none\n")
        self.assertEqual([f.severity for f in got], ["low"])


class TestF019F020(unittest.TestCase):
    BASE = ("[SERVICE]\n    storage.path /var/lib/flb\n"
            "[INPUT]\n    Name tail\n    Path /var/log/app.log\n"
            "    DB /var/lib/flb/app.db\n    storage.type filesystem\n"
            "    Skip_Long_Lines On\n"
            "[OUTPUT]\n    Name http\n    Match *\n"
            "    Retry_Limit False\n    storage.total_limit_size 1G\n")

    def _rules(self, text, rule):
        _, findings = audit(text)
        return [f for f in findings if f.rule == rule]

    def test_f019_info_by_default_clean_when_on(self):
        self.assertEqual([f.severity for f in
                          self._rules(self.BASE, "F019")], ["info"])
        on = self.BASE.replace(
            "storage.path /var/lib/flb\n",
            "storage.path /var/lib/flb\n"
            "    storage.backlog.flush_on_shutdown On\n")
        self.assertEqual(self._rules(on, "F019"), [])

    def test_f019_not_for_memory_or_stdout_only(self):
        mem = self.BASE.replace("storage.type filesystem",
                                "storage.type memory")
        self.assertEqual(self._rules(mem, "F019"), [])
        stdout = self.BASE.replace("Name http", "Name stdout")
        self.assertEqual(self._rules(stdout, "F019"), [])

    def test_f020_low_for_unlimited_retry_default_cap(self):
        got = self._rules(self.BASE, "F020")
        self.assertEqual([f.severity for f in got], ["low"])
        self.assertIn("33", got[0].detail)

    def test_f020_clean_with_small_cap_or_small_retry_limit(self):
        capped = self.BASE.replace(
            "storage.path /var/lib/flb\n",
            "storage.path /var/lib/flb\n    scheduler.cap 60\n")
        self.assertEqual(self._rules(capped, "F020"), [])
        small = self.BASE.replace("Retry_Limit False", "Retry_Limit 3")
        self.assertEqual(self._rules(small, "F020"), [])
        nine = self.BASE.replace("Retry_Limit False", "Retry_Limit 9")
        self.assertEqual([f.severity for f in
                          self._rules(nine, "F020")], ["low"])


class TestV018TemplateFields(unittest.TestCase):
    BASE = ("sources:\n  in:\n    type: file\n"
            "    include: [\"/var/log/app.log\"]\n%s"
            "sinks:\n  out:\n    type: file\n    inputs: [%s]\n"
            "    path: \"/tmp/{{ tenant }}.log\"\n"
            "    encoding:\n      codec: json\n")

    def _v018(self, text):
        _, findings = audit(text)
        return [f for f in findings if f.rule == "V018"]

    def test_unassigned_field_high(self):
        got = self._v018(self.BASE % ("", "in"))
        self.assertEqual([f.severity for f in got], ["high"])

    def test_yaml_block_scalar_assignment_is_clean(self):
        # Regression: `source: |` bodies were invisible to the parser.
        text = self.BASE % (
            "transforms:\n  enrich:\n    type: remap\n"
            "    inputs: [in]\n    source: |\n"
            "      .tenant = \"acme\"\n", "enrich")
        self.assertEqual(self._v018(text), [])

    def test_conditional_assignment_medium_guard_clean(self):
        cond = self.BASE % (
            "transforms:\n  enrich:\n    type: remap\n"
            "    inputs: [in]\n    source: |\n"
            "      if .level == \"error\" {\n"
            "        .tenant = \"acme\"\n      }\n", "enrich")
        self.assertEqual([f.severity for f in self._v018(cond)],
                         ["medium"])
        guard = self.BASE % (
            "transforms:\n  enrich:\n    type: remap\n"
            "    inputs: [in]\n    source: |\n"
            "      if !exists(.tenant) {\n"
            "        .tenant = \"unknown\"\n      }\n", "enrich")
        self.assertEqual(self._v018(guard), [])

    def test_payload_parse_low_standard_and_helm_clean(self):
        payload = self.BASE % (
            "transforms:\n  enrich:\n    type: remap\n"
            "    inputs: [in]\n    source: |\n"
            "      . = parse_json!(.message)\n", "enrich")
        self.assertEqual([f.severity for f in self._v018(payload)],
                         ["low"])
        self.assertEqual(self._v018(
            (self.BASE % ("", "in")).replace("{{ tenant }}",
                                             "{{ host }}")), [])
        self.assertEqual(self._v018(
            (self.BASE % ("", "in")).replace("{{ tenant }}",
                                             "{{ .Values.tenant }}")),
            [])
        self.assertEqual(self._v018(
            (self.BASE % ("", "in")).replace("{{ tenant }}",
                                             "%Y-%m-%d")), [])

    def test_loki_label_degrades_not_drops(self):
        text = ("sources:\n  in:\n    type: file\n"
                "    include: [\"/var/log/app.log\"]\n"
                "sinks:\n  out:\n    type: loki\n    inputs: [in]\n"
                "    endpoint: http://example.invalid\n"
                "    labels:\n      app: \"{{ app }}\"\n"
                "      host: \"{{ host }}\"\n")
        got = self._v018(text)
        self.assertEqual([f.severity for f in got], ["medium"])
        self.assertIn("ラベルだけが省略", got[0].detail)

    def test_journald_standard_fields_clean(self):
        # Measured Vector 0.64.0: journald events always carry
        # host/message/timestamp/source_type (2026-12-28 corpus).
        text = ("sources:\n  j:\n    type: journald\n"
                "sinks:\n  out:\n    type: loki\n    inputs: [j]\n"
                "    endpoint: http://example.invalid\n"
                "    labels:\n      host: \"{{ host }}\"\n")
        self.assertEqual(self._v018(text), [])

    def test_aggregator_unknown_upstream_medium(self):
        text = (self.BASE % ("", "in")).replace(
            "type: file\n    include: [\"/var/log/app.log\"]",
            "type: vector\n    address: 0.0.0.0:6000")
        self.assertEqual([f.severity for f in self._v018(text)],
                         ["medium"])

    def test_yaml_block_scalar_abort_visible_to_v016(self):
        text = ("sources:\n  in:\n    type: file\n"
                "    include: [\"/var/log/app.log\"]\n"
                "transforms:\n  f:\n    type: remap\n"
                "    inputs: [in]\n    source: |\n"
                "      if .level == \"debug\" {\n        abort\n"
                "      }\n"
                "sinks:\n  out:\n    type: console\n"
                "    inputs: [f]\n    encoding:\n      codec: json\n")
        _, findings = audit(text)
        self.assertIn("V016", {f.rule for f in findings})

    def test_f017_keep_true_downgrades(self):
        text = ("[SERVICE]\n    storage.path /var/lib/flb\n"
                "[INPUT]\n    Name tail\n    Path /var/log/a.log\n"
                "    DB /var/lib/flb/a.db\n"
                "    storage.type filesystem\n"
                "    Skip_Long_Lines On\n"
                "[FILTER]\n    Name rewrite_tag\n    Match *\n"
                "    Rule $log ^.*Error.* INC true\n"
                "[OUTPUT]\n    Name http\n    Match *\n"
                "    Retry_Limit False\n"
                "    storage.total_limit_size 1G\n")
        _, findings = audit(text)
        got = [f for f in findings if f.rule == "F017"]
        self.assertEqual([f.severity for f in got], ["low"])


class TestV019F021DiscardTransforms(unittest.TestCase):
    def _rules(self, text, rule):
        _, findings = audit(text)
        return [f for f in findings if f.rule == rule]

    def test_sample_extreme_only(self):
        tpl = ("sources:\n  in: {type: stdin}\ntransforms:\n  sa:\n"
               "    type: sample\n    inputs: [in]\n    ratio: %s\n"
               "sinks:\n  out: {type: console, inputs: [sa], "
               "encoding: {codec: json}}\n")
        self.assertEqual([f.severity for f in
                          self._rules(tpl % "0.001", "V019")],
                         ["medium"])
        self.assertEqual(self._rules(tpl % "0.1", "V019"), [])

    def test_dedupe_match_low_default_clean(self):
        text = ("sources:\n  in: {type: stdin}\ntransforms:\n  dd:\n"
                "    type: dedupe\n    inputs: [in]\n    fields:\n"
                "      match: [tenant]\n"
                "sinks:\n  out: {type: console, inputs: [dd], "
                "encoding: {codec: json}}\n")
        self.assertEqual([f.severity for f in
                          self._rules(text, "V019")], ["low"])
        self.assertEqual(self._rules(
            text.replace("    fields:\n      match: [tenant]\n", ""),
            "V019"), [])

    def test_grep_log_after_keep_log_off(self):
        base = ("[SERVICE]\n    storage.path /var/lib/flb\n"
                "[INPUT]\n    Name tail\n"
                "    Path /var/log/containers/a.log\n"
                "    DB /var/lib/flb/a.db\n"
                "    storage.type filesystem\n"
                "    Skip_Long_Lines On\n%s"
                "[OUTPUT]\n    Name http\n    Match *\n"
                "    Retry_Limit False\n"
                "    storage.total_limit_size 1G\n")
        k8s = ("[FILTER]\n    Name kubernetes\n    Match kube.*\n"
               "    Merge_Log On\n    Keep_Log Off\n")
        grep = ("[FILTER]\n    Name grep\n    Match kube.*\n"
                "    Regex log error\n")
        self.assertEqual([f.severity for f in
                          self._rules(base % (k8s + grep), "F021")],
                         ["medium"])
        self.assertEqual(self._rules(base % (grep + k8s), "F021"), [])


class TestSuppressions(unittest.TestCase):
    CFG = ("suppressions:\n"
           "  - rule: F016\n"
           "    component: OUTPUT http\n"
           "    reason: \"1G is the documented discard policy\"\n"
           "    expires: 2999-01-01\n")

    def test_parse_and_match_component_prefix(self):
        from logpipe_audit.audit import Finding
        from logpipe_audit.suppress import (apply_suppressions,
                                        parse_suppressions)
        sups = parse_suppressions(self.CFG)
        f = Finding("F016", "info", "t", "d", "fix",
                    component="OUTPUT http (Match *)")
        other = Finding("F016", "info", "t", "d", "fix",
                        component="OUTPUT es (Match *)")
        kept, suppressed, warnings = apply_suppressions(
            [f, other], sups)
        self.assertEqual(kept, [other])
        self.assertEqual([x[0] for x in suppressed], [f])
        self.assertEqual(warnings, [])

    def test_reason_required_and_unknown_rule_is_error(self):
        from logpipe_audit.suppress import (SuppressionError,
                                        parse_suppressions)
        with self.assertRaises(SuppressionError):
            parse_suppressions("suppressions:\n  - rule: F016\n")
        with self.assertRaises(SuppressionError):
            parse_suppressions(
                "suppressions:\n  - rule: X999\n    reason: typo\n")
        with self.assertRaises(SuppressionError):
            parse_suppressions(
                "suppressions:\n  - rule: F016\n    reason: r\n"
                "    expires: next-year\n")

    def test_expired_and_unused_warn(self):
        import datetime
        from logpipe_audit.audit import Finding
        from logpipe_audit.suppress import (apply_suppressions,
                                        parse_suppressions)
        sups = parse_suppressions(
            "suppressions:\n"
            "  - rule: F016\n    reason: old\n"
            "    expires: 2020-01-01\n"
            "  - rule: V012\n    reason: stale\n")
        f = Finding("F016", "info", "t", "d", "fix",
                    component="OUTPUT http (Match *)")
        kept, suppressed, warnings = apply_suppressions(
            [f], sups, today=datetime.date(2026, 12, 22))
        self.assertEqual(kept, [f])  # expired: finding is back
        self.assertEqual(suppressed, [])
        self.assertEqual(len(warnings), 2)

    def test_cli_suppression_exit_code_and_json(self):
        import contextlib
        import io
        import json as _json
        import tempfile
        from pathlib import Path as _P
        from logpipe_audit.cli import main
        with tempfile.TemporaryDirectory() as td:
            cfg = _P(td) / ".logpipe-audit.yaml"
            # Suppress every high rule in vector-risky.toml by rule.
            _, findings = audit(
                (EXAMPLES / "vector-risky.toml").read_text())
            highs = sorted({f.rule for f in findings
                            if f.severity == "high"})
            cfg.write_text("suppressions:\n" + "".join(
                f"  - rule: {r}\n    reason: accepted for test\n"
                for r in highs))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = main(["audit", str(EXAMPLES / "vector-risky.toml"),
                           "--config", str(cfg), "--json"])
            self.assertEqual(rc, 0)
            out = _json.loads(buf.getvalue())
            self.assertFalse([f for f in out["findings"]
                              if f["severity"] == "high"])
            self.assertTrue(out["suppressed"])
            self.assertTrue(all(s["suppression_reason"]
                                for s in out["suppressed"]))

    def test_parse_and_tolerance_errors_english(self):
        # --lang en must not leak Japanese through error paths:
        # suppression-config parse errors and tolerance errors.
        import re as _re
        import tempfile
        from pathlib import Path as _P
        from logpipe_audit.suppress import (SuppressionError,
                                        parse_suppressions)
        kana = _re.compile(r"[\u3040-\u30ff\u4e00-\u9fff]")
        bad = [
            "suppressions:\n  - rule: F016\n",
            "suppressions:\n  - rule: X999\n    reason: typo\n",
            "suppressions:\n  - rule: F016\n    bogus: x\n"
            "    reason: r\n",
            "suppressions:\n  - rule: F016\n    reason: r\n"
            "    expires: next-year\n",
            "bogus:\n",
            "- rule: F016\n",
        ]
        for text in bad:
            with self.assertRaises(SuppressionError) as cm:
                parse_suppressions(text, lang="en")
            self.assertIsNone(kana.search(str(cm.exception)),
                              str(cm.exception))
        with self.assertRaises(SuppressionError) as cm:
            parse_suppressions(bad[0])  # default stays Japanese
        self.assertIsNotNone(kana.search(str(cm.exception)))
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(FileNotFoundError) as cm:
                tolerance_files([str(_P(td) / "nope.yaml")],
                                1024**2, lang="en")
            self.assertIn("not found", str(cm.exception))
            self.assertIsNone(kana.search(str(cm.exception)))
        with self.assertRaises(ValueError) as cm:
            tolerance("hello\n", 1024**2, lang="en")
        self.assertIsNone(kana.search(str(cm.exception)))
        with self.assertRaises(ValueError) as cm:
            tolerance("[sources.in]\ntype = \"stdin\"\n",
                      1024**2, "vector", lang="en")
        self.assertIn("no destination", str(cm.exception))

    def test_cli_bad_config_exit_2(self):
        import contextlib
        import io
        import tempfile
        from pathlib import Path as _P
        from logpipe_audit.cli import main
        with tempfile.TemporaryDirectory() as td:
            cfg = _P(td) / "bad.yaml"
            cfg.write_text("suppressions:\n  - rule: F016\n")
            with contextlib.redirect_stderr(io.StringIO()):
                rc = main(["audit", str(EXAMPLES / "vector-risky.toml"),
                           "--config", str(cfg)])
            self.assertEqual(rc, 2)


class TestCandidate13AndHelmDefaults20261222(unittest.TestCase):
    """21:30 session: candidate-13 presentation rules + Aggregator
    Helm-chart default false-positive check (real chart templates,
    chart 0.65.0 / appVersion 0.64.0: every default source is wired
    to the console or prometheus_exporter sink, so V013 must not
    fire and no high/medium may appear)."""

    AGGREGATOR_DEFAULT = """
sources:
  datadog_agent:
    type: datadog_agent
    address: 0.0.0.0:8282
  fluent:
    type: fluent
    address: 0.0.0.0:24224
  logstash:
    type: logstash
    address: 0.0.0.0:5044
  splunk_hec:
    type: splunk_hec
    address: 0.0.0.0:8080
  statsd:
    type: statsd
    address: 0.0.0.0:8125
    mode: tcp
  syslog:
    type: syslog
    address: 0.0.0.0:9000
    mode: tcp
  vector:
    type: vector
    address: 0.0.0.0:6000
    version: "2"
  internal_metrics:
    type: internal_metrics
sinks:
  stdout:
    type: console
    inputs: [datadog_agent, fluent, logstash, splunk_hec, statsd, syslog, vector]
    encoding:
      codec: json
  prom_exporter:
    type: prometheus_exporter
    inputs: [internal_metrics]
    address: 0.0.0.0:9090
"""

    AGENT_DEFAULT = """
sources:
  kubernetes_logs:
    type: kubernetes_logs
    glob_minimum_cooldown_ms: 1000
  host_metrics:
    type: host_metrics
  internal_metrics:
    type: internal_metrics
sinks:
  stdout:
    type: console
    inputs: [kubernetes_logs]
    encoding:
      codec: json
  prom_exporter:
    type: prometheus_exporter
    inputs: [host_metrics, internal_metrics]
    address: 0.0.0.0:9090
"""

    def test_aggregator_default_no_v013_no_high_medium(self):
        _, findings = audit(self.AGGREGATOR_DEFAULT)
        self.assertNotIn("V013", {f.rule for f in findings})
        self.assertFalse([f for f in findings
                          if f.severity in ("high", "medium")],
                         [(f.rule, f.severity, f.component)
                          for f in findings])

    def test_agent_default_no_v013(self):
        _, findings = audit(self.AGENT_DEFAULT)
        self.assertNotIn("V013", {f.rule for f in findings})

    def test_kafka_acks_zero_medium_toml_and_yaml(self):
        toml = """
[sources.in]
type = "demo_logs"
format = "json"
[sinks.out]
type = "kafka"
inputs = ["in"]
bootstrap_servers = "127.0.0.1:9092"
topic = "t"
encoding.codec = "json"
acknowledgements.enabled = true
[sinks.out.buffer]
type = "disk"
max_size = 2147483648
[sinks.out.librdkafka_options]
acks = "0"
"message.timeout.ms" = "5000"
"""
        _, findings = audit(toml)
        v020 = [f for f in findings if f.rule == "V020"]
        # acks=0 + acknowledgements.enabled=true: high
        # (false end-to-end guarantee, 2026-12-26 10:30)
        self.assertEqual({f.severity for f in v020}, {"high", "low"})
        yaml = """
sources:
  in:
    type: demo_logs
    format: json
sinks:
  out:
    type: kafka
    inputs: [in]
    bootstrap_servers: 127.0.0.1:9092
    topic: t
    librdkafka_options:
      acks: "0"
      "message.timeout.ms": "5000"
"""
        _, findings = audit(yaml)
        self.assertIn("V020", {f.rule for f in findings})

    def test_kafka_acks_all_clean_acks_one_info(self):
        base = """
sources:
  in:
    type: demo_logs
    format: json
sinks:
  out:
    type: kafka
    inputs: [in]
    bootstrap_servers: 127.0.0.1:9092
    topic: t
    librdkafka_options:
      acks: "%s"
"""
        _, findings = audit(base % "all")
        self.assertNotIn("V020", {f.rule for f in findings})
        _, findings = audit(base % "1")
        v020 = [f for f in findings if f.rule == "V020"]
        self.assertEqual([f.severity for f in v020], ["info"])

    def test_loki_drop_low_deny_medium_accept_clean(self):
        base = """
sources:
  in:
    type: demo_logs
    format: json
sinks:
  out:
    type: loki
    inputs: [in]
    endpoint: http://127.0.0.1:3100
    out_of_order_action: %s
    labels:
      job: x
"""
        for value, severity in (("drop", "low"), ("deny", "medium")):
            _, findings = audit(base % value)
            v021 = [f for f in findings if f.rule == "V021"]
            self.assertEqual([f.severity for f in v021], [severity], value)
        for value in ("accept", "rewrite_timestamp"):
            _, findings = audit(base % value)
            self.assertNotIn("V021", {f.rule for f in findings}, value)

    def test_log_level_off_low_error_info_info_clean(self):
        base = "[SERVICE]\n    Log_Level %s\n[INPUT]\n    Name tail\n" \
               "    Path /var/log/app.log\n    DB /tmp/x.db\n" \
               "    storage.type filesystem\n    Skip_Long_Lines On\n" \
               "    Buffer_Max_Size 1M\n[OUTPUT]\n    Name stdout\n" \
               "    Match *\n"
        for value, severity in (("off", "low"), ("error", "info")):
            _, findings = audit(base % value)
            f022 = [f for f in findings if f.rule == "F022"]
            self.assertEqual([f.severity for f in f022], [severity], value)
        _, findings = audit(base % "info")
        self.assertNotIn("F022", {f.rule for f in findings})

    def test_ignore_older_thresholds(self):
        base = "[INPUT]\n    Name tail\n    Path /var/log/app.log\n" \
               "    DB /tmp/x.db\n    Ignore_Older %s\n%s" \
               "[OUTPUT]\n    Name stdout\n    Match *\n"
        cases = (("60", "", "medium"), ("30m", "", "low"),
                 ("30m", "    ignore_active_older_files true\n", "medium"),
                 ("1d", "", None), ("2h", "", None))
        for value, extra, severity in cases:
            _, findings = audit(base % (value, extra))
            f023 = [f for f in findings if f.rule == "F023"]
            if severity is None:
                self.assertFalse(f023, value)
            else:
                self.assertEqual([f.severity for f in f023], [severity],
                                 value)

    def test_pause_on_chunks_overlimit_info_tail_filesystem_only(self):
        text = "[INPUT]\n    Name tail\n    Path /var/log/app.log\n" \
               "    DB /tmp/x.db\n    storage.type filesystem\n" \
               "    storage.pause_on_chunks_overlimit On\n" \
               "[OUTPUT]\n    Name stdout\n    Match *\n"
        _, findings = audit(text)
        f024 = [f for f in findings if f.rule == "F024"]
        self.assertEqual([f.severity for f in f024], ["info"])
        _, findings = audit(text.replace("filesystem", "memory"))
        self.assertNotIn("F024", {f.rule for f in findings})

    def test_memrb_medium_not_high(self):
        text = "[INPUT]\n    Name tail\n    DB /tmp/x.db\n" \
               "    storage.type memrb\n"
        _, findings = audit(text)
        f006 = [f for f in findings if f.rule == "F006"]
        self.assertEqual([f.severity for f in f006], ["medium"])


class TestStorageInheritAndCrd(unittest.TestCase):
    """2026-12-22 corpus addendum shapes, verified against the code.

    storage.inherit (official manual, service section): inputs without
    their own storage.type inherit the SERVICE-level value when
    storage.inherit is on. The documented filesystem-for-all shape
    must not draw F003. A Fluent Operator CRD is recognized but not
    parsed, so it must fail as incomplete audit (G002), not pass as
    info. The Vector OTLP named-output partial connection is normal
    operation and must not draw V013.
    """

    INHERIT = """
[SERVICE]
    Flush 1
    storage.path /var/log/flb-storage/
    storage.inherit on
    storage.type filesystem
[INPUT]
    Name tail
    Path /var/log/containers/*.log
    Tag kube.*
    DB /var/log/flb_kube.db
    Skip_Long_Lines On
    Refresh_Interval 5
[OUTPUT]
    Name http
    Match *
    Host example.com
    Retry_Limit False
    storage.total_limit_size 1G
"""

    def test_inherit_filesystem_no_f003(self):
        _, findings = audit(self.INHERIT)
        self.assertNotIn("F003", {f.rule for f in findings})

    def test_inherit_off_still_f003(self):
        _, findings = audit(self.INHERIT.replace("storage.inherit on",
                                                  "storage.inherit off"))
        self.assertIn("F003", {f.rule for f in findings})

    def test_inherit_own_type_overrides(self):
        text = self.INHERIT.replace(
            "    Skip_Long_Lines On",
            "    storage.type memory\n    Skip_Long_Lines On")
        _, findings = audit(text)
        self.assertIn("F003", {f.rule for f in findings})

    def test_inherit_memrb_is_f006_not_f003(self):
        _, findings = audit(self.INHERIT.replace(
            "storage.type filesystem", "storage.type memrb"))
        rules = {f.rule for f in findings}
        self.assertIn("F006", rules)
        self.assertNotIn("F003", rules)

    def test_fluent_operator_crd_is_g002_high(self):
        text = """
apiVersion: fluentbit.fluent.io/v1alpha2
kind: ClusterOutput
metadata:
  name: es
spec:
  es:
    host: elasticsearch
    port: 9200
  match: "*"
"""
        kind, findings = audit(text)
        self.assertEqual(kind, "unknown")
        self.assertTrue(any(f.rule == "G002" and f.severity == "high"
                            for f in findings))

    def test_otlp_named_output_partial_connection_no_v013(self):
        text = """
sources:
  otlp:
    type: opentelemetry
    grpc:
      address: 0.0.0.0:4317
sinks:
  logs_out:
    type: http
    inputs: ["otlp.logs"]
    uri: https://example.com
    acknowledgements:
      enabled: true
    buffer:
      type: disk
      max_size: 2147483648
      when_full: block
"""
        _, findings = audit(text)
        self.assertFalse([f for f in findings
                          if f.severity in ("high", "medium")],
                         [(f.rule, f.severity) for f in findings])

    def test_kafka_rdkafka_acks_zero_medium_classic_and_yaml(self):
        classic = """
[SERVICE]
    storage.path /var/lib/flb
[INPUT]
    Name tail
    Path /var/log/app.log
    Tag app
    DB /var/lib/flb/app.db
    storage.type filesystem
    Skip_Long_Lines On
    Buffer_Max_Size 1MB
    Refresh_Interval 5
[OUTPUT]
    Name kafka
    Match app
    Brokers kafka:9092
    Topics logs
    Retry_Limit False
    storage.total_limit_size 1G
    rdkafka.request.required.acks 0
"""
        _, findings = audit(classic)
        self.assertTrue(any(f.rule == "F025" and f.severity == "medium"
                            for f in findings),
                        [(f.rule, f.severity) for f in findings])
        yaml_text = """
pipeline:
  inputs:
    - name: tail
      path: /var/log/app.log
      tag: app
      db: /var/lib/flb/app.db
      storage.type: filesystem
      skip_long_lines: on
      buffer_max_size: 1MB
      refresh_interval: 5
  outputs:
    - name: kafka
      match: app
      brokers: kafka:9092
      topics: logs
      retry_limit: false
      storage.total_limit_size: 1G
      rdkafka.request.required.acks: 1
"""
        _, findings = audit(yaml_text)
        self.assertTrue(any(f.rule == "F025" and f.severity == "info"
                            for f in findings),
                        [(f.rule, f.severity) for f in findings])
        self.assertFalse([f for f in findings
                          if f.rule == "F025" and f.severity == "medium"])

    def test_kafka_rdkafka_acks_all_clean(self):
        text = """
[INPUT]
    Name tail
    Path /var/log/app.log
    Tag app
    DB /var/lib/flb/app.db
    storage.type filesystem
    Skip_Long_Lines On
    Buffer_Max_Size 1MB
    Refresh_Interval 5
[OUTPUT]
    Name kafka
    Match app
    Brokers kafka:9092
    Retry_Limit False
    storage.total_limit_size 1G
    rdkafka.request.required.acks -1
"""
        _, findings = audit(text)
        self.assertFalse([f for f in findings if f.rule == "F025"])

    def test_vector_duplicate_component_is_g002_high(self):
        # Safe first definition must not hide the risky second one;
        # Vector 0.64.0 validate rejects the duplicate outright.
        text = """
sources:
  app:
    type: file
    include: ["/var/log/app.log"]
    glob_minimum_cooldown_ms: 1000
sinks:
  out:
    type: http
    inputs: ["app"]
    uri: https://example.com
    acknowledgements: {enabled: true}
    buffer: {type: disk, max_size: 1073741824, when_full: block}
  out:
    type: http
    inputs: ["app"]
    uri: https://example.com
"""
        _, findings = audit(text)
        self.assertTrue(any(f.rule == "G002" and f.severity == "high"
                            and f.component == "sinks.out"
                            for f in findings),
                        [(f.rule, f.severity, f.component)
                         for f in findings])

    def test_vector_duplicate_key_inside_component_is_g002_high(self):
        text = """
sources:
  app: {type: file, include: ["/var/log/app.log"]}
sinks:
  out:
    type: http
    type: blackhole
    inputs: ["app"]
    uri: https://example.com
"""
        _, findings = audit(text)
        self.assertTrue(any(f.rule == "G002" and f.severity == "high"
                            for f in findings),
                        [(f.rule, f.severity) for f in findings])

    def test_vector_toml_subtable_headers_not_duplicate(self):
        text = """
[sources.in]
type = "file"
include = ["/var/log/app.log"]
glob_minimum_cooldown_ms = 1000
[sinks.out]
type = "http"
inputs = ["in"]
uri = "https://example.com"
[sinks.out.buffer]
type = "disk"
max_size = 1073741824
when_full = "block"
[sinks.out.acknowledgements]
enabled = true
"""
        _, findings = audit(text)
        self.assertFalse([f for f in findings if f.rule == "G002"],
                         [(f.rule, f.severity) for f in findings])
        self.assertFalse([f for f in findings
                          if f.severity in ("high", "medium")])

    def test_fluent_lowercase_classic_keys_parsed(self):
        text = """
[service]
    storage.path /var/lib/flb
[input]
    name tail
    path /var/log/app.log
    tag app
    db /var/lib/flb/app.db
    storage.type filesystem
    skip_long_lines on
    buffer_max_size 1mb
    refresh_interval 5
[output]
    name http
    match app
    host example.com
    retry_limit false
    storage.total_limit_size 1g
"""
        _, findings = audit(text)
        self.assertFalse([f for f in findings
                          if f.severity in ("high", "medium")],
                         [(f.rule, f.severity) for f in findings])

    def test_fluent_configmap_parsers_sibling_not_flagged(self):
        text = """
apiVersion: v1
kind: ConfigMap
metadata:
  name: fluent-bit
data:
  fluent-bit.conf: |
    [SERVICE]
        storage.path /var/lib/flb
    [INPUT]
        Name tail
        Path /var/log/app.log
        Tag app
        DB /var/lib/flb/app.db
        storage.type filesystem
        Skip_Long_Lines On
        Buffer_Max_Size 1MB
        Refresh_Interval 5
    [OUTPUT]
        Name http
        Match app
        Host example.com
        Retry_Limit False
        storage.total_limit_size 1G
  parsers.conf: |
    [PARSER]
        Name json
        Format json
        Time_Key time
"""
        _, findings = audit(text)
        self.assertFalse([f for f in findings
                          if f.severity in ("high", "medium")],
                         [(f.rule, f.severity) for f in findings])


class TestInlineCommentsAndEnv20261223(unittest.TestCase):
    """Measured 2026-12-23: YAML inline comments are accepted by
    Vector 0.64.0 validate and Fluent Bit 5.2.2 --dry-run, but the
    purpose-built parsers kept them in the value (false V001/V002/
    F001/F003 high). Fluent Bit classic has no inline comment:
    Match with a comment delivered 0/3, Retry_Limit with a comment
    falls back to default 1 with one warning, storage.type with a
    comment is a startup error (F026). Fluent Bit YAML env: map
    substitutes and wins over the process environment."""

    def test_vector_yaml_inline_comments_not_false_positive(self):
        text = """
sources: # inputs
  in:
    type: http_server
    address: 0.0.0.0:8080
sinks:
  out: # main sink
    type: http
    inputs: [in] # from in
    uri: http://example.com/logs#frag
    acknowledgements:
      enabled: true # ack on
    buffer: # durable
      type: disk # not memory
      when_full: block # never drop
      max_size: 1073741824
"""
        _, findings = audit(text)
        self.assertFalse([f for f in findings
                          if f.severity in ("high", "medium")],
                         [(f.rule, f.severity) for f in findings])

    def test_fluent_yaml_inline_comments_not_false_positive(self):
        text = """
service:
  flush: 1
  storage.path: /var/lib/fb
pipeline:
  inputs:
    - name: tail
      path: /var/log/app.log
      tag: app
      db: /var/lib/fb.db
      storage.type: filesystem # durable
      skip_long_lines: on
      refresh_interval: 5
  outputs:
    - name: http
      match: app
      host: example.com
      retry_limit: false # unlimited
      storage.total_limit_size: 1G
"""
        _, findings = audit(text)
        rules = {f.rule for f in findings}
        self.assertNotIn("F003", rules)
        self.assertNotIn("F001", rules)
        self.assertNotIn("F026", rules)

    def test_fluent_classic_inline_comment_match_retry_high(self):
        text = """
[SERVICE]
    Flush 1
[INPUT]
    Name tail
    Path /var/log/app.log
    Tag app
    DB /var/lib/fb.db
    storage.type filesystem
    Skip_Long_Lines On
    Refresh_Interval 5
[OUTPUT]
    Name http
    Match app # all app logs
    Host example.com
    Retry_Limit False # unlimited
"""
        _, findings = audit(text)
        f026 = [f for f in findings if f.rule == "F026"]
        self.assertEqual(len(f026), 1)
        self.assertEqual(f026[0].severity, "high")

    def test_fluent_classic_inline_comment_storage_medium(self):
        text = """
[SERVICE]
    Flush 1
[INPUT]
    Name tail
    Path /var/log/app.log
    Tag app
    DB /var/lib/fb.db
    storage.type filesystem # durable
    Skip_Long_Lines On
    Refresh_Interval 5
[OUTPUT]
    Name http
    Match app
    Host example.com
    Retry_Limit False
"""
        _, findings = audit(text)
        f026 = [f for f in findings if f.rule == "F026"]
        self.assertEqual(len(f026), 1)
        self.assertEqual(f026[0].severity, "medium")

    def test_fluent_classic_free_text_hash_not_flagged(self):
        text = """
[SERVICE]
    Flush 1
[INPUT]
    Name dummy
    Dummy {"msg": "a # b"}
    Tag app
[OUTPUT]
    Name stdout
    Match app
"""
        _, findings = audit(text)
        self.assertNotIn("F026", {f.rule for f in findings})

    def test_fluent_yaml_env_map_resolved(self):
        text = """
env:
  STORAGE: filesystem
  RETRY: "false"
service:
  flush: 1
  storage.path: /var/lib/fb
pipeline:
  inputs:
    - name: tail
      path: /var/log/app.log
      tag: app
      db: /var/lib/fb.db
      storage.type: ${STORAGE}
      skip_long_lines: on
      refresh_interval: 5
  outputs:
    - name: http
      match: app
      host: example.com
      retry_limit: ${RETRY}
      storage.total_limit_size: 1G
"""
        _, findings = audit(text)
        rules = {f.rule for f in findings}
        self.assertNotIn("F003", rules)
        self.assertNotIn("F001", rules)

    def test_fluent_yaml_env_map_risky_value_still_flagged(self):
        text = """
env:
  STORAGE: memory
service:
  flush: 1
pipeline:
  inputs:
    - name: tail
      path: /var/log/app.log
      tag: app
      db: /var/lib/fb.db
      storage.type: ${STORAGE}
      skip_long_lines: on
      refresh_interval: 5
  outputs:
    - name: http
      match: app
      host: example.com
      retry_limit: false
"""
        _, findings = audit(text)
        f003 = [f for f in findings if f.rule == "F003"]
        self.assertTrue(f003 and f003[0].severity == "high")

    def test_vector_placeholder_notes_interpolation_off(self):
        text = """
sources:
  in:
    type: http_server
    address: 0.0.0.0:8080
sinks:
  out:
    type: http
    inputs: [in]
    uri: http://example.com
    buffer:
      type: "${BUF:-disk}"
      when_full: block
      max_size: 1073741824
"""
        _, findings = audit(text)
        v002 = [f for f in findings if f.rule == "V002"]
        self.assertTrue(v002 and v002[0].severity == "info")
        self.assertIn("0.57", v002[0].detail)


class TestFluentYamlComposition(unittest.TestCase):
    """defaults:/anchors/processors (5.2.1 composition, measured 5.2.2)."""

    def test_merge_expands_defaults_anchor(self):
        text = """
defaults:
  input: &tail_defaults
    name: tail
    path: /var/log/app.log
    storage.type: filesystem
    db: /var/log/flb.db
    skip_long_lines: "on"
service:
  storage.path: /var/log/flb-storage
pipeline:
  inputs:
    - <<: *tail_defaults
  outputs:
    - name: stdout
      match: "*"
"""
        _, findings = audit(text)
        rules = {f.rule for f in findings}
        self.assertNotIn("F003", rules)  # merged filesystem is seen
        self.assertNotIn("F004", rules)  # merged db is seen

    def test_merge_explicit_key_wins_and_dangerous_value_seen(self):
        text = """
defaults:
  out: &out_defaults
    name: http
    match: "*"
    host: example.com
    retry_limit: 1
pipeline:
  inputs:
    - name: dummy
  outputs:
    - <<: *out_defaults
      retry_limit: false
"""
        _, findings = audit(text)
        # explicit retry_limit false wins over merged 1: no F001 high
        self.assertFalse([f for f in findings
                          if f.rule == "F001" and f.severity == "high"])
        text2 = text.replace("      retry_limit: false\n", "")
        _, findings2 = audit(text2)
        self.assertTrue([f for f in findings2
                         if f.rule == "F001" and f.severity == "high"])

    def test_unused_defaults_not_applied(self):
        # defaults: alone applies nothing (5.2.2 measured: bogus values
        # pass --dry-run untouched); the memory input must still fire.
        text = """
defaults:
  storage.type: filesystem
pipeline:
  inputs:
    - name: tail
      path: /var/log/app.log
  outputs:
    - name: stdout
      match: "*"
"""
        _, findings = audit(text)
        self.assertTrue([f for f in findings
                         if f.rule == "F003" and f.severity == "high"])

    def test_processors_not_phantom_components(self):
        text = """
pipeline:
  inputs:
    - name: tail
      path: /var/log/app.log
      db: /var/log/flb.db
      storage.type: filesystem
      skip_long_lines: "on"
      processors:
        logs:
          - name: grep
            exclude: level debug
  outputs:
    - name: http
      match: "*"
      host: example.com
      retry_limit: false
      processors:
        logs:
          - name: content_modifier
            action: delete
            key: msg
service:
  storage.path: /var/log/flb-storage
"""
        _, findings = audit(text)
        self.assertFalse([f for f in findings if "grep" in f.component])
        self.assertFalse([f for f in findings
                          if "content_modifier" in f.component])

    def test_scalar_anchor_and_alias(self):
        text = """
pipeline:
  inputs:
    - name: tail
      path: /var/log/app.log
      db: /var/log/flb.db
      storage.type: &st filesystem
      skip_long_lines: "on"
    - name: tail
      path: /var/log/other.log
      db: /var/log/flb2.db
      storage.type: *st
      skip_long_lines: "on"
  outputs:
    - name: stdout
      match: "*"
service:
  storage.path: /var/log/flb-storage
"""
        _, findings = audit(text)
        self.assertNotIn("F003", {f.rule for f in findings})


class TestVectorAnchorExpansion20261223(unittest.TestCase):
    """Vector YAML anchors/merge/alias expansion (measured 0.64.0:
    merge, whole-sink alias and scalar alias all validate; unresolved
    alias is a load error). Before this, merged risky values were an
    info downgrade (missed) and merged safe values drew false infos."""

    HEAD = """
sources:
  in:
    type: demo_logs
    format: json
sinks:
"""

    def rules_for(self, text, comp):
        _, findings = audit(text)
        return {(f.rule, f.severity) for f in findings
                if f.component == comp}

    def test_merged_memory_buffer_seen_at_full_severity(self):
        text = self.HEAD + """
  out:
    type: http
    uri: http://127.0.0.1:9/x
    encoding: {codec: json}
    inputs: [in]
    buffer: &buf
      type: memory
      when_full: drop_newest
  out2:
    type: http
    uri: http://127.0.0.1:9/x
    encoding: {codec: json}
    inputs: [in]
    buffer:
      <<: *buf
"""
        got = self.rules_for(text, "sinks.out2")
        self.assertIn(("V002", "high"), got)
        self.assertIn(("V003", "medium"), got)
        self.assertIn(("V001", "high"), got)  # ack really is off

    def test_merged_disk_buffer_no_false_memory_info(self):
        text = self.HEAD + """
  out:
    type: http
    uri: http://127.0.0.1:9/x
    encoding: {codec: json}
    inputs: [in]
    buffer: &buf
      type: disk
      max_size: 268435488
  out2:
    type: http
    uri: http://127.0.0.1:9/x
    encoding: {codec: json}
    inputs: [in]
    buffer:
      <<: *buf
"""
        got = self.rules_for(text, "sinks.out2")
        self.assertNotIn("V002", {r for r, _ in got})
        self.assertIn(("V001", "high"), got)

    def test_whole_sink_alias_and_buffer_alias_seen(self):
        text = self.HEAD + """
  out: &sink
    type: http
    uri: http://127.0.0.1:9/x
    encoding: {codec: json}
    inputs: [in]
    buffer: &buf
      type: memory
      when_full: drop_newest
  out2: *sink
  out3:
    type: http
    uri: http://127.0.0.1:9/x
    encoding: {codec: json}
    inputs: [in]
    buffer: *buf
"""
        for comp in ("sinks.out2", "sinks.out3"):
            got = self.rules_for(text, comp)
            self.assertIn(("V002", "high"), got, comp)
            self.assertIn(("V003", "medium"), got, comp)

    def test_scalar_anchor_alias_and_explicit_key_wins(self):
        text = self.HEAD + """
  out:
    type: http
    uri: http://127.0.0.1:9/x
    encoding: {codec: json}
    inputs: [in]
    buffer:
      type: &bt memory
      when_full: drop_newest
  out2:
    type: http
    uri: http://127.0.0.1:9/x
    encoding: {codec: json}
    inputs: [in]
    buffer:
      type: *bt
      when_full: drop_newest
  out3:
    type: http
    uri: http://127.0.0.1:9/x
    encoding: {codec: json}
    inputs: [in]
    buffer: {<<: *bt2, type: disk, max_size: 268435488}
"""
        # *bt2 is defined nowhere: G002 for out3, not a silent pass.
        self.assertIn(("V002", "high"), self.rules_for(text, "sinks.out2"))
        self.assertIn(("G002", "high"), self.rules_for(text, "sinks.out3"))

    def test_inline_merge_inherits_when_full_explicit_type_wins(self):
        text = self.HEAD + """
  out:
    type: http
    uri: http://127.0.0.1:9/x
    encoding: {codec: json}
    inputs: [in]
    buffer: &buf {type: memory, when_full: drop_newest}
  out2:
    type: http
    uri: http://127.0.0.1:9/x
    encoding: {codec: json}
    inputs: [in]
    buffer: {<<: *buf, type: disk, max_size: 268435488}
"""
        got = self.rules_for(text, "sinks.out2")
        self.assertNotIn("V002", {r for r, _ in got})   # explicit disk
        self.assertIn(("V003", "medium"), got)          # inherited

    def test_merge_sequence_and_component_level_merge(self):
        text = self.HEAD + """
  base: &base
    type: http
    uri: http://127.0.0.1:9/x
    encoding: {codec: json}
    inputs: [in]
    acknowledgements: &ack
      enabled: true
    buffer: &buf
      type: disk
      max_size: 1073741824
  out2:
    <<: *base
    inputs: [in]
  out3:
    type: http
    uri: http://127.0.0.1:9/x
    encoding: {codec: json}
    inputs: [in]
    acknowledgements:
      <<: *ack
    buffer:
      <<: [*buf]
"""
        for comp in ("sinks.out2", "sinks.out3"):
            got = self.rules_for(text, comp)
            self.assertFalse(
                [1 for _, sev in got if sev in ("high", "medium")],
                (comp, got))

    def test_unresolved_anchor_is_g002_vector_and_fluent(self):
        text = self.HEAD + """
  out:
    type: http
    uri: http://127.0.0.1:9/x
    encoding: {codec: json}
    inputs: [in]
    buffer:
      <<: *nope
"""
        self.assertIn(("G002", "high"), self.rules_for(text, "sinks.out"))
        fb = """
pipeline:
  inputs:
    - name: dummy
      dummy: x
      rate: 1
      samples: 1
  outputs:
    - name: stdout
      match: "*"
      <<: *nope
"""
        _, findings = audit(fb)
        self.assertIn("G002", {f.rule for f in findings
                               if f.severity == "high"})


class TestFluentProcessorCondition(unittest.TestCase):
    """F027/F028: condition absent-field semantics (measured 5.2.2)."""

    BASE = """
pipeline:
  inputs:
    - name: dummy
      processors:
        logs:
          - name: content_modifier
            action: delete
            key: secret
            condition:
              op: and
              rules:
                - field: {field}
                  op: {op}
                  value: error
  outputs:
    - name: stdout
      match: "*"
"""

    def rules_for(self, field, op):
        _, findings = audit(self.BASE.format(field=field, op=op))
        return {f.rule for f in findings}

    def test_negation_destructive_fires_f027(self):
        for op in ("neq", "not_in", "not_regex"):
            self.assertIn("F027", self.rules_for("$level", op))

    def test_positive_destructive_no_f027(self):
        self.assertNotIn("F027", self.rules_for("$level", "eq"))

    def test_field_without_dollar_fires_f028(self):
        self.assertIn("F028", self.rules_for("level", "eq"))
        self.assertNotIn("F028", self.rules_for("$level", "eq"))

    def test_operator_key_fires_f029(self):
        text = self.BASE.format(field="$level", op="eq").replace(
            "              op: and", "              operator: OR")
        _, findings = audit(text)
        self.assertIn("F029", {f.rule for f in findings})

    def test_non_destructive_negation_no_f027(self):
        text = self.BASE.format(field="$level", op="neq").replace(
            "action: delete", "action: insert").replace(
            "key: secret", "key: tag\n            value: x")
        _, findings = audit(text)
        self.assertNotIn("F027", {f.rule for f in findings})
    def rules_for_value(self, op, value):
        text = self.BASE.format(field="$code", op=op).replace(
            "value: error", f"value: {value}")
        _, findings = audit(text)
        return {f.rule for f in findings}

    def test_unquoted_numeric_value_fires_f030(self):
        # Measured 5.2.2/5.1.5: eq/regex never match, neq/not_regex
        # always match, with an unquoted integer value.
        for op in ("eq", "neq", "regex", "not_regex"):
            self.assertIn("F030", self.rules_for_value(op, "200"), op)

    def test_quoted_numeric_value_no_f030(self):
        for value in ('"200"', "'200'", "error"):
            self.assertNotIn("F030", self.rules_for_value("eq", value),
                             value)

    def test_threshold_ops_fire_f031(self):
        # Measured 5.2.2/5.1.5: gt/gte always true and lt/lte always
        # false for positive numeric fields, any threshold.
        for op in ("gt", "lt", "gte", "lte"):
            self.assertIn("F031", self.rules_for_value(op, "100"), op)
            self.assertIn("F031", self.rules_for_value(op, '"100"'), op)
        self.assertNotIn("F031", self.rules_for_value("eq", '"100"'))

    def test_processor_own_numeric_value_no_f030(self):
        # content_modifier insert value: 200 is the processor's own
        # value, not a condition rule value.
        text = self.BASE.format(field="$level", op="eq").replace(
            "action: delete", "action: insert").replace(
            "key: secret", "key: tag\n            value: 200")
        _, findings = audit(text)
        self.assertNotIn("F030", {f.rule for f in findings})


class TestF032MaxChunksUp(unittest.TestCase):
    """storage.max_chunks_up shared-pool combination rule (info).

    Official docs: one up-chunk pool (default 128) shared by all
    filesystem-buffered inputs, no per-destination reservation;
    fluent/fluent-bit#11370 reported 126/128 occupied by a stalled
    unlimited-retry destination. Corpus firing rate checked
    2026-12-23 (0 of 6 decidable real configs).
    """

    SERVICE = "[SERVICE]\n    storage.path /var/flb\n%s"
    TAIL_FS = ("[INPUT]\n    Name tail\n    Path /var/log/app.log\n"
               "    DB /tmp/x.db\n    Tag app.*\n"
               "    storage.type filesystem\n%s")
    OUT = "[OUTPUT]\n    Name %s\n    Match %s\n    Retry_Limit %s\n"

    def rules(self, text):
        _, findings = audit(text)
        return findings

    def test_fires_two_destinations_one_unlimited(self):
        text = (self.SERVICE % "" + self.TAIL_FS % ""
                + self.OUT % ("es", "app.*", "False")
                + self.OUT % ("loki", "app.*", "5"))
        f032 = [f for f in self.rules(text) if f.rule == "F032"]
        self.assertEqual([f.severity for f in f032], ["info"])
        self.assertIn("既定128", f032[0].detail)

    def test_fires_explicit_large_cap_shown(self):
        text = (self.SERVICE % "    storage.max_chunks_up 1024\n"
                + self.TAIL_FS % ""
                + self.OUT % ("es", "app.*", "no_limits")
                + self.OUT % ("syslog", "app.*", "False"))
        f032 = [f for f in self.rules(text) if f.rule == "F032"]
        self.assertEqual(len(f032), 1)
        self.assertIn("明示値1024", f032[0].detail)

    def test_no_fire_memory_single_or_finite(self):
        memory = (self.SERVICE % ""
                  + (self.TAIL_FS % "").replace("filesystem", "memory")
                  + self.OUT % ("es", "app.*", "False")
                  + self.OUT % ("loki", "app.*", "False"))
        single = (self.SERVICE % "" + self.TAIL_FS % ""
                  + self.OUT % ("es", "app.*", "False"))
        finite = (self.SERVICE % "" + self.TAIL_FS % ""
                  + self.OUT % ("es", "app.*", "5")
                  + self.OUT % ("loki", "app.*", "10"))
        stdout_only = (self.SERVICE % "" + self.TAIL_FS % ""
                       + self.OUT % ("es", "app.*", "False")
                       + self.OUT % ("stdout", "app.*", "False"))
        for text in (memory, single, finite, stdout_only):
            self.assertNotIn("F032", {f.rule for f in self.rules(text)})

    def test_no_fire_disjoint_memory_destination(self):
        text = (self.SERVICE % "" + self.TAIL_FS % ""
                + "[INPUT]\n    Name dummy\n    Tag metrics.*\n"
                + self.OUT % ("es", "app.*", "False")
                + self.OUT % ("loki", "metrics.*", "False"))
        self.assertNotIn("F032", {f.rule for f in self.rules(text)})

    def test_pause_all_tail_suppressed_f024_only(self):
        text = (self.SERVICE % ""
                + self.TAIL_FS % "    storage.pause_on_chunks_overlimit On\n"
                + self.OUT % ("es", "app.*", "False")
                + self.OUT % ("loki", "app.*", "5"))
        rules = {f.rule for f in self.rules(text)}
        self.assertNotIn("F032", rules)
        self.assertIn("F024", rules)

    def test_no_fire_without_storage_path(self):
        text = (self.TAIL_FS % ""
                + self.OUT % ("es", "app.*", "False")
                + self.OUT % ("loki", "app.*", "False"))
        self.assertNotIn("F032", {f.rule for f in self.rules(text)})


class TestF033F039FbLimits(unittest.TestCase):
    """Fluent Bit 5.2.2 request/connection limit contradictions.

    Measured 2026-12-23 on 5.2.2: every shape below passes
    --dry-run silently, except F038 (net.max_connections on a
    non-network input aborts the process, SIGABRT, --dry-run and
    runtime) and F034 (SERVICE limit keys warn once and are
    ignored, exit 0). Unset limits alone never fire.
    """

    def rules(self, text):
        _, findings = audit(text)
        return findings

    def only(self, text, rule):
        return [f for f in self.rules(text) if f.rule == rule]

    @staticmethod
    def conf(body, service=""):
        return ("[SERVICE]\n    Flush 1\n" + service + body
                + "[OUTPUT]\n    Name stdout\n    Match *\n")

    def test_f033_http_cap_above_net_default(self):
        text = self.conf("[INPUT]\n    Name http\n    Tag app\n"
                         "    http_server.max_connections 1000\n")
        f = self.only(text, "F033")
        self.assertEqual([x.severity for x in f], ["medium"])
        self.assertIn("既定64", f[0].detail)

    def test_f033_workers_and_aliases_counted(self):
        # workers 2 x 64 = 128 exactly: no fire (corpus example).
        ok = self.conf("[INPUT]\n    Name http\n    Tag app\n"
                       "    workers 2\n    max_connections 128\n")
        self.assertEqual(self.only(ok, "F033"), [])
        over = self.conf("[INPUT]\n    Name http\n    Tag app\n"
                         "    http_server.workers 2\n"
                         "    http_server.max_connections 129\n")
        self.assertEqual(len(self.only(over, "F033")), 1)
        raised = self.conf("[INPUT]\n    Name http\n    Tag app\n"
                           "    net.max_connections 1000\n"
                           "    http_server.max_connections 1000\n")
        self.assertEqual(self.only(raised, "F033"), [])
        unlimited = self.conf("[INPUT]\n    Name http\n    Tag app\n"
                              "    net.max_connections 0\n"
                              "    http_server.max_connections 1000\n")
        self.assertEqual(self.only(unlimited, "F033"), [])

    def test_f034_service_limit_keys_ignored(self):
        text = self.conf("[INPUT]\n    Name http\n    Tag app\n",
                         service="    net.max_connections 1000\n")
        f = self.only(text, "F034")
        self.assertEqual([x.severity for x in f], ["medium"])
        self.assertIn("net.max_connections", f[0].detail)
        plain = self.conf("[INPUT]\n    Name http\n    Tag app\n")
        self.assertEqual(self.only(plain, "F034"), [])

    def test_f035_parser_tokens_over_effective_cap(self):
        for value in ("20000000", "17M", "2147483647"):
            text = self.conf("[INPUT]\n    Name http\n    Tag app\n"
                             f"    parser.max_json_tokens {value}\n")
            self.assertEqual(len(self.only(text, "F035")), 1, value)
        ok = self.conf("[INPUT]\n    Name http\n    Tag app\n"
                       "    parser.max_json_tokens 16MiB\n")
        self.assertEqual(self.only(ok, "F035"), [])

    def test_f036_decoded_vs_buffer(self):
        otel = self.conf("[INPUT]\n    Name opentelemetry\n"
                         "    Tag app\n"
                         "    http_server.max_decoded_body_size 128M\n")
        self.assertEqual(len(self.only(otel, "F036")), 1)
        http = self.conf("[INPUT]\n    Name http\n    Tag app\n"
                         "    buffer_max_size 4M\n"
                         "    http_server.max_decoded_body_size 1M\n")
        self.assertEqual(len(self.only(http, "F036")), 1)
        ok = self.conf("[INPUT]\n    Name http\n    Tag app\n"
                       "    buffer_max_size 4M\n"
                       "    http_server.max_decoded_body_size 16M\n")
        self.assertEqual(self.only(ok, "F036"), [])

    def test_f037_idle_disabled_finite_cap(self):
        http = self.conf("[INPUT]\n    Name http\n    Tag app\n"
                         "    http_server.idle_timeout 0\n")
        self.assertEqual(len(self.only(http, "F037")), 1)
        overridden = self.conf(
            "[INPUT]\n    Name http\n    Tag app\n"
            "    http_server.idle_timeout 0\n"
            "    net.io_timeout 60s\n")
        self.assertEqual(self.only(overridden, "F037"), [])
        # syslog defaults to unix_udp: not a stream listener.
        syslog_udp = self.conf("[INPUT]\n    Name syslog\n"
                               "    Tag app\n    net.io_timeout 0s\n")
        self.assertEqual(self.only(syslog_udp, "F037"), [])
        syslog_tcp = self.conf("[INPUT]\n    Name syslog\n"
                               "    Mode tcp\n    Tag app\n"
                               "    net.io_timeout 0s\n")
        self.assertEqual(len(self.only(syslog_tcp, "F037")), 1)

    def test_f038_net_cap_on_non_network_input_crashes(self):
        for name, extra in (("tail", "    Path /var/log/app.log\n"
                                     "    DB /tmp/x.db\n"),
                            ("dummy", ""), ("cpu", "")):
            text = self.conf(f"[INPUT]\n    Name {name}\n"
                             "    Tag app\n" + extra
                             + "    net.max_connections 1000\n")
            f = self.only(text, "F038")
            self.assertEqual([x.severity for x in f], ["medium"], name)
        ok = self.conf("[INPUT]\n    Name forward\n    Tag app\n"
                       "    net.max_connections 1000\n")
        self.assertEqual(self.only(ok, "F038"), [])

    def test_f039_non_integer_net_cap_silently_accepted(self):
        for value in ("abc", "-1", "1.5"):
            text = self.conf("[INPUT]\n    Name forward\n"
                             "    Tag app\n"
                             f"    net.max_connections {value}\n")
            self.assertEqual(len(self.only(text, "F039")), 1, value)
        ok = self.conf("[INPUT]\n    Name forward\n    Tag app\n"
                       "    net.max_connections 256\n")
        self.assertEqual(self.only(ok, "F039"), [])

    def test_f040_unix_perm_no_write_bit(self):
        # Measured 2026-12-23 on 5.2.2: abc/8/09/rw-rw---- -> 0000,
        # socket unwritable by anyone, no warning.
        for value in ("abc", "8", "09", "rw-rw----", "0", "0444"):
            text = self.conf("[INPUT]\n    Name syslog\n"
                             "    Mode unix_udp\n"
                             "    Path /tmp/sys.sock\n"
                             f"    unix_perm {value}\n")
            f = self.only(text, "F040")
            self.assertEqual([x.severity for x in f], ["medium"], value)
        fwd = self.conf("[INPUT]\n    Name forward\n"
                        "    unix_path /tmp/fwd.sock\n"
                        "    unix_perm abc\n")
        self.assertEqual(len(self.only(fwd, "F040")), 1)
        for value in ("0600", "0660", "0644", "0200"):
            text = self.conf("[INPUT]\n    Name syslog\n"
                             "    Mode unix_udp\n"
                             "    Path /tmp/sys.sock\n"
                             f"    unix_perm {value}\n")
            self.assertEqual(self.only(text, "F040"), [], value)

    def test_f041_unix_perm_world_writable_info(self):
        for value in ("0666", "0777", "-1"):
            text = self.conf("[INPUT]\n    Name forward\n"
                             "    unix_path /tmp/fwd.sock\n"
                             f"    unix_perm {value}\n")
            f = self.only(text, "F041")
            self.assertEqual([x.severity for x in f], ["info"], value)
        ok = self.conf("[INPUT]\n    Name forward\n"
                       "    unix_path /tmp/fwd.sock\n"
                       "    unix_perm 0660\n")
        self.assertEqual(self.only(ok, "F041"), [])

    def test_unset_limits_never_fire(self):
        text = self.conf("[INPUT]\n    Name http\n    Tag app\n")
        fired = {f.rule for f in self.rules(text)}
        self.assertFalse(fired & {f"F{i:03d}" for i in range(33, 40)})

    def test_known_rules_covers_all_emitted_ids(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V022", "F030", "F031", "F032", "F033", "F039", "F040", "F041"):
            self.assertIn(rule, KNOWN_RULES)


class TestMixedKindFiles20261223(unittest.TestCase):
    """Vector + Fluent Bit in one invocation: before 2026-12-23 the
    first detected kind won and the other file was silently skipped
    (order-dependent). Both must be audited; unknown files in a mixed
    set are G002, never dropped. Single-kind split configs (globals
    fragment + sinks) must keep merging as before."""

    VEC = ('[sources.in]\ntype = "stdin"\n'
           '[sinks.out]\ntype = "console"\ninputs = ["in"]\n'
           'encoding.codec = "json"\n')
    FB = ("[INPUT]\n    Name dummy\n    Tag app\n"
          "[OUTPUT]\n    Name stdout\n    Match *\n")

    def _write(self, td, name, text):
        p = Path(td) / name
        p.write_text(text)
        return str(p)

    def test_mixed_both_orders_audit_both(self):
        with tempfile.TemporaryDirectory() as td:
            v = self._write(td, "vector.toml", self.VEC)
            f = self._write(td, "fluent-bit.conf", self.FB)
            for order in ([v, f], [f, v]):
                kind, findings = audit_files(order)
                self.assertEqual(kind, "mixed")
                rules = {x.rule for x in findings}
                self.assertIn("V001", rules, order)
                self.assertIn("F001", rules, order)

    def test_mixed_unknown_file_is_g002_not_dropped(self):
        with tempfile.TemporaryDirectory() as td:
            v = self._write(td, "vector.toml", self.VEC)
            f = self._write(td, "fluent-bit.conf", self.FB)
            u = self._write(td, "notes.yaml", "key: value\n")
            kind, findings = audit_files([v, f, u])
            self.assertEqual(kind, "mixed")
            g002 = [x for x in findings if x.rule == "G002"]
            self.assertEqual(len(g002), 1)
            self.assertIn("notes.yaml", g002[0].detail)

    def test_single_kind_split_still_merges(self):
        # Globals-only fragment (no markers) + sinks file: one known
        # kind, so the fragment joins it instead of becoming G002.
        with tempfile.TemporaryDirectory() as td:
            g = self._write(td, "globals.toml",
                            "[acknowledgements]\nenabled = true\n")
            v = self._write(td, "vector.toml", self.VEC)
            kind, findings = audit_files([g, v])
            self.assertEqual(kind, "vector")
            self.assertNotIn("G002", {x.rule for x in findings})
            self.assertNotIn("V001", {x.rule for x in findings})

    def test_explicit_kind_unchanged(self):
        with tempfile.TemporaryDirectory() as td:
            v = self._write(td, "vector.toml", self.VEC)
            f = self._write(td, "fluent-bit.conf", self.FB)
            kind, _ = audit_files([v, f], "vector")
            self.assertEqual(kind, "vector")

    def test_tolerance_mixed(self):
        with tempfile.TemporaryDirectory() as td:
            v = self._write(td, "vector.toml", self.VEC)
            f = self._write(td, "fluent-bit.conf", self.FB)
            kind, rows = tolerance_files([v, f], 1024**2)
            self.assertEqual(kind, "mixed")
            self.assertTrue(rows)


class TestBufferTopology20261223(unittest.TestCase):
    """Vector buffer topology (list of stages), measured 2026-12-23
    against Vector 0.64.0 validate: topologies are accepted in
    YAML/TOML/JSON, including a last/single overflow stage, an empty
    list, and stages behind block/drop_newest that can never receive
    overflow. Before this, YAML topologies drew a false G002 duplicate
    + V002 high, and TOML/JSON topologies lost every stage after the
    first in flattening."""

    HEAD = ("sources:\n  in: {type: stdin}\nsinks:\n  out:\n"
            "    type: http\n    inputs: [in]\n"
            "    uri: https://example.com\n"
            "    encoding: {codec: json}\n"
            "    acknowledgements: {enabled: true}\n")

    def rules(self, text):
        _, findings = audit(text, "vector")
        return {(f.rule, f.severity) for f in findings}, findings

    def test_yaml_memory_overflow_disk_is_not_memory_only(self):
        text = self.HEAD + (
            "    buffer:\n"
            "      - type: memory\n        max_events: 1000\n"
            "        when_full: overflow\n"
            "      - type: disk\n        max_size: 1073741824\n"
            "        when_full: block\n")
        rules, _ = self.rules(text)
        self.assertNotIn(("G002", "high"), rules)
        self.assertFalse([r for r, _ in rules if r == "V002"], rules)
        # Official docs warn overflow is not production-ready: low.
        self.assertIn(("V023", "low"), rules)
        _, rows = tolerance(text, 1024**2, "vector")
        self.assertEqual(rows[0]["buffer"], "topology")
        self.assertEqual(rows[0]["capacity_bytes"],
                         1073741824 - 128 * 1024**2)
        self.assertIn("1000", rows[0]["note"])

    def test_yaml_flow_and_toml_json_topologies(self):
        flow = self.HEAD + (
            "    buffer: [{type: memory, max_events: 1000, "
            "when_full: overflow}, {type: disk, "
            "max_size: 1073741824, when_full: drop_newest}]\n")
        rules, _ = self.rules(flow)
        self.assertFalse([r for r, _ in rules if r in ("G002", "V002")],
                         rules)
        self.assertIn(("V003", "medium"), rules)
        toml = ('[sources.in]\ntype = "stdin"\n[sinks.out]\n'
                'type = "http"\ninputs = ["in"]\n'
                'uri = "https://example.com"\n'
                'encoding.codec = "json"\n'
                'acknowledgements.enabled = true\n'
                '[[sinks.out.buffer]]\ntype = "memory"\n'
                'max_events = 1000\nwhen_full = "overflow"\n'
                '[[sinks.out.buffer]]\ntype = "disk"\n'
                'max_size = 1073741824\nwhen_full = "block"\n')
        rules, _ = self.rules(toml)
        self.assertFalse([r for r, _ in rules if r in ("G002", "V002")],
                         rules)
        self.assertIn(("V023", "low"), rules)
        js = ('{"sources":{"in":{"type":"stdin"}},"sinks":{"out":'
              '{"type":"http","inputs":["in"],'
              '"uri":"https://example.com",'
              '"encoding":{"codec":"json"},'
              '"acknowledgements":{"enabled":true},'
              '"buffer":[{"type":"memory","when_full":"overflow"},'
              '{"type":"disk","max_size":1073741824,'
              '"when_full":"block"}]}}}')
        rules, _ = self.rules(js)
        self.assertFalse([r for r, _ in rules if r in ("G002", "V002")],
                         rules)
        self.assertIn(("V023", "low"), rules)

    def test_unreachable_disk_stage_is_still_memory_only(self):
        for first_when_full in ("block", "drop_newest"):
            text = self.HEAD + (
                "    buffer:\n"
                f"      - {{type: memory, when_full: {first_when_full}}}\n"
                "      - {type: disk, max_size: 1073741824, "
                "when_full: block}\n")
            rules, findings = self.rules(text)
            self.assertIn(("V002", "high"), rules, first_when_full)
            self.assertIn(("V023", "medium"), rules, first_when_full)
            v002 = [f for f in findings if f.rule == "V002"][0]
            self.assertIn("到達しない", v002.detail)
            _, rows = tolerance(text, 1024**2, "vector")
            self.assertEqual(rows[0]["buffer"], "memory")
            self.assertIsNone(rows[0]["capacity_bytes"])

    def test_last_overflow_empty_and_unknown_enum(self):
        single = self.HEAD + \
            "    buffer: [{type: memory, when_full: overflow}]\n"
        rules, _ = self.rules(single)
        self.assertIn(("V002", "high"), rules)
        self.assertIn(("V023", "medium"), rules)
        empty = self.HEAD + "    buffer: []\n"
        rules, _ = self.rules(empty)
        self.assertIn(("V023", "medium"), rules)
        self.assertIn(("V002", "high"), rules)
        _, rows = tolerance(empty, 1024**2, "vector")
        self.assertEqual(rows[0]["buffer"], "empty")
        unknown = self.HEAD + \
            "    buffer: {type: banana, when_full: block}\n"
        rules, _ = self.rules(unknown)
        self.assertIn(("V023", "medium"), rules)
        unknown_wf = self.HEAD + (
            "    buffer: {type: disk, max_size: 1073741824, "
            "when_full: banana}\n")
        rules, _ = self.rules(unknown_wf)
        self.assertIn(("V023", "medium"), rules)

    def test_disk_stage_size_rules_apply_per_stage(self):
        small = self.HEAD + (
            "    buffer:\n"
            "      - {type: memory, when_full: overflow}\n"
            "      - {type: disk, max_size: 1048576, "
            "when_full: block}\n")
        rules, _ = self.rules(small)
        self.assertIn(("V004", "high"), rules)
        no_max = self.HEAD + (
            "    buffer:\n"
            "      - {type: memory, when_full: overflow}\n"
            "      - {type: disk, when_full: block}\n")
        rules, _ = self.rules(no_max)
        self.assertIn(("V010", "medium"), rules)

    def test_duplicate_key_inside_one_stage_still_g002(self):
        text = self.HEAD + (
            "    buffer:\n"
            "      - type: memory\n        type: disk\n"
            "        when_full: overflow\n"
            "      - {type: disk, max_size: 1073741824, "
            "when_full: block}\n")
        rules, _ = self.rules(text)
        self.assertIn(("G002", "high"), rules)

    def test_directory_under_hidden_ancestor_is_found(self):
        # Auditing ~/.config/vector or ../configs used to find no
        # files at all: the hidden-entry filter matched ancestors.
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / ".config" / "vector"
            cfg.mkdir(parents=True)
            (cfg / "vector.yaml").write_text(
                "sinks:\n  out:\n    type: http\n    inputs: [in]\n")
            (cfg / ".logpipe-audit.yaml").write_text("suppressions: []\n")
            _, findings = audit_files([str(cfg)])
            self.assertNotIn("G002", {f.rule for f in findings})
            self.assertIn("V002", {f.rule for f in findings})

    def test_tolerance_missing_input_raises_not_empty(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(OSError):
                tolerance_files([str(Path(td) / "nope.yaml")], 1024**2)
            empty = Path(td) / "empty"
            empty.mkdir()
            with self.assertRaises(OSError):
                tolerance_files([str(empty)], 1024**2)


class TestPartialAndForward20261223(unittest.TestCase):
    """V024/V025/F042/F043 (2026-12-23 11:30 session, measured)."""

    def _vector(self, sink_type, extra=""):
        text = ("[sources.in]\ntype = \"stdin\"\n[sinks.out]\n"
                f"type = \"{sink_type}\"\ninputs = [\"in\"]\n"
                "acknowledgements.enabled = true\n"
                "buffer.type = \"disk\"\n"
                "buffer.max_size = 1073741824\n" + extra)
        return audit(text)[1]

    def test_kinesis_partial_unset_high_explicit_medium_true_clean(self):
        for sink in ("aws_kinesis_streams", "aws_kinesis_firehose"):
            f = self._vector(sink)
            self.assertEqual(
                [x.severity for x in f if x.rule == "V024"], ["high"])
            f = self._vector(sink, "request_retry_partial = false\n")
            self.assertEqual(
                [x.severity for x in f if x.rule == "V024"], ["medium"])
            f = self._vector(sink, "request_retry_partial = true\n")
            self.assertFalse([x for x in f if x.rule == "V024"])

    def test_ignored_partial_on_pubsub_and_sematext(self):
        for sink in ("gcp_pubsub", "sematext_logs"):
            f = self._vector(sink, "request_retry_partial = true\n")
            self.assertEqual(
                [x.severity for x in f if x.rule == "V025"], ["medium"])
            f = self._vector(sink)
            self.assertFalse([x for x in f if x.rule == "V025"])

    def _forward(self, extra=""):
        text = ("[INPUT]\n    Name dummy\n    Tag app\n"
                "[OUTPUT]\n    Name forward\n    Match *\n"
                "    Host 127.0.0.1\n    Port 24224\n"
                "    Retry_Limit False\n" + extra)
        return audit(text)[1]

    def test_forward_defaults_flagged(self):
        f = self._forward()
        self.assertEqual(
            [x.severity for x in f if x.rule == "F042"], ["medium"])
        self.assertEqual(
            [x.severity for x in f if x.rule == "F043"], ["low"])

    def test_forward_explicit_safe_clean(self):
        f = self._forward(
            "    retain_metadata_in_forward_mode false\n"
            "    require_ack_response true\n")
        self.assertFalse([x for x in f if x.rule in ("F042", "F043")])

    def test_forward_retain_true_still_flagged(self):
        f = self._forward(
            "    retain_metadata_in_forward_mode true\n"
            "    require_ack_response true\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F042"], ["medium"])
        self.assertFalse([x for x in f if x.rule == "F043"])


class TestObjectKeyOverwrite20261223(unittest.TestCase):
    """V026/F044 (2026-12-23 12:30 session, measured)."""

    def _vector(self, sink_type, extra=""):
        text = ("[sources.in]\ntype = \"stdin\"\n[sinks.out]\n"
                f"type = \"{sink_type}\"\ninputs = [\"in\"]\n"
                "acknowledgements.enabled = true\n"
                "buffer.type = \"disk\"\n"
                "buffer.max_size = 1073741824\n" + extra)
        return audit(text)[1]

    def test_vector_uuid_off_granularity_ladder(self):
        for sink in ("aws_s3", "gcp_cloud_storage"):
            f = self._vector(sink, "filename_append_uuid = false\n"
                             'filename_time_format = ""\n')
            self.assertEqual(
                [x.severity for x in f if x.rule == "V026"], ["high"])
            f = self._vector(sink, "filename_append_uuid = false\n"
                             'filename_time_format = "%Y-%m-%d-%H-%M"\n')
            self.assertEqual(
                [x.severity for x in f if x.rule == "V026"], ["medium"])
            f = self._vector(sink, "filename_append_uuid = false\n")
            self.assertEqual(
                [x.severity for x in f if x.rule == "V026"], ["low"])
            f = self._vector(sink, "filename_append_uuid = true\n"
                             'filename_time_format = ""\n')
            self.assertFalse([x for x in f if x.rule == "V026"])
            f = self._vector(sink)
            self.assertFalse([x for x in f if x.rule == "V026"])

    def _s3(self, extra=""):
        text = ("[INPUT]\n    Name dummy\n    Tag app\n"
                "[OUTPUT]\n    Name s3\n    Match *\n"
                "    bucket b\n    Retry_Limit False\n" + extra)
        return audit(text)[1]

    def test_fluent_static_file_path_ladder(self):
        f = self._s3("    static_file_path On\n"
                     "    s3_key_format /logs/%Y/%m/%d\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F044"], ["high"])
        f = self._s3("    static_file_path On\n"
                     "    s3_key_format /logs/%Y/%m/%d/%H/%M\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F044"], ["medium"])
        f = self._s3("    static_file_path On\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F044"], ["low"])
        f = self._s3("    static_file_path On\n"
                     "    s3_key_format /logs/$UUID\n")
        self.assertFalse([x for x in f if x.rule == "F044"])
        f = self._s3("    static_file_path On\n"
                     "    s3_key_format /logs/$INDEX\n")
        self.assertFalse([x for x in f if x.rule == "F044"])
        f = self._s3("    s3_key_format /logs/%Y\n")
        self.assertFalse([x for x in f if x.rule == "F044"])


class TestIgnoreOlderAndSystemdFilter20261223(unittest.TestCase):
    """V027/F045 (2026-12-23 13:30 session, measured)."""

    def _vector(self, extra, stype="file"):
        text = ("[sources.in]\n"
                f'type = "{stype}"\n'
                'include = ["/var/log/app.log"]\n' + extra +
                "[sinks.out]\ntype = \"blackhole\"\n"
                'inputs = ["in"]\n')
        return audit(text)[1]

    def test_vector_ignore_older_ladder(self):
        cases = [("ignore_older_secs = 0\n", ["high"]),
                 ("ignore_older_secs = 60\n", ["medium"]),
                 ("ignore_older = 60\n", ["medium"]),
                 ("ignore_older_secs = 1800\n", ["low"]),
                 ("ignore_older_secs = 86400\n", []),
                 ("", [])]
        for extra, want in cases:
            f = self._vector(extra)
            self.assertEqual(
                [x.severity for x in f if x.rule == "V027"], want, extra)
        f = self._vector("ignore_older_secs = 60\n", "kubernetes_logs")
        self.assertEqual(
            [x.severity for x in f if x.rule == "V027"], ["medium"])

    def _fb(self, extra):
        text = ("[INPUT]\n    Name systemd\n    Tag host\n" + extra +
                "[OUTPUT]\n    Name null\n    Match *\n")
        return audit(text)[1]

    def test_systemd_and_same_key_contradiction(self):
        f = self._fb("    systemd_filter _SYSTEMD_UNIT=a.service\n"
                     "    systemd_filter _SYSTEMD_UNIT=b.service\n"
                     "    systemd_filter_type and\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F045"], ["high"])
        # default or: the typical multi-unit enumeration is fine
        f = self._fb("    systemd_filter _SYSTEMD_UNIT=a.service\n"
                     "    systemd_filter _SYSTEMD_UNIT=b.service\n")
        self.assertFalse([x for x in f if x.rule == "F045"])
        # and across different keys is legitimate narrowing
        f = self._fb("    systemd_filter _SYSTEMD_UNIT=a.service\n"
                     "    systemd_filter PRIORITY=3\n"
                     "    systemd_filter_type and\n")
        self.assertFalse([x for x in f if x.rule == "F045"])
        # same value twice is redundant, not contradictory
        f = self._fb("    systemd_filter _SYSTEMD_UNIT=a.service\n"
                     "    systemd_filter _SYSTEMD_UNIT=a.service\n"
                     "    systemd_filter_type and\n")
        self.assertFalse([x for x in f if x.rule == "F045"])


class TestMaxLineAndReserveData20261223(unittest.TestCase):
    """V028/F046 (2026-12-23 14:30 session, measured)."""

    def _vector(self, extra, stype="file"):
        text = ("[sources.in]\n"
                f'type = "{stype}"\n'
                'include = ["/var/log/app.log"]\n' + extra +
                "[sinks.out]\ntype = \"blackhole\"\n"
                'inputs = ["in"]\n')
        return audit(text)[1]

    def test_max_line_bytes_ladder(self):
        cases = [("max_line_bytes = 0\n", ["high"]),
                 ("max_line_bytes = 100\n", ["medium"]),
                 ("max_line_bytes = 1024\n", ["medium"]),
                 ("max_line_bytes = 8192\n", ["low"]),
                 ("max_line_bytes = 65536\n", []),
                 ("", [])]
        for extra, want in cases:
            f = self._vector(extra)
            self.assertEqual(
                [x.severity for x in f if x.rule == "V028"], want, extra)
        f = self._vector("max_line_bytes = 100\n", "kubernetes_logs")
        self.assertEqual(
            [x.severity for x in f if x.rule == "V028"], ["medium"])

    def _fb(self, filters):
        text = ("[INPUT]\n    Name tail\n    Tag kube.app\n"
                "    Path /var/log/app.log\n"
                "    DB /tmp/flb.db\n" + filters +
                "[OUTPUT]\n    Name null\n    Match *\n")
        return audit(text)[1]

    _K8S = ("[FILTER]\n    Name kubernetes\n    Match kube.*\n")
    _PARSER = ("[FILTER]\n    Name parser\n    Match kube.*\n"
               "    Key_Name log\n    Parser json\n")
    _GREP_K8S = ("[FILTER]\n    Name grep\n    Match kube.*\n"
                 "    Regex $kubernetes['namespace_name'] ^prod$\n")
    _GREP_LOG = ("[FILTER]\n    Name grep\n    Match kube.*\n"
                 "    Regex log hello\n")

    def test_reserve_data_kubernetes_grep(self):
        f = self._fb(self._K8S + self._PARSER + self._GREP_K8S)
        self.assertEqual(
            [x.severity for x in f if x.rule == "F046"], ["medium"])
        # Reserve_Data On keeps kubernetes: no finding
        f = self._fb(self._K8S + self._PARSER.replace(
            "Parser json\n", "Parser json\n    Reserve_Data On\n")
            + self._GREP_K8S)
        self.assertFalse([x for x in f if x.rule == "F046"])
        # no kubernetes filter before: provenance unprovable, no finding
        f = self._fb(self._PARSER + self._GREP_K8S)
        self.assertFalse([x for x in f if x.rule == "F046"])

    def test_preserve_key_log_grep(self):
        # Reserve_Data alone does not keep the Key_Name
        f = self._fb(self._PARSER.replace(
            "Parser json\n", "Parser json\n    Reserve_Data On\n")
            + self._GREP_LOG)
        self.assertEqual(
            [x.severity for x in f if x.rule == "F046"], ["medium"])
        f = self._fb(self._PARSER.replace(
            "Parser json\n",
            "Parser json\n    Reserve_Data On\n"
            "    Preserve_Key On\n") + self._GREP_LOG)
        self.assertFalse([x for x in f if x.rule == "F046"])
        # grep before the parser is fine
        f = self._fb(self._GREP_LOG + self._PARSER)
        self.assertFalse([x for x in f if x.rule == "F046"])
        # Exclude only stops excluding: not flagged
        f = self._fb(self._PARSER + self._GREP_LOG.replace(
            "Regex log", "Exclude log"))
        self.assertFalse([x for x in f if x.rule == "F046"])


class TestRemoveAfterAndEsDrop20261223(unittest.TestCase):
    """V029/F047 + F011 OR semantics (2026-12-23 15:30, measured)."""

    def _vector(self, extra):
        text = ("[sources.in]\n"
                'type = "file"\n'
                'include = ["/var/log/spool/*.log"]\n' + extra +
                "[sinks.out]\ntype = \"blackhole\"\n"
                'inputs = ["in"]\n')
        return audit(text)[1]

    def test_remove_after_secs_ladder(self):
        cases = [("remove_after_secs = 0\n", ["high"]),
                 ("remove_after_secs = 60\n", ["medium"]),
                 ("remove_after_secs = 300\n", ["medium"]),
                 ("remove_after_secs = 3600\n", ["low"]),
                 ("remove_after_secs = 86400\n", []),
                 ("", [])]
        for extra, want in cases:
            f = self._vector(extra)
            self.assertEqual(
                [x.severity for x in f if x.rule == "V029"], want, extra)

    def _fb_es(self, extra, name="es"):
        text = ("[INPUT]\n    Name dummy\n    Tag app\n"
                "[OUTPUT]\n    Name " + name + "\n    Match *\n"
                "    Host 127.0.0.1\n    Retry_Limit False\n" + extra)
        return audit(text)[1]

    def test_drop_unrecoverable_records(self):
        f = self._fb_es("    drop_unrecoverable_records On\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F047"], ["medium"])
        f = self._fb_es("    drop_unrecoverable_records Off\n")
        self.assertFalse([x for x in f if x.rule == "F047"])
        f = self._fb_es("")
        self.assertFalse([x for x in f if x.rule == "F047"])
        # opensearch: key accepted (--dry-run measured 2026-12-25)
        # and official docs describe the same behaviour: flagged
        f = self._fb_es("    drop_unrecoverable_records On\n",
                        name="opensearch")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F047"], ["medium"])

    def test_match_and_match_regex_are_or(self):
        # Measured 5.2.2: disjoint Match + Match_Regex both deliver.
        text = ("[INPUT]\n    Name dummy\n    Tag other.x\n"
                "[OUTPUT]\n    Name null\n    Match other.*\n"
                "    Match_Regex ^app\\.\n")
        f = audit(text)[1]
        self.assertFalse([x for x in f if x.rule == "F011"])
        # Neither pattern matches: still high.
        text = text.replace("Tag other.x", "Tag third.x")
        f = audit(text)[1]
        self.assertEqual(
            [x.severity for x in f if x.rule == "F011"], ["high"])


class TestFramingOtelTagEsIndex20261223(unittest.TestCase):
    """V030/F048/F049 (2026-12-23 16:30, measured)."""

    def _vector(self, extra):
        text = ("[sources.in]\n"
                'type = "stdin"\n' + extra +
                "[sinks.out]\ntype = \"blackhole\"\n"
                'inputs = ["in"]\n')
        return audit(text)[1]

    def test_framing_max_length_ladder(self):
        def cfg(ml, oa=None):
            x = ("[sources.in.framing]\n"
                 'method = "newline_delimited"\n'
                 "[sources.in.framing.newline_delimited]\n"
                 f"max_length = {ml}\n")
            if oa:
                x += f'oversized_action = "{oa}"\n'
            return x
        cases = [(cfg(0), ["high"]), (cfg(10), ["medium"]),
                 (cfg(1024), ["medium"]), (cfg(8192), ["low"]),
                 (cfg(65536), []), ("", []),
                 (cfg(10, "truncate"), ["low"]),
                 (cfg(8192, "truncate"), ["info"])]
        for extra, want in cases:
            f = self._vector(extra)
            self.assertEqual(
                [x.severity for x in f if x.rule == "V030"], want, extra)

    def test_otel_tag_key_ignored(self):
        def fb(extra):
            text = ("[INPUT]\n    Name opentelemetry\n"
                    "    Listen 127.0.0.1\n" + extra +
                    "[OUTPUT]\n    Name null\n    Match *\n")
            return audit(text)[1]
        f = fb("    tag_key app_tag\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F048"], ["high"])
        self.assertFalse([x for x in fb("") if x.rule == "F048"])

    def test_es_index_over_255(self):
        def fb(idx):
            text = ("[INPUT]\n    Name dummy\n    Tag app\n"
                    "[OUTPUT]\n    Name es\n    Match *\n"
                    "    Host 127.0.0.1\n    Retry_Limit False\n"
                    "    Index " + idx + "\n")
            return audit(text)[1]
        f = fb("x" * 300)
        self.assertEqual(
            [x.severity for x in f if x.rule == "F049"], ["high"])
        self.assertFalse([x for x in fb("app-logs")
                          if x.rule == "F049"])
        self.assertFalse([x for x in fb("x" * 255)
                          if x.rule == "F049"])


class TestMergedEncodingEsBuffer(unittest.TestCase):
    """V031/V032/F050 (2026-12-23 17:30; V032/F050 measured,
    V031 schema/docs based)."""

    def test_max_merged_line_bytes(self):
        def vec(extra):
            text = ("[sources.in]\n"
                    'type = "kubernetes_logs"\n' + extra +
                    "[sinks.out]\ntype = \"blackhole\"\n"
                    'inputs = ["in"]\n')
            return audit(text)[1]
        cases = [
            ("max_merged_line_bytes = 0\n", ["high"]),
            ("max_merged_line_bytes = 100\n", ["medium"]),
            ("max_merged_line_bytes = 8192\n", ["low"]),
            ("max_merged_line_bytes = 65536\n", []),
            ("", []),
            ("max_merged_line_bytes = 100\n"
             'max_merged_line_action = "truncate"\n', ["low"]),
            # caps an explicitly raised max_line_bytes
            ("max_line_bytes = 1048576\n"
             "max_merged_line_bytes = 65536\n", ["medium"]),
            # auto_partial_merge off: merged limit never applies
            ("auto_partial_merge = false\n"
             "max_merged_line_bytes = 100\n", []),
        ]
        for extra, want in cases:
            f = vec(extra)
            self.assertEqual(
                [x.severity for x in f if x.rule == "V031"], want,
                extra)

    def test_encoding_drops_message(self):
        def vec(enc):
            text = ("[sources.in]\n"
                    'type = "demo_logs"\n'
                    "[sinks.out]\n"
                    'type = "file"\ninputs = ["in"]\n'
                    'path = "/tmp/out.log"\n'
                    "[sinks.out.encoding]\n"
                    'codec = "json"\n' + enc)
            return audit(text)[1]
        cases = [
            ('except_fields = ["message"]\n', ["medium"]),
            ('except_fields = ["password"]\n', []),
            ('only_fields = ["timestamp"]\n', ["medium"]),
            ('only_fields = ["message", "timestamp"]\n', []),
            ("only_fields = []\n", ["high"]),
            ("", []),
        ]
        for enc, want in cases:
            f = vec(enc)
            self.assertEqual(
                [x.severity for x in f if x.rule == "V032"], want,
                enc)

    def test_es_buffer_size_small(self):
        def fb(buf):
            text = ("[INPUT]\n    Name dummy\n    Tag app\n"
                    "[OUTPUT]\n    Name es\n    Match *\n"
                    "    Host 127.0.0.1\n    Retry_Limit False\n"
                    + ("    Buffer_Size " + buf + "\n" if buf
                       else ""))
            return audit(text)[1]
        cases = [("1k", ["high"]), ("8k", ["medium"]),
                 ("64k", ["medium"]), ("256k", ["low"]),
                 ("512k", []), ("False", []), ("", [])]
        for buf, want in cases:
            f = fb(buf)
            self.assertEqual(
                [x.severity for x in f if x.rule == "F050"], want,
                buf)


class TestTextCodecBatchTimeout(unittest.TestCase):
    """V033/V034 (2026-12-23 18:30; both measured on 0.64.0)."""

    def test_text_codec_message_deleted(self):
        def vec(source, codec="text"):
            text = ("[sources.in]\n"
                    'type = "demo_logs"\n'
                    "[transforms.t]\n"
                    'type = "remap"\ninputs = ["in"]\n'
                    "source = '" + source + "'\n"
                    "[sinks.out]\n"
                    'type = "file"\ninputs = ["t"]\n'
                    'path = "/tmp/out.log"\n'
                    "[sinks.out.encoding]\n"
                    'codec = "' + codec + '"\n')
            return audit(text)[1]
        cases = [
            ("del(.message)", "text", ["high"]),
            (".body = del(.message)", "text", ["high"]),
            ("del(.message)", "raw_message", ["high"]),
            ('if .level == "debug" { del(.message) }',
             "text", ["medium"]),
            (". = parse_json!(.message)", "text", ["medium"]),
            ('del(.message); .message = "restored"', "text", []),
            (". = parse_json!(.message); .message = .msg",
             "text", []),
            ("del(.message)", "json", []),
            ('.level = "info"', "text", []),
        ]
        for source, codec, want in cases:
            f = vec(source, codec)
            self.assertEqual(
                [x.severity for x in f if x.rule == "V033"], want,
                source + " / " + codec)

    def test_batch_timeout_extreme(self):
        def vec(sink_type, timeout):
            text = ("[sources.in]\n"
                    'type = "demo_logs"\n'
                    "[sinks.out]\n"
                    'type = "' + sink_type + '"\n'
                    'inputs = ["in"]\n'
                    "[sinks.out.batch]\n"
                    "timeout_secs = " + timeout + "\n")
            return audit(text)[1]
        cases = [
            ("http", "3600", ["medium"]),
            ("http", "120", ["low"]),
            ("http", "30", []),
            ("http", '"${BATCH_TIMEOUT}"', ["info"]),
            ("aws_s3", "300", []),
            ("aws_s3", "7200", ["low"]),
            ("aws_s3", "86400", ["medium"]),
        ]
        for sink_type, timeout, want in cases:
            f = vec(sink_type, timeout)
            self.assertEqual(
                [x.severity for x in f if x.rule == "V034"], want,
                sink_type + " " + timeout)


class TestThrottleRoutes20261223(unittest.TestCase):
    """F051/F052 (2026-12-23 19:30, measured on Fluent Bit 5.2.2):
    throttle defaults Rate=1/Interval=1 (20 records -> 5 delivered,
    Rate=abc falls back to 1, no warning); direct routes without a
    condition.default route drop unmatched records even with a
    match="*" output, and a condition-less route delivers nothing."""

    def _fb(self, filter_lines="", match="*"):
        text = ("service:\n  flush: 1\n"
                "pipeline:\n"
                "  inputs:\n"
                "    - name: dummy\n"
                "      tag: app.logs\n"
                "  filters:\n"
                "    - name: throttle\n"
                f'      match: "{match}"\n'
                + filter_lines
                + "  outputs:\n"
                "    - name: stdout\n"
                '      match: "*"\n')
        return audit(text)[1]

    def test_throttle_filter_extreme(self):
        cases = [
            ("", "*", ["medium"]),                     # default Rate=1
            ("      rate: abc\n", "*", ["medium"]),   # invalid -> 1
            ("      rate: 1\n      interval: 60s\n", "*", ["medium"]),
            ("      rate: 1\n      interval: 60s\n", "noisy.*", ["low"]),
            ("      rate: 1\n      interval: 1s\n", "*", ["low"]),
            ("      rate: 1\n      interval: 1s\n"
             "      print_status: true\n", "*", ["info"]),
            ("      rate: 1000\n      interval: 1s\n", "*", []),
            ("      rate: 60\n      interval: 1m\n", "*", ["low"]),
        ]
        for lines, match, want in cases:
            f = self._fb(lines, match)
            self.assertEqual(
                [x.severity for x in f if x.rule == "F051"], want,
                lines + " / " + match)
        classic = ("[INPUT]\n    Name tail\n    Path /var/log/a.log\n"
                   "    Tag app\n[FILTER]\n    Name throttle\n"
                   "    Match *\n[OUTPUT]\n    Name stdout\n"
                   "    Match *\n")
        self.assertEqual(
            [x.severity for x in audit(classic)[1] if x.rule == "F051"],
            ["medium"])

    def test_routes_without_default(self):
        def fb(routes):
            text = ("service:\n  flush: 1\n"
                    "pipeline:\n"
                    "  inputs:\n"
                    "    - name: dummy\n"
                    "      tag: app.logs\n"
                    "      routes:\n"
                    "        logs:\n"
                    + routes
                    + "  outputs:\n"
                    "    - name: stdout\n"
                    "      alias: err\n"
                    '      match: "x.*"\n'
                    "    - name: stdout\n"
                    "      alias: all\n"
                    '      match: "*"\n')
            return audit(text)[1]
        cond = ("          - name: error_logs\n"
                "            condition:\n"
                "              op: and\n"
                '              rules: [{field: "$level", op: eq, '
                'value: "ERROR"}]\n'
                "            to: {outputs: [err]}\n")
        default = ("          - name: default_logs\n"
                   "            condition: {default: true}\n"
                   "            to: {outputs: [all]}\n")
        uncond = ("          - name: all_logs\n"
                  "            to: {outputs: [all]}\n")
        for routes, want in [(cond, ["medium"]),
                             (cond + default, []),
                             (uncond, ["medium"])]:
            f = fb(routes)
            self.assertEqual(
                [x.severity for x in f if x.rule == "F052"], want, routes)


class TestDedupeSample20261223(unittest.TestCase):
    """V035/V036 measured on Vector 0.64.0, session 2026-12-23 20:30."""

    def _vector(self, transform_body):
        text = ("[sources.in]\ntype = \"stdin\"\n"
                "[transforms.t]\ntype = \"" + transform_body[0] + "\"\n"
                "inputs = [\"in\"]\n" + transform_body[1]
                + "[sinks.out]\ntype = \"console\"\n"
                "inputs = [\"t\"]\n")
        return audit(text)[1]

    def test_dedupe_empty_match_high(self):
        f = self._vector(("dedupe", "fields.match = []\n"))
        self.assertEqual(
            [x.severity for x in f if x.rule == "V035"], ["high"])

    def test_dedupe_match_id_no_v035(self):
        f = self._vector(("dedupe", 'fields.match = ["id"]\n'))
        self.assertEqual([x for x in f if x.rule == "V035"], [])

    def test_dedupe_ignore_identifying_medium(self):
        f = self._vector(
            ("dedupe", 'fields.ignore = ["timestamp", "message", "id"]\n'))
        self.assertEqual(
            [x.severity for x in f if x.rule == "V035"], ["medium"])

    def test_dedupe_ignore_timestamp_only_low(self):
        f = self._vector(("dedupe", 'fields.ignore = ["timestamp"]\n'))
        self.assertEqual(
            [x.severity for x in f if x.rule == "V035"], ["low"])

    def test_dedupe_ignore_timestamp_huge_cache_medium(self):
        f = self._vector(
            ("dedupe",
             'fields.ignore = ["timestamp"]\ncache.num_events = 10000000\n'))
        self.assertEqual(
            [x.severity for x in f if x.rule == "V035"], ["medium"])

    def test_sample_ratio_field_fallback_medium_no_v019(self):
        f = self._vector(
            ("sample", 'ratio = 0.01\nratio_field = "sr"\n'))
        self.assertEqual(
            [x.severity for x in f if x.rule == "V036"], ["medium"])
        self.assertEqual([x for x in f if x.rule == "V019"], [])

    def test_sample_ratio_field_safe_static_info(self):
        f = self._vector(
            ("sample", 'ratio = 1.0\nratio_field = "sr"\n'))
        self.assertEqual(
            [x.severity for x in f if x.rule == "V036"], ["info"])

    def test_sample_rate_field_fallback_low(self):
        f = self._vector(
            ("sample", 'rate = 20\nrate_field = "rf"\n'))
        self.assertEqual(
            [x.severity for x in f if x.rule == "V036"], ["low"])

    def test_sample_static_extreme_still_v019(self):
        f = self._vector(("sample", "ratio = 0.001\n"))
        self.assertEqual(
            [x.severity for x in f if x.rule == "V019"], ["medium"])
        self.assertEqual([x for x in f if x.rule == "V036"], [])

    def test_dedupe_yaml_block_list_ignore(self):
        text = ("sources:\n  in:\n    type: stdin\n"
                "transforms:\n  d:\n    type: dedupe\n"
                "    inputs: [in]\n    fields:\n      ignore:\n"
                "        - timestamp\n        - message\n"
                "sinks:\n  out:\n    type: console\n"
                "    inputs: [d]\n")
        f = audit(text)[1]
        self.assertEqual(
            [x.severity for x in f if x.rule == "V035"], ["medium"])


class TestRoutesSignalDest20261223(unittest.TestCase):
    """F053/F054 measured on Fluent Bit 5.2.2, session 2026-12-23 20:30."""

    def _fb(self, inp, outputs):
        text = ("service:\n  flush: 1\n"
                "pipeline:\n  inputs:\n" + inp
                + "  outputs:\n" + outputs)
        return audit(text)[1]

    _OUT = ("    - name: stdout\n      alias: err\n"
            '      match: "x.*"\n'
            "    - name: stdout\n      alias: all\n"
            '      match: "*"\n')

    def test_otlp_logs_route_only_medium(self):
        inp = ("    - name: opentelemetry\n      tag: otlp.logs\n"
               "      routes:\n        logs:\n"
               "          - name: default_logs\n"
               "            condition: {default: true}\n"
               "            to: {outputs: [all]}\n")
        f = self._fb(inp, self._OUT)
        self.assertEqual(
            [x.severity for x in f if x.rule == "F053"], ["medium"])

    def test_otlp_all_signals_same_output_high(self):
        routes = ""
        for sig in ("logs", "metrics", "traces"):
            routes += (f"        {sig}:\n"
                       f"          - name: default_{sig}\n"
                       "            condition: {default: true}\n"
                       "            to: {outputs: [all]}\n")
        inp = ("    - name: opentelemetry\n      tag: otlp.logs\n"
               "      routes:\n" + routes)
        f = self._fb(inp, self._OUT)
        self.assertEqual(
            [x.severity for x in f if x.rule == "F053"], ["high"])

    def test_otlp_separate_outputs_no_f053(self):
        out = self._OUT + ("    - name: stdout\n      alias: met\n"
                           '      match: "*"\n'
                           "    - name: stdout\n      alias: trc\n"
                           '      match: "*"\n')
        routes = ""
        for sig, dest in (("logs", "all"), ("metrics", "met"),
                          ("traces", "trc")):
            routes += (f"        {sig}:\n"
                       f"          - name: default_{sig}\n"
                       "            condition: {default: true}\n"
                       f"            to: {{outputs: [{dest}]}}\n")
        inp = ("    - name: opentelemetry\n      tag: otlp.logs\n"
               "      routes:\n" + routes)
        f = self._fb(inp, out)
        self.assertEqual([x for x in f if x.rule == "F053"], [])

    def test_route_dest_typo_default_high(self):
        inp = ("    - name: dummy\n      tag: app.logs\n"
               "      routes:\n        logs:\n"
               "          - name: error_logs\n"
               "            condition:\n              op: and\n"
               '              rules: [{field: "$level", op: eq, '
               'value: "ERROR"}]\n'
               "            to: {outputs: [err]}\n"
               "          - name: default_logs\n"
               "            condition: {default: true}\n"
               "            to: {outputs: [al]}\n")
        f = self._fb(inp, self._OUT)
        self.assertEqual(
            [x.severity for x in f if x.rule == "F054"], ["high"])

    def test_route_dest_block_list_valid(self):
        inp = ("    - name: dummy\n      tag: app.logs\n"
               "      routes:\n        logs:\n"
               "          - name: default_logs\n"
               "            condition: {default: true}\n"
               "            to:\n              outputs:\n"
               "                - all\n")
        f = self._fb(inp, self._OUT)
        self.assertEqual([x for x in f if x.rule == "F054"], [])

    def test_route_dest_plugin_name_with_alias_invalid(self):
        inp = ("    - name: dummy\n      tag: app.logs\n"
               "      routes:\n        logs:\n"
               "          - name: error_logs\n"
               "            condition:\n              op: and\n"
               '              rules: [{field: "$level", op: eq, '
               'value: "ERROR"}]\n'
               "            to: {outputs: [err]}\n"
               "          - name: default_logs\n"
               "            condition: {default: true}\n"
               "            to: {outputs: [stdout]}\n")
        f = self._fb(inp, self._OUT)
        self.assertEqual(
            [x.severity for x in f if x.rule == "F054"], ["high"])


class TestSession2130Rules(unittest.TestCase):
    """V037-V039/F055 measured 2026-12-23 21:30 (Vector 0.64.0 /
    Fluent Bit 5.2.2). Also KNOWN_RULES must cover every emitted ID
    (it had lagged at V028/F046, so newer rules could not be
    suppressed)."""

    def _vec(self, text):
        from logpipe_audit.audit import audit_vector
        return audit_vector(text)

    def test_known_rules_covers_new_ids(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V029", "V036", "V037", "V038", "V039",
                     "F047", "F054", "F055"):
            self.assertIn(rule, KNOWN_RULES)

    def test_v037_relaxed_unmatched_wildcard_high(self):
        f = self._vec(
            "wildcard_matching: relaxed\n"
            "sources:\n  app: {type: stdin}\n"
            "transforms:\n  parse:\n    type: remap\n"
            "    inputs: [app]\n    source: '.level = \"info\"'\n"
            "sinks:\n  out:\n    type: console\n"
            "    inputs: [\"parse-*\"]\n"
            "    encoding: {codec: json}\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "V037"], ["high"])

    def test_v037_relaxed_matching_wildcard_low(self):
        f = self._vec(
            "wildcard_matching: relaxed\n"
            "sources:\n  app: {type: stdin}\n"
            "sinks:\n  out:\n    type: console\n"
            "    inputs: [\"ap*\"]\n"
            "    encoding: {codec: json}\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "V037"], ["low"])

    def test_v037_no_relaxed_no_finding(self):
        f = self._vec(
            "sources:\n  app: {type: stdin}\n"
            "sinks:\n  out:\n    type: console\n"
            "    inputs: [\"parse-*\"]\n"
            "    encoding: {codec: json}\n")
        self.assertEqual([x for x in f if x.rule == "V037"], [])

    def _tag(self, action, limit):
        return self._vec(
            "sources:\n  app: {type: stdin}\n"
            "transforms:\n  limit:\n"
            "    type: tag_cardinality_limit\n"
            "    inputs: [app]\n"
            f"    value_limit: {limit}\n"
            + (f"    limit_exceeded_action: {action}\n" if action else "")
            + "sinks:\n  out:\n    type: console\n"
            "    inputs: [limit]\n"
            "    encoding: {codec: json}\n")

    def test_v038_drop_event_small_limit_high(self):
        f = self._tag("drop_event", 3)
        self.assertEqual(
            [x.severity for x in f if x.rule == "V038"], ["high"])

    def test_v038_drop_event_large_limit_low(self):
        f = self._tag("drop_event", 100000)
        self.assertEqual(
            [x.severity for x in f if x.rule == "V038"], ["low"])

    def test_v038_drop_tag_and_default_no_finding(self):
        for action in ("drop_tag", None):
            f = self._tag(action, 3)
            self.assertEqual([x for x in f if x.rule == "V038"], [])

    def _lua(self, body):
        return self._vec(
            "sources:\n  app: {type: stdin}\n"
            "transforms:\n  enrich:\n    type: lua\n"
            "    inputs: [app]\n    version: \"2\"\n"
            "    hooks:\n      process: |\n"
            + "".join("        " + ln + "\n" for ln in body)
            + "sinks:\n  out:\n    type: console\n"
            "    inputs: [enrich]\n"
            "    encoding: {codec: json}\n")

    def test_v039_no_emit_high(self):
        f = self._lua(["function (event, emit)",
                       "  event.log.x = 1",
                       "end"])
        self.assertEqual(
            [x.severity for x in f if x.rule == "V039"], ["high"])

    def test_v039_conditional_emit_medium(self):
        f = self._lua(["function (event, emit)",
                       "  if event.log.level == \"error\" then",
                       "    emit(event)",
                       "  end",
                       "end"])
        self.assertEqual(
            [x.severity for x in f if x.rule == "V039"], ["medium"])

    def test_v039_unconditional_emit_no_finding(self):
        f = self._lua(["function (event, emit)",
                       "  event.log.x = 1",
                       "  emit(event)",
                       "end"])
        self.assertEqual([x for x in f if x.rule == "V039"], [])

    def test_v039_commented_emit_still_high(self):
        f = self._lua(["function (event, emit)",
                       "  -- emit(event)",
                       "end"])
        self.assertEqual(
            [x.severity for x in f if x.rule == "V039"], ["high"])

    def _fb_otel(self, extra):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(
            "pipeline:\n  inputs:\n    - name: dummy\n"
            "      dummy: '{\"log\":\"x\"}'\n"
            "  outputs:\n    - name: opentelemetry\n"
            "      match: '*'\n      host: 127.0.0.1\n"
            "      logs_body_key: $log\n" + extra)

    def test_f055_body_key_without_attributes_medium(self):
        f = self._fb_otel("")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F055"], ["medium"])

    def test_f055_attributes_true_no_finding(self):
        f = self._fb_otel("      logs_body_key_attributes: true\n")
        self.assertEqual([x for x in f if x.rule == "F055"], [])

    def test_f055_no_body_key_no_finding(self):
        from logpipe_audit.audit import audit_fluent_bit
        f = audit_fluent_bit(
            "pipeline:\n  inputs:\n    - name: dummy\n"
            "      dummy: '{\"log\":\"x\"}'\n"
            "  outputs:\n    - name: opentelemetry\n"
            "      match: '*'\n      host: 127.0.0.1\n")
        self.assertEqual([x for x in f if x.rule == "F055"], [])


class TestSession2230Rules(unittest.TestCase):
    """V040/F056-F058 measured 2026-12-23 22:30 (Vector 0.64.0 /
    Fluent Bit 5.2.2)."""

    def _vec(self, text):
        from logpipe_audit.audit import audit_vector
        return audit_vector(text)

    def _fb(self, text):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(text)

    def test_known_rules_covers_new_ids(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V040", "F056", "F057", "F058"):
            self.assertIn(rule, KNOWN_RULES)

    def _agg(self, extra):
        return self._vec(
            "sources:\n  in: {type: stdin}\n"
            "transforms:\n  agg:\n    type: aggregate\n"
            "    inputs: [in]\n" + extra
            + "sinks:\n  out: {type: console, inputs: [agg]}\n")

    def test_v040_empty_event_time_medium(self):
        f = self._agg("    event_time: {}\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "V040"], ["medium"])

    def test_v040_explicit_strict_low(self):
        f = self._agg(
            "    event_time:\n      allowed_lateness_ms: 0\n"
            "      late_events: {strategy: drop}\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "V040"], ["low"])

    def test_v040_forward_metric_types_medium(self):
        f = self._agg(
            "    event_time:\n      late_events:\n"
            "        strategy: forward\n"
            "        metric_types: [distribution]\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "V040"], ["medium"])

    def test_v040_forward_all_safe_no_finding(self):
        f = self._agg(
            "    event_time:\n"
            "      late_events: {strategy: forward}\n"
            "      missing_timestamp: use_system_time\n"
            "      max_future_ms: 0\n")
        self.assertEqual([x for x in f if x.rule == "V040"], [])

    def test_v040_no_event_time_no_finding(self):
        f = self._agg("")
        self.assertEqual([x for x in f if x.rule == "V040"], [])

    def test_v040_toml_empty_table_medium(self):
        f = self._vec(
            "[sources.in]\ntype = 'stdin'\n"
            "[transforms.agg]\ntype = 'aggregate'\ninputs = ['in']\n"
            "[transforms.agg.event_time]\n"
            "[sinks.out]\ntype = 'console'\ninputs = ['agg']\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "V040"], ["medium"])

    def _sampling(self, extra):
        return self._fb(
            "pipeline:\n  inputs:\n    - name: opentelemetry\n"
            "      port: 4318\n      processors:\n        traces:\n"
            "          - name: sampling\n"
            "            type: probabilistic\n" + extra
            + "  outputs:\n    - name: stdout\n      match: '*'\n")

    def test_f056_fraction_below_one_high(self):
        f = self._sampling(
            "            sampling_settings:\n"
            "              sampling_percentage: 0.1\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F056"], ["high"])

    def test_f056_one_point_zero_high(self):
        f = self._sampling(
            "            sampling_settings:\n"
            "              sampling_percentage: 1.0\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F056"], ["high"])

    def test_f056_fraction_medium(self):
        f = self._sampling(
            "            sampling_settings:\n"
            "              sampling_percentage: 2.5\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F056"], ["medium"])

    def test_f056_omitted_medium(self):
        f = self._sampling("")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F056"], ["medium"])

    def test_f056_integer_no_finding(self):
        f = self._sampling(
            "            sampling_settings:\n"
            "              sampling_percentage: 10\n")
        self.assertEqual([x for x in f if x.rule == "F056"], [])

    def test_f056_over_100_low(self):
        f = self._sampling(
            "            sampling_settings:\n"
            "              sampling_percentage: 101\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F056"], ["low"])

    def _cloudwatch(self, template, extra=""):
        return self._fb(
            "pipeline:\n  inputs:\n    - name: dummy\n"
            "      dummy: '{\"message\":\"x\"}'\n"
            "  outputs:\n    - name: cloudwatch_logs\n"
            "      match: '*'\n      region: us-east-1\n"
            "      log_group_name: /apps/fallback\n"
            f"      log_group_template: {template}\n"
            "      log_stream_prefix: fluentbit-\n" + extra)

    def test_f057_dynamic_template_no_auto_medium(self):
        f = self._cloudwatch("/apps/$namespace_name")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F057"], ["medium"])

    def test_f057_explicit_false_low(self):
        f = self._cloudwatch(
            "/apps/$namespace_name",
            "      auto_create_group: false\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F057"], ["low"])

    def test_f057_auto_true_no_finding(self):
        f = self._cloudwatch(
            "/apps/$namespace_name",
            "      auto_create_group: true\n")
        self.assertEqual([x for x in f if x.rule == "F057"], [])

    def test_f057_static_template_no_finding(self):
        f = self._cloudwatch("/apps/static")
        self.assertEqual([x for x in f if x.rule == "F057"], [])

    def _fts(self, extra=""):
        return self._fb(
            "pipeline:\n  inputs:\n    - name: dummy\n"
            "      dummy: '{\"message\":\"x\"}'\n"
            "      processors:\n        logs:\n"
            "          - name: fts\n            script: policy.lua\n"
            + extra
            + "  outputs:\n    - name: stdout\n      match: '*'\n")

    def test_f058_error_mode_omitted_low(self):
        f = self._fts()
        self.assertEqual(
            [x.severity for x in f if x.rule == "F058"], ["low"])

    def test_f058_error_mode_explicit_no_finding(self):
        for mode in ("keep", "drop"):
            f = self._fts(f"            error_mode: {mode}\n")
            self.assertEqual([x for x in f if x.rule == "F058"], [])


class TestSession2330Rules(unittest.TestCase):
    """V041/V042/F059-F062 measured 2026-12-23 23:30 (Vector 0.64.0 /
    Fluent Bit 5.2.2)."""

    def _vec(self, text):
        from logpipe_audit.audit import audit_vector
        return audit_vector(text)

    def _fb(self, text):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(text)

    def test_known_rules_covers_new_ids(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V041", "V042", "F059", "F060", "F061", "F062"):
            self.assertIn(rule, KNOWN_RULES)

    def _ita(self, extra=""):
        return self._vec(
            "sources:\n  in: {type: stdin}\n"
            "transforms:\n  ita:\n"
            "    type: incremental_to_absolute\n"
            "    inputs: [in]\n" + extra
            + "sinks:\n  out: {type: console, inputs: [ita]}\n")

    def test_v041_unset_ttl_low(self):
        f = self._ita()
        self.assertEqual(
            [x.severity for x in f if x.rule == "V041"], ["low"])

    def test_v041_small_max_events_medium(self):
        f = self._ita("    cache: {max_events: 2}\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "V041"], ["medium"])

    def test_v041_explicit_ttl_300_no_finding(self):
        f = self._ita("    cache: {time_to_live: 300}\n")
        self.assertEqual([x for x in f if x.rule == "V041"], [])

    def test_v041_short_ttl_medium(self):
        f = self._ita("    cache: {time_to_live: 30}\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "V041"], ["medium"])

    def _win(self, extra=""):
        return self._vec(
            "sources:\n  in: {type: stdin}\n"
            "transforms:\n  w:\n    type: window\n"
            "    inputs: [in]\n"
            "    flush_when: '.level == \"ERROR\"'\n" + extra
            + "sinks:\n  out: {type: console, inputs: [w]}\n")

    def test_v042_default_low(self):
        f = self._win()
        self.assertEqual(
            [x.severity for x in f if x.rule == "V042"], ["low"])

    def test_v042_small_before_medium(self):
        f = self._win("    num_events_before: 3\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "V042"], ["medium"])

    def _classic(self, filters):
        return self._fb(
            "[INPUT]\n    Name dummy\n    Dummy {\"x\":1}\n"
            + filters
            + "[OUTPUT]\n    Name stdout\n    Match *\n")

    def test_f059_expect_exit_medium(self):
        f = self._classic(
            "[FILTER]\n    Name expect\n    Match *\n"
            "    key_exists level\n    action exit\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F059"], ["medium"])

    def test_f059_expect_no_exit_no_finding(self):
        f = self._classic(
            "[FILTER]\n    Name expect\n    Match *\n"
            "    key_exists level\n")
        self.assertEqual([x for x in f if x.rule == "F059"], [])

    def test_f060_allowlist_starves_grep_medium(self):
        f = self._classic(
            "[FILTER]\n    Name record_modifier\n    Match *\n"
            "    allowlist_key message\n"
            "[FILTER]\n    Name grep\n    Match *\n"
            "    Regex level ^ERROR$\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F060"], ["medium"])

    def test_f060_allowlisted_field_no_finding(self):
        f = self._classic(
            "[FILTER]\n    Name record_modifier\n    Match *\n"
            "    allowlist_key message\n"
            "    allowlist_key level\n"
            "[FILTER]\n    Name grep\n    Match *\n"
            "    Regex level ^ERROR$\n")
        self.assertEqual([x for x in f if x.rule == "F060"], [])

    def test_f061_lua_filter_low(self):
        f = self._classic(
            "[FILTER]\n    Name lua\n    Match *\n"
            "    script /etc/fluent-bit/f.lua\n    call cb\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F061"], ["low"])

    def test_f062_nest_lift_no_prefix_low(self):
        f = self._classic(
            "[FILTER]\n    Name nest\n    Match *\n"
            "    Operation lift\n    Nested_under kubernetes\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F062"], ["low"])

    def test_f062_nest_lift_with_prefix_no_finding(self):
        f = self._classic(
            "[FILTER]\n    Name nest\n    Match *\n"
            "    Operation lift\n    Nested_under kubernetes\n"
            "    Add_prefix k8s_\n")
        self.assertEqual([x for x in f if x.rule == "F062"], [])


class TestSession0030Rules(unittest.TestCase):
    """F063/F064 measured 2026-12-24 (Fluent Bit 5.2.2)."""

    def _fb(self, text):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(text)

    def _classic(self, filters):
        return self._fb(
            "[INPUT]\n    Name dummy\n    Dummy {\"x\":1}\n"
            + filters
            + "[OUTPUT]\n    Name stdout\n    Match *\n")

    def test_known_rules_covers_new_ids(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("F063", "F064"):
            self.assertIn(rule, KNOWN_RULES)

    def test_f063_remove_wildcard_prefix_high(self):
        f = self._classic(
            "[FILTER]\n    Name modify\n    Match *\n"
            "    Remove_wildcard k_\n"
            "[FILTER]\n    Name grep\n    Match *\n"
            "    Regex k_env prod\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F063"], ["high"])

    def test_f063_star_pattern_no_finding(self):
        # Measured: Remove_wildcard is a literal prefix, k_* is a no-op.
        f = self._classic(
            "[FILTER]\n    Name modify\n    Match *\n"
            "    Remove_wildcard k_*\n"
            "[FILTER]\n    Name grep\n    Match *\n"
            "    Regex k_env prod\n")
        self.assertEqual([x for x in f if x.rule == "F063"], [])

    def test_f063_remove_and_rename_high(self):
        for rule in ("Remove level\n", "Rename level severity\n"):
            f = self._classic(
                "[FILTER]\n    Name modify\n    Match *\n"
                "    " + rule
                + "[FILTER]\n    Name grep\n    Match *\n"
                "    Regex level ^ERROR$\n")
            self.assertEqual(
                [x.severity for x in f if x.rule == "F063"], ["high"])

    def test_f063_readded_no_finding(self):
        f = self._classic(
            "[FILTER]\n    Name modify\n    Match *\n"
            "    Remove_wildcard k_\n"
            "[FILTER]\n    Name modify\n    Match *\n"
            "    Set k_env prod\n"
            "[FILTER]\n    Name grep\n    Match *\n"
            "    Regex k_env prod\n")
        self.assertEqual([x for x in f if x.rule == "F063"], [])

    def test_f063_condition_medium(self):
        f = self._classic(
            "[FILTER]\n    Name modify\n    Match *\n"
            "    Condition Key_exists debug\n"
            "    Remove level\n"
            "[FILTER]\n    Name grep\n    Match *\n"
            "    Regex level ^ERROR$\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F063"], ["medium"])

    def test_f064_default_buffer_low(self):
        f = self._classic(
            "[FILTER]\n    Name kubernetes\n    Match kube.*\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F064"], ["low"])

    def test_f064_grep_ref_medium(self):
        f = self._classic(
            "[FILTER]\n    Name kubernetes\n    Match kube.*\n"
            "[FILTER]\n    Name grep\n    Match kube.*\n"
            "    Regex $kubernetes['labels']['app'] myapp\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F064"], ["medium"])

    def test_f064_unlimited_no_finding(self):
        f = self._classic(
            "[FILTER]\n    Name kubernetes\n    Match kube.*\n"
            "    Buffer_Size 0\n")
        self.assertEqual([x for x in f if x.rule == "F064"], [])


class TestSession0130Rules(unittest.TestCase):
    """F065 measured 2026-12-24 (Fluent Bit 5.2.2); F066 docs/source."""

    def _fb(self, text):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(text)

    def test_known_rules_covers_new_ids(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("F065", "F066"):
            self.assertIn(rule, KNOWN_RULES)

    def _tail(self, limit):
        return self._fb(
            "[SERVICE]\n    multiline_buffer_limit " + limit + "\n"
            "[INPUT]\n    Name tail\n    Path /x.log\n    Tag app\n"
            "    multiline.parser java\n    DB /tmp/d.db\n"
            "    Mem_Buf_Limit 10M\n"
            "[OUTPUT]\n    Name stdout\n    Match *\n")

    def test_f065_tiny_limit_medium(self):
        # Measured: limit=200 split one 21-line message into 19
        # records, flag only in metadata.
        f = self._tail("200")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F065"], ["medium"])

    def test_f065_128k_low(self):
        f = self._tail("128K")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F065"], ["low"])

    def test_f065_disabled_and_large_no_finding(self):
        for limit in ("0", "2M"):
            f = self._tail(limit)
            self.assertEqual([x for x in f if x.rule == "F065"], [])

    def test_f065_no_multiline_no_finding(self):
        f = self._fb(
            "[SERVICE]\n    multiline_buffer_limit 200\n"
            "[INPUT]\n    Name dummy\n    Dummy {\"x\":1}\n"
            "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual([x for x in f if x.rule == "F065"], [])

    def _kafka(self, extra):
        return self._fb(
            "[INPUT]\n    Name kafka\n    Brokers b:9092\n"
            "    Topics app\n    Mem_Buf_Limit 10M\n" + extra
            + "[OUTPUT]\n    Name stdout\n    Match *\n")

    def test_f066_defaults_medium(self):
        f = self._kafka("")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F066"], ["medium"])

    def test_f066_group_only_low(self):
        f = self._kafka("    group_id app-etl\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F066"], ["low"])

    def test_f066_explicit_earliest_no_finding(self):
        f = self._kafka(
            "    group_id app-etl\n"
            "    rdkafka.auto.offset.reset earliest\n")
        self.assertEqual([x for x in f if x.rule == "F066"], [])


class TestSession0230Rules(unittest.TestCase):
    """F067/F017-default measured 2026-12-24 (Fluent Bit 5.2.2);
    V043 upstream issue #27666 + 0.64.0 schema."""

    def _fb(self, text):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(text)

    def test_known_rules_covers_new_ids(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V043", "F067"):
            self.assertIn(rule, KNOWN_RULES)

    def _ml(self, extra):
        return self._fb(
            "[INPUT]\n    Name tail\n    Path /x.log\n    Tag app\n"
            "    DB /tmp/d.db\n    Mem_Buf_Limit 10M\n"
            "    Skip_Long_Lines On\n"
            "[FILTER]\n    Name multiline\n    Match *\n"
            "    multiline.key_content log\n"
            "    multiline.parser java\n" + extra
            + "[OUTPUT]\n    Name stdout\n    Match *\n")

    def test_f067_buffer_off_medium(self):
        f = self._ml("    Buffer Off\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F067"], ["medium"])

    def test_f067_unset_and_on_no_finding(self):
        # Measured: unset defaults to on and joins across chunks.
        for extra in ("", "    Buffer On\n"):
            f = self._ml(extra)
            self.assertEqual([x for x in f if x.rule == "F067"], [])

    def _win(self, extra):
        from logpipe_audit.audit import audit_vector
        return audit_vector(
            '[sources.win]\ntype = "windows_event_log"\n' + extra
            + '[sinks.out]\ntype = "console"\ninputs = ["win"]\n')

    def test_v043_unset_low(self):
        f = self._win("")
        self.assertEqual(
            [x.severity for x in f if x.rule == "V043"], ["low"])

    def test_v043_include_xml_true_no_finding(self):
        f = self._win("include_xml = true\n")
        self.assertEqual([x for x in f if x.rule == "V043"], [])


class TestSession0330Rules(unittest.TestCase):
    """F068/F069 measured 2026-12-24 (Fluent Bit 5.2.2, dummy input).

    F068: rewrite_tag Rule $msg .* other.tag false with only
    Match app.* delivered 0/3, no warning; Match other.* 3/3;
    KEEP=true with only the original receiver delivered 3/3 while
    the copy vanished. F069: Whitelist_key level,message delivered
    0/3 even for records carrying level; separate lines 3/3.
    """

    def _fb(self, text):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(text)

    def _rw(self, rule, out_match):
        return self._fb(
            "[INPUT]\n    Name dummy\n    Tag app.log\n"
            "[FILTER]\n    Name rewrite_tag\n    Match app.*\n"
            f"    Rule {rule}\n"
            "[OUTPUT]\n    Name stdout\n"
            f"    Match {out_match}\n")

    def test_f068_keep_false_no_receiver_high(self):
        f = self._rw("$msg .* other.tag false", "app.*")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F068"], ["high"])

    def test_f068_keep_true_no_receiver_medium(self):
        f = self._rw("$msg .* other.tag true", "app.*")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F068"], ["medium"])

    def test_f068_receiver_present_no_finding(self):
        for match in ("other.*", "*", "app.*\n[OUTPUT]\n"
                      "    Name stdout\n    Match other.tag"):
            f = self._rw("$msg .* other.tag false", match)
            self.assertEqual([x for x in f if x.rule == "F068"], [])

    def test_f068_dynamic_tag_info(self):
        f = self._rw("$level ^error$ errors.$TAG false", "app.*")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F068"], ["info"])

    def test_f068_chained_rewrite_suppressed(self):
        f = self._fb(
            "[INPUT]\n    Name dummy\n    Tag app.log\n"
            "[FILTER]\n    Name rewrite_tag\n    Match app.*\n"
            "    Rule $msg .* other.tag false\n"
            "[FILTER]\n    Name rewrite_tag\n    Match other.*\n"
            "    Rule $msg .* app.final false\n"
            "[OUTPUT]\n    Name stdout\n    Match app.*\n")
        self.assertEqual([x for x in f if x.rule == "F068"], [])

    def test_f069_comma_whitelist_high(self):
        f = self._fb(
            "[INPUT]\n    Name dummy\n    Tag app.log\n"
            "[FILTER]\n    Name record_modifier\n    Match *\n"
            "    Whitelist_key level,message\n"
            "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F069"], ["high"])

    def test_f069_separate_lines_and_yaml_list_no_finding(self):
        f = self._fb(
            "[INPUT]\n    Name dummy\n    Tag app.log\n"
            "[FILTER]\n    Name record_modifier\n    Match *\n"
            "    Whitelist_key level\n"
            "    Whitelist_key message\n"
            "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual([x for x in f if x.rule == "F069"], [])
        _, findings = audit(
            "pipeline:\n  inputs:\n    - name: dummy\n"
            "      tag: app.log\n  filters:\n"
            "    - name: record_modifier\n      match: '*'\n"
            "      whitelist_key: [level, message]\n"
            "  outputs:\n    - name: stdout\n      match: '*'\n")
        self.assertEqual(
            [x for x in findings if x.rule == "F069"], [])


class TestSession0630Rules(unittest.TestCase):
    """F070 measured 2026-12-24 (Fluent Bit 5.2.2, dummy input).

    Whitelist_key lev.* and .* delivered 0/3 with no warning; the
    exact key level delivered 3/3. Whitelist_key tenant plus
    Record tenant default delivered 3/3 carrying only tenant, and
    UUID_key likewise rescued the record with only the UUID.
    """

    def _fb(self, text):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(text)

    def _rm(self, lines):
        return self._fb(
            "[INPUT]\n    Name dummy\n    Tag app.log\n"
            "[FILTER]\n    Name record_modifier\n    Match *\n"
            + lines
            + "[OUTPUT]\n    Name stdout\n    Match *\n")

    def test_f070_pattern_whitelist_alone_high(self):
        for value in ("lev.*", ".*", "Mem.*", "level|message"):
            f = self._rm(f"    Whitelist_key {value}\n")
            self.assertEqual(
                [x.severity for x in f if x.rule == "F070"],
                ["high"], value)

    def test_f070_pattern_with_exact_key_medium(self):
        f = self._rm("    Whitelist_key lev.*\n"
                     "    Whitelist_key message\n")
        self.assertEqual(
            [x.severity for x in f if x.rule == "F070"], ["medium"])

    def test_f070_pattern_with_record_or_uuid_medium(self):
        for extra in ("    Record tenant default\n",
                      "    UUID_key req_id\n"):
            f = self._rm("    Whitelist_key tenant.*\n" + extra)
            self.assertEqual(
                [x.severity for x in f if x.rule == "F070"],
                ["medium"], extra)

    def test_f070_exact_keys_no_finding(self):
        f = self._rm("    Whitelist_key level\n"
                     "    Whitelist_key kubernetes.namespace_name\n")
        self.assertEqual([x for x in f if x.rule == "F070"], [])


class TestSession0730Rules(unittest.TestCase):
    """V044/V045/F071 measured 2026-12-24 (Vector 0.64.0 /
    Fluent Bit 5.2.2 real binaries).

    throttle key_field: level (bare) delivered 2/10 at threshold
    2/60s -- a constant literal, one bucket; {{ level }} 4/10,
    {{ message }} 10/10, missing template field 2/10. reduce
    group_by [level] / [] / [missing] folded 10 distinct events
    into 1 with only the first message (id summed to 45);
    message=concat kept all, group_by [id] delivered 10/10.
    tail truncate_long_lines On + Buffer_Max_Size 15k delivered
    3/3 with the long JSON truncated (tail gone, parse failed to
    raw log, no warning); Off skipped the whole file; truncate
    wins over Skip_Long_Lines.
    """

    def _vec(self, transform):
        _, findings = audit(
            "sources:\n  in:\n    type: stdin\n"
            "transforms:\n  t:\n    inputs: [in]\n"
            + transform
            + "sinks:\n  out:\n    inputs: [t]\n"
            "    type: console\n")
        return findings

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def test_v044_bare_key_field_medium(self):
        f = self._vec("    type: throttle\n    threshold: 2\n"
                      "    window_secs: 60\n    key_field: level\n")
        self.assertEqual(self._sev(f, "V044"), ["medium"])

    def test_v044_bare_key_field_with_exclude_low(self):
        f = self._vec("    type: throttle\n    threshold: 2\n"
                      "    window_secs: 60\n    key_field: level\n"
                      "    exclude: '.level == \"error\"'\n")
        self.assertEqual(self._sev(f, "V044"), ["low"])

    def test_v044_template_level_coarse(self):
        f = self._vec("    type: throttle\n    threshold: 1\n"
                      "    window_secs: 60\n"
                      "    key_field: '{{ level }}'\n")
        self.assertEqual(self._sev(f, "V044"), ["medium"])
        f = self._vec("    type: throttle\n    threshold: 30\n"
                      "    window_secs: 60\n"
                      "    key_field: '{{ level }}'\n")
        self.assertEqual(self._sev(f, "V044"), ["low"])

    def test_v044_template_identifying_or_quota_no_finding(self):
        for key, thr in (("{{ message }}", 2), ("{{ host }}", 100),
                         ("svc-{{ service }}-{{ host }}", 100)):
            f = self._vec("    type: throttle\n"
                          f"    threshold: {thr}\n"
                          "    window_secs: 60\n"
                          f"    key_field: '{key}'\n")
            self.assertEqual(self._sev(f, "V044"), [], key)

    def test_v045_reduce_coarse_group_medium(self):
        for group in ("    group_by: [level]\n", "",
                      "    group_by:\n      - level\n"
                      "      - service\n"):
            f = self._vec("    type: reduce\n" + group)
            self.assertEqual(self._sev(f, "V045"), ["medium"], group)

    def test_v045_reduce_concat_or_id_or_discard_no_finding(self):
        f = self._vec("    type: reduce\n    group_by: [level]\n"
                      "    merge_strategies:\n"
                      "      message: concat\n")
        self.assertEqual(self._sev(f, "V045"), [])
        f = self._vec("    type: reduce\n    group_by: [id]\n")
        self.assertEqual(self._sev(f, "V045"), [])
        f = self._vec("    type: reduce\n    group_by: [level]\n"
                      "    merge_strategies:\n"
                      "      message: discard\n")
        self.assertEqual(self._sev(f, "V045"), [])

    def test_v045_reduce_unknown_group_info(self):
        f = self._vec("    type: reduce\n    group_by: [tenant]\n")
        self.assertEqual(self._sev(f, "V045"), ["info"])

    def _fb_tail(self, lines):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(
            "[INPUT]\n    Name tail\n    Path /var/log/app.log\n"
            "    Tag app.log\n    DB /tmp/flb.db\n"
            "    Refresh_Interval 1\n" + lines
            + "[OUTPUT]\n    Name stdout\n    Match *\n")

    def test_f071_truncate_json_medium_and_no_f013(self):
        f = self._fb_tail("    Buffer_Max_Size 15k\n"
                          "    Parser json\n"
                          "    truncate_long_lines On\n")
        self.assertEqual(self._sev(f, "F071"), ["medium"])
        self.assertEqual(self._sev(f, "F013"), [])

    def test_f071_truncate_plain_low(self):
        f = self._fb_tail("    truncate_long_lines On\n")
        self.assertEqual(self._sev(f, "F071"), ["low"])
        self.assertEqual(self._sev(f, "F013"), [])

    def test_f071_truncate_wins_over_skip(self):
        f = self._fb_tail("    truncate_long_lines On\n"
                          "    Skip_Long_Lines On\n")
        self.assertEqual(self._sev(f, "F071"), ["low"])
        self.assertEqual(self._sev(f, "F009"), [])

    def test_f013_still_fires_without_truncate(self):
        f = self._fb_tail("")
        self.assertEqual(self._sev(f, "F013"), ["medium"])
        self.assertEqual(self._sev(f, "F071"), [])


class TestSession0830Rules(unittest.TestCase):
    """F072/F073/F074 measured 2026-12-24 (Fluent Bit 5.2.2).

    rate_gate udp max_records 5: 60 datagrams at 50/s -> 18
    delivered; no gate / gate without limit -> 60/60. throttle
    Match * shared bucket: app.a+app.b 40 each -> 25 total, no
    warning; per-tag instances -> 50. s3 unreachable endpoint +
    no_retries: delete left no store file and no delete log;
    quarantine/unset moved chunk to quarantine/; invalid value
    passes --dry-run, fails real startup.
    """

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _fb(self, body):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(body)

    def test_f072_udp_rate_gate_medium(self):
        f = self._fb(
            "[INPUT]\n    Name udp\n    Port 5140\n"
            "    rate_gate On\n    rate_gate.max_records 5\n"
            "[OUTPUT]\n    Name stdout\n    Match *\n"
            "    Retry_Limit 5\n")
        self.assertEqual(self._sev(f, "F072"), ["medium"])

    def test_f072_gate_without_limit_no_finding(self):
        f = self._fb(
            "[INPUT]\n    Name udp\n    Port 5140\n"
            "    rate_gate On\n"
            "[OUTPUT]\n    Name stdout\n    Match *\n"
            "    Retry_Limit 5\n")
        self.assertEqual(self._sev(f, "F072"), [])

    def test_f072_syslog_tcp_low_and_tail_exempt(self):
        f = self._fb(
            "[INPUT]\n    Name syslog\n    Mode tcp\n"
            "    rate_gate On\n    rate_gate.max_bytes 1M\n"
            "[INPUT]\n    Name tail\n    Path /var/log/a.log\n"
            "    Tag app\n    DB /tmp/flb.db\n"
            "    rate_gate On\n    rate_gate.max_records 5\n"
            "[OUTPUT]\n    Name stdout\n    Match *\n"
            "    Retry_Limit 5\n")
        self.assertEqual(self._sev(f, "F072"), ["low"])

    def test_f073_s3_delete_no_retries_high(self):
        f = self._fb(
            "[INPUT]\n    Name dummy\n    Tag app\n"
            "[OUTPUT]\n    Name s3\n    Match *\n"
            "    bucket b\n    region us-east-1\n"
            "    retry_exhausted_action delete\n"
            "    Retry_Limit no_retries\n")
        self.assertEqual(self._sev(f, "F073"), ["high"])

    def test_f073_s3_delete_default_retry_low(self):
        f = self._fb(
            "[INPUT]\n    Name dummy\n    Tag app\n"
            "[OUTPUT]\n    Name s3\n    Match *\n"
            "    bucket b\n    region us-east-1\n"
            "    retry_exhausted_action delete\n"
            "    Retry_Limit 5\n")
        self.assertEqual(self._sev(f, "F073"), ["low"])

    def test_f073_s3_invalid_action_high(self):
        f = self._fb(
            "[INPUT]\n    Name dummy\n    Tag app\n"
            "[OUTPUT]\n    Name s3\n    Match *\n"
            "    bucket b\n    region us-east-1\n"
            "    retry_exhausted_action leave\n"
            "    Retry_Limit 5\n")
        self.assertEqual(self._sev(f, "F073"), ["high"])

    def test_f073_s3_quarantine_limit_low_unset_clean(self):
        base = ("[INPUT]\n    Name dummy\n    Tag app\n"
                "[OUTPUT]\n    Name s3\n    Match *\n"
                "    bucket b\n    region us-east-1\n"
                "    Retry_Limit 5\n")
        f = self._fb(base + "    quarantine_dir_limit_size 100M\n")
        self.assertEqual(self._sev(f, "F073"), ["low"])
        f = self._fb(base)
        self.assertEqual(self._sev(f, "F073"), [])

    def test_f074_throttle_broad_match_low(self):
        f = self._fb(
            "[INPUT]\n    Name dummy\n    Tag app.a\n"
            "[FILTER]\n    Name throttle\n    Match *\n"
            "    Rate 5\n    Window 5\n    Interval 1\n"
            "[OUTPUT]\n    Name stdout\n    Match *\n"
            "    Retry_Limit 5\n")
        self.assertEqual(self._sev(f, "F074"), ["low"])

    def test_f074_throttle_exact_match_and_extreme_rate_clean(self):
        f = self._fb(
            "[INPUT]\n    Name dummy\n    Tag app.a\n"
            "[FILTER]\n    Name throttle\n    Match app.a\n"
            "    Rate 5\n    Window 5\n    Interval 1\n"
            "[OUTPUT]\n    Name stdout\n    Match *\n"
            "    Retry_Limit 5\n")
        self.assertEqual(self._sev(f, "F074"), [])
        f = self._fb(
            "[INPUT]\n    Name dummy\n    Tag app.a\n"
            "[FILTER]\n    Name throttle\n    Match *\n"
            "[OUTPUT]\n    Name stdout\n    Match *\n"
            "    Retry_Limit 5\n")
        self.assertEqual(self._sev(f, "F074"), [])
        self.assertNotEqual(self._sev(f, "F051"), [])


class TestSession0930Rules(unittest.TestCase):
    """V046/V047/V048 + F073 wording, measured 2026-12-24.

    Vector 0.64.0: rate_limit_num=0 / rate_limit_duration_secs=0
    pass validate then panic at startup; timeout_secs=0 passes
    validate and delivers 0 (immediate timeout, endless retry);
    concurrency/batch/backoff zeros are rejected by validate.
    fingerprinting checksum lines=5: 3-line file -> 0 delivered,
    6 lines -> 6. Fluent Bit 5.2.2: quarantine_dir_limit_size=1
    deleted the first exhausted chunk with a warn line.
    """

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _vec(self, body):
        from logpipe_audit.audit import audit_vector
        return audit_vector(body)

    def _sink(self, request_lines):
        return ("[sources.in]\ntype = \"demo_logs\"\n"
                "[sinks.out]\ntype = \"http\"\n"
                "inputs = [\"in\"]\n"
                "uri = \"http://127.0.0.1:9/\"\n"
                "encoding.codec = \"json\"\n"
                "acknowledgements.enabled = true\n"
                "[sinks.out.request]\n" + request_lines)

    def test_v046_rate_limit_zero_medium(self):
        f = self._vec(self._sink("rate_limit_num = 0\n"))
        self.assertEqual(self._sev(f, "V046"), ["medium"])
        f = self._vec(self._sink("rate_limit_duration_secs = 0\n"))
        self.assertEqual(self._sev(f, "V046"), ["medium"])

    def test_v046_rate_limit_positive_no_finding(self):
        f = self._vec(self._sink(
            "rate_limit_num = 100\nrate_limit_duration_secs = 1\n"))
        self.assertEqual(self._sev(f, "V046"), [])

    def test_v047_timeout_zero_high(self):
        f = self._vec(self._sink("timeout_secs = 0\n"))
        self.assertEqual(self._sev(f, "V047"), ["high"])
        f = self._vec(self._sink("timeout_secs = 60\n"))
        self.assertEqual(self._sev(f, "V047"), [])

    def test_v048_fingerprint_lines(self):
        base = ("[sources.in]\ntype = \"file\"\n"
                "include = [\"/var/log/app.log\"]\n"
                "[sources.in.fingerprinting]\n"
                "strategy = \"checksum\"\nlines = %d\n"
                "[sinks.out]\ntype = \"console\"\n"
                "inputs = [\"in\"]\nencoding.codec = \"json\"\n")
        self.assertEqual(self._sev(self._vec(base % 5), "V048"),
                         ["low"])
        self.assertEqual(self._sev(self._vec(base % 20), "V048"),
                         ["medium"])
        self.assertEqual(self._sev(self._vec(base % 1), "V048"), [])

    def test_v048_device_strategy_exempt(self):
        f = self._vec(
            "[sources.in]\ntype = \"file\"\n"
            "include = [\"/var/log/app.log\"]\n"
            "[sources.in.fingerprinting]\n"
            "strategy = \"device_and_inode\"\nlines = 5\n"
            "[sinks.out]\ntype = \"console\"\n"
            "inputs = [\"in\"]\nencoding.codec = \"json\"\n")
        self.assertEqual(self._sev(f, "V048"), [])

    def test_f073_quarantine_limit_low(self):
        from logpipe_audit.audit import audit_fluent_bit
        f = audit_fluent_bit(
            "[INPUT]\n    Name dummy\n    Tag app\n"
            "[OUTPUT]\n    Name s3\n    Match *\n"
            "    bucket b\n    region us-east-1\n"
            "    quarantine_dir_limit_size 1G\n")
        self.assertEqual(self._sev(f, "F073"), ["low"])


class TestSession1030Rules(unittest.TestCase):
    """V049/F075/F076, measured 2026-12-24.

    Vector 0.64.0 validate warns (exit 0) that acknowledgements
    are not supported by socket/syslog/stdin/statsd sources when a
    downstream sink enables them; file/http_server do not warn.
    Fluent Bit 5.2.2: kubernetes filter with a tag not fitting
    Kube_Tag_Prefix delivers records without metadata (skip filter
    / invalid pattern logs); systemd Read_From_Tail On with and
    without DB both pass --dry-run (restart skip is docs-based).
    """

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _vec(self, body):
        from logpipe_audit.audit import audit_vector
        return audit_vector(body)

    def _fb(self, body):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(body)

    def _vec_src(self, src, ack=True):
        return ("[sources.in]\n" + src
                + "[sinks.out]\ntype = \"http\"\n"
                "inputs = [\"in\"]\nuri = \"http://127.0.0.1:9/\"\n"
                "encoding.codec = \"json\"\n"
                + ("acknowledgements.enabled = true\n" if ack else ""))

    def test_v049_socket_udp_info_tcp_low(self):
        udp = self._vec(self._vec_src(
            'type = "socket"\naddress = "127.0.0.1:9001"\n'
            'mode = "udp"\n'))
        self.assertEqual(self._sev(udp, "V049"), ["info"])
        tcp = self._vec(self._vec_src(
            'type = "socket"\naddress = "127.0.0.1:9001"\n'
            'mode = "tcp"\n'))
        self.assertEqual(self._sev(tcp, "V049"), ["low"])
        syslog = self._vec(self._vec_src(
            'type = "syslog"\naddress = "127.0.0.1:9002"\n'
            'mode = "udp"\n'))
        self.assertEqual(self._sev(syslog, "V049"), ["info"])

    def test_v049_no_ack_sink_no_finding(self):
        f = self._vec(self._vec_src(
            'type = "socket"\naddress = "127.0.0.1:9001"\n'
            'mode = "tcp"\n', ack=False))
        self.assertEqual(self._sev(f, "V049"), [])

    def test_v049_ack_supported_source_no_finding(self):
        f = self._vec(self._vec_src(
            'type = "file"\ninclude = ["/var/log/app.log"]\n'))
        self.assertEqual(self._sev(f, "V049"), [])

    def test_v049_unrelated_ack_sink_no_finding(self):
        f = self._vec(
            '[sources.in]\ntype = "socket"\n'
            'address = "127.0.0.1:9001"\nmode = "tcp"\n'
            '[sources.other]\ntype = "file"\n'
            'include = ["/var/log/app.log"]\n'
            '[sinks.out]\ntype = "console"\ninputs = ["in"]\n'
            'encoding.codec = "json"\n'
            '[sinks.ack]\ntype = "http"\ninputs = ["other"]\n'
            'uri = "http://127.0.0.1:9/"\nencoding.codec = "json"\n'
            'acknowledgements.enabled = true\n')
        self.assertEqual(self._sev(f, "V049"), [])

    def test_f075_systemd_tail_no_db_medium(self):
        base = ("[INPUT]\n    Name systemd\n    Tag host.*\n%s"
                "[OUTPUT]\n    Name stdout\n    Match *\n")
        f = self._fb(base % "    Read_From_Tail On\n")
        self.assertEqual(self._sev(f, "F075"), ["medium"])
        f = self._fb(base % ("    Read_From_Tail On\n"
                             "    DB /var/lib/fluent-bit/sys.db\n"))
        self.assertEqual(self._sev(f, "F075"), [])
        f = self._fb(base % "")
        self.assertEqual(self._sev(f, "F075"), [])
        f = self._fb(base % ("    Read_From_Tail On\n"
                             "    DB /tmp/sys.db\n"))
        self.assertEqual(self._sev(f, "F075"), ["low"])

    def _fb_kube(self, tag, path, prefix_line=""):
        return self._fb(
            "[INPUT]\n    Name tail\n    Path " + path + "\n"
            "    Tag " + tag + "\n    DB /var/lib/fb/tail.db\n"
            "[FILTER]\n    Name kubernetes\n    Match *\n"
            + prefix_line
            + "[OUTPUT]\n    Name stdout\n    Match *\n")

    def test_f076_default_shape_ok(self):
        f = self._fb_kube("kube.*", "/var/log/containers/*.log")
        self.assertEqual(self._sev(f, "F076"), [])

    def test_f076_prefix_mismatch_medium(self):
        f = self._fb_kube("mykube.*", "/var/log/containers/*.log")
        self.assertEqual(self._sev(f, "F076"), ["medium"])
        f = self._fb_kube(
            "kube.*", "/var/log/containers/*.log",
            "    Kube_Tag_Prefix kubernetes.var.log.containers.\n")
        self.assertEqual(self._sev(f, "F076"), ["medium"])

    def test_f076_custom_prefix_matching_ok(self):
        f = self._fb_kube(
            "mykube.*", "/var/log/containers/*.log",
            "    Kube_Tag_Prefix mykube.var.log.containers.\n")
        self.assertEqual(self._sev(f, "F076"), [])

    def test_f076_static_tag_medium(self):
        f = self._fb_kube("app.logs", "/var/log/containers/*.log")
        self.assertEqual(self._sev(f, "F076"), ["medium"])

    def test_f076_regex_parser_suppressed(self):
        f = self._fb(
            "[INPUT]\n    Name tail\n"
            "    Path /var/log/containers/*.log\n"
            "    Tag mykube.*\n    DB /var/lib/fb/tail.db\n"
            "[FILTER]\n    Name kubernetes\n    Match *\n"
            "    Kube_Tag_Prefix mykube.\n"
            "    Regex_Parser kube-custom\n"
            "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual(self._sev(f, "F076"), [])


class TestSession1130Rules(unittest.TestCase):
    """V050 + V049 docker/kubernetes extension, measured 2026-12-24.

    Vector 0.64.0: file source -> lua -> ack-enabled http sink
    with a hanging server advanced the file checkpoint to EOF
    (direct/remap/reduce held it); validate exits 0 silently.
    docker_logs / kubernetes_logs feeding an ack-enabled sink
    produce the V049 validate warning (exit 0).
    """

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _vec(self, body):
        from logpipe_audit.audit import audit_vector
        return audit_vector(body)

    def _lua_cfg(self, src_type="file", ack=True, transform="lua"):
        src = ('type = "file"\ninclude = ["/var/log/app.log"]\n'
               if src_type == "file"
               else 'type = "socket"\n'
                    'address = "127.0.0.1:9001"\nmode = "tcp"\n')
        if transform == "lua":
            tr = ('[transforms.t]\ntype = "lua"\ninputs = ["in"]\n'
                  'version = "2"\n'
                  'hooks.process = "function(event, emit) '
                  'emit(event) end"\n')
        else:
            tr = ('[transforms.t]\ntype = "remap"\n'
                  'inputs = ["in"]\nsource = ".x = 1"\n')
        return ('[sources.in]\n' + src + tr
                + '[sinks.out]\ntype = "http"\ninputs = ["t"]\n'
                'uri = "http://127.0.0.1:9/"\n'
                'encoding.codec = "json"\n'
                + ("acknowledgements.enabled = true\n" if ack
                   else ""))

    def test_v050_lua_breaks_ack_medium(self):
        f = self._vec(self._lua_cfg())
        self.assertEqual(self._sev(f, "V050"), ["medium"])

    def test_v050_remap_preserves_ack_no_finding(self):
        f = self._vec(self._lua_cfg(transform="remap"))
        self.assertEqual(self._sev(f, "V050"), [])

    def test_v050_no_ack_sink_no_finding(self):
        f = self._vec(self._lua_cfg(ack=False))
        self.assertEqual(self._sev(f, "V050"), [])

    def test_v050_ack_unsupported_source_no_finding(self):
        # Guarantee never existed; V049 covers this shape.
        f = self._vec(self._lua_cfg(src_type="socket"))
        self.assertEqual(self._sev(f, "V050"), [])
        self.assertEqual(self._sev(f, "V049"), ["low"])

    def test_v049_docker_and_kubernetes_logs_low(self):
        for stype in ("docker_logs", "kubernetes_logs"):
            f = self._vec(
                '[sources.in]\ntype = "' + stype + '"\n'
                '[sinks.out]\ntype = "http"\ninputs = ["in"]\n'
                'uri = "http://127.0.0.1:9/"\n'
                'encoding.codec = "json"\n'
                'acknowledgements.enabled = true\n')
            self.assertEqual(self._sev(f, "V049"), ["low"], stype)


class AckMatrixCompletionTest(unittest.TestCase):
    """V049/V050 source matrix completion, measured 2026-12-24.

    Vector 0.64.0 validate with an ack-enabled http sink (exit 0
    throughout): http_client/mqtt/okta/redis/dnstap/exec/
    file_descriptor/nats/websocket warn that acknowledgements
    are not supported; amqp/aws_kinesis_firehose/datadog_agent/
    gcp_pubsub/heroku_logs/opentelemetry/pulsar/aws_s3/aws_sqs
    do not.
    """

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _cfg(self, stype, lua=False):
        mid = ('[transforms.t]\ntype = "lua"\ninputs = ["in"]\n'
               'version = "2"\n'
               'hooks.process = "function(event, emit) '
               'emit(event) end"\n' if lua else "")
        inp = "t" if lua else "in"
        return ('[sources.in]\ntype = "' + stype + '"\n' + mid
                + '[sinks.out]\ntype = "http"\ninputs = ["'
                + inp + '"]\nuri = "http://127.0.0.1:9/"\n'
                'encoding.codec = "json"\n'
                'acknowledgements.enabled = true\n')

    def test_v049_new_unsupported_sources_low(self):
        from logpipe_audit.audit import audit_vector
        for stype in ("http_client", "mqtt", "okta", "redis",
                      "nats", "websocket", "exec"):
            f = audit_vector(self._cfg(stype))
            self.assertEqual(self._sev(f, "V049"), ["low"], stype)

    def test_v049_tap_like_sources_info(self):
        from logpipe_audit.audit import audit_vector
        for stype in ("dnstap", "file_descriptor"):
            f = audit_vector(self._cfg(stype))
            self.assertEqual(self._sev(f, "V049"), ["info"], stype)

    def test_v050_new_supported_sources_via_lua(self):
        from logpipe_audit.audit import audit_vector
        for stype in ("amqp", "gcp_pubsub", "pulsar",
                      "opentelemetry", "aws_s3"):
            f = audit_vector(self._cfg(stype, lua=True))
            self.assertEqual(self._sev(f, "V050"), ["medium"], stype)
            self.assertEqual(self._sev(f, "V049"), [], stype)


class NatsInvalidSubjectTest(unittest.TestCase):
    """F077, measured 2026-12-24 on Fluent Bit 5.2.2.

    Mock NATS server: tags with space / * / > / empty segment /
    leading or trailing dot publish nothing (per-chunk error
    log); invalid_subject_action encode publishes under
    _flb_encoded.<hex>; reject is the only other valid value,
    anything else fails plugin init (exit 255).
    """

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _fb(self, tag="app.good", action=None, inp="dummy",
            match="*"):
        from logpipe_audit.audit import audit_fluent_bit
        body = ("[INPUT]\n    Name " + inp + "\n    Tag " + tag
                + "\n[OUTPUT]\n    Name nats\n    Match " + match
                + "\n    Host 127.0.0.1\n")
        if action:
            body += "    invalid_subject_action " + action + "\n"
        return audit_fluent_bit(body)

    def test_f077_invalid_literal_tags_medium(self):
        for tag in ("app bad", "app.*", "app>bad", "app..bad",
                    ".app", "app."):
            self.assertEqual(self._sev(self._fb(tag), "F077"),
                             ["medium"], tag)

    def test_f077_valid_tag_and_encode_no_finding(self):
        self.assertEqual(self._sev(self._fb("app.good"), "F077"), [])
        self.assertEqual(
            self._sev(self._fb("app bad", action="encode"), "F077"),
            [])
        self.assertEqual(
            self._sev(self._fb("app bad", action="reject"), "F077"),
            ["medium"])

    def test_f077_bogus_action_high(self):
        for action in ("drop", "bogus"):
            self.assertEqual(
                self._sev(self._fb(action=action), "F077"),
                ["high"], action)

    def test_f077_tail_star_expansion_not_literal(self):
        self.assertEqual(
            self._sev(self._fb("kube.*", inp="tail"), "F077"), [])

    def test_f077_unmatched_output_no_finding(self):
        self.assertEqual(
            self._sev(self._fb("app bad", match="other.*"), "F077"),
            [])


class Session1330RulesTest(unittest.TestCase):
    """V051/V052/F078-F081, measured 2026-12-24 on the real
    binaries (Vector 0.64.0 / Fluent Bit 5.2.2). See the
    measurement comment above _v051_v052_findings.
    """

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _vec(self, body):
        from logpipe_audit.audit import audit_vector
        return audit_vector(body)

    def _fb(self, body):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(body)

    def test_v051_env_ref_in_credential_high_uri_medium(self):
        cfg = (
            "sources:\n  in:\n    type: demo_logs\n"
            "sinks:\n  out:\n    type: http\n    inputs: [in]\n"
            "    uri: http://127.0.0.1:9000/\n"
            "    encoding:\n      codec: json\n"
            "    request:\n      headers:\n"
            "        Authorization: \"Bearer ${LOG_TOKEN}\"\n")
        self.assertEqual(self._sev(self._vec(cfg), "V051"),
                         ["high"])
        cfg_uri = cfg.replace(
            "uri: http://127.0.0.1:9000/",
            "uri: \"https://${LOG_HOST}/ingest\"").replace(
            "        Authorization: \"Bearer ${LOG_TOKEN}\"\n",
            "        X-Test: ok\n")
        self.assertEqual(self._sev(self._vec(cfg_uri), "V051"),
                         ["medium"])

    def test_v051_no_env_ref_no_finding(self):
        cfg = (
            "sources:\n  in:\n    type: demo_logs\n"
            "sinks:\n  out:\n    type: http\n    inputs: [in]\n"
            "    uri: http://127.0.0.1:9000/\n"
            "    encoding:\n      codec: json\n")
        self.assertEqual(self._sev(self._vec(cfg), "V051"), [])

    def test_v052_ignore_checkpoints_read_end_medium(self):
        cfg = (
            "sources:\n  in:\n    type: file\n"
            "    include: [\"/var/log/app.log\"]\n"
            "    ignore_checkpoints: true\n"
            "    read_from: end\n"
            "sinks:\n  out:\n    type: console\n"
            "    inputs: [in]\n    encoding:\n      codec: json\n")
        self.assertEqual(self._sev(self._vec(cfg), "V052"),
                         ["medium"])
        self.assertEqual(
            self._sev(self._vec(cfg.replace(
                "    ignore_checkpoints: true\n", "")), "V052"),
            ["low"])
        self.assertEqual(
            self._sev(self._vec(cfg.replace(
                "read_from: end", "read_from: beginning")),
                "V052"), [])

    def test_f078_syslog_maxsize(self):
        base = ("[INPUT]\n    Name dummy\n    Tag app\n"
                "[OUTPUT]\n    Name syslog\n    Match *\n"
                "    Host 127.0.0.1\n")
        self.assertEqual(self._sev(self._fb(base), "F078"),
                         ["low"])
        self.assertEqual(
            self._sev(self._fb(base + "    syslog_maxsize 100\n"),
                      "F078"), ["medium"])
        self.assertEqual(
            self._sev(self._fb(base + "    syslog_maxsize 2048\n"),
                      "F078"), ["low"])
        self.assertEqual(
            self._sev(self._fb(base + "    syslog_maxsize 64KB\n"),
                      "F078"), [])

    def test_f079_es_id_key_low_cardinality(self):
        base = ("[INPUT]\n    Name dummy\n    Tag app\n"
                "[OUTPUT]\n    Name es\n    Match *\n"
                "    Host 127.0.0.1\n    Index app-logs\n")
        self.assertEqual(
            self._sev(self._fb(base + "    id_key $level\n"),
                      "F079"), ["high"])
        self.assertEqual(
            self._sev(self._fb(
                base + "    id_key $kubernetes['namespace_name']\n"),
                "F079"), ["high"])
        self.assertEqual(
            self._sev(self._fb(base + "    id_key $event_id\n"),
                      "F079"), [])
        self.assertEqual(self._sev(self._fb(base), "F079"), [])

    def test_f080_modify_broken_regex_high(self):
        base = ("[INPUT]\n    Name dummy\n    Tag app\n"
                "[FILTER]\n    Name modify\n    Match *\n"
                "    Condition Key_Value_Matches level %s\n"
                "    Add alert true\n"
                "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual(
            self._sev(self._fb(base % "(error|warn"), "F080"),
            ["high"])
        self.assertEqual(
            self._sev(self._fb(base % "(error|warn)"), "F080"),
            [])

    def test_f081_alter_size(self):
        base = ("[INPUT]\n    Name dummy\n    Tag app\n"
                "[FILTER]\n    Name alter_size\n    Match *\n"
                "    %s\n"
                "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual(
            self._sev(self._fb(base % "remove 3"), "F081"),
            ["medium"])
        self.assertEqual(
            self._sev(self._fb(base % "add 2"), "F081"), ["low"])


class Session1430ReviewFixesTest(unittest.TestCase):
    """Review fixes for V051/F079/F080/F081 (2026-12-24)."""

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _vec(self, body):
        from logpipe_audit.audit import audit_vector
        return audit_vector(body)

    def _fb(self, body):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(body)

    def test_v051_env_ref_no_colon_and_include(self):
        cfg = (
            "sources:\n  in:\n    type: file\n"
            "    include: [\"${LOG_DIR-/var/log}/*.log\"]\n"
            "sinks:\n  out:\n    type: console\n"
            "    inputs: [in]\n    encoding:\n      codec: json\n")
        self.assertEqual(self._sev(self._vec(cfg), "V051"),
                         ["medium"])

    def test_v051_api_key_header_high(self):
        cfg = (
            "sources:\n  in:\n    type: demo_logs\n"
            "sinks:\n  out:\n    type: http\n    inputs: [in]\n"
            "    uri: http://127.0.0.1:9000/\n"
            "    encoding:\n      codec: json\n"
            "    request:\n      headers:\n"
            "        X-Api-Key: \"${API_KEY}\"\n")
        self.assertEqual(self._sev(self._vec(cfg), "V051"),
                         ["high"])

    def test_f079_elasticsearch_alias_and_message(self):
        base = ("[INPUT]\n    Name dummy\n[OUTPUT]\n"
                "    Name elasticsearch\n    Match *\n"
                "    Host 127.0.0.1\n    id_key $message\n")
        self.assertEqual(self._sev(self._fb(base), "F079"),
                         ["high"])
        upsert = base.replace(
            "id_key $message",
            "id_key $host\n    write_operation update\n"
            "    doc_as_upsert true")
        self.assertEqual(self._sev(self._fb(upsert), "F079"),
                         ["low"])

    def test_f080_multiple_conditions_classic(self):
        cfg = ("[INPUT]\n    Name dummy\n[FILTER]\n"
               "    Name modify\n    Match *\n"
               "    Condition Key_Value_Matches level (error|warn\n"
               "    Condition Key_Exists level\n"
               "    Add alert true\n"
               "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual(self._sev(self._fb(cfg), "F080"),
                         ["high"])

    def test_f080_yaml_list_and_key_matches(self):
        cfg = ("pipeline:\n  inputs:\n    - name: dummy\n"
               "  filters:\n    - name: modify\n"
               "      match: '*'\n"
               "      condition: [Key_Value_Matches level "
               "(error|warn, Key_Exists level]\n"
               "      add: alert true\n"
               "  outputs:\n    - name: stdout\n"
               "      match: '*'\n")
        self.assertEqual(self._sev(self._fb(cfg), "F080"),
                         ["high"])
        classic = ("[INPUT]\n    Name dummy\n[FILTER]\n"
                   "    Name modify\n    Match *\n"
                   "    Condition Key_Matches (foo|bar baz\n"
                   "    Add alert true\n"
                   "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual(self._sev(self._fb(classic), "F080"),
                         ["high"])

    def test_f081_scoped_match_downgraded(self):
        cfg = ("[INPUT]\n    Name dummy\n    Tag test.load\n"
               "[FILTER]\n    Name alter_size\n"
               "    Match test.*\n    remove 3\n"
               "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual(self._sev(self._fb(cfg), "F081"),
                         ["low"])


class Session1530RulesTest(unittest.TestCase):
    """V053-V055/F082/F083, measured 2026-12-24 on the real
    binaries (Vector 0.64.0 / Fluent Bit 5.2.2). See the
    measurement comment above _v053_v055_findings.
    """

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _vec(self, body):
        from logpipe_audit.audit import audit_vector
        return audit_vector(body)

    def _fb(self, body):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(body)

    def test_v053_es_id_key_low_cardinality(self):
        base = ("sources:\n  in:\n    type: demo_logs\n"
                "sinks:\n  es:\n    type: elasticsearch\n"
                "    inputs: [in]\n"
                "    endpoints: [\"http://127.0.0.1:9200\"]\n")
        self.assertEqual(
            self._sev(self._vec(base + "    id_key: \".level\"\n"),
                      "V053"), ["high"])
        self.assertEqual(
            self._sev(self._vec(
                base + "    id_key: \".level\"\n"
                "    bulk:\n      action: create\n"), "V053"),
            ["medium"])
        self.assertEqual(
            self._sev(self._vec(
                base + "    id_key: \".event_id\"\n"), "V053"),
            [])
        self.assertEqual(self._sev(self._vec(base), "V053"), [])

    def test_v054_kafka_auto_offset_reset(self):
        base = ("sources:\n  k:\n    type: kafka\n"
                "    bootstrap_servers: \"127.0.0.1:9092\"\n"
                "    group_id: g1\n    topics: [t1]\n%s"
                "sinks:\n  out:\n    type: console\n"
                "    inputs: [k]\n    encoding:\n"
                "      codec: json\n")
        self.assertEqual(
            self._sev(self._vec(base % ""), "V054"), ["medium"])
        self.assertEqual(
            self._sev(self._vec(
                base % "    auto_offset_reset: largest\n"),
                "V054"), ["low"])
        self.assertEqual(
            self._sev(self._vec(
                base % "    auto_offset_reset: smallest\n"),
                "V054"), [])

    def test_v055_journald_current_boot_only(self):
        base = ("sources:\n  j:\n    type: journald\n%s"
                "sinks:\n  out:\n    type: console\n"
                "    inputs: [j]\n    encoding:\n"
                "      codec: json\n")
        self.assertEqual(
            self._sev(self._vec(base % ""), "V055"), ["low"])
        self.assertEqual(
            self._sev(self._vec(
                base % "    current_boot_only: true\n"),
                "V055"), [])
        self.assertEqual(
            self._sev(self._vec(
                base % "    current_boot_only: false\n"),
                "V055"), [])

    def test_f082_newly_discovered_from_head_off(self):
        base = ("[INPUT]\n    Name tail\n"
                "    Path /var/log/*.log\n    DB /tmp/t.db\n%s"
                "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual(
            self._sev(self._fb(
                base % "    read_newly_discovered_files_"
                "from_head Off\n"), "F082"), ["medium"])
        self.assertEqual(
            self._sev(self._fb(
                base % "    read_newly_discovered_files_"
                "from_head On\n"), "F082"), [])
        self.assertEqual(
            self._sev(self._fb(base % ""), "F082"), [])

    def test_f083_rotate_wait(self):
        base = ("[INPUT]\n    Name tail\n"
                "    Path /var/log/*.log\n    DB /tmp/t.db\n%s"
                "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual(
            self._sev(self._fb(base % "    Rotate_Wait 1\n"),
                      "F083"), ["medium"])
        self.assertEqual(
            self._sev(self._fb(base % "    Rotate_Wait 3\n"),
                      "F083"), ["low"])
        self.assertEqual(
            self._sev(self._fb(base % "    Rotate_Wait 0\n"),
                      "F083"), ["low"])
        self.assertEqual(
            self._sev(self._fb(base % "    Rotate_Wait 5\n"),
                      "F083"), [])
        self.assertEqual(
            self._sev(self._fb(base % ""), "F083"), [])

class Session1630RulesTest(unittest.TestCase):
    """F084/F085, measured 2026-12-24 on Fluent Bit 5.2.2.
    See the measurement comment above _f084_f085_findings.
    """

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _fb(self, body):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(body)

    def test_f084_multiline_flush_ms(self):
        base = ("[INPUT]\n    Name tail\n"
                "    Path /var/log/*.log\n    DB /tmp/t.db\n"
                "[FILTER]\n    Name multiline\n    Match *\n"
                "    multiline.key_content log\n"
                "    multiline.parser docker\n%s"
                "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual(
            self._sev(self._fb(base % "    flush_ms 3600000\n"),
                      "F084"), ["medium"])
        self.assertEqual(
            self._sev(self._fb(base % "    flush_ms 60000\n"),
                      "F084"), ["low"])
        self.assertEqual(
            self._sev(self._fb(base % "    flush_ms 0\n"),
                      "F084"), ["low"])
        self.assertEqual(
            self._sev(self._fb(
                base % "    flush_timeout 5000\n"),
                "F084"), ["low"])
        self.assertEqual(
            self._sev(self._fb(base % "    flush_ms 5000\n"),
                      "F084"), [])
        self.assertEqual(self._sev(self._fb(base % ""), "F084"),
                         [])

    def test_f085_docker_mode_flush(self):
        base = ("[INPUT]\n    Name tail\n"
                "    Path /var/log/*.log\n    DB /tmp/t.db\n"
                "    Docker_Mode On\n%s"
                "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual(
            self._sev(self._fb(
                base % "    Docker_Mode_Flush 300\n"),
                "F085"), ["medium"])
        self.assertEqual(
            self._sev(self._fb(
                base % "    Docker_Mode_Flush 60\n"),
                "F085"), ["low"])
        self.assertEqual(
            self._sev(self._fb(
                base % "    Docker_Mode_Flush 0\n"),
                "F085"), [])
        self.assertEqual(
            self._sev(self._fb(
                base % "    Docker_Mode_Flush 4\n"),
                "F085"), [])
        self.assertEqual(self._sev(self._fb(base % ""), "F085"),
                         [])
        off = base.replace("Docker_Mode On", "Docker_Mode Off")
        self.assertEqual(
            self._sev(self._fb(
                off % "    Docker_Mode_Flush 300\n"),
                "F085"), [])


class Session1730RulesTest(unittest.TestCase):
    """F086 + parser-section parsing, measured 2026-12-24 on
    Fluent Bit 5.2.2. See _f086_findings. Before this, the
    underscore in [MULTILINE_PARSER] broke the section regex
    and its Name overwrote the previous component, YAML
    multiline_parsers: was ignored, Parsers_File was not
    followed, and a parsers-only file drew bogus F001/F002/F003.
    """

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _fb(self, body):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(body)

    def test_f086_flush_timeout_classic(self):
        base = ("[MULTILINE_PARSER]\n    Name java_like\n"
                "    Type regex\n%s"
                "    Rule \"start_state\" \"/^x/\" \"cont\"\n")
        self.assertEqual(
            self._sev(self._fb(base % "    Flush_Timeout 3600000\n"),
                      "F086"), ["medium"])
        self.assertEqual(
            self._sev(self._fb(base % "    Flush_Timeout 60000\n"),
                      "F086"), ["low"])
        self.assertEqual(
            self._sev(self._fb(base % "    Flush_Timeout 1m\n"),
                      "F086"), ["low"])
        self.assertEqual(
            self._sev(self._fb(base % "    Flush_Timeout ${FT}\n"),
                      "F086"), ["info"])
        self.assertEqual(
            self._sev(self._fb(base % "    Flush_Timeout 2000\n"),
                      "F086"), [])
        self.assertEqual(
            self._sev(self._fb(base % "    Flush_Timeout 0\n"),
                      "F086"), [])
        self.assertEqual(self._sev(self._fb(base % ""), "F086"), [])

    def test_parsers_only_file_no_bogus_pipeline_findings(self):
        findings = self._fb(
            "[MULTILINE_PARSER]\n    Name java_like\n"
            "    Flush_Timeout 2000\n")
        self.assertEqual(
            [f.rule for f in findings
             if f.rule in ("F001", "F002", "F003")], [])

    def test_multiline_parser_section_does_not_pollute_input(self):
        from logpipe_audit.audit import _parse_fluent
        comps = _parse_fluent(
            "[INPUT]\n    Name tail\n    Path /x.log\n    Tag app\n"
            "[MULTILINE_PARSER]\n    Name java_like\n"
            "    Flush_Timeout 3600000\n"
            "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual(
            [(c.kind, c.props.get("name")) for c in comps],
            [("input", "tail"), ("multiline_parser", "java_like"),
             ("output", "stdout")])

    def test_f086_yaml_multiline_parsers(self):
        findings = self._fb(
            "multiline_parsers:\n"
            "  - name: java_like\n"
            "    type: regex\n"
            "    flush_timeout: 3600000\n"
            "    rules:\n"
            "      - state: start_state\n"
            "        regex: \"/^x/\"\n"
            "        next_state: cont\n"
            "pipeline:\n"
            "  inputs:\n"
            "    - name: tail\n"
            "      path: /x.log\n"
            "      tag: app\n"
            "      multiline.parser: java_like\n"
            "  outputs:\n"
            "    - name: stdout\n"
            "      match: \"*\"\n")
        self.assertEqual(self._sev(findings, "F086"), ["medium"])

    def test_parsers_file_followed_and_missing_is_g002(self):
        import tempfile
        from pathlib import Path
        from logpipe_audit.audit import audit_files
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "parsers.conf").write_text(
                "[MULTILINE_PARSER]\n    Name java_like\n"
                "    Flush_Timeout 3600000\n")
            main = root / "fluent-bit.conf"
            main.write_text(
                "[SERVICE]\n    Parsers_File parsers.conf\n"
                "[INPUT]\n    Name tail\n    Path /x.log\n"
                "    Tag app\n    multiline.parser java_like\n"
                "[OUTPUT]\n    Name stdout\n    Match *\n")
            kind, findings = audit_files([str(main)])
            self.assertEqual(kind, "fluent-bit")
            self.assertEqual(self._sev(findings, "F086"), ["medium"])
            main.write_text(main.read_text().replace(
                "parsers.conf", "nope.conf"))
            _, findings = audit_files([str(main)])
            self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_configmap_parsers_file_sibling_no_g002(self):
        # 2026-12-28 corpus: standard ConfigMap layout where
        # fluent-bit.conf references Parsers_File parsers.conf
        # and parsers.conf is a sibling data key. The parser was
        # audited from the embedded copy, yet G002 high fired
        # because the reference was resolved on the filesystem.
        import tempfile
        from pathlib import Path
        from logpipe_audit.audit import audit_files
        cm = (
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n"
            "  name: fluent-bit-config\ndata:\n"
            "  fluent-bit.conf: |\n"
            "    [SERVICE]\n"
            "        Parsers_File parsers.conf\n"
            "        storage.path /var/log/flb-storage/\n"
            "    [INPUT]\n"
            "        Name tail\n"
            "        Path /var/log/containers/*.log\n"
            "        Tag kube.*\n"
            "        DB /var/log/flb.db\n"
            "        storage.type filesystem\n"
            "        Refresh_Interval 5\n"
            "    [OUTPUT]\n"
            "        Name stdout\n"
            "        Match kube.*\n"
            "  parsers.conf: |\n"
            "    [PARSER]\n"
            "        Name docker\n"
            "        Format json\n"
            "        Time_Key time\n")
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "fluent-bit-configmap.yaml"
            p.write_text(cm)
            kind, findings = audit_files([str(p)])
            self.assertEqual(kind, "fluent-bit")
            self.assertEqual(self._sev(findings, "G002"), [])
            # Without the sibling key the reference is genuinely
            # unresolved and G002 must still fire.
            p.write_text(cm.split("  parsers.conf:")[0])
            _, findings = audit_files([str(p)])
            self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_helm_values_parsers_block_no_g002(self):
        # 2026-12-28 corpus: Fluent Bit Helm values carry the
        # parser definitions under the bare key config.parsers
        # (rendered into parsers.conf by the chart) while
        # config.service references Parsers_File parsers.conf.
        # The embedded copy is audited, so G002 must not fire;
        # without the parsers block it is genuinely unresolved.
        import tempfile
        from pathlib import Path
        from logpipe_audit.audit import audit_files
        values = (
            "config:\n"
            "  service: |\n"
            "    [SERVICE]\n"
            "        Flush 5\n"
            "        Parsers_File parsers.conf\n"
            "        Parsers_File custom_parsers.conf\n"
            "  inputs: |\n"
            "    [INPUT]\n"
            "        Name tail\n"
            "        Path /var/log/containers/*.log\n"
            "        Tag kube.*\n"
            "        DB /var/log/flb.db\n"
            "        storage.type filesystem\n"
            "        Refresh_Interval 5\n"
            "  outputs: |\n"
            "    [OUTPUT]\n"
            "        Name stdout\n"
            "        Match kube.*\n"
            "  parsers: |\n"
            "    [PARSER]\n"
            "        Name docker\n"
            "        Format json\n"
            "        Time_Key time\n"
            "  customParsers: |\n"
            "    [PARSER]\n"
            "        Name custom\n"
            "        Format regex\n"
            "        Regex ^(?<message>.*)$\n")
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "values.yaml"
            p.write_text(values)
            kind, findings = audit_files([str(p)])
            self.assertEqual(kind, "fluent-bit")
            self.assertEqual(self._sev(findings, "G002"), [])
            p.write_text(values.split("  parsers:")[0])
            _, findings = audit_files([str(p)])
            # Partial override: Helm merges chart defaults, so
            # custom_parsers.conf is still rendered and the
            # image-bundled parsers.conf still exists; neither
            # reference is unresolved (2026-12-28, official
            # fluent/helm-charts values).
            self.assertEqual(self._sev(findings, "G002"), [])

    def test_g002_english_detail_names_missing_include(self):
        # --lang en G002 must name the missing include target,
        # not only the generic catalogue why (2026-12-28 corpus:
        # Helm values referencing the chart-mounted parsers.conf).
        import tempfile
        from pathlib import Path
        from logpipe_audit.audit import audit_files
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "fluent-bit.conf"
            p.write_text(
                "[SERVICE]\n    Parsers_File /fluent-bit/etc/parsers.conf\n"
                "[INPUT]\n    Name tail\n    Path /x.log\n"
                "    Tag app\n"
                "[OUTPUT]\n    Name stdout\n    Match *\n")
            _, findings = audit_files([str(p)], lang="en")
            g002 = [f for f in findings if f.rule == "G002"]
            self.assertEqual(len(g002), 1)
            self.assertIn("/fluent-bit/etc/parsers.conf", g002[0].why_en)
            self.assertIn("not found", g002[0].why_en)

    def test_known_rules_cover_f084_f085_f086(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("F084", "F085", "F086"):
            self.assertIn(rule, KNOWN_RULES)


class Session1830RulesTest(unittest.TestCase):
    """F087-F089 parser-definition rules, measured 2026-12-24
    on Fluent Bit 5.2.2. See _f087_f089_findings: Time_Key /
    Types naming a field the regex never captures is silent,
    Types integer/float failure becomes 0 without a warning
    (bool warns), Skip_Empty_Values defaults On."""

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _fb(self, body):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(body)

    BASE = ("[PARSER]\n    Name testp\n    Format regex\n"
            "    Regex ^(?<ts>[0-9-]+ [0-9:]+) (?<level>\\w+) "
            "user=(?<user>\\S*) code=(?<code>\\S+)$\n%s")

    def test_f087_time_key_mismatch(self):
        self.assertEqual(
            self._sev(self._fb(self.BASE % (
                "    Time_Key time\n"
                "    Time_Format %Y-%m-%d %H:%M:%S\n"
                "    Skip_Empty_Values Off\n")), "F087"),
            ["medium"])
        self.assertEqual(
            self._sev(self._fb(self.BASE % (
                "    Time_Key ts\n"
                "    Time_Format %Y-%m-%d %H:%M:%S\n"
                "    Skip_Empty_Values Off\n")), "F087"), [])
        # json format: fields not statically known, no F087
        self.assertEqual(
            self._sev(self._fb(
                "[PARSER]\n    Name j\n    Format json\n"
                "    Time_Key time\n"
                "    Skip_Empty_Values Off\n"), "F087"), [])

    def test_f087_types_absent_and_f088_numeric(self):
        findings = self._fb(self.BASE % (
            "    Types nosuch:integer code:integer\n"
            "    Skip_Empty_Values Off\n"))
        self.assertEqual(self._sev(findings, "F087"), ["low"])
        self.assertEqual(self._sev(findings, "F088"), ["low"])
        # bool-only Types warns on failure in the binary: clean
        findings = self._fb(self.BASE % (
            "    Types code:bool\n    Skip_Empty_Values Off\n"))
        self.assertEqual(self._sev(findings, "F088"), [])
        self.assertEqual(self._sev(findings, "F087"), [])
        # placeholder Types downgrades to info
        findings = self._fb(self.BASE % (
            "    Types ${TYPES}\n    Skip_Empty_Values Off\n"))
        self.assertEqual(self._sev(findings, "F088"), ["info"])

    def test_f089_skip_empty_values(self):
        self.assertEqual(
            self._sev(self._fb(self.BASE % ""), "F089"), ["info"])
        self.assertEqual(
            self._sev(self._fb(self.BASE % (
                "    Skip_Empty_Values On\n")), "F089"), ["low"])
        self.assertEqual(
            self._sev(self._fb(self.BASE % (
                "    Skip_Empty_Values Off\n")), "F089"), [])
        self.assertEqual(
            self._sev(self._fb(self.BASE % (
                "    Skip_Empty_Values ${SEV}\n")), "F089"),
            ["info"])

    def test_f089_yaml_parsers(self):
        findings = self._fb(
            "parsers:\n"
            "  - name: testp\n"
            "    format: regex\n"
            "    regex: \"^(?<ts>\\\\S+) (?<msg>.*)$\"\n"
            "    time_key: time\n"
            "pipeline:\n"
            "  inputs:\n"
            "    - name: tail\n"
            "      path: /x.log\n"
            "      tag: app\n"
            "  outputs:\n"
            "    - name: stdout\n"
            "      match: \"*\"\n")
        self.assertEqual(self._sev(findings, "F087"), ["medium"])
        self.assertEqual(self._sev(findings, "F089"), ["info"])

    def test_known_rules_cover_f087_f088_f089(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("F087", "F088", "F089"):
            self.assertIn(rule, KNOWN_RULES)


class Session1930RulesTest(unittest.TestCase):
    """F090-F092 parser-definition rules, measured 2026-12-24
    on Fluent Bit 5.2.2. See _f090_f092_findings: an
    unanchored regex discards text outside the match,
    Time_Format without a timezone is read as UTC whatever
    TZ says, Logfmt_No_Bare_Keys On makes a bare-key line
    pass through raw with every structured field lost."""

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _fb(self, body):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(body)

    def test_f090_unanchored_regex(self):
        def cfg(regex):
            return ("[PARSER]\n    Name p\n    Format regex\n"
                    f"    Regex {regex}\n"
                    "    Skip_Empty_Values Off\n")
        self.assertEqual(
            self._sev(self._fb(cfg(r"(?<user>\S+)")), "F090"),
            ["medium"])
        self.assertEqual(
            self._sev(self._fb(cfg(r"^(?<user>\S+)")), "F090"),
            ["low"])
        self.assertEqual(
            self._sev(self._fb(cfg(r"(?<user>\S+)$")), "F090"),
            ["low"])
        self.assertEqual(
            self._sev(self._fb(cfg(r"^(?<user>\S+) (?<msg>.*)$")),
                      "F090"), [])
        self.assertEqual(
            self._sev(self._fb(cfg(r"^(?<msg>.*)")), "F090"), [])
        self.assertEqual(
            self._sev(self._fb(cfg("${REGEX}")), "F090"),
            ["info"])
        # json format has no Regex to anchor
        self.assertEqual(
            self._sev(self._fb(
                "[PARSER]\n    Name j\n    Format json\n"
                "    Skip_Empty_Values Off\n"), "F090"), [])

    def test_f091_time_format_timezone(self):
        def cfg(extra):
            return ("[PARSER]\n    Name p\n    Format regex\n"
                    r"    Regex ^(?<ts>\S+ \S+) (?<msg>.*)$"
                    "\n    Time_Key ts\n" + extra +
                    "    Skip_Empty_Values Off\n")
        self.assertEqual(
            self._sev(self._fb(cfg(
                "    Time_Format %Y-%m-%d %H:%M:%S\n")), "F091"),
            ["low"])
        self.assertEqual(
            self._sev(self._fb(cfg(
                "    Time_Format %Y-%m-%d %H:%M:%S %z\n")),
                "F091"), [])
        self.assertEqual(
            self._sev(self._fb(cfg(
                "    Time_Format %Y-%m-%dT%H:%M:%SZ\n")),
                "F091"), [])
        self.assertEqual(
            self._sev(self._fb(cfg(
                "    Time_Format %Y-%m-%d %H:%M:%S\n"
                "    Time_Offset +0900\n")), "F091"), [])
        self.assertEqual(
            self._sev(self._fb(cfg(
                "    Time_Format %Y-%m-%d %H:%M:%S\n"
                "    Time_System_Timezone On\n")), "F091"), [])
        self.assertEqual(
            self._sev(self._fb(cfg(
                "    Time_Format ${TF}\n")), "F091"), ["info"])
        # no Time_Key: Time_Format alone promotes nothing
        self.assertEqual(
            self._sev(self._fb(
                "[PARSER]\n    Name p\n    Format regex\n"
                r"    Regex ^(?<msg>.*)$" "\n"
                "    Time_Format %Y-%m-%d %H:%M:%S\n"
                "    Skip_Empty_Values Off\n"), "F091"), [])

    def test_f092_logfmt_no_bare_keys(self):
        def cfg(extra):
            return ("[PARSER]\n    Name p\n    Format logfmt\n"
                    + extra + "    Skip_Empty_Values Off\n")
        self.assertEqual(
            self._sev(self._fb(cfg(
                "    Logfmt_No_Bare_Keys On\n")), "F092"),
            ["low"])
        self.assertEqual(
            self._sev(self._fb(cfg(
                "    Logfmt_No_Bare_Keys Off\n")), "F092"), [])
        self.assertEqual(
            self._sev(self._fb(cfg("")), "F092"), [])
        self.assertEqual(
            self._sev(self._fb(cfg(
                "    Logfmt_No_Bare_Keys ${NBK}\n")), "F092"),
            ["info"])

    def test_known_rules_cover_f090_f091_f092(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("F090", "F091", "F092"):
            self.assertIn(rule, KNOWN_RULES)


class Session2030RulesTest(unittest.TestCase):
    """V056/V057 template confinement and F093/F094 parser
    time-key pairing, measured 2026-12-24 on Vector 0.64.0 /
    Fluent Bit 5.2.2. See _v056_v057_findings and
    _f093_f094_findings."""

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _vec(self, body):
        from logpipe_audit.audit import audit_vector
        return audit_vector(body)

    def _fb(self, body):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(body)

    def test_v056_no_prefix_routing_template(self):
        base = ("sources:\n  in:\n    type: stdin\n"
                "sinks:\n  out:\n    inputs: [in]\n")
        self.assertEqual(self._sev(self._vec(
            base + "    type: kafka\n"
            "    bootstrap_servers: localhost:9092\n"
            "    topic: \"{{ .t }}\"\n"
            "    encoding:\n      codec: json\n"), "V056"),
            ["medium"])
        self.assertEqual(self._sev(self._vec(
            base + "    type: kafka\n"
            "    bootstrap_servers: localhost:9092\n"
            "    topic: \"logs-{{ .t }}\"\n"
            "    encoding:\n      codec: json\n"), "V056"), [])
        self.assertEqual(self._sev(self._vec(
            base + "    type: file\n"
            "    path: \"{{ .tenant }}.log\"\n"
            "    encoding:\n      codec: json\n"), "V056"),
            ["medium"])
        # base_dir is the file-sink alternative to a prefix
        self.assertEqual(self._sev(self._vec(
            base + "    type: file\n"
            "    path: \"{{ .tenant }}.log\"\n"
            "    base_dir: /var/log/vector\n"
            "    encoding:\n      codec: json\n"), "V056"), [])
        # cloudwatch stream_name is exempt since 0.58
        self.assertEqual(self._sev(self._vec(
            base + "    type: aws_cloudwatch_logs\n"
            "    region: us-east-1\n"
            "    group_name: g\n"
            "    stream_name: \"{{ .t }}\"\n"
            "    encoding:\n      codec: json\n"), "V056"), [])
        self.assertEqual(self._sev(self._vec(
            base + "    type: aws_cloudwatch_logs\n"
            "    region: us-east-1\n"
            "    group_name: \"{{ .t }}\"\n"
            "    stream_name: s\n"
            "    encoding:\n      codec: json\n"), "V056"),
            ["medium"])
        # Helm placeholder: effective value unknown
        self.assertEqual(self._sev(self._vec(
            base + "    type: kafka\n"
            "    bootstrap_servers: localhost:9092\n"
            "    topic: \"{{ .Values.topic }}\"\n"
            "    encoding:\n      codec: json\n"), "V056"),
            ["info"])

    def test_v057_unconfined_opt_out(self):
        base = ("sources:\n  in:\n    type: stdin\n"
                "sinks:\n  out:\n    inputs: [in]\n"
                "    type: kafka\n"
                "    bootstrap_servers: localhost:9092\n"
                "    encoding:\n      codec: json\n")
        findings = self._vec(
            base + "    topic: \"{{ .t }}\"\n"
            "    dangerously_allow_unconfined_template_"
            "resolution: true\n")
        self.assertEqual(self._sev(findings, "V057"), ["low"])
        # opt-out suppresses V056 (it really does validate)
        self.assertEqual(self._sev(findings, "V056"), [])
        # no templated field: nothing to unconfine
        self.assertEqual(self._sev(self._vec(
            base + "    topic: logs\n"
            "    dangerously_allow_unconfined_template_"
            "resolution: true\n"), "V057"), [])

    def test_f093_time_key_without_format(self):
        def cfg(extra):
            return ("[PARSER]\n    Name p\n    Format json\n"
                    + extra + "    Skip_Empty_Values Off\n")
        self.assertEqual(self._sev(self._fb(
            cfg("    Time_Key ts\n")), "F093"), ["low"])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Time_Key ts\n"
            "    Time_Format %Y-%m-%dT%H:%M:%S.%LZ\n")),
            "F093"), [])
        self.assertEqual(self._sev(self._fb(
            cfg("    Time_Key ${TK}\n")), "F093"), ["info"])
        self.assertEqual(self._sev(self._fb(cfg("")), "F093"),
                         [])

    def test_f094_time_format_without_key(self):
        def cfg(extra):
            return ("[PARSER]\n    Name p\n    Format json\n"
                    + extra + "    Skip_Empty_Values Off\n")
        self.assertEqual(self._sev(self._fb(cfg(
            "    Time_Format %Y-%m-%dT%H:%M:%S.%LZ\n")),
            "F094"), ["low"])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Time_Key time\n"
            "    Time_Format %Y-%m-%dT%H:%M:%S.%LZ\n")),
            "F094"), [])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Time_Format ${TF}\n")), "F094"), ["info"])

    def test_f147_routable_false(self):
        _, findings = audit(
            "[INPUT]\n    Name dummy\n    Tag app\n"
            "    Dummy {\"log\":\"x\"}\n    Routable false\n"
            "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual(self._sev(findings, "F147"),
                         ["high"])
        _, findings = audit(
            "[INPUT]\n    Name dummy\n    Tag app\n"
            "    Dummy {\"log\":\"x\"}\n"
            "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual(self._sev(findings, "F147"), [])

    def test_f148_blob_upload_failure_delete(self):
        base = ("[OUTPUT]\n    Name stdout\n    Match *\n")
        _, findings = audit(
            "[INPUT]\n    Name blob\n    Path /tmp/*.log\n"
            "    Upload_Failure_Action delete\n" + base)
        self.assertEqual(self._sev(findings, "F148"),
                         ["high"])
        _, findings = audit(
            "[INPUT]\n    Name blob\n    Path /tmp/*.log\n"
            "    Upload_Failure_Action add_suffix\n" + base)
        self.assertEqual(self._sev(findings, "F148"), [])

    def test_f149_log_to_metrics_discard_logs(self):
        base = ("[FILTER]\n    Name log_to_metrics\n"
                "    Match *\n    Metric_Name m\n")
        out = "[OUTPUT]\n    Name stdout\n    Match *\n"
        self.assertEqual(self._sev(self._fb(
            base + "    Discard_Logs true\n" + out),
            "F149"), ["medium"])
        self.assertEqual(self._sev(self._fb(base + out),
                                   "F149"), [])

    def test_f150_kmsg_prio_level(self):
        out = "[OUTPUT]\n    Name stdout\n    Match *\n"
        _, findings = audit(
            "[INPUT]\n    Name kmsg\n    Prio_Level 2\n"
            + out)
        self.assertEqual(self._sev(findings, "F150"),
                         ["high"])
        _, findings = audit(
            "[INPUT]\n    Name kmsg\n    Prio_Level 8\n"
            + out)
        self.assertEqual(self._sev(findings, "F150"), [])

    def test_f151_head_buf_size(self):
        out = "[OUTPUT]\n    Name stdout\n    Match *\n"
        _, findings = audit(
            "[INPUT]\n    Name head\n    File /tmp/x.log\n"
            + out)
        self.assertEqual(self._sev(findings, "F151"),
                         ["low"])
        _, findings = audit(
            "[INPUT]\n    Name head\n    File /tmp/x.log\n"
            "    Buf_Size 64K\n" + out)
        self.assertEqual(self._sev(findings, "F151"), [])

    def test_f152_forward_tag_fixed(self):
        base = ("[OUTPUT]\n    Name forward\n    Match *\n"
                "    Host 127.0.0.1\n    Port 24224\n")
        self.assertEqual(self._sev(self._fb(
            base + "    Tag fixed.tag\n"),
            "F152"), ["low"])
        self.assertEqual(self._sev(self._fb(base),
                                   "F152"), [])


    def test_v159_mqtt_client_id(self):
        base = ("sources:\n  s:\n    type: mqtt\n"
                "    host: broker.internal\n"
                "    topic: app/logs\n"
                "sinks:\n  out:\n    type: blackhole\n"
                "    inputs: [s]\n")
        self.assertEqual(self._sev(self._vec(base), "V159"),
                         ["medium"])
        with_id = base.replace(
            "    topic: app/logs\n",
            "    topic: app/logs\n    client_id: vec-1\n")
        self.assertEqual(self._sev(self._vec(with_id),
                                   "V159"), [])

    def test_v160_nats_jetstream(self):
        base = ("sources:\n  s:\n    type: nats\n"
                "    url: nats://127.0.0.1:4222\n"
                "    subject: app.logs\n"
                "    connection_name: vec\n"
                "sinks:\n  out:\n    type: blackhole\n"
                "    inputs: [s]\n")
        self.assertEqual(self._sev(self._vec(base), "V160"),
                         ["low"])
        with_js = base.replace(
            "    connection_name: vec\n",
            "    connection_name: vec\n"
            "    jetstream:\n      stream: APP\n")
        self.assertEqual(self._sev(self._vec(with_js),
                                   "V160"), [])

    def test_v161_internal_metrics_datadog(self):
        base = ("sources:\n  s:\n"
                "    type: internal_metrics\n"
                "sinks:\n  out:\n"
                "    type: datadog_metrics\n"
                "    inputs: [s]\n"
                "    default_api_key: dummy\n")
        self.assertEqual(self._sev(self._vec(base), "V161"),
                         ["low"])
        incr = base.replace(
            "    type: internal_metrics\n",
            "    type: internal_metrics\n"
            "    emit_incremental: true\n")
        self.assertEqual(self._sev(self._vec(incr),
                                   "V161"), [])
        other_sink = base.replace("datadog_metrics",
                                  "blackhole").replace(
            "    default_api_key: dummy\n", "")
        self.assertEqual(self._sev(self._vec(other_sink),
                                   "V161"), [])

    def test_f230_f231_k8s_logging(self):
        base = ("[FILTER]\n    Name kubernetes\n"
                "    Match *\n"
                "    K8S-Logging.Exclude On\n"
                "    K8S-Logging.Parser On\n"
                "[OUTPUT]\n    Name stdout\n"
                "    Match *\n")
        findings = self._fb(base)
        self.assertEqual(self._sev(findings, "F230"),
                         ["low"])
        self.assertEqual(self._sev(findings, "F231"),
                         ["low"])
        off = base.replace(" On\n", " Off\n")
        findings = self._fb(off)
        self.assertEqual(self._sev(findings, "F230"), [])
        self.assertEqual(self._sev(findings, "F231"), [])

    def test_f232_f235_file_output(self):
        base = ("[OUTPUT]\n    Name file\n"
                "    Match *\n    Path /var/log/app\n")
        self.assertEqual(self._sev(self._fb(base), "F232"),
                         ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    mkdir On\n"), "F232"), [])
        bare = "[OUTPUT]\n    Name file\n    Match *\n"
        self.assertEqual(self._sev(self._fb(bare), "F235"),
                         ["low"])
        self.assertEqual(self._sev(self._fb(base), "F235"),
                         [])

    def test_f233_s3_attempt_limit(self):
        base = ("[OUTPUT]\n    Name s3\n    Match *\n"
                "    bucket b\n")
        self.assertEqual(self._sev(self._fb(base), "F233"),
                         ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    file_delivery_attempt_limit 3\n"),
            "F233"), [])

    def test_f234_loki_auto_k8s_labels(self):
        base = ("[OUTPUT]\n    Name loki\n    Match *\n"
                "    Host loki.internal\n"
                "    auto_kubernetes_labels On\n")
        self.assertEqual(self._sev(self._fb(base), "F234"),
                         ["low"])
        self.assertEqual(self._sev(self._fb(
            base.replace(" On\n", " Off\n")), "F234"),
            [])


    def test_v162_exec_streaming(self):
        base = ("sources:\n  s:\n    type: exec\n"
                "    command: [\"sh\", \"-c\", \"tail -f /var/log/app\"]\n"
                "    mode: streaming\n"
                "sinks:\n  out:\n    type: blackhole\n"
                "    inputs: [s]\n")
        self.assertEqual(self._sev(self._vec(base), "V162"),
                         ["low"])
        sched = base.replace("mode: streaming",
                             "mode: scheduled\n"
                             "    scheduled:\n"
                             "      exec_interval_secs: 60")
        self.assertEqual(self._sev(self._vec(sched),
                                   "V162"), [])

    def test_f236_vivo_exporter(self):
        sole = ("[OUTPUT]\n    Name vivo_exporter\n"
                "    Match *\n")
        self.assertEqual(self._sev(self._fb(sole), "F236"),
                         ["medium"])
        paired = sole + ("[OUTPUT]\n    Name file\n"
                         "    Match *\n"
                         "    Path /var/log/app\n"
                         "    mkdir On\n")
        self.assertEqual(self._sev(self._fb(paired), "F236"),
                         ["low"])

    def test_f237_prometheus_textfile_path(self):
        base = ("[INPUT]\n    Name prometheus_textfile\n"
                "[OUTPUT]\n    Name stdout\n"
                "    Match *\n")
        self.assertEqual(self._sev(self._fb(base), "F237"),
                         ["medium"])
        with_path = base.replace(
            "prometheus_textfile\n",
            "prometheus_textfile\n"
            "    Path /var/lib/node_exporter/*.prom\n")
        self.assertEqual(self._sev(self._fb(with_path),
                                   "F237"), [])

    def test_f238_health_host_port(self):
        base = ("[INPUT]\n    Name health\n"
                "[OUTPUT]\n    Name stdout\n"
                "    Match *\n")
        self.assertEqual(self._sev(self._fb(base), "F238"),
                         ["medium"])
        full = base.replace(
            "Name health\n",
            "Name health\n    Host 127.0.0.1\n"
            "    Port 8080\n")
        self.assertEqual(self._sev(self._fb(full), "F238"),
                         [])

    def test_f239_elasticsearch_input_hostname(self):
        base = ("[INPUT]\n    Name elasticsearch\n"
                "    Port 9200\n"
                "[OUTPUT]\n    Name stdout\n"
                "    Match *\n")
        self.assertEqual(self._sev(self._fb(base), "F239"),
                         ["low"])
        named = base.replace(
            "Port 9200\n",
            "Port 9200\n    Hostname fb.internal\n")
        self.assertEqual(self._sev(self._fb(named), "F239"),
                         [])

    def test_f240_skywalking_defaults(self):
        base = ("[OUTPUT]\n    Name skywalking\n"
                "    Match *\n")
        self.assertEqual(self._sev(self._fb(base), "F240"),
                         ["low"])
        full = base + ("    Host oap.internal\n"
                       "    svc_name app\n"
                       "    svc_inst_name app-1\n")
        self.assertEqual(self._sev(self._fb(full), "F240"),
                         [])

    def test_f241_collectd_listen(self):
        base = ("[INPUT]\n    Name collectd\n"
                "[OUTPUT]\n    Name stdout\n"
                "    Match *\n")
        self.assertEqual(self._sev(self._fb(base), "F241"),
                         ["low"])
        bound = base.replace(
            "Name collectd\n",
            "Name collectd\n    Listen 127.0.0.1\n")
        self.assertEqual(self._sev(self._fb(bound), "F241"),
                         [])

    def test_f242_websocket_format(self):
        base = ("[OUTPUT]\n    Name websocket\n"
                "    Match *\n    Host ws.internal\n")
        self.assertEqual(self._sev(self._fb(base), "F242"),
                         ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    Format json\n"), "F242"), [])

    def test_f243_prometheus_remote_write_uri(self):
        base = ("[OUTPUT]\n"
                "    Name prometheus_remote_write\n"
                "    Match *\n    Host prom.internal\n")
        self.assertEqual(self._sev(self._fb(base), "F243"),
                         ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    Uri /api/v1/write\n"), "F243"), [])


    def test_v163_sqs_delete_message(self):
        base = ("sources:\n  in:\n    type: aws_sqs\n"
                "    queue_url: https://sqs.example/q\n")
        sink = ("sinks:\n  out:\n    type: console\n"
                "    inputs: [in]\n    encoding:\n"
                "      codec: json\n")
        self.assertEqual(self._sev(self._vec(
            base + "    delete_message: false\n" + sink),
            "V163"), ["medium"])
        self.assertEqual(self._sev(self._vec(
            base + "    delete_message: true\n" + sink),
            "V163"), [])
        self.assertEqual(self._sev(self._vec(base + sink),
                                   "V163"), [])

    def test_f244_statsd_metrics_off(self):
        base = ("[INPUT]\n    Name statsd\n"
                "    Tag statsd.test\n"
                "[OUTPUT]\n    Name prometheus_exporter\n"
                "    Match *\n")
        self.assertEqual(self._sev(self._fb(base), "F244"),
                         ["medium"])
        self.assertEqual(self._sev(self._fb(
            base.replace("Tag statsd.test",
                         "Tag statsd.test\n    Metrics On")),
            "F244"), [])
        self.assertEqual(self._sev(self._fb(
            base + "[OUTPUT]\n    Name stdout\n"
            "    Match *\n"), "F244"), [])

    def test_f245_log_to_metrics_only(self):
        base = ("[INPUT]\n    Name dummy\n"
                "    Tag dummy.test\n"
                "[OUTPUT]\n"
                "    Name prometheus_remote_write\n"
                "    Match *\n    Host prom.internal\n"
                "    Uri /api/v1/write\n")
        self.assertEqual(self._sev(self._fb(base), "F245"),
                         ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "[OUTPUT]\n    Name file\n"
            "    Match *\n"), "F245"), [])

    def test_f246_allowlist_remove(self):
        base = ("[INPUT]\n    Name dummy\n"
                "    Tag dummy.test\n"
                "[FILTER]\n    Name record_modifier\n"
                "    Match *\n"
                "    Allowlist_key message\n")
        self.assertEqual(self._sev(self._fb(
            base + "    Remove_key level\n"), "F246"),
            ["high"])
        self.assertEqual(self._sev(self._fb(base), "F246"),
                         [])

    def test_f247_lua_wasm_missing(self):
        base = ("[INPUT]\n    Name dummy\n"
                "    Tag dummy.test\n")
        self.assertEqual(self._sev(self._fb(
            base + "[FILTER]\n    Name lua\n"
            "    Match *\n"), "F247"), ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "[FILTER]\n    Name lua\n"
            "    Match *\n    Code function cb() end\n"
            "    Call cb\n"), "F247"), [])
        self.assertEqual(self._sev(self._fb(
            base + "[FILTER]\n    Name wasm\n"
            "    Match *\n    WASM_Path /tmp/x.wasm\n"),
            "F247"), ["medium"])

    def test_f248_health_no_http(self):
        base = ("[SERVICE]\n    Health_Check On\n"
                "[INPUT]\n    Name dummy\n"
                "    Tag dummy.test\n"
                "[OUTPUT]\n    Name stdout\n"
                "    Match *\n")
        self.assertEqual(self._sev(self._fb(base), "F248"),
                         ["low"])
        self.assertEqual(self._sev(self._fb(
            base.replace("Health_Check On",
                         "Health_Check On\n"
                         "    HTTP_Server On")), "F248"),
            [])

    def test_f249_grep_logical_exclude(self):
        base = ("[INPUT]\n    Name dummy\n"
                "    Tag dummy.test\n"
                "[FILTER]\n    Name grep\n    Match *\n"
                "    Logical_Op and\n"
                "    Regex message error\n")
        self.assertEqual(self._sev(self._fb(
            base + "    Exclude message hello\n"),
            "F249"), ["low"])
        self.assertEqual(self._sev(self._fb(base), "F249"),
                         [])

    def test_f250_rewrite_tag_self_match(self):
        base = ("[INPUT]\n    Name dummy\n"
                "    Tag raw.test\n"
                "[FILTER]\n    Name rewrite_tag\n"
                "    Match raw.*\n")
        self.assertEqual(self._sev(self._fb(
            base + "    Rule $message ^hello$ "
            "raw.routed false\n"), "F250"), ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    Rule $message ^hello$ "
            "routed.raw false\n"), "F250"), [])

    def test_known_rules_cover_new_rules_v056(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V056", "V057", "F093", "F094"):
            self.assertIn(rule, KNOWN_RULES)


class Session2130RulesTest(unittest.TestCase):
    """V056 confinement field extension and F095-F100 parser
    rules, measured 2026-12-24 on Vector 0.64.0 / Fluent
    Bit 5.2.2."""

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _vec(self, body):
        from logpipe_audit.audit import audit_vector
        return audit_vector(body)

    def _fb(self, body):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(body)

    def _parser(self, extra):
        return ("[PARSER]\n    Name p\n    Format json\n"
                + extra + "    Skip_Empty_Values Off\n")

    def test_v056_extended_confined_fields(self):
        base = ("sources:\n  in:\n    type: stdin\n"
                "sinks:\n  out:\n    inputs: [in]\n")
        cases = [
            "    type: http\n    uri: \"{{ .t }}\"\n"
            "    encoding:\n      codec: json\n",
            "    type: nats\n    url: nats://localhost:4222\n"
            "    subject: \"{{ .t }}\"\n"
            "    encoding:\n      codec: json\n",
            "    type: elasticsearch\n"
            "    endpoints: [\"http://localhost:9200\"]\n"
            "    bulk:\n      index: \"{{ .t }}\"\n",
            "    type: azure_blob\n"
            "    connection_string: x\n"
            "    container_name: logs\n"
            "    blob_prefix: \"{{ .t }}/\"\n"
            "    encoding:\n      codec: json\n",
            "    type: loki\n"
            "    endpoint: http://localhost:3100\n"
            "    labels:\n      \"{{ .t }}\": v\n"
            "    encoding:\n      codec: json\n",
        ]
        for body in cases:
            self.assertEqual(
                self._sev(self._vec(base + body), "V056"),
                ["medium"], body)
        # measured NOT confined: loki label values, s3 bucket,
        # axiom dataset, ES data_stream dataset
        for body in [
            "    type: loki\n"
            "    endpoint: http://localhost:3100\n"
            "    labels:\n      app: \"{{ .t }}\"\n"
            "    encoding:\n      codec: json\n",
            "    type: aws_s3\n    bucket: \"{{ .t }}\"\n"
            "    region: us-east-1\n"
            "    encoding:\n      codec: json\n",
            "    type: elasticsearch\n"
            "    endpoints: [\"http://localhost:9200\"]\n"
            "    data_stream:\n"
            "      dataset: \"{{ .t }}\"\n",
        ]:
            self.assertEqual(
                self._sev(self._vec(base + body), "V056"),
                [], body)

    def test_f095_time_strict_off_drops(self):
        cfg = lambda extra: self._parser(
            "    Time_Key ts\n"
            "    Time_Format %Y-%m-%dT%H:%M:%S.%LZ\n" + extra)
        self.assertEqual(self._sev(self._fb(
            cfg("    Time_Strict Off\n")), "F095"),
            ["medium"])
        self.assertEqual(self._sev(self._fb(
            cfg("    Time_Strict On\n")), "F095"), [])
        self.assertEqual(self._sev(self._fb(cfg("")), "F095"),
                         [])
        self.assertEqual(self._sev(self._fb(
            cfg("    Time_Strict ${TS}\n")), "F095"),
            ["info"])

    def test_f096_time_zone_combo_aborts(self):
        cfg = lambda extra: self._parser(
            "    Time_Key ts\n"
            "    Time_Format %Y-%m-%d %H:%M:%S\n" + extra)
        self.assertEqual(self._sev(self._fb(cfg(
            "    Time_Zone America/New_York\n"
            "    Time_Offset +0900\n")), "F096"), ["medium"])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Time_Zone America/New_York\n"
            "    Time_System_Timezone On\n")), "F096"),
            ["medium"])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Time_Zone America/New_York\n")), "F096"),
            [])

    def test_f097_yearless_time_format(self):
        cfg = lambda fmt: self._parser(
            "    Time_Key ts\n    Time_Format " + fmt + "\n")
        self.assertEqual(self._sev(self._fb(
            cfg("%m-%d %H:%M:%S")), "F097"), ["low"])
        self.assertEqual(self._sev(self._fb(
            cfg("%Y-%m-%d %H:%M:%S")), "F097"), [])
        self.assertEqual(self._sev(self._fb(
            cfg("%s.%L")), "F097"), [])

    def test_f098_decode_field_collision(self):
        self.assertEqual(self._sev(self._fb(self._parser(
            "    Decode_Field json inner\n")), "F098"),
            ["low"])
        self.assertEqual(self._sev(self._fb(self._parser(
            "    Decode_Field_As json inner\n")), "F098"),
            [])

    def test_f099_escaped_double_unescape(self):
        self.assertEqual(self._sev(self._fb(self._parser(
            "    Decode_Field_As escaped msg\n")), "F099"),
            ["low"])
        # escaped before json in a chain is still seen
        # (repeatable key), regex format is not flagged
        regex_cfg = ("[PARSER]\n    Name p\n"
                     "    Format regex\n"
                     "    Regex ^(?<log>.*)$\n"
                     "    Decode_Field_As escaped log\n"
                     "    Skip_Empty_Values Off\n")
        self.assertEqual(self._sev(self._fb(regex_cfg),
                                   "F099"), [])

    def test_f100_dead_time_offset(self):
        cfg = lambda extra, fmt="%Y-%m-%d %H:%M:%S": \
            self._parser("    Time_Key ts\n"
                         "    Time_Format " + fmt + "\n"
                         + extra)
        self.assertEqual(self._sev(self._fb(cfg(
            "    Time_Offset +0900\n",
            "%Y-%m-%d %H:%M:%S %z")), "F100"), ["low"])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Time_Offset +0900\n"
            "    Time_System_Timezone On\n")), "F100"),
            ["low"])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Time_Offset +0900\n")), "F100"), [])

    def test_known_rules_cover_new_rules_f095(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("F095", "F096", "F097", "F098", "F099",
                     "F100"):
            self.assertIn(rule, KNOWN_RULES)


class Session2230RulesTest(unittest.TestCase):
    """V056 confinement field expansion and F101-F104
    SERVICE storage rules, measured 2026-12-24 on
    Vector 0.64.0 / Fluent Bit 5.2.2."""

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _vec(self, body):
        from logpipe_audit.audit import audit_vector
        return audit_vector(body)

    def _fb(self, body):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(body)

    def test_v056_more_confined_fields(self):
        base = ("sources:\n  in:\n    type: stdin\n"
                "  min:\n    type: internal_metrics\n"
                "sinks:\n  out:\n    inputs: [in]\n")
        cases = [
            "    type: webhdfs\n"
            "    endpoint: http://localhost:9870\n"
            "    prefix: \"{{ .t }}/\"\n"
            "    encoding:\n      codec: json\n",
            "    type: doris\n"
            "    endpoints: [\"http://localhost:8030\"]\n"
            "    database: db\n    table: \"{{ .t }}\"\n"
            "    encoding:\n      codec: json\n",
            "    type: gcp_stackdriver_logs\n"
            "    project_id: p\n    log_id: \"{{ .t }}\"\n",
            "    type: greptimedb_logs\n"
            "    endpoint: http://localhost:4000\n"
            "    dbname: \"{{ .t }}\"\n    table: tbl\n",
            "    type: axiom\n    token: k\n"
            "    dataset: ds\n    org_id: \"{{ .t }}\"\n",
        ]
        for body in cases:
            self.assertEqual(
                self._sev(self._vec(base + body), "V056"),
                ["medium"], body)
        # metrics sinks
        mbase = base.replace("inputs: [in]", "inputs: [min]")
        for body in [
            "    type: humio_metrics\n    token: k\n"
            "    index: \"{{ .t }}\"\n",
            "    type: splunk_hec_metrics\n"
            "    endpoint: http://localhost:8088\n"
            "    default_token: k\n"
            "    index: \"{{ .t }}\"\n",
        ]:
            self.assertEqual(
                self._sev(self._vec(mbase + body), "V056"),
                ["medium"], body)
        # measured NOT confined: webhdfs root, axiom dataset,
        # prometheus_remote_write headers
        for body in [
            "    type: webhdfs\n"
            "    endpoint: http://localhost:9870\n"
            "    root: \"{{ .t }}\"\n"
            "    encoding:\n      codec: json\n",
            "    type: axiom\n    token: k\n"
            "    dataset: \"{{ .t }}\"\n",
        ]:
            self.assertEqual(
                self._sev(self._vec(base + body), "V056"),
                [], body)
        self.assertEqual(self._sev(self._vec(
            mbase + "    type: prometheus_remote_write\n"
            "    endpoint: http://localhost:9090/write\n"
            "    request:\n      headers:\n"
            "        X-Tenant: \"{{ .t }}\"\n"), "V056"), [])

    def _svc(self, svc_extra, input_extra="", retry="5"):
        return ("[SERVICE]\n    Flush 1\n"
                "    storage.path /tmp/store\n" + svc_extra
                + "[INPUT]\n    Name tail\n"
                "    Path /var/log/app.log\n"
                "    DB /tmp/tail.db\n" + input_extra
                + "[OUTPUT]\n    Name http\n    Match *\n"
                "    Host example.com\n    Port 443\n"
                "    Retry_Limit " + retry + "\n")

    def test_f101_service_storage_type_not_inherited(self):
        self.assertEqual(self._sev(self._fb(self._svc(
            "    storage.type filesystem\n")), "F101"),
            ["medium"])
        self.assertEqual(self._sev(self._fb(self._svc(
            "    storage.type filesystem\n"
            "    storage.inherit on\n")), "F101"), [])
        self.assertEqual(self._sev(self._fb(self._svc(
            "    storage.type filesystem\n",
            "    storage.type filesystem\n")), "F101"), [])
        self.assertEqual(self._sev(self._fb(self._svc(
            "")), "F101"), [])

    def test_f102_delete_irrecoverable_chunks(self):
        self.assertEqual(self._sev(self._fb(self._svc(
            "    storage.delete_irrecoverable_chunks on\n",
            "    storage.type filesystem\n")), "F102"),
            ["low"])
        self.assertEqual(self._sev(self._fb(self._svc(
            "    storage.delete_irrecoverable_chunks off\n",
            "    storage.type filesystem\n")), "F102"), [])

    def test_f103_max_chunks_up_dead_value(self):
        for bad in ("0", "abc", "-1"):
            self.assertEqual(self._sev(self._fb(self._svc(
                "    storage.max_chunks_up " + bad + "\n",
                "    storage.type filesystem\n")), "F103"),
                ["low"], bad)
        self.assertEqual(self._sev(self._fb(self._svc(
            "    storage.max_chunks_up 16\n",
            "    storage.type filesystem\n")), "F103"), [])
        self.assertEqual(self._sev(self._fb(self._svc(
            "    storage.max_chunks_up ${MCU}\n",
            "    storage.type filesystem\n")), "F103"), [])

    def test_f104_no_rejected_dlq(self):
        self.assertEqual(self._sev(self._fb(self._svc(
            "", "    storage.type filesystem\n")), "F104"),
            ["info"])
        self.assertEqual(self._sev(self._fb(self._svc(
            "    storage.keep.rejected on\n",
            "    storage.type filesystem\n")), "F104"), [])
        # unlimited retry: nothing is ever rejected
        self.assertEqual(self._sev(self._fb(self._svc(
            "", "    storage.type filesystem\n",
            retry="no_limits")), "F104"), [])
        # memory input: F003 territory, no DLQ advice
        self.assertEqual(self._sev(self._fb(self._svc(
            "")), "F104"), [])

    def test_known_rules_cover_new_rules_f101(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("F101", "F102", "F103", "F104"):
            self.assertIn(rule, KNOWN_RULES)


class Session2330RulesTest(unittest.TestCase):
    """F105-F109 / V058-V059, measured 2026-12-24 on
    Fluent Bit 5.2.2 / Vector 0.64.0."""

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _fb(self, body):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(body)

    def _vec(self, body):
        from logpipe_audit.audit import audit_vector
        return audit_vector(body)

    def _svc(self, svc_extra, input_extra="    storage.type filesystem\n"):
        return ("[SERVICE]\n    Flush 1\n"
                "    storage.path /tmp/store\n" + svc_extra
                + "[INPUT]\n    Name tail\n"
                "    Path /var/log/app.log\n"
                "    DB /tmp/tail.db\n" + input_extra
                + "[OUTPUT]\n    Name http\n    Match *\n"
                "    Host example.com\n    Port 443\n"
                "    Retry_Limit 5\n")

    def test_f105_backlog_mem_limit(self):
        self.assertEqual(self._sev(self._fb(self._svc(
            "    storage.backlog.mem_limit 0\n")), "F105"),
            ["medium"])
        self.assertEqual(self._sev(self._fb(self._svc(
            "    storage.backlog.mem_limit abc\n")), "F105"),
            ["low"])
        self.assertEqual(self._sev(self._fb(self._svc(
            "    storage.backlog.mem_limit 1K\n")), "F105"),
            ["low"])
        self.assertEqual(self._sev(self._fb(self._svc(
            "    storage.backlog.mem_limit 5M\n")), "F105"), [])
        self.assertEqual(self._sev(self._fb(self._svc(
            "    storage.backlog.mem_limit ${LIMIT}\n")),
            "F105"), [])

    def test_f106_checksum_invalid(self):
        self.assertEqual(self._sev(self._fb(self._svc(
            "    storage.checksum abc\n")), "F106"), ["low"])
        for ok in ("on", "off"):
            self.assertEqual(self._sev(self._fb(self._svc(
                "    storage.checksum " + ok + "\n")), "F106"),
                [], ok)

    def test_f107_service_storage_type_invalid(self):
        self.assertEqual(self._sev(self._fb(self._svc(
            "    storage.type filesytem\n"
            "    storage.inherit on\n", "")), "F107"),
            ["medium"])
        for ok in ("filesystem", "memory", "memrb"):
            self.assertEqual(self._sev(self._fb(self._svc(
                "    storage.type " + ok + "\n")), "F107"),
                [], ok)

    def test_f108_rejected_limit(self):
        base = "    storage.keep.rejected on\n"
        for bad, sev in (("abc", "medium"), ("0", "medium"),
                         ("10K", "low")):
            self.assertEqual(self._sev(self._fb(self._svc(
                base + "    storage.rejected.limit " + bad
                + "\n")), "F108"), [sev], bad)
        self.assertEqual(self._sev(self._fb(self._svc(
            base + "    storage.rejected.limit 100M\n")),
            "F108"), [])
        # DLQ not enabled: limit alone is F104 territory
        self.assertEqual(self._sev(self._fb(self._svc(
            "    storage.rejected.limit abc\n")), "F108"), [])

    def test_f109_allowlist_without_body_key(self):
        def cfg(allow):
            return ("[SERVICE]\n    Flush 1\n"
                    "[INPUT]\n    Name tail\n"
                    "    Path /var/log/app.log\n"
                    "    DB /tmp/tail.db\n"
                    "    storage.type filesystem\n"
                    "[FILTER]\n    Name record_modifier\n"
                    "    Match *\n" + allow
                    + "[OUTPUT]\n    Name http\n    Match *\n"
                    "    Host example.com\n    Port 443\n"
                    "    Retry_Limit 5\n")
        self.assertEqual(self._sev(self._fb(cfg(
            "    Allowlist_key level\n"
            "    Allowlist_key hostname\n")), "F109"), ["low"])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Allowlist_key log\n"
            "    Allowlist_key level\n")), "F109"), [])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Remove_key password\n")), "F109"), [])

    def test_v058_v059_parquet(self):
        def cfg(extra):
            return ("sources:\n  in:\n    type: stdin\n"
                    "sinks:\n  out:\n    type: aws_s3\n"
                    "    inputs: [in]\n    bucket: b\n"
                    "    region: us-east-1\n" + extra
                    + "    encoding:\n      codec: json\n"
                    "    batch_encoding:\n"
                    "      codec: parquet\n"
                    "      schema_file: /etc/schema.txt\n")
        self.assertEqual(self._sev(self._vec(cfg("")), "V058"),
                         ["low"])
        self.assertEqual(self._sev(self._vec(cfg(
            "    compression: gzip\n")), "V059"), ["info"])
        strict = cfg("").replace(
            "schema_file: /etc/schema.txt\n",
            "schema_file: /etc/schema.txt\n"
            "      schema_mode: strict\n")
        self.assertEqual(self._sev(self._vec(strict), "V058"),
                         [])
        self.assertEqual(self._sev(self._vec(cfg(
            "    compression: none\n")), "V059"), [])

    def test_known_rules_cover_new_rules_f105(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("F105", "F106", "F107", "F108", "F109",
                     "V058", "V059"):
            self.assertIn(rule, KNOWN_RULES)


class Session0030RulesTest(unittest.TestCase):
    """V060-V065 / F110-F113, measured 2026-12-25 on
    Vector 0.64.0 / Fluent Bit 5.2.2."""

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _fb(self, body):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(body)

    def _vec(self, body):
        from logpipe_audit.audit import audit_vector
        return audit_vector(body)

    def test_v060_log_to_metric_empty(self):
        base = ("sources:\n  in:\n    type: stdin\n"
                "transforms:\n  t:\n    type: log_to_metric\n"
                "    inputs: [in]\n")
        sink = ("sinks:\n  o:\n    type: console\n"
                "    inputs: [t]\n    encoding:\n"
                "      codec: json\n")
        self.assertEqual(self._sev(self._vec(
            base + "    metrics: []\n" + sink), "V060"), ["high"])
        self.assertEqual(self._sev(self._vec(base + sink), "V060"),
                         ["high"])
        self.assertEqual(self._sev(self._vec(
            base + "    all_metrics: true\n" + sink), "V060"), [])
        self.assertEqual(self._sev(self._vec(
            base + "    metrics:\n      - type: counter\n"
            "        field: count\n        name: msgs\n" + sink),
            "V060"), [])

    def test_v061_filter_false(self):
        def cfg(cond):
            return ("sources:\n  in:\n    type: stdin\n"
                    "transforms:\n  t:\n    type: filter\n"
                    "    inputs: [in]\n" + cond
                    + "sinks:\n  o:\n    type: console\n"
                    "    inputs: [t]\n    encoding:\n"
                    "      codec: json\n")
        self.assertEqual(self._sev(self._vec(
            cfg("    condition: 'false'\n")), "V061"), ["high"])
        self.assertEqual(self._sev(self._vec(cfg(
            "    condition:\n      type: vrl\n"
            "      source: 'false'\n")), "V061"), ["high"])
        self.assertEqual(self._sev(self._vec(
            cfg("    condition: '.level == \"error\"'\n")),
            "V061"), [])

    def test_v062_exec_stderr(self):
        def cfg(extra):
            return ("sources:\n  in:\n    type: exec\n"
                    "    command: ['echo', 'hi']\n" + extra
                    + "sinks:\n  o:\n    type: console\n"
                    "    inputs: [in]\n    encoding:\n"
                    "      codec: json\n")
        self.assertEqual(self._sev(self._vec(
            cfg("    include_stderr: false\n")), "V062"), ["low"])
        self.assertEqual(self._sev(self._vec(cfg("")), "V062"), [])

    def test_v063_pubsub(self):
        def cfg(sink):
            return ("sources:\n  in:\n    type: stdin\n"
                    "sinks:\n  o:\n    inputs: [in]\n" + sink)
        self.assertEqual(self._sev(self._vec(cfg(
            "    type: mqtt\n    topic: logs\n"
            "    quality_of_service: atmostonce\n")), "V063"),
            ["low"])
        self.assertEqual(self._sev(self._vec(cfg(
            "    type: mqtt\n    topic: logs\n")), "V063"), [])
        self.assertEqual(self._sev(self._vec(cfg(
            "    type: redis\n    data_type: channel\n"
            "    key: logs\n")), "V063"), ["low"])
        self.assertEqual(self._sev(self._vec(cfg(
            "    type: redis\n    key: logs\n")), "V063"), [])
        self.assertEqual(self._sev(self._vec(cfg(
            "    type: nats\n    subject: logs\n")), "V063"),
            ["info"])
        self.assertEqual(self._sev(self._vec(cfg(
            "    type: nats\n    subject: logs\n"
            "    jetstream:\n      enabled: true\n")), "V063"), [])

    def test_v064_datadog(self):
        def cfg(extra):
            return ("sources:\n  in:\n    type: stdin\n"
                    "sinks:\n  o:\n    type: datadog_logs\n"
                    "    inputs: [in]\n"
                    "    default_api_key: x\n" + extra)
        self.assertEqual(self._sev(self._vec(cfg("")), "V064"),
                         ["low"])
        self.assertEqual(self._sev(self._vec(cfg(
            "    truncate_oversized_logs:\n"
            "      max_log_bytes: 1000000\n")), "V064"), [])
        self.assertEqual(self._sev(self._vec(cfg(
            "    truncate_oversized_logs: {}\n"
            "    max_payload_bytes: 9000000\n")), "V064"),
            ["medium"])

    def test_v065_cloudwatch_batch(self):
        def cfg(extra):
            return ("sources:\n  in:\n    type: stdin\n"
                    "sinks:\n  o:\n"
                    "    type: aws_cloudwatch_logs\n"
                    "    inputs: [in]\n    group_name: g\n"
                    "    stream_name: s\n" + extra)
        self.assertEqual(self._sev(self._vec(cfg(
            "    batch:\n      max_bytes: 5000000\n")), "V065"),
            ["medium"])
        self.assertEqual(self._sev(self._vec(cfg(
            "    batch:\n      max_events: 50000\n")), "V065"),
            ["medium"])
        self.assertEqual(self._sev(self._vec(cfg(
            "    batch:\n      max_bytes: 1048576\n"
            "      max_events: 10000\n")), "V065"), [])
        self.assertEqual(self._sev(self._vec(cfg("")), "V065"), [])

    def test_f110_splunk_event_key(self):
        base = ("[SERVICE]\n    Flush 1\n"
                "[INPUT]\n    Name tail\n"
                "    Path /var/log/app.log\n"
                "    DB /tmp/tail.db\n"
                "    storage.type filesystem\n"
                "[OUTPUT]\n    Name splunk\n    Match *\n"
                "    Host example.com\n    Splunk_Token x\n"
                "    Retry_Limit 5\n")
        self.assertEqual(self._sev(self._fb(
            base + "    Event_Key $log\n"), "F110"), ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    Event_Key $log\n"
            "    Event_Field level info\n"), "F110"), ["info"])
        self.assertEqual(self._sev(self._fb(base), "F110"), [])

    def test_f111_counter(self):
        cfg = ("[SERVICE]\n    Flush 1\n"
               "[INPUT]\n    Name dummy\n"
               "    Dummy {\"log\":\"x\"}\n    Tag app\n"
               "[OUTPUT]\n    Name counter\n    Match *\n")
        findings = self._fb(cfg)
        self.assertEqual(self._sev(findings, "F111"), ["info"])
        # retry rules are noise for a counting-only output
        self.assertEqual(self._sev(findings, "F001"), [])

    def test_f112_format_template(self):
        base = ("[SERVICE]\n    Flush 1\n"
                "[INPUT]\n    Name tail\n"
                "    Path /var/log/app.log\n"
                "    DB /tmp/tail.db\n"
                "    storage.type filesystem\n"
                "[OUTPUT]\n    Name file\n    Match *\n"
                "    Path /tmp/out\n    Retry_Limit 5\n")
        self.assertEqual(self._sev(self._fb(
            base + "    Format template\n"
            "    Template {level} {log}\n"), "F112"), ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    Format json\n"), "F112"), [])

    def test_f113_kinesis_keys(self):
        base = ("[SERVICE]\n    Flush 1\n"
                "[INPUT]\n    Name tail\n"
                "    Path /var/log/app.log\n"
                "    DB /tmp/tail.db\n"
                "    storage.type filesystem\n"
                "[OUTPUT]\n    Name kinesis_streams\n"
                "    Match *\n    region us-east-1\n"
                "    stream s\n    Retry_Limit 5\n")
        self.assertEqual(self._sev(self._fb(
            base + "    log_key log\n"), "F113"), ["low"])
        self.assertEqual(self._sev(self._fb(base), "F113"), [])

    def test_known_rules_cover_new_rules_v060(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V060", "V061", "V062", "V063", "V064",
                     "V065", "F110", "F111", "F112", "F113"):
            self.assertIn(rule, KNOWN_RULES)


class Session0130RulesTest(unittest.TestCase):
    """V066-V068 / F114-F117 + F044 gcs / F047 opensearch /
    V018 fallback_index / routes-metrics duplicate fix,
    measured 2026-12-25 on Vector 0.64.0 / Fluent Bit 5.2.2."""

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _fb(self, body):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(body)

    def _vec(self, body):
        from logpipe_audit.audit import audit_vector
        return audit_vector(body)

    def test_v066_route_false_branch(self):
        cfg = ("sources:\n  in:\n    type: stdin\n"
               "transforms:\n  r:\n    type: route\n"
               "    inputs: [in]\n    route:\n"
               "      errors: 'false'\n"
               "      warn:\n        type: vrl\n"
               "        source: 'false'\n"
               "sinks:\n  o:\n    type: console\n"
               "    inputs: [r.errors]\n    encoding:\n"
               "      codec: json\n  o2:\n    type: console\n"
               "    inputs: [r._unmatched]\n    encoding:\n"
               "      codec: json\n")
        self.assertEqual(self._sev(self._vec(cfg), "V066"),
                         ["medium", "medium"])
        ok = cfg.replace("'false'", "'.level == \"error\"'")
        self.assertEqual(self._sev(self._vec(ok), "V066"), [])

    def test_v066_exclusive_route_and_no_g002(self):
        cfg = ("sources:\n  in:\n    type: stdin\n"
               "transforms:\n  r:\n    type: exclusive_route\n"
               "    inputs: [in]\n    routes:\n"
               "      - name: errors\n"
               "        condition: 'false'\n"
               "      - name: rest\n"
               "        condition: 'true'\n"
               "sinks:\n  o:\n    type: console\n"
               "    inputs: [r.errors]\n    encoding:\n"
               "      codec: json\n  o2:\n    type: console\n"
               "    inputs: [r.rest]\n    encoding:\n"
               "      codec: json\n")
        findings = self._vec(cfg)
        self.assertEqual(self._sev(findings, "V066"), ["medium"])
        # repeated list-item keys are not duplicate definitions
        self.assertEqual(self._sev(findings, "G002"), [])
        ok = cfg.replace("condition: 'false'",
                         "condition: '.level == \"error\"'")
        findings = self._vec(ok)
        self.assertEqual(self._sev(findings, "V066"), [])
        self.assertEqual(self._sev(findings, "G002"), [])

    def test_metrics_list_no_g002(self):
        cfg = ("sources:\n  in:\n    type: stdin\n"
               "transforms:\n  t:\n    type: log_to_metric\n"
               "    inputs: [in]\n    metrics:\n"
               "      - type: counter\n        field: count\n"
               "        name: a\n"
               "      - type: counter\n        field: count\n"
               "        name: b\n"
               "sinks:\n  o:\n    type: console\n"
               "    inputs: [t]\n    encoding:\n"
               "      codec: json\n")
        self.assertEqual(self._sev(self._vec(cfg), "G002"), [])

    def test_v067_remap_wipe(self):
        def cfg(src):
            return ("sources:\n  in:\n    type: stdin\n"
                    "transforms:\n  t:\n    type: remap\n"
                    "    inputs: [in]\n    source: '" + src + "'\n"
                    "sinks:\n  o:\n    type: console\n"
                    "    inputs: [t]\n    encoding:\n"
                    "      codec: json\n")
        self.assertEqual(self._sev(self._vec(cfg("del(.)")),
                                   "V067"), ["high"])
        self.assertEqual(self._sev(self._vec(cfg(". = {}")),
                                   "V067"), ["high"])
        self.assertEqual(self._sev(
            self._vec(cfg("del(.message)")), "V067"), [])
        # wipe then rebuild is a deliberate replace
        cfg2 = ("sources:\n  in:\n    type: stdin\n"
                "transforms:\n  t:\n    type: remap\n"
                "    inputs: [in]\n    source: |\n"
                "      del(.)\n      .message = \"x\"\n"
                "sinks:\n  o:\n    type: console\n"
                "    inputs: [t]\n    encoding:\n"
                "      codec: json\n")
        self.assertEqual(self._sev(self._vec(cfg2), "V067"), [])

    def test_v068_azure_blob(self):
        def cfg(extra):
            return ("sources:\n  in:\n    type: stdin\n"
                    "sinks:\n  o:\n    type: azure_blob\n"
                    "    inputs: [in]\n"
                    "    container_name: c\n" + extra)
        self.assertEqual(self._sev(self._vec(cfg(
            "    blob_append_uuid: false\n"
            "    blob_time_format: '%F'\n")), "V068"), ["high"])
        self.assertEqual(self._sev(self._vec(cfg("")), "V068"),
                         [])
        self.assertEqual(self._sev(self._vec(cfg(
            "    blob_type: append\n"
            "    blob_time_format: '%F'\n")), "V068"),
            ["medium"])
        self.assertEqual(self._sev(self._vec(cfg(
            "    blob_type: append\n")), "V068"), [])

    def test_v018_fallback_index_suppresses(self):
        base = ("sources:\n  in:\n    type: stdin\n"
                "sinks:\n  o:\n    type: elasticsearch\n"
                "    inputs: [in]\n"
                "    endpoints: [\"http://127.0.0.1:9200\"]\n"
                "    bulk:\n"
                "      index: \"logs-{{ tenant }}\"\n")
        self.assertNotEqual(self._sev(self._vec(base), "V018"),
                            [])
        self.assertEqual(self._sev(self._vec(
            base + "      fallback_index: logs-fallback\n"),
            "V018"), [])

    def test_f114_loki_tenant(self):
        base = ("[SERVICE]\n    Flush 1\n"
                "[INPUT]\n    Name dummy\n    Tag app\n"
                "[OUTPUT]\n    Name loki\n    Match *\n"
                "    Host example.com\n    Retry_Limit 5\n")
        self.assertEqual(self._sev(self._fb(
            base + "    Tenant_Id_Key tenant\n"), "F114"),
            ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    Tenant_Id_Key tenant\n"
            "    Tenant_Id_Key_Error_Handling partial_error\n"),
            "F114"), [])
        self.assertEqual(self._sev(self._fb(base), "F114"), [])

    def test_f115_tail_exclude_superset(self):
        def cfg(exclude):
            return ("[SERVICE]\n    Flush 1\n"
                    "[INPUT]\n    Name tail\n"
                    "    Path /var/log/containers/*.log\n"
                    + exclude
                    + "    DB /tmp/tail.db\n"
                    "    storage.type filesystem\n"
                    "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual(self._sev(self._fb(cfg(
            "    Exclude_Path /var/log/containers/*\n")),
            "F115"), ["high"])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Exclude_Path /var/log/containers/fluent-bit*\n")),
            "F115"), [])
        self.assertEqual(self._sev(self._fb(cfg("")), "F115"),
                         [])

    def test_f116_syslog_udp_buffer(self):
        def cfg(extra):
            return ("[SERVICE]\n    Flush 1\n"
                    "[INPUT]\n    Name syslog\n"
                    "    Mode udp\n" + extra
                    + "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual(self._sev(self._fb(
            cfg("    Buffer_Max_Size 1M\n")), "F116"), ["low"])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Buffer_Max_Size 1M\n"
            "    Buffer_Chunk_Size 1M\n")), "F116"), [])
        self.assertEqual(self._sev(self._fb(cfg("")), "F116"),
                         [])

    def test_f117_http_body_key(self):
        base = ("[SERVICE]\n    Flush 1\n"
                "[INPUT]\n    Name dummy\n    Tag app\n"
                "[OUTPUT]\n    Name http\n    Match *\n"
                "    Host example.com\n    Retry_Limit 5\n")
        self.assertEqual(self._sev(self._fb(
            base + "    Body_Key $log\n"
            "    Headers_Key $hdrs\n"), "F117"), ["low"])
        self.assertEqual(self._sev(self._fb(base), "F117"), [])

    def test_f044_gcs_and_f047_opensearch(self):
        gcs = ("[SERVICE]\n    Flush 1\n"
               "[INPUT]\n    Name dummy\n    Tag app\n"
               "[OUTPUT]\n    Name gcs\n    Match *\n"
               "    Bucket b\n"
               "    Gcs_Key_Format /$TAG/%Y/%m/%d/logs.gz\n"
               "    Static_File_Path On\n    Retry_Limit 5\n")
        self.assertEqual(self._sev(self._fb(gcs), "F044"),
                         ["high"])
        os_cfg = ("[SERVICE]\n    Flush 1\n"
                  "[INPUT]\n    Name dummy\n    Tag app\n"
                  "[OUTPUT]\n    Name opensearch\n    Match *\n"
                  "    Host example.com\n    Index logs\n"
                  "    Drop_Unrecoverable_Records On\n"
                  "    Retry_Limit 5\n")
        self.assertEqual(self._sev(self._fb(os_cfg), "F047"),
                         ["medium"])

    def test_known_rules_cover_new_rules_v066(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V066", "V067", "V068", "F114", "F115",
                     "F116", "F117"):
            self.assertIn(rule, KNOWN_RULES)


class Session0230RulesTest(unittest.TestCase):
    """V069-V072 / F118-F123, measured 2026-12-25 on
    Vector 0.64.0 / Fluent Bit 5.2.2."""

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _fb(self, body):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(body)

    def _vec(self, body):
        from logpipe_audit.audit import audit_vector
        return audit_vector(body)

    def test_v069_file_exclude_superset(self):
        def cfg(exclude):
            return ("sources:\n  in:\n    type: file\n"
                    "    include: ['/var/log/app/*.log']\n"
                    + exclude
                    + "sinks:\n  o:\n    type: console\n"
                    "    inputs: [in]\n    encoding:\n"
                    "      codec: json\n")
        self.assertEqual(self._sev(self._vec(cfg(
            "    exclude: ['/var/log/app/*']\n")), "V069"),
            ["high"])
        self.assertEqual(self._sev(self._vec(cfg(
            "    exclude: ['/var/log/app/*.log']\n")), "V069"),
            ["high"])
        self.assertEqual(self._sev(self._vec(cfg(
            "    exclude: ['/var/log/app/vector*']\n")),
            "V069"), [])
        self.assertEqual(self._sev(self._vec(cfg("")), "V069"),
                         [])

    def test_v070_journald_unit_overlap(self):
        def cfg(inc, exc):
            return ("sources:\n  in:\n    type: journald\n"
                    f"    include_units: [{inc}]\n"
                    f"    exclude_units: [{exc}]\n"
                    "sinks:\n  o:\n    type: console\n"
                    "    inputs: [in]\n    encoding:\n"
                    "      codec: json\n")
        self.assertEqual(self._sev(self._vec(cfg(
            "'api', 'worker.service'", "'api.service'")),
            "V070"), ["medium"])
        self.assertEqual(self._sev(self._vec(cfg(
            "'api'", "'worker'")), "V070"), [])

    def test_v071_clickhouse_skip_unknown(self):
        def cfg(extra):
            return ("sources:\n  in:\n    type: stdin\n"
                    "sinks:\n  o:\n    type: clickhouse\n"
                    "    inputs: [in]\n"
                    "    endpoint: 'http://127.0.0.1:8123'\n"
                    "    database: db\n    table: tbl\n"
                    + extra)
        self.assertEqual(self._sev(self._vec(cfg(
            "    skip_unknown_fields: true\n")), "V071"),
            ["low"])
        self.assertEqual(self._sev(self._vec(cfg(
            "    skip_unknown_fields: false\n")), "V071"), [])
        self.assertEqual(self._sev(self._vec(cfg("")), "V071"),
                         [])

    def test_v072_loki_remove_label_fields(self):
        def cfg(extra):
            return ("sources:\n  in:\n    type: stdin\n"
                    "sinks:\n  o:\n    type: loki\n"
                    "    inputs: [in]\n"
                    "    endpoint: 'http://127.0.0.1:3100'\n"
                    "    labels:\n      level: '{{ level }}'\n"
                    "    encoding:\n      codec: json\n"
                    + extra)
        self.assertEqual(self._sev(self._vec(cfg(
            "    remove_label_fields: true\n")), "V072"),
            ["low"])
        self.assertEqual(self._sev(self._vec(cfg("")), "V072"),
                         [])

    def test_f118_grep_and_exclusive(self):
        def cfg(op, conds):
            return ("[SERVICE]\n    Flush 1\n"
                    "[INPUT]\n    Name dummy\n    Tag app\n"
                    "[FILTER]\n    Name grep\n    Match *\n"
                    f"    Logical_Op {op}\n" + conds
                    + "[OUTPUT]\n    Name stdout\n"
                    "    Match *\n")
        both = ("    Regex level error\n"
                "    Regex level warn\n")
        self.assertEqual(self._sev(self._fb(
            cfg("and", both)), "F118"), ["medium"])
        self.assertEqual(self._sev(self._fb(cfg(
            "and", "    Regex level ^error$\n"
            "    Regex level ^warn$\n")), "F118"), ["high"])
        self.assertEqual(self._sev(self._fb(
            cfg("or", both)), "F118"), [])
        self.assertEqual(self._sev(self._fb(cfg(
            "and", "    Regex level error\n"
            "    Regex trace_id .+\n")), "F118"), [])
        self.assertEqual(self._sev(self._fb(cfg(
            "and", "    Regex level err\n"
            "    Regex level error\n")), "F118"), [])

    def test_f119_forward_buffer_max_size(self):
        def cfg(extra):
            return ("[SERVICE]\n    Flush 1\n"
                    "[INPUT]\n    Name forward\n"
                    "    Listen 127.0.0.1\n    Port 24224\n"
                    + extra
                    + "[OUTPUT]\n    Name stdout\n"
                    "    Match *\n")
        self.assertEqual(self._sev(self._fb(cfg(
            "    Buffer_Max_Size 100\n")), "F119"),
            ["medium"])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Buffer_Max_Size 10K\n")), "F119"),
            ["medium"])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Buffer_Max_Size 1M\n")), "F119"), [])
        self.assertEqual(self._sev(self._fb(cfg("")), "F119"),
                         [])

    def test_f120_kafka_message_key(self):
        base = ("[SERVICE]\n    Flush 1\n"
                "[INPUT]\n    Name dummy\n    Tag app\n"
                "[OUTPUT]\n    Name kafka\n    Match *\n"
                "    Brokers kafka:9092\n    Topics logs\n"
                "    Retry_Limit 5\n")
        self.assertEqual(self._sev(self._fb(
            base + "    Message_Key_Field log\n"), "F120"),
            ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    Message_Key log\n"), "F120"), ["low"])
        self.assertEqual(self._sev(self._fb(base), "F120"), [])

    def test_f121_bigquery_skip_invalid(self):
        base = ("[SERVICE]\n    Flush 1\n"
                "[INPUT]\n    Name dummy\n    Tag app\n"
                "[OUTPUT]\n    Name bigquery\n    Match *\n"
                "    Google_Service_Credentials /tmp/k.json\n"
                "    Dataset_Id ds\n    Table_Id tbl\n"
                "    Retry_Limit 5\n")
        self.assertEqual(self._sev(self._fb(
            base + "    Skip_Invalid_Rows On\n"), "F121"),
            ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    Ignore_Unknown_Values On\n"),
            "F121"), ["low"])
        self.assertEqual(self._sev(self._fb(base), "F121"), [])

    def test_f122_loki_remove_keys_body(self):
        base = ("[SERVICE]\n    Flush 1\n"
                "[INPUT]\n    Name dummy\n    Tag app\n"
                "[OUTPUT]\n    Name loki\n    Match *\n"
                "    Host example.com\n    Retry_Limit 5\n")
        self.assertEqual(self._sev(self._fb(
            base + "    Remove_Keys $log\n"), "F122"),
            ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    Remove_Keys $level,$host\n"),
            "F122"), [])
        self.assertEqual(self._sev(self._fb(base), "F122"), [])

    def test_f123_exec_buf_size(self):
        def cfg(extra):
            return ("[SERVICE]\n    Flush 1\n"
                    "[INPUT]\n    Name exec\n"
                    "    Command echo hi\n" + extra
                    + "[OUTPUT]\n    Name stdout\n"
                    "    Match *\n")
        self.assertEqual(self._sev(self._fb(cfg(
            "    Buf_Size 10\n")), "F123"), ["low"])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Buf_Size 100000\n")), "F123"), [])
        self.assertEqual(self._sev(self._fb(cfg("")), "F123"),
                         [])

    def test_known_rules_cover_new_rules_v069(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V069", "V070", "V071", "V072", "F118",
                     "F119", "F120", "F121", "F122", "F123"):
            self.assertIn(rule, KNOWN_RULES)


class Session0330RulesTest(unittest.TestCase):
    """V073-V076 / F124-F132, measured 2026-12-25 on
    Vector 0.64.0 / Fluent Bit 5.2.2."""

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _fb(self, body):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(body)

    def _vec(self, body):
        from logpipe_audit.audit import audit_vector
        return audit_vector(body)

    def test_v073_mqtt_max_packet_size(self):
        def cfg(extra):
            return ("sources:\n  in:\n    type: stdin\n"
                    "sinks:\n  o:\n    type: mqtt\n"
                    "    inputs: [in]\n    host: broker\n"
                    "    topic: logs/app\n"
                    "    encoding:\n      codec: json\n"
                    + extra)
        self.assertEqual(self._sev(self._vec(cfg("")),
                                   "V073"), ["low"])
        self.assertEqual(self._sev(self._vec(cfg(
            "    max_packet_size: 100\n")), "V073"),
            ["medium"])
        self.assertEqual(self._sev(self._vec(cfg(
            "    max_packet_size: 1048576\n")), "V073"), [])

    def test_v074_mqtt_retain_static_topic(self):
        def cfg(topic, extra):
            return ("sources:\n  in:\n    type: stdin\n"
                    "sinks:\n  o:\n    type: mqtt\n"
                    "    inputs: [in]\n    host: broker\n"
                    f"    topic: {topic}\n"
                    "    encoding:\n      codec: json\n"
                    "    max_packet_size: 1048576\n" + extra)
        self.assertEqual(self._sev(self._vec(cfg(
            "logs/app", "    retain: true\n")), "V074"),
            ["low"])
        self.assertEqual(self._sev(self._vec(cfg(
            "'logs/{{ host }}'", "    retain: true\n")),
            "V074"), [])
        self.assertEqual(self._sev(self._vec(cfg(
            "logs/app", "")), "V074"), [])

    def test_v075_websocket_server_buffering(self):
        def cfg(extra):
            return ("sources:\n  in:\n    type: stdin\n"
                    "sinks:\n  o:\n"
                    "    type: websocket_server\n"
                    "    inputs: [in]\n"
                    "    address: 127.0.0.1:8080\n"
                    "    encoding:\n      codec: json\n"
                    + extra)
        self.assertEqual(self._sev(self._vec(cfg("")),
                                   "V075"), ["low"])
        self.assertEqual(self._sev(self._vec(cfg(
            "    message_buffering:\n"
            "      max_events: 100\n")), "V075"), [])

    def test_v076_azure_logs_batch(self):
        def cfg(extra):
            return ("sources:\n  in:\n    type: stdin\n"
                    "sinks:\n  o:\n"
                    "    type: azure_logs_ingestion\n"
                    "    inputs: [in]\n"
                    "    endpoint: https://example.ingest."
                    "monitor.azure.com\n"
                    "    dcr_immutable_id: dcr-x\n"
                    "    stream_name: Custom-App_CL\n"
                    "    auth:\n"
                    "      azure_credential_kind: azure_cli\n"
                    + extra)
        self.assertEqual(self._sev(self._vec(cfg("")),
                                   "V076"), ["medium"])
        self.assertEqual(self._sev(self._vec(cfg(
            "    batch:\n      max_bytes: 10485760\n")),
            "V076"), ["medium"])
        self.assertEqual(self._sev(self._vec(cfg(
            "    batch:\n      max_bytes: 900000\n")),
            "V076"), [])

    def test_f124_gelf_short_message_key(self):
        def cfg(extra):
            return ("[SERVICE]\n    Flush 1\n"
                    "[INPUT]\n    Name dummy\n    Tag app\n"
                    "[OUTPUT]\n    Name gelf\n    Match *\n"
                    "    Host graylog\n    Port 12201\n"
                    + extra)
        self.assertEqual(self._sev(self._fb(cfg("")),
                                   "F124"), ["high"])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Gelf_Host_Key hostname\n")), "F124"),
            ["high"])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Gelf_Short_Message_Key log\n")), "F124"),
            [])

    def test_f125_gelf_packet_size(self):
        def cfg(extra):
            return ("[SERVICE]\n    Flush 1\n"
                    "[INPUT]\n    Name dummy\n    Tag app\n"
                    "[OUTPUT]\n    Name gelf\n    Match *\n"
                    "    Host graylog\n    Port 12201\n"
                    "    Gelf_Short_Message_Key log\n"
                    + extra)
        self.assertEqual(self._sev(self._fb(cfg(
            "    Packet_Size 100\n")), "F125"), ["medium"])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Packet_Size 1000\n")), "F125"), ["low"])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Mode tcp\n    Packet_Size 100\n")),
            "F125"), [])
        self.assertEqual(self._sev(self._fb(cfg("")),
                                   "F125"), [])

    def test_f126_udp_input_cap(self):
        def cfg(extra):
            return ("[SERVICE]\n    Flush 1\n"
                    "[INPUT]\n    Name udp\n"
                    "    Listen 127.0.0.1\n    Port 5170\n"
                    + extra
                    + "[OUTPUT]\n    Name stdout\n"
                    "    Match *\n")
        self.assertEqual(self._sev(self._fb(cfg("")),
                                   "F126"), ["low"])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Buffer_Size 8\n")), "F126"), ["medium"])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Buffer_Size 64\n    Chunk_Size 64\n")),
            "F126"), [])

    def test_f127_http_tag_key(self):
        def cfg(match):
            return ("[SERVICE]\n    Flush 1\n"
                    "[INPUT]\n    Name http\n"
                    "    Listen 127.0.0.1\n    Port 9880\n"
                    "    Tag_Key tag\n"
                    "[OUTPUT]\n    Name stdout\n"
                    f"    Match {match}\n")
        self.assertEqual(self._sev(self._fb(cfg("app.*")),
                                   "F127"), ["medium"])
        self.assertEqual(self._sev(self._fb(cfg("*")),
                                   "F127"), [])

    def test_f128_azure_buffer_key_collision(self):
        def out(container, extra):
            return ("[OUTPUT]\n    Name azure_blob\n"
                    "    Match *\n"
                    "    Account_Name acct\n"
                    f"    Container_Name {container}\n"
                    "    Buffering_Enabled true\n" + extra)
        base = ("[SERVICE]\n    Flush 1\n"
                "[INPUT]\n    Name dummy\n    Tag app\n")
        self.assertEqual(self._sev(self._fb(
            base + out("c1", "") + out("c2", "")), "F128"),
            ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + out("c1", "    Azure_Blob_Buffer_Key a\n")
            + out("c2", "    Azure_Blob_Buffer_Key b\n")),
            "F128"), [])
        self.assertEqual(self._sev(self._fb(
            base + out("c1", "")), "F128"), [])

    def test_f129_delete_on_max_upload_error(self):
        def cfg(extra):
            return ("[SERVICE]\n    Flush 1\n"
                    "[INPUT]\n    Name dummy\n    Tag app\n"
                    "[OUTPUT]\n    Name azure_blob\n"
                    "    Match *\n    Account_Name acct\n"
                    "    Container_Name c1\n" + extra)
        self.assertEqual(self._sev(self._fb(cfg(
            "    Delete_On_Max_Upload_Error true\n")),
            "F129"), ["medium"])
        self.assertEqual(self._sev(self._fb(cfg("")),
                                   "F129"), [])

    def test_f130_chronicle_legacy_api(self):
        def cfg(extra):
            return ("[SERVICE]\n    Flush 1\n"
                    "[INPUT]\n    Name dummy\n    Tag app\n"
                    "[OUTPUT]\n    Name chronicle\n"
                    "    Match *\n    Project_Id p\n"
                    "    Customer_Id c\n    Log_Type t\n"
                    + extra)
        self.assertEqual(self._sev(self._fb(cfg("")),
                                   "F130"), ["info"])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Api legacy\n")), "F130"), ["info"])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Api chronicle\n")), "F130"), [])

    def test_f131_kusto_chronicle_log_key(self):
        kusto = ("[SERVICE]\n    Flush 1\n"
                 "[INPUT]\n    Name dummy\n    Tag app\n"
                 "[OUTPUT]\n    Name azure_kusto\n"
                 "    Match *\n    Database_Name db\n"
                 "    Table_Name tbl\n")
        self.assertEqual(self._sev(self._fb(kusto), "F131"),
                         ["low"])
        chronicle = ("[SERVICE]\n    Flush 1\n"
                     "[INPUT]\n    Name dummy\n    Tag app\n"
                     "[OUTPUT]\n    Name chronicle\n"
                     "    Match *\n    Api chronicle\n")
        self.assertEqual(self._sev(self._fb(chronicle),
                                   "F131"), [])
        self.assertEqual(self._sev(self._fb(
            chronicle + "    Log_Key log\n"), "F131"),
            ["low"])

    def test_f132_http_buffer_max_size(self):
        def cfg(extra):
            return ("[SERVICE]\n    Flush 1\n"
                    "[INPUT]\n    Name http\n"
                    "    Listen 127.0.0.1\n    Port 9880\n"
                    + extra
                    + "[OUTPUT]\n    Name stdout\n"
                    "    Match *\n")
        self.assertEqual(self._sev(self._fb(cfg(
            "    Buffer_Max_Size 100\n")), "F132"),
            ["medium"])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Buffer_Max_Size 4M\n")), "F132"), [])
        self.assertEqual(self._sev(self._fb(cfg("")),
                                   "F132"), [])

    def test_known_rules_cover_new_rules_v073(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V073", "V074", "V075", "V076", "F124",
                     "F125", "F126", "F127", "F128", "F129",
                     "F130", "F131", "F132"):
            self.assertIn(rule, KNOWN_RULES)


class Session0430RulesTest(unittest.TestCase):
    """V077-V082 / F133-F140, measured 2026-12-25 on
    Vector 0.64.0 / Fluent Bit 5.2.2."""

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _fb(self, body):
        from logpipe_audit.audit import audit_fluent_bit
        return audit_fluent_bit(body)

    def _vec(self, body):
        from logpipe_audit.audit import audit_vector
        return audit_vector(body)

    def _sink(self, extra):
        return ("sources:\n  in:\n    type: stdin\n"
                "sinks:\n  o:\n    inputs: [in]\n" + extra)

    def test_v077_pulsar_non_persistent(self):
        def cfg(topic):
            return self._sink(
                "    type: pulsar\n"
                "    endpoint: pulsar://127.0.0.1:6650\n"
                f"    topic: {topic}\n"
                "    encoding:\n      codec: json\n")
        self.assertEqual(self._sev(self._vec(cfg(
            "non-persistent://public/default/logs")), "V077"),
            ["medium"])
        self.assertEqual(self._sev(self._vec(cfg(
            "persistent://public/default/logs")), "V077"), [])

    def test_v078_nats_fixed_message_id(self):
        def cfg(mid):
            return self._sink(
                "    type: nats\n"
                "    url: nats://127.0.0.1:4222\n"
                "    subject: logs\n"
                "    encoding:\n      codec: json\n"
                "    jetstream:\n      enabled: true\n"
                "      headers:\n"
                f"        message_id: {mid}\n")
        self.assertEqual(self._sev(self._vec(cfg("fixed-id")),
                                   "V078"), ["high"])
        self.assertEqual(self._sev(self._vec(cfg(
            "'{{ event_id }}'")), "V078"), [])

    def test_v079_postgres_on_conflict(self):
        def cfg(extra):
            return self._sink(
                "    type: postgres\n"
                "    endpoint: postgres://u:p@127.0.0.1/db\n"
                "    table: logs\n" + extra)
        self.assertEqual(self._sev(self._vec(cfg(
            "    on_conflict: do_nothing\n")), "V079"),
            ["low"])
        self.assertEqual(self._sev(self._vec(cfg("")), "V079"),
                         ["low"])
        self.assertEqual(self._sev(self._vec(cfg(
            "    batch:\n      max_events: 5000\n")), "V079"),
            ["medium"])

    def test_v080_delay_drop_newest(self):
        def cfg(extra):
            return ("sources:\n  in:\n    type: stdin\n"
                    "transforms:\n  d:\n    type: delay\n"
                    "    inputs: [in]\n    delay_ms: 1000\n"
                    + extra
                    + "sinks:\n  o:\n    type: console\n"
                    "    inputs: [d]\n"
                    "    encoding:\n      codec: json\n")
        self.assertEqual(self._sev(self._vec(cfg(
            "    overflow_strategy: drop_newest\n"
            "    queue_capacity: 2\n")), "V080"), ["high"])
        self.assertEqual(self._sev(self._vec(cfg(
            "    overflow_strategy: drop_newest\n")), "V080"),
            ["medium"])
        self.assertEqual(self._sev(self._vec(cfg("")), "V080"),
                         [])

    def test_v081_v082_amqp(self):
        def cfg(extra):
            return self._sink(
                "    type: amqp\n"
                "    connection_string: "
                "amqp://guest:guest@127.0.0.1:5672/%2f\n"
                "    exchange: logs\n"
                "    encoding:\n      codec: json\n" + extra)
        self.assertEqual(self._sev(self._vec(cfg(
            "    routing_key: app\n"
            "    properties:\n"
            "      expiration_ms: 1000\n")), "V081"),
            ["medium"])
        self.assertEqual(self._sev(self._vec(cfg(
            "    routing_key: app\n")), "V081"), [])
        self.assertEqual(self._sev(self._vec(cfg("")), "V082"),
                         ["low"])
        self.assertEqual(self._sev(self._vec(cfg(
            "    routing_key: app\n")), "V082"), [])
        self.assertEqual(self._sev(self._vec(cfg(
            "    routing_key: '{{ host }}'\n")), "V082"),
            ["medium"])

    def _fb_out(self, name, extra):
        return ("[SERVICE]\n    Flush 1\n"
                "[INPUT]\n    Name dummy\n    Tag app\n"
                f"[OUTPUT]\n    Name {name}\n"
                "    Match *\n" + extra)

    def test_f133_file_template(self):
        self.assertEqual(self._sev(self._fb(self._fb_out(
            "file", "    Path /tmp/x\n"
            "    Format template\n")), "F133"), ["medium"])
        self.assertEqual(self._sev(self._fb(self._fb_out(
            "file", "    Path /tmp/x\n"
            "    Format template\n"
            "    Template {time} {log}\n")), "F133"),
            ["low"])
        self.assertEqual(self._sev(self._fb(self._fb_out(
            "file", "    Path /tmp/x\n")), "F133"), [])

    def test_f134_file_drop_actions(self):
        self.assertEqual(self._sev(self._fb(self._fb_out(
            "file", "    Path /tmp/x\n"
            "    On_Missing_Field drop\n")), "F134"),
            ["medium"])
        self.assertEqual(self._sev(self._fb(self._fb_out(
            "file", "    Path /tmp/x\n"
            "    On_Limit_Reached fallback\n")), "F134"), [])

    def test_f135_file_rotate_small(self):
        self.assertEqual(self._sev(self._fb(self._fb_out(
            "file", "    Path /tmp/x\n    Rotate true\n"
            "    Rotate_Max_Files 1\n"
            "    Rotate_Max_Size 1M\n")), "F135"),
            ["medium"])
        self.assertEqual(self._sev(self._fb(self._fb_out(
            "file", "    Path /tmp/x\n    Rotate true\n")),
            "F135"), [])
        self.assertEqual(self._sev(self._fb(self._fb_out(
            "file", "    Path /tmp/x\n"
            "    Rotate_Max_Files 1\n")), "F135"), [])

    def test_f136_raw_message_key(self):
        self.assertEqual(self._sev(self._fb(self._fb_out(
            "tcp", "    Host 127.0.0.1\n    Port 5170\n"
            "    Raw_Message_Key log\n")), "F136"),
            ["high"])
        self.assertEqual(self._sev(self._fb(self._fb_out(
            "udp", "    Host 127.0.0.1\n    Port 5170\n"
            "    Raw_Message_Key log\n")), "F136"),
            ["high"])
        self.assertEqual(self._sev(self._fb(self._fb_out(
            "tcp", "    Host 127.0.0.1\n    Port 5170\n")),
            "F136"), [])

    def test_f137_stackdriver_text_payload_key(self):
        self.assertEqual(self._sev(self._fb(self._fb_out(
            "stackdriver", "    Text_Payload_Key log\n")),
            "F137"), ["low"])
        self.assertEqual(self._sev(self._fb(self._fb_out(
            "stackdriver", "")), "F137"), [])

    def test_f138_http_parser_limits(self):
        def cfg(extra):
            return ("[SERVICE]\n    Flush 1\n"
                    "[INPUT]\n    Name http\n"
                    "    Listen 127.0.0.1\n    Port 9880\n"
                    + extra
                    + "[OUTPUT]\n    Name stdout\n"
                    "    Match *\n")
        self.assertEqual(self._sev(self._fb(cfg(
            "    Parser.Max_Records 2\n")), "F138"),
            ["medium"])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Parser.Max_Records 5000\n")), "F138"),
            ["low"])
        self.assertEqual(self._sev(self._fb(cfg("")), "F138"),
                         [])

    def test_f139_multiline_partial_pending(self):
        def cfg(extra):
            return ("[SERVICE]\n    Flush 1\n"
                    "[INPUT]\n    Name dummy\n    Tag app\n"
                    "[FILTER]\n    Name multiline\n"
                    "    Match *\n    Mode partial_message\n"
                    + extra
                    + "[OUTPUT]\n    Name stdout\n"
                    "    Match *\n")
        self.assertEqual(self._sev(self._fb(cfg("")), "F139"),
                         ["low"])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Partial_Message.Max_Pending 10\n")),
            "F139"), ["medium"])
        self.assertEqual(self._sev(self._fb(cfg(
            "    Partial_Message.Max_Pending 0\n")),
            "F139"), [])

    def test_f140_upload_timeout(self):
        self.assertEqual(self._sev(self._fb(self._fb_out(
            "s3", "    Bucket b\n    Region us-east-1\n")),
            "F140"), ["low"])
        self.assertEqual(self._sev(self._fb(self._fb_out(
            "s3", "    Bucket b\n    Region us-east-1\n"
            "    Upload_Timeout 1m\n")), "F140"), [])
        self.assertEqual(self._sev(self._fb(self._fb_out(
            "azure_blob", "    Account_Name a\n"
            "    Container_Name c\n"
            "    Buffering_Enabled true\n")), "F140"),
            ["medium"])
        self.assertEqual(self._sev(self._fb(self._fb_out(
            "azure_blob", "    Account_Name a\n"
            "    Container_Name c\n")), "F140"), [])

    def test_known_rules_cover_new_rules_v077(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V077", "V078", "V079", "V080", "V081",
                     "V082", "F133", "F134", "F135", "F136",
                     "F137", "F138", "F139", "F140"):
            self.assertIn(rule, KNOWN_RULES)


class Session0530RulesTest(unittest.TestCase):
    """V083-V088/F141-F142 measured 2026-12-25 05:30."""

    def _vec(self, text):
        from logpipe_audit.audit import audit_vector
        return audit_vector(text)

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _sink(self, body):
        return self._vec(
            "sources:\n  app: {type: stdin}\n"
            "sinks:\n  out:\n    inputs: [app]\n" + body)

    def test_v083_doris_filter_ratio(self):
        base = ("    type: doris\n"
                "    endpoints: ['http://127.0.0.1:8030']\n"
                "    database: db\n    table: t\n"
                "    encoding: {codec: json}\n")
        self.assertEqual(self._sev(self._sink(
            base + "    headers: {max_filter_ratio: '1',"
            " strict_mode: 'true'}\n"), "V083"), ["high"])
        self.assertEqual(self._sev(self._sink(
            base + "    headers: {max_filter_ratio: '0.05'}\n"),
            "V083"), ["low"])
        self.assertEqual(self._sev(self._sink(base), "V083"), [])

    def test_v084_doris_where(self):
        base = ("    type: doris\n"
                "    endpoints: ['http://127.0.0.1:8030']\n"
                "    database: db\n    table: t\n"
                "    encoding: {codec: json}\n")
        self.assertEqual(self._sev(self._sink(
            base + "    headers: {where: \"status >= 500\"}\n"),
            "V084"), ["medium"])
        self.assertEqual(self._sev(self._sink(base), "V084"), [])

    def test_v085_greptimedb_skip_error(self):
        base = ("    type: greptimedb_logs\n"
                "    endpoint: http://127.0.0.1:4000\n"
                "    table: logs\n")
        self.assertEqual(self._sev(self._sink(
            base + "    extra_params: {skip_error: 'true'}\n"),
            "V085"), ["medium"])
        self.assertEqual(self._sev(self._sink(
            base + "    extra_params: {ignore_errors: 'true'}\n"),
            "V085"), ["medium"])
        self.assertEqual(self._sev(self._sink(base), "V085"), [])

    def test_v086_sns_fixed_dedup_id(self):
        base = ("    type: aws_sns\n"
                "    topic_arn: arn:aws:sns:us-east-1:1:t.fifo\n"
                "    encoding: {codec: json}\n")
        self.assertEqual(self._sev(self._sink(
            base + "    message_deduplication_id: fixed-id\n"),
            "V086"), ["high"])
        self.assertEqual(self._sev(self._sink(
            base + "    message_deduplication_id:"
            " '{{ event_id }}'\n"), "V086"), [])
        self.assertEqual(self._sev(self._sink(base), "V086"), [])

    def test_v087_nats_subscriber_capacity(self):
        def cfg(cap):
            return self._vec(
                "sources:\n  n:\n    type: nats\n"
                "    url: nats://127.0.0.1:4222\n"
                "    subject: logs\n    connection_name: v\n"
                f"    subscriber_capacity: {cap}\n"
                "sinks:\n  out:\n    type: console\n"
                "    inputs: [n]\n    encoding: {codec: json}\n")
        self.assertEqual(self._sev(cfg(10), "V087"), ["high"])
        self.assertEqual(self._sev(cfg(500), "V087"), ["medium"])
        self.assertEqual(self._sev(cfg(65536), "V087"), [])

    def test_v088_dnstap_max_frame_length(self):
        def cfg(limit):
            return self._vec(
                "sources:\n  dns:\n    type: dnstap\n"
                "    mode: tcp\n    address: 127.0.0.1:6000\n"
                f"    max_frame_length: {limit}\n"
                "sinks:\n  out:\n    type: console\n"
                "    inputs: [dns]\n    encoding: {codec: json}\n")
        self.assertEqual(self._sev(cfg(1024), "V088"), ["high"])
        self.assertEqual(self._sev(cfg(8192), "V088"), ["medium"])
        self.assertEqual(self._sev(cfg(102400), "V088"), [])

    def _fb(self, body):
        _, findings = audit(
            "[INPUT]\n    Name dummy\n    Tag app\n"
            "    Dummy {\"log\":\"x\"}\n" + body)
        return findings

    def test_f141_kubernetes_exclude(self):
        self.assertEqual(self._sev(self._fb(
            "[FILTER]\n    Name kubernetes\n    Match *\n"
            "    Namespace_Exclude On\n"
            "[OUTPUT]\n    Name stdout\n    Match *\n"),
            "F141"), ["medium"])
        # Pod-level exclude is F230 only (no F141 duplicate;
        # corpus check 2026-12-28).
        pod = self._fb(
            "[FILTER]\n    Name kubernetes\n    Match *\n"
            "    K8S-Logging.Exclude On\n"
            "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual(self._sev(pod, "F141"), [])
        self.assertEqual(self._sev(pod, "F230"), ["low"])
        self.assertEqual(self._sev(self._fb(
            "[FILTER]\n    Name kubernetes\n    Match *\n"
            "[OUTPUT]\n    Name stdout\n    Match *\n"),
            "F141"), [])

    def test_f142_pgsql_legacy_and_missing(self):
        self.assertEqual(self._sev(self._fb(
            "[OUTPUT]\n    Name pgsql\n    Match *\n"
            "    dbname mydb\n    username u\n"),
            "F142"), ["high"])
        self.assertEqual(self._sev(self._fb(
            "[OUTPUT]\n    Name pgsql\n    Match *\n"),
            "F142"), ["medium"])
        self.assertEqual(self._sev(self._fb(
            "[OUTPUT]\n    Name pgsql\n    Match *\n"
            "    Host 127.0.0.1\n    Database db\n"
            "    Table logs\n    User u\n"),
            "F142"), [])

    def test_known_rules_cover_new_rules_v083(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V083", "V084", "V085", "V086", "V087",
                     "V088", "F141", "F142"):
            self.assertIn(rule, KNOWN_RULES)


class Session0630RulesTest(unittest.TestCase):
    """V089-V094/F143-F146 measured 2026-12-25 06:30."""

    def _vec(self, text):
        from logpipe_audit.audit import audit_vector
        return audit_vector(text)

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _src(self, body, sink_inputs="s"):
        return self._vec(
            "sources:\n  s:\n" + body +
            "sinks:\n  out:\n    type: console\n"
            f"    inputs: [{sink_inputs}]\n"
            "    encoding: {codec: json}\n")

    def test_v089_docker_exclude_prefix(self):
        base = "    type: docker_logs\n"
        self.assertEqual(self._sev(self._src(
            base + "    exclude_containers: [app]\n"),
            "V089"), ["high"])
        self.assertEqual(self._sev(self._src(
            base + "    exclude_containers: [myapp]\n"),
            "V089"), ["medium"])
        self.assertEqual(self._sev(self._src(base), "V089"), [])

    def test_v090_k8s_exclude_paths(self):
        base = "    type: kubernetes_logs\n"
        self.assertEqual(self._sev(self._src(
            base + "    exclude_paths_glob_patterns:"
            " ['/var/log/pods/**/app/*.log']\n"),
            "V090"), ["high"])
        self.assertEqual(self._sev(self._src(
            base + "    exclude_paths_glob_patterns:"
            " ['/var/log/pods/ns_debug-*/**']\n"),
            "V090"), ["medium"])
        self.assertEqual(self._sev(self._src(base), "V090"), [])

    def test_v091_windows_ignore_and_age(self):
        base = ("    type: windows_event_log\n"
                "    channels: [Security]\n")
        self.assertEqual(self._sev(self._src(
            base + "    ignore_event_ids: [4624, 4625]\n"),
            "V091"), ["medium"])
        self.assertEqual(self._sev(self._src(
            base + "    max_event_age_secs: 3600\n"),
            "V091"), ["medium"])
        self.assertEqual(self._sev(self._src(base), "V091"), [])

    def test_v092_windows_truncation(self):
        base = ("    type: windows_event_log\n"
                "    channels: [Security]\n")
        self.assertEqual(self._sev(self._src(
            base + "    max_event_data_length: 100\n"),
            "V092"), ["high"])
        self.assertEqual(self._sev(self._src(
            base + "    max_event_data_length: 0\n"),
            "V092"), [])
        self.assertEqual(self._sev(self._src(base), "V092"), [])

    def test_v093_otel_max_concurrent(self):
        base = ("    type: opentelemetry\n"
                "    grpc: {address: 127.0.0.1:4317}\n"
                "    http: {address: 127.0.0.1:4318}\n")
        self.assertEqual(self._sev(self._src(
            base + "    max_concurrent_requests: 1\n",
            "s.logs"), "V093"), ["high"])
        self.assertEqual(self._sev(self._src(
            base, "s.logs"), "V093"), [])

    def test_v094_connection_limit(self):
        base = ("    type: fluent\n"
                "    address: 127.0.0.1:24224\n")
        self.assertEqual(self._sev(self._src(
            base + "    connection_limit: 2\n"),
            "V094"), ["high"])
        self.assertEqual(self._sev(self._src(
            base + "    connection_limit: 1000\n"),
            "V094"), ["low"])
        self.assertEqual(self._sev(self._src(base), "V094"), [])

    def _fb(self, body):
        _, findings = audit(
            "[INPUT]\n    Name dummy\n    Tag app\n"
            "    Dummy {\"log\":\"x\"}\n" + body)
        return findings

    def test_f143_mqtt_buffer_size(self):
        _, findings = audit(
            "[INPUT]\n    Name mqtt\n    Listen 127.0.0.1\n"
            "    Port 18883\n"
            "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual(self._sev(findings, "F143"),
                         ["medium"])
        _, findings = audit(
            "[INPUT]\n    Name mqtt\n    Listen 127.0.0.1\n"
            "    Port 18883\n    Buffer_Size 1M\n"
            "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual(self._sev(findings, "F143"), [])

    def test_f144_splunk_send_raw(self):
        base = ("[OUTPUT]\n    Name splunk\n    Match *\n"
                "    Host 127.0.0.1\n    Port 18088\n"
                "    Splunk_Token t\n")
        self.assertEqual(self._sev(self._fb(
            base + "    Splunk_Send_Raw On\n"),
            "F144"), ["medium"])
        self.assertEqual(self._sev(self._fb(base), "F144"), [])

    def test_f145_cloudwatch_log_key(self):
        base = ("[OUTPUT]\n    Name cloudwatch_logs\n"
                "    Match *\n    Region us-east-1\n"
                "    Log_Group_Name g\n"
                "    Log_Stream_Name s\n")
        self.assertEqual(self._sev(self._fb(
            base + "    Log_Key log\n"), "F145"), ["low"])
        self.assertEqual(self._sev(self._fb(base), "F145"), [])

    def test_f146_rewrite_tag_emitter_limit(self):
        base = ("[FILTER]\n    Name rewrite_tag\n"
                "    Match app\n"
                "    Rule $log ^x$ new false\n"
                "    Emitter_Name re\n")
        out = "[OUTPUT]\n    Name stdout\n    Match *\n"
        self.assertEqual(self._sev(self._fb(
            base + "    Emitter_Mem_Buf_Limit 1K\n" + out),
            "F146"), ["high"])
        self.assertEqual(self._sev(self._fb(base + out),
                                   "F146"), [])

    def test_v095_datadog_agent_empty_types(self):
        base = "    type: datadog_agent\n"
        self.assertEqual(self._sev(self._src(
            base + "    enabled_data_types: []\n"),
            "V095"), ["high"])
        self.assertEqual(self._sev(self._src(
            base + "    enabled_data_types: [logs]\n"
            "    disable_logs: true\n"),
            "V095"), ["high"])
        self.assertEqual(self._sev(self._src(
            base + "    enabled_data_types: [logs]\n"),
            "V095"), [])

    def test_v096_prometheus_scrape_empty_endpoints(self):
        base = "    type: prometheus_scrape\n"
        self.assertEqual(self._sev(self._src(
            base + "    endpoints: []\n"),
            "V096"), ["high"])
        self.assertEqual(self._sev(self._src(
            base + "    endpoints: [http://x/metrics]\n"),
            "V096"), [])

    def test_v097_host_metrics_empty_collectors(self):
        base = "    type: host_metrics\n"
        self.assertEqual(self._sev(self._src(
            base + "    collectors: []\n"),
            "V097"), ["medium"])
        self.assertEqual(self._sev(self._src(base),
                                   "V097"), [])

    def _sink_yaml(self, body):
        return self._vec(
            "sources:\n  s:\n    type: demo_logs\n"
            "sinks:\n  out:\n" + body +
            "    inputs: [s]\n")

    def test_v098_otel_batch_max_bytes_small(self):
        base = ("    type: opentelemetry\n"
                "    endpoint: http://127.0.0.1:4317\n")
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    batch: {max_bytes: 10}\n"),
            "V098"), ["high"])
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V098"), [])

    def test_v099_loki_remove_structured_metadata(self):
        base = ("    type: loki\n"
                "    endpoint: http://127.0.0.1:3100\n"
                "    labels: {job: x}\n"
                "    structured_metadata: {level: \"{{ .level }}\"}\n")
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    remove_structured_metadata_fields: true\n"),
            "V099"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V099"), [])

    def test_v100_timestamp_key_empty(self):
        base = ("    type: splunk_hec_logs\n"
                "    endpoint: http://127.0.0.1:8088\n"
                "    default_token: t\n")
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    timestamp_key: \"\"\n"),
            "V100"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V100"), [])

    def test_v101_file_truncate_tiny(self):
        base = ("    type: file\n"
                "    path: /tmp/out.log\n"
                "    encoding: {codec: json}\n")
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    truncate: {after_secs: 1}\n"),
            "V101"), ["high"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    truncate: {after_secs: 604800}\n"),
            "V101"), [])
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V101"), [])

    def test_v102_websocket_server_max_events_small(self):
        base = ("    type: websocket_server\n"
                "    address: 127.0.0.1:19001\n"
                "    encoding: {codec: json}\n")
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    message_buffering: {max_events: 1}\n"),
            "V102"), ["high"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    message_buffering: {max_events: 1000}\n"),
            "V102"), [])

    def test_v103_sample_max_state_bytes_small(self):
        def cfg(extra):
            return self._vec(
                "sources:\n  s:\n    type: demo_logs\n"
                "transforms:\n  t:\n    type: sample\n"
                "    inputs: [s]\n    rate: 10\n" + extra +
                "sinks:\n  out:\n    type: console\n"
                "    inputs: [t]\n"
                "    encoding: {codec: json}\n")
        self.assertEqual(self._sev(cfg(
            "    group_by: \"{{ message }}\"\n"
            "    max_state_bytes: 10\n"), "V103"), ["medium"])
        self.assertEqual(self._sev(cfg(
            "    max_state_bytes: 10\n"), "V103"), [])
        self.assertEqual(self._sev(cfg(
            "    group_by: \"{{ message }}\"\n"),
            "V103"), [])

    def test_v104_gcp_severity_key_removed(self):
        base = ("    type: gcp_stackdriver_logs\n"
                "    log_id: test\n    project_id: test\n"
                "    resource: {type: global}\n")
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    severity_key: severity\n"),
            "V104"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    severity_key: message\n"),
            "V104"), ["medium"])
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V104"), [])

    def test_v105_v106_aws_s3_sqs(self):
        def cfg(extra):
            return self._vec(
                "sources:\n  s:\n    type: aws_s3\n"
                "    region: us-east-1\n"
                "    sqs:\n"
                "      queue_url: https://sqs.example/q\n"
                + extra +
                "sinks:\n  out:\n    type: console\n"
                "    inputs: [s]\n"
                "    encoding: {codec: json}\n")
        self.assertEqual(self._sev(cfg(
            "      max_number_of_messages: 0\n"),
            "V105"), ["high"])
        self.assertEqual(self._sev(cfg(""), "V105"), [])
        self.assertEqual(self._sev(cfg(
            "      delete_failed_message: true\n"),
            "V106"), ["low"])
        self.assertEqual(self._sev(cfg(
            "      delete_failed_message: false\n"),
            "V106"), [])

    def test_f153_k8s_events_watch_timeout_zero(self):
        out = "[OUTPUT]\n    Name stdout\n    Match *\n"
        _, findings = audit(
            "[INPUT]\n    Name kubernetes_events\n"
            "    kube_watch_timeout 0\n" + out)
        self.assertEqual(self._sev(findings, "F153"),
                         ["medium"])
        _, findings = audit(
            "[INPUT]\n    Name kubernetes_events\n" + out)
        self.assertEqual(self._sev(findings, "F153"), [])

    def test_f154_k8s_events_retention_and_limit(self):
        out = "[OUTPUT]\n    Name stdout\n    Match *\n"
        _, findings = audit(
            "[INPUT]\n    Name kubernetes_events\n"
            "    kube_retention_time 5m\n"
            "    kube_request_limit 10\n" + out)
        self.assertEqual(self._sev(findings, "F154"),
                         ["high", "low"])
        _, findings = audit(
            "[INPUT]\n    Name kubernetes_events\n" + out)
        self.assertEqual(self._sev(findings, "F154"), [])

    def test_f155_docker_events_retry_window(self):
        out = "[OUTPUT]\n    Name stdout\n    Match *\n"
        _, findings = audit(
            "[INPUT]\n    Name docker_events\n" + out)
        self.assertEqual(self._sev(findings, "F155"),
                         ["low"])
        _, findings = audit(
            "[INPUT]\n    Name docker_events\n"
            "    reconnect.retry_limits 60\n"
            "    reconnect.retry_interval 5\n" + out)
        self.assertEqual(self._sev(findings, "F155"), [])

    def test_f156_docker_events_buffer_size(self):
        out = "[OUTPUT]\n    Name stdout\n    Match *\n"
        _, findings = audit(
            "[INPUT]\n    Name docker_events\n"
            "    buffer_size 100\n" + out)
        self.assertEqual(self._sev(findings, "F156"),
                         ["medium"])
        _, findings = audit(
            "[INPUT]\n    Name docker_events\n" + out)
        self.assertEqual(self._sev(findings, "F156"), [])

    def test_f157_datadog_dd_message_key(self):
        base = ("[OUTPUT]\n    Name datadog\n"
                "    Match *\n    Host 127.0.0.1\n"
                "    apikey x\n")
        self.assertEqual(self._sev(self._fb(
            base + "    dd_message_key msg\n"),
            "F157"), ["low"])
        self.assertEqual(self._sev(self._fb(base),
                                   "F157"), [])

    def test_f158_azure_log_type(self):
        base = ("[OUTPUT]\n    Name azure\n"
                "    Match *\n    Customer_ID x\n"
                "    Shared_Key eA==\n")
        self.assertEqual(self._sev(self._fb(
            base + "    log_type my-app.logs\n"),
            "F158"), ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    log_type_key app\n"),
            "F158"), ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    log_type my_app\n"),
            "F158"), [])

    def test_known_rules_cover_new_rules_v101(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V101", "V102", "V103", "V104", "V105",
                     "V106", "F153", "F154", "F155", "F156",
                     "F157", "F158"):
            self.assertIn(rule, KNOWN_RULES)


class Session0930RulesTest(unittest.TestCase):
    """V107-V112/F159-F164 measured 2026-12-25 09:30."""

    def _vec(self, text):
        from logpipe_audit.audit import audit_vector
        return audit_vector(text)

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _sink_yaml(self, body):
        return self._vec(
            "sources:\n  s:\n    type: demo_logs\n"
            "sinks:\n  out:\n" + body +
            "    inputs: [s]\n")

    def _fb(self, body):
        _, findings = audit(
            "[INPUT]\n    Name dummy\n    Tag app\n"
            "    Dummy {\"log\":\"x\"}\n" + body)
        return findings

    def test_v107_syslog_max_length(self):
        def cfg(extra):
            return self._vec(
                "sources:\n  s:\n    type: syslog\n"
                "    address: 127.0.0.1:1514\n"
                "    mode: tcp\n" + extra +
                "sinks:\n  out:\n    type: console\n"
                "    inputs: [s]\n"
                "    encoding: {codec: json}\n")
        self.assertEqual(self._sev(cfg(
            "    max_length: 100\n"), "V107"), ["high"])
        self.assertEqual(self._sev(cfg(""), "V107"), ["low"])
        self.assertEqual(self._sev(cfg(
            "    max_length: 102400\n"), "V107"), [])

    def test_v108_cw_retention_short(self):
        base = ("    type: aws_cloudwatch_logs\n"
                "    region: us-east-1\n"
                "    group_name: g\n    stream_name: st\n"
                "    encoding: {codec: json}\n")
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    retention: {enabled: true, days: 1}\n"),
            "V108"), ["high"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    retention: {enabled: true, days: 365}\n"),
            "V108"), [])
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V108"), [])

    def test_v109_gcp_severity_key_unset(self):
        base = ("    type: gcp_stackdriver_logs\n"
                "    log_id: test\n    project_id: test\n"
                "    resource: {type: global}\n")
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V109"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    severity_key: severity\n"),
            "V109"), [])

    def test_v110_v112_databricks(self):
        base = ("    type: databricks_zerobus\n"
                "    ingestion_endpoint: https://example.com\n"
                "    table_name: main.default.logs\n")
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V110"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    batch: {max_bytes: 10000000}\n"),
            "V110"), ["medium"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    batch: {max_bytes: 8000000}\n"),
            "V110"), [])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    batch: {max_bytes: 8000000}\n"
            "    stream_options: {flush_timeout_ms: 10}\n"),
            "V112"), ["medium"])

    def test_v111_cw_create_missing_template(self):
        base = ("    type: aws_cloudwatch_logs\n"
                "    region: us-east-1\n"
                "    stream_name: st\n"
                "    encoding: {codec: json}\n")
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    group_name: \"g-{{ host }}\"\n"
            "    create_missing_group: false\n"),
            "V111"), ["medium"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    group_name: g\n"
            "    create_missing_group: false\n"),
            "V111"), [])

    def test_f159_azure_ingestion_table_cl(self):
        base = ("[OUTPUT]\n    Name azure_logs_ingestion\n"
                "    Match *\n    tenant_id x\n"
                "    client_id x\n    client_secret x\n"
                "    dce_url https://example.com\n"
                "    dcr_id x\n")
        self.assertEqual(self._sev(self._fb(
            base + "    table_name MyLogs\n"),
            "F159"), ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    table_name Custom-MyLogs_CL\n"),
            "F159"), ["high"])
        self.assertEqual(self._sev(self._fb(
            base + "    table_name MyLogs_CL\n"),
            "F159"), [])
        self.assertEqual(self._sev(self._fb(
            base + "    table_name Syslog\n"),
            "F159"), [])

    def test_f160_checklist_record_overwrite(self):
        base = ("[FILTER]\n    Name checklist\n"
                "    Match *\n    file /tmp/p.txt\n")
        out = "[OUTPUT]\n    Name stdout\n    Match *\n"
        self.assertEqual(self._sev(self._fb(
            base + "    record log flagged\n" + out),
            "F160"), ["high"])
        self.assertEqual(self._sev(self._fb(
            base + "    record status flagged\n" + out),
            "F160"), ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    record checklist_match yes\n" + out),
            "F160"), [])

    def test_f161_f163_winlog_db(self):
        out = "[OUTPUT]\n    Name stdout\n    Match *\n"
        _, findings = audit(
            "[INPUT]\n    Name winevtlog\n" + out)
        self.assertEqual(self._sev(findings, "F161"),
                         ["high"])
        _, findings = audit(
            "[INPUT]\n    Name winlog\n" + out)
        self.assertEqual(self._sev(findings, "F161"),
                         ["medium"])
        _, findings = audit(
            "[INPUT]\n    Name winevtlog\n"
            "    db C:\\fb.db\n"
            "    ignore_missing_channels On\n" + out)
        self.assertEqual(self._sev(findings, "F161"), [])
        self.assertEqual(self._sev(findings, "F163"),
                         ["medium"])

    def test_f162_azure_log_type_cl(self):
        base = ("[OUTPUT]\n    Name azure\n"
                "    Match *\n    Customer_ID x\n"
                "    Shared_Key eA==\n")
        self.assertEqual(self._sev(self._fb(
            base + "    log_type MyLogs_CL\n"),
            "F162"), ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    log_type MyLogs\n"),
            "F162"), [])

    def test_f164_splunk_raw_time_key(self):
        base = ("[OUTPUT]\n    Name splunk\n"
                "    Match *\n    Host 127.0.0.1\n"
                "    Splunk_Token x\n"
                "    splunk_send_raw On\n")
        self.assertEqual(self._sev(self._fb(
            base + "    time_key ts\n"),
            "F164"), ["medium"])
        self.assertEqual(self._sev(self._fb(base),
                                   "F164"), [])

    def test_known_rules_cover_new_rules_v107(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V107", "V108", "V109", "V110", "V111",
                     "V112", "F159", "F160", "F161", "F162",
                     "F163", "F164"):
            self.assertIn(rule, KNOWN_RULES)


class Session1030RulesTest(unittest.TestCase):
    """V113-V118/F165-F170 measured 2026-12-25 10:30."""

    def _vec(self, text):
        from logpipe_audit.audit import audit_vector
        return audit_vector(text)

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _sink_yaml(self, body):
        return self._vec(
            "sources:\n  s:\n    type: demo_logs\n"
            "sinks:\n  out:\n" + body +
            "    inputs: [s]\n")

    def _fb(self, body):
        _, findings = audit(
            "[INPUT]\n    Name dummy\n    Tag app\n"
            "    Dummy {\"log\":\"x\"}\n" + body)
        return findings

    def test_v113_v114_datadog_site_unset(self):
        base = ("    type: datadog_events\n"
                "    default_api_key: dummy\n")
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V113"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    site: datadoghq.eu\n"), "V113"), [])
        base2 = ("    type: datadog_traces\n"
                 "    default_api_key: dummy\n")
        self.assertEqual(self._sev(self._sink_yaml(base2),
                                   "V114"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base2 + "    endpoint: https://example.com\n"),
            "V114"), [])

    def test_v115_mezmo_defaults(self):
        base = ("    type: mezmo\n    api_key: dummy\n"
                "    hostname: myhost\n")
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V115"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    default_env: staging\n"
            "    default_app: myapp\n"), "V115"), [])

    def test_v116_sematext_region(self):
        base = "    type: sematext_logs\n    token: dummy\n"
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V116"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    region: eu\n"), "V116"), [])

    def test_v117_new_relic_region(self):
        base = ("    type: new_relic\n"
                "    license_key: dummy\n"
                "    account_id: \"12345\"\n    api: logs\n")
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V117"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    region: EU\n"), "V117"), [])

    def test_v118_databend_missing_field(self):
        base = ("    type: databend\n"
                "    endpoint: databend://u:p@localhost:8000/db\n"
                "    table: logs\n")
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V118"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    missing_field_as: ERROR\n"),
            "V118"), [])

    def test_f165_oracle_oci_in_record(self):
        out = ("[OUTPUT]\n    Name oracle_log_analytics\n"
               "    Match *\n    oci_config_in_record true\n"
               "    namespace dummy\n")
        self.assertEqual(self._sev(self._fb(out),
                                   "F165"), ["high"])
        filt = ("[FILTER]\n    Name modify\n    Match *\n"
                "    Add oci_la_log_source_name src\n"
                "    Add oci_la_log_group_id grp\n")
        self.assertEqual(self._sev(self._fb(filt + out),
                                   "F165"), [])
        out2 = out.replace("true", "false")
        self.assertEqual(self._sev(self._fb(out2),
                                   "F165"), [])

    def test_f166_nrlogs_base_uri(self):
        base = ("[OUTPUT]\n    Name nrlogs\n    Match *\n"
                "    api_key dummy\n")
        self.assertEqual(self._sev(self._fb(base),
                                   "F166"), ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    base_uri https://log-api.eu.newrelic.com/log/v1\n"),
            "F166"), [])

    def test_f167_td_region(self):
        base = ("[OUTPUT]\n    Name td\n    Match *\n"
                "    API dummy\n    Database db\n"
                "    Table tbl\n")
        self.assertEqual(self._sev(self._fb(base),
                                   "F167"), ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    Region jp\n"), "F167"), [])

    def test_f168_chronicle_region(self):
        base = ("[OUTPUT]\n    Name chronicle\n"
                "    Match *\n    api chronicle\n"
                "    log_type TEST\n    customer_id dummy\n")
        self.assertEqual(self._sev(self._fb(base),
                                   "F168"), ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    region europe\n"), "F168"), [])

    def test_f169_collectd_typesdb(self):
        out = "[OUTPUT]\n    Name stdout\n    Match *\n"
        _, findings = audit(
            "[INPUT]\n    Name collectd\n    Port 25826\n"
            + out)
        self.assertEqual(self._sev(findings, "F169"), ["low"])
        _, findings = audit(
            "[INPUT]\n    Name collectd\n    Port 25826\n"
            "    typesdb /etc/collectd/types.db\n" + out)
        self.assertEqual(self._sev(findings, "F169"), [])

    def test_f170_kafka_rest_topic(self):
        base = ("[OUTPUT]\n    Name kafka-rest\n"
                "    Match *\n    Host 127.0.0.1\n"
                "    Port 8082\n")
        self.assertEqual(self._sev(self._fb(base),
                                   "F170"), ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    topic app-logs\n"), "F170"), [])

    def test_known_rules_cover_new_rules_v113(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V113", "V114", "V115", "V116", "V117",
                     "V118", "F165", "F166", "F167", "F168",
                     "F169", "F170"):
            self.assertIn(rule, KNOWN_RULES)


class Session1130RulesTest(unittest.TestCase):
    """V119-V124/F171-F176 measured 2026-12-25 11:30."""

    def _vec(self, text):
        from logpipe_audit.audit import audit_vector
        return audit_vector(text)

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _sink_yaml(self, body):
        return self._vec(
            "sources:\n  s:\n    type: demo_logs\n"
            "    format: json\n"
            "sinks:\n  out:\n" + body +
            "    inputs: [s]\n")

    def _fb(self, body):
        _, findings = audit(
            "[INPUT]\n    Name dummy\n    Tag app\n"
            "    Dummy {\"log\":\"x\"}\n" + body)
        return findings

    def test_v119_honeycomb_endpoint(self):
        base = ("    type: honeycomb\n    api_key: dummy\n"
                "    dataset: logs\n")
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V119"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    endpoint: https://api.eu1.honeycomb.io\n"),
            "V119"), [])

    def test_v120_papertrail_process(self):
        base = ("    type: papertrail\n"
                "    endpoint: logs.papertrailapp.com:12345\n"
                "    encoding:\n      codec: json\n")
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V120"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    process: myapp\n"), "V120"), [])

    def test_v121_axiom_region(self):
        base = ("    type: axiom\n    token: dummy\n"
                "    dataset: logs\n")
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V121"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    region: eu-central-1.aws.edge.axiom.co\n"),
            "V121"), [])

    def test_v122_keep_endpoint(self):
        base = "    type: keep\n    api_key: dummy\n"
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V122"), ["medium"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    endpoint: https://keep.example.com/alerts\n"),
            "V122"), [])

    def test_v123_tls_verify_off(self):
        base = ("    type: datadog_logs\n"
                "    default_api_key: dummy\n"
                "    tls:\n      verify_certificate: false\n")
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V123"), ["medium"])
        base2 = base.replace("false", "true")
        self.assertEqual(self._sev(self._sink_yaml(base2),
                                   "V123"), [])

    def test_v124_webhdfs_endpoint(self):
        base = ("    type: webhdfs\n"
                "    encoding:\n      codec: json\n")
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V124"), ["medium"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    endpoint: http://namenode:9870\n"),
            "V124"), [])

    def test_f171_suppress_type_name(self):
        base = ("[OUTPUT]\n    Name es\n    Match *\n"
                "    Host es.example.com\n")
        self.assertEqual(self._sev(self._fb(base),
                                   "F171"), ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    suppress_type_name on\n"), "F171"), [])

    def test_f172_kusto_mapping(self):
        base = ("[OUTPUT]\n    Name azure_kusto\n"
                "    Match *\n"
                "    ingestion_endpoint https://ingest-x.kusto.windows.net\n"
                "    database_name db\n    table_name tbl\n")
        self.assertEqual(self._sev(self._fb(base),
                                   "F172"), ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    ingestion_mapping_reference MyMap\n"),
            "F172"), [])

    def test_f173_azure_eol(self):
        base = ("[OUTPUT]\n    Name azure\n    Match *\n"
                "    customer_id dummy\n    shared_key dummy\n")
        self.assertEqual(self._sev(self._fb(base),
                                   "F173"), ["medium"])

    def test_f174_otel_port(self):
        base = ("[OUTPUT]\n    Name opentelemetry\n"
                "    Match *\n    Host collector\n")
        self.assertEqual(self._sev(self._fb(base),
                                   "F174"), ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    Port 4317\n"), "F174"), ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    Port 4317\n    grpc on\n"),
            "F174"), [])
        self.assertEqual(self._sev(self._fb(
            base + "    Port 4318\n"), "F174"), [])

    def test_f175_blob_auto_create(self):
        base = ("[OUTPUT]\n    Name azure_blob\n"
                "    Match *\n    container_name logs\n")
        self.assertEqual(self._sev(self._fb(base),
                                   "F175"), ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    auto_create_container false\n"),
            "F175"), [])

    def test_f176_gcs_credentials(self):
        base = ("[OUTPUT]\n    Name gcs\n    Match *\n"
                "    bucket my-logs\n")
        self.assertEqual(self._sev(self._fb(base),
                                   "F176"), ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    google_service_credentials /etc/gcp.json\n"),
            "F176"), [])

    def test_known_rules_cover_new_rules_v119(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V119", "V120", "V121", "V122", "V123",
                     "V124", "F171", "F172", "F173", "F174",
                     "F175", "F176"):
            self.assertIn(rule, KNOWN_RULES)



class Session1230RulesTest(unittest.TestCase):
    """V125-V130/F177-F182 measured 2026-12-25 12:30."""

    def _vec(self, text):
        from logpipe_audit.audit import audit_vector
        return audit_vector(text)

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _sink_yaml(self, body):
        return self._vec(
            "sources:\n  s:\n    type: demo_logs\n"
            "    format: json\n"
            "sinks:\n  out:\n" + body +
            "    inputs: [s]\n")

    def _fb(self, body):
        _, findings = audit(
            "[INPUT]\n    Name dummy\n    Tag app\n"
            "    Dummy {\"log\":\"x\"}\n" + body)
        return findings

    def test_v125_humio_endpoint(self):
        base = ("    type: humio_logs\n    token: dummy\n"
                "    index: logs\n"
                "    encoding:\n      codec: json\n")
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V125"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    endpoint: https://cloud.eu.humio.com\n"),
            "V125"), [])

    def test_v126_es_bulk_index(self):
        base = ("    type: elasticsearch\n"
                "    endpoints: [\"http://localhost:9200\"]\n"
                "    suppress_type_name: true\n")
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V126"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    bulk:\n      index: app-%Y.%m.%d\n"),
            "V126"), [])

    def test_v127_es_suppress_type(self):
        base = ("    type: elasticsearch\n"
                "    endpoints: [\"http://localhost:9200\"]\n"
                "    bulk:\n      index: app-logs\n")
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V127"), ["medium"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    suppress_type_name: true\n"),
            "V127"), [])

    def test_v128_greptime_dbname(self):
        base = ("    type: greptimedb_logs\n"
                "    endpoint: http://localhost:4000\n"
                "    table: logs\n")
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V128"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    dbname: prod\n"), "V128"), [])

    def test_v129_pulsar_short_topic(self):
        base = ("    type: pulsar\n"
                "    endpoint: pulsar://localhost:6650\n"
                "    topic: app-logs\n"
                "    encoding:\n      codec: json\n")
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V129"), ["low"])
        full = base.replace(
            "topic: app-logs",
            "topic: persistent://prod/logs/app-logs")
        self.assertEqual(self._sev(self._sink_yaml(full),
                                   "V129"), [])

    def test_v130_loki_expanded_key_case(self):
        base = ("    type: loki\n"
                "    endpoint: http://localhost:3100\n"
                "    labels:\n      \"*\": \"{{ .labels }}\"\n"
                "    encoding:\n      codec: json\n")
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V130"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    expanded_key_case: exact\n"),
            "V130"), [])
        plain = base.replace(
            "    labels:\n      \"*\": \"{{ .labels }}\"\n",
            "    labels:\n      job: app\n")
        self.assertEqual(self._sev(self._sink_yaml(plain),
                                   "V130"), [])

    def test_f177_kafka_topics(self):
        base = ("[OUTPUT]\n    Name kafka\n    Match *\n"
                "    Brokers kafka:9092\n")
        self.assertEqual(self._sev(self._fb(base),
                                   "F177"), ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    Topics app-logs\n"), "F177"), [])

    def test_f178_loki_labels(self):
        base = ("[OUTPUT]\n    Name loki\n    Match *\n"
                "    Host loki.example.com\n    Port 3100\n")
        self.assertEqual(self._sev(self._fb(base),
                                   "F178"), ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    labels job=app\n"), "F178"), [])

    def test_f179_es_index(self):
        base = ("[OUTPUT]\n    Name es\n    Match *\n"
                "    Host es.example.com\n"
                "    suppress_type_name on\n")
        self.assertEqual(self._sev(self._fb(base),
                                   "F179"), ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    Index app-logs\n"), "F179"), [])
        self.assertEqual(self._sev(self._fb(
            base + "    Logstash_Format on\n"), "F179"), [])

    def test_f180_tcp_format(self):
        base = ("[OUTPUT]\n    Name tcp\n    Match *\n"
                "    Host collector.example.com\n"
                "    Port 5170\n")
        self.assertEqual(self._sev(self._fb(base),
                                   "F180"), ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    Format json_lines\n"), "F180"), [])

    def test_f181_kinesis_time_key(self):
        base = ("[OUTPUT]\n    Name kinesis_streams\n"
                "    Match *\n    region ap-northeast-1\n"
                "    stream app-events\n")
        self.assertEqual(self._sev(self._fb(base),
                                   "F181"), ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    time_key @timestamp\n"),
            "F181"), [])

    def test_f182_s3_region(self):
        base = ("[OUTPUT]\n    Name s3\n    Match *\n"
                "    bucket my-log-archive\n")
        self.assertEqual(self._sev(self._fb(base),
                                   "F182"), ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    region ap-northeast-1\n"),
            "F182"), [])

    def test_known_rules_cover_new_rules_v125(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V125", "V126", "V127", "V128",
                     "V129", "V130", "F177", "F178",
                     "F179", "F180", "F181", "F182"):
            self.assertIn(rule, KNOWN_RULES)




class Session1330RulesTest(unittest.TestCase):
    """V131-V136/F183-F188 measured 2026-12-25 13:30."""

    def _vec(self, text):
        from logpipe_audit.audit import audit_vector
        return audit_vector(text)

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _sink_yaml(self, body):
        return self._vec(
            "sources:\n  s:\n    type: demo_logs\n"
            "    format: json\n"
            "sinks:\n  out:\n" + body +
            "    inputs: [s]\n")

    def _fb(self, body):
        _, findings = audit(
            "[INPUT]\n    Name dummy\n    Tag app\n"
            "    Dummy {\"log\":\"x\"}\n" + body)
        return findings

    def test_v131_greptime_pipeline(self):
        base = ("    type: greptimedb_logs\n"
                "    endpoint: http://localhost:4000\n"
                "    table: logs\n    dbname: prod\n")
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V131"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    pipeline_name: app_pipeline\n"),
            "V131"), [])

    def test_v132_doris_max_retries(self):
        base = ("    type: doris\n"
                "    endpoints: [\"http://localhost:8030\"]\n"
                "    database: logs\n    table: app\n"
                "    encoding:\n      codec: json\n")
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V132"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    max_retries: 3\n"), "V132"), [])

    def test_v133_prometheus_exporter_address(self):
        base = "    type: prometheus_exporter\n"
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V133"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    address: 127.0.0.1:9598\n"),
            "V133"), [])

    def test_v134_gcp_metrics_namespace(self):
        base = ("    type: gcp_stackdriver_metrics\n"
                "    project_id: my-project\n"
                "    resource:\n      type: global\n")
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V134"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    default_namespace: app\n"),
            "V134"), [])

    def test_v135_clickhouse_database(self):
        base = ("    type: clickhouse\n"
                "    endpoint: http://localhost:8123\n"
                "    table: app_logs\n")
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V135"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    database: prod\n"), "V135"), [])
        qualified = base.replace("table: app_logs",
                                 "table: prod.app_logs")
        self.assertEqual(self._sev(self._sink_yaml(qualified),
                                   "V135"), [])

    def test_v136_vector_sink_scheme(self):
        base = ("    type: vector\n"
                "    address: 127.0.0.1:6000\n")
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V136"), ["medium"])
        plain = base.replace("127.0.0.1:6000",
                             "http://127.0.0.1:6000")
        self.assertEqual(self._sev(self._sink_yaml(plain),
                                   "V136"), [])

    def test_f183_kafka_topic_key_fallback(self):
        base = ("[OUTPUT]\n    Name kafka\n    Match *\n"
                "    Brokers kafka:9092\n"
                "    Topics allowed,other\n"
                "    Topic_Key dest\n")
        self.assertEqual(self._sev(self._fb(base),
                                   "F183"), ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    Dynamic_Topic on\n"), "F183"), [])

    def test_f184_s3_store_dir(self):
        base = ("[OUTPUT]\n    Name s3\n    Match *\n"
                "    bucket my-log-archive\n"
                "    region ap-northeast-1\n")
        self.assertEqual(self._sev(self._fb(base),
                                   "F184"), ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    store_dir /var/lib/fluent-bit/s3\n"
            "    store_dir_limit_size 1G\n"), "F184"), [])

    def test_f185_slack_webhook(self):
        base = "[OUTPUT]\n    Name slack\n    Match *\n"
        self.assertEqual(self._sev(self._fb(base),
                                   "F185"), ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    webhook https://hooks.example.com/x\n"),
            "F185"), [])

    def test_f186_logdna_api_key(self):
        base = "[OUTPUT]\n    Name logdna\n    Match *\n"
        self.assertEqual(self._sev(self._fb(base),
                                   "F186"), ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    api_key dummy\n"), "F186"), [])

    def test_f187_influxdb_database(self):
        base = ("[OUTPUT]\n    Name influxdb\n    Match *\n"
                "    Host 127.0.0.1\n    Port 8086\n")
        self.assertEqual(self._sev(self._fb(base),
                                   "F187"), ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    Database app\n"), "F187"), [])
        self.assertEqual(self._sev(self._fb(
            base + "    Bucket app\n"), "F187"), ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    Bucket app\n    Org myorg\n"),
            "F187"), [])

    def test_f188_blob_resend(self):
        _, findings = audit(
            "[INPUT]\n    Name blob\n    Tag t\n"
            "    Path /data/*.bin\n"
            "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual(self._sev(findings, "F188"),
                         ["medium"])
        _, findings = audit(
            "[INPUT]\n    Name blob\n    Tag t\n"
            "    Path /data/*.bin\n"
            "    database_file /var/lib/fb/blob.db\n"
            "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertEqual(self._sev(findings, "F188"), [])

    def test_known_rules_cover_new_rules_v131(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V131", "V132", "V133", "V134",
                     "V135", "V136", "F183", "F184",
                     "F185", "F186", "F187", "F188"):
            self.assertIn(rule, KNOWN_RULES)


class Session1430RulesTest(unittest.TestCase):
    """V137-V142/F189-F194 measured 2026-12-25 14:30."""

    def _vec(self, text):
        from logpipe_audit.audit import audit_vector
        return audit_vector(text)

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _sink_yaml(self, body, source="demo_logs"):
        fmt = "    format: json\n" if source == "demo_logs" else ""
        return self._vec(
            "sources:\n  s:\n    type: " + source + "\n" + fmt +
            "sinks:\n  out:\n" + body +
            "    inputs: [s]\n")

    def _fb(self, body):
        _, findings = audit(
            "[INPUT]\n    Name dummy\n    Tag app\n"
            "    Dummy {\"log\":\"x\"}\n" + body)
        return findings

    def test_v137_datadog_logs_site(self):
        base = ("    type: datadog_logs\n"
                "    default_api_key: x\n")
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V137"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    site: datadoghq.eu\n"), "V137"), [])

    def test_v138_datadog_metrics_site(self):
        base = ("    type: datadog_metrics\n"
                "    default_api_key: x\n")
        self.assertEqual(self._sev(self._sink_yaml(
            base, "internal_metrics"), "V138"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    endpoint: https://api.datadoghq.eu\n",
            "internal_metrics"), "V138"), [])

    def test_v139_prometheus_remote_write_scheme(self):
        base = ("    type: prometheus_remote_write\n"
                "    endpoint: 127.0.0.1:9090/api/v1/write\n")
        self.assertEqual(self._sev(self._sink_yaml(
            base, "internal_metrics"), "V139"), ["medium"])
        plain = base.replace("127.0.0.1", "http://127.0.0.1")
        self.assertEqual(self._sev(self._sink_yaml(
            plain, "internal_metrics"), "V139"), [])

    def test_v140_greptimedb_metrics_dbname(self):
        base = ("    type: greptimedb_metrics\n"
                "    endpoint: 127.0.0.1:4001\n")
        self.assertEqual(self._sev(self._sink_yaml(
            base, "internal_metrics"), "V140"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    dbname: prod\n",
            "internal_metrics"), "V140"), [])

    def test_v141_socket_udp(self):
        base = ("    type: socket\n"
                "    address: 127.0.0.1:514\n"
                "    mode: udp\n"
                "    encoding:\n      codec: json\n")
        self.assertEqual(self._sev(self._sink_yaml(base),
                                   "V141"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base.replace("udp", "tcp")), "V141"), [])

    def test_v142_cloudwatch_metrics_region(self):
        base = ("    type: aws_cloudwatch_metrics\n"
                "    default_namespace: App\n")
        self.assertEqual(self._sev(self._sink_yaml(
            base, "internal_metrics"), "V142"), ["low"])
        self.assertEqual(self._sev(self._sink_yaml(
            base + "    region: ap-northeast-1\n",
            "internal_metrics"), "V142"), [])

    def test_f189_logdna_app(self):
        base = ("[OUTPUT]\n    Name logdna\n    Match *\n"
                "    api_key dummy\n")
        self.assertEqual(self._sev(self._fb(base),
                                   "F189"), ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    app my-service\n"), "F189"), [])

    def test_f190_gcs_store_dir(self):
        base = ("[OUTPUT]\n    Name gcs\n    Match *\n"
                "    bucket my-log-archive\n")
        self.assertEqual(self._sev(self._fb(base),
                                   "F190"), ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    store_dir /var/lib/fluent-bit/gcs\n"
            "    store_dir_limit_size 1G\n"), "F190"), [])

    def test_f191_splunk_token(self):
        base = "[OUTPUT]\n    Name splunk\n    Match *\n"
        self.assertEqual(self._sev(self._fb(base),
                                   "F191"), ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    splunk_token dummy\n"), "F191"), [])

    def test_f192_syslog_message_key(self):
        base = ("[OUTPUT]\n    Name syslog\n    Match *\n"
                "    host 127.0.0.1\n    port 514\n")
        self.assertEqual(self._sev(self._fb(base),
                                   "F192"), ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    syslog_message_key log\n"),
            "F192"), [])

    def test_f193_azure_blob_tls(self):
        base = ("[OUTPUT]\n    Name azure_blob\n"
                "    Match *\n    account_name a\n"
                "    container_name c\n"
                "    shared_key dummy\n")
        self.assertEqual(self._sev(self._fb(base),
                                   "F193"), ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    tls on\n"), "F193"), [])

    def test_f194_firehose_required(self):
        base = ("[OUTPUT]\n    Name kinesis_firehose\n"
                "    Match *\n")
        self.assertEqual(self._sev(self._fb(base),
                                   "F194"), ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    delivery_stream s\n"),
            "F194"), ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    delivery_stream s\n"
            "    region ap-northeast-1\n"), "F194"), [])

    def test_known_rules_cover_new_rules_v137(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V137", "V138", "V139", "V140",
                     "V141", "V142", "F189", "F190",
                     "F191", "F192", "F193", "F194"):
            self.assertIn(rule, KNOWN_RULES)


class Session20261225_1630RulesTest(unittest.TestCase):
    """V143-V147/F195-F201 measured 2026-12-25 16:30."""

    def _vec(self, text):
        from logpipe_audit.audit import audit_vector
        return audit_vector(text)

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _fb(self, body):
        _, findings = audit(
            "[INPUT]\n    Name dummy\n    Tag app\n"
            "    Dummy {\"log\":\"x\"}\n" + body)
        return findings

    def test_v143_datadog_metrics_namespace(self):
        base = ("sources:\n  s:\n    type: internal_metrics\n"
                "sinks:\n  out:\n    type: datadog_metrics\n"
                "    inputs: [s]\n    site: datadoghq.eu\n")
        self.assertEqual(self._sev(self._vec(base), "V143"),
                         ["low"])
        self.assertEqual(self._sev(self._vec(
            base + "    default_namespace: app\n"), "V143"), [])

    def test_v144_mqtt_source_topic(self):
        base = ("sources:\n  s:\n    type: mqtt\n"
                "    host: 127.0.0.1\n"
                "sinks:\n  out:\n    type: console\n"
                "    inputs: [s]\n    encoding:\n"
                "      codec: json\n")
        self.assertEqual(self._sev(self._vec(base), "V144"),
                         ["medium"])
        self.assertEqual(self._sev(self._vec(base.replace(
            "host: 127.0.0.1", "host: 127.0.0.1\n"
            "    topic: sensors/#")), "V144"), [])

    def test_v145_amqp_source_queue(self):
        base = ("sources:\n  s:\n    type: amqp\n"
                "    connection_string: amqp://127.0.0.1\n"
                "sinks:\n  out:\n    type: console\n"
                "    inputs: [s]\n    encoding:\n"
                "      codec: json\n")
        self.assertEqual(self._sev(self._vec(base), "V145"),
                         ["medium"])
        self.assertEqual(self._sev(self._vec(base.replace(
            "connection_string: amqp://127.0.1".replace(
                "127.0.1", "127.0.0.1"),
            "connection_string: amqp://127.0.0.1\n"
            "    queue: app-logs")), "V145"), [])

    def test_v146_eventstoredb_endpoint(self):
        base = ("sources:\n  s:\n"
                "    type: eventstoredb_metrics\n"
                "sinks:\n  out:\n"
                "    type: prometheus_exporter\n"
                "    inputs: [s]\n")
        self.assertEqual(self._sev(self._vec(base), "V146"),
                         ["medium"])
        self.assertEqual(self._sev(self._vec(base.replace(
            "type: eventstoredb_metrics",
            "type: eventstoredb_metrics\n"
            "    endpoint: https://esdb.internal:2113/stats")),
            "V146"), [])

    def test_v147_data_stream_defaults(self):
        base = ("sources:\n  s:\n    type: demo_logs\n"
                "    format: json\n"
                "sinks:\n  out:\n    type: elasticsearch\n"
                "    inputs: [s]\n"
                "    endpoints: [http://127.0.0.1:9200]\n"
                "    mode: data_stream\n")
        self.assertEqual(self._sev(self._vec(base), "V147"),
                         ["low"])
        self.assertEqual(self._sev(self._vec(base +
            "    data_stream:\n      dataset: app\n"
            "      namespace: prod\n"), "V147"), [])

    def test_f195_datadog_tls(self):
        base = ("[OUTPUT]\n    Name datadog\n    Match *\n"
                "    apikey dummy\n")
        self.assertEqual(self._sev(self._fb(base), "F195"),
                         ["high"])
        self.assertEqual(self._sev(self._fb(
            base + "    tls on\n"), "F195"), [])
        self.assertEqual(self._sev(self._fb(
            base + "    Host 127.0.0.1\n    Port 10518\n"),
            "F195"), [])

    def test_f196_loki_host(self):
        base = "[OUTPUT]\n    Name loki\n    Match *\n"
        self.assertEqual(self._sev(self._fb(base), "F196"),
                         ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    Host loki.internal\n"), "F196"), [])

    def test_f197_opentelemetry_host(self):
        base = ("[OUTPUT]\n    Name opentelemetry\n"
                "    Match *\n")
        self.assertEqual(self._sev(self._fb(base), "F197"),
                         ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    Port 4318\n"), "F197"), ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    Host collector\n    Port 4318\n"),
            "F197"), [])

    def test_f198_http_host(self):
        base = "[OUTPUT]\n    Name http\n    Match *\n"
        self.assertEqual(self._sev(self._fb(base), "F198"),
                         ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    Host example.internal\n"), "F198"), [])

    def test_f199_f200_bigquery(self):
        base = "[OUTPUT]\n    Name bigquery\n    Match *\n"
        self.assertEqual(self._sev(self._fb(base), "F199"),
                         ["medium"])
        self.assertEqual(self._sev(self._fb(base), "F200"),
                         ["low"])
        full = (base + "    dataset_id logs\n"
                "    table_id app\n"
                "    google_service_credentials /etc/gcp.json\n")
        self.assertEqual(self._sev(self._fb(full), "F199"), [])
        self.assertEqual(self._sev(self._fb(full), "F200"), [])

    def test_f201_stackdriver_resource(self):
        base = "[OUTPUT]\n    Name stackdriver\n    Match *\n"
        self.assertEqual(self._sev(self._fb(base), "F201"),
                         ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    resource k8s_container\n"),
            "F201"), [])

    def test_known_rules_cover_new_rules_v143(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V143", "V144", "V145", "V146", "V147",
                     "F195", "F196", "F197", "F198", "F199",
                     "F200", "F201"):
            self.assertIn(rule, KNOWN_RULES)


class Session20261225_1730RulesTest(unittest.TestCase):
    """V148-V149/F202-F207 measured 2026-12-25 17:30."""

    def _vec(self, text):
        from logpipe_audit.audit import audit_vector
        return audit_vector(text)

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _fb(self, body):
        _, findings = audit(
            "[INPUT]\n    Name dummy\n    Tag app\n"
            "    Dummy {\"log\":\"x\"}\n" + body)
        return findings

    def test_v148_otel_codec_json_batch(self):
        base = ("sources:\n  s:\n    type: demo_logs\n"
                "    format: json\n"
                "sinks:\n  out:\n    type: opentelemetry\n"
                "    inputs: [s]\n    protocol: http\n"
                "    uri: http://127.0.0.1:4318/v1/logs\n"
                "    encoding:\n      codec: json\n")
        self.assertEqual(self._sev(self._vec(base), "V148"),
                         ["medium"])
        self.assertEqual(self._sev(self._vec(
            base + "    batch:\n      max_events: 1\n"),
            "V148"), [])
        self.assertEqual(self._sev(self._vec(
            base.replace("codec: json", "codec: otlp")),
            "V148"), [])

    def test_v149_splunk_indexer_ack(self):
        base = ("sources:\n  s:\n    type: demo_logs\n"
                "    format: json\n"
                "sinks:\n  out:\n"
                "    type: splunk_hec_logs\n"
                "    inputs: [s]\n"
                "    endpoint: https://127.0.0.1:8088\n"
                "    default_token: dummy\n"
                "    encoding:\n      codec: json\n"
                "    acknowledgements:\n"
                "      indexer_acknowledgements_enabled: "
                "false\n")
        self.assertEqual(self._sev(self._vec(base), "V149"),
                         ["low"])
        self.assertEqual(self._sev(self._vec(
            base.replace("false", "true")), "V149"), [])

    def test_f202_forward_host(self):
        base = "[OUTPUT]\n    Name forward\n    Match *\n"
        self.assertEqual(self._sev(self._fb(base), "F202"),
                         ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    Host agg.internal\n"), "F202"), [])

    def test_f203_cloudwatch_dest(self):
        base = ("[OUTPUT]\n    Name cloudwatch_logs\n"
                "    Match *\n")
        self.assertEqual(self._sev(self._fb(base), "F203"),
                         ["medium"])
        full = (base + "    region ap-northeast-1\n"
                "    log_group_name /app\n")
        self.assertEqual(self._sev(self._fb(full), "F203"), [])

    def test_f204_f205_azure(self):
        base = "[OUTPUT]\n    Name azure\n    Match *\n"
        self.assertEqual(self._sev(self._fb(base), "F204"),
                         ["medium"])
        self.assertEqual(self._sev(self._fb(base), "F205"),
                         ["low"])
        full = (base + "    customer_id dummy\n"
                "    shared_key dummy\n"
                "    log_type app\n")
        self.assertEqual(self._sev(self._fb(full), "F204"), [])
        self.assertEqual(self._sev(self._fb(full), "F205"), [])

    def test_f206_f207_gelf(self):
        base = ("[OUTPUT]\n    Name gelf\n    Match *\n"
                "    gelf_short_message_key log\n")
        self.assertEqual(self._sev(self._fb(base), "F206"),
                         ["medium"])
        self.assertEqual(self._sev(self._fb(base), "F207"),
                         ["low"])
        full = base + "    Host graylog.internal\n" \
            "    mode tcp\n"
        self.assertEqual(self._sev(self._fb(full), "F206"), [])
        self.assertEqual(self._sev(self._fb(full), "F207"), [])

    def test_known_rules_cover_new_rules_v148(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V148", "V149", "F202", "F203", "F204",
                     "F205", "F206", "F207"):
            self.assertIn(rule, KNOWN_RULES)


class Session20261225_1830RulesTest(unittest.TestCase):
    """V150-V153/F208-F213 measured 2026-12-25 18:30."""

    def _vec(self, text):
        from logpipe_audit.audit import audit_vector
        return audit_vector(text)

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _fb(self, body):
        _, findings = audit(
            "[INPUT]\n    Name dummy\n    Tag app\n"
            "    Dummy {\"log\":\"x\"}\n" + body)
        return findings

    def test_v150_azure_append_uuid(self):
        base = ("sources:\n  s:\n    type: demo_logs\n"
                "    format: json\n"
                "sinks:\n  out:\n    type: azure_blob\n"
                "    inputs: [s]\n"
                "    container_name: logs\n"
                "    blob_type: append\n"
                "    blob_append_uuid: true\n"
                "    encoding:\n      codec: json\n")
        self.assertEqual(self._sev(self._vec(base), "V150"),
                         ["medium"])
        self.assertEqual(self._sev(self._vec(
            base.replace("true", "false")), "V150"), [])
        self.assertEqual(self._sev(self._vec(
            base.replace("append", "block")), "V150"), [])

    def test_v151_s3_key_prefix(self):
        base = ("sources:\n  s:\n    type: demo_logs\n"
                "    format: json\n"
                "sinks:\n  out:\n    type: aws_s3\n"
                "    inputs: [s]\n    bucket: b\n"
                "    region: ap-northeast-1\n"
                "    encoding:\n      codec: json\n")
        self.assertEqual(self._sev(self._vec(base), "V151"),
                         ["low"])
        self.assertEqual(self._sev(self._vec(
            base + "    key_prefix: date=%F/\n"),
            "V151"), [])

    def test_v152_retry_custom(self):
        base = ("sources:\n  s:\n    type: demo_logs\n"
                "    format: json\n"
                "sinks:\n  out:\n    type: http\n"
                "    inputs: [s]\n"
                "    uri: http://127.0.0.1:9999/logs\n"
                "    encoding:\n      codec: json\n"
                "    retry_strategy:\n"
                "      type: custom\n"
                "      status_codes: [400]\n")
        self.assertEqual(self._sev(self._vec(base), "V152"),
                         ["medium"])
        self.assertEqual(self._sev(self._vec(base.replace(
            "[400]", "[429, 503]")), "V152"), [])
        self.assertEqual(self._sev(self._vec(base.replace(
            "[400]", "[503]")), "V152"), ["low"])

    def test_v153_gelf_strict(self):
        base = ("sources:\n  s:\n    type: socket\n"
                "    mode: udp\n"
                "    address: 127.0.0.1:12201\n"
                "    decoding:\n      codec: gelf\n"
                "sinks:\n  out:\n    type: blackhole\n"
                "    inputs: [s]\n")
        self.assertEqual(self._sev(self._vec(base), "V153"),
                         ["low"])
        relaxed = base.replace(
            "codec: gelf\n",
            "codec: gelf\n      gelf:\n"
            "        validation: relaxed\n")
        self.assertEqual(self._sev(self._vec(relaxed),
                                   "V153"), [])

    def test_f208_es_host(self):
        base = "[OUTPUT]\n    Name es\n    Match *\n"
        self.assertEqual(self._sev(self._fb(base), "F208"),
                         ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    Host es.internal\n"), "F208"), [])
        self.assertEqual(self._sev(self._fb(
            base + "    cloud_id dummy:xyz\n"), "F208"), [])

    def test_f209_kafka_brokers(self):
        base = "[OUTPUT]\n    Name kafka\n    Match *\n"
        self.assertEqual(self._sev(self._fb(base), "F209"),
                         ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    brokers kafka:9092\n"), "F209"), [])
        self.assertEqual(self._sev(self._fb(
            base + "    rdkafka.bootstrap.servers "
            "kafka:9092\n"), "F209"), [])

    def test_f210_s3_bucket(self):
        base = "[OUTPUT]\n    Name s3\n    Match *\n"
        self.assertEqual(self._sev(self._fb(base), "F210"),
                         ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    bucket logs\n"), "F210"), [])

    def test_f211_kinesis_streams(self):
        base = ("[OUTPUT]\n    Name kinesis_streams\n"
                "    Match *\n")
        self.assertEqual(self._sev(self._fb(base), "F211"),
                         ["medium"])
        full = base + "    stream app\n" \
            "    region ap-northeast-1\n"
        self.assertEqual(self._sev(self._fb(full), "F211"),
                         [])

    def test_f212_datadog_apikey(self):
        base = "[OUTPUT]\n    Name datadog\n    Match *\n"
        self.assertEqual(self._sev(self._fb(base), "F212"),
                         ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    apikey dummy\n"), "F212"), [])

    def test_f213_azure_blob_dest(self):
        base = "[OUTPUT]\n    Name azure_blob\n    Match *\n"
        self.assertEqual(self._sev(self._fb(base), "F213"),
                         ["medium"])
        full = base + "    account_name dummy\n" \
            "    container_name logs\n"
        self.assertEqual(self._sev(self._fb(full), "F213"),
                         [])

    def test_known_rules_cover_new_rules_v150(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V150", "V151", "V152", "V153",
                     "F208", "F209", "F210", "F211",
                     "F212", "F213"):
            self.assertIn(rule, KNOWN_RULES)
        # 366 rules + G001/G002; the 357 headline before
        # this session overcounted by one (356 actual).
        self.assertEqual(len(KNOWN_RULES), 515)  # updated 19:30



class Session20261225_1930RulesTest(unittest.TestCase):
    """V154-V155/F214-F222 measured 2026-12-25 19:30."""

    def _vec(self, text):
        from logpipe_audit.audit import audit_vector
        return audit_vector(text)

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _fb(self, body):
        _, findings = audit(
            "[INPUT]\n    Name dummy\n    Tag app\n"
            "    Dummy {\"log\":\"x\"}\n" + body)
        return findings

    def test_v154_otel_signal_types_partial(self):
        base = ("sources:\n  otel:\n"
                "    type: opentelemetry\n"
                "    grpc:\n      address: 127.0.0.1:4317\n"
                "    http:\n      address: 127.0.0.1:4318\n"
                "    decoding:\n      codec: otlp\n"
                "      signal_types: [\"traces\"]\n"
                "sinks:\n  out:\n    type: blackhole\n"
                "    inputs: [\"otel.traces\"]\n")
        self.assertEqual(self._sev(self._vec(base), "V154"),
                         ["low"])
        full = base.replace(
            '[\"traces\"]',
            '[\"logs\", \"metrics\", \"traces\"]')
        self.assertEqual(self._sev(self._vec(full), "V154"),
                         [])
        none = base.replace(
            "      signal_types: [\"traces\"]\n", "")
        self.assertEqual(self._sev(self._vec(none), "V154"),
                         [])

    def test_v155_console_target(self):
        base = ("sources:\n  s:\n    type: demo_logs\n"
                "    format: json\n"
                "sinks:\n  out:\n    type: console\n"
                "    inputs: [s]\n"
                "    encoding:\n      codec: json\n")
        self.assertEqual(self._sev(self._vec(base), "V155"),
                         ["low"])
        self.assertEqual(self._sev(self._vec(
            base + "    target: stderr\n"), "V155"), [])

    def test_f214_td_dest(self):
        base = "[OUTPUT]\n    Name td\n    Match *\n"
        self.assertEqual(self._sev(self._fb(base), "F214"),
                         ["medium"])
        full = base + "    api dummy\n" \
            "    database db\n    table tbl\n"
        self.assertEqual(self._sev(self._fb(full), "F214"),
                         [])

    def test_f215_datadog_host(self):
        base = "[OUTPUT]\n    Name datadog\n    Match *\n"
        self.assertEqual(self._sev(self._fb(base), "F215"),
                         ["low"])
        self.assertEqual(self._sev(self._fb(
            base + "    host http-intake.logs.datadoghq.eu\n"),
            "F215"), [])

    def test_f216_f222_host_defaults(self):
        cases = (("syslog", "F216"), ("splunk", "F217"),
                 ("influxdb", "F220"), ("tcp", "F221"),
                 ("nats", "F222"))
        for plugin, rule in cases:
            base = ("[OUTPUT]\n    Name " + plugin
                    + "\n    Match *\n")
            self.assertEqual(self._sev(self._fb(base), rule),
                             ["medium"], plugin)
            self.assertEqual(self._sev(self._fb(
                base + "    Host dest.internal\n"), rule),
                [], plugin)

    def test_f218_chronicle_dest(self):
        base = "[OUTPUT]\n    Name chronicle\n    Match *\n"
        self.assertEqual(self._sev(self._fb(base), "F218"),
                         ["medium"])
        full = base + "    customer_id dummy\n" \
            "    log_type CUSTOM\n"
        self.assertEqual(self._sev(self._fb(full), "F218"),
                         [])

    def test_f219_oracle_dest(self):
        base = ("[OUTPUT]\n    Name oracle_log_analytics\n"
                "    Match *\n")
        self.assertEqual(self._sev(self._fb(base), "F219"),
                         ["medium"])
        full = base + "    oci_la_log_group_id dummy\n" \
            "    oci_la_log_source_name src\n"
        self.assertEqual(self._sev(self._fb(full), "F219"),
                         [])

    def test_known_rules_cover_new_rules_v154(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V154", "V155", "F214", "F215", "F216",
                     "F217", "F218", "F219", "F220", "F221",
                     "F222"):
            self.assertIn(rule, KNOWN_RULES)
        # 377 rules + G001/G002.
        self.assertEqual(len(KNOWN_RULES), 515)



class Session20261225_2030RulesTest(unittest.TestCase):
    """V156-V158/F223-F229 measured 2026-12-25 20:30."""

    def _vec(self, text):
        from logpipe_audit.audit import audit_vector
        return audit_vector(text)

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _fb(self, body):
        _, findings = audit(
            "[INPUT]\n    Name dummy\n    Tag app\n"
            "    Dummy {\"log\":\"x\"}\n" + body)
        return findings

    def test_v156_sample_exclude_annotation(self):
        base = ("sources:\n  s:\n    type: stdin\n"
                "    decoding:\n      codec: json\n"
                "transforms:\n  t:\n    type: sample\n"
                "    inputs: [s]\n    rate: 10\n"
                "    exclude:\n      type: vrl\n"
                "      source: '.level == \"error\"'\n"
                "sinks:\n  out:\n    type: blackhole\n"
                "    inputs: [t]\n")
        self.assertEqual(self._sev(self._vec(base), "V156"),
                         ["low"])
        disabled = base.replace(
            "    rate: 10\n",
            "    rate: 10\n    sample_rate_key: \"\"\n")
        self.assertEqual(self._sev(self._vec(disabled),
                                   "V156"), [])
        no_exclude = base.replace(
            "    exclude:\n      type: vrl\n"
            "      source: '.level == \"error\"'\n", "")
        self.assertEqual(self._sev(self._vec(no_exclude),
                                   "V156"), [])

    def test_v157_aggregate_interval(self):
        base = ("sources:\n  s:\n"
                "    type: internal_metrics\n"
                "transforms:\n  t:\n    type: aggregate\n"
                "    inputs: [s]\n"
                "sinks:\n  out:\n    type: blackhole\n"
                "    inputs: [t]\n")
        self.assertEqual(self._sev(self._vec(base), "V157"),
                         ["low"])
        explicit = base.replace(
            "    inputs: [s]\n",
            "    inputs: [s]\n    interval_ms: 60000\n")
        self.assertEqual(self._sev(self._vec(explicit),
                                   "V157"), [])

    def test_v158_gcs_api_key(self):
        base = ("sources:\n  s:\n    type: demo_logs\n"
                "    format: json\n"
                "sinks:\n  out:\n"
                "    type: gcp_cloud_storage\n"
                "    inputs: [s]\n    bucket: b\n"
                "    api_key: dummy\n"
                "    encoding:\n      codec: json\n")
        self.assertEqual(self._sev(self._vec(base), "V158"),
                         ["medium"])
        with_creds = base.replace(
            "    api_key: dummy\n",
            "    api_key: dummy\n"
            "    credentials_path: /tmp/creds.json\n")
        self.assertEqual(self._sev(self._vec(with_creds),
                                   "V158"), ["low"])
        no_key = base.replace("    api_key: dummy\n", "")
        self.assertEqual(self._sev(self._vec(no_key), "V158"),
                         [])

    def test_f223_f227_host_defaults(self):
        cases = (("websocket", "F223"),
                 ("prometheus_remote_write", "F225"),
                 ("kafka-rest", "F226"), ("udp", "F227"))
        for plugin, rule in cases:
            base = ("[OUTPUT]\n    Name " + plugin
                    + "\n    Match *\n")
            self.assertEqual(self._sev(self._fb(base), rule),
                             ["medium"], plugin)
            self.assertEqual(self._sev(self._fb(
                base + "    Host dest.internal\n"), rule),
                [], plugin)

    def test_f224_arvan_apikey(self):
        base = ("[OUTPUT]\n    Name arvancloud_cloudlogs\n"
                "    Match *\n")
        self.assertEqual(self._sev(self._fb(base), "F224"),
                         ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    apikey dummy\n"), "F224"), [])

    def test_f228_gcs_bucket(self):
        base = "[OUTPUT]\n    Name gcs\n    Match *\n"
        self.assertEqual(self._sev(self._fb(base), "F228"),
                         ["medium"])
        self.assertEqual(self._sev(self._fb(
            base + "    bucket my-bucket\n"), "F228"), [])

    def test_f229_azure_kusto_dest(self):
        base = ("[OUTPUT]\n    Name azure_kusto\n"
                "    Match *\n")
        self.assertEqual(self._sev(self._fb(base), "F229"),
                         ["medium"])
        full = base + ("    ingestion_endpoint "
                       "https://ingest.example\n"
                       "    database_name db\n"
                       "    table_name tbl\n")
        self.assertEqual(self._sev(self._fb(full), "F229"),
                         [])

    def test_known_rules_cover_new_rules_v163(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V163", "F244", "F245", "F246", "F247",
                     "F248", "F249", "F250"):
            self.assertIn(rule, KNOWN_RULES)
        # 421 rules + G001/G002.
        self.assertEqual(len(KNOWN_RULES), 515)

class Session20261226_0030RulesTest(unittest.TestCase):
    """V164-V168/F251-F253 measured 2026-12-26 00:30."""

    def _vec(self, text):
        from logpipe_audit.audit import audit_vector
        return audit_vector(text)

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    _SINK = ("sources:\n  in:\n    type: demo_logs\n"
             "    format: json\nsinks:\n  out:\n"
             "    type: console\n    inputs: [in]\n"
             "    encoding:\n      codec: json\n")

    def test_v164_api_public(self):
        base = ("api:\n  enabled: true\n"
                "  address: 0.0.0.0:8686\n" + self._SINK)
        self.assertEqual(self._sev(self._vec(base), "V164"),
                         ["high"])
        loop = base.replace("0.0.0.0", "127.0.0.1")
        self.assertEqual(self._sev(self._vec(loop), "V164"),
                         [])
        off = base.replace("enabled: true",
                           "enabled: false")
        self.assertEqual(self._sev(self._vec(off), "V164"),
                         [])

    def test_v165_api_legacy(self):
        base = ("api:\n  enabled: true\n"
                "  playground: true\n" + self._SINK)
        self.assertEqual(self._sev(self._vec(base), "V165"),
                         ["medium"])
        self.assertEqual(
            self._sev(self._vec(self._SINK), "V165"), [])

    def test_v166_visibility(self):
        base = ("sources:\n  in:\n    type: aws_sqs\n"
                "    queue_url: https://example/q\n"
                "    visibility_timeout_secs: 0\n"
                "sinks:\n  out:\n    type: console\n"
                "    inputs: [in]\n    encoding:\n"
                "      codec: json\n")
        self.assertEqual(self._sev(self._vec(base), "V166"),
                         ["medium"])
        ok = base.replace("visibility_timeout_secs: 0",
                          "visibility_timeout_secs: 300")
        self.assertEqual(self._sev(self._vec(ok), "V166"),
                         [])

    def test_v167_enrichment_flush_ttl(self):
        base = ("enrichment_tables:\n  t:\n"
                "    type: memory\n    ttl: 5\n"
                "    flush_interval: 60\n" + self._SINK)
        self.assertEqual(self._sev(self._vec(base), "V167"),
                         ["medium"])
        ok = base.replace("flush_interval: 60",
                          "flush_interval: 1")
        self.assertEqual(self._sev(self._vec(ok), "V167"),
                         [])

    def test_v168_dd_multiple_outputs(self):
        base = ("sources:\n  dd:\n"
                "    type: datadog_agent\n"
                "    address: 127.0.0.1:8282\n"
                "    multiple_outputs: true\n"
                "sinks:\n  out:\n    type: console\n"
                "    inputs: [dd.logs]\n"
                "    encoding:\n      codec: json\n")
        self.assertEqual(self._sev(self._vec(base), "V168"),
                         ["medium"])
        ok = base.replace(
            "multiple_outputs: true",
            "multiple_outputs: true\n"
            "    enabled_data_types: [logs]")
        self.assertEqual(self._sev(self._vec(ok), "V168"),
                         [])

    def _fb_yaml(self, text):
        _, findings = audit(text)
        return findings

    def test_f251_content_modifier_action(self):
        base = ("service:\n  flush: 1\npipeline:\n"
                "  inputs:\n    - name: dummy\n"
                "      dummy: '{\"a\": 1}'\n"
                "      rate: 1\n      tag: app.log\n"
                "      processors:\n        logs:\n"
                "          - name: content_modifier\n"
                "            action: update\n"
                "            key: a\n"
                "  outputs:\n    - name: stdout\n"
                "      match: '*'\n")
        self.assertEqual(
            self._sev(self._fb_yaml(base), "F251"),
            ["medium"])
        ok = base.replace("action: update",
                          "action: delete")
        self.assertEqual(
            self._sev(self._fb_yaml(ok), "F251"), [])
        extract = base.replace("action: update",
                               "action: extract")
        self.assertEqual(
            self._sev(self._fb_yaml(extract), "F251"),
            ["medium"])

    def test_f252_hot_reload_safety(self):
        base = ("service:\n  flush: 1\n"
                "  hot_reload: on\n"
                "  hot_reload.ensure_thread_safety: off\n"
                "pipeline:\n  inputs:\n"
                "    - name: dummy\n"
                "      dummy: '{\"a\": 1}'\n"
                "      rate: 1\n      tag: app.log\n"
                "  outputs:\n    - name: stdout\n"
                "      match: '*'\n")
        self.assertEqual(
            self._sev(self._fb_yaml(base), "F252"),
            ["low"])
        ok = base.replace(
            "  hot_reload.ensure_thread_safety: off\n", "")
        self.assertEqual(
            self._sev(self._fb_yaml(ok), "F252"), [])

    def test_f253_processor_signal(self):
        base = ("service:\n  flush: 1\npipeline:\n"
                "  inputs:\n    - name: dummy\n"
                "      dummy: '{\"a\": 1}'\n"
                "      rate: 1\n      tag: app.log\n"
                "      processors:\n        metrics:\n"
                "          - name: metrics_selector\n"
                "            metric_name: '*'\n"
                "  outputs:\n    - name: stdout\n"
                "      match: '*'\n")
        self.assertEqual(
            self._sev(self._fb_yaml(base), "F253"),
            ["medium"])
        ok = base.replace("processors:\n        metrics:",
                          "processors:\n        logs:")
        self.assertEqual(
            self._sev(self._fb_yaml(ok), "F253"), [])

    def test_f008_unlimited_retry_filesystem_no_total_limit(self):
        # F008 had no direct test (2026-12-26 01:30 audit): unlimited
        # retry on a filesystem buffer with no total cap fills the disk.
        cfg = ("[SERVICE]\n    Flush 1\n"
               "    storage.path /tmp/flb-storage\n"
               "[INPUT]\n    Name dummy\n    Tag app.log\n"
               "    storage.type filesystem\n"
               "[OUTPUT]\n    Name http\n    Match *\n"
               "    Host example.invalid\n"
               "    Retry_Limit False\n"
               "    storage.type filesystem\n")
        kind, findings = audit(cfg)
        self.assertEqual(kind, "fluent-bit")
        self.assertEqual(
            [f.severity for f in findings if f.rule == "F008"],
            ["medium"])
        capped = cfg.replace(
            "Retry_Limit False\n",
            "Retry_Limit False\n    storage.total_limit_size 1G\n")
        _, findings = audit(capped)
        self.assertEqual(
            [f for f in findings if f.rule == "F008"], [])

    def test_g001_unknown_kind_is_info_not_clean(self):
        # G001 had no direct test (2026-12-26 01:30 audit): an
        # unclassifiable config is reported, never silently clean;
        # a Fluent Operator CRD is the stronger G002 instead.
        # 2026-12-27: G001 raised info -> high. Nothing was
        # audited, so the default --fail-on high must fail CI;
        # info let an empty/wrong file pass clean.
        kind, findings = audit("hello world\nnothing here\n")
        self.assertEqual(kind, "unknown")
        self.assertEqual([(f.rule, f.severity) for f in findings],
                         [("G001", "high")])
        _, findings = audit(
            "apiVersion: fluentbit.fluent.io/v1alpha2\n"
            "kind: ClusterOutput\n")
        self.assertEqual([(f.rule, f.severity) for f in findings],
                         [("G002", "high")])

    def test_known_rules_cover_new_rules_v164(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V164", "V165", "V166", "V167",
                     "V168", "V169", "F251", "F252",
                     "F253"):
            self.assertIn(rule, KNOWN_RULES)
        # 422 rules + G001/G002.
        self.assertEqual(len(KNOWN_RULES), 515)

    def test_v169_memory_enrichment_degenerate(self):
        # 2026-12-26 02:30: ttl=0 / max_byte_size=0 pass
        # validate on 0.64.0 but can retain nothing (schema).
        base = ("sources:\n  in: {type: stdin}\n"
                "sinks:\n  out: {type: console, inputs: [in],"
                " encoding: {codec: json}}\n"
                "enrichment_tables:\n  cache:\n"
                "    type: memory\n    inputs: [in]\n    ")
        for cfg in ("ttl: 0\n", "max_byte_size: 0\n"):
            _, findings = audit(base + cfg)
            self.assertEqual(
                [f.severity for f in findings
                 if f.rule == "V169"], ["medium"], cfg)
        _, findings = audit(base + "ttl: 600\n")
        self.assertEqual(
            [f for f in findings if f.rule == "V169"], [])

    def test_v170_lua_hook_name_reference(self):
        # 2026-12-26 measured on Vector 0.64.0: hooks naming a
        # global defined in source delivers 3/3 (must not be
        # V039); an undefined name (typo / local function)
        # passes validate but startup exits 78 -> V170.
        base = ("sources: {in: {type: stdin}}\n"
                "transforms:\n  t:\n    type: lua\n"
                "    inputs: [in]\n    version: '2'\n"
                "    source: |\n"
                "      function process(event, emit)\n"
                "        emit(event)\n      end\n"
                "    hooks:\n      process: ")
        tail = ("\nsinks: {out: {type: console, inputs: [t],"
                " encoding: {codec: text}}}\n")
        _, findings = audit(base + "process" + tail)
        rules = [f.rule for f in findings]
        self.assertNotIn("V039", rules)
        self.assertNotIn("V170", rules)
        _, findings = audit(base + "proces" + tail)
        rules = [f.rule for f in findings]
        self.assertIn("V170", rules)
        self.assertNotIn("V039", rules)
        local = base.replace("function process",
                             "local function process")
        _, findings = audit(local + "process" + tail)
        self.assertIn("V170", [f.rule for f in findings])

    def test_v039_lua_named_function_without_emit(self):
        # Resolved body is still emit-checked: a named process
        # that never emits delivered 0/2 measured, so V039.
        cfg = ("sources: {in: {type: stdin}}\n"
               "transforms:\n  t:\n    type: lua\n"
               "    inputs: [in]\n    version: '2'\n"
               "    source: |\n"
               "      function process(event, emit)\n"
               "        local x = 1\n      end\n"
               "      function tick(emit) emit({}) end\n"
               "    hooks:\n      process: process\n"
               "sinks: {out: {type: console, inputs: [t],"
               " encoding: {codec: text}}}\n")
        _, findings = audit(cfg)
        v039 = [f for f in findings if f.rule == "V039"]
        self.assertEqual(len(v039), 1)
        self.assertEqual(v039[0].severity, "high")

    def test_v170_lua_timer_handler_typo(self):
        cfg = ("sources: {in: {type: stdin}}\n"
               "transforms:\n  t:\n    type: lua\n"
               "    inputs: [in]\n    version: '2'\n"
               "    source: |\n"
               "      function process(event, emit)"
               " emit(event) end\n"
               "    hooks:\n      process: process\n"
               "    timers:\n      - interval_seconds: 5\n"
               "        handler: tickk\n"
               "sinks: {out: {type: console, inputs: [t],"
               " encoding: {codec: text}}}\n")
        _, findings = audit(cfg)
        self.assertIn("V170", [f.rule for f in findings])

    def test_f254_hot_reload_timeout(self):
        # 2026-12-26 measured on Fluent Bit 5.2.2: timeout=1
        # aborts (exit 134) even idle; 2 reloads idle; 0/30
        # clean. <=5 medium, 6-15 low, 0 and >15 silent.
        def cfg(timeout, reload_on="on"):
            return ("[SERVICE]\n    flush 1\n"
                    f"    hot_reload {reload_on}\n"
                    f"    hot_reload.timeout {timeout}\n"
                    "[INPUT]\n    name dummy\n"
                    "[OUTPUT]\n    name stdout\n"
                    "    match *\n")
        for timeout, sev in (("1", "medium"), ("5", "medium"),
                             ("10", "low")):
            _, findings = audit(cfg(timeout))
            f254 = [f for f in findings if f.rule == "F254"]
            self.assertEqual(len(f254), 1, timeout)
            self.assertEqual(f254[0].severity, sev, timeout)
        for timeout in ("0", "30"):
            _, findings = audit(cfg(timeout))
            self.assertNotIn("F254",
                             [f.rule for f in findings], timeout)
        _, findings = audit(cfg("1", reload_on="off"))
        self.assertNotIn("F254", [f.rule for f in findings])

    def test_v169_ttl_wording_mentions_scan(self):
        # 2026-12-26 03:30 runtime measurement: ttl=0 entries
        # stay readable until the next expiry scan, so the
        # finding must say scan_interval, not "always misses";
        # max_byte_size=0 was a runtime-confirmed silent MISS.
        base = ("sources:\n  in: {type: stdin}\n"
                "sinks:\n  out: {type: console, inputs: [in],"
                " encoding: {codec: json}}\n"
                "enrichment_tables:\n  cache:\n"
                "    type: memory\n    inputs: [in]\n    ")
        _, findings = audit(base + "ttl: 0\n")
        v169 = [f for f in findings if f.rule == "V169"]
        self.assertEqual(len(v169), 1)
        self.assertIn("scan_interval", v169[0].detail)
        self.assertNotIn("常にミス", v169[0].detail)

    def test_fp_corpus_wildcard_inputs_no_v013(self):
        # Real-config corpus A2: wildcard inputs resolve to
        # both sources; no unconnected-source finding.
        _, findings = audit(
            "sources:\n"
            "  app_web: {type: demo_logs, format: json,"
            " interval: 1}\n"
            "  app_api: {type: demo_logs, format: json,"
            " interval: 1}\n"
            "sinks:\n"
            "  out: {type: console, inputs: [\"app_*\"],"
            " encoding: {codec: json}}\n")
        self.assertEqual(
            [f for f in findings if f.rule == "V013"], [])

    def test_fp_corpus_fb_defaults_anchor_and_env(self):
        # Real-config corpus B5/B6: Fluent Bit YAML defaults
        # anchor-merge and env: substitution must be resolved,
        # so filesystem + retry_limit false is recognised
        # (F008 fires, the retry-limit finding does not), and
        # the env contrast value still fires.
        b5 = ("defaults:\n  durable: &durable\n"
              "    storage.type: filesystem\n"
              "    retry_limit: false\n"
              "service:\n  storage.path: /var/log/flb\n"
              "pipeline:\n  inputs:\n"
              "    - name: tail\n      path: /var/log/app.log\n"
              "      tag: app\n      <<: *durable\n"
              "  outputs:\n    - name: loki\n"
              "      match: \"*\"\n"
              "      host: loki.example.com\n"
              "      <<: *durable\n")
        _, findings = audit(b5)
        rules = [f.rule for f in findings]
        self.assertIn("F008", rules)
        self.assertNotIn("F001", rules)
        b6 = ("env:\n  RETRY: \"false\"\n"
              "service:\n  storage.path: /var/log/flb\n"
              "pipeline:\n  inputs:\n"
              "    - name: tail\n      path: /var/log/app.log\n"
              "      tag: app\n"
              "      storage.type: filesystem\n"
              "  outputs:\n    - name: loki\n"
              "      match: \"*\"\n"
              "      host: loki.example.com\n"
              "      retry_limit: ${RETRY}\n")
        _, findings = audit(b6)
        self.assertNotIn("F001", [f.rule for f in findings])
        _, findings = audit(b6.replace('"false"', '"1"'))
        self.assertIn("F001", [f.rule for f in findings])


class TestSession0530Rules(unittest.TestCase):
    """2026-12-26 05:30 session: V171 lua timer interval,
    F255 unknown classic section, V061/V066 constant-false
    forms beyond the literal. Measured on Vector 0.64.0 /
    Fluent Bit 5.2.2 (see audit.py session comment)."""

    def test_v061_constant_false_forms(self):
        def cfg(cond):
            return ("sources: {in: {type: stdin}}\n"
                    "transforms:\n  f:\n    type: filter\n"
                    "    inputs: [in]\n"
                    f"    condition: '{cond}'\n"
                    "sinks: {out: {type: console, inputs: [f],"
                    " encoding: {codec: text}}}\n")
        for cond in ("false", "!true", "(false)",
                     "false || false", "true && false",
                     "1 == 2"):
            _, findings = audit(cfg(cond))
            self.assertIn("V061",
                          [f.rule for f in findings], cond)
        for cond in ("true", ".message == false",
                     "false || .flag", "1 == 1"):
            _, findings = audit(cfg(cond))
            self.assertNotIn("V061",
                             [f.rule for f in findings], cond)

    def test_v066_route_constant_false_form(self):
        cfg = ("sources: {in: {type: stdin}}\n"
               "transforms:\n  r:\n    type: route\n"
               "    inputs: [in]\n    route:\n"
               "      dead: '!true'\n"
               "sinks:\n"
               "  out: {type: console, inputs: [r.dead],"
               " encoding: {codec: text}}\n"
               "  rest: {type: console,"
               " inputs: [r._unmatched],"
               " encoding: {codec: text}}\n")
        _, findings = audit(cfg)
        self.assertIn("V066", [f.rule for f in findings])

    def _lua_cfg(self, intervals):
        timers = "".join(
            f"      - interval_seconds: {iv}\n"
            "        handler: tick\n" for iv in intervals)
        return ("sources: {in: {type: stdin}}\n"
                "transforms:\n  t:\n    type: lua\n"
                "    version: '2'\n    inputs: [in]\n"
                "    source: |\n"
                "      function process(event, emit)"
                " emit(event) end\n"
                "      function tick(emit) emit({}) end\n"
                "    hooks: {process: process}\n"
                "    timers:\n" + timers +
                "sinks: {out: {type: console, inputs: [t],"
                " encoding: {codec: text}}}\n")

    def test_v171_lua_timer_zero_and_huge(self):
        _, findings = audit(self._lua_cfg([0, 31536000]))
        v171 = [f for f in findings if f.rule == "V171"]
        self.assertEqual([f.severity for f in v171],
                         ["high", "medium"])
        # Two timers are not a duplicate key.
        self.assertNotIn("G002", [f.rule for f in findings])

    def test_v171_lua_timer_normal_silent(self):
        _, findings = audit(self._lua_cfg([5, 86400]))
        self.assertNotIn("V171", [f.rule for f in findings])
        _, findings = audit(self._lua_cfg([2592000]))
        v171 = [f for f in findings if f.rule == "V171"]
        self.assertEqual([f.severity for f in v171], ["low"])

    def test_v171_lua_timer_toml(self):
        cfg = ('[sources.in]\ntype = "stdin"\n'
               '[transforms.t]\ntype = "lua"\n'
               'version = "2"\ninputs = ["in"]\n'
               '[[transforms.t.timers]]\n'
               'interval_seconds = 0\nhandler = "tick"\n'
               '[sinks.out]\ntype = "console"\n'
               'inputs = ["t"]\n[sinks.out.encoding]\n'
               'codec = "text"\n')
        _, findings = audit(cfg)
        self.assertIn("V171", [f.rule for f in findings])

    def test_f255_unknown_classic_section(self):
        cfg = ("[SERVICE]\n    Flush 1\n"
               "[INPUT]\n    Name dummy\n    Tag app\n"
               "[STREAM_TASK]\n    Name agg\n"
               "    Exec CREATE STREAM agg AS SELECT *"
               " FROM TAG:'app';\n"
               "[OUTPT]\n    Name stdout\n    Match *\n")
        _, findings = audit(cfg)
        f255 = [f for f in findings if f.rule == "F255"]
        self.assertEqual(len(f255), 2)
        self.assertTrue(all(f.severity == "high"
                            for f in f255))

    def test_f255_streams_file_and_custom_silent(self):
        # A streams_file on its own is [STREAM_TASK] only.
        _, findings = audit(
            "[STREAM_TASK]\n    Name agg\n"
            "    Exec CREATE STREAM agg AS SELECT *"
            " FROM TAG:'app';\n")
        self.assertNotIn("F255", [f.rule for f in findings])
        # [CUSTOM] is a real section.
        _, findings = audit(
            "[INPUT]\n    Name dummy\n    Tag app\n"
            "[CUSTOM]\n    Name something\n"
            "[OUTPUT]\n    Name stdout\n    Match *\n")
        self.assertNotIn("F255", [f.rule for f in findings])

    def test_known_rules_cover_v171_f255(self):
        from logpipe_audit.audit import KNOWN_RULES
        self.assertIn("V171", KNOWN_RULES)
        self.assertIn("F255", KNOWN_RULES)


class TestSession0630Rules(unittest.TestCase):
    """F256/F257 + streams routing, measured 2026-12-26 on
    Fluent Bit 5.2.2: Flush 3600 delivered 0 in 4s, all at
    SIGTERM, 0/3 on SIGKILL; Tag app + CREATE STREAM agg
    FROM TAG:'app' + Match agg delivered 3/3 (tag-less stream
    name is the emitted tag), Match app only lost the agg
    copy silently, missing streams_file only logs errors."""

    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    def _files(self, main, streams=None):
        import tempfile
        from pathlib import Path
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        if streams is not None:
            (root / "streams.conf").write_text(streams)
        (root / "main.conf").write_text(main)
        return audit_files([str(root / "main.conf")])[1]

    _MAIN = ("[SERVICE]\n    Flush 1\n"
             "    Streams_File streams.conf\n"
             "[INPUT]\n    Name dummy\n    Tag app\n"
             "[OUTPUT]\n    Name stdout\n    Match {match}\n")
    _STREAMS = ("[STREAM_TASK]\n    Name agg\n"
                "    Exec CREATE STREAM agg AS SELECT *"
                " FROM TAG:'app';\n")

    def test_stream_consumed_tag_not_f011(self):
        findings = self._files(
            self._MAIN.format(match="agg"), self._STREAMS)
        self.assertEqual(self._sev(findings, "F011"), [])
        self.assertEqual(self._sev(findings, "F255"), [])
        self.assertEqual(self._sev(findings, "F257"), [])

    def test_stream_emitted_unmatched_medium(self):
        findings = self._files(
            self._MAIN.format(match="app"), self._STREAMS)
        self.assertEqual(self._sev(findings, "F257"), ["medium"])
        self.assertEqual(self._sev(findings, "F011"), [])

    def test_stream_emitted_and_source_unmatched_high(self):
        findings = self._files(
            self._MAIN.format(match="other"), self._STREAMS)
        self.assertEqual(self._sev(findings, "F257"), ["high"])
        self.assertEqual(self._sev(findings, "F011"), [])

    def test_stream_explicit_tag(self):
        streams = ("[STREAM_TASK]\n    Name t1\n"
                   "    Exec CREATE STREAM agg"
                   " WITH (tag='custom') AS SELECT *"
                   " FROM TAG:'app';\n")
        findings = self._files(
            self._MAIN.format(match="custom"), streams)
        self.assertEqual(self._sev(findings, "F257"), [])
        self.assertEqual(self._sev(findings, "F011"), [])

    def test_missing_streams_file_g002_and_f011_info(self):
        findings = self._files(self._MAIN.format(match="agg"))
        self.assertEqual(self._sev(findings, "G002"), ["high"])
        self.assertEqual(self._sev(findings, "F011"), ["info"])

    def test_streams_unknown_text_audit_downgrades_f011(self):
        _, findings = audit(self._MAIN.format(match="agg"))
        self.assertEqual(self._sev(findings, "F011"), ["info"])
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_inline_stream_task_still_f255(self):
        cfg = ("[SERVICE]\n    Flush 1\n"
               "[INPUT]\n    Name dummy\n    Tag app\n"
               "[STREAM_TASK]\n    Name agg\n"
               "    Exec CREATE STREAM agg AS SELECT *"
               " FROM TAG:'app';\n"
               "[OUTPUT]\n    Name stdout\n    Match agg\n")
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "F255"), ["high"])
        self.assertEqual(self._sev(findings, "F011"), ["high"])

    def test_f256_flush_thresholds(self):
        def cfg(flush, extra=""):
            return ("[SERVICE]\n    Flush " + flush + "\n" + extra
                    + "[INPUT]\n    Name dummy\n    Tag app\n"
                    "[OUTPUT]\n    Name stdout\n    Match app\n")
        _, findings = audit(cfg("3600"))
        self.assertEqual(self._sev(findings, "F256"), ["medium"])
        _, findings = audit(cfg("300"))
        self.assertEqual(self._sev(findings, "F256"), ["low"])
        _, findings = audit(cfg("60"))
        self.assertEqual(self._sev(findings, "F256"), [])
        _, findings = audit(cfg("1"))
        self.assertEqual(self._sev(findings, "F256"), [])

    def test_f256_adaptive_clamp_silent(self):
        cfg = ("[SERVICE]\n    Flush 3600\n"
               "    flush.adaptive On\n"
               "[INPUT]\n    Name dummy\n    Tag app\n"
               "[OUTPUT]\n    Name stdout\n    Match app\n")
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "F256"), [])

    def test_f256_yaml_and_placeholder(self):
        cfg = ("service:\n  flush: 3600\npipeline:\n"
               "  inputs:\n    - name: dummy\n      tag: app\n"
               "  outputs:\n    - name: stdout\n"
               "      match: app\n")
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "F256"), ["medium"])
        cfg = ("[SERVICE]\n    Flush ${FLUSH_SECS}\n"
               "[INPUT]\n    Name dummy\n    Tag app\n"
               "[OUTPUT]\n    Name stdout\n    Match app\n")
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "F256"), ["info"])

    def test_known_rules_cover_f256_f257(self):
        from logpipe_audit.audit import KNOWN_RULES
        self.assertIn("F256", KNOWN_RULES)
        self.assertIn("F257", KNOWN_RULES)


class TestF258F259(unittest.TestCase):
    """F258/F259, measured 2026-12-26 on Fluent Bit 5.2.2:
    unlimited retry + memory + Mem_Buf_Limit pauses the input
    for the whole outage; near-miss SERVICE keys are ignored."""

    def _sev(self, findings, rule):
        return [f.severity for f in findings if f.rule == rule]

    _BASE = ("[SERVICE]\n    Flush 1\n"
             "[INPUT]\n    Name tail\n    Path /var/log/app.log\n"
             "    Tag app\n    DB /tmp/tail.db\n"
             "    Mem_Buf_Limit 10M\n"
             "[OUTPUT]\n    Name http\n    Match app\n"
             "    Host example.com\n    Retry_Limit {rl}\n")

    def test_f258_unlimited_memory_limit(self):
        _, findings = audit(self._BASE.format(rl="False"))
        self.assertEqual(self._sev(findings, "F258"), ["medium"])
        _, findings = audit(self._BASE.format(rl="no_limits"))
        self.assertEqual(self._sev(findings, "F258"), ["medium"])

    def test_f258_finite_retry_silent(self):
        _, findings = audit(self._BASE.format(rl="5"))
        self.assertEqual(self._sev(findings, "F258"), [])

    def test_f258_filesystem_silent(self):
        cfg = self._BASE.format(rl="False").replace(
            "    Mem_Buf_Limit 10M\n",
            "    Mem_Buf_Limit 10M\n"
            "    storage.type filesystem\n")
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "F258"), [])

    def test_f258_no_limit_silent(self):
        cfg = self._BASE.format(rl="False").replace(
            "    Mem_Buf_Limit 10M\n", "")
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "F258"), [])

    def test_f258_unrouted_silent(self):
        cfg = self._BASE.format(rl="False").replace(
            "Match app", "Match other")
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "F258"), [])

    def test_f258_yaml(self):
        cfg = ("service:\n  flush: 1\npipeline:\n"
               "  inputs:\n    - name: tail\n"
               "      path: /var/log/app.log\n      tag: app\n"
               "      db: /tmp/tail.db\n"
               "      mem_buf_limit: 10M\n"
               "  outputs:\n    - name: http\n"
               "      match: app\n      host: example.com\n"
               "      retry_limit: false\n")
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "F258"), ["medium"])

    def test_f259_flush_interval_low(self):
        cfg = ("[SERVICE]\n    flush_interval 60\n"
               "[INPUT]\n    Name dummy\n    Tag app\n"
               "[OUTPUT]\n    Name stdout\n    Match app\n")
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "F259"), ["low"])

    def test_f259_grace_period_medium(self):
        cfg = ("[SERVICE]\n    grace_period 60\n"
               "[INPUT]\n    Name dummy\n    Tag app\n"
               "[OUTPUT]\n    Name stdout\n    Match app\n")
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "F259"), ["medium"])

    def test_f259_real_keys_silent(self):
        cfg = ("[SERVICE]\n    Flush 5\n    Grace 30\n"
               "[INPUT]\n    Name dummy\n    Tag app\n"
               "[OUTPUT]\n    Name stdout\n    Match app\n")
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "F259"), [])

    def test_known_rules_cover_f258_f259(self):
        from logpipe_audit.audit import KNOWN_RULES
        self.assertIn("F258", KNOWN_RULES)
        self.assertIn("F259", KNOWN_RULES)


class TestSession0830YamlStructure(unittest.TestCase):
    """2026-12-26 08:30: YAML stream_processor / unknown sections.

    Measured on Fluent Bit 5.2.2: top-level stream_processor:
    delivers; streams: and pipeline streams:/customs: abort;
    unknown top-level mapping sections warn-and-ignore with
    --dry-run exit 0, list/scalar/empty/nested abort.
    """

    def _sev(self, findings, rule):
        return [f.severity for f in findings if f.rule == rule]

    _SP = ("service:\n  flush: 1\n"
           "stream_processor:\n"
           "  - name: agg\n"
           "    exec: \"CREATE STREAM agg AS SELECT * "
           "FROM TAG:'app';\"\n"
           "pipeline:\n"
           "  inputs:\n    - name: dummy\n      tag: app\n"
           "  outputs:\n    - name: stdout\n"
           "      match: {match}\n")

    def test_stream_processor_consumed_tag_no_f011(self):
        _, findings = audit(self._SP.format(match="agg"))
        self.assertEqual(self._sev(findings, "F011"), [])
        self.assertEqual(self._sev(findings, "F257"), [])

    def test_stream_processor_unrouted_emitted_f257(self):
        _, findings = audit(self._SP.format(match="app"))
        self.assertEqual(self._sev(findings, "F011"), [])
        self.assertEqual(self._sev(findings, "F257"), ["medium"])

    _BASE = ("service:\n  flush: 1\n{extra}"
             "pipeline:\n"
             "  inputs:\n    - name: dummy\n      tag: app\n"
             "  outputs:\n    - name: stdout\n"
             "      match: '*'\n")

    def test_f260_near_miss_section_medium(self):
        _, findings = audit(self._BASE.format(
            extra="servce:\n  flush: 3600\n"))
        self.assertEqual(self._sev(findings, "F260"), ["medium"])

    def test_f260_generic_section_low(self):
        _, findings = audit(self._BASE.format(
            extra="foo:\n  bar: baz\n"))
        self.assertEqual(self._sev(findings, "F260"), ["low"])

    def test_f260_known_sections_silent(self):
        _, findings = audit(self._BASE.format(
            extra="env:\n  FOO: bar\ndefaults:\n  x: 1\n"))
        self.assertEqual(self._sev(findings, "F260"), [])
        self.assertEqual(self._sev(findings, "G002"), [])

    def test_g002_unknown_top_list(self):
        _, findings = audit(self._BASE.format(
            extra="streams:\n  - name: agg\n    exec: x\n"))
        self.assertEqual(self._sev(findings, "G002"), ["high"])
        self.assertEqual(self._sev(findings, "F260"), [])

    def test_g002_unknown_top_scalar_and_empty(self):
        for extra in ("foo: bar\n", "foo:\n"):
            _, findings = audit(self._BASE.format(extra=extra))
            self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_g002_unknown_top_nested(self):
        _, findings = audit(self._BASE.format(
            extra="streams:\n  agg:\n    exec: x\n"))
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_g002_pipeline_streams_no_phantom(self):
        cfg = ("service:\n  flush: 1\npipeline:\n"
               "  inputs:\n    - name: dummy\n      tag: app\n"
               "  streams:\n    - name: agg\n      exec: x\n"
               "  outputs:\n    - name: stdout\n"
               "      match: '*'\n")
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "G002"), ["high"])
        # The streams item must not become a phantom INPUT.
        self.assertEqual(
            [f for f in findings if "agg" in f.component], [])

    def test_g002_pipeline_customs(self):
        cfg = ("service:\n  flush: 1\npipeline:\n"
               "  inputs:\n    - name: dummy\n      tag: app\n"
               "  outputs:\n    - name: stdout\n"
               "      match: '*'\n"
               "  customs:\n    - name: myplugin\n")
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_known_rules_cover_f260(self):
        from logpipe_audit.audit import KNOWN_RULES
        self.assertIn("F260", KNOWN_RULES)
        self.assertEqual(len(KNOWN_RULES), 515)


class TestSession20261226_0930Rules(unittest.TestCase):
    def _sev(self, findings, rule):
        return [f.severity for f in findings if f.rule == rule]

    _PIPE = ("pipeline:\n"
             "  inputs:\n    - name: dummy\n      tag: app\n{inp}"
             "  outputs:\n    - name: stdout\n"
             "      match: '*'\n")

    def test_f261_unreferenced_defaults_anchor_high(self):
        cfg = ("service:\n  flush: 1\n"
               "defaults:\n  durable: &durable\n"
               "    storage.type: filesystem\n"
               + self._PIPE.format(inp=""))
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "F261"), ["high"])

    def test_f261_referenced_defaults_anchor_silent(self):
        cfg = ("service:\n  flush: 1\n  storage.path: /tmp/s\n"
               "defaults:\n  durable: &durable\n"
               "    storage.type: filesystem\n"
               "pipeline:\n"
               "  inputs:\n    - name: dummy\n"
               "      <<: *durable\n      tag: app\n"
               "  outputs:\n    - name: stdout\n"
               "      match: '*'\n")
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "F261"), [])

    def test_f261_scalar_anchor_medium(self):
        cfg = ("defaults:\n  limit: &limit 10M\n"
               + self._PIPE.format(inp=""))
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "F261"), ["medium"])

    def test_f261_generic_anchor_medium(self):
        cfg = ("defaults:\n  common: &common\n"
               "    mem_buf_limit: 10M\n"
               + self._PIPE.format(inp=""))
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "F261"), ["medium"])

    _MS = ("pipeline:\n"
           "  inputs:\n    - name: node_exporter_metrics\n"
           "      tag: metrics\n"
           "      processors:\n        metrics:\n"
           "          - name: metrics_selector\n"
           "            action: {action}\n"
           "{extra}"
           "            metric_name: /^node_cpu.*/\n"
           "  outputs:\n    - name: stdout\n"
           "      match: metrics\n")

    def test_f262_action_typo_high(self):
        _, findings = audit(self._MS.format(action="includ", extra=""))
        self.assertEqual(self._sev(findings, "F262"), ["high"])

    def test_f262_operation_type_typo_high(self):
        _, findings = audit(self._MS.format(
            action="include",
            extra="            operation_type: regex_match\n"))
        self.assertEqual(self._sev(findings, "F262"), ["high"])

    def test_f262_valid_values_silent(self):
        for action, extra in (
                ("include", ""),
                ("Exclude", ""),
                ("INCLUDE",
                 "            operation_type: prefix_match\n"),
                ("exclude",
                 "            operation_type: SubString\n")):
            _, findings = audit(self._MS.format(
                action=action, extra=extra))
            self.assertEqual(self._sev(findings, "F262"), [],
                             (action, extra))

    def test_f262_placeholder_silent(self):
        _, findings = audit(self._MS.format(
            action="${ACTION}", extra=""))
        self.assertEqual(self._sev(findings, "F262"), [])

    _MEMRB = ("pipeline:\n"
              "  inputs:\n    - name: dummy\n      tag: app\n"
              "      storage.type: memrb\n{inp}"
              "  outputs:\n    - name: http\n"
              "      match: {match}\n"
              "      host: example.com\n"
              "      retry_limit: {retry}\n")

    def test_f263_memrb_unlimited_retry_high(self):
        _, findings = audit(self._MEMRB.format(
            inp="", match="app", retry="false"))
        self.assertEqual(self._sev(findings, "F263"), ["high"])
        # memrb has its own ring size: no F002 pause wording.
        self.assertEqual(self._sev(findings, "F002"), [])

    def test_f263_finite_retry_silent(self):
        _, findings = audit(self._MEMRB.format(
            inp="      mem_buf_limit: 10M\n",
            match="app", retry="5"))
        self.assertEqual(self._sev(findings, "F263"), [])

    def test_f263_unrouted_output_silent(self):
        _, findings = audit(self._MEMRB.format(
            inp="", match="other", retry="no_limits"))
        self.assertEqual(self._sev(findings, "F263"), [])

    def test_known_rules_cover_f263(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("F261", "F262", "F263", "F264", "F265",
                     "F266", "F267", "V172"):
            self.assertIn(rule, KNOWN_RULES)
        self.assertEqual(len(KNOWN_RULES), 515)


class TestSession20261226_1030Rules(unittest.TestCase):
    def _sev(self, findings, rule):
        return [f.severity for f in findings if f.rule == rule]

    _GREP = ("[INPUT]\n    Name dummy\n    Tag app\n"
             "[FILTER]\n    Name grep\n    Match app\n"
             "    Logical_Op {op}\n"
             "    Regex level error\n"
             "    Regex service api\n"
             "[OUTPUT]\n    Name stdout\n    Match app\n")

    def test_f264_logical_op_typo_high(self):
        for op in ("andd", "xor"):
            _, findings = audit(self._GREP.format(op=op))
            self.assertEqual(self._sev(findings, "F264"),
                             ["high"], op)

    def test_f264_valid_ops_silent(self):
        for op in ("and", "AND", "And", "or", "OR", "legacy",
                   "${OP}"):
            _, findings = audit(self._GREP.format(op=op))
            self.assertEqual(self._sev(findings, "F264"), [], op)

    def test_f264_yaml_form(self):
        cfg = ("pipeline:\n  inputs:\n    - name: dummy\n"
               "      tag: app\n  filters:\n"
               "    - name: grep\n      match: app\n"
               "      logical_op: andd\n"
               "      regex: level error\n"
               "  outputs:\n    - name: stdout\n"
               "      match: app\n")
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "F264"), ["high"])

    _MODIFY = ("[INPUT]\n    Name dummy\n    Tag app\n"
               "[FILTER]\n    Name modify\n    Match app\n"
               "    Condition {cond}\n"
               "    Remove secret\n"
               "[OUTPUT]\n    Name stdout\n    Match app\n")

    def test_f265_condition_typo_medium(self):
        _, findings = audit(
            self._MODIFY.format(cond="Key_exist secret"))
        self.assertEqual(self._sev(findings, "F265"),
                         ["medium"])

    def test_f265_valid_conditions_silent(self):
        for cond in ("Key_exists secret", "key_exists secret",
                     "KEY_EXISTS secret",
                     "Key_does_not_exist secret",
                     "Key_value_equals level error",
                     "A_key_matches level err.*",
                     "Matching_keys_have_matching_values "
                     "level level"):
            _, findings = audit(self._MODIFY.format(cond=cond))
            self.assertEqual(self._sev(findings, "F265"), [],
                             cond)

    _CM = ("pipeline:\n  inputs:\n    - name: dummy\n"
           "      tag: app\n      processors:\n"
           "        logs:\n"
           "          - name: content_modifier\n"
           "{body}"
           "  outputs:\n    - name: stdout\n"
           "      match: app\n")

    def test_f251_convert_valid_silent(self):
        cfg = self._CM.format(body=(
            "            action: convert\n"
            "            key: count\n"
            "            converted_type: int\n"))
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "F251"), [])

    def test_f251_context_typo_medium(self):
        for ctx in ("attribute", "log_body",
                    "span_attributes", "resource_attributes"):
            cfg = self._CM.format(body=(
                "            action: delete\n"
                f"            context: {ctx}\n"
                "            key: secret\n"))
            _, findings = audit(cfg)
            self.assertEqual(self._sev(findings, "F251"),
                             ["medium"], ctx)

    def test_f251_valid_contexts_silent(self):
        for ctx in ("attributes", "body", "BODY", "metadata",
                    "otel_resource_attributes",
                    "otel_scope_attributes",
                    "otel_log_attributes"):
            cfg = self._CM.format(body=(
                "            action: delete\n"
                f"            context: {ctx}\n"
                "            key: secret\n"))
            _, findings = audit(cfg)
            self.assertEqual(self._sev(findings, "F251"), [],
                             ctx)

    def test_f251_scope_context_key_mismatch(self):
        cfg = self._CM.format(body=(
            "            action: delete\n"
            "            context: otel_scope_name\n"
            "            key: secret\n"))
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "F251"),
                         ["medium"])
        cfg = self._CM.format(body=(
            "            action: upsert\n"
            "            context: otel_scope_version\n"
            "            key: version\n"
            "            value: v1\n"))
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "F251"), [])

    def test_f251_converted_type_typo_and_missing(self):
        for body in (
                "            action: convert\n"
                "            key: count\n"
                "            converted_type: float\n",
                "            action: convert\n"
                "            key: count\n"):
            _, findings = audit(self._CM.format(body=body))
            self.assertEqual(self._sev(findings, "F251"),
                             ["medium"], body)

    def test_f262_context_typo_high(self):
        cfg = ("pipeline:\n  inputs:\n"
               "    - name: node_exporter_metrics\n"
               "      tag: metrics\n"
               "      processors:\n        metrics:\n"
               "          - name: metrics_selector\n"
               "            context: delete_label\n"
               "            label: name stdout.0\n"
               "  outputs:\n    - name: stdout\n"
               "      match: metrics\n")
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "F262"), ["high"])

    def test_f262_valid_context_silent(self):
        for ctx in ("delete_label_value",
                    "DELETE_LABEL_VALUE", "metric_name",
                    "METRIC_NAME"):
            cfg = ("pipeline:\n  inputs:\n"
                   "    - name: node_exporter_metrics\n"
                   "      tag: metrics\n"
                   "      processors:\n        metrics:\n"
                   "          - name: metrics_selector\n"
                   f"            context: {ctx}\n"
                   "            action: include\n"
                   "            metric_name: /^node_cpu.*/\n"
                   "  outputs:\n    - name: stdout\n"
                   "      match: metrics\n")
            _, findings = audit(cfg)
            self.assertEqual(self._sev(findings, "F262"), [],
                             ctx)

    _KAFKA = ("sources:\n  in:\n    type: stdin\n"
              "sinks:\n  k:\n    type: kafka\n"
              "    inputs: [in]\n"
              "    bootstrap_servers: 127.0.0.1:9092\n"
              "    topic: logs\n"
              "    encoding:\n      codec: json\n"
              "{ack}"
              "    librdkafka_options:\n"
              "      acks: \"0\"\n")

    def test_v020_acks0_with_ack_enabled_high(self):
        cfg = self._KAFKA.format(ack=(
            "    acknowledgements:\n      enabled: true\n"))
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "V020"),
                         ["high"])

    def test_v020_acks0_without_ack_medium(self):
        _, findings = audit(self._KAFKA.format(ack=""))
        self.assertEqual(self._sev(findings, "V020"),
                         ["medium"])


class TestSession20261226_1130Rules(unittest.TestCase):
    def _sev(self, findings, rule):
        return [f.severity for f in findings if f.rule == rule]

    _SQL = ("pipeline:\n  inputs:\n    - name: dummy\n"
            "      tag: app\n      processors:\n"
            "        logs:\n          - name: sql\n"
            "{body}"
            "  outputs:\n    - name: stdout\n"
            "      match: '*'\n")

    def test_f266_missing_semicolon_and_query(self):
        for body in (
                '            query: "SELECT message '
                'FROM STREAM"\n',
                ""):
            _, findings = audit(self._SQL.format(body=body))
            self.assertEqual(self._sev(findings, "F266"),
                             ["medium"], body)

    def test_f266_semicolon_silent(self):
        _, findings = audit(self._SQL.format(body=(
            '            query: "SELECT message, level '
            'FROM STREAM WHERE level = \'error\';"\n')))
        self.assertEqual(self._sev(findings, "F266"), [])

    _SAMP = ("pipeline:\n  inputs:\n"
             "    - name: opentelemetry\n"
             "      processors:\n        traces:\n"
             "          - name: sampling\n{body}"
             "  outputs:\n    - name: stdout\n"
             "      match: '*'\n")

    def test_f267_type_typo_and_missing(self):
        for body in ("            type: probabilistc\n",
                     "            type: head\n",
                     "            sampling_settings:\n"
                     "              sampling_percentage: 10\n"):
            _, findings = audit(self._SAMP.format(body=body))
            self.assertEqual(self._sev(findings, "F267"),
                             ["medium"], body)
            # F056 must not assume a probabilistic default
            self.assertEqual(self._sev(findings, "F056"), [],
                             body)

    def test_f267_valid_types_silent(self):
        for body in (
                "            type: probabilistic\n"
                "            sampling_settings:\n"
                "              sampling_percentage: 10\n",
                "            type: Probabilistic\n"
                "            sampling_settings:\n"
                "              sampling_percentage: 10\n",
                "            type: tail\n"
                "            conditions:\n"
                "              - type: status_code\n"
                "                status_codes: [ERROR]\n"):
            _, findings = audit(self._SAMP.format(body=body))
            self.assertEqual(self._sev(findings, "F267"), [],
                             body)

    def _cm(self, signal, context, key="secret"):
        cfg = ("pipeline:\n  inputs:\n    - name: dummy\n"
               "      tag: app\n      processors:\n"
               f"        {signal}:\n"
               "          - name: content_modifier\n"
               "            action: delete\n"
               f"            context: {context}\n"
               f"            key: {key}\n"
               "  outputs:\n    - name: stdout\n"
               "      match: '*'\n")
        return audit(cfg)[1]

    def test_f251_traces_contexts(self):
        for ctx in ("span_name", "span_kind", "span_status",
                    "span_attributes", "SPAN_ATTRIBUTES"):
            self.assertEqual(
                self._sev(self._cm("traces", ctx), "F251"),
                [], ctx)
        for ctx in ("attributes", "body", "metadata",
                    "otel_scope_name", "span_attribute"):
            self.assertEqual(
                self._sev(self._cm("traces", ctx), "F251"),
                ["medium"], ctx)

    def test_f251_metrics_contexts(self):
        for ctx in ("attributes", "name",
                    "otel_resource_attributes",
                    "otel_scope_attributes", "ATTRIBUTES"):
            self.assertEqual(
                self._sev(self._cm("metrics", ctx), "F251"),
                [], ctx)
        for ctx in ("metadata", "otel_scope_version",
                    "otel_log_attributes", "span_attributes",
                    "body", "value"):
            self.assertEqual(
                self._sev(self._cm("metrics", ctx), "F251"),
                ["medium"], ctx)
        # metrics otel_scope_name requires key: name
        self.assertEqual(
            self._sev(self._cm("metrics", "otel_scope_name"),
                      "F251"), ["medium"])
        self.assertEqual(
            self._sev(self._cm("metrics", "otel_scope_name",
                               key="name"), "F251"), [])

    _TAG = ("sources:\n  in: {type: stdin}\n"
            "transforms:\n  limit:\n"
            "    type: tag_cardinality_limit\n"
            "    inputs: [in]\n    mode: exact\n__BODY__"
            "sinks:\n  out:\n    type: console\n"
            "    inputs: [limit]\n"
            "    encoding: {codec: json}\n")

    def _tagcfg(self, body):
        return self._TAG.replace("__BODY__", body)

    def test_v172_max_tracked_keys_zero_high(self):
        _, findings = audit(self._tagcfg(body=(
            "    value_limit: 2\n"
            "    max_tracked_keys: 0\n"
            "    limit_exceeded_action: drop_event\n")))
        self.assertEqual(self._sev(findings, "V172"),
                         ["high"])

    def test_v172_max_tracked_keys_tiny_medium(self):
        for n in (1, 2):
            _, findings = audit(self._tagcfg(body=(
                "    value_limit: 100\n"
                f"    max_tracked_keys: {n}\n")))
            self.assertEqual(self._sev(findings, "V172"),
                             ["medium"], n)

    def test_v172_normal_and_placeholder(self):
        _, findings = audit(self._tagcfg(body=(
            "    value_limit: 100\n"
            "    max_tracked_keys: 50\n")))
        self.assertEqual(self._sev(findings, "V172"), [])
        _, findings = audit(self._tagcfg(body=(
            "    value_limit: 100\n"
            "    max_tracked_keys: ${MAX_KEYS}\n")))
        self.assertEqual(self._sev(findings, "V172"),
                         ["info"])

    def test_v038_value_limit_zero_drop_tag_high(self):
        for action in ("    limit_exceeded_action: "
                       "drop_tag\n", ""):
            _, findings = audit(self._tagcfg(body=(
                "    value_limit: 0\n" + action)))
            self.assertEqual(self._sev(findings, "V038"),
                             ["high"], action)

    def test_v038_per_tag_small_drop_event(self):
        _, findings = audit(self._tagcfg(body=(
            "    value_limit: 100\n"
            "    limit_exceeded_action: drop_event\n"
            "    per_tag_limits:\n      host:\n"
            "        mode: limit_override\n"
            "        value_limit: 2\n")))
        # top-level 100/drop_event is medium, per-tag 2 high
        self.assertEqual(sorted(self._sev(findings, "V038")),
                         ["high", "medium"])

    def test_v038_per_tag_excluded_silent(self):
        _, findings = audit(self._tagcfg(body=(
            "    value_limit: 100\n"
            "    limit_exceeded_action: drop_tag\n"
            "    per_tag_limits:\n      host:\n"
            "        mode: excluded\n")))
        self.assertEqual(self._sev(findings, "V038"), [])

class TestSession20261226_1230Rules(unittest.TestCase):
    def _sev(self, findings, rule):
        return [f.severity for f in findings if f.rule == rule]

    _TAIL = ("pipeline:\n  inputs:\n    - name: dummy\n"
             "      tag: app\n      processors:\n"
             "        logs:\n          - name: sampling\n"
             "            type: tail\n{body}"
             "  outputs:\n    - name: stdout\n"
             "      match: app\n")

    def _tail(self, cond):
        return self._TAIL.format(body=(
            "            conditions:\n" + cond))

    def test_f268_unknown_and_missing_type(self):
        for cond in ("              - type: rate_limiting\n"
                     "                spans_per_second: 1\n",
                     "              - status_codes: [ERROR]\n"):
            _, findings = audit(self._tail(cond))
            self.assertEqual(self._sev(findings, "F268"),
                             ["medium"], cond)

    def test_f268_status_code_shapes(self):
        for codes in ("[500]", '["500"]', "500", "[]",
                      "[STATUS_CODE_ERROR]"):
            _, findings = audit(self._tail(
                "              - type: status_code\n"
                f"                status_codes: {codes}\n"))
            self.assertEqual(self._sev(findings, "F268"),
                             ["medium"], codes)
        _, findings = audit(self._tail(
            "              - type: status_code\n"))
        self.assertEqual(self._sev(findings, "F268"), ["medium"])

    def test_f268_latency_threshold_ms_spelling(self):
        _, findings = audit(self._tail(
            "              - type: latency\n"
            "                threshold_ms: 1000\n"))
        self.assertEqual(self._sev(findings, "F268"), ["medium"])

    def test_f268_attribute_shapes(self):
        bad = (
            "              - type: string_attribute\n"
            "                key: level\n"
            "                values: [error]\n"
            "                match_type: exact\n",
            "              - type: string_attribute\n"
            "                values: [error]\n",
            "              - type: numeric_attribute\n"
            "                key: status\n"
            "                match_type: exists\n",
            "              - type: numeric_attribute\n"
            "                key: status\n"
            "                min_value: 599\n"
            "                max_value: 400\n",
            "              - type: boolean_attribute\n"
            "                key: flag\n",
            "              - type: span_count\n"
            "                min_spans: 1\n",
            "              - type: trace_state\n",
        )
        for cond in bad:
            _, findings = audit(self._tail(cond))
            self.assertEqual(self._sev(findings, "F268"),
                             ["medium"], cond)

    def test_f268_valid_conditions_silent(self):
        cond = (
            "              - type: status_code\n"
            "                status_codes: [ERROR, ok]\n"
            "              - type: latency\n"
            "                threshold_ms_high: 1000\n"
            "              - type: string_attribute\n"
            "                key: level\n"
            "                values: [err.*]\n"
            "                match_type: regex\n"
            "              - type: numeric_attribute\n"
            "                key: status\n"
            "                min_value: 500\n"
            "                max_value: 500\n"
            "                match_type: strict\n"
            "              - type: boolean_attribute\n"
            "                key: flag\n"
            "                value: true\n"
            "              - type: span_count\n"
            "                min_spans: 1\n"
            "                max_spans: 10\n"
            "              - type: trace_state\n"
            "                values: [\"vendor=sampled\"]\n")
        _, findings = audit(self._tail(cond))
        self.assertEqual(self._sev(findings, "F268"), [])

    def test_f268_probabilistic_silent(self):
        cfg = self._TAIL.format(body=(
            "            sampling_settings:\n"
            "              sampling_percentage: 10\n"))
        cfg = cfg.replace("type: tail", "type: probabilistic")
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "F268"), [])

    _VEC = ("[sources.in]\ntype = \"stdin\"\n"
            "[transforms.t]\ntype = \"{ttype}\"\n"
            "inputs = [\"in\"]\n{body}"
            "[sinks.out]\ntype = \"console\"\n"
            "inputs = [\"t\"]\nencoding.codec = \"json\"\n")

    def test_v173_ratio_percent_medium(self):
        _, findings = audit(self._VEC.format(
            ttype="sample", body="ratio = 13.0\n"))
        self.assertEqual(self._sev(findings, "V173"), ["medium"])

    def test_v173_rate_or_ratio_one_low(self):
        for body in ("rate = 1\n", "ratio = 1.0\n"):
            _, findings = audit(self._VEC.format(
                ttype="sample", body=body))
            self.assertEqual(self._sev(findings, "V173"),
                             ["low"], body)

    def test_v173_normal_silent(self):
        for body in ("rate = 100\n", "ratio = 0.13\n"):
            _, findings = audit(self._VEC.format(
                ttype="sample", body=body))
            self.assertEqual(self._sev(findings, "V173"),
                             [], body)

    def test_v174_interval_extremes(self):
        cases = (("interval_ms = 0\n", ["medium"]),
                 ("interval_ms = 3600000\n", ["medium"]),
                 ("interval_ms = 600000\n", ["low"]),
                 ("interval_ms = 10\n", ["low"]),
                 ("interval_ms = 10000\n", []),
                 ("interval_ms = 60000\n", []))
        for body, sev in cases:
            _, findings = audit(self._VEC.format(
                ttype="aggregate", body=body))
            self.assertEqual(self._sev(findings, "V174"),
                             sev, body)

    def test_known_rules_cover_1230(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("F268", "V173", "V174"):
            self.assertIn(rule, KNOWN_RULES)
        self.assertEqual(len(KNOWN_RULES), 515)


class TestSession20261226_1330Rules(unittest.TestCase):
    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    _FB = ("pipeline:\n"
           "  inputs:\n"
           "    - name: dummy\n"
           "      dummy: '{{\"message\":\"hi\"}}'\n"
           "      rate: 20\n"
           "      samples: 3\n"
           "  outputs:\n"
           "    - name: stdout\n"
           "      match: '*'\n"
           "      processors:\n"
           "        {signal}:\n"
           "{body}")

    def _sampling(self, body):
        return self._FB.format(signal="logs", body=body)

    def test_f269_wrong_type_keys(self):
        cases = (
            "          - name: sampling\n"
            "            type: probabilistic\n"
            "            sampling_settings:\n"
            "              decision_wait: 1s\n",
            "          - name: sampling\n"
            "            type: tail\n"
            "            sampling_settings:\n"
            "              sampling_percentage: 50\n"
            "            conditions:\n"
            "              - type: status_code\n"
            "                status_codes: [ERROR]\n",
            "          - name: sampling\n"
            "            type: tail\n"
            "            sampling_settings:\n"
            "              num_traces: 100\n"
            "            conditions:\n"
            "              - type: status_code\n"
            "                status_codes: [ERROR]\n",
        )
        for cfg in cases:
            _, findings = audit(self._sampling(cfg))
            self.assertEqual(self._sev(findings, "F269"),
                             ["medium"], cfg)

    def test_f269_empty_settings_and_bad_bool(self):
        cases = (
            "          - name: sampling\n"
            "            type: probabilistic\n"
            "            sampling_settings:\n",
            "          - name: sampling\n"
            "            type: probabilistic\n"
            "            debug: maybe\n"
            "            sampling_settings:\n"
            "              sampling_percentage: 50\n",
            "          - name: sampling\n"
            "            type: tail\n"
            "            sampling_settings:\n"
            "              legacy_reconcile: maybe\n"
            "            conditions:\n"
            "              - type: status_code\n"
            "                status_codes: [ERROR]\n",
        )
        for cfg in cases:
            _, findings = audit(self._sampling(cfg))
            self.assertEqual(self._sev(findings, "F269"),
                             ["medium"], cfg)

    def test_f269_valid_silent(self):
        cases = (
            "          - name: sampling\n"
            "            type: probabilistic\n"
            "            sampling_settings:\n"
            "              sampling_percentage: 50\n",
            "          - name: sampling\n"
            "            type: tail\n"
            "            sampling_settings:\n"
            "              decision_wait: 2s\n"
            "              max_traces: 1000\n"
            "              legacy_reconcile: true\n"
            "            conditions:\n"
            "              - type: status_code\n"
            "                status_codes: [ERROR]\n",
            "          - name: sampling\n"
            "            type: probabilistic\n",
        )
        for cfg in cases:
            _, findings = audit(self._sampling(cfg))
            self.assertEqual(self._sev(findings, "F269"),
                             [], cfg)

    def _ctd(self, body):
        return self._FB.format(
            signal="metrics",
            body="          - name: cumulative_to_delta\n"
            + body)

    def test_f270_invalid_values(self):
        cases = (
            "            initial_value: kept\n",
            "            initial_value: preserve\n",
            "            drop_first: maybe\n",
            "            drop_on_reset: maybe\n",
            "            max_series: -1\n",
            "            max_staleness: -5\n",
        )
        for body in cases:
            _, findings = audit(self._ctd(body))
            self.assertEqual(self._sev(findings, "F270"),
                             ["medium"], body)

    def test_f270_both_initial_and_drop_first_low(self):
        _, findings = audit(self._ctd(
            "            initial_value: keep\n"
            "            drop_first: true\n"))
        self.assertEqual(self._sev(findings, "F270"), ["low"])

    def test_f270_valid_silent(self):
        cases = (
            "",
            "            initial_value: auto\n",
            "            initial_value: Keep\n",
            "            initial_value: drop\n"
            "            drop_on_reset: off\n"
            "            max_series: 1000\n"
            "            max_staleness: 3600\n",
            "            drop_first: false\n",
        )
        for body in cases:
            _, findings = audit(self._ctd(body))
            self.assertEqual(self._sev(findings, "F270"),
                             [], body)

    _VEC = ("[sources.in]\ntype = \"stdin\"\n"
            "[transforms.t]\ntype = \"sample\"\n"
            "inputs = [\"in\"]\n{body}"
            "[sinks.out]\ntype = \"console\"\n"
            "inputs = [\"t\"]\nencoding.codec = \"json\"\n")

    def test_v175_key_field_template_and_low_card(self):
        cases = (
            "ratio = 0.1\nkey_field = \"{{ level }}\"\n",
            "ratio = 0.1\nkey_field = \"level\"\n",
            "rate = 10\nkey_field = \"service\"\n",
        )
        for body in cases:
            _, findings = audit(self._VEC.format(body=body))
            self.assertEqual(self._sev(findings, "V175"),
                             ["medium"], body)

    def test_v175_valid_silent(self):
        cases = (
            "ratio = 0.1\nkey_field = \"transaction_id\"\n",
            "ratio = 0.1\n",
            "ratio = 1.0\nkey_field = \"level\"\n",
        )
        for body in cases:
            _, findings = audit(self._VEC.format(body=body))
            self.assertEqual(self._sev(findings, "V175"),
                             [], body)

    def test_v176_group_by_bare_low(self):
        _, findings = audit(self._VEC.format(
            body="ratio = 0.1\ngroup_by = \"service\"\n"))
        self.assertEqual(self._sev(findings, "V176"), ["low"])
        _, findings = audit(self._VEC.format(
            body="ratio = 0.1\n"
                 "group_by = \"{{ service }}\"\n"))
        self.assertEqual(self._sev(findings, "V176"), [])

    def test_known_rules_cover_1330(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("F269", "F270", "V175", "V176"):
            self.assertIn(rule, KNOWN_RULES)
        self.assertEqual(len(KNOWN_RULES), 515)


class TestSession20261226_1430Rules(unittest.TestCase):
    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    _FB = ("pipeline:\n"
           "  inputs:\n"
           "    - name: dummy\n"
           "      dummy: '{{\"message\":\"hi\"}}'\n"
           "      rate: 20\n"
           "      samples: 3\n"
           "      processors:\n"
           "        {signal}:\n"
           "{body}"
           "  outputs:\n"
           "    - name: stdout\n"
           "      match: '*'\n")

    def test_f271_signal_mismatch(self):
        cases = (
            ("logs", "          - name: sampling\n"
                     "            type: probabilistic\n"
                     "            sampling_settings:\n"
                     "              sampling_percentage: 0\n"),
            ("logs", "          - name: cumulative_to_delta\n"),
            ("logs", "          - name: metrics_selector\n"
                     "            metric_name: ['*']\n"
                     "            action: exclude\n"),
            ("traces", "          - name: labels\n"
                       "            insert: \"env prod\"\n"),
        )
        for signal, body in cases:
            _, findings = audit(self._FB.format(
                signal=signal, body=body))
            self.assertEqual(self._sev(findings, "F271"),
                             ["medium"], body)

    def test_f271_correct_signal_silent(self):
        cases = (
            ("traces", "          - name: sampling\n"
                       "            type: probabilistic\n"
                       "            sampling_settings:\n"
                       "              sampling_percentage: 50\n"),
            ("metrics", "          - name: cumulative_to_delta\n"),
            ("metrics", "          - name: labels\n"
                        "            insert: \"env prod\"\n"),
            ("logs", "          - name: content_modifier\n"),
        )
        for signal, body in cases:
            _, findings = audit(self._FB.format(
                signal=signal, body=body))
            self.assertEqual(self._sev(findings, "F271"),
                             [], body)

    def test_f272_labels_bad_forms(self):
        cases = (
            "          - name: labels\n"
            "            insert: ['env prod']\n",
            "          - name: labels\n"
            "            update: \"env\"\n",
            "          - name: labels\n"
            "            insert:\n"
            "              - key: env\n"
            "                value: prod\n",
        )
        for body in cases:
            _, findings = audit(self._FB.format(
                signal="metrics", body=body))
            self.assertEqual(self._sev(findings, "F272"),
                             ["medium"], body)

    def test_f272_labels_valid_silent(self):
        cases = (
            "          - name: labels\n"
            "            insert: \"env prod\"\n",
            "          - name: labels\n"
            "            delete: ['env']\n",
            "          - name: labels\n"
            "            hash: ['env']\n",
            "          - name: labels\n",
        )
        for body in cases:
            _, findings = audit(self._FB.format(
                signal="metrics", body=body))
            self.assertEqual(self._sev(findings, "F272"),
                             [], body)

    _VEC = ("[sources.in]\ntype = \"stdin\"\n"
            "[transforms.t]\ntype = \"sample\"\n"
            "inputs = [\"in\"]\n{body}"
            "[sinks.out]\ntype = \"console\"\n"
            "inputs = [\"t\"]\nencoding.codec = \"json\"\n")

    def test_v177_field_template_spelling(self):
        cases = (
            "ratio = 0.01\n"
            "ratio_field = \"{{ sample_ratio }}\"\n",
            "rate = 100\nrate_field = \"{{ rf }}\"\n",
        )
        for body in cases:
            _, findings = audit(self._VEC.format(body=body))
            self.assertEqual(self._sev(findings, "V177"),
                             ["medium"], body)

    def test_v177_bare_and_dot_silent(self):
        cases = (
            "ratio = 0.01\nratio_field = \"sample_ratio\"\n",
            "ratio = 0.01\nratio_field = \".sample_ratio\"\n",
            "rate = 100\nrate_field = \"rf\"\n",
        )
        for body in cases:
            _, findings = audit(self._VEC.format(body=body))
            self.assertEqual(self._sev(findings, "V177"),
                             [], body)

    _CHAIN = ("[sources.in]\ntype = \"stdin\"\n"
              "[transforms.a]\ntype = \"sample\"\n"
              "inputs = [\"in\"]\n{up}"
              "[transforms.b]\ntype = \"sample\"\n"
              "inputs = [\"a\"]\n{down}"
              "[sinks.out]\ntype = \"console\"\n"
              "inputs = [\"b\"]\n"
              "encoding.codec = \"json\"\n")

    def test_v178_sample_rate_collision(self):
        _, findings = audit(self._CHAIN.format(
            up="rate = 10\n",
            down="ratio = 0.01\n"
                 "ratio_field = \"sample_rate\"\n"))
        self.assertEqual(self._sev(findings, "V178"),
                         ["medium"])

    def test_v178_no_collision_silent(self):
        cases = (
            # upstream in ratio mode writes a valid ratio
            ("ratio = 0.1\n",
             "ratio = 0.01\nratio_field = \"sample_rate\"\n"),
            # annotation disabled upstream
            ("rate = 10\nsample_rate_key = \"\"\n",
             "ratio = 0.01\nratio_field = \"sample_rate\"\n"),
            # renamed annotation
            ("rate = 10\nsample_rate_key = \"sr\"\n",
             "ratio = 0.01\nratio_field = \"sample_rate\"\n"),
            # unrelated field
            ("rate = 10\n",
             "ratio = 0.01\nratio_field = \"tenant_ratio\"\n"),
        )
        for up, down in cases:
            _, findings = audit(self._CHAIN.format(
                up=up, down=down))
            self.assertEqual(self._sev(findings, "V178"),
                             [], up + down)

    def test_known_rules_cover_1430(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("F271", "F272", "V177", "V178"):
            self.assertIn(rule, KNOWN_RULES)
        self.assertEqual(len(KNOWN_RULES), 515)


class TestSession20261226_1530Rules(unittest.TestCase):
    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    _VEC = ("[sources.in]\ntype = \"stdin\"\n"
            "[transforms.t]\ntype = \"reduce\"\n"
            "inputs = [\"in\"]\n{body}"
            "[sinks.out]\ntype = \"console\"\n"
            "inputs = [\"t\"]\nencoding.codec = \"json\"\n")

    def test_v179_flush_period_zero_panics(self):
        _, findings = audit(self._VEC.format(
            body="flush_period_ms = 0\n"))
        self.assertEqual(self._sev(findings, "V179"), ["high"])

    def test_v179_flush_period_huge(self):
        _, findings = audit(self._VEC.format(
            body="expire_after_ms = 1000\n"
                 "flush_period_ms = 3600000\n"))
        self.assertEqual(self._sev(findings, "V179"),
                         ["medium"])
        _, findings = audit(self._VEC.format(
            body="flush_period_ms = 120000\n"))
        self.assertEqual(self._sev(findings, "V179"), ["low"])

    def test_v179_zero_window_immediate(self):
        for body in ("expire_after_ms = 0\n",
                     "end_every_period_ms = 0\n"):
            _, findings = audit(self._VEC.format(body=body))
            self.assertEqual(self._sev(findings, "V179"),
                             ["low"], body)

    def test_v179_normal_silent(self):
        for body in ("expire_after_ms = 5000\n",
                     "flush_period_ms = 1000\n"
                     "expire_after_ms = 5000\n",
                     "max_events = 10\n"):
            _, findings = audit(self._VEC.format(body=body))
            self.assertEqual(self._sev(findings, "V179"),
                             [], body)

    def test_v180_merge_key_near_miss(self):
        for body, sev in (
                ('merge_strategies.mesage = "concat"\n',
                 "medium"),
                ('merge_strategies = { mesage = "concat" }\n',
                 "medium"),
                ('merge_strategies.mesag = "concat"\n',
                 "low")):
            _, findings = audit(self._VEC.format(body=body))
            self.assertEqual(self._sev(findings, "V180"),
                             [sev], body)

    def test_v180_correct_and_unrelated_silent(self):
        for body in ('merge_strategies.message = "concat"\n',
                     'merge_strategies.".message" = "concat"\n',
                     'merge_strategies.duration = "sum"\n',
                     'merge_strategies.msg = "concat"\n'):
            _, findings = audit(self._VEC.format(body=body))
            self.assertEqual(self._sev(findings, "V180"),
                             [], body)

    _FB_SYS = ("pipeline:\n  inputs:\n"
               "    - name: systemd\n      tag: host.*\n"
               "{opts}"
               "      processors:\n        logs:\n"
               "          - name: journald_otel\n"
               "  outputs:\n    - name: stdout\n"
               "      match: '*'\n")

    def test_f273_systemd_rename_journald_otel(self):
        _, findings = audit(self._FB_SYS.format(
            opts="      lowercase: true\n"))
        self.assertEqual(self._sev(findings, "F273"),
                         ["high"])
        _, findings = audit(self._FB_SYS.format(
            opts="      strip_underscores: true\n"))
        self.assertEqual(self._sev(findings, "F273"),
                         ["medium"])

    def test_f273_no_rename_silent(self):
        for opts in ("", "      lowercase: false\n",
                     "      strip_underscores: off\n"):
            _, findings = audit(self._FB_SYS.format(
                opts=opts))
            self.assertEqual(self._sev(findings, "F273"),
                             [], opts)

    def test_f274_python_named_group(self):
        cases = (
            "pipeline:\n  inputs:\n    - name: dummy\n"
            "      dummy: '{\"msg\":\"hi\"}'\n"
            "      tag: app.log\n  filters:\n"
            "    - name: grep\n      match: '*'\n"
            "      regex: 'msg ^(?P<word>\\w+)'\n"
            "  outputs:\n    - name: stdout\n"
            "      match: '*'\n",
            "pipeline:\n  inputs:\n    - name: dummy\n"
            "      dummy: '{\"msg\":\"hi\"}'\n"
            "      tag: app.log\n      processors:\n"
            "        logs:\n"
            "          - name: content_modifier\n"
            "            action: extract\n"
            "            key: msg\n"
            "            pattern: '^(?P<word>\\w+)'\n"
            "  outputs:\n    - name: stdout\n"
            "      match: '*'\n",
        )
        for cfg in cases:
            _, findings = audit(cfg)
            self.assertEqual(self._sev(findings, "F274"),
                             ["medium"], cfg)

    def test_f274_oniguruma_silent(self):
        cfg = ("pipeline:\n  inputs:\n    - name: dummy\n"
               "      dummy: '{\"msg\":\"hi\"}'\n"
               "      tag: app.log\n  filters:\n"
               "    - name: grep\n      match: '*'\n"
               "      regex: 'msg ^(?<word>\\w+)'\n"
               "  outputs:\n    - name: stdout\n"
               "      match: '*'\n")
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "F274"), [])

    def test_known_rules_cover_1530(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("F273", "F274", "V179", "V180"):
            self.assertIn(rule, KNOWN_RULES)
        self.assertEqual(len(KNOWN_RULES), 515)


class TestSession20261226_1630Rules(unittest.TestCase):
    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    _REDUCE = ("[sources.in]\ntype = \"stdin\"\n"
               "[transforms.t]\ntype = \"reduce\"\n"
               "inputs = [\"in\"]\n{body}"
               "[sinks.out]\ntype = \"console\"\n"
               "inputs = [\"t\"]\nencoding.codec = \"json\"\n")

    def test_v181_huge_caps(self):
        for body, sev in (
                ("max_events = 1000000000\n", "medium"),
                ("end_every_period_ms = 31536000000\n",
                 "medium"),
                ("max_events = 100000\n", "low"),
                ("end_every_period_ms = 900000\n", "low")):
            _, findings = audit(self._REDUCE.format(body=body))
            self.assertEqual(self._sev(findings, "V181"),
                             [sev], body)
            self.assertEqual(self._sev(findings, "V009"), [], body)

    def test_v181_real_cap_silent(self):
        for body in ("max_events = 1000\n",
                     "max_events = 1000000000\n"
                     "end_every_period_ms = 60000\n",
                     "end_every_period_ms = 31536000000\n"
                     "max_events = 10\n",
                     "expire_after_ms = 5000\n"):
            _, findings = audit(self._REDUCE.format(body=body))
            self.assertEqual(self._sev(findings, "V181"),
                             [], body)

    _EC2 = ("[sources.in]\ntype = \"stdin\"\n"
            "[transforms.t]\ntype = \"aws_ec2_metadata\"\n"
            "inputs = [\"in\"]\n{body}"
            "[sinks.out]\ntype = \"console\"\n"
            "inputs = [\"t\"]\nencoding.codec = \"json\"\n")

    def test_v182_fields(self):
        for body, sev in (
                ("fields = []\n", ["high"]),
                ('fields = ["instance_id"]\n', ["medium"]),
                ('fields = ["instance-idd"]\n', ["medium"]),
                ('fields = ["datacenter"]\n', ["low"]),
                ('fields = ["instance-id", "region"]\n', []),
                ("", [])):
            _, findings = audit(self._EC2.format(body=body))
            self.assertEqual(self._sev(findings, "V182"),
                             sev, body)

    def test_v183_delay_huge(self):
        tmpl = ("[sources.in]\ntype = \"stdin\"\n"
                "[transforms.t]\ntype = \"delay\"\n"
                "inputs = [\"in\"]\ndelay_ms = {ms}\n"
                "[sinks.out]\ntype = \"console\"\n"
                "inputs = [\"t\"]\nencoding.codec = \"json\"\n")
        for ms, sev in ((86400000, ["medium"]),
                        (3600000, ["medium"]),
                        (300000, ["low"]),
                        (60000, [])):
            _, findings = audit(tmpl.format(ms=ms))
            self.assertEqual(self._sev(findings, "V183"),
                             sev, ms)

    _FB275 = ("pipeline:\n  inputs:\n"
              "    - name: systemd\n      tag: host.*\n"
              "      lowercase: true\n  filters:\n"
              "    - name: grep\n      match: 'host.*'\n"
              "{filt}"
              "  outputs:\n    - name: stdout\n"
              "      match: '*'\n")

    def test_f275_downstream_uppercase_ref(self):
        _, findings = audit(self._FB275.format(
            filt="      regex: _SYSTEMD_UNIT sshd\n"))
        self.assertEqual(self._sev(findings, "F275"), ["high"])
        _, findings = audit(self._FB275.format(
            filt="      exclude: MESSAGE error\n"))
        self.assertEqual(self._sev(findings, "F275"),
                         ["medium"])
        _, findings = audit(self._FB275.format(
            filt="      regex: _systemd_unit sshd\n"))
        self.assertEqual(self._sev(findings, "F275"), [])

    def test_f275_rewrite_tag_ref(self):
        cfg = ("pipeline:\n  inputs:\n"
               "    - name: systemd\n      tag: host.*\n"
               "      strip_underscores: true\n  filters:\n"
               "    - name: rewrite_tag\n"
               "      match: 'host.*'\n"
               "      rule: $_SYSTEMD_UNIT sshd alert false\n"
               "  outputs:\n    - name: stdout\n"
               "      match: '*'\n")
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "F275"), ["high"])

    _FB_PROC = ("pipeline:\n  inputs:\n"
                "    - name: dummy\n"
                "      dummy: '{{\"msg\":\"hi\"}}'\n"
                "      tag: app.log\n      processors:\n"
                "        logs:\n{procs}"
                "  outputs:\n    - name: stdout\n"
                "      match: '*'\n")

    def test_f276_literal_yes_convert_boolean(self):
        procs = ("          - name: content_modifier\n"
                 "            action: upsert\n"
                 "            key: flag\n"
                 "            value: \"yes\"\n"
                 "          - name: content_modifier\n"
                 "            action: convert\n"
                 "            key: flag\n"
                 "            converted_type: boolean\n")
        _, findings = audit(self._FB_PROC.format(procs=procs))
        self.assertEqual(self._sev(findings, "F276"),
                         ["medium"])
        procs_true = procs.replace('"yes"', '"true"')
        _, findings = audit(self._FB_PROC.format(
            procs=procs_true))
        self.assertEqual(self._sev(findings, "F276"), [])

    def test_f277_otel_before_envelope(self):
        before = ("          - name: content_modifier\n"
                  "            context: otel_resource_attributes\n"
                  "            action: upsert\n"
                  "            key: service.name\n"
                  "            value: myapp\n"
                  "          - name: opentelemetry_envelope\n")
        _, findings = audit(self._FB_PROC.format(procs=before))
        self.assertEqual(self._sev(findings, "F277"),
                         ["medium"])
        after = ("          - name: opentelemetry_envelope\n"
                 "          - name: content_modifier\n"
                 "            context: otel_resource_attributes\n"
                 "            action: upsert\n"
                 "            key: service.name\n"
                 "            value: myapp\n")
        _, findings = audit(self._FB_PROC.format(procs=after))
        self.assertEqual(self._sev(findings, "F277"), [])

    def test_known_rules_cover_1630(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V181", "V182", "V183",
                     "F275", "F276", "F277"):
            self.assertIn(rule, KNOWN_RULES)
        self.assertEqual(len(KNOWN_RULES), 515)


class TestSession20261226_1730Rules(unittest.TestCase):
    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    _FILTER = ("[sources.in]\ntype = \"stdin\"\n"
               "[transforms.f]\ntype = \"filter\"\n"
               "inputs = [\"in\"]\ncondition = '{cond}'\n"
               "[sinks.out]\ntype = \"console\"\n"
               "inputs = [\"f\"]\nencoding.codec = \"json\"\n")

    def test_v184_contradictory_filter(self):
        for cond, sev in (
                ('.level == "error" && .level == "info"',
                 ["high"]),
                ('.level == "error" && .level != "error"',
                 ["high"]),
                ('.level == "error" || .level == "info"', []),
                ('.level == "error" && .service == "api"', []),
                ('.level == "error"', [])):
            _, findings = audit(self._FILTER.format(cond=cond))
            self.assertEqual(self._sev(findings, "V184"),
                             sev, cond)

    def test_v185_contradictory_route_branch(self):
        tmpl = ("[sources.in]\ntype = \"stdin\"\n"
                "[transforms.r]\ntype = \"route\"\n"
                "inputs = [\"in\"]\n{extra}"
                "[transforms.r.route]\n"
                "errs = '.level == \"error\" && "
                ".level == \"info\"'\n"
                "[sinks.out]\ntype = \"console\"\n"
                "inputs = [\"r.errs\"]\n"
                "encoding.codec = \"json\"\n")
        _, findings = audit(tmpl.format(extra=""))
        self.assertEqual(self._sev(findings, "V185"), ["medium"])
        _, findings = audit(tmpl.format(
            extra="reroute_unmatched = false\n"))
        self.assertEqual(self._sev(findings, "V185"), ["high"])

    _FB_MOD = ("pipeline:\n  inputs:\n"
               "    - name: dummy\n"
               "      dummy: 'log=m'\n"
               "      tag: app.log\n  filters:\n"
               "    - name: modify\n      match: '*'\n"
               "{body}"
               "  outputs:\n    - name: stdout\n"
               "      match: '*'\n")

    def test_f278_contradictory_conditions(self):
        body = ("      condition: [Key_exists level, "
                "Key_does_not_exist level]\n"
                "      remove: debug_payload\n")
        _, findings = audit(self._FB_MOD.format(body=body))
        self.assertEqual(self._sev(findings, "F278"), ["medium"])
        body = ("      condition: Key_exists level\n"
                "      remove: debug_payload\n")
        _, findings = audit(self._FB_MOD.format(body=body))
        self.assertEqual(self._sev(findings, "F278"), [])

    def test_f279_dead_rename_after_set(self):
        body = ("      set: message unknown\n"
                "      rename: log message\n")
        _, findings = audit(self._FB_MOD.format(body=body))
        self.assertEqual(self._sev(findings, "F279"), ["medium"])
        body = ("      rename: log message\n"
                "      set: level info\n")
        _, findings = audit(self._FB_MOD.format(body=body))
        self.assertEqual(self._sev(findings, "F279"), [])
        body = ("      set: message unknown\n"
                "      hard_rename: log message\n")
        _, findings = audit(self._FB_MOD.format(body=body))
        self.assertEqual(self._sev(findings, "F279"), [])

    _FB_PROC = ("pipeline:\n  inputs:\n"
                "    - name: dummy\n"
                "      dummy: 'msg=hi'\n"
                "      tag: app.log\n      processors:\n"
                "        logs:\n{procs}"
                "  outputs:\n    - name: stdout\n"
                "      match: '*'\n")

    def test_f280_delete_then_hash_and_dup_insert(self):
        procs = ("          - name: content_modifier\n"
                 "            action: delete\n"
                 "            key: user_email\n"
                 "          - name: content_modifier\n"
                 "            action: hash\n"
                 "            key: user_email\n")
        _, findings = audit(self._FB_PROC.format(procs=procs))
        self.assertEqual(self._sev(findings, "F280"), ["medium"])
        procs = ("          - name: content_modifier\n"
                 "            action: insert\n"
                 "            key: service_name\n"
                 "            value: checkout\n"
                 "          - name: content_modifier\n"
                 "            action: insert\n"
                 "            key: service_name\n"
                 "            value: billing\n")
        _, findings = audit(self._FB_PROC.format(procs=procs))
        self.assertEqual(self._sev(findings, "F280"), ["low"])
        procs = ("          - name: content_modifier\n"
                 "            action: hash\n"
                 "            key: user_email\n"
                 "          - name: content_modifier\n"
                 "            action: delete\n"
                 "            key: user_email\n")
        _, findings = audit(self._FB_PROC.format(procs=procs))
        self.assertEqual(self._sev(findings, "F280"), [])

    def test_f281_lua_return_codes(self):
        tmpl = ("pipeline:\n  inputs:\n"
                "    - name: dummy\n"
                "      dummy: 'msg=hi'\n"
                "      tag: app.log\n  filters:\n"
                "    - name: lua\n      match: '*'\n"
                "      call: enrich\n      code: |\n"
                "        function enrich(tag, timestamp, record)\n"
                "{body}"
                "        end\n"
                "  outputs:\n    - name: stdout\n"
                "      match: '*'\n")
        body = ("          record[\"service\"] = \"checkout\"\n"
                "          return 0, timestamp, record\n")
        _, findings = audit(tmpl.format(body=body))
        self.assertEqual(self._sev(findings, "F281"), ["medium"])
        body = ("          record[\"service\"] = \"checkout\"\n"
                "          return 2, timestamp, record\n")
        _, findings = audit(tmpl.format(body=body))
        self.assertEqual(self._sev(findings, "F281"), [])
        body = "          return -1, timestamp, record\n"
        _, findings = audit(tmpl.format(body=body))
        self.assertEqual(self._sev(findings, "F281"), ["high"])
        body = ("          if record[\"level\"] == \"debug\" then\n"
                "            return -1, timestamp, record\n"
                "          end\n"
                "          return 0, timestamp, record\n")
        _, findings = audit(tmpl.format(body=body))
        self.assertEqual(self._sev(findings, "F281"), [])

    def test_known_rules_cover_1730(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V184", "V185", "F278", "F279",
                     "F280", "F281"):
            self.assertIn(rule, KNOWN_RULES)
        self.assertEqual(len(KNOWN_RULES), 515)


class TestSession1830(unittest.TestCase):
    def _sev(self, findings, rule):
        return [f.severity for f in findings if f.rule == rule]

    _LTM = ("[sources.in]\ntype = \"stdin\"\n"
            "[transforms.r]\ntype = \"remap\"\n"
            "inputs = [\"in\"]\n"
            "source = '.bytes_out = 1'\n"
            "[transforms.m]\ntype = \"log_to_metric\"\n"
            "inputs = [\"r\"]\n"
            "[[transforms.m.metrics]]\n"
            "type = \"counter\"\nfield = \"{field}\"\n"
            "name = \"bytes_total\"\n"
            "increment_by_value = {inc}\n"
            "[sinks.out]\ntype = \"console\"\n"
            "inputs = [\"m\"]\nencoding.codec = \"json\"\n")

    def test_v186_log_to_metric_field_typo(self):
        _, findings = audit(self._LTM.format(
            field="bytes_outt", inc="true"))
        self.assertEqual(self._sev(findings, "V186"),
                         ["medium"])
        _, findings = audit(self._LTM.format(
            field="bytes_out", inc="true"))
        self.assertEqual(self._sev(findings, "V186"), [])
        _, findings = audit(self._LTM.format(
            field="bytes_outt", inc="false"))
        self.assertEqual(self._sev(findings, "V186"), [])
        _, findings = audit(self._LTM.format(
            field="payload_field", inc="true"))
        self.assertEqual(self._sev(findings, "V186"), [])

    _AWS = ("[sources.in]\ntype = \"stdin\"\n"
            "[transforms.meta]\n"
            "type = \"aws_ec2_metadata\"\n"
            "inputs = [\"in\"]\n{fields}"
            "[transforms.f]\ntype = \"filter\"\n"
            "inputs = [\"meta\"]\ncondition = '{cond}'\n"
            "[sinks.out]\ntype = \"console\"\n"
            "inputs = [\"f\"]\nencoding.codec = \"json\"\n")

    def test_v187_ec2_downstream_ref(self):
        fields = 'fields = ["instance-id"]\n'
        _, findings = audit(self._AWS.format(
            fields=fields,
            cond='.instance_id == "i-1"'))
        self.assertEqual(self._sev(findings, "V187"),
                         ["high"])
        _, findings = audit(self._AWS.format(
            fields=fields, cond='.region == "ap"'))
        self.assertEqual(self._sev(findings, "V187"),
                         ["high"])
        _, findings = audit(self._AWS.format(
            fields=fields,
            cond='.\"instance-id\" == "i-1"'))
        self.assertEqual(self._sev(findings, "V187"), [])
        _, findings = audit(self._AWS.format(
            fields="", cond='.region == "ap"'))
        self.assertEqual(self._sev(findings, "V187"), [])
        _, findings = audit(self._AWS.format(
            fields="", cond='.instance_id == "i-1"'))
        self.assertEqual(self._sev(findings, "V187"),
                         ["high"])

    _FB = ("pipeline:\n  inputs:\n"
           "    - name: dummy\n      dummy: 'log=m'\n"
           "      tag: app.log\n  filters:\n{body}"
           "  outputs:\n    - name: {out}\n"
           "      match: '*'\n")

    def test_f282_record_modifier_field_ref(self):
        body = ("    - name: record_modifier\n"
                "      match: '*'\n"
                "      record: 'service svc-${service_name}'\n")
        _, findings = audit(self._FB.format(body=body,
                                            out="stdout"))
        self.assertEqual(self._sev(findings, "F282"),
                         ["medium"])
        body = ("    - name: record_modifier\n"
                "      match: '*'\n"
                "      record: 'service $service_name'\n")
        _, findings = audit(self._FB.format(body=body,
                                            out="stdout"))
        self.assertEqual(self._sev(findings, "F282"),
                         ["medium"])
        body = ("    - name: record_modifier\n"
                "      match: '*'\n"
                "      record: 'host ${HOSTNAME}'\n")
        _, findings = audit(self._FB.format(body=body,
                                            out="stdout"))
        self.assertEqual(self._sev(findings, "F282"), [])

    def test_f283_multiline_key_renamed_away(self):
        body = ("    - name: modify\n      match: '*'\n"
                "      rename: 'log message'\n"
                "    - name: multiline\n      match: '*'\n"
                "      multiline.parser: mlp\n"
                "      multiline.key_content: log\n")
        _, findings = audit(self._FB.format(body=body,
                                            out="stdout"))
        self.assertEqual(self._sev(findings, "F283"),
                         ["medium"])
        body = body.replace("key_content: log",
                            "key_content: message")
        _, findings = audit(self._FB.format(body=body,
                                            out="stdout"))
        self.assertEqual(self._sev(findings, "F283"), [])
        body = ("    - name: modify\n      match: '*'\n"
                "      rename: 'log message'\n"
                "    - name: multiline\n      match: '*'\n"
                "      multiline.parser: mlp\n")
        _, findings = audit(self._FB.format(body=body,
                                            out="stdout"))
        self.assertEqual(self._sev(findings, "F283"),
                         ["medium"])

    def test_f284_otel_without_envelope(self):
        tmpl = ("pipeline:\n  inputs:\n"
                "    - name: dummy\n"
                "      dummy: 'msg=hi'\n"
                "      tag: app.log\n"
                "      processors:\n        logs:\n"
                "{procs}"
                "  outputs:\n    - name: {out}\n"
                "      match: '*'\n")
        procs = ("          - name: content_modifier\n"
                 "            action: upsert\n"
                 "            context: "
                 "otel_resource_attributes\n"
                 "            key: service.name\n"
                 "            value: checkout\n")
        _, findings = audit(tmpl.format(procs=procs,
                                        out="stdout"))
        self.assertEqual(self._sev(findings, "F284"),
                         ["low"])
        _, findings = audit(tmpl.format(
            procs=procs, out="opentelemetry"))
        self.assertEqual(self._sev(findings, "F284"), [])
        procs_env = ("          - name: "
                     "opentelemetry_envelope\n" + procs)
        _, findings = audit(tmpl.format(procs=procs_env,
                                        out="stdout"))
        self.assertEqual(self._sev(findings, "F284"), [])

    def test_known_rules_cover_1830(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V186", "V187", "F282", "F283", "F284"):
            self.assertIn(rule, KNOWN_RULES)
        self.assertEqual(len(KNOWN_RULES), 515)


class TestSession1930(unittest.TestCase):
    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    _VEC = ("sources:\n  in:\n    type: stdin\n"
            "    decoding:\n      codec: json\n"
            "transforms:\n  tag:\n    type: remap\n"
            "    inputs: [in]\n"
            "    source: |\n"
            "      .level = \"error\"\n"
            "      .service = .svc{extra}\n"
            "{body}"
            "sinks:\n  out:\n    type: console\n"
            "    inputs: [{sink_in}]\n"
            "    encoding:\n      codec: json\n")

    def test_v188_condition_near_miss(self):
        body = ("  f:\n    type: filter\n"
                "    inputs: [tag]\n"
                "    condition: '.levle == \"error\"'\n")
        _, findings = audit(self._VEC.format(
            extra="", body=body, sink_in="f"))
        self.assertEqual(self._sev(findings, "V188"), ["high"])
        _, findings = audit(self._VEC.format(
            extra="", body=body.replace("levle", "level"),
            sink_in="f"))
        self.assertEqual(self._sev(findings, "V188"), [])
        body = ("  r:\n    type: route\n"
                "    inputs: [tag]\n"
                "    route:\n"
                "      errors: '.levle == \"error\"'\n")
        _, findings = audit(self._VEC.format(
            extra="", body=body, sink_in="r.errors"))
        self.assertEqual(self._sev(findings, "V188"),
                         ["medium"])
        body = ("  w:\n    type: window\n"
                "    inputs: [tag]\n"
                "    flush_when: '.levle == \"error\"'\n"
                "    num_events_before: 5\n")
        _, findings = audit(self._VEC.format(
            extra="", body=body, sink_in="w"))
        self.assertEqual(self._sev(findings, "V188"), ["high"])
        body = ("  f:\n    type: filter\n"
                "    inputs: [tag]\n"
                "    condition: '.level == \"error\"'\n")
        _, findings = audit(self._VEC.format(
            extra="\n      del(.level)", body=body,
            sink_in="f"))
        self.assertEqual(self._sev(findings, "V188"), ["high"])

    def test_v189_reduce_group_by_near_miss(self):
        body = ("  red:\n    type: reduce\n"
                "    inputs: [tag]\n"
                "    group_by: [servcie]\n"
                "    flush_period_ms: 2000\n")
        _, findings = audit(self._VEC.format(
            extra="", body=body, sink_in="red"))
        self.assertEqual(self._sev(findings, "V189"),
                         ["medium"])
        _, findings = audit(self._VEC.format(
            extra="", body=body.replace("servcie", "service"),
            sink_in="red"))
        self.assertEqual(self._sev(findings, "V189"), [])

    _FB = ("pipeline:\n  inputs:\n"
           "    - name: dummy\n      dummy: 'log=m'\n"
           "      tag: app.log\n  filters:\n{body}"
           "  outputs:\n    - name: stdout\n"
           "      match: '*'\n")

    def test_f285_condition_renamed_away(self):
        body = ("    - name: modify\n      match: '*'\n"
                "      rename: 'level lvl'\n"
                "    - name: modify\n      match: '*'\n"
                "      condition: "
                "'Key_value_equals level error'\n"
                "      set: 'alert yes'\n")
        _, findings = audit(self._FB.format(body=body))
        self.assertEqual(self._sev(findings, "F285"),
                         ["medium"])
        _, findings = audit(self._FB.format(
            body=body.replace("equals level", "equals lvl")))
        self.assertEqual(self._sev(findings, "F285"), [])
        # Same filter: Condition runs before the rules.
        body = ("    - name: modify\n      match: '*'\n"
                "      rename: 'level lvl'\n"
                "      condition: "
                "'Key_value_equals level error'\n"
                "      set: 'alert yes'\n")
        _, findings = audit(self._FB.format(body=body))
        self.assertEqual(self._sev(findings, "F285"), [])

    def test_f286_grep_key_near_miss(self):
        body = ("    - name: modify\n      match: '*'\n"
                "      set: 'level error'\n"
                "    - name: grep\n      match: '*'\n"
                "      regex: 'levle error'\n")
        _, findings = audit(self._FB.format(body=body))
        self.assertEqual(self._sev(findings, "F286"), ["high"])
        _, findings = audit(self._FB.format(
            body=body.replace("levle", "level")))
        self.assertEqual(self._sev(findings, "F286"), [])
        body = body.replace("regex:", "exclude:")
        _, findings = audit(self._FB.format(body=body))
        self.assertEqual(self._sev(findings, "F286"),
                         ["medium"])

    def test_known_rules_cover_1930(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V188", "V189", "F285", "F286"):
            self.assertIn(rule, KNOWN_RULES)
        self.assertEqual(len(KNOWN_RULES), 515)


class TestSession2030(unittest.TestCase):
    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    _VEC = ("sources:\n  in:\n    type: stdin\n"
            "    decoding:\n      codec: json\n"
            "transforms:\n  tag:\n    type: remap\n"
            "    inputs: [in]\n"
            "    source: |\n"
            "      .level = \"error\"\n"
            "      .service = .svc{extra}\n"
            "{body}"
            "sinks:\n  out:\n    type: console\n"
            "    inputs: [{sink_in}]\n"
            "    encoding:\n      codec: json\n")

    def test_v190_dedupe_match_near_miss(self):
        body = ("  dd:\n    type: dedupe\n"
                "    inputs: [tag]\n"
                "    fields:\n"
                "      match: [servcie]\n")
        _, findings = audit(self._VEC.format(
            extra="", body=body, sink_in="dd"))
        self.assertEqual(self._sev(findings, "V190"), ["high"])
        _, findings = audit(self._VEC.format(
            extra="", body=body.replace("servcie", "service"),
            sink_in="dd"))
        self.assertEqual(self._sev(findings, "V190"), [])
        body = body.replace("[servcie]", "[service, servcie]")
        _, findings = audit(self._VEC.format(
            extra="", body=body, sink_in="dd"))
        self.assertEqual(self._sev(findings, "V190"),
                         ["medium"])

    def test_v191_throttle_key_field_near_miss(self):
        body = ("  th:\n    type: throttle\n"
                "    inputs: [tag]\n"
                "    threshold: 1\n"
                "    window_secs: 60\n"
                "    key_field: '{{ levle }}'\n")
        _, findings = audit(self._VEC.format(
            extra="", body=body, sink_in="th"))
        self.assertEqual(self._sev(findings, "V191"),
                         ["medium"])
        _, findings = audit(self._VEC.format(
            extra="", body=body.replace("levle", "level"),
            sink_in="th"))
        self.assertEqual(self._sev(findings, "V191"), [])

    _FB = ("pipeline:\n  inputs:\n"
           "    - name: dummy\n      dummy: 'log=m'\n"
           "      tag: app.log\n  filters:\n{body}"
           "  outputs:\n    - name: stdout\n"
           "      match: '*'\n")

    def test_f287_condition_near_miss(self):
        body = ("    - name: modify\n      match: '*'\n"
                "      set: 'level error'\n"
                "    - name: modify\n      match: '*'\n"
                "      condition: "
                "'Key_value_equals levle error'\n"
                "      set: 'alert yes'\n")
        _, findings = audit(self._FB.format(body=body))
        self.assertEqual(self._sev(findings, "F287"),
                         ["medium"])
        _, findings = audit(self._FB.format(
            body=body.replace("equals levle", "equals level")))
        self.assertEqual(self._sev(findings, "F287"), [])

    def test_f288_whitelist_near_miss(self):
        body = ("    - name: modify\n      match: '*'\n"
                "      set: 'level error'\n"
                "    - name: record_modifier\n"
                "      match: '*'\n"
                "      whitelist_key: levle\n")
        _, findings = audit(self._FB.format(body=body))
        self.assertEqual(self._sev(findings, "F288"), ["high"])
        _, findings = audit(self._FB.format(
            body=body.replace("levle", "level")))
        self.assertEqual(self._sev(findings, "F288"), [])
        body += "      whitelist_key: message\n"
        _, findings = audit(self._FB.format(body=body))
        self.assertEqual(self._sev(findings, "F288"),
                         ["medium"])

    def test_known_rules_cover_2030(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V190", "V191", "F287", "F288"):
            self.assertIn(rule, KNOWN_RULES)
        self.assertEqual(len(KNOWN_RULES), 515)


class TestSession2130Dec26(unittest.TestCase):
    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    _VEC = ("sources:\n  in:\n    type: stdin\n"
            "    decoding:\n      codec: json\n"
            "transforms:\n  tag:\n    type: remap\n"
            "    inputs: [in]\n"
            "    source: |\n"
            "      .level = \"error\"\n"
            "      .service = .svc{extra}\n"
            "{body}"
            "sinks:\n  out:\n    type: console\n"
            "    inputs: [{sink_in}]\n"
            "    encoding:\n      codec: json\n")

    def test_v192_exclusive_route_near_miss(self):
        body = ("  er:\n    type: exclusive_route\n"
                "    inputs: [tag]\n"
                "    routes:\n"
                "      - name: errs\n"
                "        condition: '.levle == \"error\"'\n")
        _, findings = audit(self._VEC.format(
            extra="", body=body, sink_in="er.errs"))
        self.assertEqual(self._sev(findings, "V192"), ["high"])
        _, findings = audit(self._VEC.format(
            extra="", body=body, sink_in="er._unmatched"))
        self.assertEqual(self._sev(findings, "V192"),
                         ["medium"])
        _, findings = audit(self._VEC.format(
            extra="", body=body.replace("levle", "level"),
            sink_in="er.errs"))
        self.assertEqual(self._sev(findings, "V192"), [])

    def test_v193_remap_del_near_miss(self):
        _, findings = audit(self._VEC.format(
            extra="\n      del(.levle)", body="",
            sink_in="tag"))
        self.assertEqual(self._sev(findings, "V193"),
                         ["medium"])
        _, findings = audit(self._VEC.format(
            extra="\n      del(.level)", body="",
            sink_in="tag"))
        self.assertEqual(self._sev(findings, "V193"), [])

    _FB = ("pipeline:\n  inputs:\n"
           "    - name: dummy\n      dummy: 'log=m'\n"
           "      tag: app.log\n  filters:\n{body}"
           "  outputs:\n    - name: stdout\n"
           "      match: '*'\n")

    def test_f289_modify_remove_rename_near_miss(self):
        body = ("    - name: modify\n      match: '*'\n"
                "      set: 'level error'\n"
                "    - name: modify\n      match: '*'\n"
                "      remove: levle\n")
        _, findings = audit(self._FB.format(body=body))
        self.assertEqual(self._sev(findings, "F289"),
                         ["medium"])
        _, findings = audit(self._FB.format(
            body=body.replace("remove: levle",
                              "remove: level")))
        self.assertEqual(self._sev(findings, "F289"), [])
        body = body.replace("remove: levle",
                            "rename: 'levle lvl'")
        _, findings = audit(self._FB.format(body=body))
        self.assertEqual(self._sev(findings, "F289"),
                         ["medium"])

    def test_f290_lua_call_undefined(self):
        body = ("    - name: lua\n      match: '*'\n"
                "      code: |\n"
                "        function cb(tag, timestamp, record)\n"
                "            return 1, timestamp, record\n"
                "        end\n"
                "      call: cb_typo\n")
        _, findings = audit(self._FB.format(body=body))
        self.assertEqual(self._sev(findings, "F290"), ["high"])
        _, findings = audit(self._FB.format(
            body=body.replace("cb_typo", "cb")))
        self.assertEqual(self._sev(findings, "F290"), [])

    def test_known_rules_cover_2130(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V192", "V193", "F289", "F290"):
            self.assertIn(rule, KNOWN_RULES)
        self.assertEqual(len(KNOWN_RULES), 515)


class TestSession2230Dec26(unittest.TestCase):
    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    _VEC = ("sources:\n  in:\n    type: stdin\n"
            "    decoding:\n      codec: json\n"
            "transforms:\n  tag:\n    type: remap\n"
            "    inputs: [in]\n"
            "    source: '.level = .lvl'\n"
            "{body}"
            "sinks:\n  out:\n    type: console\n"
            "    inputs: [dd]\n"
            "    encoding:\n      codec: json\n")

    def test_v194_dedupe_ignore_near_miss(self):
        body = ("  dd:\n    type: dedupe\n"
                "    inputs: [tag]\n"
                "    fields:\n"
                "      ignore: [timestamp, lvl, levle]\n")
        _, findings = audit(self._VEC.format(body=body))
        self.assertEqual(self._sev(findings, "V194"),
                         ["medium"])
        _, findings = audit(self._VEC.format(
            body=body.replace("levle", "level")))
        self.assertEqual(self._sev(findings, "V194"), [])

    _FB = ("pipeline:\n  inputs:\n"
           "    - name: dummy\n      dummy: 'log=m'\n"
           "      tag: app.log\n  filters:\n{body}"
           "  outputs:\n    - name: stdout\n"
           "      match: '{out_match}'\n")

    def test_f291_record_modifier_remove_key_near_miss(self):
        body = ("    - name: modify\n      match: '*'\n"
                "      set: 'level error'\n"
                "    - name: record_modifier\n"
                "      match: '*'\n"
                "      remove_key: levle\n")
        _, findings = audit(self._FB.format(
            body=body, out_match="*"))
        self.assertEqual(self._sev(findings, "F291"),
                         ["medium"])
        _, findings = audit(self._FB.format(
            body=body.replace("remove_key: levle",
                              "remove_key: level"),
            out_match="*"))
        self.assertEqual(self._sev(findings, "F291"), [])

    def test_f292_parser_key_name_renamed_away(self):
        body = ("    - name: modify\n      match: '*'\n"
                "      rename: 'message msg'\n"
                "    - name: parser\n      match: '*'\n"
                "      key_name: message\n"
                "      parser: jsonp\n")
        _, findings = audit(self._FB.format(
            body=body, out_match="*"))
        self.assertEqual(self._sev(findings, "F292"),
                         ["medium"])
        _, findings = audit(self._FB.format(
            body=body.replace("key_name: message",
                              "key_name: msg"),
            out_match="*"))
        self.assertEqual(self._sev(findings, "F292"), [])

    def test_f293_fluentd_style_match(self):
        _, findings = audit(self._FB.format(
            body="", out_match="app.{log,api}"))
        self.assertEqual(self._sev(findings, "F293"),
                         ["high"])
        _, findings = audit(self._FB.format(
            body="", out_match="app.log app.api"))
        self.assertEqual(self._sev(findings, "F293"),
                         ["high"])
        _, findings = audit(self._FB.format(
            body="", out_match="app.*"))
        self.assertEqual(self._sev(findings, "F293"), [])

    def test_known_rules_cover_2230(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V194", "F291", "F292", "F293"):
            self.assertIn(rule, KNOWN_RULES)
        self.assertEqual(len(KNOWN_RULES), 515)


class TestSession2330Dec26(unittest.TestCase):
    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    _VEC = ("sources:\n  in:\n    type: stdin\n"
            "    decoding:\n      codec: json\n"
            "transforms:\n  tag:\n    type: remap\n"
            "    inputs: [in]\n"
            "    source: '.level = .lvl'\n"
            "{body}"
            "sinks:\n  out:\n    type: console\n"
            "    inputs: [{sink_in}]\n"
            "    encoding:\n      codec: json\n"
            "{sink_extra}")

    def test_v195_only_fields_near_miss(self):
        body = ""
        extra = "      only_fields: [message, levle]\n"
        _, findings = audit(self._VEC.format(
            body=body, sink_in="tag", sink_extra=extra))
        self.assertEqual(self._sev(findings, "V195"),
                         ["medium"])
        _, findings = audit(self._VEC.format(
            body=body, sink_in="tag",
            sink_extra=extra.replace("levle", "level")))
        self.assertEqual(self._sev(findings, "V195"), [])

    def test_v196_except_fields_near_miss(self):
        extra = "      except_fields: [levle]\n"
        _, findings = audit(self._VEC.format(
            body="", sink_in="tag", sink_extra=extra))
        self.assertEqual(self._sev(findings, "V196"),
                         ["medium"])
        _, findings = audit(self._VEC.format(
            body="", sink_in="tag",
            sink_extra=extra.replace("levle", "level")))
        self.assertEqual(self._sev(findings, "V196"), [])

    def test_v197_log_to_metric_tag_template_near_miss(self):
        body = ("  l2m:\n    type: log_to_metric\n"
                "    inputs: [tag]\n"
                "    metrics:\n"
                "      - type: counter\n"
                "        field: message\n"
                "        name: events_total\n"
                "        tags:\n"
                "          level: '{{ levle }}'\n")
        _, findings = audit(self._VEC.format(
            body=body, sink_in="l2m", sink_extra=""))
        self.assertEqual(self._sev(findings, "V197"),
                         ["medium"])
        _, findings = audit(self._VEC.format(
            body=body.replace("levle", "level"),
            sink_in="l2m", sink_extra=""))
        self.assertEqual(self._sev(findings, "V197"), [])

    _FB = ("pipeline:\n  inputs:\n"
           "    - name: dummy\n      dummy: 'log=m'\n"
           "      tag: app.log\n  filters:\n{body}"
           "  outputs:\n    - name: stdout\n"
           "      match: '*'\n")

    def test_f294_modify_add_already_set_upstream(self):
        body = ("    - name: modify\n      match: '*'\n"
                "      set: 'level error'\n"
                "    - name: modify\n      match: '*'\n"
                "      add: 'level fatal'\n")
        _, findings = audit(self._FB.format(body=body))
        self.assertEqual(self._sev(findings, "F294"),
                         ["medium"])
        _, findings = audit(self._FB.format(
            body=body.replace("add: 'level fatal'",
                              "set: 'level fatal'")))
        self.assertEqual(self._sev(findings, "F294"), [])

    def test_f295_nest_wildcard_near_miss(self):
        body = ("    - name: modify\n      match: '*'\n"
                "      set: 'level error'\n"
                "    - name: nest\n      match: '*'\n"
                "      operation: nest\n"
                "      wildcard: levle\n"
                "      nest_under: meta\n")
        _, findings = audit(self._FB.format(body=body))
        self.assertEqual(self._sev(findings, "F295"),
                         ["medium"])
        _, findings = audit(self._FB.format(
            body=body.replace("wildcard: levle",
                              "wildcard: level")))
        self.assertEqual(self._sev(findings, "F295"), [])

    def test_known_rules_cover_2330(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V195", "V196", "V197", "F294", "F295"):
            self.assertIn(rule, KNOWN_RULES)
        self.assertEqual(len(KNOWN_RULES), 515)


class TestSession0030Dec27(unittest.TestCase):
    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    _VEC = ("sources:\n  in:\n    type: stdin\n"
            "    decoding:\n      codec: json\n"
            "transforms:\n  tag:\n    type: remap\n"
            "    inputs: [in]\n"
            "    source: '.level = .lvl'\n"
            "{body}"
            "sinks:\n  out:\n    type: console\n"
            "    inputs: [{sink_in}]\n"
            "    encoding:\n      codec: json\n")

    def test_v198_route_condition_near_miss(self):
        body = ("  split:\n    type: route\n"
                "    inputs: [tag]\n"
                "    route:\n"
                "      errors: '.levle == \"error\"'\n")
        _, findings = audit(self._VEC.format(
            body=body, sink_in="split.errors"))
        self.assertEqual(self._sev(findings, "V198"), ["high"])
        _, findings = audit(self._VEC.format(
            body=body.replace("levle", "level"),
            sink_in="split.errors"))
        self.assertEqual(self._sev(findings, "V198"), [])

    def test_v199_filter_condition_near_miss(self):
        body = ("  keep:\n    type: filter\n"
                "    inputs: [tag]\n"
                "    condition: '.levle == \"error\"'\n")
        _, findings = audit(self._VEC.format(
            body=body, sink_in="keep"))
        self.assertEqual(self._sev(findings, "V199"), ["high"])
        _, findings = audit(self._VEC.format(
            body=body.replace("levle", "level"),
            sink_in="keep"))
        self.assertEqual(self._sev(findings, "V199"), [])

    def test_v200_reduce_group_by_near_miss(self):
        body = ("  red:\n    type: reduce\n"
                "    inputs: [tag]\n"
                "    group_by: [levle]\n"
                "    expire_after_ms: 1000\n")
        _, findings = audit(self._VEC.format(
            body=body, sink_in="red"))
        self.assertEqual(self._sev(findings, "V200"),
                         ["medium"])
        _, findings = audit(self._VEC.format(
            body=body.replace("levle", "level"),
            sink_in="red"))
        self.assertEqual(self._sev(findings, "V200"), [])

    _FB = ("pipeline:\n  inputs:\n"
           "    - name: dummy\n      dummy: 'log=m'\n"
           "      tag: app.log\n  filters:\n{body}"
           "  outputs:\n    - name: stdout\n"
           "      match: '*'\n")
    _SET = ("    - name: modify\n      match: '*'\n"
            "      set: 'level error'\n")

    def test_f296_remove_wildcard_near_prefix(self):
        body = (self._SET
                + "    - name: modify\n      match: '*'\n"
                "      remove_wildcard: levl\n")
        _, findings = audit(self._FB.format(body=body))
        self.assertEqual(self._sev(findings, "F296"),
                         ["medium"])
        _, findings = audit(self._FB.format(
            body=body.replace("levl", "leve")))
        self.assertEqual(self._sev(findings, "F296"), [])

    def test_f297_grep_exclude_near_miss(self):
        body = (self._SET
                + "    - name: grep\n      match: '*'\n"
                "      exclude: 'levle error'\n")
        _, findings = audit(self._FB.format(body=body))
        self.assertEqual(self._sev(findings, "F297"),
                         ["medium"])
        _, findings = audit(self._FB.format(
            body=body.replace("levle", "level")))
        self.assertEqual(self._sev(findings, "F297"), [])

    def test_f298_record_modifier_record_duplicate(self):
        body = (self._SET
                + "    - name: record_modifier\n"
                "      match: '*'\n"
                "      record: 'level fatal'\n")
        _, findings = audit(self._FB.format(body=body))
        self.assertEqual(self._sev(findings, "F298"),
                         ["medium"])
        _, findings = audit(self._FB.format(
            body=body.replace("level fatal", "severity fatal")))
        self.assertEqual(self._sev(findings, "F298"), [])

    def test_f299_modify_condition_near_miss(self):
        body = (self._SET
                + "    - name: modify\n      match: '*'\n"
                "      condition: 'Key_value_equals levle error'\n"
                "      set: 'level fatal'\n")
        _, findings = audit(self._FB.format(body=body))
        self.assertEqual(self._sev(findings, "F299"),
                         ["medium"])
        _, findings = audit(self._FB.format(
            body=body.replace("levle", "level")))
        self.assertEqual(self._sev(findings, "F299"), [])

    def test_known_rules_cover_0030(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V198", "V199", "V200", "F296", "F297",
                     "F298", "F299"):
            self.assertIn(rule, KNOWN_RULES)
        self.assertEqual(len(KNOWN_RULES), 515)


class TestSession0130Dec27(unittest.TestCase):
    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    _VEC = ("sources:\n  in:\n    type: stdin\n"
            "    decoding:\n      codec: json\n"
            "transforms:\n  tag:\n    type: remap\n"
            "    inputs: [in]\n"
            "    source: '.level = .lvl'\n"
            "{body}"
            "sinks:\n  out:\n    type: console\n"
            "    inputs: [{sink_in}]\n"
            "    encoding:\n      codec: json\n")

    def test_v201_remap_if_condition_near_miss(self):
        cfg = ("sources:\n  in:\n    type: stdin\n"
               "    decoding:\n      codec: json\n"
               "transforms:\n  tag:\n    type: remap\n"
               "    inputs: [in]\n"
               "    source: |\n"
               "      .level = .lvl\n"
               "      if .levle == \"error\" {\n"
               "        .flag = \"yes\"\n"
               "      }\n"
               "sinks:\n  out:\n    type: console\n"
               "    inputs: [tag]\n"
               "    encoding:\n      codec: json\n")
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "V201"),
                         ["medium"])
        _, findings = audit(cfg.replace("levle", "level"))
        self.assertEqual(self._sev(findings, "V201"), [])

    def test_v202_sink_template_near_miss(self):
        cfg = ("sources:\n  in:\n    type: stdin\n"
               "    decoding:\n      codec: json\n"
               "transforms:\n  tag:\n    type: remap\n"
               "    inputs: [in]\n"
               "    source: '.level = .lvl'\n"
               "sinks:\n  out:\n    type: file\n"
               "    inputs: [tag]\n"
               "    path: \"/tmp/{{ levle }}.log\"\n"
               "    encoding:\n      codec: json\n")
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "V202"), ["high"])
        _, findings = audit(cfg.replace("levle", "level"))
        self.assertEqual(self._sev(findings, "V202"), [])

    def test_v203_sample_exclude_near_miss(self):
        body = ("  samp:\n    type: sample\n"
                "    inputs: [tag]\n"
                "    rate: 100\n"
                "    exclude: '.levle == \"error\"\'\n")
        _, findings = audit(self._VEC.format(
            body=body, sink_in="samp"))
        self.assertEqual(self._sev(findings, "V203"), ["high"])
        _, findings = audit(self._VEC.format(
            body=body.replace("levle", "level"),
            sink_in="samp"))
        self.assertEqual(self._sev(findings, "V203"), [])

    _FB = ("pipeline:\n  inputs:\n"
           "    - name: dummy\n      dummy: 'log=m'\n"
           "      tag: app.log\n  filters:\n{body}"
           "  outputs:\n    - name: stdout\n"
           "      match: '*'\n")
    _SET = ("    - name: modify\n      match: '*'\n"
            "      set: 'level error'\n")

    def test_f300_grep_regex_near_miss(self):
        body = (self._SET
                + "    - name: grep\n      match: '*'\n"
                "      regex: 'levle ^error$'\n")
        _, findings = audit(self._FB.format(body=body))
        self.assertEqual(self._sev(findings, "F300"), ["high"])
        _, findings = audit(self._FB.format(
            body=body.replace("levle", "level")))
        self.assertEqual(self._sev(findings, "F300"), [])

    def test_f301_modify_condition_does_not_exist_near(self):
        body = (self._SET
                + "    - name: modify\n      match: '*'\n"
                "      condition: 'Key_does_not_exist levle'\n"
                "      set: 'level fatal'\n")
        _, findings = audit(self._FB.format(body=body))
        self.assertEqual(self._sev(findings, "F301"),
                         ["medium"])
        _, findings = audit(self._FB.format(
            body=body.replace("levle", "level")))
        self.assertEqual(self._sev(findings, "F301"), [])

    def test_f299_extension_does_not_equal_near(self):
        body = (self._SET
                + "    - name: modify\n      match: '*'\n"
                "      condition: "
                "'Key_value_does_not_equal levle error'\n"
                "      set: 'level fatal'\n")
        _, findings = audit(self._FB.format(body=body))
        self.assertEqual(self._sev(findings, "F299"),
                         ["medium"])

    def test_known_rules_cover_0130(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V201", "V202", "V203", "F300", "F301"):
            self.assertIn(rule, KNOWN_RULES)
        self.assertEqual(len(KNOWN_RULES), 515)


class TestSession0230Dec27(unittest.TestCase):
    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    _VEC = ("sources:\n  in:\n    type: stdin\n"
            "    decoding:\n      codec: json\n"
            "transforms:\n  tag:\n    type: remap\n"
            "    inputs: [in]\n"
            "    source: '.level = .lvl'\n"
            "{body}"
            "sinks:\n  out:\n    type: console\n"
            "    inputs: [{sink_in}]\n"
            "    encoding:\n      codec: json\n")

    def test_v204_remap_exists_near_miss(self):
        cfg = ("sources:\n  in:\n    type: stdin\n"
               "    decoding:\n      codec: json\n"
               "transforms:\n  tag:\n    type: remap\n"
               "    inputs: [in]\n"
               "    source: |\n"
               "      .level = .lvl\n"
               "      if !exists(.levle) {\n"
               "        .level = \"unknown\"\n"
               "      }\n"
               "sinks:\n  out:\n    type: console\n"
               "    inputs: [tag]\n"
               "    encoding:\n      codec: json\n")
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "V204"),
                         ["medium"])
        _, findings = audit(cfg.replace("levle", "level"))
        self.assertEqual(self._sev(findings, "V204"), [])

    def test_v205_dedupe_match_near_miss(self):
        body = ("  dd:\n    type: dedupe\n"
                "    inputs: [tag]\n"
                "    fields:\n"
                "      match: [levle]\n")
        _, findings = audit(self._VEC.format(
            body=body, sink_in="dd"))
        self.assertEqual(self._sev(findings, "V205"), ["high"])
        _, findings = audit(self._VEC.format(
            body=body.replace("levle", "level"), sink_in="dd"))
        self.assertEqual(self._sev(findings, "V205"), [])

    def test_v206_throttle_key_field_near_miss(self):
        body = ("  thr:\n    type: throttle\n"
                "    inputs: [tag]\n"
                "    threshold: 1\n"
                "    window_secs: 60\n"
                "    key_field: '{{ levle }}'\n")
        _, findings = audit(self._VEC.format(
            body=body, sink_in="thr"))
        self.assertEqual(self._sev(findings, "V206"),
                         ["medium"])
        _, findings = audit(self._VEC.format(
            body=body.replace("levle", "level"), sink_in="thr"))
        self.assertEqual(self._sev(findings, "V206"), [])

    _FB = ("pipeline:\n  inputs:\n"
           "    - name: dummy\n      dummy: 'log=m'\n"
           "      tag: app.log\n  filters:\n{body}"
           "  outputs:\n    - name: stdout\n"
           "      match: '*'\n")
    _SET = ("    - name: modify\n      match: '*'\n"
            "      set: 'level error'\n")

    def test_f302_rewrite_tag_rule_near_miss(self):
        body = (self._SET
                + "    - name: rewrite_tag\n      match: '*'\n"
                "      rule: '$levle ^error$ app.error false'\n")
        _, findings = audit(self._FB.format(body=body))
        self.assertEqual(self._sev(findings, "F302"), ["high"])
        _, findings = audit(self._FB.format(
            body=body.replace("levle", "level")))
        self.assertEqual(self._sev(findings, "F302"), [])

    def test_f303_parser_key_name_near_miss(self):
        body = ("    - name: modify\n      match: '*'\n"
                "      set: 'payload {\"code\":42}'\n"
                "    - name: parser\n      match: '*'\n"
                "      key_name: paylaod\n"
                "      parser: myjson\n")
        _, findings = audit(self._FB.format(body=body))
        self.assertEqual(self._sev(findings, "F303"),
                         ["medium"])
        _, findings = audit(self._FB.format(
            body=body.replace("paylaod", "payload")))
        self.assertEqual(self._sev(findings, "F303"), [])

    def test_known_rules_cover_0230(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V204", "V205", "V206", "F302", "F303"):
            self.assertIn(rule, KNOWN_RULES)
        self.assertEqual(len(KNOWN_RULES), 515)


class TestSession0330Dec27(unittest.TestCase):
    def _sev(self, findings, rule):
        return [x.severity for x in findings if x.rule == rule]

    _VEC = ("sources:\n  in:\n    type: stdin\n"
            "    decoding:\n      codec: json\n"
            "transforms:\n  tag:\n    type: remap\n"
            "    inputs: [in]\n"
            "    source: '.level = .lvl'\n"
            "{body}"
            "sinks:\n  out:\n    type: console\n"
            "    inputs: [{sink_in}]\n"
            "    encoding:\n      codec: json\n")

    def test_v207_lua_event_log_near_miss(self):
        body = ("  keep:\n    type: lua\n"
                "    inputs: [tag]\n"
                "    version: '2'\n"
                "    hooks:\n"
                "      process: |\n"
                "        function (event, emit)\n"
                "          if event.log.levle == 'error' then\n"
                "            emit(event)\n"
                "          end\n"
                "        end\n")
        _, findings = audit(self._VEC.format(
            body=body, sink_in="keep"))
        self.assertEqual(self._sev(findings, "V207"),
                         ["medium"])
        _, findings = audit(self._VEC.format(
            body=body.replace("levle", "level"), sink_in="keep"))
        self.assertEqual(self._sev(findings, "V207"), [])

    def test_v208_remap_rhs_near_miss(self):
        cfg = ("sources:\n  in:\n    type: stdin\n"
               "    decoding:\n      codec: json\n"
               "transforms:\n  tag:\n    type: remap\n"
               "    inputs: [in]\n"
               "    source: |\n"
               "      .level = .lvl\n"
               "      .severity = .levle || \"unknown\"\n"
               "sinks:\n  out:\n    type: console\n"
               "    inputs: [tag]\n"
               "    encoding:\n      codec: json\n")
        _, findings = audit(cfg)
        self.assertEqual(self._sev(findings, "V208"),
                         ["medium"])
        _, findings = audit(cfg.replace(".levle", ".level"))
        self.assertEqual(self._sev(findings, "V208"), [])

    _FB = ("pipeline:\n  inputs:\n"
           "    - name: dummy\n      dummy: 'log=m'\n"
           "      tag: app.log\n  filters:\n{body}"
           "  outputs:\n{out}")
    _SET = ("    - name: modify\n      match: '*'\n"
            "      set: 'level error'\n")
    _STDOUT = "    - name: stdout\n      match: '*'\n"

    def test_f304_lua_record_near_miss(self):
        body = (self._SET
                + "    - name: lua\n      match: '*'\n"
                "      code: 'function cb(tag, ts, record) "
                "if record[\"levle\"] == \"error\" then "
                "return 1, ts, record else "
                "return -1, ts, record end end'\n"
                "      call: cb\n")
        _, findings = audit(self._FB.format(
            body=body, out=self._STDOUT))
        self.assertEqual(self._sev(findings, "F304"),
                         ["medium"])
        _, findings = audit(self._FB.format(
            body=body.replace("levle", "level"),
            out=self._STDOUT))
        self.assertEqual(self._sev(findings, "F304"), [])

    def test_f305_file_dynamic_path_near_miss(self):
        out = ("    - name: file\n      match: '*'\n"
               "      path: /var/log/app\n"
               "      file: $levle.log\n")
        _, findings = audit(self._FB.format(
            body=self._SET, out=out))
        self.assertEqual(self._sev(findings, "F305"), ["high"])
        _, findings = audit(self._FB.format(
            body=self._SET, out=out.replace("levle", "level")))
        self.assertEqual(self._sev(findings, "F305"), [])

    def test_known_rules_cover_0330(self):
        from logpipe_audit.audit import KNOWN_RULES
        for rule in ("V207", "V208", "F304", "F305"):
            self.assertIn(rule, KNOWN_RULES)
        self.assertEqual(len(KNOWN_RULES), 515)


class TestNoComponentIncomplete(unittest.TestCase):
    """2026-12-27: a known-kind text with no component markers at
    all (empty, [SERVICE]-only, broken) is an incomplete audit
    (G002 high), not phantom default findings about absent
    sinks/outputs. Real fragments keep the whole-text scan."""

    def _rules(self, text, kind):
        _, findings = audit(text, kind)
        return [(f.rule, f.severity) for f in findings]

    def test_vector_no_components_is_g002(self):
        for text in ("", "hello world\n"):
            self.assertEqual(self._rules(text, "vector"),
                             [("G002", "high")])

    def test_vector_fragment_keeps_whole_scan(self):
        rules = [r for r, _ in self._rules(
            "buffer:\n  when_full: drop_newest\n", "vector")]
        self.assertIn("V003", rules)
        self.assertNotIn("G002", rules)

    def test_fluent_no_components_is_g002(self):
        for text in ("", "[SERVICE]\n    Flush 1\n"):
            self.assertEqual(self._rules(text, "fluent-bit"),
                             [("G002", "high")])

    def test_fluent_fragment_keeps_whole_scan(self):
        rules = [r for r, _ in self._rules(
            "Retry_Limit 1\n", "fluent-bit")]
        self.assertIn("F001", rules)
        self.assertNotIn("G002", rules)


class TestDestinationLess20261227(unittest.TestCase):
    """2026-12-27: producer-only audited sets used to pass silently
    (Vector source+transform, Fluent Bit INPUT-only) or get phantom
    default findings about absent sinks (Vector source-only whole
    text: V001/V002). Measured: Vector 0.64.0 validate rejects a
    sink-less config (exit 78, "No sinks defined"); Fluent Bit
    5.2.2 --dry-run accepts an INPUT-only config (exit 0), so its
    data is deleted at routing. Now: one explicit V013/F011 high.
    """

    def _rules(self, text, kind=None):
        _, findings = audit(text, kind) if kind else audit(text)
        return [(f.rule, f.severity) for f in findings]

    def test_vector_source_only_no_phantom_defaults(self):
        rules = self._rules(
            "sources:\n  in:\n    type: file\n"
            "    include: [/var/log/app.log]\n")
        self.assertEqual(rules, [("V013", "high")])

    def test_vector_source_transform_no_sink(self):
        rules = self._rules(
            "sources:\n  in:\n    type: stdin\n"
            "transforms:\n  t:\n    type: remap\n"
            "    inputs: [in]\n    source: .x = 1\n")
        self.assertEqual(rules, [("V013", "high")])

    def test_vector_sink_only_no_v013(self):
        rules = self._rules(
            "sinks:\n  out:\n    type: console\n    inputs: [in]\n")
        self.assertNotIn("V013", [r for r, _ in rules])

    def test_fluent_input_only_f011_high(self):
        rules = self._rules(
            "[INPUT]\n    Name tail\n    Path /var/log/app.log\n"
            "    Tag app\n")
        self.assertIn(("F011", "high"), rules)
        # Retry_Limit is an OUTPUT property: no phantom F001.
        self.assertNotIn("F001", [r for r, _ in rules])

    def test_fluent_metrics_only_f011_info(self):
        rules = self._rules(
            "[INPUT]\n    Name fluentbit_metrics\n"
            "    Tag fb.metrics\n")
        self.assertIn(("F011", "info"), rules)

    def test_fluent_output_only_no_f011(self):
        rules = self._rules(
            "[OUTPUT]\n    Name http\n    Match app.*\n"
            "    Host example.com\n")
        self.assertNotIn("F011", [r for r, _ in rules])


class TestBomAndNonFinite20261227(unittest.TestCase):
    """UTF-8 BOM must not swallow the first component (2026-12-27).

    A BOM'd Vector source-only config used to report no findings
    (exit 0) instead of V013 high; a BOM'd Fluent Bit config lost
    its first INPUT. Non-finite tolerance rates (nan/inf, including
    1e999 overflowing to inf) were accepted as valid inflow."""

    def test_bom_vector_source_only_still_v013(self):
        _, findings = audit(
            "\ufeff[sources.a]\ntype = \"demo_logs\"\n")
        self.assertIn(("V013", "high"),
                      [(f.rule, f.severity) for f in findings])

    def test_bom_vector_risky_same_rules_as_plain(self):
        text = ("[sources.a]\ntype = \"demo_logs\"\n"
                "[sinks.b]\ntype = \"http\"\ninputs = [\"a\"]\n"
                "uri = \"http://example.com\"\n")
        plain = {f.rule for f in audit(text)[1]}
        bom = {f.rule for f in audit("\ufeff" + text)[1]}
        self.assertEqual(plain, bom)
        self.assertIn("V001", bom)

    def test_bom_yaml_source_only_still_v013(self):
        _, findings = audit(
            "\ufeffsources:\n  a:\n    type: demo_logs\n")
        self.assertIn("V013", [f.rule for f in findings])

    def test_bom_fluent_first_input_not_lost(self):
        _, findings = audit(
            "\ufeff[INPUT]\n    Name dummy\n"
            "[OUTPUT]\n    Name http\n    Match *\n"
            "    Host example.com\n")
        rules = [f.rule for f in findings]
        self.assertIn("F002", rules)  # INPUT dummy Mem_Buf_Limit
        f003 = [f for f in findings if f.rule == "F003"]
        self.assertTrue(any("dummy" in (f.component or "")
                            for f in f003))

    def test_bom_files_via_audit_files(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            vec = td / "vec.toml"
            vec.write_text("[sources.a]\ntype = \"demo_logs\"\n",
                           encoding="utf-8-sig")
            _, findings = audit_files([str(vec)])
            self.assertIn("V013", [f.rule for f in findings])
            fb = td / "fb.conf"
            fb.write_text("[INPUT]\n    Name dummy\n",
                          encoding="utf-8-sig")
            _, findings = audit_files([str(fb)])
            self.assertIn("F011", [f.rule for f in findings])

    def test_tolerance_non_finite_rate_rejected(self):
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                tolerance("[sources.a]\ntype = \"demo_logs\"\n", bad)
            with self.assertRaises(ValueError):
                tolerance_files(["whatever.toml"], bad)


class TestTolerancePremise20261227(unittest.TestCase):
    """tolerance must not print a confident estimate (exit 0) for a
    config whose premise is broken: unknown kind, no destination,
    duplicate Vector component names, unread include, or a mixed
    input containing an unclassifiable file. Measured 2026-12-27:
    all of these returned rows or an empty list with CLI exit 0,
    while audit() reported G001/G002/V013 high for the same input.
    """

    def test_unknown_and_destination_less_raise(self):
        with self.assertRaises(ValueError):
            tolerance("hello world\n", 1024**2)
        with self.assertRaises(ValueError):
            tolerance("sources:\n  in:\n    type: stdin\n",
                      1024**2)
        with self.assertRaises(ValueError):
            tolerance("[INPUT]\n    Name dummy\n", 1024**2)

    def test_duplicate_component_name_raises(self):
        text = ("sources:\n  in:\n    type: stdin\n"
                "sinks:\n  out:\n    type: file\n"
                "    inputs: [in]\n    path: /tmp/x.log\n"
                "    buffer:\n      type: disk\n"
                "      max_size: 1073741824\n"
                "  out:\n    type: file\n"
                "    inputs: [in]\n    path: /tmp/y.log\n")
        with self.assertRaises(ValueError):
            tolerance(text, 1024**2)

    def test_files_unread_include_and_unknown_raise(self):
        with tempfile.TemporaryDirectory() as td:
            main = Path(td) / "main.conf"
            main.write_text(
                "@INCLUDE missing.conf\n"
                "[OUTPUT]\n    Name stdout\n    Match *\n")
            with self.assertRaises(ValueError):
                tolerance_files([str(main)], 1024**2)
            unknown = Path(td) / "notes.yaml"
            unknown.write_text("hello: world\n")
            with self.assertRaises(ValueError):
                tolerance_files([str(unknown)], 1024**2)

    def test_files_cross_file_duplicate_raises(self):
        with tempfile.TemporaryDirectory() as td:
            a = Path(td) / "a.yaml"
            b = Path(td) / "b.yaml"
            body = ("sources:\n  in:\n    type: stdin\n"
                    "sinks:\n  out:\n    type: console\n"
                    "    inputs: [in]\n")
            a.write_text(body)
            b.write_text(body)
            with self.assertRaises(ValueError):
                tolerance_files([str(a), str(b)], 1024**2)

    def test_sink_only_fragment_still_estimates(self):
        kind, rows = tolerance(
            "[sinks.out]\ntype = \"http\"\n", 1024**2)
        self.assertEqual(kind, "vector")
        self.assertEqual(len(rows), 1)

    def test_vector_json_config_detected_and_audited(self):
        # Vector 0.64.0 loads JSON configs (measured 2026-12-27);
        # "sources": missed the sources: marker and the whole
        # config was G001 unaudited.
        text = ('{"sources": {"in": {"type": "stdin"}},'
                ' "sinks": {"out": {"type": "console",'
                ' "inputs": ["in"],'
                ' "encoding": {"codec": "json"}}}}')
        kind, findings = audit(text)
        self.assertEqual(kind, "vector")
        self.assertFalse([f for f in findings if f.rule == "G001"])

    def test_vector_json_duplicate_key_is_g002_high(self):
        # Duplicate JSON keys are last-wins in Vector 0.64.0
        # (measured 2026-12-27): inputs [] then ["in"] validates,
        # hiding the earlier value either way.
        text = ('{"sources": {"in": {"type": "stdin"}},'
                ' "sinks": {"out": {"type": "console",'
                ' "inputs": [], "inputs": ["in"],'
                ' "encoding": {"codec": "json"}}}}')
        kind, findings = audit(text)
        self.assertEqual(kind, "vector")
        self.assertTrue(any(f.rule == "G002"
                            and f.severity == "high"
                            and f.component == "sinks.out"
                            for f in findings),
                        [(f.rule, f.component) for f in findings])

    def test_vector_toml_duplicate_dotted_key_is_g002_high(self):
        # encoding.codec twice: TOML/Vector reject at load
        # (exit 78, measured 2026-12-27); the fallback parser
        # used to last-wins merge and exit clean.
        text = ('[sources.in]\ntype = "stdin"\n'
                '[sinks.out]\ntype = "console"\n'
                'inputs = ["in"]\n'
                'encoding.codec = "json"\n'
                'encoding.codec = "text"\n')
        _, findings = audit(text)
        self.assertTrue(any(f.rule == "G002"
                            and f.severity == "high"
                            for f in findings),
                        [(f.rule, f.severity) for f in findings])

    def test_vector_toml_duplicate_plain_and_inline_key_g002(self):
        for body in ('type = "console"\ntype = "blackhole"\n',
                     'encoding = {codec = "json", codec = "text"}\n'):
            text = ('[sources.in]\ntype = "stdin"\n'
                    '[sinks.out]\ninputs = ["in"]\n' + body)
            _, findings = audit(text)
            self.assertTrue(any(f.rule == "G002" for f in findings),
                            (body, [(f.rule,) for f in findings]))

    def test_fluent_duplicate_path_key_is_g002_high(self):
        # Fluent Bit 5.2.2 aborts: property 'path' is set 2 times
        # (measured 2026-12-27); audit used to merge silently.
        text = ('[INPUT]\n    Name tail\n'
                '    Path /var/log/a.log\n'
                '    Path /var/log/b.log\n'
                '    Tag app\n'
                '[OUTPUT]\n    Name stdout\n    Match app\n')
        _, findings = audit(text)
        self.assertTrue(any(f.rule == "G002"
                            and f.severity == "high"
                            for f in findings),
                        [(f.rule, f.severity) for f in findings])

    def test_fluent_duplicate_match_overwrite_is_g002_high(self):
        # Duplicate Match only warns and overwrites (5.2.2
        # measured): app logs silently stop matching.
        text = ('[INPUT]\n    Name dummy\n    Dummy {"a": 1}\n'
                '    Tag app\n'
                '[OUTPUT]\n    Name stdout\n'
                '    Match app\n    Match other\n')
        _, findings = audit(text)
        self.assertTrue(any(f.rule == "G002" for f in findings),
                        [(f.rule,) for f in findings])

    def test_fluent_duplicate_service_block_is_g002_high(self):
        text = ('[SERVICE]\n    Flush 1\n'
                '[SERVICE]\n    Flush 5\n'
                '[INPUT]\n    Name dummy\n    Dummy {"a": 1}\n'
                '    Tag app\n'
                '[OUTPUT]\n    Name stdout\n    Match app\n')
        _, findings = audit(text)
        self.assertTrue(any(f.rule == "G002" for f in findings),
                        [(f.rule,) for f in findings])

    def test_fluent_yaml_duplicate_key_is_g002_high(self):
        text = ('pipeline:\n  inputs:\n'
                '    - name: tail\n'
                '      path: /var/log/a.log\n'
                '      path: /var/log/b.log\n'
                '      tag: app\n'
                '  outputs:\n'
                '    - name: stdout\n      match: app\n')
        _, findings = audit(text)
        self.assertTrue(any(f.rule == "G002" for f in findings),
                        [(f.rule,) for f in findings])

    def test_fluent_repeatable_keys_not_duplicate_g002(self):
        # Rule / systemd_filter / modify keys legitimately repeat.
        text = ('[INPUT]\n    Name dummy\n    Dummy {"a": 1}\n'
                '    Tag app\n'
                '[FILTER]\n    Name modify\n    Match app\n'
                '    Add a 1\n    Add b 2\n'
                '[OUTPUT]\n    Name stdout\n    Match app\n')
        _, findings = audit(text)
        self.assertFalse([f for f in findings if f.rule == "G002"],
                         [(f.rule, f.title) for f in findings])


    def test_vector_invalid_utf8_file_is_g002(self):
        # Vector 0.64.0 refuses invalid UTF-8 even in a comment
        # (validate exit 78, measured 2026-12-27); errors="replace"
        # used to audit such a file clean.
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "c.toml"
            p.write_bytes(b"# \xff\x80 bad\n[sources.in]\n"
                          b'type = "stdin"\n[sinks.out]\n'
                          b'type = "console"\ninputs = ["in"]\n'
                          b'encoding.codec = "json"\n'
                          b"acknowledgements.enabled = true\n")
            kind, findings = audit_files([str(p)])
        self.assertEqual(kind, "vector")
        self.assertTrue(any(f.rule == "G002" and f.severity == "high"
                            for f in findings),
                        [(f.rule, f.severity) for f in findings])

    def test_vector_nul_byte_is_g002(self):
        text = ('[sources.in]\ntype = "stdin"\n[sinks.out]\n'
                'type = "console"\ninputs = ["in"]\n'
                'encoding.codec = "json"\n'
                'acknowledgements.enabled = true\n\x00\n')
        _, findings = audit(text)
        self.assertTrue(any(f.rule == "G002" and f.severity == "high"
                            for f in findings),
                        [(f.rule, f.severity) for f in findings])

    def test_fluent_invalid_utf8_comment_tolerated(self):
        # Fluent Bit 5.2.2 --dry-run accepts invalid UTF-8 / NUL in
        # comments (measured 2026-12-27): no G002 for Fluent Bit.
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "c.conf"
            p.write_bytes(b"# \xff\x80\n[SERVICE]\n    Flush 1\n"
                          b"[INPUT]\n    Name dummy\n"
                          b"    storage.type filesystem\n"
                          b"[OUTPUT]\n    Name stdout\n    Match *\n")
            kind, findings = audit_files([str(p)])
        self.assertEqual(kind, "fluent-bit")
        self.assertFalse([f for f in findings if f.rule == "G002"],
                         [(f.rule, f.title) for f in findings])

    def test_vector_sink_type_placeholder_info(self):
        text = ('[sources.in]\ntype = "stdin"\n[sinks.out]\n'
                'type = "${SINK_TYPE}"\ninputs = ["in"]\n')
        _, findings = audit(text)
        sev = {f.rule: f.severity for f in findings}
        self.assertEqual(sev.get("V001"), "info", sev)
        self.assertEqual(sev.get("V002"), "info", sev)

    def test_fluent_output_name_placeholder_info(self):
        # Name ${OUT} expands in Fluent Bit (5.2.2 --dry-run passes
        # with OUT=stdout, measured 2026-12-27).
        text = ("[SERVICE]\n    Flush 1\n[INPUT]\n    Name dummy\n"
                "    storage.type filesystem\n[OUTPUT]\n"
                "    Name ${OUT}\n    Match *\n")
        _, findings = audit(text)
        sev = {f.rule: f.severity for f in findings}
        self.assertEqual(sev.get("F001"), "info", sev)

    def test_tolerance_vector_invalid_utf8_raises(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "c.toml"
            p.write_bytes(b"# \xff\n[sources.in]\ntype = \"stdin\"\n"
                          b"[sinks.out]\ntype = \"console\"\n"
                          b'inputs = ["in"]\n')
            with self.assertRaises(ValueError):
                tolerance_files([str(p)], 1024)


class HelmEmbeddedScriptsAndDeadConfig20261228Test(unittest.TestCase):
    """2026-12-28 corpus batch 11: Helm values shapes. The Fluent
    Bit chart mounts luaScripts bodies at /fluent-bit/scripts/
    (official fluent/helm-charts README, checked 2026-12-28) but
    the embedded body was never audited, so `return -1` in
    luaScripts passed with only the generic lua note. And a
    non-empty existingConfigMap (Fluent Bit) / existingConfigMaps
    (Vector, takes precedence over customConfig per official
    vectordotdev/helm-charts values) makes the values-embedded
    config dead: auditing it as live invents findings and hides
    the effective config, so it is G002."""

    FB = (
        "luaScripts:\n"
        "  drop.lua: |\n"
        "    function cb(tag, timestamp, record)\n"
        "      return -1, timestamp, record\n"
        "    end\n"
        "config:\n"
        "  inputs: |\n"
        "    [INPUT]\n"
        "        Name tail\n"
        "        Path /var/log/app.log\n"
        "        Tag app.*\n"
        "        DB /var/log/flb.db\n"
        "        storage.type filesystem\n"
        "  filters: |\n"
        "    [FILTER]\n"
        "        Name lua\n"
        "        Match *\n"
        "        script /fluent-bit/scripts/drop.lua\n"
        "        call cb\n"
        "  outputs: |\n"
        "    [OUTPUT]\n"
        "        Name stdout\n"
        "        Match *\n")

    def _run(self, text):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "values.yaml"
            p.write_text(text)
            return audit_files([str(p)])

    def _sev(self, findings, rule):
        return [f.severity for f in findings if f.rule == rule]

    def test_luascripts_body_audited(self):
        kind, findings = self._run(self.FB)
        self.assertEqual(kind, "fluent-bit")
        self.assertEqual(self._sev(findings, "F281"), ["high"])
        self.assertEqual(self._sev(findings, "G002"), [])

    def test_luascripts_safe_body_no_f281(self):
        _, findings = self._run(self.FB.replace("return -1",
                                                "return 1"))
        self.assertEqual(self._sev(findings, "F281"), [])
        self.assertEqual(self._sev(findings, "G002"), [])

    def test_luascripts_missing_name_g002(self):
        _, findings = self._run(self.FB.replace(
            "scripts/drop.lua", "scripts/typo.lua"))
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_existing_configmap_dead_config_g002(self):
        _, findings = self._run(
            "existingConfigMap: my-config\n"
            "config:\n"
            "  inputs: |\n"
            "    [INPUT]\n"
            "        Name tail\n"
            "        Path /var/log/app.log\n"
            "        Tag app.*\n"
            "  outputs: |\n"
            "    [OUTPUT]\n"
            "        Name stdout\n"
            "        Match *\n")
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_existing_configmap_empty_no_g002(self):
        _, findings = self._run(
            'existingConfigMap: ""\n' + self.FB.split(
                "config:", 1)[1].join(["config:", ""]))
        self.assertEqual(self._sev(findings, "G002"), [])

    def test_vector_existing_configmaps_dead_g002(self):
        kind, findings = self._run(
            "existingConfigMaps:\n"
            "  - my-vector-config\n"
            "customConfig:\n"
            "  sources:\n"
            "    in:\n"
            "      type: stdin\n"
            "  sinks:\n"
            "    out:\n"
            "      type: console\n"
            "      inputs: [in]\n")
        self.assertEqual(kind, "vector")
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_vector_existing_configmaps_empty_no_g002(self):
        _, findings = self._run(
            "existingConfigMaps: []\n"
            "customConfig:\n"
            "  sources:\n"
            "    in:\n"
            "      type: stdin\n"
            "  sinks:\n"
            "    out:\n"
            "      type: console\n"
            "      inputs: [in]\n")
        self.assertEqual(self._sev(findings, "G002"), [])

    def test_configmap_embedded_vrl_audited(self):
        kind, findings = self._run(
            "apiVersion: v1\n"
            "kind: ConfigMap\n"
            "metadata:\n"
            "  name: vector\n"
            "data:\n"
            "  drop.vrl: |\n"
            "    abort\n"
            "  vector.yaml: |\n"
            "    sources:\n"
            "      in:\n"
            "        type: stdin\n"
            "    transforms:\n"
            "      t:\n"
            "        type: remap\n"
            "        inputs: [in]\n"
            "        file: /etc/vector/drop.vrl\n"
            "    sinks:\n"
            "      out:\n"
            "        type: console\n"
            "        inputs: [t]\n")
        self.assertEqual(kind, "vector")
        self.assertTrue(self._sev(findings, "V016"))
        self.assertEqual(self._sev(findings, "G002"), [])


class HelmChartDefaultsAndCollector20261228Test(unittest.TestCase):
    """2026-12-28 corpus batch 12: chart-default shapes.
    The Fluent Bit chart's default config.service references
    Parsers_File /fluent-bit/etc/parsers.conf (image-bundled)
    and /fluent-bit/etc/conf/custom_parsers.conf (rendered
    from config.customParsers, chart default merged in), so a
    partial values override copying that service drew a false
    G002. Dropping the custom_parsers line from an overridden
    service kills customParsers silently (string replaced, not
    merged; chart inserts no line). The successor
    fluent-bit-collector chart uses config.pipeline structured
    YAML and top-level luaScripts; its values audited as
    unknown (G001) and config.luaScripts is a dead key.
    Source: official fluent/helm-charts values/templates,
    checked 2026-12-28."""

    def _run(self, text):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "values.yaml"
            p.write_text(text)
            return audit_files([str(p)])

    def _sev(self, findings, rule):
        return [f.severity for f in findings if f.rule == rule]

    FB = (
        "config:\n"
        "  service: |\n"
        "    [SERVICE]\n"
        "        Flush 1\n"
        "        Parsers_File /fluent-bit/etc/parsers.conf\n"
        "        Parsers_File /fluent-bit/etc/conf/"
        "custom_parsers.conf\n"
        "  customParsers: |\n"
        "    [PARSER]\n"
        "        Name myjson\n"
        "        Format json\n"
        "  inputs: |\n"
        "    [INPUT]\n"
        "        Name tail\n"
        "        Path /var/log/app.log\n"
        "        Tag app.*\n"
        "  outputs: |\n"
        "    [OUTPUT]\n"
        "        Name stdout\n"
        "        Match *\n")

    def test_chart_default_service_no_g002(self):
        kind, findings = self._run(self.FB)
        self.assertEqual(kind, "fluent-bit")
        self.assertEqual(self._sev(findings, "G002"), [])

    def test_custom_parsers_dead_without_parsers_file(self):
        _, findings = self._run(self.FB.replace(
            "        Parsers_File /fluent-bit/etc/conf/"
            "custom_parsers.conf\n", ""))
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_custom_parsers_no_service_override_clean(self):
        text = self.FB.split("  customParsers:")[0].split(
            "config:\n")[0] + "config:\n  customParsers:" \
            + self.FB.split("  customParsers:", 1)[1]
        _, findings = self._run(text)
        self.assertEqual(self._sev(findings, "G002"), [])

    COLLECTOR = (
        "config:\n"
        "  pipeline:\n"
        "    inputs:\n"
        "      - name: tail\n"
        "        path: /var/log/app.log\n"
        "        tag: app.*\n"
        "    filters:\n"
        "      - name: lua\n"
        "        match: \"*\"\n"
        "        script: /fluent-bit/scripts/drop.lua\n"
        "        call: cb\n"
        "    outputs:\n"
        "      - name: stdout\n"
        "        match: \"*\"\n"
        "luaScripts:\n"
        "  drop.lua: |\n"
        "    function cb(tag, timestamp, record)\n"
        "      return -1, timestamp, record\n"
        "    end\n")

    def test_collector_chart_values_audited(self):
        kind, findings = self._run(self.COLLECTOR)
        self.assertEqual(kind, "fluent-bit")
        self.assertEqual(self._sev(findings, "F281"), ["high"])
        self.assertEqual(self._sev(findings, "G001"), [])
        self.assertEqual(self._sev(findings, "G002"), [])

    def test_collector_config_luascripts_dead_key(self):
        text = self.COLLECTOR.replace(
            "luaScripts:\n  drop.lua: |\n"
            "    function cb(tag, timestamp, record)\n"
            "      return -1, timestamp, record\n"
            "    end\n", "")
        text = text.replace(
            "config:\n",
            "config:\n"
            "  luaScripts:\n"
            "    drop.lua: |\n"
            "      function cb(tag, timestamp, record)\n"
            "        return -1, timestamp, record\n"
            "      end\n", 1)
        _, findings = self._run(text)
        self.assertEqual(self._sev(findings, "G002"), ["high"])


class HelmDeadConfigBatch13_20261228Test(unittest.TestCase):
    """2026-12-28 corpus batch 13: Helm values dead config /
    unprovided files (official fluent/helm-charts fluent-bit
    0.59.1 / fluent-bit-collector 1.2.1 and
    vectordotdev/helm-charts values/templates, checked
    2026-12-28). Collector config.extraFiles is not a chart
    key; extraConfig renders to /fluent-bit/etc/conf/<key>.yaml
    but is read only when config.includes lists it;
    config.parsersFile only substitutes a string and the
    chart creates no file there (default is image-bundled).
    Classic args --config away from fluent-bit.conf leaves
    config.* rendered but unread, and unreferenced
    config.extraFiles entries are never loaded. Vector args
    replacing --config-dir /etc/vector/ makes customConfig
    dead, while appending --config merges and stays clean."""

    def _run(self, text):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "values.yaml"
            p.write_text(text)
            return audit_files([str(p)])

    def _sev(self, findings, rule):
        return [f.severity for f in findings if f.rule == rule]

    COLLECTOR = (
        "config:\n"
        "  pipeline:\n"
        "    inputs:\n"
        "      - name: tail\n"
        "        path: /var/log/app.log\n"
        "        tag: app.*\n"
        "        db: /var/log/flb.db\n"
        "    outputs:\n"
        "      - name: stdout\n"
        "        match: \"*\"\n")

    def test_collector_config_extrafiles_dead_key(self):
        _, findings = self._run(
            self.COLLECTOR.replace(
                "config:\n",
                "config:\n"
                "  extraFiles:\n"
                "    my.conf: |\n"
                "      [PARSER]\n"
                "          Name x\n", 1))
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_collector_extraconfig_unincluded_dead(self):
        _, findings = self._run(
            self.COLLECTOR
            + "extraConfig:\n"
              "  upstream:\n"
              "    upstream_servers:\n"
              "      - name: up1\n"
              "        host: example.com\n")
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_collector_extraconfig_included_clean(self):
        text = self.COLLECTOR.replace(
            "  pipeline:\n",
            "  includes:\n"
            "    - upstream.yaml\n"
            "  pipeline:\n", 1)
        _, findings = self._run(
            text
            + "extraConfig:\n"
              "  upstream:\n"
              "    upstream_servers:\n"
              "      - name: up1\n"
              "        host: example.com\n")
        self.assertEqual(self._sev(findings, "G002"), [])

    def test_collector_parsersfile_unprovided_g002(self):
        _, findings = self._run(self.COLLECTOR.replace(
            "  pipeline:\n",
            "  parsersFile: /custom/my-parsers.conf\n"
            "  pipeline:\n", 1))
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_collector_parsersfile_default_clean(self):
        _, findings = self._run(self.COLLECTOR.replace(
            "  pipeline:\n",
            "  parsersFile: /fluent-bit/etc/parsers.conf\n"
            "  pipeline:\n", 1))
        self.assertEqual(self._sev(findings, "G002"), [])

    def test_collector_parsersfile_extraconfig_provided(self):
        text = self.COLLECTOR.replace(
            "  pipeline:\n",
            "  parsersFile: /fluent-bit/etc/conf/myparsers.yaml\n"
            "  includes: [myparsers.yaml]\n"
            "  pipeline:\n", 1)
        _, findings = self._run(
            text
            + "extraConfig:\n"
              "  myparsers:\n"
              "    parsers:\n"
              "      - name: x\n"
              "        format: json\n")
        self.assertEqual(self._sev(findings, "G002"), [])

    CLASSIC = (
        "config:\n"
        "  service: |\n"
        "    [SERVICE]\n"
        "        Flush 1\n"
        "        Parsers_File /fluent-bit/etc/parsers.conf\n"
        "  inputs: |\n"
        "    [INPUT]\n"
        "        Name tail\n"
        "        Path /var/log/app.log\n"
        "        Tag app.*\n"
        "        DB /var/log/flb.db\n"
        "  outputs: |\n"
        "    [OUTPUT]\n"
        "        Name stdout\n"
        "        Match *\n")

    def test_classic_args_yaml_switch_dead_config(self):
        _, findings = self._run(
            "args:\n"
            "  - --workdir=/fluent-bit/etc\n"
            "  - --config=/fluent-bit/etc/conf/fluent-bit.yaml\n"
            + self.CLASSIC
            + "  extraFiles:\n"
              "    fluent-bit.yaml: |\n"
              "      pipeline:\n"
              "        inputs:\n"
              "          - name: tail\n")
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_classic_args_default_config_clean(self):
        _, findings = self._run(
            "args:\n"
            "  - --workdir=/fluent-bit/etc\n"
            "  - --config=/fluent-bit/etc/conf/fluent-bit.conf\n"
            + self.CLASSIC)
        self.assertEqual(self._sev(findings, "G002"), [])

    def test_classic_extrafiles_unreferenced_dead(self):
        _, findings = self._run(
            self.CLASSIC
            + "  extraFiles:\n"
              "    my-parsers.conf: |\n"
              "      [PARSER]\n"
              "          Name myparser\n"
              "          Format json\n")
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_classic_extrafiles_referenced_clean(self):
        text = self.CLASSIC.replace(
            "Parsers_File /fluent-bit/etc/parsers.conf\n",
            "Parsers_File /fluent-bit/etc/parsers.conf\n"
            "        Parsers_File /fluent-bit/etc/conf/"
            "my-parsers.conf\n")
        _, findings = self._run(
            text
            + "  extraFiles:\n"
              "    my-parsers.conf: |\n"
              "      [PARSER]\n"
              "          Name myparser\n"
              "          Format json\n")
        self.assertEqual(self._sev(findings, "G002"), [])

    VECTOR = (
        "customConfig:\n"
        "  sources:\n"
        "    in:\n"
        "      type: stdin\n"
        "  sinks:\n"
        "    out:\n"
        "      type: console\n"
        "      inputs: [in]\n")

    def test_vector_args_replaced_customconfig_dead(self):
        kind, findings = self._run(
            "args:\n"
            "  - --config\n"
            "  - /etc/other/vector.yaml\n"
            + self.VECTOR)
        self.assertEqual(kind, "vector")
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_vector_args_appended_config_merges_clean(self):
        _, findings = self._run(
            "args:\n"
            "  - --config-dir\n"
            "  - /etc/vector/\n"
            "  - --config\n"
            "  - /etc/other/extra.yaml\n"
            + self.VECTOR)
        self.assertEqual(self._sev(findings, "G002"), [])


class HelmBatch14_20261228Test(unittest.TestCase):
    """2026-12-28 corpus batch 14: collector extraConfig bodies
    and Vector customConfig partial shapes. The collector chart
    renders extraConfig values with toYaml into
    /fluent-bit/etc/conf/<key>.yaml (official fluent/helm-charts
    fluent-bit-collector 1.2.1 templates), so a structured body
    is live config when included (or loaded via parsers_file)
    and must be audited merged with the main pipeline; a string
    value renders as a YAML string document Fluent Bit cannot
    load, a service: body duplicates the chart-rendered
    service, and key fluent-bit collides with the main config.
    upstream_servers is a real YAML section (the chart's own
    extraConfig example) and forward upstream: is a real
    destination. Vector customConfig replaces the chart
    defaults wholesale (official vectordotdev/helm-charts
    values), so sinks-only / sources-only values and a probe
    without api.enabled are G002, while a complete customConfig
    and empty customConfig stay clean."""

    def _run(self, text):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "values.yaml"
            p.write_text(text)
            return audit_files([str(p)])

    def _sev(self, findings, rule):
        return [f.severity for f in findings if f.rule == rule]

    COLLECTOR = (
        "config:\n"
        "  includes: [extra.yaml]\n"
        "  pipeline:\n"
        "    inputs:\n"
        "      - name: dummy\n"
        "        dummy: '{\"msg\": \"hi\"}'\n"
        "        rate: 1\n"
        "    outputs:\n"
        "      - name: stdout\n"
        "        match: \"*\"\n"
        "        retry_limit: 'False'\n")

    def test_extraconfig_structured_body_audited(self):
        _, findings = self._run(
            self.COLLECTOR
            + "extraConfig:\n"
              "  extra:\n"
              "    pipeline:\n"
              "      outputs:\n"
              "        - name: http\n"
              "          match: \"*\"\n"
              "          host: example.com\n")
        self.assertEqual(self._sev(findings, "G002"), [])
        self.assertIn("high", self._sev(findings, "F001"))

    def test_extraconfig_string_value_g002(self):
        _, findings = self._run(
            self.COLLECTOR
            + "extraConfig:\n"
              "  extra: |\n"
              "    pipeline:\n"
              "      outputs:\n"
              "        - name: http\n"
              "          match: \"*\"\n")
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_extraconfig_service_body_g002(self):
        _, findings = self._run(
            self.COLLECTOR
            + "extraConfig:\n"
              "  extra:\n"
              "    service:\n"
              "      flush: 5\n")
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_extraconfig_fluent_bit_key_collision_g002(self):
        text = self.COLLECTOR.replace(
            "includes: [extra.yaml]", "includes: [fluent-bit.yaml]")
        _, findings = self._run(
            text
            + "extraConfig:\n"
              "  fluent-bit:\n"
              "    pipeline:\n"
              "      outputs:\n"
              "        - name: stdout\n"
              "          match: \"*\"\n")
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_extraconfig_parsersfile_only_live_no_g002(self):
        text = (
            "config:\n"
            "  parsersFile: /fluent-bit/etc/conf/myparsers.yaml\n"
            "  pipeline:\n"
            "    inputs:\n"
            "      - name: tail\n"
            "        path: /var/log/app.log\n"
            "        parser: myparser\n"
            "        db: /var/log/flb.db\n"
            "    outputs:\n"
            "      - name: stdout\n"
            "        match: \"*\"\n"
            "extraConfig:\n"
            "  myparsers:\n"
            "    parsers:\n"
            "      - name: myparser\n"
            "        format: regex\n"
            "        regex: '^(?<msg>.*)$'\n")
        _, findings = self._run(text)
        self.assertEqual(self._sev(findings, "G002"), [])

    def test_extraconfig_upstream_included_clean(self):
        text = self.COLLECTOR.replace(
            "includes: [extra.yaml]", "includes: [upstream.yaml]")
        _, findings = self._run(
            text
            + "extraConfig:\n"
              "  upstream:\n"
              "    upstream_servers:\n"
              "      - name: up1\n"
              "        nodes:\n"
              "          - name: node-1\n"
              "            host: 127.0.0.1\n"
              "            port: 43000\n")
        self.assertEqual(self._sev(findings, "G002"), [])

    def test_includes_wildcard_self_include_g002(self):
        text = self.COLLECTOR.replace(
            "includes: [extra.yaml]", "includes: ['*.yaml']")
        _, findings = self._run(
            text
            + "extraConfig:\n"
              "  extra:\n"
              "    pipeline:\n"
              "      outputs:\n"
              "        - name: stdout\n"
              "          match: \"*\"\n")
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_upstream_servers_yaml_section_clean(self):
        text = (
            "service:\n"
            "  flush: 1\n"
            "upstream_servers:\n"
            "  - name: up1\n"
            "    nodes:\n"
            "      - name: n1\n"
            "        host: 127.0.0.1\n"
            "        port: 43000\n"
            "pipeline:\n"
            "  inputs:\n"
            "    - name: dummy\n"
            "      dummy: x\n"
            "      rate: 1\n"
            "  outputs:\n"
            "    - name: forward\n"
            "      match: \"*\"\n"
            "      upstream: up1\n")
        _, findings = self._run(text)
        self.assertEqual(self._sev(findings, "G002"), [])
        self.assertEqual(self._sev(findings, "F202"), [])

    VECTOR_SINKS = (
        "role: Agent\n"
        "customConfig:\n"
        "  sinks:\n"
        "    out:\n"
        "      type: console\n"
        "      inputs: [kubernetes_logs]\n"
        "      encoding:\n"
        "        codec: json\n"
        "      target: stdout\n")

    VECTOR_FULL = (
        "role: Agent\n"
        "customConfig:\n"
        "  data_dir: /vector-data-dir\n"
        "  api:\n"
        "    enabled: true\n"
        "    address: 0.0.0.0:8686\n"
        "  sources:\n"
        "    in:\n"
        "      type: stdin\n"
        "  sinks:\n"
        "    out:\n"
        "      type: console\n"
        "      inputs: [in]\n"
        "      encoding:\n"
        "        codec: json\n"
        "      target: stdout\n")

    def test_vector_customconfig_sinks_only_g002(self):
        _, findings = self._run(self.VECTOR_SINKS)
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_vector_customconfig_sources_only_g002(self):
        _, findings = self._run(
            "role: Agent\n"
            "customConfig:\n"
            "  sources:\n"
            "    in:\n"
            "      type: stdin\n")
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_vector_customconfig_complete_clean(self):
        _, findings = self._run(self.VECTOR_FULL)
        self.assertEqual(self._sev(findings, "G002"), [])

    def test_vector_customconfig_empty_clean(self):
        _, findings = self._run(
            "role: Agent\ncustomConfig: {}\n")
        self.assertEqual(self._sev(findings, "G002"), [])

    def test_vector_probe_without_api_g002(self):
        text = self.VECTOR_FULL.replace(
            "  api:\n    enabled: true\n"
            "    address: 0.0.0.0:8686\n", "")
        text += (
            "readinessProbe:\n"
            "  httpGet:\n"
            "    path: /health\n"
            "    port: 8686\n")
        _, findings = self._run(text)
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_vector_probe_with_api_clean(self):
        text = self.VECTOR_FULL + (
            "readinessProbe:\n"
            "  httpGet:\n"
            "    path: /health\n"
            "    port: 8686\n")
        _, findings = self._run(text)
        self.assertEqual(self._sev(findings, "G002"), [])


class TestOfficialCorpus20261228(unittest.TestCase):
    """Official example configs audited 2026-12-28 (false-positive check).

    Sources: vector.dev/docs/reference/configuration (popular example),
    fluent/helm-charts fluent-bit chart default values (rendered),
    docs.fluentbit.io buffering-and-storage, AWS FireLens recommended
    complete configuration. Expected: the AWS recommended config passes
    with info only; the official defaults/examples are flagged only for
    documented real risks (ack/buffer/retry defaults), no G002.
    """

    def _rules(self, text):
        _, findings = audit(text)
        return findings, {f.rule for f in findings}

    def test_aws_firelens_recommended_passes(self):
        text = """
[SERVICE]
    Flush 1
    Grace 120
    storage.path /var/log/flb-storage/
    storage.max_chunks_up 32
    storage.backlog.flush_on_shutdown On
    scheduler.base 10
    scheduler.cap 60
[INPUT]
    Name forward
    unix_path /var/run/fluent.sock
    threaded true
    storage.type filesystem
[OUTPUT]
    Name cloudwatch_logs
    Match *
    region us-west-2
    log_group_name /aws/ecs/my-app
    log_stream_name $(ecs_task_id)
    workers 2
    retry_limit 15
    storage.total_limit_size 10G
"""
        findings, _ = self._rules(text)
        self.assertFalse(
            [f for f in findings if f.severity in ("high", "medium", "low")])

    def test_vector_popular_example_real_risks_only(self):
        text = """
data_dir: "/var/lib/vector"
sources:
  apache_logs:
    type: "file"
    include: ["/var/log/apache2/*.log"]
    ignore_older_secs: 86400
transforms:
  apache_parser:
    inputs: ["apache_logs"]
    type: "remap"
    source: ". = parse_apache_log(.message, format: \\"common\\")"
  apache_sampler:
    inputs: ["apache_parser"]
    type: "sample"
    rate: 2
sinks:
  es_cluster:
    inputs: ["apache_sampler"]
    type: "elasticsearch"
    endpoints: ["http://79.12.221.222:9200"]
    bulk:
      index: "vector-%Y-%m-%d"
  s3_archives:
    inputs: ["apache_parser"]
    type: "aws_s3"
    region: "us-east-1"
    bucket: "my-log-archives"
    key_prefix: "date=%Y-%m-%d"
    compression: "gzip"
    framing:
      method: "newline_delimited"
    encoding:
      codec: "json"
"""
        _, rules = self._rules(text)
        self.assertTrue({"V001", "V002", "V014"} <= rules)
        self.assertNotIn("G002", rules)

    def test_fluent_chart_default_real_risks(self):
        text = """
[SERVICE]
    Flush 1
    Log_Level info
[INPUT]
    Name tail
    Path /var/log/containers/*.log
    multiline.parser docker, cri
    Tag kube.*
    Mem_Buf_Limit 5MB
    Skip_Long_Lines On
[FILTER]
    Name kubernetes
    Match kube.*
    Merge_Log On
    Keep_Log Off
    K8S-Logging.Parser On
    K8S-Logging.Exclude On
[OUTPUT]
    Name es
    Match kube.*
    Host elasticsearch-master
    Logstash_Format On
    Retry_Limit False
"""
        _, rules = self._rules(text)
        self.assertTrue({"F003", "F004", "F258"} <= rules)
        self.assertNotIn("G002", rules)

    def test_fluent_docs_buffering_retry_default(self):
        text = """
service:
  flush: 1
  log_level: info
  storage.path: /var/log/flb-storage/
  storage.max_chunks_up: 128
  storage.backlog.mem_limit: 5M
pipeline:
  inputs:
    - name: cpu
      storage.type: filesystem
  outputs:
    - name: stackdriver
      match: '*'
      storage.total_limit_size: 5M
"""
        findings, rules = self._rules(text)
        # filesystem buffering is recognised (no F003); the only high
        # is the documented Retry_Limit default of 1.
        self.assertNotIn("F003", rules)
        self.assertEqual(
            [f.severity for f in findings if f.rule == "F001"], ["high"])


class TestOfficialHelmValues20261229(unittest.TestCase):
    """Official Helm values files fetched 2026-12-29 (FP check).

    vectordotdev/helm-charts datadog-values.yaml: probe httpGet
    blocks after customConfig became fake sinks (duplicate
    sinks.httpget G002 + V001/V002). fluent/helm-charts
    fluent-bit values.yaml: YAML after config.customParsers was
    absorbed into [PARSER] (invented Tag + duplicate G002).
    """

    def test_vector_probe_blocks_are_not_sinks(self):
        text = (
            "customConfig:\n"
            "  sources:\n"
            "    in:\n"
            "      type: demo_logs\n"
            "  sinks:\n"
            "    out:\n"
            "      type: console\n"
            "      inputs: [in]\n"
            "livenessProbe:\n"
            "  httpGet:\n"
            "    path: /health\n"
            "    port: api\n"
            "readinessProbe:\n"
            "  httpGet:\n"
            "    path: /health\n"
            "    port: api\n")
        _, findings = audit(text)
        self.assertFalse([f for f in findings
                          if "httpget" in f.component
                          or "livenessprobe" in f.component
                          or "readinessprobe" in f.component])
        self.assertNotIn("G002", {f.rule for f in findings})

    def test_fluent_trailing_yaml_not_parser_props(self):
        text = (
            "config:\n"
            "  inputs: |\n"
            "    [INPUT]\n"
            "        Name tail\n"
            "        Path /var/log/containers/*.log\n"
            "        Tag kube.*\n"
            "  outputs: |\n"
            "    [OUTPUT]\n"
            "        Name es\n"
            "        Match kube.*\n"
            "        Host elasticsearch-master\n"
            "  customParsers: |\n"
            "    [PARSER]\n"
            "        Name docker_no_time\n"
            "        Format json\n"
            "        Time_Key time\n"
            "extraFiles: {}\n"
            "volumeMounts:\n"
            "  - name: config\n"
            "    mountPath: /fluent-bit/etc/conf\n"
            "hotReload:\n"
            "  image:\n"
            "    tag: v0.15.0\n")
        _, findings = audit(text)
        self.assertFalse([f for f in findings
                          if "v0.15.0" in f.component])
        self.assertNotIn("G002", {f.rule for f in findings})

    def test_fluent_plain_conf_column0_props_still_parse(self):
        text = (
            "[INPUT]\n"
            "Name tail\n"
            "Path /var/log/app.log\n"
            "Tag app\n"
            "[OUTPUT]\n"
            "Name stdout\n"
            "Match app\n")
        kind, findings = audit(text)
        self.assertEqual(kind, "fluent-bit")
        self.assertIn("F004", {f.rule for f in findings})


class TestG002EnglishDetail20261229(unittest.TestCase):
    """--lang en G001/G002 findings must name the culprit.

    2026-12-29 corpus: the official fluent-bit-kubernetes-logging
    kafka-rest ConfigMap defines Tag_Key twice. The Japanese title
    names the key, but English output showed only the generic
    catalogue text, leaving the user nothing to fix.
    """

    def test_fluent_duplicate_key_names_key_in_english(self):
        text = ('[INPUT]\n    Name dummy\n    Dummy {"a": 1}\n'
                '    Tag app\n'
                '[OUTPUT]\n    Name kafka-rest\n    Match *\n'
                '    Tag_Key _fluent-tag\n    Tag_Key My_Tag_Key\n')
        _, findings = audit(text)
        g002 = [f for f in findings if f.rule == "G002"]
        self.assertTrue(g002)
        self.assertIn("tag_key", g002[0].why_en)
        self.assertIn("tag_key", g002[0].to_dict("en")["detail"])

    def test_vector_duplicate_key_names_key_in_english(self):
        text = ("sources:\n"
                "  app: {type: file, include: ['/var/log/app.log']}\n"
                "sinks:\n  out:\n    type: http\n"
                "    type: blackhole\n    inputs: ['app']\n"
                "    uri: https://example.com\n")
        _, findings = audit(text)
        g002 = [f for f in findings if f.rule == "G002"]
        self.assertTrue(g002)
        self.assertIn("Duplicate definition", g002[0].why_en)

    def test_unresolved_anchor_names_anchor_in_english(self):
        text = ("sources:\n  app: {type: demo_logs}\n"
                "sinks:\n  out:\n    <<: *missing_anchor\n"
                "    type: blackhole\n    inputs: ['app']\n")
        _, findings = audit(text)
        g002 = [f for f in findings if f.rule == "G002"]
        self.assertTrue(g002, [(f.rule, f.title) for f in findings])
        self.assertIn("missing_anchor", g002[0].why_en)

    def test_unknown_kind_english_detail(self):
        _, findings = audit("just some prose\n")
        self.assertEqual(findings[0].rule, "G001")
        self.assertIn("nothing in this file was audited",
                      findings[0].why_en)

    def test_detail_en_absent_from_dict_when_empty(self):
        _, findings = audit((EXAMPLES / "vector-risky.toml").read_text())
        for f in findings:
            if not f.detail_en:
                self.assertNotIn("detail_en", f.to_dict())


class HelmSubchartNested20261229Test(unittest.TestCase):
    """2026-12-29 corpus: umbrella-chart values nest the Vector /
    Fluent Bit chart values under a subchart key (`vector:` /
    `fluent-bit:`), and the official Vector chart README shows a
    parent-managed ConfigMap pattern (global.vectorConfig +
    existingConfigMaps). The dead-config / partial-customConfig /
    probe guards only matched top-level keys, so nested dead
    customConfig audited clean (exit 0) as if live."""

    def _run(self, text):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "values.yaml"
            p.write_text(text)
            return audit_files([str(p)])

    def _sev(self, findings, rule):
        return [f.severity for f in findings if f.rule == rule]

    @staticmethod
    def _nest(key, text):
        return key + ":\n" + "".join(
            "  " + line + "\n" if line else "\n"
            for line in text.splitlines())

    VECTOR_FULL = (
        "customConfig:\n"
        "  data_dir: /vector-data-dir\n"
        "  api:\n"
        "    enabled: true\n"
        "    address: 0.0.0.0:8686\n"
        "  sources:\n"
        "    in:\n"
        "      type: stdin\n"
        "  sinks:\n"
        "    out:\n"
        "      type: console\n"
        "      inputs: [in]\n"
        "      encoding:\n"
        "        codec: json\n"
        "      target: stdout\n")

    def test_nested_vector_existing_dead_custom_g002(self):
        _, findings = self._run(self._nest(
            "vector",
            "existingConfigMaps: [vector-config]\n"
            "dataDir: /vector-data-dir\n" + self.VECTOR_FULL))
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_nested_vector_args_replacement_g002(self):
        _, findings = self._run(self._nest(
            "vector",
            'args: ["--config", "/etc/other/vector.yaml"]\n'
            + self.VECTOR_FULL))
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_nested_vector_partial_custom_g002(self):
        _, findings = self._run(self._nest(
            "vector",
            "customConfig:\n"
            "  sources:\n"
            "    in:\n"
            "      type: stdin\n"))
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_nested_vector_probe_without_api_g002(self):
        text = self.VECTOR_FULL.replace(
            "  api:\n    enabled: true\n"
            "    address: 0.0.0.0:8686\n", "")
        _, findings = self._run(self._nest(
            "vector", text
            + "readinessProbe:\n"
              "  httpGet:\n"
              "    path: /health\n"
              "    port: 8686\n"))
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_nested_vector_complete_clean(self):
        _, findings = self._run(
            self._nest("vector", self.VECTOR_FULL))
        self.assertEqual(self._sev(findings, "G002"), [])

    def test_global_vector_config_existing_clean(self):
        config = self.VECTOR_FULL.split("customConfig:\n", 1)[1]
        config = "".join(
            line[2:] + "\n" if line.startswith("  ") else line
            for line in config.splitlines())
        _, findings = self._run(
            "global:\n"
            + self._nest("  vectorConfig", config).replace(
                "  vectorConfig:\n", "  vectorConfig:\n", 1)
            + "vector:\n"
              "  existingConfigMaps: [vector-config]\n"
              "  dataDir: /vector-data-dir\n")
        self.assertEqual(self._sev(findings, "G002"), [])

    def test_nested_fluent_bit_existing_g002(self):
        _, findings = self._run(self._nest(
            "fluent-bit",
            "existingConfigMap: fluent-bit-config\n"
            "config:\n"
            "  inputs: |\n"
            "    [INPUT]\n"
            "        Name tail\n"
            "        Path /var/log/app.log\n"
            "        Tag app.*\n"
            "  outputs: |\n"
            "    [OUTPUT]\n"
            "        Name stdout\n"
            "        Match *\n"))
        self.assertEqual(self._sev(findings, "G002"), ["high"])

    def test_nested_fluent_bit_args_switch_g002(self):
        _, findings = self._run(self._nest(
            "fluent-bit",
            "args:\n"
            "  - --config\n"
            "  - /fluent-bit/etc/conf/fluent-bit.yaml\n"
            "config:\n"
            "  inputs: |\n"
            "    [INPUT]\n"
            "        Name tail\n"
            "        Path /var/log/app.log\n"
            "        Tag app.*\n"
            "  outputs: |\n"
            "    [OUTPUT]\n"
            "        Name stdout\n"
            "        Match *\n"))
        self.assertEqual(self._sev(findings, "G002"), ["high"])


class TestSourceUrlsLive20261230(unittest.TestCase):
    """Cited source URLs must not be the known-dead forms.

    2026-12-30 link check of all 260 cited URLs found five 404s
    (tcp output, log_to_metrics filter, kmsg input,
    metrics_selector processor, Vector memory enrichment table);
    each was repointed at the live official page. This pins the
    dead fragments out of the module constants so a later edit
    cannot silently reintroduce them. It does not fetch the
    network: liveness is rechecked manually before releases.
    """

    DEAD = (
        "manual/pipeline/outputs/tcp",
        "filters/log-to-metrics",
        "processors/metrics_selector",
        "enrichment-tables/memory",
    )
    # Exact-match only: the dead kmsg URL is a prefix of the live
    # kernel-logs URL, so a substring check would flag the fix.
    DEAD_EXACT = (
        "https://docs.fluentbit.io/manual/pipeline/inputs/kernel-log",
    )
    LIVE = (
        "https://docs.fluentbit.io/manual/data-pipeline/outputs/tcp-and-tls",
        "https://docs.fluentbit.io/manual/data-pipeline/filters/log_to_metrics",
        "https://docs.fluentbit.io/manual/data-pipeline/inputs/kernel-logs",
        "https://docs.fluentbit.io/manual/data-pipeline/processors/metrics-selector",
        "https://vector.dev/docs/reference/configuration/pipeline-components/",
    )

    def _module_strings(self):
        import importlib
        mod = importlib.import_module(audit.__module__)
        out = []

        def scan(obj):
            if isinstance(obj, str):
                out.append(obj)
            elif isinstance(obj, dict):
                for k, v in obj.items():
                    scan(k)
                    scan(v)
            elif isinstance(obj, (list, tuple, set)):
                for v in obj:
                    scan(v)

        for name in dir(mod):
            if not name.startswith("__"):
                scan(getattr(mod, name))
        return out

    def test_no_known_dead_source_urls(self):
        strings = self._module_strings()
        for dead in self.DEAD:
            hits = [s for s in strings if dead in s]
            self.assertEqual(hits, [], f"dead source fragment {dead!r}: {hits[:2]}")
        for dead in self.DEAD_EXACT:
            self.assertNotIn(dead, strings)

    def test_corrected_source_urls_present(self):
        joined = "\n".join(self._module_strings())
        for url in self.LIVE:
            self.assertIn(url, joined)

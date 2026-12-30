"""CLI contract tests: exit codes, --version, flag conflicts.

The exit-code contract (0 pass / 1 findings / 2 usage or config error)
is what CI integration depends on, so it is pinned here separately
from the rule tests in test_audit.py.
"""
import contextlib
import os
import pathlib
import io
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from logpipe_audit import __version__  # noqa: E402
from logpipe_audit.cli import _default_lang, main  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def run_cli(argv, env=None):
    # Pin the locale so default-language output does not depend on
    # the ambient environment (CI runners are en_US, the dev box
    # may be ja_JP): Japanese unless a test passes its own env.
    import unittest.mock as mock
    if env is None:
        env = {"LANG": "ja_JP.UTF-8"}
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.dict(os.environ, env, clear=True), \
            contextlib.redirect_stdout(out), \
            contextlib.redirect_stderr(err):
        try:
            code = main(argv)
        except SystemExit as e:  # argparse --help/--version/errors
            code = e.code
    return code, out.getvalue(), err.getvalue()


class TestCliContract(unittest.TestCase):
    def test_version(self):
        code, out, _ = run_cli(["--version"])
        self.assertEqual(code, 0)
        self.assertIn(__version__, out)

    def test_help_documents_exit_codes(self):
        code, out, _ = run_cli(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("exit codes:", out)

    def test_audit_safe_example_passes(self):
        code, _, _ = run_cli(
            ["audit", str(EXAMPLES / "vector-safe.toml"), "--no-config"])
        self.assertEqual(code, 0)

    def test_audit_risky_example_fails(self):
        code, out, _ = run_cli(
            ["audit", str(EXAMPLES / "vector-risky.toml"), "--no-config"])
        self.assertEqual(code, 1)
        self.assertIn("[HIGH]", out)

    def test_audit_missing_file_is_g002_failure_not_clean_pass(self):
        code, out, _ = run_cli(
            ["audit", str(EXAMPLES / "does-not-exist.yaml"), "--no-config"])
        self.assertEqual(code, 1)
        self.assertIn("G002", out)

    def test_format_flags_conflict_is_usage_error(self):
        for argv in (["--json", "--sarif"], ["--json", "--format", "json"],
                     ["--sarif", "--format", "sarif"]):
            code, _, err = run_cli(
                ["audit", str(EXAMPLES / "vector-safe.toml"),
                 "--no-config"] + argv)
            self.assertEqual(code, 2, argv)
            self.assertIn("併用できない", err)

    def test_tolerance_negative_rate_is_usage_error_not_traceback(self):
        code, _, err = run_cli(
            ["tolerance", str(EXAMPLES / "vector-safe.toml"),
             "--rate-mib-per-min", "-5"])
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", err)

    def test_tolerance_zero_and_conflicting_rates_are_usage_errors(self):
        for argv in (["--rate-mib-per-min", "0"],
                     ["--events-per-sec", "0", "--avg-event-bytes", "500"],
                     ["--rate-mib-per-min", "1", "--events-per-sec", "10",
                      "--avg-event-bytes", "500"],
                     []):
            code, _, _ = run_cli(
                ["tolerance", str(EXAMPLES / "vector-safe.toml")] + argv)
            self.assertEqual(code, 2, argv)

    def test_tolerance_non_finite_rates_are_usage_errors(self):
        for argv in (["--rate-mib-per-min", "nan"],
                     ["--rate-mib-per-min", "inf"],
                     ["--rate-mib-per-min", "1e999"],
                     ["--events-per-sec", "nan",
                      "--avg-event-bytes", "500"],
                     ["--events-per-sec", "10",
                      "--avg-event-bytes", "inf"]):
            code, _, err = run_cli(
                ["tolerance", str(EXAMPLES / "vector-safe.toml")] + argv)
            self.assertEqual(code, 2, argv)
            self.assertNotIn("Traceback", err)

    def test_tolerance_valid_rate_passes(self):
        code, out, _ = run_cli(
            ["tolerance", str(EXAMPLES / "vector-safe.toml"),
             "--rate-mib-per-min", "32"])
        self.assertEqual(code, 0)
        self.assertIn("logpipe-audit tolerance", out)

    def test_tolerance_missing_file_is_usage_error_not_empty_pass(self):
        code, out, err = run_cli(
            ["tolerance", str(EXAMPLES / "does-not-exist.yaml"),
             "--rate-mib-per-min", "32"])
        self.assertEqual(code, 2)
        self.assertIn("toleranceエラー", err)
        self.assertNotIn("Traceback", err)

    def test_tolerance_destination_less_is_usage_error(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "src-only.yaml"
            cfg.write_text("sources:\n  in2:\n    type: stdin\n")
            code, out, err = run_cli(
                ["tolerance", str(cfg), "--rate-mib-per-min", "32"])
        self.assertEqual(code, 2)
        self.assertIn("toleranceエラー", err)
        self.assertNotIn("Traceback", err)

    def test_python_dash_m_logpipe_audit(self):
        proc = subprocess.run(
            [sys.executable, "-m", "logpipe_audit", "--version"],
            capture_output=True, text=True, timeout=30,
            env={"PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin"})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(__version__, proc.stdout)


    def test_errorformat_one_line_per_finding(self):
        code, out, _ = run_cli(
            ["audit", str(EXAMPLES / "vector-risky.toml"), "--no-config",
             "--format", "errorformat"])
        self.assertEqual(code, 1)
        lines = [l for l in out.splitlines() if l.strip()]
        self.assertTrue(lines)
        for line in lines:
            self.assertRegex(line, r"^.+:[0-9]+:[0-9]+: [ewin]: .+")


    def test_output_file_writes_sarif_and_keeps_exit_code(self):
        # MegaLinter cli_sarif_args passes an output file path;
        # findings must still fail the run (exit 1) with the SARIF
        # written to the file, not stdout.
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            out_path = Path(d) / "report.sarif"
            code, out, _ = run_cli(
                ["audit", str(EXAMPLES / "vector-risky.toml"),
                 "--no-config", "--format", "sarif",
                 "--output", str(out_path)])
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            sarif = json.loads(out_path.read_text())
            self.assertEqual(sarif["version"], "2.1.0")

    def test_output_to_missing_dir_is_usage_error(self):
        code, _, err = run_cli(
            ["audit", str(EXAMPLES / "vector-safe.toml"), "--no-config",
             "--output", "/nonexistent-dir-xyz/report.txt"])
        self.assertEqual(code, 2)
        self.assertIn("出力エラー", err)

    def test_multiple_paths_and_double_dash(self):
        # MegaLinter list_of_files: all files in one invocation,
        # after a literal -- separator.
        code, out, _ = run_cli(
            ["audit", "--no-config", "--",
             str(EXAMPLES / "vector-safe.toml"),
             str(EXAMPLES / "fluent-bit-safe.conf")])
        self.assertIn(code, (0, 1))
        self.assertIn("logpipe-audit audit:", out)


class TestMegaLinterDescriptor(unittest.TestCase):
    """MegaLinter external-plugin descriptor contract.

    logpipe-audit is published on PyPI, so the install blocks are
    active; these tests pin the CLI shape, the content markers and
    the version pins so a release cannot ship a stale pin.
    """

    DESCRIPTOR = (ROOT / "mega-linter-plugin-logpipe-audit"
                  / "logpipe-audit.megalinter-descriptor.yml")

    def _text(self):
        return self.DESCRIPTOR.read_text(encoding="utf-8")

    def _markers(self):
        import re
        section = self._text().split("file_contains_regex:", 1)[1]
        section = section.split("\nlinters:", 1)[0]
        return [m.replace("''", "'") for m in re.findall(
            r"^\s+-\s+'(.*)'\s*$", section, re.M)]

    def test_cli_shape_and_sarif_args(self):
        text = self._text()
        for needle in ("descriptor_id: LOGPIPE_AUDIT",
                       "cli_lint_mode: list_of_files",
                       "- file\n      - list_of_files",
                       "cli_lint_extra_args:\n      - audit",
                       'cli_lint_extra_args_after:\n      - "--"',
                       "can_output_sarif: true",
                       "- --format\n      - sarif\n      - --output\n"
                       '      - "{{SARIF_OUTPUT_FILE}}"',
                       "cli_lint_errors_count: sarif",
                       "cli_lint_warnings_count: sarif"):
            self.assertIn(needle, text)

    def test_install_blocks_active_and_pinned(self):
        import re
        text = self._text()
        self.assertIsNotNone(re.search(r"^\s+- RUN pip install", text, re.M))
        self.assertIsNotNone(re.search(r"^\s+native_install:", text, re.M))
        # Pins stay in sync with the package version.
        pins = re.findall(r"logpipe-audit==([0-9][^\"\s]*)", text)
        self.assertEqual(pins, [__version__, __version__])
        self.assertIn('version: "%s"' % __version__, text)

    def test_content_markers_match_examples_not_unrelated(self):
        import re
        markers = [re.compile(p) for p in self._markers()]
        self.assertTrue(markers)
        for path in sorted(EXAMPLES.iterdir()):
            if path.suffix in (".toml", ".yaml", ".yml", ".json", ".conf"):
                body = path.read_text(encoding="utf-8")
                self.assertTrue(
                    any(m.search(body) for m in markers),
                    "example not matched by any marker: %s" % path.name)
        unrelated = [
            "name: CI\non: [push]\njobs:\n  build:\n    runs-on: ubuntu\n",
            '{"name": "x", "sources": ["a.js"], "version": "1.0.0"}',
            "server {\n    listen 80;\n    server_name example.com;\n}\n",
            "services:\n  web:\n    image: nginx\n",
        ]
        for body in unrelated:
            self.assertFalse(
                any(m.search(body) for m in markers),
                "unrelated file matched a marker: %r" % body[:40])



class ActionLangInputTest(unittest.TestCase):
    """The composite Action must be able to emit English reports."""

    def test_action_lang_input(self):
        action = (ROOT / "action.yml").read_text(encoding="utf-8")
        self.assertIn("  lang:\n", action)
        self.assertIn('default: ""', action)
        self.assertIn("lang_args", action)
        self.assertIn("--lang", action)
        self.assertIn("inputs.lang", action)

    def test_action_inputs_via_env_not_shell_interpolation(self):
        # Inputs must reach the shell through env, never through
        # ${{ inputs.* }} interpolation inside the run block: a value
        # like $(touch x) in paths would otherwise execute on the
        # runner. Measured 2026-12-30: env + unquoted expansion
        # word-splits/globs but does not re-evaluate substitutions,
        # and unmatched globs / empty dirs fail as G002, never clean.
        action = (ROOT / "action.yml").read_text(encoding="utf-8")
        env_part, _, run_part = action.partition("run: |")
        self.assertTrue(run_part)
        self.assertNotIn("${{ inputs", run_part)
        for name in ("paths", "fail-on", "kind", "lang"):
            self.assertIn("${{ inputs.%s }}" % name, env_part)


class DiscoverabilityDocsTest(unittest.TestCase):
    """Symptom-first docs and security policy must not regress."""

    def test_symptom_sections_and_security_policy(self):
        en = (ROOT / "README.en.md").read_text(encoding="utf-8")
        ja = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("## Symptoms this checks for", en)
        self.assertIn("Retry_Limit", en)
        self.assertIn("## こんな症状を検査する", ja)
        # Symptom bullets name representative rule IDs so a visitor
        # arriving from a symptom can find the rule; pin them in both
        # languages (IDs verified against the rules catalogue).
        for rule_id in ("V001", "V002", "F003", "F004", "F001", "F258",
                        "V003", "V013", "F011", "F167", "F182", "V116",
                        "F091"):
            self.assertIn(rule_id, en.split("## Install")[0]
                          if "## Install" in en else en[:4000])
            self.assertIn(rule_id, ja[:4000])
        self.assertIn("actions/workflows/ci.yml/badge.svg", ja)
        sec = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
        self.assertIn("never sends your", sec)
        self.assertIn("redact", sec.lower())

    def test_differentiation_section_in_both_languages(self):
        # The Japanese README had a differentiation section that the
        # English README (also the PyPI long description) lacked
        # until 2026-12-30, so English visitors never saw how this
        # differs from validate/--dry-run or pipeline platforms.
        en = (ROOT / "README.en.md").read_text(encoding="utf-8")
        ja = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("## Differentiation", en)
        self.assertLess(en.index("## Differentiation"),
                        en.index("## Known limitations"))
        self.assertIn("Cribl", en)
        self.assertIn("## \u5dee\u5225\u5316", ja)
        self.assertLess(ja.index("## \u5dee\u5225\u5316"),
                        ja.index("## \u65e2\u77e5\u306e\u9650\u754c"))

    def test_english_readme_links_absolute_for_pypi(self):
        # README.en.md is the PyPI long description and PyPI does not
        # rewrite relative links: ](README.md) resolved to
        # pypi.org/project/logpipe-audit/README.md (404, measured
        # 2026-12-29). In-repo links in the English README stay
        # absolute; the Japanese README is GitHub-only and relative.
        en = (ROOT / "README.en.md").read_text(encoding="utf-8")
        for rel in ("](LICENSE)", "](README.md)", "](CHANGELOG.md)"):
            self.assertNotIn(rel, en)
        self.assertIn(
            "](https://github.com/minato-works/logpipe-audit"
            "/blob/main/LICENSE)", en)

    def test_readme_flags_exist_in_cli_help(self):
        # Every --flag the READMEs tell a visitor to type must exist
        # in the CLI help; a renamed flag would strand announcement
        # arrivals at a usage error. Vector's --config-dir and
        # Fluent Bit's --dry-run are the tools' own flags mentioned
        # in prose, not ours (measured 2026-12-30: those two are the
        # only README flags absent from our help, in both languages
        # and both trees).
        import re
        help_text = ""
        for argv in (["--help"], ["audit", "--help"],
                     ["tolerance", "--help"], ["rules", "--help"]):
            code, out, _ = run_cli(argv)
            self.assertEqual(code, 0, argv)
            help_text += out
        help_flags = set(re.findall(r"--[a-z][a-z0-9-]*", help_text))
        foreign = {"--config-dir", "--dry-run"}
        for name in ("README.md", "README.en.md"):
            text = (ROOT / name).read_text(encoding="utf-8")
            readme_flags = set(re.findall(r"--[a-z][a-z0-9-]*", text))
            self.assertEqual(readme_flags - help_flags - foreign,
                             set(), name)

    def test_readme_suppression_example_works_verbatim(self):
        # The suppression example in README.en.md is the first thing
        # a new user copies when a finding is intentional. Copied
        # verbatim it must suppress the F016 info finding on the
        # safe Fluent Bit example (component "OUTPUT http" matching
        # "OUTPUT http (Match *)") without a stale-suppression
        # warning (measured 2026-12-30, both trees).
        import re
        import tempfile
        import textwrap
        en = (ROOT / "README.en.md").read_text(encoding="utf-8")
        m = re.search(r"```yaml\n([ ]*suppressions:\n(?:[ ]+.*\n)*?)"
                      r"[ ]*```", en)
        self.assertIsNotNone(m)
        block = textwrap.dedent(m.group(1))
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "suppressions.yaml"
            cfg.write_text(block, encoding="utf-8")
            code, out, err = run_cli(
                ["audit", str(EXAMPLES / "fluent-bit-safe.conf"),
                 "--config", str(cfg), "--show-suppressed",
                 "--lang", "en"])
        self.assertEqual(code, 0)
        self.assertIn("suppressed: 1", out)
        self.assertIn("[SUPPRESSED] F016", out)
        self.assertNotIn("matched no finding", err)




class TestMergedConfigIntegrity(unittest.TestCase):
    """2026-12-27: merged-config false passes measured against
    Vector 0.64.0 (duplicate id validate exit 78; --config-dir loads
    .hidden.toml) and the --output overwrite of an input file."""

    SAFE_SINK = ('[sinks.out]\ntype = "http"\ninputs = ["in"]\n'
                 'uri = "https://example.com"\n'
                 'encoding.codec = "json"\n'
                 'acknowledgements.enabled = true\n'
                 'buffer.type = "disk"\nbuffer.max_size = 268435488\n')

    def setUp(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, name, body):
        path = self.dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
        return str(path)

    def test_duplicate_sink_across_files_is_g002(self):
        a = self.write("a.toml", '[sources.in]\ntype = "stdin"\n'
                       + self.SAFE_SINK)
        b = self.write("b.toml", self.SAFE_SINK)
        code, out, _ = run_cli(["audit", a, b, "--no-config"])
        self.assertEqual(code, 1)
        self.assertIn("G002", out)

    def test_duplicate_source_only_file_is_g002(self):
        src = self.write("sources.toml", '[sources.in]\ntype = "stdin"\n')
        sink = self.write("sinks.toml", self.SAFE_SINK)
        dup = self.write("dup.toml", '[sources.in]\ntype = "stdin"\n')
        code, out, _ = run_cli(["audit", src, sink, dup, "--no-config"])
        self.assertEqual(code, 1)
        self.assertIn("G002", out)

    def test_split_source_and_sink_files_no_g002(self):
        src = self.write("sources.toml", '[sources.in]\ntype = "stdin"\n')
        sink = self.write("sinks.toml", self.SAFE_SINK)
        code, out, _ = run_cli(["audit", src, sink, "--no-config"])
        self.assertEqual(code, 0)
        self.assertNotIn("G002", out)

    def test_hidden_config_in_directory_is_audited(self):
        self.write("main.toml", '[sources.in]\ntype = "stdin"\n'
                   + self.SAFE_SINK)
        self.write(".hidden.toml",
                   '[sinks.x]\ntype = "http"\ninputs = ["in"]\n'
                   'uri = "https://example.com"\n'
                   'encoding.codec = "json"\n')
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertEqual(code, 1)
        self.assertIn("sinks.x", out)

    def test_hidden_non_config_in_directory_still_skipped(self):
        self.write("main.toml", '[sources.in]\ntype = "stdin"\n'
                   + self.SAFE_SINK)
        self.write(".pre-commit-config.yaml",
                   "repos:\n  - repo: https://example.com\n")
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertEqual(code, 0)
        self.assertNotIn("G002", out)

    def test_non_config_manifests_in_directory_are_skipped(self):
        # 2026-12-28 corpus: a repo scan pulled in the DaemonSet,
        # Chart.yaml, kustomization, compose and workflow files that
        # merely mention fluent-bit and reported a false G002 high
        # for each. They carry no auditable config, so the directory
        # scan skips them; the real config beside them still audits.
        self.write("main.toml", '[sources.in]\ntype = "stdin"\n'
                   + self.SAFE_SINK)
        self.write("daemonset.yaml",
                   "apiVersion: apps/v1\nkind: DaemonSet\nmetadata:\n"
                   "  name: fluent-bit\nspec:\n  template:\n"
                   "    spec:\n      containers:\n"
                   "        - name: fluent-bit\n"
                   "          image: fluent/fluent-bit:5.2\n"
                   "          args: ['-c',"
                   " '/fluent-bit/etc/fluent-bit.conf']\n")
        self.write("Chart.yaml",
                   "apiVersion: v2\nname: fluent-bit\n"
                   "description: Fluent Bit log processor\n"
                   "type: application\nversion: 0.49.0\n"
                   "appVersion: 5.2.2\n")
        self.write("kustomization.yaml",
                   "apiVersion: kustomize.config.k8s.io/v1beta1\n"
                   "kind: Kustomization\nconfigMapGenerator:\n"
                   "  - name: fluent-bit-config\n    files:\n"
                   "      - fluent-bit.conf\n      - parsers.conf\n")
        self.write("docker-compose.yaml",
                   "services:\n  fluent-bit:\n"
                   "    image: fluent/fluent-bit:5.2\n"
                   "    volumes:\n"
                   "      - ./fluent-bit.conf:"
                   "/fluent-bit/etc/fluent-bit.conf:ro\n")
        self.write("ci.yaml",
                   "name: ci\non: [push]\njobs:\n  audit:\n"
                   "    runs-on: ubuntu-latest\n    steps:\n"
                   "      - run: logpipe-audit audit fluent-bit.conf\n")
        self.write("values.yaml",
                   "image:\n  repository: fluent/fluent-bit\n"
                   "  tag: 5.2\nreplicaCount: 1\n")
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertEqual(code, 0, out)
        self.assertNotIn("G002", out)

    def test_ci_and_ansible_yaml_in_directory_are_skipped(self):
        # 2026-12-28 corpus batch 5: Ansible playbooks and the
        # non-GitHub CI files that share a repo with log configs
        # drew a false G002 high each on a repo scan (beside a
        # Fluent Bit .conf, one G002 per top-level key).
        self.write("fluent-bit.conf",
                   "[INPUT]\n    Name tail\n"
                   "    Path /var/log/app.log\n    Tag app\n"
                   "    DB /var/log/flb.db\n"
                   "    storage.type filesystem\n"
                   "    Skip_Long_Lines On\n"
                   "    Mem_Buf_Limit 10MB\n"
                   "[OUTPUT]\n    Name stdout\n    Match app\n"
                   "    Retry_Limit 5\n")
        self.write("playbook.yml",
                   "- hosts: logservers\n  tasks:\n"
                   "    - name: deploy fluent-bit config\n"
                   "      ansible.builtin.template:\n"
                   "        src: fluent-bit.conf.j2\n"
                   "        dest: /etc/fluent-bit/fluent-bit.conf\n")
        self.write("gitlab-ci.yml",
                   "stages: [lint]\naudit:\n  image: python:3.12\n"
                   "  script: [logpipe-audit audit fluent-bit.conf]\n")
        self.write("azure-pipelines.yml",
                   "trigger: [main]\npool: {vmImage: ubuntu-latest}\n"
                   "steps:\n  - script: logpipe-audit audit .\n")
        self.write("bitbucket-pipelines.yml",
                   "image: python:3.12\npipelines:\n  default:\n"
                   "    - step:\n        script: [logpipe-audit audit .]\n")
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertNotIn("G002", out)
        self.assertNotIn("playbook.yml", out)
        self.assertNotIn("gitlab-ci.yml", out)
        # English G002 must name the unaudited file and the
        # duplicate component, not just the generic catalogue why.
        self.write("vector-a.yaml",
                   "sources:\n  in: {type: stdin}\n"
                   "sinks:\n  out:\n    type: blackhole\n"
                   "    inputs: [in]\n")
        self.write("vector-b.yaml",
                   "sources:\n  in: {type: stdin}\n"
                   "sinks:\n  out2:\n    type: blackhole\n"
                   "    inputs: [in]\n")
        self.write("mystery.yaml", "just: some\nplain: yaml\n")
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config",
                                "--lang", "en"])
        self.assertEqual(code, 1, out)
        self.assertIn("mystery.yaml", out)
        self.assertIn("no Vector / Fluent Bit markers", out)
        self.assertIn("defined in both", out)

    def test_observability_and_devtooling_in_directory_are_skipped(self):
        # 2026-12-28 corpus batch 6: the observability neighbours
        # and dev-tooling YAML/JSON/TOML sharing a repo with log
        # configs each drew a false G002 high on a repo scan.
        # Unsupported log pipelines stay G002 on purpose.
        self.write("main.toml", '[sources.in]\ntype = "stdin"\n'
                   + self.SAFE_SINK)
        shapes = {
            "prometheus.yml": "global:\n  scrape_interval: 15s\n"
                "scrape_configs:\n  - job_name: prometheus\n",
            "alertmanager.yml": "route:\n  receiver: default\n"
                "receivers:\n  - name: default\n",
            "datasources.yml": "apiVersion: 1\ndatasources:\n"
                "  - name: Prometheus\n    type: prometheus\n",
            "loki.yml": "auth_enabled: false\nserver:\n"
                "  http_listen_port: 3100\nschema_config:\n"
                "  configs: []\n",
            "traefik.yml": "http:\n  routers:\n    app:\n"
                "      rule: Host(`example.com`)\n",
            "envoy.yml": "static_resources:\n  listeners: []\n",
            "kong.yml": "_format_version: '3.0'\nservices:\n"
                "  - name: app\n",
            "openapi.yml": "openapi: 3.0.3\ninfo:\n"
                "  title: Sample\n  version: 1.0.0\npaths: {}\n",
            "mkdocs.yml": "site_name: Docs\nnav:\n  - Home: index.md\n",
            "Taskfile.yml": "version: '3'\ntasks:\n  build:\n"
                "    cmds: [go build ./...]\n",
            "pre-commit.yml": "repos:\n  - repo: https://example.com\n"
                "    hooks:\n      - id: trailing-whitespace\n",
            "helmfile.yaml": "repositories:\n  - name: bitnami\n"
                "releases:\n  - name: app\n    chart: bitnami/nginx\n",
            "inventory.yml": "all:\n  children:\n    web:\n"
                "      hosts:\n        web1:\n",
            "package.json": '{"name": "app", "scripts": {"test": "jest"}}',
            "tsconfig.json": '{"compilerOptions": {"strict": true}}',
            "schema.json": '{"$schema": "http://json-schema.org/'
                'draft-07/schema#", "type": "object"}',
            "pyproject.toml": '[build-system]\nrequires = ["setuptools"]\n'
                '[project]\nname = "app"\n',
            "Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\n',
        }
        for name, text in shapes.items():
            self.write(name, text)
        # Split-config fragments with no strong markers still
        # belong to the merged config, not to G002.
        self.write("transforms.yaml",
                   "transforms:\n  t:\n    type: remap\n"
                   "    inputs: [in]\n    source: '.x = 1'\n")
        self.write("globals.yaml", "data_dir: /tmp/vector\n"
                   "api:\n  enabled: true\n")
        self.write("empty.yaml", "# nothing here yet\n")
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertEqual(code, 0, out)
        self.assertNotIn("G002", out)
        # Same on the Fluent Bit side: a FILTER-only fragment.
        self.write("flb/fluent-bit.conf",
                   "[INPUT]\n    Name dummy\n    Tag test\n"
                   "    storage.type filesystem\n"
                   "    Mem_Buf_Limit 10MB\n"
                   "[OUTPUT]\n    Name stdout\n    Match test\n"
                   "    Retry_Limit 5\n")
        self.write("flb/filter.conf",
                   "[FILTER]\n    Name grep\n    Match *\n"
                   "    Exclude log debug\n")
        code, out, _ = run_cli(["audit", str(self.dir / "flb"),
                                "--no-config"])
        self.assertNotIn("G002", out)
        # An unsupported log pipeline must not pass silently: it is
        # a pipeline this tool does not audit, not a non-config.
        self.write("otel.yml",
                   "receivers:\n  otlp:\nexporters:\n  debug:\n"
                   "service:\n  pipelines:\n    logs:\n"
                   "      receivers: [otlp]\n      exporters: [debug]\n")
        self.write("filebeat.yml",
                   "filebeat.inputs:\n  - type: filestream\n"
                   "    paths: [/var/log/*.log]\n"
                   "output.elasticsearch:\n  hosts: ['localhost:9200']\n")
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertEqual(code, 1, out)
        self.assertIn("otel.yml", out)
        self.assertIn("filebeat.yml", out)

    def test_platform_and_classic_conf_in_directory_are_skipped(self):
        # 2026-12-28 corpus batch 7: CI / deploy-platform /
        # dev-tooling shapes and classic non-log .conf files
        # (nginx / Redis / PostgreSQL) sharing a repo with log
        # configs each drew a false G002 high on a repo scan.
        # Unsupported log pipelines stay G002 on purpose --
        # including Promtail, which shares scrape_configs with
        # Prometheus and previously passed silently.
        self.write("main.toml", '[sources.in]\ntype = "stdin"\n'
                   + self.SAFE_SINK)
        shapes = {
            "pipeline.yml": "steps:\n  - label: test\n"
                "    command: make test\n",
            "concourse.yml": "jobs:\n  - name: build\n"
                "    plan:\n      - task: test\n"
                "resources:\n  - name: src\n    type: git\n",
            "appveyor.yml": "image: Visual Studio 2022\n"
                "build_script:\n  - msbuild\n",
            "render.yaml": "services:\n  - type: web\n"
                "    name: app\n    env: python\n",
            "fly.toml": 'app = "myapp"\nprimary_region = "nrt"\n',
            "wrangler.toml": 'name = "worker"\n'
                'main = "src/index.js"\n',
            "netlify.toml": '[build]\n  command = "npm run build"\n',
            "deno.json": '{"tasks": {"dev": "deno run main.ts"}}',
            "cdk.json": '{"app": "python3 app.py", "context": {}}',
            "ruff.toml": 'line-length = 88\n[lint]\n'
                'select = ["E", "F"]\n',
            "uv.toml": 'python-preference = "only-managed"\n',
            "semgrep.yml": "rules:\n  - id: no-eval\n"
                "    pattern: eval(...)\n"
                "    languages: [python]\n    severity: ERROR\n",
            "falco_rules.yaml": "- rule: Shell in container\n"
                "  condition: spawned_process\n"
                "  output: shell\n  priority: NOTICE\n",
            "trivy.yaml": "format: table\n"
                "severity: [HIGH, CRITICAL]\n",
            "hugo.yaml": "baseURL: https://example.org/\n"
                "title: My Site\n",
            "_config.yml": "title: My Site\npermalink: pretty\n",
            "config.toml": 'base_url = "https://example.org"\n'
                "compile_sass = true\n",
            "application.yml": "spring:\n  datasource:\n"
                "    url: jdbc:postgresql://db/app\n",
            "database.yml": "default: &default\n"
                "  adapter: postgresql\nproduction:\n"
                "  <<: *default\n  database: app_prod\n",
            "changelog.yaml": "databaseChangeLog:\n"
                "  - changeSet:\n      id: 1\n",
            "meltano.yml": "version: 1\nproject_id: my-project\n"
                "plugins:\n  extractors: []\n",
            "atlantis.yaml": "version: 3\nprojects:\n  - dir: .\n",
            "devspace.yaml": "version: v2beta1\nname: app\n"
                "deployments:\n  app:\n    helm: {}\n",
            "project.garden.yml": "kind: Project\nname: app\n"
                "environments:\n  - name: local\n",
            "app.yaml": "runtime: python312\nservice: default\n"
                "instance_class: F2\n",
            "elasticsearch.yml": "cluster.name: prod\n"
                "node.name: node-1\n",
            "kibana.yml": "server.port: 5601\n"
                "elasticsearch.hosts: ['http://es:9200']\n",
            "consul.json": '{"datacenter": "dc1", '
                '"data_dir": "/opt/consul", "server": true, '
                '"bootstrap_expect": 3}',
            "vault.json": '{"storage": {"file": '
                '{"path": "/opt/vault"}}, "listener": {"tcp": '
                '{"address": "0.0.0.0:8200"}}}',
            "nginx.conf": "user nginx;\nworker_processes auto;\n"
                "events { worker_connections 1024; }\n"
                "http {\n  server {\n    listen 80;\n  }\n}\n",
            "redis.conf": "bind 127.0.0.1\nport 6379\n"
                "daemonize yes\ndir /var/lib/redis\n",
            "postgresql.conf": "listen_addresses = 'localhost'\n"
                "port = 5432\nmax_connections = 100\n",
            "haproxy.conf": "global\n    maxconn 4096\n"
                "frontend web\n    bind *:80\n",
        }
        for name, text in shapes.items():
            self.write(name, text)
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertEqual(code, 0, out)
        self.assertNotIn("G002", out)
        # Unsupported log pipelines must not pass silently.
        self.write("promtail.yaml",
                   "server:\n  http_listen_port: 9080\n"
                   "positions:\n  filename: /tmp/positions.yaml\n"
                   "clients:\n  - url: http://loki:3100/push\n"
                   "scrape_configs:\n  - job_name: system\n"
                   "    static_configs:\n"
                   "      - targets: [localhost]\n"
                   "        labels:\n          __path__: /var/log/*.log\n")
        self.write("fluentd.conf",
                   "<source>\n  @type tail\n"
                   "  path /var/log/app.log\n  tag app\n</source>\n"
                   "<match app>\n  @type stdout\n</match>\n")
        self.write("datadog.yaml",
                   "api_key: PLACEHOLDER\nlogs_enabled: true\n")
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertEqual(code, 1, out)
        self.assertIn("promtail.yaml", out)
        self.assertIn("G002", out)

    def test_ansible_layout_and_classic_conf_in_directory_skipped(self):
        # 2026-12-28 corpus batch 8: Ansible role layout, host /
        # network YAML, dev-tooling JSON and the remaining classic
        # non-log .conf files drew a false G002 high each on a repo
        # scan. Unsupported pipelines stay G002 -- including
        # Grafana Alloy, whose .alloy suffix was not scanned at all
        # and passed silently, and an embedded config inside
        # Terraform / Nomad HCL, which must audit, not vanish.
        self.write("main.toml", '[sources.in]\ntype = "stdin"\n'
                   + self.SAFE_SINK)
        shapes = {
            "roles/fluentbit/defaults/main.yml":
                "fluentbit_flush: 5\nfluentbit_http_port: 2020\n",
            "roles/fluentbit/vars/main.yml":
                "fluentbit_packages:\n  - fluent-bit\n",
            "group_vars/all.yml":
                "ntp_servers:\n  - pool.ntp.org\n",
            "requirements.yml":
                "roles:\n  - name: geerlingguy.docker\n",
            "galaxy.yml":
                "namespace: myorg\nname: coll\nversion: 1.0.0\n",
            "molecule/default/molecule.yml":
                "driver:\n  name: docker\nplatforms:\n"
                "  - name: instance\n    image: ubuntu:24.04\n",
            "netplan.yaml":
                "network:\n  version: 2\n  ethernets:\n"
                "    eth0:\n      dhcp4: true\n",
            "user-data.yaml":
                "#cloud-config\npackages:\n  - curl\n",
            "codefresh.yml":
                "version: '1.0'\nsteps:\n  test:\n"
                "    image: python:3.12\n",
            "application.yaml":
                "server:\n  port: 8080\ndatabase:\n"
                "  host: db.example.com\n",
            "devcontainer.json":
                '{"name": "app", "image": "python:3.12"}',
            "pnpm-workspace.yaml": "packages:\n  - 'apps/*'\n",
            "terraform.tfvars.json": '{"region": "ap-northeast-1"}',
            "main.tf.json":
                '{"resource": {"aws_instance": {"web": {}}}}',
            "consul-service.json":
                '{"service": {"name": "web", "port": 80,'
                ' "check": {"http": "http://localhost/health"}}}',
            "supervisord.conf":
                "[unix_http_server]\nfile=/var/run/supervisor.sock\n"
                "[supervisord]\nlogfile=/var/log/supervisord.log\n"
                "[program:app]\ncommand=/usr/bin/app\n",
            "logrotate.conf":
                "/var/log/app/*.log {\n    daily\n"
                "    rotate 14\n    compress\n}\n",
            "jail.conf":
                "[DEFAULT]\nbantime = 10m\nmaxretry = 5\n"
                "[sshd]\nenabled = true\n",
            "smb.conf":
                "[global]\n   workgroup = WORKGROUP\n"
                "[homes]\n   browseable = no\n",
            "named.conf":
                'options {\n    directory "/var/cache/bind";\n'
                "    recursion yes;\n};\n",
            "dhcpd.conf":
                "subnet 192.168.1.0 netmask 255.255.255.0 {\n"
                "  range 192.168.1.100 192.168.1.200;\n}\n",
            "squid.conf":
                "http_port 3128\nhttp_access deny all\n",
            "keepalived.conf":
                "vrrp_instance VI_1 {\n    state MASTER\n"
                "    virtual_router_id 51\n}\n",
            "chrony.conf":
                "pool pool.ntp.org iburst\nmakestep 1.0 3\n"
                "rtcsync\n",
            "wg0.conf":
                "[Interface]\nPrivateKey = REDACTED\n"
                "Address = 10.0.0.1/24\n[Peer]\n"
                "PublicKey = REDACTED\n",
            "journald.conf": "[Journal]\nStorage=persistent\n",
            "zabbix_agentd.conf":
                "PidFile=/var/run/zabbix/zabbix_agentd.pid\n"
                "ServerActive=192.168.1.10\n",
            "carbon.conf":
                "[cache]\nSTORAGE_DIR = /var/lib/graphite\n"
                "LINE_RECEIVER_PORT = 2003\n",
            "auditd.conf":
                "log_file = /var/log/audit/audit.log\n"
                "max_log_file = 8\nnum_logs = 5\n",
            # Plain IaC without an embedded log config stays out.
            "main.tf":
                'resource "aws_instance" "web" {\n'
                '  ami = "ami-123"\n}\n',
            "consul.hcl":
                'datacenter = "dc1"\ndata_dir = "/opt/consul"\n',
        }
        for name, text in shapes.items():
            self.write(name, text)
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertEqual(code, 0, out)
        self.assertNotIn("G002", out)
        # Unsupported log pipelines must not pass silently.
        self.write("config.alloy",
                   'loki.source.file "logs" {\n'
                   "  targets = []\n"
                   "  forward_to = [loki.write.default.receiver]\n"
                   "}\n")
        self.write("metricbeat.yml",
                   "metricbeat.modules:\n  - module: system\n"
                   "output.elasticsearch:\n"
                   "  hosts: ['localhost:9200']\n")
        self.write("syslog-ng.conf",
                   "@version: 4.8\n"
                   "source s_local { system(); };\n"
                   "destination d_file { file('/var/log/messages'); };"
                   "\nlog { source(s_local);"
                   " destination(d_file); };\n")
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertEqual(code, 1, out)
        self.assertIn("config.alloy", out)
        self.assertIn("metricbeat.yml", out)
        self.assertIn("G002", out)

    def test_embedded_hcl_config_in_directory_is_audited(self):
        # 2026-12-28 corpus batch 8: a Fluent Bit config embedded
        # in a Nomad template (or Vector in Terraform user_data)
        # was invisible to the directory scan -- the repo passed
        # with the embedded pipeline unaudited.
        self.write("job.hcl",
                   'job "app" {\n  group "web" {\n'
                   '    task "fluent-bit" {\n'
                   "      template {\n"
                   "        data = <<EOH\n"
                   "[INPUT]\n    Name tail\n"
                   "    Path /var/log/app.log\n"
                   "[OUTPUT]\n    Name stdout\n"
                   "    Match *\nEOH\n"
                   '        destination = "local/fluent-bit.conf"\n'
                   "      }\n    }\n  }\n}\n")
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertEqual(code, 1, out)
        # The embedded Fluent Bit config audits (tail without DB),
        # it does not vanish with the HCL wrapper.
        self.assertIn("F004", out)
        self.assertIn("/var/log/app.log", out)

    def test_template_and_accompanying_files_in_directory(self):
        # 2026-12-28 corpus batch 9: a Vector / Fluent Bit config
        # kept only as an Ansible template (vector.yaml.j2), the
        # .vrl drop logic, a Fluent Bit Lua filter, and unsupported
        # pipelines under .properties / .xml / .pipeline were not
        # scanned at all, so a repo scan passed with them unaudited.
        # Generic suffixes need a content signature: an nginx
        # template, a Neovim init.lua, Spring properties and a
        # pom.xml beside the real config stay out.
        self.write("main.toml", '[sources.in]\ntype = "stdin"\n'
                   + self.SAFE_SINK)
        self.write("nginx.conf.j2",
                   "server {\n    listen 80;\n}\n")
        self.write("init.lua", "vim.opt.number = true\n")
        self.write("application.properties",
                   "server.port=8080\n"
                   "spring.application.name=app\n")
        self.write("pom.xml",
                   "<project><modelVersion>4.0.0</modelVersion>"
                   "</project>\n")
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertEqual(code, 0, out)
        self.assertNotIn("G002", out)
        self.write("roles/vector/templates/vector.yaml.j2",
                   "sources:\n  app_in:\n    type: file\n"
                   "    include: ['/var/log/app.log']\n"
                   "sinks:\n  app_out:\n    type: http\n"
                   "    inputs: [app_in]\n"
                   "    uri: http://example.com\n")
        self.write("transform.vrl",
                   'if .level == "debug" { abort }\n')
        self.write("filter.lua",
                   "function cb(tag, ts, record)\n"
                   "  return -1, ts, record\nend\n")
        self.write("connect.properties",
                   "name=file-source\n"
                   "connector.class=FileStreamSource\n"
                   "tasks.max=1\n")
        self.write("logback.xml",
                   '<configuration><appender name="STDOUT" '
                   'class="ch.qos.logback.core.ConsoleAppender"/>'
                   "</configuration>\n")
        self.write("logstash.pipeline",
                   "input { beats { port => 5044 } }\n"
                   "output { stdout {} }\n")
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertEqual(code, 1, out)
        self.assertIn("G002", out)
        # The templated Vector config itself audits (http sink
        # without acknowledgements), it is not just G002'd.
        self.assertIn("sinks.app_out", out)
        for name in ("vector.yaml.j2", "transform.vrl",
                     "filter.lua", "connect.properties",
                     "logback.xml", "logstash.pipeline"):
            self.assertIn(name, out)

    def test_embedded_config_manifest_in_directory_still_audited(self):
        # The skip above must not swallow a ConfigMap that embeds a
        # real (risky) config, nor a Fluent Operator CRD, which stays
        # G002 because it is recognised but unsupported.
        self.write("configmap.yaml",
                   "apiVersion: v1\nkind: ConfigMap\nmetadata:\n"
                   "  name: fluent-bit-config\ndata:\n"
                   "  fluent-bit.conf: |\n"
                   "    [INPUT]\n"
                   "        Name tail\n"
                   "        Path /var/log/app.log\n"
                   "        Tag app\n"
                   "    [OUTPUT]\n"
                   "        Name stdout\n"
                   "        Match app\n")
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertEqual(code, 1, out)
        self.assertIn("F003", out)
        self.write("clusteroutput.yaml",
                   "apiVersion: fluentbit.fluent.io/v1alpha2\n"
                   "kind: ClusterOutput\nmetadata:\n  name: es\n"
                   "spec:\n  es:\n    host: elasticsearch\n")
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertEqual(code, 1, out)
        self.assertIn("G002", out)

    def test_explicit_manifest_file_is_still_unaudited_g001(self):
        # Naming a manifest explicitly is a targeting mistake, not a
        # clean audit: it must not pass silently.
        ds = self.write("daemonset.yaml",
                        "apiVersion: apps/v1\nkind: DaemonSet\n"
                        "metadata:\n  name: fluent-bit\n")
        code, out, _ = run_cli(["audit", ds, "--no-config"])
        self.assertEqual(code, 1, out)
        self.assertIn("G001", out)
        # resources: contains sources: as a substring; that must not
        # classify a kustomization as a Vector config with no
        # findings (false clean pass, 2026-12-28 corpus).
        kust = self.write("kustomization.yaml",
                          "apiVersion: kustomize.config.k8s.io/v1beta1\n"
                          "kind: Kustomization\nresources:\n"
                          "  - daemonset.yaml\n")
        code, out, _ = run_cli(["audit", kust, "--no-config"])
        self.assertEqual(code, 1, out)
        self.assertIn("G001", out)
        # Flow-style Vector YAML on one line is still Vector.
        flow = self.write("flow.yaml",
                          "{sources: {in: {type: stdin}}, sinks: "
                          "{out: {type: blackhole, inputs: [in]}}}\n")
        code, out, _ = run_cli(["audit", flow, "--no-config"])
        self.assertIn("kind=vector", out)

    def test_output_refuses_to_overwrite_input_or_suppression(self):
        cfg = self.write("cfg.toml", '[sources.in]\ntype = "stdin"\n'
                         + self.SAFE_SINK)
        before = pathlib.Path(cfg).read_text(encoding="utf-8")
        code, _, err = run_cli(
            ["audit", cfg, "--no-config", "--output", cfg])
        self.assertEqual(code, 2)
        self.assertEqual(pathlib.Path(cfg).read_text(encoding="utf-8"),
                         before)
        sup = self.write("sup.yaml", "suppressions: []\n")
        code, _, err = run_cli(
            ["audit", cfg, "--config", sup, "--output", sup])
        self.assertEqual(code, 2)
        self.assertEqual(pathlib.Path(sup).read_text(encoding="utf-8"),
                         "suppressions: []\n")

    RISKY_YAML = ("sources:\n  in2:\n    type: demo_logs\n"
                  "sinks:\n  out2:\n    type: blackhole\n"
                  "    inputs: [nonexistent]\n")

    def _symlink(self, target, link):
        import os
        try:
            os.symlink(target, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")

    def test_symlinked_subdir_in_directory_is_audited(self):
        # 2026-12-27: a config tree reached through a symlinked
        # directory was silently skipped by the directory scan,
        # so CI passed on a partial audit.
        import os
        self.write("main.toml", '[sources.in]\ntype = "stdin"\n'
                   + self.SAFE_SINK)
        real = self.dir / "elsewhere"
        real.mkdir()
        (real / "risky.yaml").write_text(self.RISKY_YAML,
                                         encoding="utf-8")
        scan = self.dir / "scan"
        scan.mkdir()
        (scan / "main.toml").write_text(
            '[sources.in]\ntype = "stdin"\n' + self.SAFE_SINK,
            encoding="utf-8")
        self._symlink(real, scan / "linked")
        code, out, _ = run_cli(["audit", str(scan), "--no-config"])
        self.assertEqual(code, 1)
        self.assertIn("sinks.out2", out)

    def test_symlink_cycle_in_directory_terminates(self):
        self.write("main.toml", '[sources.in]\ntype = "stdin"\n'
                   + self.SAFE_SINK)
        self._symlink(self.dir, self.dir / "loop")
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertEqual(code, 0)
        self.assertNotIn("G002", out)

    def test_broken_config_symlink_in_directory_is_g002(self):
        self.write("main.toml", '[sources.in]\ntype = "stdin"\n'
                   + self.SAFE_SINK)
        self._symlink(self.dir / "nope.yaml", self.dir / "broken.yaml")
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertEqual(code, 1)
        self.assertIn("G002", out)

    def test_extensionless_and_cfg_configs_in_directory_audited(self):
        self.write("main.toml", '[sources.in]\ntype = "stdin"\n'
                   + self.SAFE_SINK)
        self.write("extra", self.RISKY_YAML)
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertEqual(code, 1)
        self.assertIn("sinks.out2", out)

    def test_prose_extensionless_file_not_pulled_into_scan(self):
        self.write("main.toml", '[sources.in]\ntype = "stdin"\n'
                   + self.SAFE_SINK)
        self.write("LICENSE",
                   "fluent-bit and sources: are mentioned here\n")
        self.write("notes.txt", self.RISKY_YAML)
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertEqual(code, 0)
        self.assertNotIn("G002", out)

    def test_output_refuses_hardlink_and_include_overwrite(self):
        import os
        cfg = self.write("cfg.toml", '[sources.in]\ntype = "stdin"\n'
                         + self.SAFE_SINK)
        before = pathlib.Path(cfg).read_text(encoding="utf-8")
        hard = self.dir / "report.txt"
        try:
            os.link(cfg, hard)
        except OSError:
            self.skipTest("hardlinks unavailable")
        code, _, _ = run_cli(
            ["audit", cfg, "--no-config", "--output", str(hard)])
        self.assertEqual(code, 2)
        self.assertEqual(pathlib.Path(cfg).read_text(encoding="utf-8"),
                         before)
        inc = self.write("inc.conf",
                         "[OUTPUT]\n    Name null\n    Match *\n")
        main_cfg = self.write(
            "main.conf",
            "[SERVICE]\n    Flush 1\n@INCLUDE inc.conf\n"
            "[INPUT]\n    Name dummy\n")
        code, _, _ = run_cli(
            ["audit", main_cfg, "--no-config", "--output", inc])
        self.assertEqual(code, 2)
        self.assertIn("[OUTPUT]",
                      pathlib.Path(inc).read_text(encoding="utf-8"))


class TestEnglishCatalog(unittest.TestCase):
    """--lang en / rules / title_en: English titles for every rule."""

    def test_catalog_covers_every_known_rule_in_english(self):
        from logpipe_audit.audit import KNOWN_RULES
        from logpipe_audit.catalog import RULE_TITLES_EN
        self.assertEqual(set(RULE_TITLES_EN), set(KNOWN_RULES))
        for rule, title in RULE_TITLES_EN.items():
            self.assertTrue(title.strip(), rule)
            # No Japanese kana/kanji may leak into the English title.
            self.assertTrue(all(ord(c) < 0x3000 for c in title),
                            (rule, title))

    def test_lang_en_text_is_english_and_concise(self):
        code, out, _ = run_cli(
            ["audit", str(EXAMPLES / "vector-risky.toml"),
             "--no-config", "--lang", "en"])
        self.assertEqual(code, 1)
        self.assertIn("[HIGH]", out)
        self.assertIn("acknowledgements disabled", out)
        self.assertNotIn("修正:", out)

    def test_json_findings_carry_title_en(self):
        import json as _json
        code, out, _ = run_cli(
            ["audit", str(EXAMPLES / "vector-risky.toml"),
             "--no-config", "--json"])
        self.assertEqual(code, 1)
        findings = _json.loads(out)["findings"]
        self.assertTrue(findings)
        for f in findings:
            self.assertTrue(f["title_en"].strip(), f["rule"])

    def test_rules_subcommand_lists_catalog(self):
        code, out, _ = run_cli(["rules"])
        self.assertEqual(code, 0)
        lines = [l for l in out.splitlines() if l.strip()]
        self.assertEqual(len(lines), 515)
        self.assertTrue(any(l.startswith("V001 ") for l in lines))
        self.assertTrue(any(l.startswith("G002 ") for l in lines))

    def test_why_fix_en_covers_examples_in_english(self):
        from logpipe_audit.audit import KNOWN_RULES
        from logpipe_audit.catalog import RULE_WHY_FIX_EN
        # Full coverage: every rule has English why/fix, so a
        # new rule without one fails the suite.
        self.assertEqual(set(RULE_WHY_FIX_EN), set(KNOWN_RULES))
        # Every rule firing on the bundled examples has why/fix.
        import glob as _glob
        import json as _json
        fired = set()
        for cfg in sorted(_glob.glob(str(EXAMPLES / "*"))):
            code, out, _ = run_cli(["audit", cfg, "--no-config",
                                    "--json"])
            for f in _json.loads(out)["findings"]:
                fired.add(f["rule"])
                if f["rule"] in RULE_WHY_FIX_EN:
                    self.assertTrue(f["why_en"].strip(), f["rule"])
                    self.assertTrue(f["fix_en"].strip(), f["rule"])
        self.assertTrue(fired <= set(RULE_WHY_FIX_EN),
                        fired - set(RULE_WHY_FIX_EN))
        # Core-rules batch: first-real-config rules keep English
        # why/fix too, not only the demo path.
        core = ['V004', 'V007', 'V008', 'V009', 'V010', 'V011', 'V012', 'V014', 'V015', 'V016', 'V017', 'F006', 'F007', 'F008', 'F010', 'F012', 'F014', 'F015', 'F017', 'F018']
        core += ['V019', 'V020', 'V021', 'V022', 'V023', 'V024', 'V025', 'V026', 'V027', 'V028', 'V029', 'V030', 'V031', 'V032', 'V033', 'V034', 'V035', 'V036', 'V037', 'V038', 'V039', 'V040', 'F021', 'F022', 'F023', 'F024', 'F025', 'F026', 'F027', 'F028', 'F029', 'F030', 'F031', 'F033', 'F034', 'F035', 'F036', 'F037', 'F038', 'F039', 'F040']
        core += ['V041', 'V042', 'V043', 'V044', 'V045', 'V046', 'V047', 'V048', 'V049', 'V050', 'V051', 'V052', 'V053', 'V054', 'V055', 'V056', 'V057', 'V058', 'V059', 'V060', 'F041', 'F042', 'F043', 'F044', 'F045', 'F046', 'F047', 'F048', 'F049', 'F050', 'F051', 'F052', 'F053', 'F054', 'F055', 'F056', 'F057', 'F058', 'F059', 'F060']
        core += ['V061', 'V062', 'V063', 'V064', 'V065', 'V066', 'V067', 'V068', 'V069', 'V070', 'V071', 'V072', 'V073', 'V074', 'V075', 'V076', 'V077', 'V078', 'V079', 'V080', 'F061', 'F062', 'F063', 'F064', 'F065', 'F066', 'F067', 'F068', 'F069', 'F070', 'F071', 'F072', 'F073', 'F074', 'F075', 'F076', 'F077', 'F078', 'F079', 'F080']
        core += ['V081', 'V082', 'V083', 'V084', 'V085', 'V086', 'V087', 'V088', 'V089', 'V090', 'V091', 'V092', 'V093', 'V094', 'V095', 'V096', 'V097', 'V098', 'V099', 'V100', 'F081', 'F082', 'F083', 'F084', 'F085', 'F086', 'F087', 'F088', 'F089', 'F090', 'F091', 'F092', 'F093', 'F094', 'F095', 'F096', 'F097', 'F098', 'F099', 'F100']
        core += ['V101', 'V102', 'V103', 'V104', 'V105', 'V106', 'V107', 'V108', 'V109', 'V110', 'V111', 'V112', 'V113', 'V114', 'V115', 'V116', 'V117', 'V118', 'V119', 'V120', 'F101', 'F102', 'F103', 'F104', 'F105', 'F106', 'F107', 'F108', 'F109', 'F110', 'F111', 'F112', 'F113', 'F114', 'F115', 'F116', 'F117', 'F118', 'F119', 'F120']
        core += ['V121', 'V122', 'V123', 'V124', 'V125', 'V126', 'V127', 'V128', 'V129', 'V130', 'V131', 'V132', 'V133', 'V134', 'V135', 'V136', 'V137', 'V138', 'V139', 'V140', 'F121', 'F122', 'F123', 'F124', 'F125', 'F126', 'F127', 'F128', 'F129', 'F130', 'F131', 'F132', 'F133', 'F134', 'F135', 'F136', 'F137', 'F138', 'F139', 'F140']
        core += ['V141', 'V142', 'V143', 'V144', 'V145', 'V146', 'V147', 'V148', 'V149', 'V150', 'V151', 'V152', 'V153', 'V154', 'V155', 'V156', 'V157', 'V158', 'V159', 'V160', 'F141', 'F142', 'F143', 'F144', 'F145', 'F146', 'F147', 'F148', 'F149', 'F150', 'F151', 'F152', 'F153', 'F154', 'F155', 'F156', 'F157', 'F158', 'F159', 'F160']
        core += ['V161', 'V162', 'V163', 'V164', 'V165', 'V166', 'V167', 'V168', 'V169', 'V170', 'V171', 'V172', 'V173', 'V174', 'V175', 'V176', 'V177', 'V178', 'V179', 'V180', 'F161', 'F162', 'F163', 'F164', 'F165', 'F166', 'F167', 'F168', 'F169', 'F170', 'F171', 'F172', 'F173', 'F174', 'F175', 'F176', 'F177', 'F178', 'F179', 'F180']
        core += ['V181', 'V182', 'V183', 'V184', 'V185', 'V186', 'V187', 'V188', 'V189', 'V190', 'V191', 'V192', 'V193', 'V194', 'V195', 'V196', 'V197', 'V198', 'V199', 'V200', 'F181', 'F182', 'F183', 'F184', 'F185', 'F186', 'F187', 'F188', 'F189', 'F190', 'F191', 'F192', 'F193', 'F194', 'F195', 'F196', 'F197', 'F198', 'F199', 'F200']
        core += ['V201', 'V202', 'V203', 'V204', 'V205', 'V206', 'V207', 'V208', 'F201', 'F202', 'F203', 'F204', 'F205', 'F206', 'F207', 'F208', 'F209', 'F210', 'F211', 'F212', 'F213', 'F214', 'F215', 'F216', 'F217', 'F218', 'F219', 'F220', 'F221', 'F222', 'F223', 'F224', 'F225', 'F226', 'F227', 'F228', 'F229', 'F230', 'F231', 'F232']
        core += ['F233', 'F234', 'F235', 'F236', 'F237', 'F238', 'F239', 'F240', 'F241', 'F242', 'F243', 'F244', 'F245', 'F246', 'F247', 'F248', 'F249', 'F250', 'F251', 'F252', 'F253', 'F254', 'F255', 'F256', 'F257', 'F258', 'F259', 'F260', 'F261', 'F262', 'F263', 'F264', 'F265', 'F266', 'F267', 'F268', 'F269', 'F270', 'F271', 'F272']
        core += ['F273', 'F274', 'F275', 'F276', 'F277', 'F278', 'F279', 'F280', 'F281', 'F282', 'F283', 'F284', 'F285', 'F286', 'F287', 'F288', 'F289', 'F290', 'F291', 'F292', 'F293', 'F294', 'F295', 'F296', 'F297', 'F298', 'F299', 'F300', 'F301', 'F302', 'F303', 'F304', 'F305']
        self.assertTrue(set(core) <= set(RULE_WHY_FIX_EN),
                        set(core) - set(RULE_WHY_FIX_EN))
        for rule, (why, fix) in RULE_WHY_FIX_EN.items():
            self.assertTrue(why.strip() and fix.strip(), rule)
            self.assertTrue(all(ord(c) < 0x3000 for c in why + fix),
                            rule)

    def test_why_fix_en_info_placeholder_variant(self):
        # Rules whose info firing means "placeholder of unknown
        # effect" and whose above-info firing means the explicit
        # risky value get matching English text per severity:
        # explicit findings must not be told their value is a
        # placeholder, and info findings must say so.
        from logpipe_audit.audit import Finding, KNOWN_RULES
        from logpipe_audit.catalog import RULE_WHY_FIX_EN, RULE_WHY_FIX_EN_INFO
        self.assertTrue(RULE_WHY_FIX_EN_INFO)
        self.assertTrue(set(RULE_WHY_FIX_EN_INFO) <= set(KNOWN_RULES))
        for rule, (why, fix) in RULE_WHY_FIX_EN_INFO.items():
            self.assertTrue(why.strip() and fix.strip(), rule)
            self.assertTrue(all(ord(c) < 0x3000 for c in why + fix),
                            rule)
            info = Finding(rule, "info", "t", "d", "f")
            self.assertEqual(info.why_en, why, rule)
            self.assertEqual(info.fix_en, fix, rule)
            self.assertIn("placeholder", info.why_en.lower(), rule)
            explicit = Finding(rule, "low", "t", "d", "f")
            self.assertEqual(explicit.why_en,
                             RULE_WHY_FIX_EN[rule][0], rule)
            self.assertEqual(explicit.fix_en,
                             RULE_WHY_FIX_EN[rule][1], rule)
            self.assertNotIn("placeholder",
                             (explicit.why_en
                              + explicit.fix_en).lower(), rule)

    def test_lang_en_json_primary_fields_are_english(self):
        import json as _json
        code, out, _ = run_cli(
            ["audit", str(EXAMPLES / "vector-risky.toml"),
             "--no-config", "--json", "--lang", "en"])
        self.assertEqual(code, 1)
        for f in _json.loads(out)["findings"]:
            for key in ("title", "detail", "fix", "source",
                        "applies_to"):
                self.assertTrue(
                    all(ord(c) < 0x3000 for c in f[key]),
                    (f["rule"], key, f[key]))
            self.assertEqual(f["title"], f["title_en"])
            self.assertIn("title_ja", f)
        # Japanese mode keeps Japanese primary fields.
        code, out, _ = run_cli(
            ["audit", str(EXAMPLES / "vector-risky.toml"),
             "--no-config", "--json"])
        f = _json.loads(out)["findings"][0]
        self.assertTrue(any(ord(c) >= 0x3000 for c in f["title"]))

    def test_tolerance_lang_en_text_json_and_errors(self):
        import json as _json
        code, out, _ = run_cli(
            ["tolerance", str(EXAMPLES / "vector-risky.toml"),
             "--rate-mib-per-min", "10", "--lang", "en"])
        self.assertEqual(code, 0)
        self.assertIn("inflow", out)
        self.assertTrue(all(ord(c) < 0x3000 for c in out), out)
        code, out, _ = run_cli(
            ["tolerance", str(EXAMPLES / "fluent-bit-risky.conf"),
             "--rate-mib-per-min", "10", "--lang", "en", "--json"])
        self.assertEqual(code, 0)
        for row in _json.loads(out)["buffers"]:
            self.assertTrue(
                all(ord(c) < 0x3000 for c in row["note"]), row)
            self.assertIn("note_ja", row)
        code, _, err = run_cli(
            ["tolerance", str(EXAMPLES / "vector-risky.toml"),
             "--lang", "en"])
        self.assertEqual(code, 2)
        self.assertIn("is required", err)

    def test_lang_en_prints_why_fix_and_clean_source_url(self):
        code, out, _ = run_cli(
            ["audit", str(EXAMPLES / "fluent-bit-risky.conf"),
             "--no-config", "--lang", "en"])
        self.assertEqual(code, 1)
        self.assertIn("fix: Set storage.type filesystem", out)
        # Sources link the manual section page, not the homepage:
        # English output strips the parenthetical section name,
        # so a homepage citation carried no bearing on the rule.
        self.assertIn(
            "source: https://docs.fluentbit.io/manual/"
            "data-pipeline/buffering", out)
        self.assertIn(
            "source: https://docs.fluentbit.io/manual/"
            "data-pipeline/inputs/tail", out)
        self.assertNotIn("source: https://docs.fluentbit.io\n", out)
        # No Japanese notes may leak into the English report.
        self.assertTrue(all(ord(c) < 0x3000 for c in out), out)

    def test_lang_en_source_lists_every_cited_url(self):
        # G002 cites both vendors' docs; English output used to
        # keep only the first URL, pointing Vector readers at
        # Fluent Bit documentation. Every cited URL must survive
        # in text, JSON and SARIF (helpUri stays a single URL).
        import json as _json
        code, out, _ = run_cli(
            ["audit", "/nonexistent/vector.toml",
             "--no-config", "--lang", "en"])
        self.assertEqual(code, 1)
        self.assertIn(
            "source: https://docs.fluentbit.io/manual/"
            "administration/configuring-fluent-bit/classic-mode/"
            "configuration-file / "
            "https://vector.dev/docs/reference/configuration/", out)
        code, out, _ = run_cli(
            ["audit", "/nonexistent/vector.toml", "--no-config",
             "--lang", "en", "--json"])
        self.assertEqual(code, 1)
        g002 = [f for f in _json.loads(out)["findings"]
                if f["rule"] == "G002"]
        self.assertTrue(g002)
        self.assertIn("https://vector.dev/docs/reference/"
                      "configuration/", g002[0]["source"])
        code, out, _ = run_cli(
            ["audit", "/nonexistent/vector.toml", "--no-config",
             "--lang", "en", "--sarif"])
        self.assertEqual(code, 1)
        rules = _json.loads(out)["runs"][0]["tool"]["driver"]["rules"]
        g002_rule = [r for r in rules if r["id"] == "G002"][0]
        self.assertEqual(
            g002_rule["helpUri"],
            "https://docs.fluentbit.io/manual/administration/"
            "configuring-fluent-bit/classic-mode/configuration-file")
        self.assertIn("https://vector.dev/docs/reference/"
                      "configuration/",
                      g002_rule["help"]["markdown"])


class TestStdinConfig(unittest.TestCase):
    """`-` reads stdin so rendered configs can be piped in
    (helm template | audit -), the flow README recommends."""

    def run_stdin(self, argv, data: bytes):
        out, err = io.StringIO(), io.StringIO()
        fake = io.TextIOWrapper(io.BytesIO(data))
        old = sys.stdin
        sys.stdin = fake
        try:
            with contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(err):
                code = main(argv)
        finally:
            sys.stdin = old
        return code, out.getvalue(), err.getvalue()

    def test_stdin_vector_risky_and_safe(self):
        risky = (EXAMPLES / "vector-risky.toml").read_bytes()
        code, out, _ = self.run_stdin(
            ["audit", "-", "--no-config"], risky)
        self.assertEqual(code, 1)
        self.assertIn("kind=vector", out)
        self.assertIn("V001", out)
        safe = (EXAMPLES / "vector-safe.toml").read_bytes()
        code, out, _ = self.run_stdin(
            ["audit", "-", "--no-config"], safe)
        self.assertEqual(code, 0)

    def test_stdin_fluent_bit_and_empty(self):
        risky = (EXAMPLES / "fluent-bit-risky.conf").read_bytes()
        code, out, _ = self.run_stdin(
            ["audit", "-", "--no-config"], risky)
        self.assertEqual(code, 1)
        self.assertIn("kind=fluent-bit", out)
        code, out, _ = self.run_stdin(
            ["audit", "-", "--no-config"], b"")
        self.assertEqual(code, 1)  # unknown kind is never a clean pass
        self.assertIn("G001", out)

    def test_stdin_mixed_with_file_and_duplicate_dash(self):
        import json as _json
        risky = (EXAMPLES / "vector-risky.toml").read_bytes()
        code, out, _ = self.run_stdin(
            ["audit", "-", "-",
             str(EXAMPLES / "fluent-bit-safe.conf"),
             "--no-config", "--json"], risky)
        self.assertEqual(code, 1)
        payload = _json.loads(out)
        self.assertEqual(payload["kind"], "mixed")
        self.assertTrue(any(f["rule"] == "V001"
                            for f in payload["findings"]))

    def test_stdin_tolerance(self):
        risky = (EXAMPLES / "vector-risky.toml").read_bytes()
        code, out, _ = self.run_stdin(
            ["tolerance", "-", "--rate-mib-per-min", "32"], risky)
        self.assertEqual(code, 0)
        self.assertIn("kind=vector", out)



class TestReferencedScriptFiles(unittest.TestCase):
    """2026-12-28 corpus batch 10: a remap `file:` / lua `script`
    reference was never followed -- a missing drop.vrl audited
    clean (exit 0) while Vector 0.64.0 validate exits 78, a
    missing lua script drew no specific finding while Fluent
    Bit 5.2.2 --dry-run exits 1, and a present script's drop
    logic (abort / return -1) drew only a generic unknown-file
    G002. References are now resolved beside the config (or the
    working directory), injected as inline source for the
    existing rules, and reported G002 when a relative reference
    resolves nowhere. Absolute container paths stay unreported."""

    VEC = ("sources:\n  in:\n    type: stdin\n"
           "transforms:\n  t:\n    type: remap\n"
           "    inputs: [in]\n    file: drop.vrl\n"
           "sinks:\n  out:\n    type: console\n"
           "    inputs: [t]\n    encoding:\n      codec: json\n")
    FB = ("[INPUT]\n    Name dummy\n    Dummy {\"msg\":\"x\"}\n"
          "    Rate 1\n    Samples 1\n"
          "[FILTER]\n    Name lua\n    Match *\n"
          "    script drop.lua\n    call drop\n"
          "[OUTPUT]\n    Name stdout\n    Match *\n")

    def setUp(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, name, body):
        path = self.dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
        return str(path)

    def test_missing_remap_file_is_g002(self):
        self.write("vector.yaml", self.VEC)
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertEqual(code, 1)
        self.assertIn("G002", out)
        self.assertIn("drop.vrl", out)

    def test_present_remap_file_abort_is_v016_not_g002(self):
        self.write("vector.yaml", self.VEC)
        self.write("drop.vrl", "abort\n")
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertIn("V016", out)
        self.assertNotIn("G002", out)

    def test_remap_files_plural_followed(self):
        self.write("vector.yaml", self.VEC.replace(
            "file: drop.vrl", "files: [a.vrl, missing.vrl]"))
        self.write("a.vrl", "abort\n")
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertEqual(code, 1)
        self.assertIn("V016", out)
        self.assertIn("missing.vrl", out)

    def test_missing_lua_script_is_g002(self):
        self.write("fluent-bit.conf", self.FB)
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertEqual(code, 1)
        self.assertIn("G002", out)
        self.assertIn("drop.lua", out)

    def test_present_lua_script_return_minus1_is_f281(self):
        self.write("fluent-bit.conf", self.FB)
        self.write("drop.lua",
                   "function drop(tag, timestamp, record)\n"
                   "  return -1, timestamp, record\nend\n")
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertEqual(code, 1)
        self.assertIn("F281", out)
        self.assertNotIn("G002", out)

    def test_absolute_lua_script_path_not_reported_missing(self):
        self.write("fluent-bit.conf", self.FB.replace(
            "script drop.lua", "script /fluent-bit/scripts/drop.lua"))
        code, out, _ = run_cli(["audit", str(self.dir), "--no-config"])
        self.assertNotIn("参照先スクリプト", out)

if __name__ == "__main__":
    unittest.main()


class DefaultLangTest(unittest.TestCase):
    """--lang omitted: locale env decides, explicit flag wins."""

    def test_locale_matrix(self):
        cases = [
            ({"LANG": "ja_JP.UTF-8"}, "ja"),
            ({"LANG": "en_US.UTF-8"}, "en"),
            ({"LANG": "C.UTF-8"}, "en"),
            ({"LANG": "de_DE.UTF-8"}, "en"),
            ({}, "ja"),
            ({"LC_ALL": "en_US.UTF-8", "LANG": "ja_JP.UTF-8"}, "en"),
            ({"LC_ALL": "", "LANG": "ja_JP.UTF-8"}, "ja"),
            ({"LANGUAGE": "ja:en"}, "ja"),
        ]
        for env, want in cases:
            self.assertEqual(_default_lang(env), want, env)

    def test_env_locale_drives_report_and_flag_overrides(self):
        cfg = str(EXAMPLES / "vector-risky.toml")
        code, out, _ = run_cli(["audit", cfg],
                               env={"LANG": "en_US.UTF-8"})
        self.assertEqual(code, 1)
        self.assertIn("acknowledgements disabled", out)
        code, out, _ = run_cli(["audit", "--lang", "ja", cfg],
                               env={"LANG": "en_US.UTF-8"})
        self.assertEqual(code, 1)
        self.assertNotIn("acknowledgements disabled", out)
        code, out, _ = run_cli(["audit", cfg], env={})
        self.assertEqual(code, 1)
        self.assertNotIn("acknowledgements disabled", out)


class TestHostileInputRobustness(unittest.TestCase):
    """CI runs this on other people's configs: pathological YAML must
    finish promptly, never traceback, and never report unaudited
    input as clean. Measured 2026-12-30 (all cases < 1s)."""

    def audit_text(self, name, text):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / name
            p.write_text(text)
            return run_cli(["audit", str(p), "--no-config"])

    def test_nested_anchor_aliases_do_not_expand_exponentially(self):
        lines = ["x0: &x0 [in, in, in, in, in, in, in, in, in]"]
        for i in range(1, 8):
            lines.append("x%d: &x%d [%s]" % (i, i, ", ".join(["*x%d" % (i - 1)] * 9)))
        lines += ["sources:", "  in:", "    type: demo_logs",
                  "sinks:", "  out:", "    type: blackhole",
                  "    inputs: *x7"]
        code, out, err = self.audit_text("anchor.yaml", "\n".join(lines))
        self.assertNotIn("Traceback", err)
        self.assertEqual(code, 0)
        self.assertIn("V012", out)

    def test_cyclic_anchor_reference_terminates(self):
        text = ("a: &a\n  self: *a\n"
                "sources:\n  in:\n    type: demo_logs\n"
                "sinks:\n  out:\n    type: blackhole\n"
                "    inputs: [in]\n")
        code, out, err = self.audit_text("cycle.yaml", text)
        self.assertNotIn("Traceback", err)
        self.assertEqual(code, 0)
        self.assertIn("V012", out)

    def test_deeply_nested_input_is_unaudited_failure_not_clean(self):
        code, out, err = self.audit_text(
            "deep.yaml", "x: " + "[" * 5000 + "]" * 5000 + "\n")
        self.assertNotIn("Traceback", err)
        self.assertEqual(code, 1)
        self.assertIn("G001", out)

    def test_many_components_complete(self):
        lines = ["sources:", "  in:", "    type: demo_logs", "sinks:"]
        for i in range(300):
            lines += ["  s%d:" % i, "    type: blackhole",
                      "    inputs: [in]"]
        code, out, err = self.audit_text("big.yaml", "\n".join(lines))
        self.assertNotIn("Traceback", err)
        self.assertEqual(code, 0)
        self.assertIn("V012", out)

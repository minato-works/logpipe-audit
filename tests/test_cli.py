"""CLI contract tests: exit codes, --version, flag conflicts.

The exit-code contract (0 pass / 1 findings / 2 usage or config error)
is what CI integration depends on, so it is pinned here separately
from the rule tests in test_audit.py.
"""
import contextlib
import io
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from logpipe_audit import __version__  # noqa: E402
from logpipe_audit.cli import main  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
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

    The descriptor ships before PyPI publication with its install
    blocks commented out (MegaLinter executes install RUN lines
    without checking `disabled`, so an active install of an
    unpublished package would break for anyone referencing it).
    These tests pin the CLI shape, the content markers and the
    commented version pins so activation is a mechanical uncomment.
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



class DiscoverabilityDocsTest(unittest.TestCase):
    """Symptom-first docs and security policy must not regress."""

    def test_symptom_sections_and_security_policy(self):
        en = (ROOT / "README.en.md").read_text(encoding="utf-8")
        ja = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("## Symptoms this checks for", en)
        self.assertIn("Retry_Limit", en)
        self.assertIn("## こんな症状を検査する", ja)
        self.assertIn("actions/workflows/ci.yml/badge.svg", ja)
        sec = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
        self.assertIn("never sends your", sec)
        self.assertIn("redact", sec.lower())


if __name__ == "__main__":
    unittest.main()

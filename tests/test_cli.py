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

    def test_tolerance_valid_rate_passes(self):
        code, out, _ = run_cli(
            ["tolerance", str(EXAMPLES / "vector-safe.toml"),
             "--rate-mib-per-min", "32"])
        self.assertEqual(code, 0)
        self.assertIn("logpipe-audit tolerance", out)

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


if __name__ == "__main__":
    unittest.main()

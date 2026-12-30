"""pre-commit hook `files` pattern contract.

Measured 2026-12-30: with the original filename-only pattern, a
risky config at vector/config.toml or fluent-bit/main.conf was
silently skipped by pre-commit (exit 0, "(no files to check)"),
while config/vector.toml was audited. Directory layouts are the
official Vector --config-dir shape, so the pattern must cover a
config file directly under a vector*/fluent-bit* directory as
well as a matching file name. Deeper paths (e.g. Helm templates
under fluent-bit/templates/) stay out: those are manifests, not
configs, and auditing them would block commits spuriously.

Also measured 2026-12-30: identify tags a symlinked config as
only "symlink", so the manifest's types: [file] made pre-commit
skip a risky symlinked vector.yaml entirely ("(no files to
check)"). The manifest must admit both tags via types_or with
an empty types list (types is ANDed with types_or); the CLI
follows the link and reports a broken one as G002.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def hook_files_pattern():
    for line in (ROOT / ".pre-commit-hooks.yaml").read_text(
            encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("files:"):
            value = stripped[len("files:"):].strip()
            assert value.startswith("'") and value.endswith("'"), value
            return value[1:-1].replace("''", "'")
    raise AssertionError("no files: pattern in .pre-commit-hooks.yaml")


def hook_types():
    types = {}
    for line in (ROOT / ".pre-commit-hooks.yaml").read_text(
            encoding="utf-8").splitlines():
        stripped = line.strip()
        for key in ("types:", "types_or:"):
            if stripped.startswith(key):
                types[key[:-1]] = stripped[len(key):].strip()
    return types


class PreCommitTypesTest(unittest.TestCase):
    def test_symlinked_configs_are_not_skipped(self):
        self.assertEqual(
            hook_types(),
            {"types": "[]", "types_or": "[file, symlink]"})


class PreCommitFilesPatternTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pattern = re.compile(hook_files_pattern())

    def assertMatches(self, paths):
        for path in paths:
            with self.subTest(path=path):
                self.assertIsNotNone(self.pattern.search(path))

    def assertSkips(self, paths):
        for path in paths:
            with self.subTest(path=path):
                self.assertIsNone(self.pattern.search(path))

    def test_matching_file_names(self):
        self.assertMatches([
            "vector.toml",
            "config/vector.yaml",
            "prod-vector.toml",
            "fluent-bit.conf",
            "fluent_bit.yaml",
            "VECTOR.TOML",
        ])

    def test_directory_layouts(self):
        self.assertMatches([
            "vector/config.toml",
            "config/vector/sinks.yaml",
            "fluent-bit/main.conf",
            "k8s/fluent-bit/parsers.conf",
            "vector-prod/sinks.yaml",
        ])

    def test_unrelated_and_deep_paths_skip(self):
        self.assertSkips([
            "app.yaml",
            "config/app.toml",
            "vector/config.txt",
            "vector/prod/sinks.yaml",
            "fluent-bit/templates/deployment.yaml",
            "vector.yaml.j2",
            "docs/vector-notes.md",
        ])


if __name__ == "__main__":
    unittest.main()

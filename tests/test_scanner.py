"""Unit tests for the Argus scanner module (no DB required)."""

import unittest

from cli.scanner import parse_semgrep_json, normalize_findings
from cli.db import normalize_database_url


class TestNormalizeDatabaseUrl(unittest.TestCase):
    def test_converts_postgres_scheme(self):
        source = "postgres://argus:argus@localhost:5432/argus"
        expected = "postgresql://argus:argus@localhost:5432/argus"
        self.assertEqual(normalize_database_url(source), expected)

    def test_leaves_postgresql_scheme_unchanged(self):
        source = "postgresql://argus:argus@localhost:5432/argus"
        self.assertEqual(normalize_database_url(source), source)

    def test_handles_postgres_with_options(self):
        source = "postgres://user:pass@host:5432/db?sslmode=require"
        expected = "postgresql://user:pass@host:5432/db?sslmode=require"
        self.assertEqual(normalize_database_url(source), expected)


class TestParseSemgrepJson(unittest.TestCase):
    def test_valid_json(self):
        raw = '{"results": [{"check_id": "test-rule"}], "errors": []}'
        parsed = parse_semgrep_json(raw)
        self.assertEqual(len(parsed["results"]), 1)
        self.assertEqual(parsed["results"][0]["check_id"], "test-rule")

    def test_wrapped_output(self):
        wrapped = 'status line\n{"results": [{"check_id": "x"}], "errors": []}\nsummary'
        parsed = parse_semgrep_json(wrapped)
        self.assertEqual(len(parsed["results"]), 1)
        self.assertEqual(parsed["results"][0]["check_id"], "x")

    def test_empty_output(self):
        parsed = parse_semgrep_json("")
        self.assertEqual(parsed["results"], [])

    def test_rejects_invalid_payload(self):
        with self.assertRaises(ValueError):
            parse_semgrep_json("not-json-at-all")


class TestNormalizeFindings(unittest.TestCase):
    def test_normalizes_standard_result(self):
        parsed = {
            "results": [
                {
                    "check_id": "python-exec-usage",
                    "path": "app.py",
                    "start": {"line": 10, "col": 1},
                    "end": {"line": 10, "col": 20},
                    "extra": {
                        "message": "Avoid exec()",
                        "severity": "ERROR",
                        "lines": "exec(user_input)",
                        "metadata": {"author": "argus-dev"},
                    },
                }
            ]
        }
        findings = normalize_findings(parsed)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.check_id, "python-exec-usage")
        self.assertEqual(f.path, "app.py")
        self.assertEqual(f.start_line, 10)
        self.assertEqual(f.severity, "ERROR")
        self.assertEqual(f.snippet, "exec(user_input)")

    def test_empty_results(self):
        findings = normalize_findings({"results": []})
        self.assertEqual(findings, [])

    def test_missing_fields_use_defaults(self):
        parsed = {"results": [{"check_id": "r1"}]}
        findings = normalize_findings(parsed)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].path, "")
        self.assertEqual(findings[0].start_line, 0)
        self.assertEqual(findings[0].severity, "INFO")


if __name__ == "__main__":
    unittest.main()

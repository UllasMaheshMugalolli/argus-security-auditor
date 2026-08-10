"""Unit tests for argus_scan CLI (backward-compatible imports).

These tests verify that the original import paths still work after the
refactor into cli.db / cli.scanner / cli.models.
"""

import unittest

from cli.argus_scan import normalize_database_url, parse_semgrep_json


class ArgusScanTests(unittest.TestCase):
    def test_normalize_database_url_converts_postgres_scheme(self):
        source = "postgres://argus:argus@localhost:5432/argus"
        expected = "postgresql://argus:argus@localhost:5432/argus"
        self.assertEqual(normalize_database_url(source), expected)

    def test_normalize_database_url_leaves_postgresql_scheme(self):
        source = "postgresql://argus:argus@localhost:5432/argus"
        self.assertEqual(normalize_database_url(source), source)

    def test_parse_semgrep_json_handles_wrapped_output(self):
        wrapped = 'status line\n{"results": [{"check_id": "x"}], "errors": []}\nsummary'
        parsed = parse_semgrep_json(wrapped)
        self.assertEqual(len(parsed["results"]), 1)
        self.assertEqual(parsed["results"][0]["check_id"], "x")

    def test_parse_semgrep_json_rejects_invalid_payload(self):
        with self.assertRaises(ValueError):
            parse_semgrep_json("not-json")


if __name__ == "__main__":
    unittest.main()

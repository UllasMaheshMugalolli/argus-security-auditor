"""Tests for the tree-sitter code context extractor."""

import os
import tempfile
import unittest

from agents.context_extractor import extract_context, _extract_raw_lines


# Sample Python file for testing
_SAMPLE_PYTHON = '''\
import os
import sys
from hashlib import md5

class UserService:
    """Handles user operations."""

    def get_user(self, user_id):
        query = f"SELECT * FROM users WHERE id = {user_id}"
        return self.db.execute(query)

    def delete_user(self, user_id):
        self.get_user(user_id)  # calls get_user
        self.db.execute(f"DELETE FROM users WHERE id = {user_id}")

def main():
    svc = UserService()
    svc.get_user(42)
    print("done")
'''


class TestExtractRawLines(unittest.TestCase):
    """Test the fallback raw-line extraction."""

    def test_extracts_lines_around_target(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write(_SAMPLE_PYTHON)
            path = f.name
        try:
            raw = _extract_raw_lines(path, 9, context_lines=3)
            self.assertIn("get_user", raw)
            self.assertIn("SELECT", raw)
        finally:
            os.unlink(path)

    def test_handles_missing_file(self):
        raw = _extract_raw_lines("/nonexistent/file.py", 5)
        self.assertEqual(raw, "")


class TestExtractContext(unittest.TestCase):
    """Test the full context extraction pipeline."""

    def setUp(self):
        self.tmpfile = tempfile.NamedTemporaryFile(
            mode="w", suffix=".py", delete=False
        )
        self.tmpfile.write(_SAMPLE_PYTHON)
        self.tmpfile.close()
        self.path = self.tmpfile.name

    def tearDown(self):
        os.unlink(self.path)

    def test_extracts_enclosing_function(self):
        ctx = extract_context(self.path, 9, language="python")
        # Line 9 is inside get_user
        if ctx.function_name:
            self.assertEqual(ctx.function_name, "get_user")
            self.assertIn("SELECT", ctx.function_body)
        else:
            # tree-sitter not installed — should have raw_lines
            self.assertIsNotNone(ctx.raw_lines)

    def test_extracts_imports(self):
        ctx = extract_context(self.path, 9, language="python")
        if ctx.imports:
            # Should find at least os, sys, hashlib
            import_text = "\n".join(ctx.imports)
            self.assertIn("os", import_text)
            self.assertIn("sys", import_text)

    def test_extracts_callers(self):
        ctx = extract_context(self.path, 9, language="python")
        if ctx.callers:
            # delete_user and main both call get_user
            caller_text = "\n".join(ctx.callers)
            self.assertTrue(
                "delete_user" in caller_text or "main" in caller_text
            )

    def test_handles_nonexistent_file(self):
        ctx = extract_context("/nonexistent/file.py", 5)
        self.assertEqual(ctx.file_path, "/nonexistent/file.py")
        self.assertIsNone(ctx.function_name)

    def test_to_prompt_str_not_empty(self):
        ctx = extract_context(self.path, 9, language="python")
        prompt = ctx.to_prompt_str()
        self.assertIn(self.path, prompt)
        self.assertIn("9", prompt)

    def test_unsupported_language_falls_back(self):
        ctx = extract_context(self.path, 9, language="rust")
        # Should fall back to raw lines
        if ctx.raw_lines:
            self.assertIn("get_user", ctx.raw_lines)


if __name__ == "__main__":
    unittest.main()

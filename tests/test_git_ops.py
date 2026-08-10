"""Unit tests for agents/git_ops.py."""

import os
import subprocess
import tempfile

from agents.git_ops import (
    build_commit_message,
    build_pr_body,
    is_git_repo,
    get_current_branch,
    parse_github_repo,
    create_fix_branch,
    apply_fix_to_file,
    stage_and_commit,
    checkout_branch,
)


class TestParseGithubRepo:
    def test_https_url(self):
        result = parse_github_repo("https://github.com/user/repo.git")
        assert result == ("user", "repo")

    def test_https_url_no_git(self):
        result = parse_github_repo("https://github.com/user/repo")
        assert result == ("user", "repo")

    def test_ssh_url(self):
        result = parse_github_repo("git@github.com:user/repo.git")
        assert result == ("user", "repo")

    def test_invalid_url(self):
        result = parse_github_repo("https://gitlab.com/user/repo")
        assert result is None


class TestBuildCommitMessage:
    def test_contains_rule_info(self):
        msg = build_commit_message("sql-injection", "app.py", 42, "Fixed query", "ERROR")
        assert "sql-injection" in msg
        assert "app.py:42" in msg
        assert "Argus" in msg


class TestBuildPrBody:
    def test_contains_evidence(self):
        body = build_pr_body(
            "sql-injection", "app.py", 42, "ERROR",
            "SQL injection detected", "High confidence vuln",
            "EXPLOIT_CONFIRMED", "- old\n+ new", "Parameterized query"
        )
        assert "sql-injection" in body
        assert "EXPLOIT_CONFIRMED" in body
        assert "Parameterized query" in body


class TestGitOps:
    """Tests that create a temporary Git repo for real git operations."""

    def setup_method(self):
        self.tmp = tempfile.mkdtemp(prefix="argus_git_test_")
        subprocess.run(["git", "init"], cwd=self.tmp, capture_output=True)
        subprocess.run(["git", "config", "user.email", "test@argus.dev"], cwd=self.tmp, capture_output=True)
        subprocess.run(["git", "config", "user.name", "Argus Test"], cwd=self.tmp, capture_output=True)

        # Create an initial file and commit
        test_file = os.path.join(self.tmp, "vuln.py")
        with open(test_file, "w") as f:
            f.write("def get_user(uid):\n    query = f'SELECT * FROM users WHERE id = {uid}'\n    return query\n")
        subprocess.run(["git", "add", "."], cwd=self.tmp, capture_output=True)
        subprocess.run(["git", "commit", "-m", "initial"], cwd=self.tmp, capture_output=True)

    def test_is_git_repo(self):
        assert is_git_repo(self.tmp) is True

    def test_is_not_git_repo(self):
        assert is_git_repo(tempfile.gettempdir()) is False

    def test_get_current_branch(self):
        branch = get_current_branch(self.tmp)
        assert branch in ("main", "master")

    def test_create_fix_branch(self):
        ok = create_fix_branch(self.tmp, "argus-fix-test")
        assert ok is True
        assert get_current_branch(self.tmp) == "argus-fix-test"

    def test_apply_fix_to_file(self):
        original = "def get_user(uid):\n    query = f'SELECT * FROM users WHERE id = {uid}'\n    return query\n"
        fixed = "def get_user(uid):\n    query = 'SELECT * FROM users WHERE id = %s'\n    return query\n"
        ok = apply_fix_to_file(self.tmp, "vuln.py", original, fixed)
        assert ok is True

        with open(os.path.join(self.tmp, "vuln.py")) as f:
            content = f.read()
        assert "%s" in content

    def test_stage_and_commit(self):
        create_fix_branch(self.tmp, "argus-commit-test")

        # Modify a file
        with open(os.path.join(self.tmp, "vuln.py"), "a") as f:
            f.write("# patched\n")

        commit_hash = stage_and_commit(self.tmp, "vuln.py", "fix: test commit")
        assert commit_hash is not None
        assert len(commit_hash) > 6

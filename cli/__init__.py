# cli package — Argus static scanner
#
# Re-export key functions so that ``from cli.argus_scan import …`` and
# ``from cli.scanner import …`` both work.

from cli.db import normalize_database_url  # noqa: F401
from cli.scanner import parse_semgrep_json, normalize_findings  # noqa: F401

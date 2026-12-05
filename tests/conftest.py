"""Shared pytest configuration.

The environment is configured before project imports so tests use an isolated
SQLite database and never call external services.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

_TEST_DIR = Path(tempfile.mkdtemp(prefix="satae-tests-"))
os.environ.setdefault("SATAE_DB_PATH", str(_TEST_DIR / "satae-test.db"))
os.environ["SATAE_VIRUSTOTAL_ENABLED"] = "false"
os.environ["SATAE_AI_ENABLED"] = "false"
os.environ["VIRUSTOTAL_API_KEY"] = ""
os.environ["OPENAI_API_KEY"] = ""

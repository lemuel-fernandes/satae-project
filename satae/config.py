"""Application configuration.

Values are read once from the environment (optionally loaded from ``.env``)
so the same code can run locally, in Docker, or on a hosted platform.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env", override=False)

DATA_DIR = BASE_DIR / "data"
RAW_DATA_DIR = DATA_DIR / "raw"
PROCESSED_DATA_DIR = DATA_DIR / "processed"
SAMPLE_DIR = DATA_DIR / "samples"
ARTIFACTS_DIR = BASE_DIR / "artifacts"
MODEL_DIR = ARTIFACTS_DIR / "models"
METRICS_DIR = ARTIFACTS_DIR / "metrics"
PLOT_DIR = ARTIFACTS_DIR / "plots"
DOCS_DIR = BASE_DIR / "docs"

for _directory in (
    DATA_DIR,
    RAW_DATA_DIR,
    PROCESSED_DATA_DIR,
    SAMPLE_DIR,
    ARTIFACTS_DIR,
    MODEL_DIR,
    METRICS_DIR,
    PLOT_DIR,
):
    _directory.mkdir(parents=True, exist_ok=True)


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    """Runtime settings. Keep secrets out of logs and source control."""

    database_path: Path = Path(os.getenv("SATAE_DB_PATH", str(DATA_DIR / "satae.db")))
    max_upload_mb: int = _env_int("SATAE_MAX_UPLOAD_MB", 32)
    analysis_timeout_seconds: int = _env_int("SATAE_ANALYSIS_TIMEOUT_SECONDS", 45)
    api_key: str = os.getenv("SATAE_API_KEY", "")

    openai_api_key: str = os.getenv("OPENAI_API_KEY", "")
    openai_base_url: str = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    openai_model: str = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
    ai_enabled: bool = _env_bool("SATAE_AI_ENABLED", True)
    ai_timeout_seconds: int = _env_int("SATAE_AI_TIMEOUT_SECONDS", 30)

    virustotal_api_key: str = os.getenv("VIRUSTOTAL_API_KEY", "")
    virustotal_enabled: bool = _env_bool("SATAE_VIRUSTOTAL_ENABLED", True)
    virustotal_timeout_seconds: int = _env_int("SATAE_VIRUSTOTAL_TIMEOUT_SECONDS", 20)

    log_level: str = os.getenv("SATAE_LOG_LEVEL", "INFO").upper()

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024

    @property
    def ai_configured(self) -> bool:
        return bool(self.ai_enabled and self.openai_api_key)

    @property
    def virustotal_configured(self) -> bool:
        return bool(self.virustotal_enabled and self.virustotal_api_key)


SETTINGS = Settings()

ALLOWED_FILE_EXTENSIONS = {
    ".exe",
    ".dll",
    ".sys",
    ".scr",
    ".cpl",
    ".ocx",
    ".bin",
    ".pdf",
    ".zip",
    ".jar",
    ".docm",
    ".xlsm",
    ".pptm",
    ".doc",
    ".xls",
    ".ppt",
    ".js",
    ".vbs",
    ".ps1",
    ".bat",
    ".cmd",
    ".hta",
}

EXECUTABLE_EXTENSIONS = {
    ".exe",
    ".dll",
    ".sys",
    ".scr",
    ".cpl",
    ".ocx",
    ".bin",
}

ARCHIVE_EXTENSIONS = {".zip", ".jar"}

OFFICE_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".doc", ".xls", ".ppt"}

SCRIPT_EXTENSIONS = {".js", ".vbs", ".ps1", ".bat", ".cmd", ".hta"}

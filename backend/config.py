"""Application configuration, loaded from the backend/.env file via python-dotenv.

All runtime configuration comes from environment variables so nothing is
hardcoded in the codebase. The .env file lives next to this module.
"""
import os
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

# Load backend/.env regardless of the current working directory.
_ENV_PATH = Path(__file__).resolve().parent / ".env"
load_dotenv(_ENV_PATH)


class Settings:
    """Typed accessors over the environment variables."""

    def __init__(self) -> None:
        self.database_url: str = os.getenv("DATABASE_URL", "")
        self.nvd_api_key: str = os.getenv("NVD_API_KEY", "")
        self.sync_interval_hours: int = int(os.getenv("SYNC_INTERVAL_HOURS", "4"))

        raw_origins = os.getenv("ALLOWED_ORIGINS", "http://localhost:5173")
        self.allowed_origins: list[str] = [
            o.strip() for o in raw_origins.split(",") if o.strip()
        ]

    @property
    def has_database(self) -> bool:
        return bool(self.database_url)


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()

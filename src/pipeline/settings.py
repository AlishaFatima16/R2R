"""Settings read from environment variables or the .env file, checked by Pydantic.

.env holds the database password, so it is ignored by Git; .env.example shows its shape.
PyPI and OSV are public APIs and need no key. SecretStr prints as ********** so the
password cannot leak into a log or an error message.
"""

from __future__ import annotations

from pathlib import Path

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    database_url: SecretStr | None = None  # only needed for --output postgres
    csv_dir: Path = Path("exports/csv")

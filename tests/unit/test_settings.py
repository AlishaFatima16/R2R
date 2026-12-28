from pathlib import Path

import pytest

from pipeline.settings import Settings


def test_settings_are_read_from_the_env_file(tmp_path, monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    env = tmp_path / ".env"
    env.write_text("DATABASE_URL=postgresql://u:secret@localhost/db\nCSV_DIR=out\nOTHER=1\n")
    settings = Settings(_env_file=env)
    assert settings.database_url.get_secret_value() == "postgresql://u:secret@localhost/db"
    assert settings.csv_dir == Path("out")


def test_the_password_is_hidden_when_settings_are_printed(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:secret@localhost/db")
    assert "secret" not in repr(Settings(_env_file=None))


def test_a_real_environment_variable_wins_over_the_env_file(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("DATABASE_URL=from-file\n")
    monkeypatch.setenv("DATABASE_URL", "from-environment")
    assert Settings(_env_file=env).database_url.get_secret_value() == "from-environment"


@pytest.mark.parametrize("value", [None, ""])
def test_no_database_is_needed_to_load_settings(monkeypatch, value):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    if value is not None:
        monkeypatch.setenv("DATABASE_URL", value)
    assert not Settings(_env_file=None).database_url

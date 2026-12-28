import pandas as pd
import pytest
from test_orchestrate import good_vuln, save, write_sample_run

from pipeline.load.csv_store import CsvStore
from pipeline.orchestrate import main, run_pipeline
from pipeline.transform import transform


def alias_frame(*rows):
    return pd.DataFrame(rows, columns=["vulnerability_id", "alias"])


def releases(yanked):
    from pipeline.transform.pypi import RELEASE_COLUMNS

    row = dict.fromkeys(RELEASE_COLUMNS)
    row.update(canonical_name="pkg", version="1.0", yanked=yanked)
    return pd.DataFrame([row], columns=RELEASE_COLUMNS)


def test_rows_are_written_without_the_index(tmp_path):
    CsvStore(tmp_path).load({"vulnerability_alias": alias_frame(("PYSEC-1", "CVE-1"))}, None, 1)
    text = (tmp_path / "vulnerability_alias.csv").read_text(encoding="utf-8")
    assert text.splitlines() == ["vulnerability_id,alias", "PYSEC-1,CVE-1"]


def test_loading_the_same_rows_twice_changes_nothing(tmp_path):
    frames = {"vulnerability_alias": alias_frame(("B-1", "CVE-2"), ("A-1", "CVE-1"))}
    first = CsvStore(tmp_path).load(frames, None, 1)["vulnerability_alias"]
    before = (tmp_path / "vulnerability_alias.csv").read_bytes()
    second = CsvStore(tmp_path).load(frames, None, 1)["vulnerability_alias"]
    assert (first.inserted, first.updated, first.unchanged) == (2, 0, 0)
    assert (second.inserted, second.updated, second.unchanged) == (0, 0, 2)
    assert (tmp_path / "vulnerability_alias.csv").read_bytes() == before


def test_a_changed_row_replaces_the_old_one(tmp_path):
    CsvStore(tmp_path).load({"release": releases(False)}, None, 1)
    result = CsvStore(tmp_path).load({"release": releases(True)}, None, 1)["release"]
    assert (result.inserted, result.updated, result.unchanged) == (0, 1, 0)
    assert pd.read_csv(tmp_path / "release.csv")["yanked"].tolist() == [True]


def test_new_rows_are_added_to_the_ones_already_saved(tmp_path):
    CsvStore(tmp_path).load({"vulnerability_alias": alias_frame(("A-1", "CVE-1"))}, None, 1)
    CsvStore(tmp_path).load({"vulnerability_alias": alias_frame(("B-1", "CVE-2"))}, None, 1)
    saved = pd.read_csv(tmp_path / "vulnerability_alias.csv")
    assert saved["vulnerability_id"].tolist() == ["A-1", "B-1"]


def test_an_unknown_table_is_refused(tmp_path):
    with pytest.raises(KeyError, match="mystery"):
        CsvStore(tmp_path).load({"mystery": pd.DataFrame({"x": [1]})}, None, 1)


def replay(root, store):
    return run_pipeline(
        None, {"pkg": "A"}, root, "run1", transform=transform, fetch=False,
        ops=store.ops(), log=lambda _: None,
    )


def test_the_pipeline_runs_twice_into_csv_without_duplicates(tmp_path):
    write_sample_run(tmp_path)
    out = tmp_path / "csv"
    replay(tmp_path, CsvStore(out))
    before = {p.name: p.read_bytes() for p in out.glob("*.csv")}
    replay(tmp_path, CsvStore(out))
    assert {p.name: p.read_bytes() for p in out.glob("*.csv")} == before
    assert {"package.csv", "vulnerability.csv", "quarantine.csv"} <= set(before)
    [bad] = pd.read_csv(out / "quarantine.csv").to_dict("records")
    assert bad["field_path"] == "vulns[1].id" and bad["reason_code"] == "invalid_value"


def test_the_command_writes_csv_and_row_counts_without_a_database(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.chdir(tmp_path)
    write_sample_run(tmp_path)
    save(tmp_path, "osv", "run1", "other", {"vulns": [good_vuln()]})  # same advisory again
    code = main(["--packages", "pkg:A", "--run-label", "run1", "--skip-fetch", "--output", "csv"])
    assert code == 0
    counts = pd.read_csv(tmp_path / "exports" / "csv" / "row_counts.csv").set_index("table")
    advisories = counts.loc["vulnerability"]
    assert advisories[["received", "rejected", "duplicates", "saved"]].tolist() == [3, 1, 1, 1]
    assert "vulnerability" in capsys.readouterr().out


def test_postgres_output_still_needs_a_database_url(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit):
        main(["--packages", "pkg:A"])
    assert "DATABASE_URL" in capsys.readouterr().err

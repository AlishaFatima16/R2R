import json
from pathlib import Path

import pandas as pd
import pytest
from test_extract import FakeResponse, client
from test_orchestrate import good_vuln, save

from pipeline import eda
from pipeline.extract import osv
from pipeline.extract.http import HttpError
from pipeline.extract.select_versions import select_versions
from pipeline.load.csv_store import KEYS, CsvStore
from pipeline.orchestrate import main
from pipeline.validate.check import problems


def test_repeated_token_stops_before_saving(tmp_path):
    http, session, _ = client([FakeResponse(data={"next_page_token": "loop"})] * 2)
    with pytest.raises(HttpError, match="repeated"):
        osv.fetch_package(http, tmp_path, "test", "demo")
    assert not list(tmp_path.rglob("*.gz"))
    assert not session.replies


def test_malformed_children_do_not_block_version_selection():
    project = {"releases": {"1.10": [], "2": [{"upload_time_iso_8601": 3}]}}
    payload = {
        "vulns": [
            None,
            {"affected": [{"ranges": [{"events": [{"introduced": []}, {"fixed": "1.10"}]}]}]},
        ]
    }
    assert select_versions(project, [None, payload], limit=0) == ["1.10"]
    assert select_versions({"releases": ["bad"]}, []) == []


def test_timestamp_fallback():
    path = Path(__file__).parents[2] / "fixtures/bad/invalid_timestamp.json"
    assert (
        problems(json.loads(path.read_text(encoding="utf8")))[0]["reason_code"]
        == "invalid_timestamp"
    )


def test_missing_cache_fails_before_writing(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as error:
        main(["--packages", "demo:A", "--run-label", "absent", "--skip-fetch", "--output", "csv"])
    assert error.value.code == 2
    assert not list(tmp_path.rglob("*.csv"))


def test_mixed_batch_replay_and_update(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    output = tmp_path / "csv"
    monkeypatch.setenv("CSV_DIR", str(output))
    args = ["--packages", "demo:A", "--skip-fetch", "--output", "csv", "--run-label"]
    project = {"info": {"name": "demo", "version": "1.10"}, "releases": {"1.10": []}}
    save(tmp_path, "pypi_json", "one", "demo", project)
    old = good_vuln(aliases=["CVE-old"])
    new = good_vuln(modified="2022-01-01T00:00:00Z", aliases=["CVE-new"])
    save(tmp_path, "osv", "one", "demo", {"vulns": [old, {}, new]})
    save(tmp_path, "osv", "one", "bad", {"vulns": "bad"})
    assert main(args + ["one"]) == 0
    assert "malformed OSV pages: 1" in capsys.readouterr().out
    counts = pd.read_csv(output / "row_counts.csv")
    assert counts.iloc[0].tolist() == ["vulnerability", 3, 1, 1, 1]
    assert pd.read_csv(output / "vulnerability_alias.csv")["alias"].tolist() == ["CVE-new"]
    assert eda.read_tables(output)["release"]["version"].tolist() == ["1.10"]
    snapshot = {p: p.read_bytes() for p in output.glob("*.csv")}
    assert main(args + ["one"]) == 0
    assert snapshot == {p: p.read_bytes() for p in output.glob("*.csv")}
    project["info"]["summary"] = "Changed"
    save(tmp_path, "pypi_json", "two", "demo", project)
    assert main(args + ["two"]) == 0
    assert "package: 0 inserted, 1 updated" in capsys.readouterr().out
    assert pd.read_csv(output / "package.csv")["summary"].tolist() == ["Changed"]
    for path in snapshot:
        frame = pd.read_csv(path, dtype=str, keep_default_na=False)
        assert not any(c.startswith("Unnamed:") for c in frame)
        if path.stem in KEYS:
            assert not frame.duplicated(KEYS[path.stem]).any()


def test_interrupted_write_preserves_prior_csv(tmp_path, monkeypatch):
    store = CsvStore(tmp_path)
    frame = pd.DataFrame({"vulnerability_id": ["A-1"], "alias": ["CVE-1"]})
    store.load({"vulnerability_alias": frame}, None)
    path = tmp_path / "vulnerability_alias.csv"
    before = path.read_bytes()
    frame.loc[0, "alias"] = "CVE-2"
    with monkeypatch.context() as patch:

        def interrupt(*args):
            raise OSError("interrupted")

        patch.setattr(Path, "replace", interrupt)
        with pytest.raises(OSError):
            store.load({"vulnerability_alias": frame}, None)
    assert path.read_bytes() == before
    store.load({"vulnerability_alias": frame}, None)
    assert len(pd.read_csv(path)) == 2

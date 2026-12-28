import json
from datetime import datetime
from types import SimpleNamespace

import pytest
from test_orchestrate import write_sample_run

from pipeline import eda, snapshot
from pipeline.orchestrate import main


def test_csv_run_labels_source_date_and_repeatable_version(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    folder = tmp_path / "csv"
    monkeypatch.setenv("CSV_DIR", str(folder))
    write_sample_run(tmp_path)
    args = ["--packages", "pkg:A", "--run-label", "run1", "--skip-fetch", "--output", "csv"]
    assert main(args) == 0
    label = snapshot.snapshot_label(folder)
    assert "2026-11-01 UTC" in label
    assert main(args) == 0
    assert snapshot.snapshot_label(folder) == label
    tables = eda.read_tables(folder)
    text = eda.report(tables, tmp_path / "report")
    assert label in text and "across all tiers" in text and "Tier A releases" in text
    with (folder / "package.csv").open("ab") as out:
        out.write(b"\n")
    changed = snapshot.snapshot_label(folder)
    assert "unverified" in changed and "2026-11-01" not in changed
    assert label.split(" · ")[0] != changed.split(" · ")[0]


def test_offline_and_multi_day_labels():
    record = SimpleNamespace(request_url="file:///fixture", fetched_at=datetime.now())
    assert "offline" in snapshot.batch_source([record])
    records = [
        SimpleNamespace(request_url="https://example.org", fetched_at=datetime.fromisoformat(t))
        for t in ["2026-12-28T00:03:00+05:00", "2026-12-28T21:00:00+00:00"]
    ]
    assert "2026-12-27 to 2026-12-28 UTC" in snapshot.batch_source(records)


@pytest.mark.parametrize("metadata", [None, "bad", json.dumps([])])
def test_missing_or_invalid_metadata_is_explicit(tmp_path, metadata):
    for name in snapshot.TABLES:
        (tmp_path / f"{name}.csv").write_text("test\n", encoding="utf-8")
    if metadata is not None:
        (tmp_path / "snapshot.json").write_text(metadata, encoding="utf-8")
    assert "unverified" in snapshot.snapshot_label(tmp_path)
    snapshot.save_snapshot(tmp_path, "Latest batch fetched 2026-11-01 UTC", 2)
    assert "partial" in snapshot.snapshot_label(tmp_path)

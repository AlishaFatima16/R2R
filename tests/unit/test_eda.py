import pandas as pd
import pytest

from pipeline import eda


@pytest.fixture
def tables():
    day = pd.Timestamp
    return {
        "package": pd.DataFrame(
            {"canonical_name": ["a", "b", "c", "extra"], "seed_tier": ["A", "A", "A", "B"]}
        ),
        "release": pd.DataFrame(
            {
                "canonical_name": ["a", "a", "a", "b", "extra"],
                "version": ["1", "2", "3", "1", "1"],
                "uploaded_at": pd.to_datetime(
                    ["2020-01-01", "2020-02-01", None, "2020-01-01", "2020-01-01"], utc=True
                ),
            }
        ),
        "vulnerability": pd.DataFrame(
            {
                "vulnerability_id": ["GHSA-1", "PYSEC-1", "GHSA-2", "GHSA-3", "GHSA-9"],
                "published_at": pd.to_datetime(
                    ["2020-02-11", "2020-02-13", "2021-05-01", "2021-06-01", "2021-07-01"],
                    utc=True,
                ),
                "withdrawn_at": [None, None, None, day("2021-06-02", tz="UTC"), None],
            }
        ),
        "vulnerability_alias": pd.DataFrame(
            {
                "vulnerability_id": ["GHSA-1", "PYSEC-1", "PYSEC-1"],
                "alias": ["CVE-1", "CVE-1", "GHSA-1"],
            }
        ),
        "affected_package": pd.DataFrame(
            {
                "vulnerability_id": ["GHSA-1", "PYSEC-1", "GHSA-2", "GHSA-3", "GHSA-9"],
                "package_name": ["a", "a", "a", "b", "extra"],
                "entry_index": [0, 0, 0, 0, 0],
            }
        ),
        "affected_range": pd.DataFrame(
            {
                "vulnerability_id": ["GHSA-1", "PYSEC-1", "GHSA-2"],
                "entry_index": [0, 0, 0],
                "range_index": [0, 0, 0],
                "range_type": ["ECOSYSTEM", "ECOSYSTEM", "GIT"],
            }
        ),
        "affected_event": pd.DataFrame(
            {
                "vulnerability_id": ["GHSA-1", "PYSEC-1", "GHSA-2"],
                "entry_index": [0, 0, 0],
                "range_index": [0, 0, 0],
                "event_type": ["fixed", "fixed", "fixed"],
                "version_string": ["2", "2", "2"],
            }
        ),
        "affected_release": pd.DataFrame(
            {
                "canonical_name": ["a", "a", "b"],
                "version": ["1", "1", "1"],
                "vulnerability_id": ["GHSA-1", "PYSEC-1", "GHSA-3"],
                "in_range": [True, True, True],
                "in_enumerated": [None, True, None],
            }
        ),
    }


def test_two_records_of_one_vulnerability_are_counted_once(tables):
    issues = eda.issues(tables)
    assert len(issues) == 2  # GHSA-1 and PYSEC-1 are one; GHSA-3 is withdrawn; extra is tier B
    first = issues.sort_values("published_at").iloc[0]
    assert first["published_at"] == pd.Timestamp("2020-02-11", tz="UTC")


def test_records_linked_only_through_a_third_record_are_one_group():
    links = pd.DataFrame({"vulnerability_id": ["A", "B", "C"], "alias": ["X", "X", "B"]})
    groups = eda.issue_ids(["A", "B", "C", "D"], links)
    assert groups["A"] == groups["B"] == groups["C"] != groups["D"]


def test_packages_without_advisories_are_kept_as_zero(tables):
    counts = eda.advisories_per_package(tables)
    assert counts.to_dict() == {"a": 2, "b": 0, "c": 0}


def test_advisories_are_counted_by_year(tables):
    assert eda.advisories_per_year(tables).to_dict() == {2020: 1, 2021: 1}


def test_a_year_without_advisories_counts_as_zero(tables):
    tables["vulnerability"].loc[2, "published_at"] = pd.Timestamp("2022-05-01", tz="UTC")
    assert eda.advisories_per_year(tables).to_dict() == {2020: 1, 2021: 0, 2022: 1}


def test_fix_delay_is_negative_when_the_fix_came_first(tables):
    delays = eda.fix_delay_days(tables)
    assert delays.tolist() == [-10]  # fixed 1 Feb, published 11 Feb; the GIT range is ignored


def test_share_of_releases_that_are_affected(tables):
    share = eda.affected_share(tables)
    assert share.to_dict() == {"a": pytest.approx(1 / 3), "b": 0.0}  # c has no releases


def test_report_writes_plots_and_findings(tables, tmp_path):
    text = eda.report(tables, tmp_path)
    assert sorted(p.name for p in tmp_path.glob("*.png")) == [
        "advisories_per_package.png",
        "advisories_per_year.png",
        "affected_share.png",
        "fix_delay.png",
    ]
    assert (tmp_path / "findings.md").read_text(encoding="utf-8") == text
    assert "3 tier A packages" in text


def test_tables_are_read_from_csv(tables, tmp_path):
    for name, frame in tables.items():
        frame.to_csv(tmp_path / f"{name}.csv", index=False)
    loaded = eda.read_tables(tmp_path)
    assert str(loaded["release"]["uploaded_at"].dtype).startswith("datetime64")
    assert eda.advisories_per_package(loaded).to_dict() == {"a": 2, "b": 0, "c": 0}
    assert loaded["release"]["version"].tolist() == ["1", "2", "3", "1", "1"]


def test_missing_csv_explains_what_to_run(tmp_path):
    with pytest.raises(SystemExit, match="--output csv"):
        eda.read_tables(tmp_path)


def test_no_dated_issues_has_a_readable_report(tables, tmp_path):
    tables["vulnerability"]["withdrawn_at"] = pd.Timestamp("2024-01-01", tz="UTC")
    text = eda.report(tables, tmp_path)
    assert "No dated Tier A advisories" in text
    assert "4 Tier A releases" in text
    assert "nan" not in text.lower()


def test_withdrawn_alias_cannot_supply_a_fix(tables):
    tables["vulnerability"].loc[0, "withdrawn_at"] = pd.Timestamp("2024-01-01", tz="UTC")
    events = tables["affected_event"]
    tables["affected_event"] = events[events["vulnerability_id"] == "GHSA-1"]
    assert eda.fix_delay_days(tables).empty

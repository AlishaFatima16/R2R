"""Exploratory data analysis with pandas, reading the CSV files the pipeline wrote.

    python -m pipeline.orchestrate --seed-file config/seed.txt --output csv --projects-only
    python -m pipeline.eda

Questions:
    1. Which popular packages have had the most security advisories?
    2. How has the number of advisories changed over the years?
    3. When an advisory is published, is a fixed release already out?
    4. What share of a package's releases has a known vulnerability?

Only tier A (the most downloaded packages) is used. Tier B packages were added because they
have many advisories, so including them would make vulnerabilities look more common than
they are.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # draw to files; no window is needed
import matplotlib.pyplot as plt
import pandas as pd

from pipeline.settings import Settings
from pipeline.snapshot import TABLES, snapshot_label

RANGE_KEY = ["vulnerability_id", "entry_index", "range_index"]

BLUE, INK, MUTED, GRID, SURFACE = "#257de0", "#191919", "#666666", "#e5e5e5", "#ffffff"


def read_tables(folder: Path) -> dict[str, pd.DataFrame]:
    tables = {}
    for name, dates in TABLES.items():
        path = Path(folder) / f"{name}.csv"
        if not path.exists():
            raise SystemExit(
                f"{path} not found. Run: python -m pipeline.orchestrate "
                "--seed-file config/seed.txt --output csv --projects-only"
            )
        # Versions stay text: as a number, "1.10" would turn into 1.1.
        text = {"version": str, "version_string": str}
        frame = pd.read_csv(path, dtype=text, low_memory=False, keep_default_na=False, na_values=[""])
        for column in dates:
            frame[column] = pd.to_datetime(frame[column], utc=True, format="ISO8601")
        tables[name] = frame
    tables["package"].attrs["snapshot"] = snapshot_label(Path(folder))
    return tables


# ------------------------------------------------------------------------------ analysis


def tier_a(tables) -> list[str]:
    package = tables["package"]
    return sorted(package.loc[package["seed_tier"] == "A", "canonical_name"])


def issue_ids(vulnerability_ids, aliases: pd.DataFrame) -> dict[str, str]:
    """Give records that describe the same vulnerability one shared id.

    OSV often holds two records for one problem (a GHSA and a PYSEC record). They are
    linked by their aliases, so records joined by any chain of aliases form one group.
    """
    parent: dict[str, str] = {}

    def find(name: str) -> str:
        parent.setdefault(name, name)
        while parent[name] != name:
            name = parent[name]
        return name

    for left, right in zip(aliases["vulnerability_id"], aliases["alias"]):
        first, second = sorted((find(left), find(right)))
        parent[second] = first
    return {name: find(name) for name in vulnerability_ids}


def issues(tables) -> pd.DataFrame:
    """One row per tier A package and distinct vulnerability, dated by its first record."""
    vulnerability = tables["vulnerability"]
    active = vulnerability[vulnerability["withdrawn_at"].isna()]
    affected = tables["affected_package"]
    affected = affected[affected["package_name"].isin(tier_a(tables))]
    rows = affected[["vulnerability_id", "package_name"]].drop_duplicates()
    rows = rows.merge(active[["vulnerability_id", "published_at"]], on="vulnerability_id")
    ids = issue_ids(rows["vulnerability_id"], tables["vulnerability_alias"])
    rows["issue"] = rows["vulnerability_id"].map(ids)
    return rows.groupby(["package_name", "issue"], as_index=False)["published_at"].min()


def advisories_per_package(tables) -> pd.Series:
    counts = issues(tables).groupby("package_name").size()
    counts = counts.reindex(tier_a(tables), fill_value=0)
    return counts.sort_values(ascending=False, kind="stable")


def advisories_per_year(tables) -> pd.Series:
    first = issues(tables).groupby("issue")["published_at"].min()
    counts = first.dropna().dt.year.value_counts()
    if counts.empty:
        return counts
    # A year without advisories is a real zero, so it stays on the chart.
    return counts.reindex(range(counts.index.min(), counts.index.max() + 1), fill_value=0)


def fix_delay_days(tables) -> pd.Series:
    """Whole days from publication to the first fixed release. Negative: the fix came first."""
    ranges = tables["affected_range"]
    versions = ranges[ranges["range_type"] != "GIT"]  # GIT ranges name commits, not versions
    events = tables["affected_event"]
    fixes = events[events["event_type"] == "fixed"].merge(versions[RANGE_KEY], on=RANGE_KEY)
    vulnerabilities = tables["vulnerability"]
    active = vulnerabilities.loc[vulnerabilities["withdrawn_at"].isna(), "vulnerability_id"]
    fixes = fixes[fixes["vulnerability_id"].isin(active)]
    fixes = fixes.merge(tables["affected_package"], on=["vulnerability_id", "entry_index"])
    releases = tables["release"].rename(
        columns={"canonical_name": "package_name", "version": "version_string"}
    )
    fixes = fixes.merge(
        releases[["package_name", "version_string", "uploaded_at"]],
        on=["package_name", "version_string"],
    )
    ids = issue_ids(fixes["vulnerability_id"], tables["vulnerability_alias"])
    fixes["issue"] = fixes["vulnerability_id"].map(ids)
    fixed = fixes.groupby(["package_name", "issue"], as_index=False)["uploaded_at"].min()
    both = issues(tables).merge(fixed, on=["package_name", "issue"]).dropna()
    return (both["uploaded_at"] - both["published_at"]).dt.days


def affected_share(tables) -> pd.Series:
    """Share of each tier A package's releases that fall inside an active advisory."""
    release = tables["release"]
    release = release[release["canonical_name"].isin(tier_a(tables))]
    vulnerability = tables["vulnerability"]
    active = vulnerability.loc[vulnerability["withdrawn_at"].isna(), "vulnerability_id"]
    hits = tables["affected_release"]
    is_hit = hits["in_range"].eq(True) | hits["in_enumerated"].eq(True)
    hits = hits[is_hit & hits["vulnerability_id"].isin(active)]
    hits = hits[["canonical_name", "version"]].drop_duplicates().assign(affected=True)
    marked = release.merge(hits, on=["canonical_name", "version"], how="left")
    share = marked["affected"].eq(True).groupby(marked["canonical_name"]).mean()
    return share.sort_values(ascending=False, kind="stable")


# --------------------------------------------------------------------------------- plots


def _axes(title: str, xlabel: str, ylabel: str, height: float = 4.2):
    figure, ax = plt.subplots(figsize=(8, height), layout="constrained", facecolor=SURFACE)
    ax.set_facecolor(SURFACE)
    ax.set_title(title, loc="left", color=INK, fontsize=12, fontweight="bold")
    ax.set_xlabel(xlabel, color=MUTED)
    ax.set_ylabel(ylabel, color=MUTED)
    ax.tick_params(colors=MUTED, length=0)
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.set_axisbelow(True)
    return figure, ax


def _save(figure, path: Path, label: str) -> None:
    if label:
        figure.supxlabel(label, fontsize=8, color=MUTED)
    figure.savefig(path, dpi=150)
    plt.close(figure)


def _ranking(
    values: pd.Series, labels: list[str], title: str, xlabel: str, path: Path, label: str
) -> None:
    figure, ax = _axes(title, xlabel, "", height=1.2 + 0.32 * len(values))
    bars = ax.barh(values.index[::-1], values.to_numpy()[::-1], color=BLUE, height=0.7)
    ax.bar_label(bars, labels=labels[::-1], padding=4, color=INK, fontsize=9)
    ax.set_xticks([])
    _save(figure, path, label)


def draw(tables, folder: Path) -> None:
    label = tables["package"].attrs.get("snapshot", "")
    top = advisories_per_package(tables).head(12)
    _ranking(
        top, [str(n) for n in top], "Popular packages with the most advisories",
        "Distinct advisories", folder / "advisories_per_package.png", label,
    )
    figure, ax = _axes(
        "Affected release shares across Tier A packages",
        "Share of a package's releases with a known vulnerability (%)", "Tier A packages",
    )
    counts, _, bars = ax.hist(
        affected_share(tables) * 100, bins=range(0, 101, 10), color=BLUE,
        edgecolor=SURFACE, linewidth=1.5,
    )
    ax.bar_label(bars, [f"{n:.0f}" if n else "" for n in counts], padding=3, color=INK)
    ax.set_xticks(range(0, 101, 10))
    ax.set_yticks([])
    _save(figure, folder / "affected_share.png", label)

    years = advisories_per_year(tables)
    figure, ax = _axes("Advisories published per year", "Year", "Distinct advisories")
    bars = ax.bar(years.index.astype(str), years, color=BLUE, width=0.7)
    ax.bar_label(bars, padding=3, color=INK, fontsize=9)
    ax.set_yticks([])
    _save(figure, folder / "advisories_per_year.png", label)

    delay = fix_delay_days(tables).clip(-360, 359)
    figure, ax = _axes(
        "Timing of first known fixes relative to publication",
        "Days from publication to the first fixed release (left of 0: the fix came first)",
        "Package–issue pairs",
    )
    # Bins start at multiples of 30, so no bar mixes "before" and "after" publication.
    ax.hist(delay, bins=range(-360, 361, 30), color=BLUE, edgecolor=SURFACE, linewidth=1.5)
    ax.axvline(0, color=INK, linewidth=1)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_xticks(range(-360, 361, 90), ["-360 or less", *range(-270, 271, 90), "360 or more"])
    _save(figure, folder / "fix_delay.png", label)


# -------------------------------------------------------------------------------- report


def report(tables, folder: Path) -> str:
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    draw(tables, folder)

    per_package = advisories_per_package(tables)
    per_year = advisories_per_year(tables)
    delay = fix_delay_days(tables)
    share = affected_share(tables)
    total = per_package.sum()
    releases = tables["release"]
    tier_releases = releases["canonical_name"].isin(tier_a(tables)).sum()
    concentration = (
        f"The top five account for {per_package.head(5).sum() / total:.0%} of package–issue pairs."
        if total else "No active advisories matched Tier A."
    )
    peak = (
        f"The busiest year is {per_year.idxmax()}, with {per_year.max()} distinct issues."
        if not per_year.empty else "No dated Tier A advisories."
    )
    timing = (
        f"A fix preceded publication for {(delay < 0).mean():.0%} of {len(delay)} dated "
        f"package–issue pairs. Median signed delay: {delay.median():g} days."
        if not delay.empty else "No matched publication and fix dates."
    )
    names = ", ".join(f"{name} ({count})" for name, count in per_package.head(3).items()) or "No Tier A packages"

    snapshot = tables["package"].attrs.get("snapshot", "In-memory data")
    package_unit = "package" if len(per_package) == 1 else "packages"
    zero = int((per_package == 0).sum())
    no_advisories = (
        "One package has no active advisories." if zero == 1
        else f"{zero} packages have no active advisories."
    )
    text = f"""# EDA findings

**{snapshot}**

The CSV files contain {len(releases):,} releases across all tiers. The analysis uses
{len(per_package)} tier A {package_unit} and {tier_releases:,} Tier A releases. It excludes withdrawn
advisories and counts records for the same vulnerability once. The dashboard has a
separate export date and run number.

Generated by `python -m pipeline.eda`. Regenerate this report and its plots together.

## 1. Which popular packages have had the most advisories?

{names}. {concentration} {no_advisories}
A high count can also mean a package is studied more closely.

![Advisories per package](advisories_per_package.png)

## 2. How has the number of advisories changed over the years?

{peak} Reporting practices can change over time.

![Advisories per year](advisories_per_year.png)

## 3. Is a fixed release already out when an advisory is published?

{timing} Negative values mean the fix came first.

![Fix delay](fix_delay.png)

## 4. What share of a package's releases has a known vulnerability?

| Tier A packages with recorded releases | No affected releases | Over 90% affected |
|---:|---:|---:|
| {len(share)} | {(share == 0).sum()} | {(share > 0.9).sum()} |

Each version counts once. These percentages describe released versions, regardless of installation counts.

![Affected share](affected_share.png)
"""
    (folder / "findings.md").write_text(text, encoding="utf-8", newline="\n")
    return text


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--csv-dir", type=Path, default=Settings().csv_dir)
    parser.add_argument("--out", type=Path, default=Path("reports/eda"))
    args = parser.parse_args(argv)
    print(report(read_tables(args.csv_dir), args.out))
    print(f"Saved to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

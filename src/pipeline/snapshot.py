"""Identify the exact CSV inputs used for EDA, independently of the dashboard export."""

import hashlib
import json
from datetime import UTC
from pathlib import Path

TABLES = {
    "package": [],
    "release": ["uploaded_at"],
    "vulnerability": ["published_at", "withdrawn_at"],
    "vulnerability_alias": [],
    "affected_package": [],
    "affected_range": [],
    "affected_event": [],
    "affected_release": [],
}


def batch_source(records) -> str:
    """Use original response dates on replay. A fixture timestamp is an import time."""
    if not records:
        return "No source records"
    if any(str(r.request_url).startswith("file:") for r in records):
        return "Includes offline fixtures"
    if any(r.fetched_at.tzinfo is None for r in records):
        return "Extraction time zone unknown"
    dates = [r.fetched_at.astimezone(UTC).date() for r in records]
    start, end = min(dates), max(dates)
    span = str(start) if start == end else f"{start} to {end}"
    return f"Latest batch fetched {span} UTC"


def version(folder: Path) -> str:
    """Hash the eight exact CSV files in a fixed order without loading them into memory."""
    digest = hashlib.sha256()
    for name in sorted(TABLES):
        with (folder / f"{name}.csv").open("rb") as stream:
            digest.update(hashlib.file_digest(stream, "sha256").digest())
    return digest.hexdigest()


def save_snapshot(folder: Path, source: str, failures: int) -> None:
    if failures:
        source += f" (partial, {failures} fetch failures)"
    info = {"sha256": version(folder), "source": source}
    path = folder / "snapshot.json"
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    temp.replace(path)


def snapshot_label(folder: Path) -> str:
    digest = version(folder)
    label = f"CSV dataset {digest[:12]}"
    try:
        info = json.loads((folder / "snapshot.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        info = None
    if (isinstance(info, dict) and info.get("sha256") == digest
            and isinstance(info.get("source"), str)):
        return f"{label} · {info['source']}"
    return f"{label} · Extraction date unverified"

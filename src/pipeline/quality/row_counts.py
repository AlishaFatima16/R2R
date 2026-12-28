"""How many advisories came in, and where the ones that were not saved went."""

from __future__ import annotations

import re

import pandas as pd


def advisory_counts(batch, quarantine: list[dict], frames: dict[str, pd.DataFrame]) -> pd.DataFrame:
    """received = rejected + duplicates + saved.

    An advisory can break several rules but is rejected once. One that affects several
    packages arrives once for each of them, and is saved once.
    """
    valid = sum(len(page.vulns) for page in batch.osv_pages)
    rejected = {
        (row["raw_object_id"], match.group())
        for row in quarantine
        if (match := re.match(r"vulns\[\d+\]", row["field_path"]))
    }
    saved = len(frames.get("vulnerability", ()))
    return pd.DataFrame(
        [("vulnerability", valid + len(rejected), len(rejected), valid - saved, saved)],
        columns=["table", "received", "rejected", "duplicates", "saved"],
    )

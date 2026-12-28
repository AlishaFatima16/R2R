"""Save the transformed tables as CSV files, one per table. No database is needed.

It offers the same operations as the PostgreSQL loader, so the orchestrator can use either.
Rows are matched on the same natural keys as the database: a rerun replaces a row that is
already saved instead of adding it again, so running twice leaves the files identical.
"""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path

import pandas as pd

from pipeline.load.loader import TableResult
from pipeline.load.tables import LOAD_ORDER

# The database only ever appends to these two, so they need a key of their own here.
APPEND_ONLY_KEYS = {
    "quarantine": ["raw_object_id", "field_path", "reason_code"],
    "data_quality_result": ["check_name", "table_name"],
}
KEYS = {spec.table: list(spec.key) or APPEND_ONLY_KEYS[spec.table] for spec in LOAD_ORDER}


def as_saved(frame: pd.DataFrame) -> pd.DataFrame:
    """The frame as it looks once written to CSV and read back, with every value as text."""
    # index=False: the pandas row number is not data. Keeping it would add an unnamed
    # column to the file, and one more after every reload and save.
    text = frame.to_csv(index=False)
    return pd.read_csv(io.StringIO(text), dtype=str, keep_default_na=False)


class CsvStore:
    def __init__(self, folder: Path):
        self.folder = Path(folder)

    def ops(self):
        from pipeline.orchestrate import Ops

        return Ops(self.start_run, self.finish_run, self.register_raw_object, self.load)

    def start_run(self, conn, commit, config, notes=None) -> int:
        return 1  # the folder holds one current copy of the data, not a history of runs

    def finish_run(self, conn, run_id, status, notes=None) -> None:
        pass

    def register_raw_object(self, conn, run_id, **record) -> tuple[int, bool]:
        """An id made from the response itself, so a replay gives the same id."""
        identity = json.dumps([record["source"], record["request_url"], record["sha256"]])
        return int(hashlib.sha256(identity.encode()).hexdigest()[:12], 16), False

    def load(self, frames, conn, run_id=None) -> dict[str, TableResult]:
        return {table: self._save(table, frame) for table, frame in frames.items()}

    def _save(self, table: str, frame: pd.DataFrame) -> TableResult:
        keys = KEYS[table]
        new = as_saved(frame).drop_duplicates(subset=keys, keep="last")
        path = self.folder / f"{table}.csv"
        if path.exists():
            old = pd.read_csv(path, dtype=str, keep_default_na=False)
        else:
            old = new.iloc[:0]

        known = new.merge(old[keys], on=keys)
        same = new.merge(old, on=list(new.columns))
        rows = (
            pd.concat([old, new], ignore_index=True)
            .drop_duplicates(subset=keys, keep="last")
            .sort_values(keys, kind="stable")
        )
        self.folder.mkdir(parents=True, exist_ok=True)
        partial = path.with_suffix(".tmp")
        rows.to_csv(partial, index=False, encoding="utf-8", lineterminator="\n")
        partial.replace(path)  # an interrupted run never leaves half a file
        return TableResult(table, len(new) - len(known), len(known) - len(same), len(same))

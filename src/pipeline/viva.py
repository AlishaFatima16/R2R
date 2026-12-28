"""Offline viva using saved repository fixtures in a new, isolated output directory."""

import json
import os
import tempfile
from pathlib import Path

import pandas as pd

from pipeline import eda, orchestrate
from pipeline.extract.raw_writer import write_line


def main():
    exports = Path("exports")
    exports.mkdir(exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="viva-", dir=exports))
    csv = root / "csv"
    print(f"OFFLINE fixture replay | {root}", flush=True)
    for name in ("requests", "urllib3", "flask"):
        for source in ("pypi_json", "osv"):
            path = Path("fixtures") / source / f"{name}.json"
            write_line(
                root,
                source,
                "offline",
                name,
                {
                    "source": source,
                    "request_url": path.resolve().as_uri(),
                    "http_status": 200,
                    "fetched_at": pd.Timestamp.now(tz="UTC").isoformat(),
                    "body": json.loads(path.read_text(encoding="utf-8")),
                },
            )
    previous = os.environ.get("CSV_DIR")
    try:
        os.environ["CSV_DIR"] = str(csv)
        args = [
            "--packages",
            "requests:A",
            "urllib3:A",
            "flask:B",
            "--projects-only",
            "--root",
            str(root),
            "--run-label",
            "offline",
            "--skip-fetch",
            "--output",
            "csv",
        ]
        result = orchestrate.main(args)
    finally:
        if previous is None:
            os.environ.pop("CSV_DIR", None)
        else:
            os.environ["CSV_DIR"] = previous
    if result:
        return result
    print(eda.report(eda.read_tables(csv), root / "eda"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

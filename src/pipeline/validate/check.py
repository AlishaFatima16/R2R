"""Validate one JSON file and show which rule it broke.

    python -m pipeline.validate.check fixtures/bad/missing_field.json
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from pipeline.validate.osv import validate_osv_page
from pipeline.validate.pypi import validate_pypi_project


def problems(body) -> list[dict]:
    """Quarantine rows for a PyPI project, an OSV page or a single OSV advisory."""
    if isinstance(body, dict) and "vulns" in body:
        return validate_osv_page(body).quarantine
    if isinstance(body, dict) and "id" in body:
        return validate_osv_page({"vulns": [body]}).quarantine
    return validate_pypi_project(body).quarantine


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("file", type=Path)
    path = parser.parse_args(argv).file
    body = json.loads(path.read_text(encoding="utf-8"))
    rows = problems(body)
    print(f"{path.name}: {'REJECTED' if rows else 'ACCEPTED'}")
    for row in rows:
        print(f"  field:  {row['field_path'] or '(whole record)'}")
        print(f"  reason: {row['reason_code']}")
        print(f"  rule:   {row['message']}")
    return 1 if rows else 0


if __name__ == "__main__":
    raise SystemExit(main())

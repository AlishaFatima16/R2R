"""Choose which releases get their own request (the per-release JSON with requires_dist).

The project JSON lists every release but only the latest one's dependencies. Fetching all
of them for every package is too many requests, so we take:
    - the N most recent releases (by upload time), and
    - every release named in an OSV introduced / fixed / last_affected event,
      so the advisory ranges can be matched to real releases.
"""

from __future__ import annotations

NAMED_EVENTS = ("introduced", "fixed", "last_affected")


def _objects(parent, key):
    """Ignore malformed children here. Validation reports them from the saved body."""
    children = parent.get(key) if isinstance(parent, dict) else None
    if isinstance(children, list):
        yield from (item for item in children if isinstance(item, dict))


def upload_times(project_body: dict) -> dict[str, str]:
    """version -> the latest upload time string of its files ('' if it has no files)."""
    releases = project_body.get("releases") if isinstance(project_body, dict) else None
    if not isinstance(releases, dict):
        return {}
    times = {}
    for version, files in releases.items():
        if not isinstance(files, list):
            continue
        stamps = [
            f["upload_time_iso_8601"] for f in files
            if isinstance(f, dict) and isinstance(f.get("upload_time_iso_8601"), str)
        ]
        times[version] = max(stamps, default="")
    return times


def versions_named_by_osv(osv_bodies: list[dict]) -> set[str]:
    named = set()
    for body in osv_bodies:
        for vuln in _objects(body, "vulns"):
            for affected in _objects(vuln, "affected"):
                for rng in _objects(affected, "ranges"):
                    if rng.get("type") == "GIT":
                        continue  # commit hashes, not release versions
                    for event in _objects(rng, "events"):
                        for key in NAMED_EVENTS:
                            if isinstance(event.get(key), str) and event[key]:
                                named.add(event[key])
    return named


def select_versions(project_body: dict, osv_bodies: list[dict], limit: int = 30) -> list[str]:
    """Versions to fetch, oldest first. Only versions that exist on PyPI are returned."""
    times = upload_times(project_body)
    # ISO-8601 UTC strings sort in time order; releases without files sort as oldest.
    recent = sorted(times, key=lambda version: (times[version], version), reverse=True)[:limit]
    wanted = set(recent) | (versions_named_by_osv(osv_bodies) & set(times))
    return sorted(wanted, key=lambda version: (times[version], version))

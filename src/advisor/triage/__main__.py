"""Command line for triage: python -m advisor.triage run --requirements FILE --project FILE.

It reads a pinned requirements file and a project file, judges every dependency against the stored
snapshot, and prints a report. It writes nothing and calls no model and no network. An error is one
plain line and exit code 2.
"""

import argparse
import json
import sqlite3
import sys
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from advisor import snapshots, store
from advisor.triage import project as project_file
from advisor.triage import requirements
from advisor.triage.data import SnapshotInfo, TriageData
from advisor.triage.findings import triage
from advisor.triage.quality import quality_for
from advisor.triage.report import Report, build_report, render_text


def parse_clock(text: str | None) -> datetime:
    if text is None:
        return datetime.now(UTC)
    as_of = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if as_of.tzinfo is None:
        raise ValueError("--as-of needs a time zone, for example 2026-12-19T12:00:00+00:00.")
    return as_of


def snapshot_info(snap: snapshots.Snapshot) -> SnapshotInfo:
    try:
        sources = json.loads(snap.manifest.read_text(encoding="utf-8"))["sources"]
        fetched = {name: s["fetched_at"] for name, s in sources.items() if s.get("fetched_at")}
        for text in fetched.values():
            datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (OSError, ValueError, KeyError, AttributeError, TypeError) as error:
        raise snapshots.SnapshotError(
            f"The manifest of snapshot {snap.label()} cannot be read: {error!r}"
        ) from error
    newest = snapshots.load()[-1].id == snap.id
    return SnapshotInfo(snap.id, snap.date, fetched=fetched, newest=newest)


def run_triage(
    requirements_path: Path, project_path: Path, name: str | None, as_of: datetime
) -> Report:
    found = requirements.read(requirements_path)
    project = project_file.load(project_path)
    snap = snapshots.resolve(name)
    with closing(store.open_readonly(snap.store)) as db:
        has_raw = (snap.raw / "osv").is_dir()
        quality = quality_for(snap.id, snap.raw / "osv") if has_raw else None
        data = TriageData(db, snapshot_info(snap), as_of, unreadable=quality)
        return build_report(triage(found, project, data), data, project, found)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m advisor.triage")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="rank the findings in a pinned requirements file")
    run.add_argument("--requirements", required=True, type=Path)
    run.add_argument("--project", required=True, type=Path)
    run.add_argument("--snapshot", help="a date or ID from data/snapshots.json; default the newest")
    run.add_argument("--as-of", help="the run's clock, with a time zone; default now")
    run.add_argument("--json", action="store_true", help="print the report as JSON")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # a requirements line can hold any character
    try:
        report = run_triage(args.requirements, args.project, args.snapshot, parse_clock(args.as_of))
    except (
        requirements.RequirementsError,
        project_file.ProjectError,
        snapshots.SnapshotError,
        ValueError,
        OSError,
        sqlite3.Error,
    ) as error:
        print(str(error), file=sys.stderr)  # noqa: T201
        return 2
    if args.json:
        print(json.dumps(report.to_json(), indent=1))  # noqa: T201
    else:
        print(render_text(report), end="")  # noqa: T201
    return 0


if __name__ == "__main__":
    sys.exit(main())

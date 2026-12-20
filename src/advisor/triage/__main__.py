"""Command line for triage.

    python -m advisor.triage run --requirements FILE --project FILE [--log FILE]
    python -m advisor.triage report --log FILE

`run` reads a pinned requirements file and a project file, judges every dependency against the
stored snapshot, and prints a report. It writes nothing, unless `--log` names a file: then it
appends events to that log, and the project file needs a name for the log to file them under.
`report` reads a log and prints the median time from disclosure to a verified fix. Neither calls a
model or the network. An error is one plain line and exit code 2.
"""

import argparse
import json
import sqlite3
import sys
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from advisor import snapshots, store
from advisor.triage import log, metrics, requirements
from advisor.triage import project as project_file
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
    requirements_path: Path,
    project_path: Path,
    name: str | None,
    as_of: datetime,
    log_path: Path | None = None,
) -> tuple[Report, int]:
    """The report, and the number of events added to the log (0 when there is no log)."""
    found = requirements.read(requirements_path)
    project = project_file.load(project_path)
    if log_path is not None and project.name is None:
        raise project_file.ProjectError(
            'A run with --log needs a name in the project file, for example name = "shop".'
        )
    snap = snapshots.resolve(name)
    with closing(store.open_readonly(snap.store)) as db:
        has_raw = (snap.raw / "osv").is_dir()
        quality = quality_for(snap.id, snap.raw / "osv") if has_raw else None
        data = TriageData(db, snapshot_info(snap), as_of, unreadable=quality)
        outcome = triage(found, project, data)
        added = 0
        if log_path is not None:
            fresh = log.new_events(log.read(log_path), project.name, outcome, data)
            log.append(log_path, fresh)
            added = len(fresh)
        return build_report(outcome, data, project, found), added


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m advisor.triage")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="rank the findings in a pinned requirements file")
    run.add_argument("--requirements", required=True, type=Path)
    run.add_argument("--project", required=True, type=Path)
    run.add_argument("--snapshot", help="a date or ID from data/snapshots.json; default the newest")
    run.add_argument("--as-of", help="the run's clock, with a time zone; default now")
    run.add_argument("--json", action="store_true", help="print the report as JSON")
    run.add_argument("--log", type=Path, help="append the findings and decisions to this log")
    summary = sub.add_parser("report", help="the median from disclosure to a verified fix")
    summary.add_argument("--log", required=True, type=Path)
    summary.add_argument("--name", help="only the project with this name")
    summary.add_argument("--json", action="store_true", help="print the figures as JSON")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # a requirements line can hold any character
    try:
        if args.command == "report":
            if not args.log.is_file():
                raise log.LogError(f"There is no log at {args.log}.")
            figures = metrics.compute(log.read(args.log), args.name)
            return show(figures.to_json() if args.json else metrics.render_text(figures), args.json)
        report, added = run_triage(
            args.requirements, args.project, args.snapshot, parse_clock(args.as_of), args.log
        )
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
    if args.log:
        print(events_added(added, args.log), file=sys.stderr)  # noqa: T201
    return show(report.to_json() if args.json else render_text(report), args.json)


def events_added(count: int, path: object) -> str:
    return f"Log: {count} event{'' if count == 1 else 's'} added to {path}."


def show(content: object, as_json: bool) -> int:
    if as_json:
        print(json.dumps(content, indent=1))  # noqa: T201
    else:
        print(content, end="")  # noqa: T201
    return 0


if __name__ == "__main__":
    sys.exit(main())

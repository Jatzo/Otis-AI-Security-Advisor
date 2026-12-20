"""Command line for triage.

    python -m advisor.triage run --requirements FILE --project FILE [--log FILE]
    python -m advisor.triage report --log FILE

`run` reads a pinned requirements file and a project file, judges every dependency against the
stored snapshot, and prints a report. It writes nothing, unless `--log` names a file: then it
appends events to that log, and the project file needs a name for the log to file them under.
`report` reads a log and prints the median time from disclosure to a verified fix. Neither calls a
model or the network. An error is one plain line and exit code 2. Exit code 0 means a report was
printed, whatever it found: a script that wants to act on Act findings reads the JSON.
"""

import argparse
import json
import os
import sqlite3
import sys
from datetime import UTC, datetime
from pathlib import Path

from advisor import snapshots
from advisor.triage import log, metrics, requirements
from advisor.triage import project as project_file
from advisor.triage.clock import parse_aware
from advisor.triage.errors import DataError
from advisor.triage.report import render_text
from advisor.triage.run import run_triage


class UsageError(ValueError):
    """An argument that cannot be used. The message names it."""


# Errors the tool raises on purpose, each with a message that stands alone.
KNOWN = (
    requirements.RequirementsError,
    project_file.ProjectError,
    snapshots.SnapshotError,
    log.LogError,
    DataError,
    UsageError,
)
# Anything else a bad file or store can cause. The message names the kind of error.
OTHER = (ValueError, OSError, sqlite3.Error, AttributeError, TypeError, OverflowError)


def parse_clock(text: str | None) -> datetime:
    if text is None:
        return datetime.now(UTC)
    try:
        return parse_aware(text, "--as-of")
    except ValueError as error:
        raise UsageError(str(error)) from error


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m advisor.triage")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="rank the findings in a pinned requirements file")
    run.add_argument("--requirements", required=True, type=Path)
    run.add_argument("--project", required=True, type=Path)
    run.add_argument(
        "--snapshot",
        help="a date or ID from data/snapshots.json; default the newest, or ADVISOR_SNAPSHOT",
    )
    run.add_argument("--as-of", help="the run's clock, with a time zone; default now")
    run.add_argument("--json", action="store_true", help="print the report as JSON")
    run.add_argument("--log", type=Path, help="append the findings and decisions to this log")
    summary = sub.add_parser("report", help="the median from disclosure to a verified fix")
    summary.add_argument("--log", required=True, type=Path)
    summary.add_argument("--name", help="only the project with this name")
    summary.add_argument("--json", action="store_true", help="print the figures as JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    streams = [sys.stderr] if args.json else [sys.stderr, sys.stdout]  # JSON is ASCII already
    for stream in streams:
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")  # a requirements line can hold any character
    try:
        content = report_content(args) if args.command == "report" else run_content(args)
        emit(content)
    except BrokenPipeError:
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())  # no error at exit
        except (OSError, ValueError, AttributeError):
            pass
        return 1
    except KNOWN as error:
        print(str(error), file=sys.stderr)  # noqa: T201
        return 2
    except OTHER as error:
        print(f"{type(error).__name__}: {error}", file=sys.stderr)  # noqa: T201
        return 2
    return 0


def report_content(args: argparse.Namespace) -> str | dict:
    if not args.log.is_file():
        raise log.LogError(f"There is no log at {args.log}.")
    figures = metrics.compute(log.read(args.log), args.name)
    return figures.to_json() if args.json else metrics.render_text(figures)


def run_content(args: argparse.Namespace) -> str | dict:
    if args.snapshot is not None and not args.snapshot.strip():
        raise UsageError("--snapshot is empty. Give a date or ID, or leave the option out.")
    report, added = run_triage(
        args.requirements, args.project, args.snapshot, parse_clock(args.as_of), args.log
    )
    if args.log is not None:
        print(events_added(added, args.log), file=sys.stderr)  # noqa: T201
    return report.to_json() if args.json else render_text(report)


def events_added(count: int, path: object) -> str:
    return f"Log: {count} event{'' if count == 1 else 's'} added to {path}."


def emit(content: str | dict) -> None:
    if isinstance(content, str):
        print(content, end="")  # noqa: T201
    else:
        print(json.dumps(content, indent=1))  # noqa: T201


if __name__ == "__main__":
    sys.exit(main())

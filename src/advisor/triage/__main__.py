"""Command line for triage.

    python -m advisor.triage run --requirements FILE --project FILE [--log FILE]
    python -m advisor.triage verify --requirements FILE --project FILE --log FILE
    python -m advisor.triage report --log FILE
    python -m advisor.triage changes [--from SNAPSHOT] [--to SNAPSHOT] [--requirements FILE]
    python -m advisor.triage lookup CVE-ID [--snapshot SNAPSHOT]
    python -m advisor.triage playbook [--source ID] [--limit N] [--json] -- WORDS

`run` reads a pinned requirements file and a project file, judges every dependency against the
stored snapshot, and prints a report. It writes nothing, unless `--log` names a file: then it
appends events to that log, and the project file needs a name for the log to file them under. A
logged run also records its snapshot, once, so `verify` can refuse an older one later.
`verify` re-reads the requirements file and, for each open finding in the log, checks that the
pinned version is at or above the fix and that no advisory covers it. A finding that passes gets a
`verified` event at level `lockfile`: the declared version, with no environment or host checked.
`report` reads a log and prints the median time from disclosure to a verified fix. `changes`
compares two local snapshots and lists what was added, left, changed or became known-exploited,
read-only and without a log. `lookup` says what one snapshot knows about one CVE: its advisories
and ranges, and whether it is on the KEV list, as two separate answers. `playbook` searches
public incident response playbooks kept in the repository and prints passages with their source
and credit. None of them
calls a model or the network. An error is one plain line and exit code 2. Exit code 0 means a
report was printed, whatever it found: a script that wants to act on Act findings reads the JSON.
`verify` exits 3 when a finding it could check did not pass, and 0 when every one it could check
did. It writes a `verified` event for each that passed even when it exits 3. Exit 0 does not mean
nothing is left open: findings opened as cannot tell are not checkable and stay open, and only
`run --log` reopens a verified finding. A closed pipe returns 1 first, so it hides a 3.
"""

import argparse
import json
import os
import sqlite3
import sys
from datetime import UTC, datetime
from pathlib import Path

from advisor import snapshots
from advisor.triage import changes as changes_report
from advisor.triage import log, metrics, requirements
from advisor.triage import lookup as lookup_report
from advisor.triage import playbooks as playbooks_report
from advisor.triage import project as project_file
from advisor.triage.changes import ChangesError
from advisor.triage.clock import parse_aware
from advisor.triage.errors import DataError
from advisor.triage.report import render_text
from advisor.triage.run import run_triage
from advisor.triage.verify import Verification, VerifyError, run_verify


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
    VerifyError,
    ChangesError,
    lookup_report.CveLookupError,
    playbooks_report.PlaybookError,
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
    verify_parser = sub.add_parser(
        "verify", help="close findings whose pinned version is past the fix"
    )
    verify_parser.add_argument("--requirements", required=True, type=Path)
    verify_parser.add_argument("--project", required=True, type=Path)
    verify_parser.add_argument("--log", required=True, type=Path)
    verify_parser.add_argument(
        "--snapshot",
        help="a date or ID; refused if older than a snapshot a logged decision was made on",
    )
    verify_parser.add_argument("--as-of", help="the check's clock, with a time zone; default now")
    verify_parser.add_argument("--json", action="store_true", help="print the result as JSON")
    summary = sub.add_parser("report", help="the median from disclosure to a verified fix")
    summary.add_argument("--log", required=True, type=Path)
    summary.add_argument("--name", help="only the project with this name")
    summary.add_argument("--json", action="store_true", help="print the figures as JSON")
    diff = sub.add_parser("changes", help="what changed in the data between two snapshots")
    diff.add_argument(
        "--from", dest="from_snapshot", help="the older snapshot; default the one before --to"
    )
    diff.add_argument(
        "--to", dest="to_snapshot", help="the newer snapshot; default the newest with a store"
    )
    diff.add_argument("--requirements", type=Path, help="only the packages this file lists")
    diff.add_argument("--json", action="store_true", help="print the result as JSON")
    one = sub.add_parser("lookup", help="what one snapshot knows about one CVE")
    one.add_argument("cve", help="a CVE id such as CVE-2021-44228")
    one.add_argument("--snapshot", help="a date or ID; default the newest, or ADVISOR_SNAPSHOT")
    one.add_argument("--json", action="store_true", help="print the result as JSON")
    book = sub.add_parser("playbook", help="search public incident response playbooks")
    book.add_argument(
        "query", nargs="+", help="words to look for; put -- before one that starts with -"
    )
    book.add_argument("--source", help="only this source id")
    book.add_argument("--limit", type=int, default=5, help="how many passages, 1 to 10")
    book.add_argument("--json", action="store_true", help="print the result as JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    streams = [sys.stderr] if args.json else [sys.stderr, sys.stdout]  # JSON is ASCII already
    for stream in streams:
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")  # a requirements line can hold any character
    code = 0
    try:
        if args.command == "report":
            content = report_content(args)
        elif args.command == "playbook":
            content = playbook_content(args)
        elif args.command == "lookup":
            content = lookup_content(args)
        elif args.command == "changes":
            content = changes_content(args)
        elif args.command == "verify":
            content, code = verify_content(args)
        else:
            content = run_content(args)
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
    return code


def report_content(args: argparse.Namespace) -> str | dict:
    if not args.log.is_file():
        raise log.LogError(f"There is no log at {args.log}.")
    figures = metrics.compute(log.read(args.log), args.name)
    return figures.to_json() if args.json else metrics.render_text(figures)


def playbook_content(args: argparse.Namespace) -> str | dict:
    result = playbooks_report.run_playbook(" ".join(args.query), args.source, args.limit)
    return result.to_json() if args.json else playbooks_report.render_text(result)


def lookup_content(args: argparse.Namespace) -> str | dict:
    check_snapshot_option(args.snapshot)
    result = lookup_report.run_lookup(args.cve, args.snapshot)
    return result.to_json() if args.json else lookup_report.render_text(result)


def changes_content(args: argparse.Namespace) -> str | dict:
    check_snapshot_option(args.from_snapshot, "--from")
    check_snapshot_option(args.to_snapshot, "--to")
    result = changes_report.run_changes(args.from_snapshot, args.to_snapshot, args.requirements)
    return result.to_json() if args.json else changes_report.render_text(result)


def verify_content(args: argparse.Namespace) -> tuple[str | dict, int]:
    """The result, and the exit code: 3 when a finding that could be checked did not pass."""
    check_snapshot_option(args.snapshot)

    def render(result: Verification) -> str:
        return json.dumps(result.to_json(), indent=1) + "\n" if args.json else result.to_text()

    result, rendered = run_verify(
        args.requirements, args.project, args.log, args.snapshot, parse_clock(args.as_of), render
    )
    print(events_added(len(result.events), args.log), file=sys.stderr)  # noqa: T201
    return rendered, 3 if result.failed else 0


def check_snapshot_option(snapshot: str | None, option: str = "--snapshot") -> None:
    if snapshot is not None and not snapshot.strip():
        raise UsageError(f"{option} is empty. Give a date or ID, or leave the option out.")


def run_content(args: argparse.Namespace) -> str | dict:
    check_snapshot_option(args.snapshot)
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

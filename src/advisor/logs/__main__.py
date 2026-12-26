"""Command line for the SSH log tools.

    python -m advisor.logs describe FILE
    python -m advisor.logs find FILE [--user U] [--source ADDRESS]
                                     [--outcome failed|accepted|probe] [--lines A-B] [--limit N]
    python -m advisor.logs count FILE --by user|source [the same filters] [--limit N]
    python -m advisor.logs logins FILE [--min-failures N]

All take `--json`. They read one file and write nothing. Exit code 0 means an answer was printed,
whatever it found, 2 is an error in one plain line and 1 is a closed pipe. docs/logs-spec.md says
what every line of a log counts as.
"""

import argparse
import errno
import ipaddress
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, NoReturn

from advisor.logs import query
from advisor.logs.read import LogError
from advisor.logs.report import render_text
from advisor.triage.report import plain

NUMBER = r"[1-9][0-9]{0,14}"  # more digits than any log needs and few enough for int()
RANGE = re.compile(f"({NUMBER})-({NUMBER})")
CLOSED_PIPE = (errno.EPIPE, errno.EINVAL)  # Windows gives the second


class UsageError(ValueError):
    """An argument that cannot be used. The message names it."""


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise UsageError(f"{message}. Use --help to see the commands.")


def positive(text: str) -> int:
    if not re.fullmatch(NUMBER, text):
        raise argparse.ArgumentTypeError(
            f"{text[:50]!r} is not a whole number from 1, of up to 15 digits"
        )
    return int(text)


def line_range(text: str) -> tuple[int, int]:
    found = RANGE.fullmatch(text)
    if not found or int(found[1]) > int(found[2]):
        raise argparse.ArgumentTypeError(
            f"{text[:50]!r} is not a range such as 10-20, counted from 1"
        )
    return int(found[1]), int(found[2])


def address(text: str) -> tuple[str, ...]:
    """The address as given and in its standard form, which is how sshd writes one."""
    try:
        return text, str(ipaddress.ip_address(text))
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"{text[:50]!r} is not one numeric address") from error


def build_parser() -> argparse.ArgumentParser:
    parser = Parser(prog="python -m advisor.logs", description="Fixed questions about one SSH log.")
    sub = parser.add_subparsers(dest="command", required=True)
    commands = {
        "describe": "what the file is and how much of it could be read",
        "find": "the matching logins and probes, with their line numbers",
        "count": "totals for each user or address",
        "logins": "what each address tried and whether it was then let in",
    }
    for name, summary in commands.items():
        command = sub.add_parser(name, help=summary, description=f"Prints {summary}.")
        command.add_argument("file", type=Path, metavar="FILE")
        command.add_argument("--json", action="store_true", help="print the answer as JSON")
        if name == "count":
            command.add_argument("--by", required=True, choices=("user", "source"))
        if name in ("find", "count"):
            command.add_argument("--user", help="only this user name, as an answer prints it")
            command.add_argument("--source", type=address, default=(), help="only this address")
            command.add_argument("--outcome", choices=("failed", "accepted", "probe"))
            command.add_argument("--limit", type=positive, default=50, help="default 50")
        if name == "find":
            command.add_argument(
                "--lines", type=line_range, metavar="A-B",
                help="print these lines as they are; takes no other filter",
            )  # fmt: skip
        if name == "logins":
            command.add_argument(
                "--min-failures", type=positive, default=5,
                help="how many failures before an accepted login is listed; default 5",
            )  # fmt: skip
    return parser


def run(args: argparse.Namespace) -> dict[str, Any]:
    if args.command == "describe":
        return query.describe(args.file)
    if args.command == "logins":
        return query.logins(args.file, args.min_failures)
    filters = query.Filters(
        None if args.user is None else plain(args.user), args.source, args.outcome
    )
    if args.command == "count":
        return query.count(args.file, args.by, filters, args.limit)
    if args.lines is None:
        return query.find(args.file, filters, args.limit)
    if filters != query.Filters():
        raise UsageError("--lines prints a range as it is and takes no other filter.")
    return query.find_lines(args.file, *args.lines, args.limit)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            # A name in any script has to come out as it is, also into a file on Windows.
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    try:
        args = build_parser().parse_args(argv)
        answer = run(args)
    except (LogError, UsageError) as error:
        print(plain(str(error)), file=sys.stderr)  # noqa: T201
        return 2
    if args.json:
        return emit(json.dumps(answer, indent=1) + "\n")
    return emit(render_text(answer, by_lines=getattr(args, "lines", None) is not None))


def emit(text: str) -> int:
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except OSError as error:
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())  # no error at exit
        except (OSError, ValueError, AttributeError):
            pass
        if error.errno in CLOSED_PIPE:
            return 1
        print(f"The answer could not be written: {error.strerror}.", file=sys.stderr)  # noqa: T201
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

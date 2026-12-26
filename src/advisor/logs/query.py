"""The four questions. Each reads the file once and returns its answer as plain data, in the shape
docs/logs-spec.md gives.

A login counts as soon as it is read. A probe does not: a login line anywhere in the file for the
same connection means it was not one, so probes are settled after the last line.
"""

import heapq
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from advisor.logs.read import LogError, LogFile, shown
from advisor.logs.ssh import Entry, Login, read_lines, step
from advisor.triage.report import plain

SCHEMA_VERSION = 1
MOST_HELD = 100_000  # distinct users, addresses or connections
GROUPS = ("login", "known", "unrecognised", "other", "blank")


@dataclass(frozen=True, slots=True)
class Event:
    """A login or a probe. The names are in the form they are printed, which is also the form they
    are compared in, so a name copied from an answer can be searched for."""

    line: int
    time: str
    outcome: str
    method: str | None
    user: str
    source: str
    count: int
    text: str


@dataclass(frozen=True)
class Filters:
    user: str | None = None
    sources: tuple[str, ...] = ()  # the ways of writing one address, or none for any
    outcome: str | None = None

    def match(self, event: Event) -> bool:
        return (
            self.user in (None, event.user)
            and (not self.sources or event.source in self.sources)
            and self.outcome in (None, event.outcome)
        )


class Survey:
    """One pass over one file. What every answer carries is known once the pass has ended."""

    def __init__(self, path: Path) -> None:
        self.log = LogFile(path)
        self.lines = dict.fromkeys(GROUPS, 0)
        self.first_time: str | None = None
        self.last_time: str | None = None
        self.steps = 0  # steps forward in time less steps back

    @property
    def order(self) -> str:
        return "forward" if self.steps > 0 else "backward" if self.steps < 0 else "unknown"

    def entries(self) -> Iterator[Entry]:
        before: tuple | None = None
        for entry in read_lines(self.log.lines()):
            self.lines[entry.group] += 1
            if entry.moment is not None:
                self.first_time = self.first_time or entry.time
                self.last_time = entry.time
                if before is not None:
                    self.steps += step(before, entry.moment)
                before = entry.moment
            yield entry

    def events(self, outcome: str | None = None) -> Iterator[Event]:
        """Every login in file order and then every probe. When only failed or accepted logins are
        asked for, connections are not held and probes are left out."""
        with_probes = outcome in (None, "probe")
        logged_in: set[tuple] = set()  # connections with a login line, failed or accepted
        # The same by name, for a line that gives no port. sshd allows one name on a connection.
        by_name: set[tuple] = set()
        probes: dict[tuple, Event] = {}
        for entry in self.entries():
            said = entry.said
            if said is None:
                continue
            same_name = (entry.pid, said.source, None, said.user)
            connection = same_name if said.port is None else (entry.pid, said.source, said.port)
            is_login = isinstance(said, Login)
            if with_probes:
                if is_login:
                    logged_in.add(connection)
                    by_name.add(same_name)
                    probes.pop(connection, None)
                    probes.pop(same_name, None)
                elif not (connection in logged_in or connection in by_name or connection in probes):
                    probes[connection] = event_of(entry)
                self.check_held(len(logged_in) + len(probes), "connections")
                self.check_held(len(by_name), "users, counted once for each connection")
            if is_login:
                yield event_of(entry)
        yield from probes.values()

    def check_held(self, held: int, what: str) -> None:
        if held > MOST_HELD:
            raise LogError(
                f"{self.log.name} has more than {MOST_HELD:,} distinct {what}, which is more than "
                "this tool holds, so there is no answer. Try a shorter part of the log."
            )

    def answer(self, command: str, **rest: Any) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "command": command,
            "file": {
                "name": self.log.name, "sha256": self.log.sha256, "bytes": self.log.bytes,
            },
            "lines": {"total": sum(self.lines.values()), **self.lines},
            "order": self.order,
            **rest,
        }  # fmt: skip


def event_of(entry: Entry) -> Event:
    said = entry.said
    user, source = plain(said.user), plain(said.source)
    if isinstance(said, Login):
        outcome, method, count = said.outcome, plain(said.method), said.count
    else:
        outcome, method, count = "probe", None, 1
    return Event(entry.number, entry.time, outcome, method, user, source, count, entry.text)


def describe(path: Path) -> dict[str, Any]:
    survey = Survey(path)
    for _ in survey.entries():
        pass
    return survey.answer("describe", first_time=survey.first_time, last_time=survey.last_time)


def find(path: Path, filters: Filters, limit: int) -> dict[str, Any]:
    survey = Survey(path)
    matched = 0

    def matching() -> Iterator[Event]:
        nonlocal matched
        for event in survey.events(filters.outcome):
            if filters.match(event):
                matched += 1
                yield event

    first = heapq.nsmallest(limit, matching(), key=lambda event: event.line)
    matches = [
        {
            "line": e.line, "time": e.time, "outcome": e.outcome, "method": e.method,
            "user": e.user, "source": e.source, "count": e.count, "text": shown(e.text),
        }
        for e in first
    ]  # fmt: skip
    return survey.answer("find", matched=matched, shown=len(matches), matches=matches)


def find_lines(path: Path, first: int, last: int, limit: int) -> dict[str, Any]:
    survey = Survey(path)
    matched, matches = 0, []
    for entry in survey.entries():
        if first <= entry.number <= last:
            matched += 1
            if matched <= limit:
                matches.append(
                    {"line": entry.number, "group": entry.group, "text": shown(entry.text)}
                )
    return survey.answer("find", matched=matched, shown=len(matches), matches=matches)


def count(path: Path, by: str, filters: Filters, limit: int) -> dict[str, Any]:
    survey = Survey(path)
    values: dict[str, dict[str, Any]] = {}
    for event in survey.events(filters.outcome):
        if not filters.match(event):
            continue
        name = event.user if by == "user" else event.source
        row = values.setdefault(
            name,
            {
                "value": name, "failed": 0, "accepted": 0, "probe": 0,
                "first_line": event.line, "last_line": event.line,
            },
        )  # fmt: skip
        survey.check_held(len(values), "users" if by == "user" else "addresses")
        row[event.outcome] += event.count
        row["first_line"] = min(row["first_line"], event.line)
        row["last_line"] = max(row["last_line"], event.line)
    ranked = sorted(
        values.values(), key=lambda r: (-(r["failed"] + r["accepted"] + r["probe"]), r["value"])
    )
    top = ranked[:limit]
    return survey.answer("count", by=by, distinct=len(ranked), shown=len(top), values=top)


@dataclass
class Source:
    """What one address did. `tried` holds the first line each name failed or probed on."""

    failed: Counter[str] = field(default_factory=Counter)  # by method
    probes: int = 0
    tried: dict[str, int] = field(default_factory=dict)
    first: Event | None = None
    last: Event | None = None
    accepted_after: list[tuple[Event, int]] = field(default_factory=list)

    def attempt(self, event: Event) -> None:
        self.tried[event.user] = min(event.line, self.tried.get(event.user, event.line))
        if self.first is None or event.line < self.first.line:
            self.first = event
        if self.last is None or event.line > self.last.line:
            self.last = event


def logins(path: Path, min_failures: int) -> dict[str, Any]:
    survey = Survey(path)
    sources: dict[str, Source] = {}
    names = 0  # address and user pairs held
    for event in survey.events():
        if event.outcome == "accepted":
            source = sources.get(event.source)
            before = source.failed.total() if source else 0
            if before >= min_failures:
                source.accepted_after.append((event, before))
            continue
        source = sources.setdefault(event.source, Source())
        names += event.user not in source.tried
        survey.check_held(names, "users, counted once for each address")
        source.attempt(event)
        if event.outcome == "failed":
            source.failed[event.method] += event.count
        else:
            source.probes += 1
    if survey.order == "backward":
        raise LogError(f"{survey.log.name} runs newest first. Export it oldest first.")
    rows = [source_row(name, source) for name, source in sources.items()]
    rows.sort(key=lambda r: (-r["failed"], -r["probes"], r["source"]))
    return survey.answer("logins", min_failures=min_failures, sources=rows)


def source_row(name: str, source: Source) -> dict[str, Any]:
    return {
        "source": name,
        "failed": source.failed.total(),
        "failed_by_method": dict(sorted(source.failed.items())),
        "probes": source.probes,
        "users_tried": sorted(source.tried),
        "first_line": source.first.line,
        "last_line": source.last.line,
        "first_time": source.first.time,
        "last_time": source.last.time,
        "accepted_after": [
            {
                "line": event.line,
                "user": event.user,
                "method": event.method,
                "failures_before": before,
                "user_was_tried": source.tried.get(event.user, event.line) < event.line,
            }
            for event, before in source.accepted_after
        ],
    }

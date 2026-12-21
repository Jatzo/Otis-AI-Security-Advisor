"""Verify at lockfile level: has the pinned version in the file actually moved past the fix?

A finding closes only when all of these hold, on the snapshot the decision was made on or a newer
one: the package is in the file once, with an exact pin; no advisory in the data covers that pin and
every advisory for the package was read cleanly; and the pin is at or above the fix of the range
that covered the old pin. That range is the finding's own: a pin on a later branch is never judged
by the lowest fix. The evidence is the declared version and nothing else. No installed environment
and no running host was looked at, and the output says so. A closed ticket and a requirements edit
alone are not evidence, so only this command writes `verified`.

It checks open findings only. A finding that was verified and has since come back is reopened by
`run --log`, not here, so a clean `verify` does not say nothing has regressed.
"""

from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path

from packaging.utils import canonicalize_name
from packaging.version import Version

from advisor import snapshots, versions
from advisor.generation.facts import canonical_package
from advisor.triage import events, log
from advisor.triage import project as project_file
from advisor.triage import requirements as requirements_file
from advisor.triage.clock import parse_utc
from advisor.triage.data import TriageData
from advisor.triage.log import Event, FindingKey, logged_date
from advisor.triage.matching import ECOSYSTEM, PackageResult, Policy, judge, match
from advisor.triage.report import plain
from advisor.triage.requirements import Dependency, Requirements
from advisor.triage.run import open_data

LEVEL = "lockfile"
EVIDENCE = (
    "the pinned version in a requirements file. No installed environment or host was checked."
)
SCHEMA_VERSION = 1


class VerifyError(ValueError):
    """The log or the snapshot cannot be used to verify anything."""


@dataclass(frozen=True)
class Check:
    key: FindingKey
    old_pin: str | None
    new_pin: str | None
    line: int | None
    fixed_in: str | None
    verified: bool
    reason: str
    last_affected: str | None = None  # the bound the pin cleared when the range names no fix


@dataclass(frozen=True)
class Unchecked:
    """An open finding that `verify` has nothing to say about: it was opened for a dependency that
    could not be judged, so no advisory or fix exists to compare the pin with."""

    name: str
    pin: str | None
    reason: str


@dataclass(frozen=True)
class Verification:
    snapshot_id: str
    snapshot_date: str
    newest: bool
    as_of: str
    decided_on: tuple[str, ...]
    checks: tuple[Check, ...]
    not_checkable: tuple[Unchecked, ...]
    already_verified: int
    not_followed: int
    events: tuple[Event, ...]

    @property
    def failed(self) -> bool:
        return any(not c.verified for c in self.checks)

    def to_json(self) -> dict:
        def row(c: Check) -> dict:
            return {
                "package": c.key.package,
                "advisory_id": c.key.advisory_id,
                "old_pin": c.old_pin,
                "new_pin": c.new_pin,
                "line": c.line,
                "fixed_in": c.fixed_in,
                "last_affected": c.last_affected,
                "reason": c.reason,
            }

        return {
            "schema_version": SCHEMA_VERSION,
            "level": LEVEL,
            "evidence": EVIDENCE,
            "snapshot": {"id": self.snapshot_id, "date": self.snapshot_date, "newest": self.newest},
            "as_of": self.as_of,
            "decided_on": list(self.decided_on),
            "verified": [row(c) for c in self.checks if c.verified],
            "not_verified": [row(c) for c in self.checks if not c.verified],
            "not_checkable": [
                {"name": u.name, "pin": u.pin, "reason": u.reason} for u in self.not_checkable
            ],
            "already_verified": self.already_verified,
            "option_lines_not_followed": self.not_followed,
        }

    def to_text(self) -> str:
        ok = [c for c in self.checks if c.verified]
        bad = [c for c in self.checks if not c.verified]
        lines = [
            f"Verify at level {LEVEL}: {EVIDENCE}",
            f"Snapshot {self.snapshot_date} ({self.snapshot_id}), as of {self.as_of}. "
            + (
                f"The log's decisions were made on {', '.join(self.decided_on)}. "
                if self.decided_on
                else ""
            )
            + "Environment markers are not evaluated.",
        ]
        if self.not_followed:
            lines.append(
                f"{self.not_followed} option lines in the file (includes, constraints, indexes) "
                "were not followed."
            )
        if not self.newest:
            lines.append("This is not the newest snapshot.")
        if not self.checks:
            lines.append("No open finding with an advisory to check.")
        lines += ["", f"Verified ({len(ok)})"]
        for c in ok:
            bound = (
                f"at or above the fix {plain(c.fixed_in)}"
                if c.fixed_in
                else f"above the last affected version {plain(c.last_affected or '')}"
            )
            lines.append(
                f"  {plain(c.key.package)} {plain(c.key.advisory_id)}: {plain(c.old_pin or '')} -> "
                f"{plain(c.new_pin or '')}, {bound} (line {c.line})"
            )
        lines += ["", f"Not verified ({len(bad)})"]
        for c in bad:
            lines.append(f"  {plain(c.key.package)} {plain(c.key.advisory_id)}: {plain(c.reason)}")
        lines += ["", f"Not checkable ({len(self.not_checkable)})"]
        for u in self.not_checkable:
            lines.append(
                f"  {plain(u.name)}: opened as cannot tell ({plain(u.reason)}), "
                "which verify does not close"
            )
        lines += [
            "",
            f"Already verified: {self.already_verified}. Those are not checked again here: "
            "`run --log` reopens one that has come back.",
        ]
        return "\n".join(lines) + "\n"


def verify(
    history: Sequence[Event],
    project: str,
    found: Requirements,
    data: TriageData,
    known: Mapping[str, str],
) -> Verification:
    """The checks and the `verified` events for every open finding of the project. `known` maps a
    snapshot id to its date, so a decision's snapshot can be compared with this one."""
    mine = [e for e in history if e.project == project]
    if not any(e.event != "run" for e in mine):  # a run event alone is no finding
        raise VerifyError(
            f"The log has no findings for the project '{plain(project)}'. "
            "Run `run --log` on it first."
        )
    state = events.states(history, project)
    latest = {e.key: e for e in mine if e.event in ("opened", "reopened")}
    open_events = sorted(
        (latest[key] for key, status in state.items() if status == "open"),
        key=lambda e: (e.key.package, e.key.advisory_id),
    )
    decided = {e.key for e in mine if e.event == "decided"}
    pins = latest_pins(mine)
    snapshot_problems, decided_on = snapshot_guard(mine, open_events, decided, known)
    floor = max([*decided_on, *logged_dates(mine)], default=None)
    if floor is not None and floor > data.snapshot.date:
        raise VerifyError(
            f"Snapshot {data.snapshot.date} is older than the snapshot {floor} the log has "
            "already seen. Verify on that snapshot or a newer one."
        )
    newest_event = latest_times(mine)
    file_problem = unfollowed_problem(found)
    index = dependencies_by_package(found)
    stamp = data.as_of.astimezone(UTC).isoformat()
    cache: dict[tuple[str, str], PackageResult] = {}
    checks: list[Check] = []
    unchecked: list[Unchecked] = []
    added: list[Event] = []
    for event in open_events:
        if not checkable(event, decided):
            reason = str(event.detail.get("reason") or "no reason recorded")
            unchecked.append(Unchecked(event.package, event.version, reason))
            continue
        basis = replace(event, version=pins[event.key])
        refusal = (
            "the clock is earlier than the finding's latest event in the log"
            if newest_event[event.key] > data.as_of
            else file_problem or snapshot_problems.get(event.key)
        )
        result = check_finding(basis, index.get(event.key.package, []), data, cache, refusal)
        checks.append(result)
        if result.verified:
            added.append(verified_event(project, result, event, data, stamp))
    return Verification(
        data.snapshot.id,
        data.snapshot.date,
        data.snapshot.newest,
        stamp,
        decided_on,
        tuple(checks),
        tuple(unchecked),
        sum(1 for status in state.values() if status == "verified"),
        len(found.notes),
        tuple(added),
    )


def latest_pins(mine: Sequence[Event]) -> dict[FindingKey, str | None]:
    """The pin each finding was last judged at: the version on its latest opening, reopening or
    decision. A pin that moved after the finding opened is then compared with the range that covers
    the pin it moved to, and not with the one it started in. A decision with no pin is skipped."""
    pins: dict[FindingKey, str | None] = {}
    for e in mine:
        if e.event in ("opened", "reopened"):
            pins[e.key] = e.version
        elif e.event == "decided" and e.version is not None:
            pins[e.key] = e.version
    return pins


def checkable(event: Event, decided: set[FindingKey]) -> bool:
    """A finding with an advisory that was read. One opened as cannot tell has no fix to compare
    with, whether the whole package was the problem (no advisory id) or one advisory was, until a
    later run decides it: a `decided` event means its advisory could be read after all."""
    if not event.advisory_id:
        return False
    return event.detail.get("kind") != "cannot_tell" or event.key in decided


def snapshot_guard(
    mine: Sequence[Event],
    open_events: Sequence[Event],
    decided: set[FindingKey],
    known: Mapping[str, str],
) -> tuple[dict[FindingKey, str], tuple[str, ...]]:
    """For each finding that can be checked, the snapshot its latest decision or verification was
    made on. A finding whose snapshot is not named, or is not in the registry, fails on its own.
    The dates of the rest are returned, so the command can refuse a snapshot older than they are."""
    named: dict[FindingKey, str] = {}
    for e in mine:
        if e.event in ("decided", "verified") and e.detail.get("snapshot_id"):
            named[e.key] = str(e.detail["snapshot_id"])
    problems: dict[FindingKey, str] = {}
    dates: set[str] = set()
    for event in open_events:
        if not checkable(event, decided):
            continue
        snapshot_id = named.get(event.key)
        if snapshot_id is None:
            problems[event.key] = (
                "its latest decision names no snapshot, so there is nothing to compare this "
                "snapshot with"
            )
        elif snapshot_id not in known:
            problems[event.key] = (
                f"its latest decision names snapshot {snapshot_id}, which is not in "
                "data/snapshots.json, so I cannot tell whether this snapshot is newer"
            )
        else:
            dates.add(known[snapshot_id])
    return problems, tuple(sorted(dates))


def logged_dates(mine: Sequence[Event]) -> list[str]:
    """The dates of the snapshots the project's run and verified events say were used. They are read
    from the events themselves, so a snapshot pruned from the registry still counts."""
    found = (
        logged_date(e.detail.get("snapshot_date")) for e in mine if e.event in ("run", "verified")
    )
    return [d for d in found if d is not None]


def latest_times(mine: Sequence[Event]) -> dict[FindingKey, datetime]:
    """The time of each finding's newest event, by its timestamp and not its place in the file."""
    newest: dict[FindingKey, datetime] = {}
    for e in mine:
        stamp = parse_utc(e.ts)
        newest[e.key] = max(stamp, newest.get(e.key, stamp))
    return newest


def unfollowed_problem(found: Requirements) -> str | None:
    """Why no finding can close on this file: it holds lines that could list the package again at
    another pin and that verify cannot read or follow. Index and option lines cannot, and neither
    can a constraint or an editable line change an exact pin that pip accepts, so they do not stop
    a close."""
    includes = sum(1 for note in found.notes if note.kind == "include")
    unreadable = sum(1 for d in found.dependencies if d.name is None and d.reason == "unreadable")
    if not includes and not unreadable:
        return None
    parts = []
    if includes:
        parts.append(f"{includes} include lines")
    if unreadable:
        parts.append(f"{unreadable} lines that cannot be read")
    return (
        f"the file has {' and '.join(parts)} that verify cannot read or follow, so it cannot show "
        "that the package is not listed there at another pin"
    )


def dependencies_by_package(found: Requirements) -> dict[str, list[Dependency]]:
    """Dependencies under the name the log files them by: the corpus name where there is one."""
    index: dict[str, list[Dependency]] = defaultdict(list)
    for dependency in found.dependencies:
        if dependency.name is not None:
            corpus = canonical_package(dependency.name) or dependency.name
            index[str(canonicalize_name(corpus))].append(dependency)
    return index


def check_finding(
    event: Event,
    deps: list[Dependency],
    data: TriageData,
    cache: dict[tuple[str, str], PackageResult],
    refusal: str | None,
) -> Check:
    key = event.key

    def fail(
        reason: str,
        dep: Dependency | None = None,
        fixed: str | None = None,
        last_affected: str | None = None,
    ) -> Check:
        line = dep.line if dep else None
        pin = dep.pin if dep else None
        return Check(key, event.version, pin, line, fixed, False, reason, last_affected)

    if refusal:
        return fail(refusal)
    if not deps:
        return fail("the package is no longer in the requirements file")
    if len(deps) > 1:
        where = ", ".join(str(d.line) for d in deps)
        return fail(
            f"the package is listed {len(deps)} times (lines {where}), so no one pin applies"
        )
    dep = deps[0]
    if dep.pin is None:
        return fail(f"no exact pin ({dep.reason})", dep)
    if (dep.name, dep.pin) not in cache:
        cache[(dep.name, dep.pin)] = match(dep.name, dep.pin, data)
    result = cache[(dep.name, dep.pin)]
    if result.status != "not_affected":
        return fail(blocked(dep.pin, result), dep)
    fixed, last_affected, problem = fix_reached(event, result.corpus_package, dep.pin, data)
    if problem:
        return fail(problem, dep, fixed, last_affected)
    return Check(key, event.version, dep.pin, dep.line, fixed, True, "past the fix", last_affected)


def blocked(pin: str, result: PackageResult) -> str:
    """Why this pin cannot close anything, naming the advisories in the way."""

    def named(status: str) -> str:
        return ", ".join(a.advisory_id for a in result.advisories if a.status == status)

    if result.status == "affected":
        return f"{pin} is still covered by {named('affected')}"
    unread = named("cannot_tell")
    where = f" ({unread})" if unread else ""
    return f"{pin} cannot be judged: {result.reason}{where}"


def fix_reached(
    event: Event, corpus: str | None, new_pin: str, data: TriageData
) -> tuple[str | None, str | None, str | None]:
    """(the fix, the last affected version, a problem). The fix, or for a range that names none the
    last affected version, comes from the range that covered the old pin. The new pin must be at or
    above the fix, or above the last affected version by its release part, so that a post or local
    build of the last affected release is not taken for a fix. Worked out on this snapshot's data,
    so a revised advisory is judged as it stands."""
    old_pin = event.version or ""
    ranges = next(
        (a for a in data.advisories_for(ECOSYSTEM, corpus) if a.advisory_id == event.advisory_id),
        None,
    )
    if ranges is None:
        return (
            None,
            None,
            "the advisory is no longer in the data, so there is no fix to compare with",
        )
    try:
        before = judge(ranges, old_pin, Version(old_pin), Policy())
    except ValueError:  # InvalidVersion, or the error Python raises for thousands of digits
        return (
            None,
            None,
            f"the old pin {old_pin} is not a version, so there is no fix to compare with",
        )
    if before.span is None:  # a span is kept only for an affected pin
        what = "cannot be judged" if before.status == "cannot_tell" else "is no longer covered"
        return (
            None,
            None,
            (
                f"the old pin {old_pin} {what} by the advisory ({before.reason}), "
                "so there is no fix to compare with"
            ),
        )
    _, fixed, last_affected = before.span
    (kind,) = ranges.range_types
    compare = versions.comparator(ECOSYSTEM, kind)
    if fixed is not None:
        if compare(new_pin, fixed) < 0:
            return fixed, None, f"{new_pin} is below the fix {fixed}, though no range covers it"
        return fixed, None, None
    if last_affected is None:
        return (
            None,
            None,
            f"the range that covered {old_pin} names no fix and no last affected version",
        )
    if kind != "ECOSYSTEM":  # base_version is the PEP 440 rule, which only that kind uses
        return None, last_affected, f"the range that covered {old_pin} is not an ecosystem range"
    release = Version(new_pin).base_version
    if compare(release, last_affected) <= 0:
        return (
            None,
            last_affected,
            f"{new_pin} is not above the last affected version {last_affected}",
        )
    return None, last_affected, None


def verified_event(
    project: str, check: Check, opened: Event, data: TriageData, stamp: str
) -> Event:
    """The id also hashes the event that opened this stretch of the finding, so a finding that is
    reopened and verified again on the same clock still gets a new id."""
    detail = {
        "level": LEVEL,
        "evidence": EVIDENCE,
        "old_pin": check.old_pin,
        "new_pin": check.new_pin,
        "fixed_in": check.fixed_in,
        "last_affected": check.last_affected,
        "line": check.line,
        "snapshot_id": data.snapshot.id,
        "snapshot_date": data.snapshot.date,
    }
    return events.build(
        project,
        "verified",
        stamp,
        check.key.package,
        check.new_pin,
        check.key.advisory_id,
        tuple(data.cves(check.key.advisory_id)),
        detail,
        opened.event_id,
    )


def known_snapshots() -> dict[str, str]:
    return {snap.id: snap.date for snap in snapshots.load()}


def run_verify(
    requirements_path: Path,
    project_path: Path,
    log_path: Path,
    snapshot_name: str | None,
    as_of: datetime,
    render: Callable[[Verification], str],
) -> tuple[Verification, str]:
    """Read the file, the project and the log, check every open finding, and add `verified` events
    for those that pass. The log is locked from reading to writing. The report is rendered before
    anything is written, so a report that cannot be built leaves the log as it was."""
    found = requirements_file.read(requirements_path)
    project = project_file.load(project_path)
    if project.name is None:
        raise project_file.ProjectError(
            'Verify needs a name in the project file, for example name = "shop".'
        )
    if not log_path.is_file():
        raise log.LogError(f"There is no log at {log_path}.")
    with open_data(snapshot_name, as_of) as data, log.locked(log_path):
        result = verify(log.read(log_path), project.name, found, data, known_snapshots())
        rendered = render(result)
        log.append(log_path, result.events)
    return result, rendered

"""From a requirements file to findings: every dependency lands in exactly one section.

A finding is a (package, advisory) pair with a decision. Everything else is listed with a reason and
nothing is dropped: dependencies that cannot be judged, those the data says nothing against (with
the caveat on what that means), and those the corpus does not cover.
"""

from dataclasses import dataclass

from advisor.triage.data import TriageData
from advisor.triage.decide import Decision, decide
from advisor.triage.matching import PackageResult, match
from advisor.triage.project import Project
from advisor.triage.requirements import Dependency, Requirements

ORDER = {"Act": 0, "Attend": 1, "Track*": 2, "Track": 3}
EXPLOITATION = {"active": 0, "unknown": 1, "none": 2}


@dataclass(frozen=True)
class Finding:
    line: int
    package: str
    pin: str
    advisory_id: str
    fixed_in: str | None  # the fix of the range that covers the pin, when it has one
    decision: Decision


@dataclass(frozen=True)
class Entry:
    """A dependency in one of the sections that are not findings."""

    line: int
    name: str | None
    pin: str | None
    reason: str
    advisory_id: str | None = None
    raw: str | None = None


@dataclass(frozen=True)
class Outcome:
    findings: tuple[Finding, ...]
    cannot_tell: tuple[Entry, ...]
    not_affected: tuple[Entry, ...]
    not_covered: tuple[Entry, ...]


def triage(found: Requirements, project: Project, data: TriageData) -> Outcome:
    findings: list[Finding] = []
    cannot_tell: list[Entry] = []
    not_affected: list[Entry] = []
    not_covered: list[Entry] = []
    for dep in found.dependencies:
        if dep.name is None or dep.pin is None:
            cannot_tell.append(unpinned(dep))
            continue
        result = match(dep.name, dep.pin, data)
        place(dep, result, project, data, findings, cannot_tell, not_affected, not_covered)
    return Outcome(
        tuple(sorted(findings, key=rank)),
        tuple(cannot_tell),
        tuple(not_affected),
        tuple(not_covered),
    )


def unpinned(dep: Dependency) -> Entry:
    reason = "the line cannot be read" if dep.name is None else f"no exact pin ({dep.reason})"
    return Entry(dep.line, dep.name, dep.pin, reason, raw=dep.raw)


def place(
    dep, result: PackageResult, project, data, findings, cannot_tell, not_affected, not_covered
):
    entry = Entry(dep.line, dep.name, dep.pin, result.reason)
    if result.status == "not_covered":
        not_covered.append(entry)
        return
    if result.status == "not_affected":
        not_affected.append(entry)
        return
    for advisory in result.advisories:
        if advisory.status == "affected":
            decision = decide(data, project, result.corpus_package, dep.pin, advisory.advisory_id)
            fixed = advisory.span[1] if advisory.span else None
            finding = Finding(
                dep.line, result.corpus_package, dep.pin, advisory.advisory_id, fixed, decision
            )
            findings.append(finding)
    unread = [
        Entry(dep.line, dep.name, dep.pin, a.reason, a.advisory_id)
        for a in result.advisories
        if a.status == "cannot_tell"
    ]
    cannot_tell.extend(unread)
    if result.status == "cannot_tell" and not unread:
        # Nothing was unreadable advisory by advisory, so the reason sits on the package: there
        # are no advisories for it, the data-quality check was not run, or it found a gap.
        cannot_tell.append(entry)


def rank(finding: Finding):
    """Act before Attend before Track*. Within a tier: exploited, then unknown, then not exploited,
    then overdue first, then the earliest due time."""
    d = finding.decision
    return (
        ORDER[d.decision],
        EXPLOITATION[d.inputs["exploitation"]],
        not d.overdue,
        d.due,
        finding.package,
        finding.advisory_id,
    )

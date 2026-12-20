"""From a requirements file to findings: every dependency lands in exactly one section.

A finding is a (package, advisory) pair with a decision. Everything else is listed with a reason and
nothing is dropped: dependencies that cannot be judged, those the data says nothing against (with
the caveat on what that means), and those the corpus does not cover.
"""

from dataclasses import dataclass
from typing import get_args

from advisor.triage.data import TriageData
from advisor.triage.decide import RULES, Decision, decide
from advisor.triage.freshness import Exploitation
from advisor.triage.matching import PackageResult, match
from advisor.triage.project import Project
from advisor.triage.requirements import Dependency, Requirements

ORDER = {rule.decision: position for position, rule in enumerate(RULES)}
EXPLOITATION_ORDER = {state: position for position, state in enumerate(get_args(Exploitation))}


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
    parts = [place_dependency(dep, project, data) for dep in found.dependencies]
    return Outcome(
        tuple(sorted((f for part in parts for f in part.findings), key=rank)),
        tuple(e for part in parts for e in part.cannot_tell),
        tuple(e for part in parts for e in part.not_affected),
        tuple(e for part in parts for e in part.not_covered),
    )


def place_dependency(dep: Dependency, project: Project, data: TriageData) -> Outcome:
    if dep.name is None or dep.pin is None:
        return Outcome((), (unpinned(dep),), (), ())
    return place(dep, match(dep.name, dep.pin, data), project, data)


def unpinned(dep: Dependency) -> Entry:
    reason = "the line cannot be read" if dep.name is None else f"no exact pin ({dep.reason})"
    return Entry(dep.line, dep.name, dep.pin, reason, raw=dep.raw)


def place(dep: Dependency, result: PackageResult, project: Project, data: TriageData) -> Outcome:
    """Where one dependency lands. It lands somewhere: nothing is dropped."""
    entry = Entry(dep.line, dep.name, dep.pin, result.reason)
    if result.status == "not_covered":
        return Outcome((), (), (), (entry,))
    if result.status == "not_affected":
        return Outcome((), (), (entry,), ())
    findings = tuple(
        Finding(
            dep.line,
            result.corpus_package,
            dep.pin,
            advisory.advisory_id,
            advisory.span[1] if advisory.span else None,
            decide(data, project, result.corpus_package, dep.pin, advisory.advisory_id),
        )
        for advisory in result.advisories
        if advisory.status == "affected"
    )
    unread = tuple(
        Entry(dep.line, dep.name, dep.pin, advisory.reason, advisory.advisory_id)
        for advisory in result.advisories
        if advisory.status == "cannot_tell"
    )
    if result.status == "cannot_tell" and not unread:
        # Nothing was unreadable advisory by advisory, so the reason sits on the package: there
        # are no advisories for it, the data-quality check was not run, or it found a gap.
        unread = (entry,)
    return Outcome(findings, unread, (), ())


def rank(finding: Finding) -> tuple:
    """Act before Attend before Track*. Within a tier: exploited, then unknown, then not exploited,
    then overdue first, then the earliest due time."""
    decision = finding.decision
    return (
        ORDER[decision.decision],
        EXPLOITATION_ORDER[decision.inputs["exploitation"]],
        not decision.overdue,
        decision.due,
        finding.package,
        finding.advisory_id,
    )

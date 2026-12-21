"""What a run adds to the log: the rules for opening, deciding and reopening a finding.

A finding opens once. A decision is written again only when the rule, the table or an input that
feeds it changes, not when only the clock, the snapshot or the KEV fetch time moves. A verified
finding that turns up affected again is reopened. A repeat of a run adds nothing. A dependency that
cannot be judged opens an event too, with no advisory id when the package itself is the problem, so
it stays in the metric. A line that cannot be read has no package and opens nothing. A run also
records the snapshot it used, once per snapshot, in a `run` event that belongs to the project and
not to a finding.
"""

import hashlib
import json
from collections.abc import Mapping, Sequence
from datetime import UTC
from typing import Any

from advisor.triage.clock import parse_utc
from advisor.triage.data import TriageData
from advisor.triage.findings import Finding, Outcome
from advisor.triage.freshness import freshness
from advisor.triage.log import SCHEMA_VERSION, Event, FindingKey, event_id, finding_key

# Inputs that change from run to run without changing the decision they feed.
VOLATILE_INPUTS = ("as_of", "kev_fetched_at", "snapshot_id")


def states(history: Sequence[Event], project: str) -> dict[FindingKey, str]:
    """open or verified for each finding of the project, from the last event that says which."""
    found: dict[FindingKey, str] = {}
    for event in history:
        if event.project == project and event.event in ("opened", "reopened"):
            found[event.key] = "open"
        elif event.project == project and event.event == "verified":
            found[event.key] = "verified"
    return found


def last_decisions(history: Sequence[Event], project: str) -> dict[FindingKey, tuple]:
    return {
        event.key: stable(event.detail)
        for event in history
        if event.project == project and event.event == "decided"
    }


def stable(detail: Mapping[str, Any]) -> tuple:
    """What makes a decision the same decision: the rule, the table and the inputs that feed it."""
    inputs = {k: v for k, v in detail["inputs"].items() if k not in VOLATILE_INPUTS}
    return (detail["rule"], detail["decision"], detail["table_version"], sorted(inputs.items()))


def decision_hash(detail: Mapping[str, Any]) -> str:
    """A short hash of the decision, so two decisions on one clock still get two event ids."""
    return hashlib.sha256(json.dumps(stable(detail), sort_keys=True).encode()).hexdigest()[:8]


def new_events(
    history: Sequence[Event], project: str, outcome: Outcome, data: TriageData
) -> list[Event]:
    """The events this run adds to the log. A repeat of a run adds none."""
    stamp = data.as_of.astimezone(UTC).isoformat()
    state = states(history, project)
    decided = last_decisions(history, project)
    ages = dict(freshness(data).ages_hours)
    added: list[Event] = []
    seen: set[FindingKey] = set()
    for finding in outcome.findings:
        key = finding_key(project, finding.package, finding.advisory_id)
        if key in seen:
            continue
        seen.add(key)
        cves = tuple(data.cves(finding.advisory_id))
        if key not in state:
            added.append(opened_for_finding(project, finding, stamp, cves))
        elif state[key] == "verified":
            added.append(
                make(project, "reopened", stamp, finding, cves, {"reason": "affected again"})
            )
        detail = decided_detail(finding, data, ages)
        if decided.get(key) != stable(detail):
            added.append(
                make(project, "decided", stamp, finding, cves, detail, decision_hash(detail))
            )
    for entry in outcome.cannot_tell:
        if entry.name is None:
            continue
        key = finding_key(project, entry.name, entry.advisory_id or "")
        if key in state or key in seen:
            continue
        seen.add(key)
        detail = {
            "kind": "cannot_tell",
            "reason": entry.reason,
            "disclosed_at": None,
            "patch_available_at": None,
            "first_seen_at": stamp,
        }
        added.append(
            build(
                project,
                "opened",
                stamp,
                key.package,
                entry.pin,
                entry.advisory_id or "",
                (),
                detail,
            )
        )
    return added


def snapshot_events(history: Sequence[Event], project: str, data: TriageData) -> list[Event]:
    """One `run` event the first time the project is run on this snapshot, and none after. It is
    what lets `verify` refuse an older snapshot than a run that changed no decision. `newest` is
    kept for whoever reads the log later; nothing in this tool reads it back."""
    seen = {
        e.detail.get("snapshot_id") for e in history if e.project == project and e.event == "run"
    }
    if data.snapshot.id in seen:
        return []
    detail = {
        "snapshot_id": data.snapshot.id,
        "snapshot_date": data.snapshot.date,
        "newest": data.snapshot.newest,
    }
    stamp = data.as_of.astimezone(UTC).isoformat()
    return [build(project, "run", stamp, "", None, "", (), detail, data.snapshot.id)]


def build(
    project: str,
    kind: str,
    stamp: str,
    package: str,
    pin: str | None,
    advisory_id: str,
    cves: tuple[str, ...],
    detail: Mapping[str, Any],
    discriminator: str = "",
) -> Event:
    return Event(
        schema_version=SCHEMA_VERSION,
        event_id=event_id(project, package, advisory_id, kind, stamp, discriminator),
        ts=stamp,
        event=kind,
        project=project,
        package=package,
        version=pin,
        advisory_id=advisory_id,
        cves=cves,
        detail=detail,
    )


def make(
    project: str,
    kind: str,
    stamp: str,
    finding: Finding,
    cves: tuple[str, ...],
    detail: Mapping[str, Any],
    discriminator: str = "",
) -> Event:
    return build(
        project,
        kind,
        stamp,
        finding_key(project, finding.package, finding.advisory_id).package,
        finding.pin,
        finding.advisory_id,
        cves,
        detail,
        discriminator,
    )


def opened_for_finding(project: str, finding: Finding, stamp: str, cves: tuple[str, ...]) -> Event:
    detail = {
        "kind": "finding",
        "reason": "affected",
        "disclosed_at": disclosed_at(finding),
        "patch_available_at": None,
        "first_seen_at": stamp,
    }
    return make(project, "opened", stamp, finding, cves, detail)


def disclosed_at(finding: Finding) -> str | None:
    """The advisory's published time with its offset, so the log can always be read back."""
    published = finding.decision.inputs["published"]
    return parse_utc(published).isoformat() if published else None


def decided_detail(finding: Finding, data: TriageData, ages: Mapping[str, float]) -> dict:
    decision = finding.decision
    return {
        "rule": decision.rule,
        "decision": decision.decision,
        "due": decision.due.isoformat(),
        "overdue": decision.overdue,
        "clock_from": decision.clock_from,
        "stale_inputs": decision.stale_inputs,
        "notes": list(decision.notes),
        "inputs": dict(decision.inputs),
        "table_version": decision.table_version,
        "snapshot_id": data.snapshot.id,
        "source_ages_hours": dict(ages),
        "rationale": decision.rationale,
    }

"""The log: what triage found and decided, kept as append-only JSON lines.

One line is one event. A finding is a (package, advisory) pair, so the event id is a hash of the
project, the package, the advisory id, the event type and the time. Two advisories with no CVE never
share an id, a package with two advisories gives two findings, and two decisions about one finding
get two ids when the run clock differs. Under a pinned `--as-of` a second decision on the same clock
shares the first one's id. Events are `opened`, `decided`, `verified` and `reopened`. A finding
opens once, a decision is written again only when it changes, and a verified finding that turns up
affected again is reopened. The file is only ever appended to. Only `verify` (step 3) writes
`verified`, so until it exists the reading side of that event is exercised by tests alone.

`ts` is a UTC time with its offset, which is the field a Splunk source would use for time.
"""

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from packaging.utils import canonicalize_name

from advisor.triage.data import TriageData
from advisor.triage.decide import parse_time
from advisor.triage.findings import Finding, Outcome
from advisor.triage.freshness import freshness
from advisor.triage.severity import cves_of

SCHEMA_VERSION = 1
EVENTS = ("opened", "decided", "verified", "reopened")
FIELDS = (
    "event_id",
    "ts",
    "event",
    "project",
    "package",
    "version",
    "advisory_id",
    "cves",
    "detail",
)
# Inputs that change from run to run without changing the decision they feed.
DECIDED_KEYS = ("rule", "decision", "table_version", "inputs")
VOLATILE_INPUTS = ("as_of", "kev_fetched_at", "snapshot_id")


class LogError(ValueError):
    """A line of the log cannot be read, or the log cannot be written."""


@dataclass(frozen=True)
class Event:
    schema_version: int
    event_id: str
    ts: str
    event: str
    project: str
    package: str
    version: str | None
    advisory_id: str
    cves: tuple[str, ...]
    detail: Mapping[str, Any]

    def to_json(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "event_id": self.event_id,
            "ts": self.ts,
            "event": self.event,
            "project": self.project,
            "package": self.package,
            "version": self.version,
            "advisory_id": self.advisory_id,
            "cves": list(self.cves),
            "detail": dict(self.detail),
        }

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.project, str(canonicalize_name(self.package)), self.advisory_id)


def event_id(project: str, package: str, advisory_id: str, event: str, ts: str) -> str:
    text = "\x1f".join((project, str(canonicalize_name(package)), advisory_id, event, ts))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def read(path: Path | str) -> list[Event]:
    """Every event in the file, in file order. A file that is not there yet is an empty log."""
    path = Path(path)
    if not path.exists():
        return []
    found = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip():
            found.append(parse_line(line, f"{path} line {number}"))
    return found


def parse_line(line: str, where: str) -> Event:
    try:
        data = json.loads(line)
    except ValueError as error:
        raise LogError(f"{where} is not JSON: {error}") from error
    if not isinstance(data, dict):
        raise LogError(f"{where} is not a JSON object.")
    version = data.get("schema_version")
    if not isinstance(version, int) or isinstance(version, bool):
        raise LogError(f"{where} has no schema version.")
    if version != SCHEMA_VERSION:
        raise LogError(
            f"{where} uses schema version {version}, and this tool reads version {SCHEMA_VERSION}."
        )
    for name in FIELDS:
        if name not in data:
            raise LogError(f"{where} is missing {name}.")
    if data["event"] not in EVENTS:
        raise LogError(f"{where} has event {data['event']!r}, not one of {', '.join(EVENTS)}.")
    stamp = parse_stamp(data["ts"], where)
    if not isinstance(data["detail"], dict) or not isinstance(data["cves"], list):
        raise LogError(f"{where} has a detail that is not an object or cves that is not a list.")
    check_fields(data, where)
    for name in ("event_id", "project", "package", "advisory_id"):
        if not isinstance(data[name], str):
            raise LogError(f"{where} has a {name} that is not text.")
    return Event(
        version,
        data["event_id"],
        stamp.isoformat(),
        data["event"],
        data["project"],
        data["package"],
        data["version"],
        data["advisory_id"],
        tuple(data["cves"]),
        data["detail"],
    )


def check_fields(data: dict, where: str) -> None:
    """The fields read later, checked once here, so a damaged line is named and not a crash."""
    detail = data["detail"]
    if data["event"] == "decided" and (
        any(k not in detail for k in DECIDED_KEYS) or not isinstance(detail["inputs"], dict)
    ):
        raise LogError(f"{where} is a decided event without {', '.join(DECIDED_KEYS)}.")
    if data["event"] == "opened" and detail.get("disclosed_at") is not None:
        parse_stamp(detail["disclosed_at"], f"{where} disclosed_at")
    if not all(isinstance(c, str) for c in data["cves"]):
        raise LogError(f"{where} has cves that are not all text.")
    if data["version"] is not None and not isinstance(data["version"], str):
        raise LogError(f"{where} has a version that is not text.")


def parse_stamp(text: object, where: str) -> datetime:
    try:
        stamp = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError as error:
        raise LogError(f"{where} has a time that cannot be read: {text!r}.") from error
    if stamp.tzinfo is None:
        raise LogError(f"{where} has a time with no time zone: {text!r}.")
    return stamp


def append(path: Path | str, events: Sequence[Event]) -> None:
    """Add the events to the end of the file, creating it if it is not there."""
    path = Path(path)
    if not events:
        return
    lead = ""
    if path.exists() and path.stat().st_size:
        with path.open("rb") as handle:
            handle.seek(-1, 2)
            lead = "" if handle.read(1) == b"\n" else "\n"
    lines = "".join(json.dumps(e.to_json(), sort_keys=True) + "\n" for e in events)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(lead + lines)


def states(history: Sequence[Event], project: str) -> dict[tuple[str, str, str], str]:
    """open or verified for each finding of the project, from the last event that says which."""
    found: dict[tuple[str, str, str], str] = {}
    for e in history:
        if e.project == project and e.event in ("opened", "reopened"):
            found[e.key] = "open"
        elif e.project == project and e.event == "verified":
            found[e.key] = "verified"
    return found


def last_decisions(history: Sequence[Event], project: str) -> dict[tuple[str, str, str], tuple]:
    return {
        e.key: stable(e.detail) for e in history if e.project == project and e.event == "decided"
    }


def stable(detail: Mapping[str, Any]) -> tuple:
    """What makes a decision the same decision: the rule, the table and the inputs that feed it."""
    inputs = {k: v for k, v in detail["inputs"].items() if k not in VOLATILE_INPUTS}
    return (detail["rule"], detail["decision"], detail["table_version"], sorted(inputs.items()))


def new_events(
    history: Sequence[Event], project: str, outcome: Outcome, data: TriageData
) -> list[Event]:
    """The events this run adds to the log. A repeat of a run adds none."""
    stamp = data.as_of.astimezone(UTC).isoformat()
    state = states(history, project)
    decided = last_decisions(history, project)
    ages = dict(freshness(data).ages_hours)
    added: list[Event] = []
    seen: set[tuple[str, str, str]] = set()
    for finding in outcome.findings:
        key = (project, str(canonicalize_name(finding.package)), finding.advisory_id)
        if key in seen:
            continue
        seen.add(key)
        cves = tuple(cves_of(data, finding.advisory_id))
        if key not in state:
            added.append(opened_for_finding(project, finding, stamp, cves))
        elif state[key] == "verified":
            added.append(
                make(project, "reopened", stamp, finding, cves, {"reason": "affected again"})
            )
        detail = decided_detail(finding, data, ages)
        if decided.get(key) != stable(detail):
            added.append(make(project, "decided", stamp, finding, cves, detail))
    for entry in outcome.cannot_tell:
        if entry.name is None:
            continue
        package = str(canonicalize_name(entry.name))
        key = (project, package, entry.advisory_id or "")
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
            Event(
                SCHEMA_VERSION,
                event_id(project, package, entry.advisory_id or "", "opened", stamp),
                stamp,
                "opened",
                project,
                package,
                entry.pin,
                entry.advisory_id or "",
                (),
                detail,
            )
        )
    return added


def make(
    project: str, kind: str, stamp: str, finding: Finding, cves: tuple[str, ...], detail: dict
) -> Event:
    package = str(canonicalize_name(finding.package))
    return Event(
        SCHEMA_VERSION,
        event_id(project, package, finding.advisory_id, kind, stamp),
        stamp,
        kind,
        project,
        package,
        finding.pin,
        finding.advisory_id,
        cves,
        detail,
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
    published = finding.decision.inputs.get("published")
    return parse_time(published).isoformat() if published else None


def decided_detail(finding: Finding, data: TriageData, ages: Mapping[str, float]) -> dict:
    d = finding.decision
    return {
        "rule": d.rule,
        "decision": d.decision,
        "due": d.due.isoformat(),
        "overdue": d.overdue,
        "clock_from": d.clock_from,
        "stale_inputs": d.stale_inputs,
        "notes": list(d.notes),
        "inputs": dict(d.inputs),
        "table_version": d.table_version,
        "snapshot_id": data.snapshot.id,
        "source_ages_hours": dict(ages),
        "rationale": d.rationale,
    }

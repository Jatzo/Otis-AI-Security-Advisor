"""The decision table: Act, Attend, Track* or Track, a due time, and every input that decided it.

A decision is a pure function of a dictionary of strings, `apply_table`. `decide` gathers that
dictionary from the store and the project file and stores it on the decision, so the decision can be
rebuilt from its own inputs and give the same answer whenever it is replayed. The stale flag works
from the stored clock for the same reason, never from today's date.

This is my own small table in the spirit of CISA's SSVC. It is not CISA's published tree.
"""

import hashlib
import inspect
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import NamedTuple

from advisor.triage.data import TriageData
from advisor.triage.freshness import KEV_LIMIT_HOURS, age_hours, exploitation
from advisor.triage.project import Project
from advisor.triage.severity import CRITICAL, cves_of, severity_for


class Rule(NamedTuple):
    rule: str
    decision: str
    when: str
    window: str  # the project window that gives the due time
    unit: str  # hours or days


RULES = (
    Rule("R1", "Act", "exposure open, and critical", "act_hours", "hours"),
    Rule(
        "R2", "Attend", "exploitation active, or unknown with exposure open", "attend_days", "days"
    ),
    Rule(
        "R3", "Track*", "exposure open, or critical, or importance high", "track_star_days", "days"
    ),
    Rule("R4", "Track", "anything else", "track_days", "days"),
)
BY_ID = {r.rule: r for r in RULES}


def rule_for(exposure: str, importance: str, critical: bool, exploitation_: str) -> str:
    open_ = exposure == "open"
    if open_ and critical:
        return "R1"
    if exploitation_ == "active" or (exploitation_ == "unknown" and open_):
        return "R2"
    if open_ or critical or importance == "high":
        return "R3"
    return "R4"


@dataclass(frozen=True)
class Decision:
    rule: str
    decision: str
    due: datetime
    overdue: bool
    clock_from: str  # advisory_published, or first_seen when the advisory has no date
    clock_start: datetime
    stale_inputs: bool
    notes: tuple[str, ...]
    inputs: Mapping[str, str]  # every raw value the table read, as strings
    table_version: str
    rationale: str = ""  # kept empty for the later step where a model explains a ranking


def parse_time(text: str) -> datetime:
    parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)).astimezone(UTC)


def apply_table(inputs: Mapping[str, str]) -> Decision:
    critical = inputs["critical"] == "true"
    expl = inputs["exploitation"]
    rule = BY_ID[rule_for(inputs["exposure"], inputs["importance"], critical, expl)]
    as_of = parse_time(inputs["as_of"])
    if inputs.get("published"):
        start, clock_from = parse_time(inputs["published"]), "advisory_published"
    else:
        start, clock_from = as_of, "first_seen"
    amount = int(inputs[rule.window])
    due = start + (timedelta(hours=amount) if rule.unit == "hours" else timedelta(days=amount))
    notes = []
    if critical and inputs["exposure"] == "internal":
        notes.append("critical on an internal system: the 24 hour rule is for open exposure")
    if inputs.get("v4_only") == "true":
        notes.append("CVSS v4 only: not treated as critical by this table")
    if expl == "unknown":
        notes.append("exploitation unknown: no CVE to look up, or the KEV table is empty")
    if clock_from == "first_seen":
        notes.append("no published date: the clock starts when the finding is first seen")
    if inputs.get("score", "") == "" and inputs.get("v4_only") != "true":
        notes.append("no CVSS v3 score found: not treated as critical")
    # A stale KEV list matters where it said "none": a CVE listed since could raise the decision.
    # Act never reads KEV, and a finding KEV already lists, or has no CVE to look up, has nothing
    # more for a fresher list to add.
    stale = False
    if expl == "none" and rule.rule in ("R3", "R4"):
        fetched = inputs.get("kev_fetched_at", "")
        age = age_hours(fetched, as_of) if fetched else None
        stale = age is None or age < 0 or age > KEV_LIMIT_HOURS
    return Decision(
        rule=rule.rule,
        decision=rule.decision,
        due=due,
        overdue=as_of > due,
        clock_from=clock_from,
        clock_start=start,
        stale_inputs=stale,
        notes=tuple(notes),
        inputs=dict(inputs),
        table_version=TABLE_VERSION,
    )


def table_version(critical: float, kev_limit: float) -> str:
    """A short hash of everything that makes a decision: the rule text, the code that picks a rule
    and works out the due time and the stale flag, and the two thresholds. A change to any of them
    changes the version stamped on every later decision."""
    try:
        code = inspect.getsource(rule_for) + inspect.getsource(apply_table)
    except OSError:  # source not available, for example in a frozen build
        code = "source unavailable"
    text = (
        "\n".join("|".join(r) for r in RULES) + code + f"critical={critical};kev_limit={kev_limit}"
    )
    return hashlib.sha256(text.encode()).hexdigest()[:12]


TABLE_VERSION = table_version(CRITICAL, KEV_LIMIT_HOURS)


def decide(
    data: TriageData, project: Project, package: str, pin: str, advisory_id: str
) -> Decision:
    exposure, importance = project.for_package(package)
    found = severity_for(data, advisory_id)
    cves = cves_of(data, advisory_id)
    expl, listed = exploitation(data, cves)
    published = data.db.execute(
        "SELECT published FROM records WHERE record_id = ? AND source = 'ghsa'", (advisory_id,)
    ).fetchone()
    windows = project.windows
    return apply_table(
        {
            "package": package,
            "advisory_id": advisory_id,
            "pin": pin,
            "exposure": exposure,
            "importance": importance,
            "critical": "true" if found.critical else "false",
            "score": "" if found.score is None else str(found.score),
            "basis": found.basis,
            "github_v3": "" if found.github_v3 is None else str(found.github_v3),
            "nvd_v3": ";".join(f"{cve}={s}" for cve, s in sorted(found.nvd_v3.items())),
            "v4_only": "true" if found.v4_only else "false",
            "exploitation": expl,
            "kev_cves": ",".join(listed),
            "published": (published[0] or "") if published else "",
            "as_of": data.as_of.isoformat(),
            "kev_fetched_at": data.snapshot.fetched.get("kev", ""),
            "act_hours": str(windows.act_hours),
            "attend_days": str(windows.attend_days),
            "track_star_days": str(windows.track_star_days),
            "track_days": str(windows.track_days),
            "snapshot_id": data.snapshot.id,
        }
    )

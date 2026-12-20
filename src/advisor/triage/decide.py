"""The decision table: Act, Attend, Track* or Track, a due time, and every input that decided it.

A decision is a pure function of a dictionary of strings, `apply_table`. `decide` gathers that
dictionary from the store and the project file and stores it on the decision, so the decision can be
rebuilt from its own inputs and give the same answer whenever it is replayed. The stale flag works
from the stored clock for the same reason, never from today's date.

This is my own small table in the spirit of CISA's SSVC. It is not CISA's published tree.
"""

import hashlib
import inspect
import io
import textwrap
import tokenize
import types
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal, NamedTuple

from advisor.triage.clock import parse_utc
from advisor.triage.data import TriageData
from advisor.triage.freshness import KEV_LIMIT_HOURS, Exploitation, age_hours, exploitation
from advisor.triage.project import Exposure, Importance, Project
from advisor.triage.severity import CRITICAL, severity_for

Name = Literal["Act", "Attend", "Track*", "Track"]


class Rule(NamedTuple):
    rule: str
    decision: Name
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


def rule_for(
    exposure: Exposure, importance: Importance, critical: bool, exploitation_state: Exploitation
) -> str:
    is_open = exposure == "open"
    if is_open and critical:
        return "R1"
    if exploitation_state == "active" or (exploitation_state == "unknown" and is_open):
        return "R2"
    if is_open or critical or importance == "high":
        return "R3"
    return "R4"


@dataclass(frozen=True)
class Decision:
    rule: str
    decision: Name
    due: datetime
    overdue: bool
    clock_from: str  # advisory_published, or first_seen when the advisory has no date
    stale_inputs: bool
    notes: tuple[str, ...]
    inputs: Mapping[str, str]  # every raw value the table read, as strings
    table_version: str
    rationale: str = ""  # kept empty for the later step where a model explains a ranking


def apply_table(inputs: Mapping[str, str]) -> Decision:
    critical = inputs["critical"] == "true"
    exploitation_state = inputs["exploitation"]
    rule = BY_ID[rule_for(inputs["exposure"], inputs["importance"], critical, exploitation_state)]
    as_of = parse_utc(inputs["as_of"])
    if inputs["published"]:
        start, clock_from = parse_utc(inputs["published"]), "advisory_published"
    else:
        start, clock_from = as_of, "first_seen"
    amount = int(inputs[rule.window])
    due = start + (timedelta(hours=amount) if rule.unit == "hours" else timedelta(days=amount))
    notes = []
    if critical and inputs["exposure"] == "internal":
        notes.append("critical on an internal system: the 24 hour rule is for open exposure")
    if inputs["v4_only"] == "true":
        notes.append("CVSS v4 only: not treated as critical by this table")
    if exploitation_state == "unknown":
        notes.append("exploitation unknown: no CVE to look up, or the KEV table is empty")
    if clock_from == "first_seen":
        notes.append(
            "no published date: the clock starts at this run's time, so it restarts every run"
        )
    if inputs["score"] == "" and inputs["v4_only"] != "true":
        notes.append("no CVSS v3 score found: not treated as critical")
    # A stale KEV list matters where it said "none": a CVE listed since could raise the decision.
    # Act never reads KEV, and a finding KEV already lists, or has no CVE to look up, has nothing
    # more for a fresher list to add.
    stale = False
    if exploitation_state == "none" and rule.rule in ("R3", "R4"):
        fetched = inputs["kev_fetched_at"]
        age = age_hours(fetched, as_of) if fetched else None
        stale = age is None or age < 0 or age > KEV_LIMIT_HOURS
    return Decision(
        rule=rule.rule,
        decision=rule.decision,
        due=due,
        overdue=as_of > due,
        clock_from=clock_from,
        stale_inputs=stale,
        notes=tuple(notes),
        inputs=dict(inputs),
        table_version=TABLE_VERSION,
    )


def table_version(critical: float, kev_limit: float) -> str:
    """A short hash of everything that makes a decision: the rule text, the code that picks a rule,
    works out the due time and the stale flag, and gathers the inputs, and the two thresholds. A
    change to any of them changes the version stamped on every later decision."""
    code = "".join(source_of(f) for f in DECISION_PATH)
    text = (
        "\n".join("|".join(r) for r in RULES) + code + f"critical={critical};kev_limit={kev_limit}"
    )
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def normalised_source(source: str) -> str:
    """The code's tokens, so a comment, a blank line or a reflow is not a change to a rule. Tokens
    read the same on every Python this project runs on, which a parsed tree does not."""
    marks = {tokenize.INDENT: "<indent>", tokenize.DEDENT: "<dedent>", tokenize.NEWLINE: "<end>"}
    skipped = {tokenize.COMMENT, tokenize.NL, tokenize.ENCODING, tokenize.ENDMARKER}
    tokens = [
        t
        for t in tokenize.generate_tokens(io.StringIO(textwrap.dedent(source)).readline)
        if t.type not in skipped
    ]
    return " ".join(marks.get(t.type, t.string) for t in without_docstrings(tokens))


def without_docstrings(tokens: list) -> list:
    """The tokens without a docstring, which is a comment in the code's own words. It is the first
    statement of a body: it comes straight after a colon, a newline and an indent."""
    kept = []
    in_docstring = False
    for position, token in enumerate(tokens):
        starts_body = (
            position >= BODY_LOOKBACK
            and tokens[position - 3].string == ":"
            and tokens[position - 2].type == tokenize.NEWLINE
            and tokens[position - 1].type == tokenize.INDENT
        )
        if token.type == tokenize.STRING and (starts_body or in_docstring):
            in_docstring = True
            continue
        if in_docstring and token.type == tokenize.NEWLINE:  # the end of the docstring statement
            in_docstring = False
            continue
        in_docstring = False
        kept.append(token)
    return kept


def code_form(function) -> str:
    """What the compiled code holds, for a build where the source is not there to read. Nested code
    is written out in the same way, so no address, path or line number gets into it."""
    code = getattr(inspect.unwrap(function), "__code__", None)
    return form_of(code) if code is not None else getattr(function, "__qualname__", repr(function))


def form_of(code: types.CodeType) -> str:
    constants = tuple(
        form_of(c) if isinstance(c, types.CodeType) else repr(c) for c in code.co_consts
    )
    return repr((code.co_code, constants, code.co_names))


def source_of(function) -> str:
    try:
        return normalised_source(inspect.getsource(function))
    except (OSError, TypeError, SyntaxError, tokenize.TokenError):
        return code_form(function)


def decide(
    data: TriageData, project: Project, package: str, pin: str, advisory_id: str
) -> Decision:
    exposure, importance = project.for_package(package)
    found = severity_for(data, advisory_id)
    exploitation_state, listed = exploitation(data, data.cves(advisory_id))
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
            "exploitation": exploitation_state,
            "kev_cves": ",".join(listed),
            "published": data.published(advisory_id) or "",
            "as_of": data.as_of.isoformat(),
            "kev_fetched_at": data.snapshot.fetched.get("kev", ""),
            "act_hours": str(windows.act_hours),
            "attend_days": str(windows.attend_days),
            "track_star_days": str(windows.track_star_days),
            "track_days": str(windows.track_days),
            "snapshot_id": data.snapshot.id,
        }
    )


BODY_LOOKBACK = 3  # the colon, the newline and the indent before the first statement of a body
# Everything that makes a decision: the table, how a time is read, how exploitation and severity
# are worked out, and where each input comes from. It is listed after `decide` so it can name it.
DECISION_PATH = (
    rule_for,
    apply_table,
    decide,
    parse_utc,
    age_hours,
    exploitation,
    severity_for,
    TriageData.cves,
    TriageData.scores,
    TriageData.published,
    TriageData.kev_entry,
    TriageData.kev_catalogue,
    Project.for_package,
)
TABLE_VERSION = table_version(CRITICAL, KEV_LIMIT_HOURS)

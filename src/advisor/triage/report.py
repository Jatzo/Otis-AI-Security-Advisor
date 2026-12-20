"""The report: a banner that says what the data is and how old it is, then the findings ranked, then
everything that is not a finding, each with its reason.

The JSON form is plain data with a schema version, so it can be filed or loaded elsewhere as it is.
The text form is the same content for a person.
"""

from dataclasses import dataclass
from typing import Any

from advisor.triage.data import TriageData
from advisor.triage.findings import Entry, Finding, Outcome
from advisor.triage.freshness import freshness
from advisor.triage.project import Project
from advisor.triage.requirements import Requirements

SCHEMA_VERSION = 1
DIRECT_PINS_ONLY = "Direct pins only: transitive dependencies are not scanned."
NOT_AFFECTED_MEANING = (
    "Not affected means no GitHub-reviewed advisory in this snapshot covers that version. "
    "It does not mean the version is safe: PYSEC and malware records, NVD-only CVEs and "
    "CPE-based ranges are not in the data."
)


@dataclass(frozen=True)
class Report:
    banner: dict[str, Any]
    outcome: Outcome
    not_followed: tuple[dict[str, Any], ...]
    conflicts: tuple[str, ...]

    def to_json(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "banner": self.banner,
            "findings": [finding_json(n, f) for n, f in enumerate(self.outcome.findings, 1)],
            "cannot_tell": [entry_json(e) for e in self.outcome.cannot_tell],
            "not_affected": [
                {**entry_json(e), "caveat": NOT_AFFECTED_MEANING} for e in self.outcome.not_affected
            ],
            "not_covered": [entry_json(e) for e in self.outcome.not_covered],
            "not_followed": list(self.not_followed),
            "conflicts": list(self.conflicts),
        }


def build_report(
    outcome: Outcome, data: TriageData, project: Project, found: Requirements | None = None
) -> Report:
    fresh = freshness(data)
    warnings = list(fresh.banners)
    unreadable = None
    if data.unreadable is None:
        warnings.append(
            "The check for advisories with no readable ranges was not run, "
            "so nothing is called not affected."
        )
    else:
        unreadable = sum(data.unreadable.counts.values())
        if unreadable:
            warnings.append(f"{unreadable} advisories have no readable ranges in the store.")
    banner = {
        "snapshot": {"id": fresh.snapshot_id, "date": fresh.snapshot_date},
        "kev_catalogue": fresh.kev_catalogue,
        "source_ages_hours": dict(fresh.ages_hours),
        "as_of": data.as_of.isoformat(),
        "warnings": warnings,
        "unreadable_advisories": unreadable,
        "direct_pins_only": DIRECT_PINS_ONLY,
        "project": {
            "exposure": project.exposure,
            "importance": project.importance,
            "windows": vars(project.windows),
        },
    }
    notes = (
        tuple({"line": n.line, "raw": n.raw, "kind": n.kind} for n in found.notes) if found else ()
    )
    return Report(banner, outcome, notes, found.conflicts if found else ())


def finding_json(rank: int, finding: Finding) -> dict[str, Any]:
    d = finding.decision
    return {
        "rank": rank,
        "line": finding.line,
        "package": finding.package,
        "pin": finding.pin,
        "advisory_id": finding.advisory_id,
        "fixed_in": finding.fixed_in,
        "decision": d.decision,
        "rule": d.rule,
        "due": d.due.isoformat(),
        "overdue": d.overdue,
        "clock_from": d.clock_from,
        "stale_inputs": d.stale_inputs,
        "notes": list(d.notes),
        "table_version": d.table_version,
        "rationale": d.rationale,
        "inputs": dict(d.inputs),
    }


def entry_json(entry: Entry) -> dict[str, Any]:
    return {
        "line": entry.line,
        "name": entry.name,
        "pin": entry.pin,
        "reason": entry.reason,
        "advisory_id": entry.advisory_id,
        "raw": entry.raw,
    }


def render_text(report: Report) -> str:
    b = report.banner
    lines = [
        f"Snapshot {b['snapshot']['date']} ({b['snapshot']['id']}), "
        f"KEV catalogue {b['kev_catalogue']}",
        f"As of {b['as_of']}. {b['direct_pins_only']}",
    ]
    lines += [f"WARNING: {w}" for w in b["warnings"]]
    out = report.outcome
    lines += ["", f"Findings ({len(out.findings)}), most urgent package first"]
    groups: dict[tuple[int, str, str], list[tuple[int, Finding]]] = {}
    for n, f in enumerate(out.findings, 1):
        groups.setdefault((f.line, f.package, f.pin), []).append((n, f))
    for (line, package, pin), members in groups.items():
        worst = members[0][1].decision
        count = f"{len(members)} finding{'' if len(members) == 1 else 's'}"
        lines.append(
            f"{package} {pin} (line {line}): {count}, worst {worst.decision} ({worst.rule})"
        )
        for n, f in members:
            d = f.decision
            flags = (" OVERDUE" if d.overdue else "") + (
                " (stale inputs)" if d.stale_inputs else ""
            )
            fix = f", fixed in {f.fixed_in}" if f.fixed_in else ", no fixed version"
            lines.append(
                f"  {n}. {d.decision} ({d.rule}) {f.advisory_id}{fix}; "
                f"due {d.due:%Y-%m-%d %H:%M}Z{flags}"
            )
            lines += [f"       note: {note}" for note in d.notes]
    for title, entries in (
        ("Cannot tell", out.cannot_tell),
        ("Not affected", out.not_affected),
        ("Not covered by the data", out.not_covered),
    ):
        lines += ["", f"{title} ({len(entries)})"]
        lines += [text_entry(e) for e in entries]
        if title == "Not affected" and entries:
            lines.append(f"  {NOT_AFFECTED_MEANING}")
    if report.not_followed:
        lines += ["", "Options and files not followed"]
        lines += [f"  line {n['line']}: {n['raw']} ({n['kind']})" for n in report.not_followed]
    if report.conflicts:
        lines += ["", "Conflicts"] + [f"  {c}" for c in report.conflicts]
    return "\n".join(lines) + "\n"


def text_entry(entry: Entry) -> str:
    who = f"{entry.name} {entry.pin}" if entry.pin else (entry.name or entry.raw)
    advisory = f" {entry.advisory_id}" if entry.advisory_id else ""
    return f"  line {entry.line}: {who}{advisory}: {entry.reason}"

"""The report: a banner that says what the data is and how old it is, then the findings ranked, then
everything that is not a finding, each with its reason.

The JSON form is plain data with a schema version, so it can be filed or loaded elsewhere as it is.
The text form is the same content for a person.
"""

import unicodedata
from dataclasses import asdict, dataclass
from typing import Any

from advisor.triage.data import TriageData
from advisor.triage.findings import Entry, Finding, Outcome
from advisor.triage.freshness import freshness
from advisor.triage.project import Project
from advisor.triage.requirements import Requirements

SCHEMA_VERSION = 1
ASCII_LIMIT = 0x80
BMP_LIMIT = 0xFFFF
DIRECT_PINS_ONLY = (
    "Direct pins only: transitive dependencies are not scanned, "
    "and environment markers are not evaluated."
)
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
            "findings": [finding_json(r, f) for r, f in enumerate(self.outcome.findings, 1)],
            "cannot_tell": [entry_json(e) for e in self.outcome.cannot_tell],
            "not_affected": [
                {**entry_json(e), "caveat": NOT_AFFECTED_MEANING} for e in self.outcome.not_affected
            ],
            "not_covered": [entry_json(e) for e in self.outcome.not_covered],
            "not_followed": list(self.not_followed),
            "conflicts": list(self.conflicts),
        }


def build_report(
    outcome: Outcome, data: TriageData, project: Project, found: Requirements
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
            warnings.append(
                f"{unreadable} advisory and package pairs for the corpus packages "
                "have no readable ranges."
            )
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
            "windows": asdict(project.windows),
        },
    }
    notes = tuple({"line": n.line, "raw": n.raw, "kind": n.kind} for n in found.notes)
    return Report(banner, outcome, notes, found.conflicts)


def finding_json(rank: int, finding: Finding) -> dict[str, Any]:
    decision = finding.decision
    return {
        "rank": rank,
        "line": finding.line,
        "package": finding.package,
        "pin": finding.pin,
        "advisory_id": finding.advisory_id,
        "fixed_in": finding.fixed_in,
        "decision": decision.decision,
        "rule": decision.rule,
        "due": decision.due.isoformat(),
        "overdue": decision.overdue,
        "clock_from": decision.clock_from,
        "stale_inputs": decision.stale_inputs,
        "notes": list(decision.notes),
        "table_version": decision.table_version,
        "rationale": decision.rationale,
        "inputs": dict(decision.inputs),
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
    banner = report.banner
    lines = [
        f"Snapshot {banner['snapshot']['date']} ({banner['snapshot']['id']}), "
        f"KEV catalogue {banner['kev_catalogue']}",
        f"As of {banner['as_of']}. {banner['direct_pins_only']}",
    ]
    lines += [f"WARNING: {warning}" for warning in banner["warnings"]]
    out = report.outcome
    lines += ["", f"Findings ({len(out.findings)}), most urgent package first"]
    groups: dict[tuple[int, str, str], list[tuple[int, Finding]]] = {}
    for rank, finding in enumerate(out.findings, 1):
        groups.setdefault((finding.line, finding.package, finding.pin), []).append((rank, finding))
    for (line, package, pin), members in groups.items():
        # The findings arrive ranked, so the first of a package is its worst.
        worst = members[0][1].decision
        count = f"{len(members)} finding{'' if len(members) == 1 else 's'}"
        lines.append(
            f"{package} {pin} (line {line}): {count}, worst {worst.decision} ({worst.rule})"
        )
        for rank, finding in members:
            decision = finding.decision
            flags = (" OVERDUE" if decision.overdue else "") + (
                " (stale inputs)" if decision.stale_inputs else ""
            )
            fix = f", fixed in {finding.fixed_in}" if finding.fixed_in else ", no fixed version"
            lines.append(
                f"  {rank}. {decision.decision} ({decision.rule}) {finding.advisory_id}{fix}; "
                f"due {decision.due:%Y-%m-%d %H:%M}Z{flags}"
            )
            lines += [f"       note: {note}" for note in decision.notes]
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
        lines += [
            plain(f"  line {o['line']}: {o['raw']} ({o['kind']})") for o in report.not_followed
        ]
    if report.conflicts:
        lines += ["", "Conflicts"] + [f"  {c}" for c in report.conflicts]
    return "\n".join(plain(line) for line in lines) + "\n"


def plain(text: str) -> str:
    """Text from the requirements file with control characters shown, not sent to the terminal."""
    return "".join(escaped(char) for char in text)


def escaped(char: str) -> str:
    """A control, format or line-separator character is shown by its code, never sent as it is."""
    if unicodedata.category(char) not in ("Cc", "Cf", "Zl", "Zp"):
        return char
    if ord(char) < ASCII_LIMIT:
        return f"\\x{ord(char):02x}"
    return f"\\u{ord(char):04x}" if ord(char) <= BMP_LIMIT else f"\\U{ord(char):08x}"


def text_entry(entry: Entry) -> str:
    who = f"{entry.name} {entry.pin}" if entry.pin else (entry.name or entry.raw)
    advisory = f" {entry.advisory_id}" if entry.advisory_id else ""
    return plain(f"  line {entry.line}: {who}{advisory}: {entry.reason}")

"""Severity of an advisory, for the one rule that needs it.

Critical is a CVSS v3 base score of 9.0 or more. GitHub's score and the score of every CVE the
advisory names (from NVD's own Primary score) are all read, and the highest wins, so a source that
is missing or lower never lowers it. Both are recorded, so a reader can see where they disagree.
A record with only a v4 score is never critical by this rule, and says so.
"""

from collections.abc import Mapping
from dataclasses import dataclass

from advisor.triage.data import TriageData

CRITICAL = 9.0


@dataclass(frozen=True)
class Severity:
    critical: bool
    score: float | None  # the highest v3 score found
    basis: str  # "github", "nvd:CVE-...", or "none"
    github_v3: float | None
    nvd_v3: Mapping[str, float]
    v4_only: bool  # a v4 score exists and no v3 score does


def cves_of(data: TriageData, advisory_id: str) -> list[str]:
    rows = data.db.execute(
        "SELECT alias FROM aliases WHERE record_id = ? AND alias LIKE 'CVE-%' ORDER BY alias",
        (advisory_id,),
    )
    return [alias for (alias,) in rows]


def severity_for(data: TriageData, advisory_id: str) -> Severity:
    github = data.db.execute(
        "SELECT cvss3_score, cvss4_vector FROM records WHERE record_id = ? AND source = 'ghsa'",
        (advisory_id,),
    ).fetchone() or (None, None)
    github_v3, github_v4 = github
    nvd_v3: dict[str, float] = {}
    nvd_v4 = False
    for cve in cves_of(data, advisory_id):
        row = data.db.execute(
            "SELECT cvss3_score, cvss4_vector FROM records WHERE record_id = ? AND source = 'nvd'",
            (cve,),
        ).fetchone()
        if row:
            if row[0] is not None:
                nvd_v3[cve] = row[0]
            nvd_v4 = nvd_v4 or row[1] is not None
    best, basis = github_v3, "github" if github_v3 is not None else "none"
    for cve, score in nvd_v3.items():
        if best is None or score > best:  # on a tie GitHub's score, listed first, is kept
            best, basis = score, f"nvd:{cve}"
    v4_only = best is None and (github_v4 is not None or nvd_v4)
    return Severity(best is not None and best >= CRITICAL, best, basis, github_v3, nvd_v3, v4_only)

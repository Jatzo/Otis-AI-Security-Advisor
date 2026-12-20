"""KEV, and how old everything a decision rests on is.

Exploitation comes from KEV alone in version 1. A CVE on it is active. A CVE not on it is none only
when the table was loaded, because an empty table would otherwise read as "nothing is exploited".
Ages are worked out from a stored fetch time and the run's clock, so a replay later gives the same
answer.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from advisor.triage.clock import parse_utc
from advisor.triage.data import TriageData

Exploitation = Literal["active", "unknown", "none"]
KEV_LIMIT_HOURS = 48  # a draft: the Act window is 24 hours, so a list older than two days is stale


@dataclass(frozen=True)
class Freshness:
    snapshot_id: str
    snapshot_date: str
    kev_catalogue: str | None
    ages_hours: Mapping[str, float]
    banners: tuple[str, ...]


def age_hours(fetched_at: str, as_of: datetime) -> float:
    return (as_of - parse_utc(fetched_at)).total_seconds() / 3600


def exploitation(data: TriageData, cves: list[str]) -> tuple[Exploitation, list[str]]:
    """("active", the CVEs on KEV), ("none", []) or ("unknown", [])."""
    if data.kev_catalogue() is None or not cves:
        return "unknown", []
    listed = [cve for cve in cves if data.kev_entry(cve)]
    return ("active", listed) if listed else ("none", [])


def freshness(data: TriageData) -> Freshness:
    info = data.snapshot
    ages = {
        source: age_hours(fetched, data.as_of)
        for source, fetched in info.fetched.items()
        if fetched
    }
    kev_age = ages.get("kev")
    catalogue = data.kev_catalogue()
    banners = []
    if catalogue is None:
        banners.append("The KEV table is empty, so exploitation is unknown for every finding.")
    if not info.newest:
        banners.append(f"Snapshot {info.date} is not the newest one in the registry.")
    if kev_age is None:
        banners.append(
            "The KEV fetch time is not known, so its age cannot be checked. "
            "Findings rated Track* or Track on a KEV answer of none are marked stale."
        )
    elif kev_age < 0:
        banners.append(
            "The KEV list was fetched after the run's clock, so the clock and the snapshot "
            "do not fit. Findings that rest on a KEV answer of none are marked stale."
        )
    elif kev_age > KEV_LIMIT_HOURS:
        banners.append(
            f"The KEV list is {kev_age:.0f} hours old, older than {KEV_LIMIT_HOURS}. "
            "Findings rated Track* or Track on a KEV answer of none are marked stale."
        )
    return Freshness(info.id, info.date, catalogue, ages, tuple(banners))

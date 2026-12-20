"""The store as triage reads it: advisories for a package, with each advisory's ranges merged.

Everything is filtered by ecosystem as well as by name, because the corpus holds npm and Maven
packages whose names a PyPI file could also spell. Only `corpus_affected` is read: the `affected`
table holds partial rows for packages outside the 18.
"""

import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime

from advisor.triage.errors import DataError
from advisor.triage.quality import Quality
from advisor.versions import Span


@dataclass(frozen=True)
class SnapshotInfo:
    """Which snapshot the store is, as the registry and manifest name it."""

    id: str
    date: str
    newest: bool  # False when the registry holds a newer snapshot
    # When each source was fetched, from the snapshot's manifest: kev, nvd and osv.
    fetched: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class KevEntry:
    cve: str
    date_added: str | None
    catalogue: str


@dataclass(frozen=True)
class AdvisoryRanges:
    """One advisory's ranges for one package."""

    advisory_id: str
    range_types: frozenset[str]
    spans: tuple[Span, ...]


class TriageData:
    """The store, the snapshot it is, and the clock a run is judged against. The clock is passed
    in, so a decision can be replayed later against the time it was made."""

    def __init__(
        self,
        db: sqlite3.Connection,
        snapshot: SnapshotInfo,
        as_of: datetime,
        unreadable: Quality | None = None,
    ) -> None:
        if as_of.tzinfo is None:
            raise DataError("as_of needs a time zone, or it cannot be compared with record dates.")
        self.db = db
        self.snapshot = snapshot
        self.as_of = as_of
        # How many advisories, per corpus package, the store cannot be trusted on. None means the
        # check was not run, and then nothing may be called "not affected".
        if unreadable is not None and unreadable.snapshot_id != snapshot.id:
            raise DataError(
                f"The unreadable counts are for snapshot {unreadable.snapshot_id}, "
                f"not {snapshot.id}: they come from another snapshot's files."
            )
        if unreadable is not None:
            held = dict(
                db.execute("SELECT record_id, raw_sha256 FROM records WHERE source = 'ghsa'")
            )
            differing = {
                i
                for i in held.keys() | unreadable.shas.keys()
                if held.get(i) != unreadable.shas.get(i)
            }
            if differing:
                raise DataError(
                    f"The unreadable counts were not made from this store's files: "
                    f"{len(differing)} advisories differ in content or presence."
                )
        self.unreadable = unreadable

    def advisories_for(self, ecosystem: str, package: str) -> list[AdvisoryRanges]:
        rows = self.db.execute(
            "SELECT record_id, range_type, introduced, fixed, last_affected FROM corpus_affected"
            " WHERE ecosystem = ? AND package = ?"
            " ORDER BY record_id, range_type, introduced, fixed, last_affected",
            (ecosystem, package),
        ).fetchall()
        grouped: dict[str, list[tuple]] = {}
        for record_id, *rest in rows:
            grouped.setdefault(record_id, []).append(tuple(rest))
        return [
            AdvisoryRanges(
                advisory_id=record_id,
                range_types=frozenset(kind for kind, *_ in found),
                spans=tuple(
                    (introduced, fixed, last_affected)
                    for _, introduced, fixed, last_affected in found
                ),
            )
            for record_id, found in grouped.items()
        ]

    def cves(self, advisory_id: str) -> list[str]:
        """The CVE ids an advisory names as aliases, in order."""
        rows = self.db.execute(
            "SELECT alias FROM aliases WHERE record_id = ? AND alias LIKE 'CVE-%' ORDER BY alias",
            (advisory_id,),
        )
        return [alias for (alias,) in rows]

    def published(self, advisory_id: str) -> str | None:
        """The date GitHub gives for an advisory, as stored, or None."""
        row = self.db.execute(
            "SELECT published FROM records WHERE record_id = ? AND source = 'ghsa'", (advisory_id,)
        ).fetchone()
        return row[0] if row else None

    def scores(self, source: str, record_id: str) -> tuple[float | None, str | None]:
        """(CVSS v3 base score, CVSS v4 vector) of one record, with None where it has none."""
        row = self.db.execute(
            "SELECT cvss3_score, cvss4_vector FROM records WHERE record_id = ? AND source = ?",
            (record_id, source),
        ).fetchone()
        return row or (None, None)

    def kev_entry(self, cve: str) -> KevEntry | None:
        row = self.db.execute(
            "SELECT cve_id, date_added, catalogue FROM kev WHERE cve_id = ?", (cve,)
        ).fetchone()
        return KevEntry(*row) if row else None

    def kev_catalogue(self) -> str | None:
        """The catalogue version the KEV table holds, or None when the table is empty."""
        row = self.db.execute("SELECT catalogue FROM kev LIMIT 1").fetchone()
        return row[0] if row else None

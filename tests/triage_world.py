"""A small in-memory store for the triage tests, built with the real schema and the real loaders.

`advisory()` writes an OSV-shaped GitHub advisory with whatever ranges a test needs. Nothing here
reads data/ or the network, so the tests run in CI where the real store is absent.
"""

import sqlite3
from collections.abc import Sequence
from datetime import UTC, datetime

from advisor import store
from advisor.packages import PACKAGES
from advisor.triage import requirements
from advisor.triage.data import SnapshotInfo, TriageData
from advisor.triage.events import new_events
from advisor.triage.findings import triage
from advisor.triage.project import parse
from advisor.triage.quality import Quality

INFO = SnapshotInfo(id="abc123abc123", date="2026-12-19", newest=True)
NOW = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)


V3_CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8
V3_HIGH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"  # 7.5
V4_ONLY = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"  # 10.0


def nvd_record(cve: str, vector: str | None = None, v4: str | None = None) -> dict:
    metrics: dict = {}
    if vector:
        metrics["cvssMetricV31"] = [{"type": "Primary", "cvssData": {"vectorString": vector}}]
    if v4:
        metrics["cvssMetricV40"] = [{"type": "Primary", "cvssData": {"vectorString": v4}}]
    return {
        "id": cve,
        "published": "2026-01-01T00:00:00.000",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": f"NVD describes {cve}."}],
        "metrics": metrics,
        "configurations": [],
    }


def events(introduced: str | None, fixed: str | None = None, last: str | None = None) -> list[dict]:
    found: list[dict] = [{"introduced": introduced if introduced is not None else "0"}]
    if fixed is not None:
        found.append({"fixed": fixed})
    if last is not None:
        found.append({"last_affected": last})
    return found


def affected_entry(ecosystem: str, package: str, *ranges: tuple[str, list[dict]]) -> dict:
    return {
        "package": {"ecosystem": ecosystem, "name": package},
        "ranges": [{"type": kind, "events": evs} for kind, evs in ranges],
    }


def advisory(
    record_id: str,
    *entries: dict,
    cves: tuple[str, ...] = (),
    vector: str | None = None,
    v4: str | None = None,
    label: str | None = "HIGH",
    published: str = "2026-01-10T00:00:00Z",
) -> dict:
    return {
        "id": record_id,
        "aliases": list(cves),
        "summary": f"A flaw ({record_id})",
        "details": "",
        "published": published,
        "database_specific": {"severity": label},
        "severity": [
            *([{"type": "CVSS_V3", "score": vector}] if vector else []),
            *([{"type": "CVSS_V4", "score": v4}] if v4 else []),
        ],
        "affected": list(entries),
    }


def build(
    advisories: list[dict], nvd: Sequence[dict] = (), kev: Sequence[dict] = ()
) -> sqlite3.Connection:
    """A store holding these advisories, NVD records and KEV entries, loaded the way ingest does."""
    db = sqlite3.connect(":memory:")
    db.executescript(store.SCHEMA)
    db.executemany("INSERT INTO corpus_packages VALUES (?,?)", PACKAGES)
    for record in advisories:
        store.load_ghsa(db, record, "0" * 64)
    for record in nvd:
        store.load_nvd(db, record, "0" * 64)
    if kev:
        store.load_kev(
            db,
            {"catalogVersion": "test", "vulnerabilities": [{"cveID": c["cve"], **c} for c in kev]},
        )
    db.commit()
    return db


def quality_of(db: sqlite3.Connection, counts: dict | None = None) -> Quality:
    """The data-quality result for this store: the counts given, over the advisories it holds."""
    shas = dict(db.execute("SELECT record_id, raw_sha256 FROM records WHERE source = 'ghsa'"))
    return Quality(INFO.id, counts or {}, shas)


def data_of(
    records: list[dict],
    nvd: Sequence[dict] = (),
    kev: Sequence[dict] = (),
    fetched: dict | None = None,
    as_of: datetime = NOW,
    newest: bool = True,
) -> TriageData:
    """Triage data over a store holding these records, with the quality check run over it.
    `fetched` None means a KEV list fetched three hours before NOW, and {} means no fetch times."""
    db = build(records, nvd=nvd, kev=kev)
    times = {"kev": "2026-12-19T09:00:00Z"} if fetched is None else fetched
    info = SnapshotInfo(INFO.id, INFO.date, newest=newest, fetched=times)
    return TriageData(db, info, as_of, unreadable=quality_of(db))


OPEN_PROJECT = parse('exposure = "open"\nimportance = "normal"\n')
INTERNAL_PROJECT = parse('exposure = "internal"\nimportance = "normal"\n')
STAMP = NOW.isoformat()


def log_world(as_of: datetime = NOW, extra: Sequence[dict] = ()) -> TriageData:
    """Two packages, three advisories: two for django (one critical) and one for flask. `extra`
    adds advisories, as a newer snapshot would."""
    django = affected_entry("PyPI", "django", ("ECOSYSTEM", events("3.0", "3.0.5")))
    flask = affected_entry("PyPI", "flask", ("ECOSYSTEM", events("1.0", "1.5")))
    records = [
        advisory("GHSA-aaaa-aaaa-aaaa", django, vector=V3_HIGH),
        advisory("GHSA-bbbb-bbbb-bbbb", django, vector=V3_CRITICAL),
        advisory("GHSA-cccc-cccc-cccc", flask, vector=V3_HIGH),
        *extra,
    ]
    return data_of(records, as_of=as_of)


def log_run(
    history: list,
    text: str = "django==3.0.4\nflask==1.2\n",
    project=OPEN_PROJECT,
    data: TriageData | None = None,
    name: str = "shop",
) -> list:
    """The events a run over this requirements text adds to this history."""
    data = data or log_world()
    outcome = triage(requirements.parse(text), project, data)
    return new_events(history, name, outcome, data)

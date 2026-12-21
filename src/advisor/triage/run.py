"""One triage run, from files to a report, and the log entry that goes with it.

It reads a pinned requirements file and a project file, judges every dependency against the stored
snapshot, and builds the report. When a log is named it then records the run there, under a lock,
after the report exists, so a run that fails leaves the log as it was.
"""

import json
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import datetime
from pathlib import Path

from advisor import snapshots, store
from advisor.triage import events, log, requirements
from advisor.triage import project as project_file
from advisor.triage.clock import parse_aware
from advisor.triage.data import SnapshotInfo, TriageData
from advisor.triage.findings import triage
from advisor.triage.quality import quality_for
from advisor.triage.report import Report, build_report


def snapshot_info(snap: snapshots.Snapshot) -> SnapshotInfo:
    try:
        sources = json.loads(snap.manifest.read_text(encoding="utf-8"))["sources"]
        fetched = {
            source: record["fetched_at"]
            for source, record in sources.items()
            if record.get("fetched_at")
        }
        for text in fetched.values():
            parse_aware(text, "a fetch time")
    except (OSError, ValueError, KeyError, AttributeError, TypeError) as error:
        raise snapshots.SnapshotError(
            f"The manifest of snapshot {snap.label()} cannot be read: {error!r}"
        ) from error
    newest = snapshots.load()[-1].id == snap.id
    return SnapshotInfo(snap.id, snap.date, newest=newest, fetched=fetched)


@contextmanager
def open_data(snapshot_name: str | None, as_of: datetime) -> Iterator[TriageData]:
    """The data of one snapshot, read-only, with the data-quality check run when its raw files are
    there. Shared by `run` and `verify`, so both judge a pin the same way."""
    snap = snapshots.resolve(snapshot_name)
    with closing(store.open_readonly(snap.store)) as db:
        has_raw = (snap.raw / "osv").is_dir()
        quality = quality_for(snap.id, snap.raw / "osv") if has_raw else None
        yield TriageData(db, snapshot_info(snap), as_of, unreadable=quality)


def run_triage(
    requirements_path: Path,
    project_path: Path,
    snapshot_name: str | None,
    as_of: datetime,
    log_path: Path | None = None,
) -> tuple[Report, int]:
    """The report, and the number of events added to the log (0 when there is no log)."""
    found = requirements.read(requirements_path)
    project = project_file.load(project_path)
    if log_path is not None and project.name is None:
        raise project_file.ProjectError(
            'A run with --log needs a name in the project file, for example name = "shop".'
        )
    with open_data(snapshot_name, as_of) as data:
        outcome = triage(found, project, data)
        report = build_report(outcome, data, project, found)
        added = 0
        if log_path is not None:
            with log.locked(log_path):
                history = log.read(log_path)
                fresh = events.new_events(history, project.name, outcome, data)
                fresh += events.snapshot_events(history, project.name, data)
                log.append(log_path, fresh)
            added = len(fresh)
        return report, added

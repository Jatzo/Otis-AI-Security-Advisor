"""Advisories the store cannot show, counted from the raw files.

The store keeps one row per range an advisory gives. An advisory that names a corpus package but
gives no range the store can keep (a GIT-only range, a list of versions with no range, empty
events) leaves no row, so nothing in the store says it exists. Matching would then call a pin "not
affected" for a flaw it never saw. This reads the raw advisory files, which still hold them, and
counts those advisories per package, so a report can say so and "not affected" is only given
where the count is zero.

An advisory is also counted when an entry lists a version (OSV's own list of affected versions)
that its ranges do not cover, or that does not parse: the store holds only the ranges, so a pin
on that listed version would read as outside every range.
"""

import hashlib
import json
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from advisor import store, versions
from advisor.ingest import raw
from advisor.packages import PACKAGES
from advisor.triage.errors import DataError


@dataclass(frozen=True)
class Quality:
    """The counts and the snapshot they were made for, so they cannot be paired with another's."""

    snapshot_id: str
    counts: Mapping[tuple[str, str], int]
    shas: Mapping[
        str, str
    ]  # advisory id to the hash of the file read, to be matched with the store


def quality_for(snapshot_id: str, osv_folder: Path) -> Quality:
    paths = advisory_paths(osv_folder)
    loaded = {path: load(path) for path in paths}  # each file is read once: hash and content agree
    shas = {path.stem: sha for path, (sha, _) in loaded.items()}
    return Quality(
        snapshot_id, counts_in({p: record for p, (_, record) in loaded.items()}, osv_folder), shas
    )


def load(path: Path) -> tuple[str, Any]:
    """The hash of an advisory file and its content, from one read of it."""
    data = path.read_bytes()
    try:
        return hashlib.sha256(data).hexdigest(), json.loads(data)
    except ValueError as error:
        raise DataError(f"{path.name} is not an advisory file: {error}") from error


def advisory_paths(folder: Path) -> list[Path]:
    """The GitHub advisory files in a folder, and nothing else that happens to be JSON."""
    paths = raw.record_paths(folder) if folder.is_dir() else []
    return [p for p in paths if p.stem.startswith("GHSA-")]


def counts_over(paths: list[Path], folder: Path) -> dict[tuple[str, str], int]:
    """(ecosystem, package) to the number of advisories for it the store cannot be trusted on."""
    return counts_in({path: load(path)[1] for path in paths}, folder)


def counts_in(records: Mapping[Path, Any], folder: Path) -> dict[tuple[str, str], int]:
    """The same count from records already read. A folder with no advisories is an error: it would
    otherwise read as "nothing is unreadable"."""
    if not records:
        raise DataError(f"There are no advisories in {folder}, so nothing was checked.")
    corpus = {(p.ecosystem, p.name) for p in PACKAGES}
    found: Counter[tuple[str, str]] = Counter()
    for path, record in records.items():
        try:
            found.update(lost_packages(record, corpus))  # an advisory counts once per package
        except (TypeError, AttributeError, ValueError) as error:
            raise DataError(f"{path.name} cannot be read as an advisory: {error!r}") from error
    return dict(found)


def lost_packages(record: Any, corpus: set[tuple[str, str]]) -> set[tuple[str, str]]:
    lost = set()
    affected = record.get("affected") if isinstance(record, dict) else None
    for entry in affected if isinstance(affected, list) else []:
        package = entry.get("package") if isinstance(entry, dict) else None
        if not isinstance(package, dict):
            continue  # an entry that names no package cannot name a corpus package
        key = (package.get("ecosystem"), package.get("name"))
        if not all(isinstance(part, str) for part in key):
            continue  # a name that is not text cannot be one of the corpus packages
        if key in corpus and not fully_kept(key[0], entry):
            lost.add(key)
    return lost


def fully_kept(ecosystem: str, entry: dict) -> bool:
    """Whether the store keeps a range for this entry and the ranges cover each version it lists."""
    spans_by_kind: dict[str, list] = {}
    for version_range in entry.get("ranges") or []:
        if not isinstance(version_range, dict):
            continue  # a range that is not an object keeps nothing
        kind = version_range.get("type")
        if kind in (None, "GIT"):
            continue
        kept = store.spans(version_range.get("events") or [])
        if kept:
            spans_by_kind.setdefault(kind, []).extend(kept)
    if not spans_by_kind:
        return False
    return all(covered(ecosystem, spans_by_kind, v) for v in entry.get("versions") or [])


def covered(ecosystem: str, spans_by_kind: dict[str, list], version: str) -> bool:
    for kind, spans in spans_by_kind.items():
        try:
            if versions.is_affected(ecosystem, kind, version, spans):
                return True
        except (ValueError, TypeError):  # a version that does not parse, or is not text
            continue
    return False

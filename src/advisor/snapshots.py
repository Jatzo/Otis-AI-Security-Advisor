"""Which data snapshot the tool runs on.

`data/snapshots.json` lists every snapshot. Each entry binds the raw records, the manifest, the
store, the registry release lists, the search corpus, the committed sample and the data report, so
one name picks all of them and a store is never paired with another snapshot's release lists.

With no name given the newest snapshot whose store is on disk is used. A name that is given, as an
argument or in ADVISOR_SNAPSHOT, is used as it is or refused: it never falls back to another one.
"""

import json
import logging
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date as calendar_date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REGISTRY = Path("data") / "snapshots.json"
ENV = "ADVISOR_SNAPSHOT"
# The snapshot the frozen evals, the saved answers and the ingest defaults use.
PINNED = "2026-11-01"
FIELDS = ("raw", "manifest", "store", "releases", "corpus", "sample", "report")
# Each path must sit strictly inside the folder its kind of file belongs in. A sample folder is
# deleted and rebuilt, so an entry must never point one at eval/, docs/ or the repository itself.
HOMES = {
    "raw": "data",
    "manifest": "data",
    "store": "data",
    "releases": "data",
    "sample": "data",
    "corpus": "docs/demo",
    "report": "docs",
}
log = logging.getLogger(__name__)


class SnapshotError(RuntimeError):
    """Raised when no snapshot can be chosen, with what to do about it."""


@dataclass(frozen=True)
class Snapshot:
    id: str
    date: str
    raw: Path
    manifest: Path
    store: Path
    releases: Path
    corpus: Path
    sample: Path
    report: Path

    def label(self) -> str:
        return f"{self.date} ({self.id})"


def load(root: Path = ROOT) -> list[Snapshot]:
    """Every snapshot in the registry, oldest first. Paths are made absolute under root."""
    path = root / REGISTRY
    if not path.is_file():
        raise SnapshotError(f"There is no {REGISTRY.as_posix()} under {root}.")
    try:
        entries = json.loads(path.read_text(encoding="utf-8"))["snapshots"]
        found = [_parse(entry, root) for entry in entries]
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        raise SnapshotError(f"{REGISTRY.as_posix()} is not a valid registry: {error!r}") from error
    for key in ("id", "date"):
        values = [getattr(s, key) for s in found]
        for value in values:
            if values.count(value) > 1:
                raise SnapshotError(f"The snapshot {key} {value!r} is listed twice.")
    _refuse_shared_paths(found)
    return sorted(found, key=lambda s: s.date)


def _refuse_shared_paths(found: list[Snapshot]) -> None:
    """No path may be another path, or sit inside it, in any snapshot: a command run for one
    snapshot could then overwrite or delete another's files."""
    used = [(s.id, name, getattr(s, name).resolve()) for s in found for name in FIELDS]
    # A store and a sample are built in a folder beside them, named with ".new", and renamed into
    # place, so that name is as much a path of the snapshot as the final one.
    for s in found:
        for name in ("store", "sample"):
            built = getattr(s, name).resolve()
            used.append((s.id, f"{name} build folder", built.with_name(built.name + ".new")))
    for i, (first_id, first_name, first) in enumerate(used):
        for second_id, second_name, second in used[i + 1 :]:
            if first == second or first.is_relative_to(second) or second.is_relative_to(first):
                raise SnapshotError(
                    f"The {first_name} of {first_id} and the {second_name} of {second_id} "
                    "are the same path or one is inside the other."
                )


def _parse(entry: dict, root: Path) -> Snapshot:
    for name in ("id", "date", *FIELDS):
        if not isinstance(entry.get(name), str) or not entry[name].strip():
            raise SnapshotError(f"A snapshot entry is missing or blank in {name!r}: {entry}")
    if re.search(r"\s", entry["id"]):
        raise SnapshotError(f"The id of a snapshot cannot hold a space: {entry['id']!r}.")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", entry["date"]):
        raise SnapshotError(
            f"The date of snapshot {entry['id']} is not YYYY-MM-DD: {entry['date']!r}."
        )
    try:
        calendar_date.fromisoformat(entry["date"])
    except ValueError as error:
        raise SnapshotError(
            f"The date of snapshot {entry['id']} is not a real day: {entry['date']!r}."
        ) from error
    paths = {}
    for name in FIELDS:
        full = (root / entry[name]).resolve()
        home = (root / HOMES[name]).resolve()
        if not full.is_relative_to(root.resolve()):
            raise SnapshotError(
                f"The {name} of snapshot {entry['id']} points outside the repository."
            )
        if full == home or not full.is_relative_to(home):
            raise SnapshotError(
                f"The {name} of snapshot {entry['id']} must be inside {HOMES[name]}/, "
                f"and is {entry[name]}."
            )
        paths[name] = root / entry[name]
    return Snapshot(id=entry["id"], date=entry["date"], **paths)


def find(name: str, root: Path = ROOT) -> Snapshot:
    """The snapshot with this date or ID, whether or not its store has been built yet."""
    found = load(root)
    for snapshot in found:
        if name in (snapshot.id, snapshot.date):
            return snapshot
    known = ", ".join(s.date for s in found) or "none"
    raise SnapshotError(f"No snapshot named {name!r}. The registry has: {known}.")


def resolve(
    name: str | None = None, root: Path = ROOT, env: Mapping[str, str] | None = None
) -> Snapshot:
    """The snapshot to run on. An argument beats the environment, and both name a date or an ID."""
    found = load(root)
    if not found:
        raise SnapshotError(f"{REGISTRY.as_posix()} lists no snapshots.")
    asked = name or (os.environ if env is None else env).get(ENV)
    if asked:
        snapshot = find(asked, root)
        if not snapshot.store.is_file():
            raise SnapshotError(
                f"Snapshot {snapshot.label()} has no store at {snapshot.store}. "
                f"Build it with python -m advisor.ingest build --snapshot {snapshot.date}."
            )
        return snapshot
    for snapshot in reversed(found):
        if snapshot.store.is_file():
            skipped = [s.date for s in found if s.date > snapshot.date]
            if skipped:
                log.warning(
                    "Snapshot %s has no store, so the tool runs on %s. Build it with "
                    "python -m advisor.ingest build --snapshot %s.",
                    ", ".join(skipped),
                    snapshot.label(),
                    skipped[-1],
                )
            return snapshot
    raise SnapshotError(
        "No snapshot has a store on disk. Build one with python -m advisor.ingest build "
        f"--snapshot {found[-1].date}."
    )

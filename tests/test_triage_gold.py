"""Matching against two independent answers, with no model.

OSV lists, for many advisories, every registry version it considers affected. That list is made
from the registries and not by this code, so a version it lists must never come back "not
affected" for that advisory. The dev questions' gold answers are the second check, for the
advisories that apply to a PyPI package and version.

Both checks also have to find something to compare, so "always cannot tell" fails them.
"""

import json
import re
import sqlite3
from pathlib import Path

import pytest
from triage_world import NOW

from advisor import snapshots, store
from advisor.ingest import raw
from advisor.packages import PACKAGES
from advisor.triage.data import SnapshotInfo, TriageData
from advisor.triage.matching import match
from advisor.triage.quality import quality_for

ROOT = Path(__file__).resolve().parents[1]
PYPI = {p.name for p in PACKAGES if p.ecosystem == "PyPI"}
PER_ADVISORY = 5  # listed versions tried per advisory, spread across the list
SNAPSHOTS = snapshots.load()


def source_root(snap) -> Path:
    """The full raw advisories when this machine has them, otherwise the committed sample."""
    return snap.raw if any((snap.raw / "osv").glob("GHSA-*.json")) else snap.sample


def spread(listed: list[str], count: int) -> list[str]:
    if len(listed) <= count:
        return listed
    step = (len(listed) - 1) / (count - 1)
    return [listed[round(i * step)] for i in range(count)]


def triage_data(root: Path, snap, tmp_path) -> TriageData:
    path = tmp_path / f"{snap.date}.db"
    store.build(root, path)
    db = sqlite3.connect(path)
    unreadable = quality_for(snap.id, root / "osv")
    return TriageData(db, SnapshotInfo(snap.id, snap.date, newest=True), NOW, unreadable=unreadable)


@pytest.mark.parametrize("snap", SNAPSHOTS, ids=lambda s: s.date)
def test_a_version_osv_lists_as_affected_is_never_called_not_affected_for_that_advisory(
    snap, tmp_path
):
    root = source_root(snap)
    data = triage_data(root, snap, tmp_path)
    counts = {"affected": 0, "cannot_tell": 0}
    for path in raw.record_paths(root / "osv"):
        record = raw.read_record(path)
        for entry in record.get("affected", []):
            package = entry["package"]
            if package["ecosystem"] != "PyPI" or package["name"] not in PYPI:
                continue
            for version in spread(entry.get("versions", []), PER_ADVISORY):
                result = match(package["name"], version, data)
                mine = [a for a in result.advisories if a.advisory_id == record["id"]]
                assert mine, (record["id"], version)
                assert mine[0].status in counts, (record["id"], package["name"], version, mine[0])
                counts[mine[0].status] += 1

    checked = sum(counts.values())
    assert checked >= 20, f"only {checked} listed versions were tried"
    assert counts["affected"] / checked >= 0.7, counts  # "always cannot tell" would fail here


SET_QUESTION = re.compile(r"(?:apply to|does) (?P<package>\S+) (?P<version>\S+?)(?: have)?[.?]$")
VERDICT_QUESTION = [
    re.compile(r"Does (?P<id>\S+) affect (?P<package>\S+) version (?P<version>\S+?)\?$"),
    re.compile(r"Is (?P<package>\S+) (?P<version>\S+) affected by (?P<id>\S+?)\?$"),
]


def dev_version_questions():
    """(question id, package, version, the advisory or CVE it names or None) for the PyPI dev
    questions about one version."""
    found = []
    for line in (ROOT / "eval" / "questions.jsonl").read_text(encoding="utf-8").splitlines():
        question = json.loads(line)
        if question["split"] != "dev" or question["type"] != "version":
            continue
        if question["ecosystem"] != "PyPI":
            continue
        text = question["question"]
        if question["answers_with"] == "ids" and (asked := SET_QUESTION.search(text)):
            found.append((question["id"], asked["package"], asked["version"], None))
        for pattern in VERDICT_QUESTION:
            if question["answers_with"] == "verdict" and (asked := pattern.search(text)):
                found.append((question["id"], asked["package"], asked["version"], asked["id"]))
    return found


def test_the_pypi_dev_version_questions_are_found_and_there_are_enough_to_compare():
    assert [q[0] for q in dev_version_questions()] == ["vr-003", "vr-004", "vr-005", "vr-007"]


def advisories_named(data: TriageData, named: str) -> set[str]:
    rows = data.db.execute(
        "SELECT record_id FROM aliases WHERE alias = ? UNION SELECT ? WHERE ? LIKE 'GHSA-%'",
        (named, named, named),
    ).fetchall()
    return {row[0] for row in rows}


def test_matching_agrees_with_the_gold_for_the_dev_questions_on_the_pinned_snapshot(tmp_path):
    pinned = snapshots.find(snapshots.PINNED)
    if not (pinned.raw / "osv").is_dir():
        pytest.skip(
            "The pinned snapshot's raw advisories are not here, so the gold is not checked."
        )
    data = triage_data(pinned.raw, pinned, tmp_path)
    gold = {}
    for line in (ROOT / "eval" / "gold.jsonl").read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        gold[row["id"]] = row["gold"]

    agreed = unsure = 0
    for question_id, package, version, named in dev_version_questions():
        result = match(package, version, data)
        by_id = {a.advisory_id: a.status for a in result.advisories}
        if named is None:  # a set question: the advisories that apply
            wanted = set(gold[question_id]["ids"])
            affected = {i for i, s in by_id.items() if s == "affected"}
            unread = {i for i, s in by_id.items() if s == "cannot_tell"}
            assert not wanted - affected - unread, (question_id, "called not affected")
            assert not affected - wanted, (question_id, "affected, and not in the gold")
            unsure += bool(unread)
            agreed += not unread
        else:  # a verdict question about one advisory or CVE
            asked_about = advisories_named(data, named)
            assert asked_about, (question_id, named)
            verdict = {"yes": "affected", "no": "not_affected"}[gold[question_id]["verdict"]]
            statuses = {by_id[i] for i in asked_about if i in by_id}
            assert statuses <= {verdict, "cannot_tell"}, (question_id, statuses, verdict)
            unsure += "cannot_tell" in statuses
            agreed += verdict in statuses
    assert agreed >= 3 and agreed >= unsure, (agreed, unsure)

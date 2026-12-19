"""The live search over a snapshot that is not the pinned one.

tests/test_search_parity.py holds the pinned snapshot's corpus to the real search. This holds every
other snapshot in data/snapshots.json to the same: its published text carries no email address or
example credential, its golden answers are what the real code says over that text, and the page's
own code (run in Node on that snapshot's files) ranks and splits words the same way.

The saved replay answers belong to the pinned snapshot only, so nothing here compares with them.
Nothing here calls a model, and nothing needs the local store except the rebuild check.
"""

import json
import math
import os
import shutil
import sqlite3
import subprocess
import sys
import unicodedata
from pathlib import Path

import pytest
from script_loader import load_script

from advisor import snapshots
from advisor.retrieval.bm25 import Bm25Index, match_expression
from advisor.retrieval.pipeline import DEPTH
from advisor.retrieval.units import Doc
from advisor.web.limits import on_topic, question_problem
from advisor.web.view import GITHUB, NVD

ROOT = Path(__file__).resolve().parent.parent
build = load_script("build_search_index", ROOT / "scripts" / "build_search_index.py")

PINNED = snapshots.PINNED
OTHERS = [s for s in snapshots.load() if s.date != PINNED]
# What each snapshot's corpus must hold, from its manifest: advisories, NVD records, KEV entries.
COUNTS = {"4777ee79202c": {"ghsa": 630, "nvd": 621, "kev": 10}}


@pytest.fixture(params=OTHERS, ids=lambda s: s.date)
def snap(request):
    return request.param


def fixtures_for(snap):
    paths = build.paths_for(snap.date)
    return paths["tokens"], paths["golden"]


def corpus(snap) -> dict:
    return json.loads(snap.corpus.read_text(encoding="utf-8"))


def golden(snap) -> dict:
    return json.loads(fixtures_for(snap)[1].read_text(encoding="utf-8"))


def docs(snap) -> list[Doc]:
    return [Doc(u["id"], u["id"], u["header"], u["body"]) for u in corpus(snap)["units"]]


def test_every_snapshot_has_its_own_search_files_and_they_are_not_the_pinned_ones(snap):
    pinned = build.paths_for(None)
    mine = build.paths_for(snap.date)

    assert snap.corpus.is_file()
    assert all(path.is_file() for path in (mine["tokens"], mine["golden"]))
    assert not {mine["corpus"], mine["tokens"], mine["golden"]} & {
        pinned["corpus"],
        pinned["tokens"],
        pinned["golden"],
    }


def test_the_pinned_snapshot_still_builds_to_the_files_the_page_has_always_used():
    paths = build.paths_for(None)

    assert paths["corpus"] == ROOT / "docs" / "demo" / "corpus.json"
    assert paths["db"] == ROOT / "data" / "advisor.db"
    assert build.paths_for(PINNED) == {**paths, "db": ROOT / "data" / "advisor.db"}


def test_the_corpus_has_the_units_the_snapshot_holds_and_no_email_or_example_credential(snap):
    units = corpus(snap)["units"]
    ids = [u["id"] for u in units]
    counted = {s: sum(u["source"] == s for u in units) for s in ("ghsa", "kev", "nvd")}

    assert ids == sorted(ids) and len(set(ids)) == len(ids)
    assert counted == COUNTS[snap.id]
    for unit in units:
        assert set(unit) == {"id", "source", "header", "body", "url"}
        assert unit["id"].startswith(unit["source"] + ":")
        assert unit["url"].startswith((GITHUB, NVD))
        for text in (unit["header"], unit["body"]):
            assert not build.EMAIL.search(text), unit["id"]
            assert build.scrub(text) == text, unit["id"]


def test_the_corpus_was_made_from_this_snapshot_and_not_another(snap):
    pinned = json.loads(Path(snapshots.load()[0].corpus).read_text(encoding="utf-8"))
    new_ids = {u["id"] for u in corpus(snap)["units"]}
    old_ids = {u["id"] for u in pinned["units"]}

    assert len(new_ids - old_ids) > 0  # the advisories published since the pinned snapshot
    assert len(old_ids - new_ids) == 0  # nothing was withdrawn


def test_the_token_fixture_lists_the_same_units_as_the_corpus(snap):
    tokens = json.loads(fixtures_for(snap)[0].read_text(encoding="utf-8"))

    assert sorted(tokens) == [u["id"] for u in corpus(snap)["units"]]


def test_the_golden_file_was_made_from_this_corpus_file(snap):
    assert golden(snap)["corpus_hash"] == build.corpus_hash(corpus(snap)["units"])


def test_the_golden_file_holds_the_same_dev_questions_as_the_pinned_one(snap):
    pinned = json.loads(build.GOLDEN.read_text(encoding="utf-8"))
    dev = [(q["id"], q["q"]) for q in golden(snap)["queries"] if "id" in q]

    assert dev == [(q["id"], q["q"]) for q in pinned["queries"] if "id" in q]
    assert len(dev) == 40


def test_the_golden_answers_are_what_the_real_code_says_over_this_corpus(snap):
    index = Bm25Index(docs(snap), with_header=True)
    for query in golden(snap)["queries"]:
        text = query["q"]
        assert query["problem"] == question_problem(text), text[:40]
        assert query["on_topic"] == on_topic(text), text[:40]
        assert query["expression"] == match_expression(text), text[:40]
        found = index.search(text, DEPTH)
        assert [d for d, _ in found] == [d for d, _ in query["top"]], text[:40]
        for (_, score), (_, saved) in zip(found, query["top"], strict=True):
            assert math.isclose(score, saved, rel_tol=1e-12), text[:40]


def test_off_topic_and_unreadable_queries_are_still_refused_and_made_up_ids_find_nothing(snap):
    held = golden(snap)["queries"]
    in_corpus = {u["id"] for u in corpus(snap)["units"]}

    assert any(q["problem"] for q in held) and any(not q["on_topic"] for q in held)
    for query in held:
        if query["q"] in ("GHSA-xxxx-xxxx-xxxx", "CVE-1999-0001"):
            wanted = {f"ghsa:{query['q']}", f"nvd:{query['q']}"}
            assert not wanted & in_corpus
            assert not wanted & {d for d, _ in query["top"]}


@pytest.mark.parametrize("name", sorted(p.name for p in (ROOT / "tests" / "js").glob("*.test.js")))
def test_the_page_code_passes_its_node_tests_on_this_snapshots_files(snap, name):
    node = shutil.which("node")
    assert node, "Node is needed for this test. Install it, or add it to the CI job."
    done = subprocess.run(  # noqa: S603 - Node, and a test file from this repository
        [node, "--test", str(ROOT / "tests" / "js" / name)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=ROOT,
        check=False,
        env={**os.environ, "OTIS_SNAPSHOT": snap.date},
    )
    assert done.returncode == 0, done.stdout[-3000:] + done.stderr[-1000:]


def test_rebuilding_from_the_local_store_reproduces_the_committed_files(
    snap, tmp_path, monkeypatch
):
    if not snap.store.exists():
        pytest.skip("The local store is not here, so the files cannot be rebuilt.")
    if corpus(snap)["unicode"] != unicodedata.unidata_version:
        pytest.skip(
            f"made with Unicode {corpus(snap)['unicode']}, this is {unicodedata.unidata_version}"
        )
    if golden(snap)["sqlite"] != sqlite3.sqlite_version:
        pytest.skip(
            f"golden made with SQLite {golden(snap)['sqlite']}, this is {sqlite3.sqlite_version}"
        )
    out = {name: tmp_path / f"{name}.json" for name in ("corpus", "tokens", "golden")}
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "build_search_index.py",
            f"--snapshot={snap.date}",
            *(f"--{name}={path}" for name, path in out.items()),
        ],
    )
    assert build.main() == 0
    committed = {
        "corpus": snap.corpus,
        "tokens": fixtures_for(snap)[0],
        "golden": fixtures_for(snap)[1],
    }
    for name, path in committed.items():
        assert out[name].read_text(encoding="utf-8") == path.read_text(encoding="utf-8"), name

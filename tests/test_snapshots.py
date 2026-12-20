"""Which snapshot the tool runs on: the newest one that is really on disk, or the one asked for."""

import json
import re
from pathlib import Path

import pytest

from advisor import snapshots

FILES = ("raw", "manifest", "store", "releases", "corpus", "sample", "report")


def entry(snapshot_id: str, date: str) -> dict:
    where = {
        "raw": f"data/raw-{date}",
        "manifest": f"data/manifest-{date}.json",
        "store": f"data/store-{date}",
        "releases": f"data/releases-{date}",
        "corpus": f"docs/demo/corpus-{date}.json",
        "sample": f"data/sample-{date}",
        "report": f"docs/report-{date}.md",
    }
    return {"id": snapshot_id, "date": date, **where}


def registry(root: Path, *entries: dict, built: tuple[str, ...] = ()) -> Path:
    (root / "data").mkdir(parents=True, exist_ok=True)
    (root / "data" / "snapshots.json").write_text(
        json.dumps({"snapshots": list(entries)}), encoding="utf-8"
    )
    for date in built:
        (root / "data" / f"store-{date}").write_text("db", encoding="utf-8")
    return root


OLD = entry("aaaaaaaaaaaa", "2026-11-01")
NEW = entry("bbbbbbbbbbbb", "2026-12-19")


def test_the_newest_snapshot_with_a_store_on_disk_is_the_default(tmp_path):
    registry(tmp_path, OLD, NEW, built=("2026-11-01", "2026-12-19"))

    chosen = snapshots.resolve(root=tmp_path, env={})

    assert chosen.id == "bbbbbbbbbbbb"
    assert chosen.store == tmp_path / "data" / "store-2026-12-19"


def test_find_gives_a_snapshot_whose_store_is_not_built_yet(tmp_path):
    registry(tmp_path, OLD, NEW)

    assert snapshots.find("2026-12-19", tmp_path).store == tmp_path / "data" / "store-2026-12-19"
    with pytest.raises(snapshots.SnapshotError, match="No snapshot named"):
        snapshots.find("2027-01-01", tmp_path)


def test_the_order_in_the_file_does_not_matter(tmp_path):
    registry(tmp_path, NEW, OLD, built=("2026-11-01", "2026-12-19"))

    assert snapshots.resolve(root=tmp_path, env={}).date == "2026-12-19"


def test_a_newer_snapshot_whose_store_is_missing_is_skipped_by_default(tmp_path):
    registry(tmp_path, OLD, NEW, built=("2026-11-01",))

    assert snapshots.resolve(root=tmp_path, env={}).id == "aaaaaaaaaaaa"


def test_a_name_in_the_environment_picks_that_snapshot(tmp_path):
    registry(tmp_path, OLD, NEW, built=("2026-11-01", "2026-12-19"))

    chosen = snapshots.resolve(root=tmp_path, env={snapshots.ENV: "2026-11-01"})

    assert chosen.id == "aaaaaaaaaaaa"


def test_an_argument_beats_the_environment_and_can_be_an_id(tmp_path):
    registry(tmp_path, OLD, NEW, built=("2026-11-01", "2026-12-19"))

    chosen = snapshots.resolve("bbbbbbbbbbbb", root=tmp_path, env={snapshots.ENV: "2026-11-01"})

    assert chosen.date == "2026-12-19"


def test_an_unknown_name_is_an_error_and_never_falls_back(tmp_path):
    registry(tmp_path, OLD, NEW, built=("2026-11-01", "2026-12-19"))

    with pytest.raises(snapshots.SnapshotError, match="2026-01-01"):
        snapshots.resolve("2026-01-01", root=tmp_path, env={})


def test_a_named_snapshot_with_no_store_is_an_error_and_never_falls_back(tmp_path):
    registry(tmp_path, OLD, NEW, built=("2026-11-01",))

    with pytest.raises(snapshots.SnapshotError, match="no store"):
        snapshots.resolve("2026-12-19", root=tmp_path, env={})


def test_a_bad_name_in_the_environment_is_an_error_too(tmp_path):
    registry(tmp_path, OLD, built=("2026-11-01",))

    with pytest.raises(snapshots.SnapshotError, match="nonsense"):
        snapshots.resolve(root=tmp_path, env={snapshots.ENV: "nonsense"})


def test_no_store_at_all_is_an_error_that_says_how_to_build_one(tmp_path):
    registry(tmp_path, OLD, NEW)

    with pytest.raises(snapshots.SnapshotError, match="python -m advisor.ingest"):
        snapshots.resolve(root=tmp_path, env={})


def test_a_missing_or_empty_registry_is_an_error(tmp_path):
    with pytest.raises(snapshots.SnapshotError, match="snapshots.json"):
        snapshots.resolve(root=tmp_path, env={})
    registry(tmp_path)
    with pytest.raises(snapshots.SnapshotError, match="no snapshots"):
        snapshots.resolve(root=tmp_path, env={})


def test_two_entries_with_the_same_id_or_date_are_refused(tmp_path):
    registry(tmp_path, OLD, {**NEW, "id": "aaaaaaaaaaaa"})
    with pytest.raises(snapshots.SnapshotError, match="twice"):
        snapshots.load(tmp_path)
    registry(tmp_path, OLD, {**NEW, "date": "2026-11-01"})
    with pytest.raises(snapshots.SnapshotError, match="twice"):
        snapshots.load(tmp_path)


def test_an_entry_that_leaves_the_repository_is_refused(tmp_path):
    registry(tmp_path, {**OLD, "store": "../elsewhere.db"})

    with pytest.raises(snapshots.SnapshotError, match="outside"):
        snapshots.load(tmp_path)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("sample", "eval"),
        ("sample", "."),
        ("sample", "data"),
        ("sample", "docs"),
        ("raw", "eval-v2/raw"),
        ("store", "src/advisor.db"),
        ("corpus", "docs/demo"),
        ("corpus", "data/corpus.json"),
        ("report", "data/report.md"),
    ],
)
def test_an_entry_cannot_point_a_folder_outside_its_own_home_so_a_rebuild_cannot_delete_it(
    tmp_path, field, value
):
    registry(tmp_path, {**OLD, field: value})

    with pytest.raises(snapshots.SnapshotError, match="must be inside"):
        snapshots.load(tmp_path)


def test_two_snapshots_may_not_share_a_path_or_nest_one_inside_the_other(tmp_path):
    registry(tmp_path, OLD, {**NEW, "store": OLD["store"]})
    with pytest.raises(snapshots.SnapshotError, match="same path"):
        snapshots.load(tmp_path)
    registry(tmp_path, OLD, {**NEW, "sample": OLD["raw"] + "/sample"})
    with pytest.raises(snapshots.SnapshotError, match="same path"):
        snapshots.load(tmp_path)


def test_a_default_that_skips_a_newer_snapshot_says_so(tmp_path, caplog):
    registry(tmp_path, OLD, NEW, built=("2026-11-01",))

    with caplog.at_level("WARNING"):
        snapshots.resolve(root=tmp_path, env={})

    assert "2026-12-19" in caplog.text and "has no store" in caplog.text


def test_an_entry_with_a_missing_field_is_refused(tmp_path):
    broken = dict(OLD)
    del broken["corpus"]
    registry(tmp_path, broken)

    with pytest.raises(snapshots.SnapshotError, match="corpus"):
        snapshots.load(tmp_path)


@pytest.mark.parametrize(
    "text", ["{not json", "[]", '{"snapshots": 3}', '{"snapshots": [1]}', "{}"]
)
def test_a_malformed_registry_is_a_snapshot_error_and_not_a_traceback(tmp_path, text):
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "snapshots.json").write_text(text, encoding="utf-8")

    with pytest.raises(snapshots.SnapshotError, match="not a valid registry"):
        snapshots.load(tmp_path)


def test_every_corpus_in_the_real_registry_has_the_name_the_page_will_fetch():
    page_rule = re.compile(r"^corpus(-\d{4}-\d{2}-\d{2})?\.json$")

    for snapshot in snapshots.load():
        assert page_rule.fullmatch(snapshot.corpus.name), snapshot.corpus


def test_the_real_registry_is_valid_and_its_oldest_entry_is_the_pinned_one():
    found = snapshots.load()

    assert [s.date for s in found][0] == snapshots.PINNED
    pinned = found[0]
    assert pinned.id == json.loads(pinned.manifest.read_text(encoding="utf-8"))["snapshot_id"]
    assert pinned.store.name == "advisor.db"


@pytest.mark.parametrize("field", ["id", "date", "raw", "store", "report"])
def test_an_entry_with_a_blank_field_is_refused_and_a_space_does_not_count_as_text(tmp_path, field):
    registry(tmp_path, {**OLD, field: "   "})

    with pytest.raises(snapshots.SnapshotError, match=field):
        snapshots.load(tmp_path)


@pytest.mark.parametrize("date", ["2026-13-01", "2026-02-30", "26-11-01", "2026-1-1", "yesterday"])
def test_a_date_that_is_not_a_real_calendar_day_is_refused_because_order_depends_on_it(
    tmp_path, date
):
    registry(tmp_path, {**OLD, "date": date})

    with pytest.raises(snapshots.SnapshotError, match="date"):
        snapshots.load(tmp_path)


def test_an_id_with_a_space_in_it_is_refused(tmp_path):
    registry(tmp_path, {**OLD, "id": "aaaa aaaa"})

    with pytest.raises(snapshots.SnapshotError, match="id"):
        snapshots.load(tmp_path)


def test_a_build_folder_one_snapshot_makes_may_not_be_another_snapshots_path(tmp_path):
    # A store is built in "<store>.new" and a sample in "<sample>.new", then renamed into place.
    registry(tmp_path, OLD, {**NEW, "raw": OLD["store"] + ".new"})
    with pytest.raises(snapshots.SnapshotError, match="same path"):
        snapshots.load(tmp_path)
    registry(tmp_path, OLD, {**NEW, "manifest": OLD["sample"] + ".new"})
    with pytest.raises(snapshots.SnapshotError, match="same path"):
        snapshots.load(tmp_path)

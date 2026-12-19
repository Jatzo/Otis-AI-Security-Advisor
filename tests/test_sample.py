"""The committed sample: faithful to the snapshot, small, and still covering every case."""

import json
import sqlite3
from contextlib import closing

import pytest

from advisor import snapshots, store
from advisor.ingest import raw, sample

# Every snapshot in the registry that has a committed sample is held to the same rules.
COMMITTED = [s for s in snapshots.load() if s.sample.is_dir()]
assert snapshots.find(snapshots.PINNED) in COMMITTED, "the pinned snapshot has no sample"


@pytest.fixture(params=COMMITTED, ids=lambda s: s.date)
def committed(request):
    return request.param


@pytest.fixture
def manifest(committed):
    return json.loads(committed.manifest.read_text(encoding="utf-8"))


def test_advisory_and_nvd_files_are_byte_for_byte_copies_of_the_snapshot(committed, manifest):
    for source in ("osv", "nvd"):
        paths = raw.record_paths(committed.sample / source)
        assert paths, f"The sample has no {source} records"
        for path in paths:
            assert raw.sha256_of(path) == manifest["sources"][source]["sha256"][path.stem]


def test_the_sample_says_which_snapshot_it_was_drawn_from(committed, manifest):
    chosen = json.loads((committed.sample / "chosen.json").read_text(encoding="utf-8"))

    assert chosen["snapshot_id"] == manifest["snapshot_id"] == committed.id


def test_the_sample_stays_small(committed):
    assert len(raw.record_paths(committed.sample / "osv")) <= 25
    assert sum(p.stat().st_size for p in committed.sample.rglob("*.json")) < 1_000_000


def test_every_nvd_record_the_advisories_name_is_in_the_sample(committed):
    named = set()
    for path in raw.record_paths(committed.sample / "osv"):
        named.update(a for a in raw.read_record(path).get("aliases", []) if a.startswith("CVE-"))

    assert {p.stem for p in raw.record_paths(committed.sample / "nvd")} == named


def test_the_kev_file_holds_only_entries_for_the_sampled_cves(committed):
    catalogue = raw.read_record(committed.sample / "kev" / "known_exploited_vulnerabilities.json")
    sampled = {p.stem for p in raw.record_paths(committed.sample / "nvd")}

    assert {v["cveID"] for v in catalogue["vulnerabilities"]} <= sampled
    assert catalogue["count"] == len(catalogue["vulnerabilities"]) > 0


def test_the_sample_still_meets_every_rule_it_was_picked_by(committed, tmp_path):
    store.build(committed.sample, tmp_path / "sample.db")
    written = json.loads((committed.sample / "chosen.json").read_text(encoding="utf-8"))

    with closing(sqlite3.connect(tmp_path / "sample.db")) as db:
        chosen = sample.choose(db, allow_unmatched=True)

    # The rules were run on the whole snapshot when the sample was drawn. Run again on the sample
    # alone they must pick the same advisory for every rule, or a case has dropped out of it.
    assert chosen == written["chosen_by"]
    # A case the snapshot no longer has is named in the sample, never silently missing.
    assert set(chosen) | set(written.get("unmatched", [])) == set(sample.RULES)


def test_the_pinned_sample_has_no_missing_case(committed):
    if committed.date != snapshots.PINNED:
        pytest.skip("only the pinned snapshot has to meet every rule")
    written = json.loads((committed.sample / "chosen.json").read_text(encoding="utf-8"))

    assert "unmatched" not in written


def test_a_rule_that_nothing_meets_is_an_error_not_a_gap():
    db = sqlite3.connect(":memory:")
    db.executescript(store.SCHEMA)

    with pytest.raises(LookupError, match="would miss it"):
        sample.choose(db)


def test_a_rule_nothing_meets_can_be_allowed_to_drop_out_when_the_caller_says_so():
    db = sqlite3.connect(":memory:")
    db.executescript(store.SCHEMA)

    assert sample.choose(db, allow_unmatched=True) == {}


@pytest.fixture
def snapshot(tmp_path, monkeypatch):
    """A one-advisory snapshot on disk, built into a store, with one rule for picking."""
    advisory = {
        "id": "GHSA-2222-3333-4444",
        "aliases": ["CVE-2020-0001"],
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "pyyaml"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0"}]}
                ],
            }
        ],
    }
    raw.write_record(tmp_path / "raw" / "osv", advisory["id"], advisory)
    raw.write_record(tmp_path / "raw" / "nvd", "CVE-2020-0001", {"id": "CVE-2020-0001"})
    kev = {
        "catalogVersion": "test",
        "count": 2,
        "vulnerabilities": [{"cveID": "CVE-2020-0001"}, {"cveID": "CVE-2019-9999"}],
    }
    raw.write_record(tmp_path / "raw" / "kev", "known_exploited_vulnerabilities", kev)
    store.build(tmp_path / "raw", tmp_path / "advisor.db")
    monkeypatch.setattr(
        sample,
        "RULES",
        {
            "a PyPI advisory": (
                "SELECT MIN(record_id) FROM corpus_affected WHERE ecosystem = ?",
                ("PyPI",),
            )
        },
    )
    return tmp_path


def test_write_sample_copies_records_unchanged_and_cuts_kev_to_the_sampled_cves(snapshot):
    result = sample.write_sample(
        snapshot / "raw", snapshot / "advisor.db", snapshot / "out", "abc123"
    )

    copied = snapshot / "out" / "osv" / "GHSA-2222-3333-4444.json"
    assert copied.read_bytes() == (snapshot / "raw" / "osv" / copied.name).read_bytes()
    catalogue = raw.read_record(snapshot / "out" / "kev" / "known_exploited_vulnerabilities.json")
    assert [v["cveID"] for v in catalogue["vulnerabilities"]] == ["CVE-2020-0001"]
    assert catalogue["count"] == 1
    assert result == {"advisories": 1, "nvd_records": 1, "rules": 1}
    written = json.loads((snapshot / "out" / "chosen.json").read_text(encoding="utf-8"))
    assert written == {
        "snapshot_id": "abc123",
        "chosen_by": {"a PyPI advisory": "GHSA-2222-3333-4444"},
    }


def test_a_failed_write_leaves_the_old_sample_whole(snapshot):
    (snapshot / "out").mkdir()
    (snapshot / "out" / "old.txt").write_text("the previous sample")
    (snapshot / "raw" / "nvd" / "CVE-2020-0001.json").unlink()

    with pytest.raises(FileNotFoundError):
        sample.write_sample(snapshot / "raw", snapshot / "advisor.db", snapshot / "out", "abc123")

    assert (snapshot / "out" / "old.txt").read_text() == "the previous sample"
    assert not (snapshot / "out.new").exists()


def test_an_alias_that_could_escape_the_folder_is_refused(snapshot):
    advisory = raw.read_record(snapshot / "raw" / "osv" / "GHSA-2222-3333-4444.json")
    advisory["aliases"] = ["CVE-2020-1/../../manifest"]
    raw.write_record(snapshot / "raw" / "osv", advisory["id"], advisory)

    with pytest.raises(ValueError, match="unexpected ID"):
        sample.write_sample(snapshot / "raw", snapshot / "advisor.db", snapshot / "out", "abc123")

    assert not (snapshot / "out").exists()


def test_an_allowed_gap_is_written_down_in_the_sample_and_is_otherwise_an_error(
    snapshot, monkeypatch
):
    rules = {
        **sample.RULES,
        "an advisory nobody wrote": ("SELECT MIN(record_id) FROM records WHERE 0", ()),
    }
    monkeypatch.setattr(sample, "RULES", rules)
    args = (snapshot / "raw", snapshot / "advisor.db", snapshot / "out", "abc123")

    with pytest.raises(LookupError, match="would miss it"):
        sample.write_sample(*args)
    assert not (snapshot / "out").exists()
    result = sample.write_sample(*args, allow_unmatched=True)

    written = json.loads((snapshot / "out" / "chosen.json").read_text(encoding="utf-8"))
    assert written["unmatched"] == ["an advisory nobody wrote"]
    assert result["rules"] == 1 and result["unmatched"] == ["an advisory nobody wrote"]

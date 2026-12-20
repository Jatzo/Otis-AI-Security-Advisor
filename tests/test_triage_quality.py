"""The count of advisories the store holds no ranges for, which the store itself cannot show."""

from pathlib import Path

import pytest

from advisor import snapshots
from advisor.ingest import raw
from advisor.triage.errors import DataError
from advisor.triage.quality import advisory_paths, counts_over, quality_for


def unreadable_counts(folder):
    return counts_over(advisory_paths(folder), folder)


def osv(record_id, package, ecosystem="PyPI", ranges=None, versions=None):
    entry = {"package": {"ecosystem": ecosystem, "name": package}}
    if ranges is not None:
        entry["ranges"] = ranges
    if versions is not None:
        entry["versions"] = versions
    return {"id": record_id, "affected": [entry]}


def ecosystem_range(*events):
    return {"type": "ECOSYSTEM", "events": list(events)}


def write(folder, *records):
    for record in records:
        raw.write_record(folder, record["id"], record)
    return folder


def test_an_advisory_with_a_readable_range_is_not_counted(tmp_path):
    folder = write(
        tmp_path,
        osv(
            "GHSA-mmmm-mmmm-mmmm",
            "django",
            ranges=[ecosystem_range({"introduced": "3.0"}, {"fixed": "3.0.5"})],
        ),
    )

    assert unreadable_counts(folder) == {}


@pytest.mark.parametrize(
    "record",
    [
        osv(
            "GHSA-ffff-ffff-ffff",
            "django",
            ranges=[{"type": "GIT", "events": [{"introduced": "abc"}]}],
        ),
        osv("GHSA-gggg-gggg-gggg", "django", versions=["3.0.1", "3.0.2"]),
        osv("GHSA-hhhh-hhhh-hhhh", "django", ranges=[ecosystem_range()]),
        osv("GHSA-jjjj-jjjj-jjjj", "django"),
    ],
    ids=["git only", "versions only", "empty events", "nothing at all"],
)
def test_an_advisory_that_names_a_corpus_package_but_gives_no_range_is_counted(tmp_path, record):
    folder = write(tmp_path, record)

    assert unreadable_counts(folder) == {("PyPI", "django"): 1}


def test_a_package_outside_the_corpus_is_ignored_and_each_advisory_counts_once_per_package(
    tmp_path,
):
    folder = write(
        tmp_path,
        osv("GHSA-mmmm-mmmm-mmmm", "somethingelse", versions=["1.0"]),
        osv(
            "GHSA-ffff-ffff-ffff", "lodash", ecosystem="npm", ranges=[{"type": "GIT", "events": []}]
        ),
        {
            "id": "GHSA-gggg-gggg-gggg",
            "affected": [
                {"package": {"ecosystem": "PyPI", "name": "flask"}, "versions": ["1"]},
                {"package": {"ecosystem": "PyPI", "name": "flask"}, "versions": ["2"]},
            ],
        },
    )

    assert unreadable_counts(folder) == {("npm", "lodash"): 1, ("PyPI", "flask"): 1}


COMMITTED = [s for s in snapshots.load() if (s.sample / "osv").is_dir()]


@pytest.mark.parametrize("snap", COMMITTED, ids=lambda s: s.date)
def test_the_committed_samples_have_no_advisory_the_store_would_lose(snap):
    assert unreadable_counts(snap.sample / "osv") == {}


def test_a_second_entry_with_no_range_is_not_hidden_by_a_sibling_that_has_one(tmp_path):
    record = {
        "id": "GHSA-mmmm-mmmm-mmmm",
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "django"},
                "ranges": [ecosystem_range({"introduced": "3.0"}, {"fixed": "3.0.5"})],
            },
            {"package": {"ecosystem": "PyPI", "name": "django"}, "versions": ["2.0.1"]},
        ],
    }

    assert unreadable_counts(write(tmp_path, record)) == {("PyPI", "django"): 1}


def test_a_listed_version_that_the_ranges_do_not_cover_is_counted_as_unreadable(tmp_path):
    entry = {
        "package": {"ecosystem": "PyPI", "name": "requests"},
        "ranges": [ecosystem_range({"introduced": "0"}, {"fixed": "1.2.0"})],
        "versions": ["1.0", "1.2.3"],  # OSV says 1.2.3 is affected, the ranges say it is fixed
    }

    found = unreadable_counts(write(tmp_path, {"id": "GHSA-ffff-ffff-ffff", "affected": [entry]}))

    assert found == {("PyPI", "requests"): 1}


def test_listed_versions_the_ranges_do_cover_cost_nothing(tmp_path):
    entry = {
        "package": {"ecosystem": "PyPI", "name": "requests"},
        "ranges": [ecosystem_range({"introduced": "0"}, {"fixed": "1.2.0"})],
        "versions": ["1.0", "1.1.9"],
    }

    assert (
        unreadable_counts(write(tmp_path, {"id": "GHSA-ffff-ffff-ffff", "affected": [entry]})) == {}
    )


def test_a_listed_version_that_does_not_parse_is_counted_as_unreadable(tmp_path):
    entry = {
        "package": {"ecosystem": "PyPI", "name": "requests"},
        "ranges": [ecosystem_range({"introduced": "0"}, {"fixed": "1.2.0"})],
        "versions": ["not a version"],
    }

    found = unreadable_counts(write(tmp_path, {"id": "GHSA-ffff-ffff-ffff", "affected": [entry]}))

    assert found == {("PyPI", "requests"): 1}


def test_a_folder_with_no_advisories_is_an_error_and_not_a_clean_count(tmp_path):
    with pytest.raises(ValueError, match="no advisories"):
        unreadable_counts(tmp_path / "missing")
    (tmp_path / "empty").mkdir()
    with pytest.raises(ValueError, match="no advisories"):
        unreadable_counts(tmp_path / "empty")


def test_the_quality_check_reports_how_many_advisories_it_read(tmp_path):
    folder = write(
        tmp_path,
        osv(
            "GHSA-mmmm-mmmm-mmmm",
            "django",
            ranges=[ecosystem_range({"introduced": "0"}, {"fixed": "3"})],
        ),
        osv("GHSA-ffff-ffff-ffff", "django", versions=["1"]),
    )

    found = quality_for("abc123abc123", folder)

    assert found.snapshot_id == "abc123abc123"
    assert dict(found.counts) == {("PyPI", "django"): 1}
    assert set(found.shas) == {"GHSA-mmmm-mmmm-mmmm", "GHSA-ffff-ffff-ffff"}
    assert all(len(sha) == 64 for sha in found.shas.values())


def test_a_folder_of_other_records_is_an_error_too(tmp_path):
    (tmp_path / "kev").mkdir()
    raw.write_record(tmp_path / "kev", "known_exploited_vulnerabilities", {"vulnerabilities": []})

    with pytest.raises(ValueError, match="no advisories"):
        unreadable_counts(tmp_path / "kev")


def test_a_null_versions_list_or_a_range_with_no_type_is_counted_and_does_not_crash(tmp_path):
    folder = write(
        tmp_path,
        {
            "id": "GHSA-mmmm-mmmm-mmmm",
            "affected": [{"package": {"ecosystem": "PyPI", "name": "django"}, "versions": None}],
        },
        {
            "id": "GHSA-ffff-ffff-ffff",
            "affected": [
                {"package": {"ecosystem": "PyPI", "name": "flask"}, "ranges": [{"events": []}]}
            ],
        },
    )

    assert unreadable_counts(folder) == {("PyPI", "django"): 1, ("PyPI", "flask"): 1}


def test_an_entry_that_names_no_package_is_skipped_and_never_stops_the_count(tmp_path):
    record = {"id": "GHSA-ffff-ffff-ffff", "affected": ["not an entry", {"package": "django"}]}

    assert unreadable_counts(write(tmp_path, record)) == {}


def test_a_package_name_that_is_not_text_is_skipped_and_never_stops_the_count(tmp_path):
    record = {
        "id": "GHSA-ffff-ffff-ffff",
        "affected": [{"package": {"ecosystem": "PyPI", "name": ["django"]}}],
    }

    assert unreadable_counts(write(tmp_path, record)) == {}


@pytest.mark.parametrize("record", [{"id": "GHSA-ffff-ffff-ffff", "affected": None}])
def test_an_advisory_whose_affected_list_is_missing_or_null_counts_nothing(tmp_path, record):
    assert unreadable_counts(write(tmp_path, record)) == {}


def test_a_range_that_is_not_an_object_leaves_the_advisory_counted_as_unreadable(tmp_path):
    entry = {"package": {"ecosystem": "PyPI", "name": "django"}, "ranges": ["not a range"]}

    found = unreadable_counts(write(tmp_path, {"id": "GHSA-ffff-ffff-ffff", "affected": [entry]}))

    assert found == {("PyPI", "django"): 1}


def test_an_advisory_file_that_is_not_json_is_named_in_the_error(tmp_path):
    (tmp_path / "GHSA-ffff-ffff-ffff.json").write_text("{not json", encoding="utf-8")

    with pytest.raises(DataError, match="GHSA-ffff-ffff-ffff.json"):
        unreadable_counts(tmp_path)


def test_a_range_with_a_type_that_cannot_be_a_key_is_named_in_the_error_and_no_crash(tmp_path):
    entry = {
        "package": {"ecosystem": "PyPI", "name": "django"},
        "ranges": [{"type": ["x"], "events": [{"introduced": "0"}, {"fixed": "1"}]}],
    }
    write(tmp_path, {"id": "GHSA-ffff-ffff-ffff", "affected": [entry]})

    with pytest.raises(DataError, match="GHSA-ffff-ffff-ffff.json"):
        unreadable_counts(tmp_path)


def test_the_hash_and_the_counts_come_from_the_same_read_of_each_file(tmp_path, monkeypatch):
    write(tmp_path, {"id": "GHSA-ffff-ffff-ffff", "affected": []})
    reads = []
    original = Path.read_bytes

    def counting(self):
        reads.append(self.name)
        return original(self)

    monkeypatch.setattr(Path, "read_bytes", counting)
    monkeypatch.setattr(raw, "read_record", lambda path: reads.append("read_record"))

    quality_for("abc123abc123", tmp_path)

    assert reads == ["GHSA-ffff-ffff-ffff.json"]


def test_a_version_that_is_not_text_leaves_the_advisory_counted_as_unreadable_and_no_crash(
    tmp_path,
):
    entry = {
        "package": {"ecosystem": "PyPI", "name": "django"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2"}]}],
        "versions": [1.0],
    }

    found = unreadable_counts(write(tmp_path, {"id": "GHSA-ffff-ffff-ffff", "affected": [entry]}))

    assert found == {("PyPI", "django"): 1}

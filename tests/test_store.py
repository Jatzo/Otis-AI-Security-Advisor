"""Building the store from a small synthetic snapshot."""

import sqlite3

import pytest

from advisor import store
from advisor.ingest import raw

GHSA_RECORD = {
    "id": "GHSA-2222-3333-4444",
    # Two CVE IDs, as GHSA-j7hp-h8jx-5ppr has; KEV lists only the second.
    "aliases": ["CVE-2020-0001", "CVE-2020-0002", "PYSEC-2020-1"],
    "summary": "Example deserialisation flaw",
    "details": "Loading untrusted input runs code.",
    "published": "2021-04-08T19:24:04Z",
    "database_specific": {"severity": "CRITICAL"},
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "pyyaml"},
            "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "5.1"}, {"fixed": "5.2"}]},
                {"type": "GIT", "events": [{"introduced": "abc123"}]},
            ],
        }
    ],
}

NVD_RECORD = {
    "id": "CVE-2020-0001",
    "vulnStatus": "Analyzed",
    "descriptions": [{"lang": "en", "value": "NVD's description."}],
    "metrics": {
        "cvssMetricV31": [
            {
                "type": "Secondary",
                "cvssData": {"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
            },
            {
                "type": "Primary",
                "cvssData": {"vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"},
            },
        ]
    },
    "configurations": [
        {
            "nodes": [
                {
                    "cpeMatch": [
                        {
                            "criteria": "cpe:2.3:a:pyyaml:pyyaml:*:*:*:*:*:*:*:*",
                            "vulnerable": True,
                            "versionEndExcluding": "5.2",
                        }
                    ]
                }
            ]
        }
    ],
}

KEV_CATALOGUE = {
    "catalogVersion": "2026.10.30",
    "vulnerabilities": [
        {"cveID": "CVE-2020-0002", "vendorProject": "Example", "dateAdded": "2022-01-01"}
    ],
}


@pytest.fixture
def db(tmp_path):
    raw.write_record(tmp_path / "raw" / "osv", GHSA_RECORD["id"], GHSA_RECORD)
    raw.write_record(tmp_path / "raw" / "nvd", NVD_RECORD["id"], NVD_RECORD)
    raw.write_record(
        tmp_path / "raw" / "nvd", "CVE-2099-9999", {"id": "CVE-2099-9999", "notInNvd": True}
    )
    raw.write_record(tmp_path / "raw" / "kev", "known_exploited_vulnerabilities", KEV_CATALOGUE)
    counts = store.build(tmp_path / "raw", tmp_path / "advisor.db")
    connection = sqlite3.connect(tmp_path / "advisor.db")
    yield counts, connection
    connection.close()


def test_each_source_keeps_its_own_row_for_the_same_cve(db):
    counts, connection = db
    rows = connection.execute(
        "SELECT source, cvss3_score FROM records JOIN record_cves USING (record_id)"
        " WHERE cve_id = 'CVE-2020-0001' ORDER BY source"
    ).fetchall()

    assert rows == [("ghsa", 9.8), ("nvd", 8.1)]  # the sources disagree, and both are kept
    assert counts["records"] == 2  # a CVE NVD does not know adds no row


def test_nvd_uses_its_own_primary_score_not_the_reporters(db):
    _, connection = db
    vector = connection.execute("SELECT cvss3_vector FROM records WHERE source = 'nvd'").fetchone()[
        0
    ]

    assert "AC:H" in vector


def test_affected_ranges_skip_git_commits(db):
    _, connection = db
    rows = connection.execute(
        "SELECT package, range_type, introduced, fixed FROM affected"
    ).fetchall()

    assert rows == [("pyyaml", "ECOSYSTEM", "5.1", "5.2")]


def test_kev_and_cpe_rows_load(db):
    counts, _ = db
    assert counts["kev"] == 1
    assert counts["cpe_matches"] == 1


@pytest.mark.parametrize(
    ("events", "expected"),
    [
        ([{"introduced": "0"}, {"fixed": "1.0"}], [("0", "1.0", None)]),
        ([{"introduced": "2.0"}], [("2.0", None, None)]),
        ([{"introduced": "1.0"}, {"last_affected": "1.4"}], [("1.0", None, "1.4")]),
        (
            [{"introduced": "1.0"}, {"fixed": "1.2"}, {"introduced": "2.0"}, {"fixed": "2.1"}],
            [("1.0", "1.2", None), ("2.0", "2.1", None)],
        ),
        (
            [{"introduced": "1.0"}, {"introduced": "2.0"}, {"fixed": "2.1"}],
            [("1.0", None, None), ("2.0", "2.1", None)],
        ),
        (
            [{"introduced": "1.0"}, {"introduced": "2.0"}],
            [("1.0", None, None), ("2.0", None, None)],
        ),
    ],
    ids=[
        "closed",
        "still-open",
        "last-affected",
        "two-spans",
        "open-span-then-closed-span",
        "two-open-spans",
    ],
)
def test_osv_events_become_affected_spans(events, expected):
    assert store.spans(events) == expected


def test_an_advisory_joins_to_kev_through_any_of_its_cve_ids(db):
    _, connection = db
    rows = connection.execute(
        "SELECT record_id, kev.cve_id FROM record_cves JOIN kev USING (cve_id)"
    ).fetchall()

    assert rows == [("GHSA-2222-3333-4444", "CVE-2020-0002")]


def test_a_store_opened_read_only_can_be_read_and_cannot_be_written(tmp_path):
    path = tmp_path / "advisor.db"
    writer = sqlite3.connect(path)
    writer.execute("CREATE TABLE things (name TEXT)")
    writer.execute("INSERT INTO things VALUES ('a')")
    writer.commit()
    writer.close()

    db = store.open_readonly(path)

    assert db.execute("SELECT name FROM things").fetchall() == [("a",)]
    with pytest.raises(sqlite3.OperationalError):
        db.execute("INSERT INTO things VALUES ('b')")
    db.close()


def test_opening_a_store_that_is_not_there_is_an_error_and_does_not_create_one(tmp_path):
    with pytest.raises(sqlite3.OperationalError):
        store.open_readonly(tmp_path / "missing.db")

    assert not (tmp_path / "missing.db").exists()


def test_a_path_with_a_hash_or_a_percent_sign_opens_that_file(tmp_path):
    folder = tmp_path / "a b#c%20d"
    folder.mkdir()
    writer = sqlite3.connect(folder / "advisor.db")
    writer.execute("CREATE TABLE things (name TEXT)")
    writer.commit()
    writer.close()

    db = store.open_readonly(folder / "advisor.db")

    assert db.execute("SELECT COUNT(*) FROM things").fetchone() == (0,)
    db.close()


def test_a_build_that_fails_part_way_leaves_the_previous_store_whole(tmp_path, monkeypatch):
    path = tmp_path / "advisor.db"
    writer = sqlite3.connect(path)
    writer.execute("CREATE TABLE previous (name TEXT)")
    writer.execute("INSERT INTO previous VALUES ('kept')")
    writer.commit()
    writer.close()
    (tmp_path / "raw" / "osv").mkdir(parents=True)
    monkeypatch.setattr(store.raw, "record_paths", lambda folder: [folder / "GHSA-bad.json"])

    def broken(path):
        raise ValueError("a bad record")

    monkeypatch.setattr(store.raw, "read_record", broken)
    monkeypatch.setattr(store.raw, "sha256_of", lambda path: "0")

    with pytest.raises(ValueError, match="a bad record"):
        store.build(tmp_path / "raw", path)

    kept = sqlite3.connect(path)
    assert kept.execute("SELECT name FROM previous").fetchall() == [("kept",)]
    kept.close()
    assert not (tmp_path / "advisor.db.new").exists()

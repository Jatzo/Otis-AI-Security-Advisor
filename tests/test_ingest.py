"""Fetchers, run against a stand-in for the network. Records here are synthetic."""

import itertools
import json
import sqlite3
from pathlib import Path

import pytest

from advisor import snapshots
from advisor.ingest import nvd, osv, raw
from advisor.packages import PACKAGES, Package


def ghsa(record_id, *aliases):
    return {"id": record_id, "aliases": list(aliases)}


def test_a_package_query_keeps_only_github_advisories_and_follows_every_page():
    pages = [
        {"vulns": [ghsa("GHSA-aaaa"), ghsa("PYSEC-2020-1")], "next_page_token": "p2"},
        {"vulns": [ghsa("GHSA-bbbb"), ghsa("MAL-2026-1")]},
    ]
    bodies = []

    def fake_fetch(url, body):
        bodies.append(body)
        return pages[len(bodies) - 1]

    records = osv.query_package(Package("PyPI", "pyyaml"), fake_fetch)

    assert [r["id"] for r in records] == ["GHSA-aaaa", "GHSA-bbbb"]
    assert bodies[1]["page_token"] == "p2"


def test_a_refetch_removes_advisories_that_upstream_no_longer_lists(tmp_path):
    raw.write_record(tmp_path, "GHSA-2222-2222-2222", ghsa("GHSA-2222-2222-2222"))

    counts = osv.fetch_all(tmp_path, lambda url, body: {"vulns": [ghsa("GHSA-3333-3333-3333")]})

    assert [p.stem for p in raw.record_paths(tmp_path)] == ["GHSA-3333-3333-3333"]
    assert len(counts) == len(PACKAGES)


def test_nvd_is_asked_only_for_cves_the_advisories_name(tmp_path):
    raw.write_record(
        tmp_path, "GHSA-4444-4444-4444", ghsa("GHSA-4444-4444-4444", "CVE-2020-1001", "PYSEC-1")
    )
    raw.write_record(
        tmp_path,
        "GHSA-5555-5555-5555",
        ghsa("GHSA-5555-5555-5555", "CVE-2020-1001", "CVE-2021-2002"),
    )

    assert osv.cve_ids(tmp_path) == ["CVE-2020-1001", "CVE-2021-2002"]


def test_nvd_fetch_resumes_and_records_cves_nvd_does_not_know(tmp_path):
    raw.write_record(tmp_path, "CVE-2020-1001", {"id": "CVE-2020-1001"})
    asked = []

    def fake_fetch(url, headers):
        asked.append(url)
        if url.endswith("CVE-2021-2002"):
            return {"vulnerabilities": [{"cve": {"id": "CVE-2021-2002"}}]}
        return {"vulnerabilities": []}

    result = nvd.fetch_cves(
        ["CVE-2020-1001", "CVE-2021-2002", "CVE-2099-9999"],
        tmp_path,
        fake_fetch,
        api_key="",
        sleep=lambda seconds: None,
    )

    assert len(asked) == 2  # the CVE already on disk is not asked for again
    assert result == {"fetched": 2, "already_on_disk": 1, "not_in_nvd": 1}
    assert raw.read_record(tmp_path / "CVE-2099-9999.json") == {
        "id": "CVE-2099-9999",
        "notInNvd": True,
    }


def test_a_cve_nvd_did_not_know_is_asked_for_again_only_when_that_is_requested(tmp_path):
    raw.write_record(tmp_path, "CVE-2026-1001", {"id": "CVE-2026-1001", "notInNvd": True})
    raw.write_record(tmp_path, "CVE-2026-1002", {"id": "CVE-2026-1002"})
    asked = []

    def fake_fetch(url, headers):
        asked.append(url)
        return {"vulnerabilities": [{"cve": {"id": url.rsplit("=", 1)[1], "now": "known"}}]}

    quiet = {"api_key": "", "sleep": lambda seconds: None}
    kept = nvd.fetch_cves(["CVE-2026-1001", "CVE-2026-1002"], tmp_path, fake_fetch, **quiet)
    assert asked == []  # the default never asks again, so a refresh cannot change the snapshot
    assert kept["already_on_disk"] == 2

    again = nvd.fetch_cves(
        ["CVE-2026-1001", "CVE-2026-1002"], tmp_path, fake_fetch, refetch_missing=True, **quiet
    )
    assert [url.rsplit("=", 1)[1] for url in asked] == ["CVE-2026-1001"]  # only the placeholder
    assert again == {"fetched": 1, "already_on_disk": 1, "not_in_nvd": 0}
    assert raw.read_record(tmp_path / "CVE-2026-1001.json")["now"] == "known"
    assert "now" not in raw.read_record(tmp_path / "CVE-2026-1002.json")


@pytest.fixture
def cli(tmp_path, monkeypatch):
    """The command line, with every folder it reads or writes inside the test's own folder, so a
    step that ran for real could never touch the repository's data or docs."""
    from advisor.ingest import __main__ as module

    (tmp_path / "raw").mkdir()
    monkeypatch.setattr(module, "RAW", tmp_path / "raw")
    monkeypatch.setattr(module, "DATA", tmp_path)
    monkeypatch.setattr(module, "DOCS", tmp_path)
    return module


def test_the_refetch_flag_is_refused_with_any_step_but_nvd(cli, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["advisor.ingest", "build", "--refetch-missing"])
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    assert stopped.value.code == 2
    assert "goes with the nvd step" in capsys.readouterr().err
    assert not (tmp_path / "advisor.db").exists()


@pytest.mark.parametrize(("flags", "expected"), [([], False), (["--refetch-missing"], True)])
def test_the_refetch_flag_reaches_the_nvd_fetch_and_is_off_without_it(
    cli, monkeypatch, capsys, flags, expected
):
    asked = []

    def fake_fetch_cves(cve_ids, directory, **options):
        asked.append((cve_ids, directory.name, options))
        return {"fetched": 0}

    monkeypatch.setattr(cli.osv, "cve_ids", lambda directory: ["CVE-2020-1001"])
    monkeypatch.setattr(cli.nvd, "fetch_cves", fake_fetch_cves)
    monkeypatch.setattr("sys.argv", ["advisor.ingest", "nvd", *flags])

    cli.main()

    assert asked == [(["CVE-2020-1001"], "nvd", {"refetch_missing": expected})]
    assert json.loads(capsys.readouterr().out) == {"fetched": 0}


def test_the_manifest_hashes_each_record_and_skips_the_fetch_log(tmp_path):
    path = raw.write_record(tmp_path / "osv", "GHSA-4444-4444-4444", ghsa("GHSA-4444-4444-4444"))
    raw.log_fetch(tmp_path / "osv", "test source", "https://example.invalid")

    manifest = raw.build_manifest(tmp_path)

    source = manifest["sources"]["osv"]
    assert source["records"] == 1
    assert source["sha256"] == {"GHSA-4444-4444-4444": raw.sha256_of(path)}
    assert source["endpoint"] == "https://example.invalid"


def test_the_snapshot_id_follows_the_records_and_ignores_when_they_were_fetched(
    tmp_path, monkeypatch
):
    # The clock has one-second resolution, so two fetches in a test would usually share a time.
    ticks = itertools.count(1)
    monkeypatch.setattr(raw, "now", lambda: f"2026-11-{next(ticks):02d}T00:00:00Z")
    raw.write_record(tmp_path / "osv", "GHSA-4444-4444-4444", ghsa("GHSA-4444-4444-4444"))
    raw.log_fetch(tmp_path / "osv", "test source", "https://example.invalid")
    first_log = (tmp_path / "osv" / raw.FETCH_LOG).read_text(encoding="utf-8")
    first = raw.build_manifest(tmp_path)["snapshot_id"]

    raw.log_fetch(tmp_path / "osv", "test source", "https://example.invalid")  # a later resume
    assert (tmp_path / "osv" / raw.FETCH_LOG).read_text(encoding="utf-8") != first_log
    assert raw.build_manifest(tmp_path)["snapshot_id"] == first

    raw.write_record(tmp_path / "osv", "GHSA-4444-4444-4444", ghsa("GHSA-4444-4444-4444", "x"))
    assert raw.build_manifest(tmp_path)["snapshot_id"] != first


def test_the_same_record_always_writes_the_same_bytes(tmp_path):
    first = raw.write_record(tmp_path / "a", "CVE-2020-1001", {"b": 1, "a": [2, 3]})
    second = raw.write_record(tmp_path / "b", "CVE-2020-1001", json.loads('{"a": [2, 3], "b": 1}'))

    assert raw.sha256_of(first) == raw.sha256_of(second)


@pytest.mark.parametrize(
    "record_id", ["GHSA-../../../src/advisor/store", "CVE-2020-1/../x", "../GHSA-aaaa", "x"]
)
def test_a_record_id_that_could_escape_the_folder_is_refused(tmp_path, record_id):
    with pytest.raises(ValueError, match="unexpected ID"):
        raw.write_record(tmp_path, record_id, {})

    assert list(tmp_path.iterdir()) == []


def test_a_fetch_that_fails_part_way_leaves_the_old_snapshot_whole(tmp_path):
    raw.write_record(tmp_path, "GHSA-2222-3333-4444", ghsa("GHSA-2222-3333-4444"))
    calls = []

    def fails_on_the_third_package(url, body):
        calls.append(body)
        if len(calls) == 3:
            raise TimeoutError("network dropped")
        return {"vulns": [ghsa("GHSA-5555-6666-7777")]}

    with pytest.raises(TimeoutError):
        osv.fetch_all(tmp_path, fails_on_the_third_package)

    assert [p.stem for p in raw.record_paths(tmp_path)] == ["GHSA-2222-3333-4444"]


def test_a_fetch_with_a_bad_id_changes_nothing_on_disk(tmp_path):
    raw.write_record(tmp_path, "GHSA-2222-3333-4444", ghsa("GHSA-2222-3333-4444"))

    with pytest.raises(ValueError, match="unexpected advisory IDs"):
        osv.fetch_all(tmp_path, lambda url, body: {"vulns": [ghsa("GHSA-../../escape")]})

    assert [p.stem for p in raw.record_paths(tmp_path)] == ["GHSA-2222-3333-4444"]


@pytest.fixture
def windows_text_files(monkeypatch):
    """Text files written the way Windows writes them: a write that leaves the line ending to the
    platform turns every newline into CRLF. Linux would not, so this makes the same fault show
    on every machine instead of only the one a developer happens to use."""
    real_write_text = Path.write_text

    def write_text(self, data, encoding=None, errors=None, newline=None):
        if newline is None:
            data = data.replace("\n", "\r\n")
        return real_write_text(self, data, encoding=encoding, errors=errors, newline="")

    monkeypatch.setattr(Path, "write_text", write_text)


def test_that_the_windows_stand_in_turns_a_platform_default_into_crlf(tmp_path, windows_text_files):
    plain = tmp_path / "plain.txt"
    plain.write_text("a\nb\n", encoding="utf-8")
    explicit = tmp_path / "explicit.txt"
    explicit.write_text("a\nb\n", encoding="utf-8", newline="\n")

    assert plain.read_bytes() == b"a\r\nb\r\n"
    assert explicit.read_bytes() == b"a\nb\n"


def test_records_and_fetch_logs_are_written_with_unix_line_endings(tmp_path, windows_text_files):
    # CRLF on Windows would make the same record hash differently once git normalises it.
    path = raw.write_record(tmp_path, "CVE-2020-1001", {"a": [1, 2]})
    raw.log_fetch(tmp_path, "test source", "https://example.invalid")

    assert b"\r" not in path.read_bytes()
    assert b"\r" not in (tmp_path / raw.FETCH_LOG).read_bytes()


def test_every_file_ends_with_a_newline_so_the_pre_commit_fixer_changes_nothing(tmp_path):
    # The end-of-file fixer appends one when it is missing, which would change the bytes
    # the manifest hashed.
    path = raw.write_record(tmp_path, "CVE-2020-1001", {"a": 1})
    raw.log_fetch(tmp_path, "test source", "https://example.invalid")

    assert path.read_bytes().endswith(b"\n")
    assert (tmp_path / raw.FETCH_LOG).read_bytes().endswith(b"\n")


@pytest.mark.parametrize("step", ["sample", "report"])
def test_a_step_that_reads_the_store_does_not_create_one_when_it_is_missing(
    cli, monkeypatch, tmp_path, step
):
    monkeypatch.setattr("sys.argv", ["advisor.ingest", step])

    with pytest.raises(sqlite3.OperationalError):
        cli.main()

    assert not (tmp_path / "advisor.db").exists()


@pytest.fixture
def two_snapshots(cli, tmp_path, monkeypatch):
    """A registry of two snapshots inside the test's folder, so --snapshot has something to name."""
    (tmp_path / "data").mkdir()
    (tmp_path / "docs").mkdir()
    entry = {
        "raw": "data/raw-new",
        "manifest": "data/snap/manifest.json",
        "store": "data/advisor-new.db",
        "releases": "data/releases-new",
        "corpus": "docs/demo/corpus-new.json",
        "sample": "data/snap/sample",
        "report": "docs/report-new.md",
    }
    registry = {"snapshots": [{"id": "newidnewid00", "date": "2026-12-19", **entry}]}
    (tmp_path / "data" / "snapshots.json").write_text(json.dumps(registry), encoding="utf-8")
    monkeypatch.setattr(cli, "SNAPSHOT_ROOT", tmp_path)
    return tmp_path


def run(cli, monkeypatch, *argv):
    monkeypatch.setattr("sys.argv", ["advisor.ingest", *argv])
    cli.main()


def test_a_named_snapshot_is_fetched_into_its_own_folders(cli, two_snapshots, monkeypatch, capsys):
    seen = {}
    monkeypatch.setattr(cli.osv, "fetch_all", lambda d: seen.setdefault("osv", d) and {})
    monkeypatch.setattr(cli.kev, "fetch", lambda d: seen.setdefault("kev", d) and {})
    monkeypatch.setattr(cli.releases, "fetch_all", lambda d: seen.setdefault("releases", d) and {})
    monkeypatch.setattr(cli.osv, "cve_ids", lambda d: seen.setdefault("ids_from", d) and [])
    monkeypatch.setattr(cli.nvd, "fetch_cves", lambda ids, d, **o: seen.setdefault("nvd", d) and {})

    for step in ("osv", "kev", "nvd", "releases"):
        run(cli, monkeypatch, step, "--snapshot", "2026-12-19")

    assert seen == {
        "osv": two_snapshots / "data" / "raw-new" / "osv",
        "kev": two_snapshots / "data" / "raw-new" / "kev",
        "releases": two_snapshots / "data" / "releases-new",
        "ids_from": two_snapshots / "data" / "raw-new" / "osv",
        "nvd": two_snapshots / "data" / "raw-new" / "nvd",
    }
    capsys.readouterr()


def test_a_named_snapshot_builds_and_names_its_own_store_and_manifest(
    cli, two_snapshots, monkeypatch, capsys
):
    raw.write_record(two_snapshots / "data" / "raw-new" / "osv", "GHSA-4444-4444-4444", {"id": "x"})
    built = {}
    monkeypatch.setattr(cli.store, "build", lambda r, db: built.update(raw=r, db=db) or {})

    run(cli, monkeypatch, "manifest", "--snapshot", "newidnewid00")
    run(cli, monkeypatch, "build", "--snapshot", "newidnewid00")

    written = json.loads(
        (two_snapshots / "data" / "snap" / "manifest.json").read_text(encoding="utf-8")
    )
    assert written["sources"]["osv"]["records"] == 1
    assert built == {
        "raw": two_snapshots / "data" / "raw-new",
        "db": two_snapshots / "data" / "advisor-new.db",
    }
    assert not (
        two_snapshots / "data" / "manifest.json"
    ).exists()  # the pinned manifest is not touched
    capsys.readouterr()


def test_a_named_snapshot_writes_its_sample_and_report_to_its_own_paths(
    cli, two_snapshots, monkeypatch, capsys
):
    raw.write_record(two_snapshots / "data" / "raw-new" / "osv", "GHSA-4444-4444-4444", {"id": "x"})
    sampled = {}
    monkeypatch.setattr(
        cli.sample,
        "write_sample",
        lambda r, db, out, snap, allow: (
            sampled.update(raw=r, out=out, db=db, allow=allow, snap=snap) or {}
        ),
    )
    monkeypatch.setattr(cli.store, "open_readonly", lambda path: sqlite3.connect(":memory:"))
    monkeypatch.setattr(cli.report, "render", lambda db, snapshot: f"report for {snapshot}")

    run(cli, monkeypatch, "sample", "--snapshot", "2026-12-19", "--allow-unmatched")
    capsys.readouterr()
    run(cli, monkeypatch, "report", "--snapshot", "2026-12-19")
    printed = json.loads(capsys.readouterr().out)

    assert sampled["out"] == two_snapshots / "data" / "snap" / "sample"
    assert sampled["db"] == two_snapshots / "data" / "advisor-new.db"
    assert sampled["allow"] is True
    assert sampled["snap"] == raw.build_manifest(two_snapshots / "data" / "raw-new")["snapshot_id"]
    assert (two_snapshots / "docs" / "report-new.md").read_text(encoding="utf-8") == (
        f"report for {sampled['snap']}"
    )
    assert not (two_snapshots / "data-report.md").exists()
    assert printed["written"] == "docs/report-new.md"  # never the local folder's full path


def test_an_unknown_snapshot_name_stops_the_command_and_writes_nothing(
    cli, two_snapshots, monkeypatch, capsys
):
    with pytest.raises(SystemExit) as stopped:
        run(cli, monkeypatch, "build", "--snapshot", "2027-01-01")

    assert stopped.value.code == 2
    assert "No snapshot named" in capsys.readouterr().err
    assert not (two_snapshots / "advisor.db").exists()


def test_allow_unmatched_is_refused_with_any_step_but_sample(cli, monkeypatch, capsys):
    with pytest.raises(SystemExit) as stopped:
        run(cli, monkeypatch, "build", "--allow-unmatched")

    assert stopped.value.code == 2
    assert "goes with the sample step" in capsys.readouterr().err


def test_the_default_paths_are_the_pinned_snapshots_paths_in_the_registry():
    from advisor.ingest import __main__ as module

    pinned = snapshots.find(snapshots.PINNED)
    default = module.where(None)

    assert default.raw.resolve() == pinned.raw.resolve()
    assert default.manifest.resolve() == pinned.manifest.resolve()
    assert default.store.resolve() == pinned.store.resolve()
    assert default.releases.resolve() == pinned.releases.resolve()
    assert default.sample.resolve() == pinned.sample.resolve()
    assert default.report.resolve() == pinned.report.resolve()


def test_the_pinned_snapshots_sample_may_not_drop_a_case(cli, two_snapshots, monkeypatch, capsys):
    with pytest.raises(SystemExit) as stopped:
        run(cli, monkeypatch, "sample", "--allow-unmatched")
    assert stopped.value.code == 2
    assert "has to meet every rule" in capsys.readouterr().err

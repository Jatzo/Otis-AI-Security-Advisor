"""The command line: errors are one plain line and exit 2, and a real run on the real store gives
a report that says which snapshot it used."""

import json
import sqlite3

import pytest
from triage_world import log_world

from advisor import snapshots
from advisor.triage import __main__ as module
from advisor.triage.__main__ import main
from advisor.triage.errors import DataError
from advisor.triage.log import SCHEMA_VERSION, Event, append

PROJECT = 'exposure = "open"\nimportance = "high"\n'


@pytest.fixture
def files(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "django==3.0.4\npyyaml==5.1\nnumpy==1.26.4\n", "utf-8"
    )
    (tmp_path / "project.toml").write_text(PROJECT, encoding="utf-8")
    return tmp_path


@pytest.fixture
def tiny(files, monkeypatch):
    """A small snapshot of its own in tmp_path, so these tests need none of the real data."""
    folder = files / "snap"
    folder.mkdir()
    target = sqlite3.connect(folder / "advisor.db")
    log_world().db.backup(target)
    target.close()
    (folder / "manifest.json").write_text(
        json.dumps({"sources": {"kev": {"fetched_at": "2026-12-19T09:00:00Z"}}}), encoding="utf-8"
    )
    here = folder / "x"
    snap = snapshots.Snapshot(
        "abc123abc123",
        "2026-12-19",
        folder / "raw",
        folder / "manifest.json",
        folder / "advisor.db",
        here,
        here,
        here,
        here,
    )
    monkeypatch.setattr(snapshots, "resolve", lambda name=None: snap)
    monkeypatch.setattr(snapshots, "load", lambda *a, **k: [snap])
    return snap


def run(files, *extra, requirements="requirements.txt", project="project.toml"):
    return main(
        [
            "run",
            "--requirements",
            str(files / requirements),
            "--project",
            str(files / project),
            *extra,
        ]
    )


def test_a_missing_requirements_file_is_one_plain_line_and_exit_2(files, capsys):
    assert run(files, requirements="nope.txt") == 2

    assert "no file" in capsys.readouterr().err


def test_a_bad_project_file_is_one_plain_line_and_exit_2(files, capsys):
    (files / "project.toml").write_text('exposure = "public"\n', encoding="utf-8")

    assert run(files) == 2
    assert "exposure" in capsys.readouterr().err


def test_an_empty_requirements_file_is_exit_2_and_never_an_empty_report(files, capsys):
    (files / "requirements.txt").write_text("# nothing here\n", encoding="utf-8")

    assert run(files) == 2
    assert "no dependencies" in capsys.readouterr().err


def test_an_unknown_snapshot_is_exit_2_and_names_the_ones_there_are(files, capsys):
    assert run(files, "--snapshot", "2020-01-01") == 2

    assert "No snapshot named" in capsys.readouterr().err


def test_a_clock_with_no_time_zone_is_refused(files, capsys):
    assert run(files, "--as-of", "2026-12-19T12:00:00") == 2

    assert "time zone" in capsys.readouterr().err


def have_pinned_data():
    pinned = snapshots.find(snapshots.PINNED)
    return pinned.store.is_file() and (pinned.raw / "osv").is_dir()


@pytest.mark.skipif(not have_pinned_data(), reason="the pinned snapshot's store is not here")
def test_a_real_run_on_the_pinned_snapshot_says_which_snapshot_and_ranks_the_findings(
    files, capsys
):
    code = run(
        files, "--snapshot", snapshots.PINNED, "--as-of", "2026-12-19T12:00:00+00:00", "--json"
    )

    report = json.loads(capsys.readouterr().out)
    assert code == 0
    assert report["banner"]["snapshot"]["date"] == snapshots.PINNED
    assert report["banner"]["unreadable_advisories"] == 0
    assert {f["package"] for f in report["findings"]} == {"django", "pyyaml"}
    assert [f["decision"] for f in report["findings"]][0] == "Act"  # open, critical django flaws
    assert report["not_covered"][0]["name"] == "numpy"
    assert all("inputs" in f and f["table_version"] for f in report["findings"])


@pytest.mark.skipif(not have_pinned_data(), reason="the pinned snapshot's store is not here")
def test_the_text_form_prints_the_banner_first(files, capsys):
    assert run(files, "--snapshot", snapshots.PINNED, "--as-of", "2026-12-19T12:00:00+00:00") == 0

    first = capsys.readouterr().out.splitlines()[0]
    assert first.startswith(f"Snapshot {snapshots.PINNED}")


def test_a_missing_manifest_is_exit_2_and_one_plain_line(files, capsys, tiny):
    tiny.manifest.unlink()

    assert run(files) == 2
    assert "manifest" in capsys.readouterr().err


def test_a_manifest_with_the_wrong_shape_is_exit_2_and_one_plain_line(files, capsys, tiny):
    tiny.manifest.write_text('{"sources": []}', encoding="utf-8")

    assert run(files) == 2
    assert "manifest" in capsys.readouterr().err


def test_a_project_file_that_cannot_be_opened_is_exit_2_and_one_plain_line(files, capsys):
    (files / "folder.toml").mkdir()

    assert run(files, project="folder.toml") == 2
    assert capsys.readouterr().err.count("\n") == 1


@pytest.mark.parametrize("fetched", ["20261219", '"2026-12-19 T09"', "[1]"])
def test_a_manifest_with_a_bad_fetch_time_is_exit_2_and_one_plain_line(
    files, capsys, tiny, fetched
):
    tiny.manifest.write_text(
        '{"sources": {"kev": {"fetched_at": ' + fetched + "}}}", encoding="utf-8"
    )

    assert run(files) == 2
    assert "manifest" in capsys.readouterr().err


def test_a_character_the_console_cannot_encode_is_replaced_and_never_a_traceback(
    files, tiny, monkeypatch
):
    import io

    (files / "requirements.txt").write_text(
        "django==3.0.4\n--index-url https://ex\u2192mple.org\n", "utf-8"
    )
    console = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    monkeypatch.setattr("sys.stdout", console)

    assert run(files) == 0

    console.flush()
    assert b"ex?mple.org" in console.buffer.getvalue()


NAMED = 'name = "shop"\n' + PROJECT


def test_a_run_with_a_log_needs_a_named_project_and_writes_nothing_without_one(files, capsys):
    log = files / "triage.jsonl"

    assert run(files, "--log", str(log)) == 2

    assert "name" in capsys.readouterr().err
    assert not log.exists()


def test_a_run_with_a_log_appends_events_and_a_repeat_run_adds_none(files, capsys, tiny):
    (files / "project.toml").write_text(NAMED, encoding="utf-8")
    log = files / "triage.jsonl"

    assert run(files, "--log", str(log)) == 0
    first = log.read_text("utf-8")
    assert run(files, "--log", str(log)) == 0

    assert first.count("\n") > 0
    assert log.read_text("utf-8") == first
    assert "events added" in capsys.readouterr().err


def test_a_log_that_cannot_be_read_is_exit_2_and_one_plain_line(files, capsys, tiny):
    (files / "project.toml").write_text(NAMED, encoding="utf-8")
    (files / "triage.jsonl").write_text("{not json\n", encoding="utf-8")

    assert run(files, "--log", str(files / "triage.jsonl")) == 2
    assert "line 1" in capsys.readouterr().err


def report(*argv):
    return main(["report", *argv])


def test_the_report_command_shows_the_median_and_the_open_count(files, capsys):
    def event(kind, ts, **detail):
        return Event(
            SCHEMA_VERSION, kind + "1", ts, kind, "shop", "django", "3.0.4", "GHSA-a", (), detail
        )

    append(
        files / "triage.jsonl",
        [
            event("opened", "2026-01-01T00:00:00+00:00", disclosed_at="2026-01-01T00:00:00+00:00"),
            event("verified", "2026-01-11T00:00:00+00:00", level="lockfile"),
        ],
    )

    assert report("--log", str(files / "triage.jsonl")) == 0

    out = capsys.readouterr().out
    assert "lockfile: median 10.0 days" in out
    assert "0 still open" in out


def test_the_report_command_in_json_has_a_schema_version(files, capsys):
    (files / "triage.jsonl").write_text("", encoding="utf-8")

    assert report("--log", str(files / "triage.jsonl"), "--json") == 0

    data = json.loads(capsys.readouterr().out)
    assert data["schema_version"] == 1
    assert data["findings"] == 0


def test_the_report_command_on_a_log_that_is_not_there_is_exit_2_and_not_an_empty_answer(
    files, capsys
):
    assert report("--log", str(files / "none.jsonl")) == 2
    assert "no log" in capsys.readouterr().err


def test_the_log_line_reads_in_the_singular_for_one_event(files, capsys):
    assert module.events_added(1, "t.jsonl") == "Log: 1 event added to t.jsonl."
    assert module.events_added(0, "t.jsonl") == "Log: 0 events added to t.jsonl."


def test_a_snapshot_that_is_not_the_newest_says_so_in_the_report(files, capsys, tiny, monkeypatch):
    newer = snapshots.Snapshot(**{**vars(tiny), "id": "def456def456", "date": "2026-12-20"})
    monkeypatch.setattr(snapshots, "load", lambda *a, **k: [tiny, newer])

    assert run(files, "--json") == 0

    warnings = json.loads(capsys.readouterr().out)["banner"]["warnings"]
    assert any("not the newest" in w for w in warnings)


def test_a_run_with_no_raw_advisory_files_says_so_once_in_the_banner_and_exits_0(
    files, capsys, tiny
):
    assert run(files, "--json") == 0

    captured = capsys.readouterr()
    warnings = json.loads(captured.out)["banner"]["warnings"]
    assert any("was not run" in w for w in warnings)
    assert captured.err == ""


def test_an_as_of_that_is_not_a_time_names_the_option_and_exits_2(files, capsys, tiny):
    assert run(files, "--as-of", "yesterday") == 2
    assert "--as-of" in capsys.readouterr().err


def test_an_as_of_with_a_z_suffix_is_read_as_utc(files, capsys, tiny):
    assert run(files, "--as-of", "2026-12-19T12:00:00Z", "--json") == 0

    assert json.loads(capsys.readouterr().out)["banner"]["as_of"] == "2026-12-19T12:00:00+00:00"


def test_an_empty_snapshot_option_is_refused_and_not_read_as_the_default(files, capsys, tiny):
    assert run(files, "--snapshot", " ") == 2
    assert "--snapshot" in capsys.readouterr().err


def test_a_closed_pipe_ends_the_run_quietly_with_exit_1(files, tiny, monkeypatch):
    class Closed:
        def write(self, text):
            raise BrokenPipeError

        def flush(self):
            raise BrokenPipeError

        def fileno(self):
            return 1

    monkeypatch.setattr("sys.stdout", Closed())
    monkeypatch.setattr("os.dup2", lambda *a: None)

    assert run(files) == 1


def test_an_error_nobody_planned_for_is_one_line_that_names_its_kind(
    files, capsys, tiny, monkeypatch
):
    def broken(*args, **kwargs):
        raise TypeError("an odd record")

    monkeypatch.setattr("advisor.triage.__main__.run_triage", broken)

    assert run(files) == 2
    assert capsys.readouterr().err == "TypeError: an odd record\n"


def test_a_run_that_fails_while_building_its_report_leaves_the_log_untouched(
    files, capsys, tiny, monkeypatch
):
    (files / "project.toml").write_text(NAMED, encoding="utf-8")
    log = files / "triage.jsonl"

    def broken(*args, **kwargs):
        raise ValueError("the report cannot be built")

    monkeypatch.setattr("advisor.triage.run.build_report", broken)

    assert run(files, "--log", str(log)) == 2
    assert not log.exists()


def test_a_store_that_does_not_match_its_raw_files_is_one_plain_line_without_a_class_name(
    files, capsys, tiny, monkeypatch
):
    def out_of_step(*args, **kwargs):
        raise DataError("The unreadable counts were not made from this store's files.")

    monkeypatch.setattr("advisor.triage.__main__.run_triage", out_of_step)

    assert run(files) == 2
    assert (
        capsys.readouterr().err == "The unreadable counts were not made from this store's files.\n"
    )


def test_a_log_in_a_folder_that_is_not_there_is_exit_2_and_one_plain_line(files, capsys, tiny):
    (files / "project.toml").write_text(NAMED, encoding="utf-8")

    assert run(files, "--log", str(files / "nowhere" / "triage.jsonl")) == 2
    assert "cannot be opened" in capsys.readouterr().err


@pytest.fixture
def checked(tiny, monkeypatch):
    """The tiny snapshot with the data-quality check on, so a clean pin can be called clean."""
    from advisor.triage.quality import Quality

    (tiny.raw / "osv").mkdir(parents=True)
    shas = dict(
        sqlite3.connect(tiny.store).execute(
            "SELECT record_id, raw_sha256 FROM records WHERE source = 'ghsa'"
        )
    )
    monkeypatch.setattr("advisor.triage.run.quality_for", lambda sid, path: Quality(sid, {}, shas))
    return tiny


def verify(files, *extra, log=None, as_of="2026-12-20T12:00:00+00:00"):
    return main(
        [
            "verify",
            "--requirements",
            str(files / "requirements.txt"),
            "--project",
            str(files / "project.toml"),
            "--log",
            str(log or files / "triage.jsonl"),
            "--as-of",
            as_of,
            *extra,
        ]
    )


def logged_run(files):
    (files / "project.toml").write_text(NAMED, encoding="utf-8")
    assert run(files, "--log", str(files / "triage.jsonl"), "--as-of", "2026-12-19T12:00:00Z") == 0


def fixed_file(files):
    (files / "requirements.txt").write_text(
        "django==3.0.5\npyyaml==5.1\nnumpy==1.26.4\n", encoding="utf-8"
    )


def test_verify_closes_a_fixed_pin_writes_verified_events_and_exits_0(files, capsys, checked):
    logged_run(files)
    fixed_file(files)
    capsys.readouterr()

    assert verify(files) == 0

    out = capsys.readouterr().out
    assert "Verify at level lockfile" in out and "Verified (2)" in out
    lines = (files / "triage.jsonl").read_text("utf-8").splitlines()
    assert sum('"event": "verified"' in line for line in lines) == 2
    assert main(["report", "--log", str(files / "triage.jsonl")]) == 0
    assert "lockfile: median" in capsys.readouterr().out


def test_verify_exits_3_and_leaves_the_log_alone_when_a_pin_is_still_below_the_fix(
    files, capsys, checked
):
    logged_run(files)
    before = (files / "triage.jsonl").read_bytes()
    capsys.readouterr()

    assert verify(files) == 3

    assert "Not verified (2)" in capsys.readouterr().out
    assert (files / "triage.jsonl").read_bytes() == before


def test_verify_in_json_has_a_schema_version_and_the_level(files, capsys, checked):
    logged_run(files)
    fixed_file(files)
    capsys.readouterr()

    assert verify(files, "--json") == 0

    data = json.loads(capsys.readouterr().out)
    assert data["schema_version"] == 1 and data["level"] == "lockfile"
    assert len(data["verified"]) == 2 and data["not_verified"] == []


def test_verify_without_a_log_is_exit_2_and_one_plain_line(files, capsys, checked):
    (files / "project.toml").write_text(NAMED, encoding="utf-8")

    assert verify(files) == 2
    assert capsys.readouterr().err == f"There is no log at {files / 'triage.jsonl'}.\n"
    assert not (files / "triage.jsonl").exists()


def test_verify_needs_a_named_project(files, capsys, checked):
    logged_run(files)
    (files / "project.toml").write_text(PROJECT, encoding="utf-8")

    assert verify(files) == 2
    assert "needs a name" in capsys.readouterr().err


def test_verify_on_a_log_with_no_findings_for_the_project_is_exit_2(files, capsys, checked):
    logged_run(files)
    (files / "project.toml").write_text('name = "other"\n' + PROJECT, encoding="utf-8")

    assert verify(files) == 2
    assert "no findings for the project 'other'" in capsys.readouterr().err


def test_verify_on_an_older_snapshot_than_the_decision_is_exit_2(
    files, capsys, checked, monkeypatch
):
    logged_run(files)
    older = snapshots.Snapshot(**{**vars(checked), "id": "old000old000", "date": "2026-12-01"})
    monkeypatch.setattr(snapshots, "resolve", lambda name=None: older)
    monkeypatch.setattr(snapshots, "load", lambda *a, **k: [older, checked])
    capsys.readouterr()

    assert verify(files, "--snapshot", "old000old000") == 2
    assert "is older than the snapshot 2026-12-19" in capsys.readouterr().err


def test_verify_with_a_bad_clock_names_the_option(files, capsys, checked):
    logged_run(files)

    assert verify(files, as_of="tomorrow") == 2
    assert "--as-of" in capsys.readouterr().err


def test_verify_says_how_many_events_it_added_like_run_does(files, capsys, checked):
    logged_run(files)
    fixed_file(files)
    capsys.readouterr()

    assert verify(files) == 0

    assert "Log: 2 events added to" in capsys.readouterr().err


def test_verify_with_one_pin_fixed_and_one_not_writes_the_fixed_one_and_still_exits_3(
    files, capsys, checked
):
    (files / "requirements.txt").write_text("django==3.0.4\nflask==1.2\n", encoding="utf-8")
    logged_run(files)
    (files / "requirements.txt").write_text("django==3.0.5\nflask==1.2\n", encoding="utf-8")
    capsys.readouterr()

    assert verify(files) == 3

    lines = (files / "triage.jsonl").read_text("utf-8").splitlines()
    assert sum('"event": "verified"' in line for line in lines) == 2  # both django advisories
    assert "Not verified (1)" in capsys.readouterr().out


def test_verify_with_an_empty_snapshot_option_is_refused(files, capsys, checked):
    logged_run(files)
    capsys.readouterr()

    assert verify(files, "--snapshot", " ") == 2
    assert "--snapshot" in capsys.readouterr().err


def test_verify_in_json_with_a_pin_still_below_the_fix_lists_it_and_exits_3(files, capsys, checked):
    logged_run(files)
    capsys.readouterr()

    assert verify(files, "--json") == 3

    data = json.loads(capsys.readouterr().out)
    assert data["verified"] == [] and len(data["not_verified"]) == 2
    assert all("still covered" in row["reason"] for row in data["not_verified"])


def test_verify_that_cannot_render_its_report_leaves_the_log_untouched(
    files, capsys, checked, monkeypatch
):
    logged_run(files)
    fixed_file(files)
    before = (files / "triage.jsonl").read_bytes()

    def broken(self):
        raise ValueError("the report cannot be built")

    monkeypatch.setattr("advisor.triage.verify.Verification.to_text", broken)

    assert verify(files) == 2
    assert (files / "triage.jsonl").read_bytes() == before


def test_a_run_records_its_snapshot_so_verify_on_an_older_one_is_refused_afterwards(
    files, capsys, checked, monkeypatch
):
    newer = snapshots.Snapshot(**{**vars(checked), "id": "new111new111", "date": "2026-12-24"})
    by_name = {"new": newer}
    monkeypatch.setattr(snapshots, "resolve", lambda name=None: by_name.get(name, checked))
    monkeypatch.setattr(snapshots, "load", lambda *a, **k: [checked, newer])
    (files / "project.toml").write_text(NAMED, encoding="utf-8")
    log = str(files / "triage.jsonl")
    assert run(files, "--log", log, "--as-of", "2026-12-19T12:00:00Z") == 0
    # A run on the newer snapshot changes no decision, so only its run event records it.
    assert run(files, "--log", log, "--snapshot", "new", "--as-of", "2026-12-24T12:00:00Z") == 0
    capsys.readouterr()
    fixed_file(files)

    assert verify(files, as_of="2026-12-25T12:00:00+00:00") == 2
    assert "older than the snapshot 2026-12-24" in capsys.readouterr().err
    assert verify(files, "--snapshot", "new", as_of="2026-12-25T12:00:00+00:00") == 0


def test_a_repeat_run_on_the_same_snapshot_still_adds_nothing_to_the_log(files, capsys, tiny):
    (files / "project.toml").write_text(NAMED, encoding="utf-8")
    log = files / "triage.jsonl"
    run(files, "--log", str(log))
    first = log.read_bytes()

    run(files, "--log", str(log))

    assert log.read_bytes() == first
    assert first.count(b'"event": "run"') == 1

"""The command line: errors are one plain line and exit 2, and a real run on the real store gives
a report that says which snapshot it used."""

import json

import pytest

from advisor import snapshots
from advisor.triage.__main__ import main

PROJECT = 'exposure = "open"\nimportance = "high"\n'


@pytest.fixture
def files(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "django==3.0.4\npyyaml==5.1\nnumpy==1.26.4\n", "utf-8"
    )
    (tmp_path / "project.toml").write_text(PROJECT, encoding="utf-8")
    return tmp_path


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


def test_a_missing_manifest_is_exit_2_and_one_plain_line(files, capsys, monkeypatch):
    from advisor.triage import __main__ as module

    real = snapshots.resolve(snapshots.PINNED) if have_pinned_data() else None
    if real is None:
        pytest.skip("the pinned snapshot's store is not here")
    broken = real.__class__(**{**vars(real), "manifest": files / "no-manifest.json"})
    monkeypatch.setattr(module.snapshots, "resolve", lambda name=None: broken)

    assert run(files) == 2
    assert "manifest" in capsys.readouterr().err


def test_a_manifest_with_the_wrong_shape_is_exit_2_and_one_plain_line(files, capsys, monkeypatch):
    from advisor.triage import __main__ as module

    real = snapshots.resolve(snapshots.PINNED) if have_pinned_data() else None
    if real is None:
        pytest.skip("the pinned snapshot's store is not here")
    (files / "manifest.json").write_text('{"sources": []}', encoding="utf-8")
    odd = real.__class__(**{**vars(real), "manifest": files / "manifest.json"})
    monkeypatch.setattr(module.snapshots, "resolve", lambda name=None: odd)

    assert run(files) == 2
    assert "manifest" in capsys.readouterr().err


def test_a_project_file_that_cannot_be_opened_is_exit_2_and_one_plain_line(files, capsys):
    (files / "folder.toml").mkdir()

    assert run(files, project="folder.toml") == 2
    assert capsys.readouterr().err.count("\n") == 1


@pytest.mark.parametrize("fetched", ["20261219", '"2026-12-19 T09"', "[1]"])
def test_a_manifest_with_a_bad_fetch_time_is_exit_2_and_one_plain_line(
    files, capsys, monkeypatch, fetched
):
    from advisor.triage import __main__ as module

    real = snapshots.resolve(snapshots.PINNED) if have_pinned_data() else None
    if real is None:
        pytest.skip("the pinned snapshot's store is not here")
    (files / "manifest.json").write_text(
        '{"sources": {"kev": {"fetched_at": ' + fetched + "}}}", encoding="utf-8"
    )
    odd = real.__class__(**{**vars(real), "manifest": files / "manifest.json"})
    monkeypatch.setattr(module.snapshots, "resolve", lambda name=None: odd)

    assert run(files) == 2
    assert "manifest" in capsys.readouterr().err


def test_a_character_the_console_cannot_encode_is_replaced_and_never_a_traceback(
    files, capsys, monkeypatch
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


def test_a_run_with_a_log_appends_events_and_a_repeat_run_adds_none(files, capsys):
    (files / "project.toml").write_text(NAMED, encoding="utf-8")
    log = files / "triage.jsonl"

    assert run(files, "--log", str(log)) == 0
    first = log.read_text("utf-8")
    assert run(files, "--log", str(log)) == 0

    assert first.count("\n") > 0
    assert log.read_text("utf-8") == first
    assert "events added" in capsys.readouterr().err


def test_a_log_that_cannot_be_read_is_exit_2_and_one_plain_line(files, capsys):
    (files / "project.toml").write_text(NAMED, encoding="utf-8")
    (files / "triage.jsonl").write_text("{not json\n", encoding="utf-8")

    assert run(files, "--log", str(files / "triage.jsonl")) == 2
    assert "line 1" in capsys.readouterr().err


def report(*argv):
    return main(["report", *argv])


def test_the_report_command_shows_the_median_and_the_open_count(files, capsys):
    from advisor.triage.log import SCHEMA_VERSION, Event, append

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
    from advisor.triage import __main__ as module

    assert module.events_added(1, "t.jsonl") == "Log: 1 event added to t.jsonl."
    assert module.events_added(0, "t.jsonl") == "Log: 0 events added to t.jsonl."

"""The log file: append-only JSON lines that read back as written, and a line that is damaged is
refused with its place named."""

import json
import threading
import time

import pytest
from triage_world import log_run

from advisor.triage.log import SCHEMA_VERSION, LogError, append, locked, read


def test_events_survive_a_round_trip_through_the_file(tmp_path):
    path = tmp_path / "triage.jsonl"
    found = log_run([])

    append(path, found)

    assert read(path) == found


def test_appending_twice_keeps_the_first_lines_and_ends_every_line_with_a_newline(tmp_path):
    path = tmp_path / "triage.jsonl"
    found = log_run([])

    append(path, found[:2])
    append(path, found[2:])

    assert read(path) == found
    text = path.read_text("utf-8")
    assert text.endswith("\n")
    assert all(json.loads(line)["schema_version"] == SCHEMA_VERSION for line in text.splitlines())


def test_a_log_that_is_not_there_yet_reads_as_empty(tmp_path):
    assert read(tmp_path / "none.jsonl") == []


def test_a_line_that_is_not_json_is_refused_and_named(tmp_path):
    path = tmp_path / "triage.jsonl"
    append(path, log_run([])[:1])
    with path.open("a", encoding="utf-8") as handle:
        handle.write("{not json\n")

    with pytest.raises(LogError, match="line 2"):
        read(path)


def test_a_log_from_a_newer_schema_is_refused_and_not_guessed_at(tmp_path):
    path = tmp_path / "triage.jsonl"
    line = {"schema_version": SCHEMA_VERSION + 1}
    path.write_text(json.dumps(line) + "\n", encoding="utf-8")

    with pytest.raises(LogError, match="schema"):
        read(path)


def test_a_line_with_a_missing_field_or_an_unknown_event_is_refused(tmp_path):
    path = tmp_path / "triage.jsonl"
    good = log_run([])[0].to_json()
    path.write_text(json.dumps({**good, "event": "closed"}) + "\n", encoding="utf-8")
    with pytest.raises(LogError, match="event"):
        read(path)
    del good["package"]
    path.write_text(json.dumps(good) + "\n", encoding="utf-8")
    with pytest.raises(LogError, match="package"):
        read(path)


def test_a_time_without_a_zone_is_refused(tmp_path):
    path = tmp_path / "triage.jsonl"
    good = log_run([])[0].to_json()
    path.write_text(json.dumps({**good, "ts": "2026-12-19T12:00:00"}) + "\n", encoding="utf-8")

    with pytest.raises(LogError, match="time zone"):
        read(path)


def test_a_decided_line_with_no_inputs_is_refused_and_not_a_crash(tmp_path):
    path = tmp_path / "triage.jsonl"
    good = next(e for e in log_run([]) if e.event == "decided").to_json()
    path.write_text(json.dumps({**good, "detail": {}}) + "\n", encoding="utf-8")

    with pytest.raises(LogError, match="decided"):
        read(path)


@pytest.mark.parametrize(
    ("event", "change", "word"),
    [
        (
            "decided",
            {"detail": {"rule": "R1", "decision": "Act", "table_version": "x", "inputs": []}},
            "inputs",
        ),
        ("opened", {"detail": {"disclosed_at": "yesterday"}}, "disclosed_at"),
        ("opened", {"detail": {"disclosed_at": "2026-01-01T00:00:00"}}, "disclosed_at"),
        ("opened", {"cves": [1]}, "cves"),
        ("opened", {"version": 5}, "version"),
    ],
)
def test_a_line_with_a_field_the_tool_reads_that_is_the_wrong_shape_is_refused_and_named(
    tmp_path, event, change, word
):
    path = tmp_path / "triage.jsonl"
    good = next(e for e in log_run([]) if e.event == event).to_json()
    path.write_text(json.dumps({**good, **change}) + "\n", encoding="utf-8")

    with pytest.raises(LogError, match=word):
        read(path)


def test_a_log_whose_last_line_was_cut_short_reads_without_it(tmp_path):
    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:2])
    with path.open("a", encoding="utf-8") as handle:
        handle.write('{"schema_version": 1, "event_id": "ab')

    assert read(path) == found[:2]


def test_appending_to_a_log_with_a_cut_short_last_line_drops_the_fragment(tmp_path):
    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:2])
    with path.open("a", encoding="utf-8") as handle:
        handle.write('{"schema_version": 1, "event_id": "ab')

    append(path, found[2:4])

    assert read(path) == found[:4]
    assert all(
        line.startswith("{") and line.endswith("}") for line in path.read_text().splitlines()
    )


def test_a_whole_last_line_with_no_newline_is_kept_and_given_one(tmp_path):
    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:1])
    path.write_bytes(path.read_bytes().rstrip(b"\n"))

    append(path, found[1:2])

    assert read(path) == found[:2]


def test_two_runs_cannot_hold_the_log_at_the_same_time(tmp_path):
    path = tmp_path / "triage.jsonl"
    order: list[str] = []
    first_in = threading.Event()

    def first():
        with locked(path):
            order.append("first in")
            first_in.set()
            time.sleep(0.3)
            order.append("first out")

    def second():
        first_in.wait()
        with locked(path):
            order.append("second in")

    threads = [threading.Thread(target=first), threading.Thread(target=second)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert order == ["first in", "first out", "second in"]


def test_a_decided_line_with_a_published_time_that_is_not_a_time_is_refused(tmp_path):
    path = tmp_path / "triage.jsonl"
    good = next(e for e in log_run([]) if e.event == "decided").to_json()
    good["detail"]["inputs"]["published"] = 20240101
    path.write_text(json.dumps(good) + "\n", encoding="utf-8")

    with pytest.raises(LogError, match="published"):
        read(path)


def test_a_whole_last_line_with_no_newline_that_is_wrong_in_content_is_refused_and_never_dropped(
    tmp_path,
):
    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:1])
    odd = {**found[1].to_json(), "schema_version": SCHEMA_VERSION + 1}
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(odd))
    before = path.read_bytes()

    with pytest.raises(LogError, match="schema"):
        read(path)
    with pytest.raises(LogError, match="schema"):
        append(path, found[2:3])
    assert path.read_bytes() == before


def test_a_last_line_that_is_not_the_start_of_a_log_line_is_refused_and_never_dropped(tmp_path):
    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:1])
    with path.open("a", encoding="utf-8") as handle:
        handle.write("garbage")
    before = path.read_bytes()

    with pytest.raises(LogError, match="not JSON"):
        read(path)
    with pytest.raises(LogError, match="not JSON"):
        append(path, found[1:2])
    assert path.read_bytes() == before


@pytest.mark.parametrize("tail", ["{oops}", '{"a": 1}{"b": 2}', "[1, 2", "garbage"])
def test_a_last_line_that_is_damaged_and_not_cut_short_is_refused_and_never_dropped(tmp_path, tail):
    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:1])
    with path.open("a", encoding="utf-8") as handle:
        handle.write(tail)
    before = path.read_bytes()

    with pytest.raises(LogError):
        read(path)
    with pytest.raises(LogError):
        append(path, found[1:2])
    assert path.read_bytes() == before


@pytest.mark.parametrize(
    "tail", ['{"schema_version": 1, "event_id": "ab', '{"schema_version": 1,', '{"a": 1']
)
def test_a_last_line_that_stops_short_in_the_middle_of_an_object_is_dropped_on_the_next_append(
    tmp_path, tail
):
    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:1])
    with path.open("a", encoding="utf-8") as handle:
        handle.write(tail)

    assert read(path) == found[:1]
    append(path, found[1:2])

    assert read(path) == found[:2]


def test_a_log_that_ends_in_blank_space_reads_and_takes_the_next_append(tmp_path):
    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:1])
    with path.open("a", encoding="utf-8") as handle:
        handle.write("  ")

    assert read(path) == found[:1]
    append(path, found[1:2])

    assert read(path) == found[:2]


def test_a_log_that_is_not_utf_8_is_refused_in_one_line_and_named(tmp_path):
    path = tmp_path / "triage.jsonl"
    path.write_bytes('{"a": 1}\n'.encode("utf-16"))

    with pytest.raises(LogError, match="UTF-8"):
        read(path)


def test_a_log_in_a_folder_that_is_not_there_is_a_log_error_and_not_a_traceback(tmp_path):
    with pytest.raises(LogError, match="cannot be opened"):
        with locked(tmp_path / "missing" / "triage.jsonl"):
            pass


@pytest.mark.parametrize(
    "tail",
    ['{"a": 1} t', '{"a": 1}n', '{"a": 1} -', '{"a": 1 n', '{"a": "\\uzz', '{"a": "\\u12zz'],
)
def test_a_whole_line_with_stray_text_after_it_or_a_bad_escape_is_damage_and_is_never_dropped(
    tmp_path, tail
):
    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:1])
    with path.open("a", encoding="utf-8") as handle:
        handle.write(tail)
    before = path.read_bytes()

    with pytest.raises(LogError):
        read(path)
    with pytest.raises(LogError):
        append(path, found[1:2])
    assert path.read_bytes() == before


def test_appending_to_a_log_whose_last_bytes_are_not_utf_8_is_refused_and_leaves_it_alone(tmp_path):
    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:1])
    with path.open("ab") as handle:
        handle.write(b'{"a": "\xff')
    before = path.read_bytes()

    with pytest.raises(LogError, match="UTF-8"):
        append(path, found[1:2])
    assert path.read_bytes() == before


@pytest.mark.parametrize("deep", ["[" * 100_000 + "]" * 100_000 + "\n", '{"a":' * 100_000])
def test_a_line_nested_too_deeply_to_read_is_a_log_error_and_leaves_the_file_alone(tmp_path, deep):
    path = tmp_path / "triage.jsonl"
    append(path, log_run([])[:1])
    with path.open("a", encoding="utf-8") as handle:
        handle.write(deep)
    before = path.read_bytes()

    with pytest.raises(LogError):
        read(path)
    assert path.read_bytes() == before


def test_appending_after_a_last_line_nested_too_deeply_is_refused_and_leaves_the_file_alone(
    tmp_path,
):
    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:1])
    with path.open("a", encoding="utf-8") as handle:
        handle.write('{"a":' * 100_000)
    before = path.read_bytes()

    with pytest.raises(LogError):
        append(path, found[1:2])
    assert path.read_bytes() == before


def test_a_last_line_holding_an_integer_too_long_to_read_is_a_log_error_and_never_a_crash(tmp_path):
    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:1])
    with path.open("a", encoding="utf-8") as handle:
        handle.write('{"x": ' + "1" * 5000)
    before = path.read_bytes()

    with pytest.raises(LogError):
        read(path)
    with pytest.raises(LogError):
        append(path, found[1:2])
    assert path.read_bytes() == before


def test_a_published_time_too_far_out_to_convert_is_a_log_error_and_never_a_crash(tmp_path):
    path = tmp_path / "triage.jsonl"
    good = next(e for e in log_run([]) if e.event == "decided").to_json()
    good["detail"]["inputs"]["published"] = "9999-12-31T23:59:59-05:00"
    path.write_text(json.dumps(good) + "\n", encoding="utf-8")

    with pytest.raises(LogError, match="published"):
        read(path)


def test_a_log_that_ends_in_null_bytes_after_a_crash_reads_and_takes_the_next_append(tmp_path):
    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:1])
    with path.open("ab") as handle:
        handle.write(b"\x00\x00\x00")

    assert read(path) == found[:1]
    append(path, found[1:2])

    assert read(path) == found[:2]
    assert b"\x00" not in path.read_bytes()


def test_a_cut_short_line_followed_by_null_bytes_is_still_a_cut_short_line(tmp_path):
    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:1])
    with path.open("ab") as handle:
        handle.write(b'{"schema_version": 1, "event_id": "ab\x00\x00')

    assert read(path) == found[:1]


@pytest.mark.parametrize("pad", [(b"", b"\x00\x00\x00"), (b"\x00\x00", b""), (b"\x00", b"\x00 ")])
def test_a_whole_last_line_padded_with_null_bytes_is_kept_clean_and_the_log_stays_readable(
    tmp_path, pad
):
    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:1])
    whole = path.read_bytes().rstrip(b"\n")
    path.write_bytes(pad[0] + whole.split(b"\n")[-1] + pad[1])

    assert read(path) == found[:1]
    append(path, found[1:3])

    assert read(path) == found[:3]
    assert b"\x00" not in path.read_bytes()


def test_a_middle_line_of_only_unusual_white_space_is_refused_and_not_skipped(tmp_path):
    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:1])
    with path.open("ab") as handle:
        handle.write("\u00a0\n".encode())
    append(path, found[1:2])

    with pytest.raises(LogError, match="line 2"):
        read(path)


@pytest.mark.parametrize(
    "tail",
    [
        '{"version": nul',
        '{"overdue": fal',
        '{"a": "\\u00e',
        '{"a": 1.',
        '{"a": -',
        '{"a": 1e',
        '{"a": NaN, "b": Infin',
        '{"a": 1 1',
        '{"a": 01',
        '{"a": 1.5.',
        '{"a": 1e5e',
        '{"a": 1e-5e',
        '{"a": 1E+5e',
        '{"a": 1e-5.',
        '{"a": 1}x',
    ],
)
def test_a_last_line_cut_anywhere_but_its_very_end_or_inside_a_string_is_refused_and_left_alone(
    tmp_path, tail
):
    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:1])
    with path.open("a", encoding="utf-8") as handle:
        handle.write(tail)
    before = path.read_bytes()

    with pytest.raises(LogError):
        read(path)
    with pytest.raises(LogError):
        append(path, found[1:2])
    assert path.read_bytes() == before


def test_a_whole_last_line_that_lost_the_closing_quote_of_its_last_value_is_refused_not_dropped(
    tmp_path,
):
    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:1])
    whole = json.dumps(found[1].to_json(), sort_keys=True)
    assert whole.endswith('"}')
    with path.open("a", encoding="utf-8") as handle:
        handle.write(whole[:-2] + "}")
    before = path.read_bytes()

    with pytest.raises(LogError):
        read(path)
    with pytest.raises(LogError):
        append(path, found[2:3])
    assert path.read_bytes() == before


def test_an_event_the_log_would_refuse_to_read_is_refused_on_the_way_in_and_nothing_is_written(
    tmp_path,
):
    from dataclasses import replace

    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:1])
    before = path.read_bytes()
    naive_time = replace(found[1], ts="2026-01-01T00:00:00")
    decided_without_inputs = replace(found[1], event="decided", detail={})

    for bad in (naive_time, decided_without_inputs):
        with pytest.raises(LogError):
            append(path, [found[2], bad])
        assert path.read_bytes() == before


def test_an_append_that_fails_on_its_own_input_leaves_the_file_exactly_as_it_was(tmp_path):
    from dataclasses import replace

    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:1])
    with path.open("a", encoding="utf-8") as handle:
        handle.write('{"advisory_id": "GHSA-x", "det')
    before = path.read_bytes()
    unwritable = replace(found[1], detail={"x": {1, 2}})

    with pytest.raises(LogError):
        append(path, [unwritable])
    assert path.read_bytes() == before


def test_a_value_that_json_cannot_hold_as_a_standard_number_is_refused_on_the_way_in(tmp_path):
    from dataclasses import replace

    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:1])
    before = path.read_bytes()

    for value in (float("nan"), float("inf")):
        with pytest.raises(LogError):
            append(path, [replace(found[0], detail={**found[0].detail, "x": value})])
    assert path.read_bytes() == before


def test_a_line_with_a_bare_nan_is_refused_on_the_way_out_and_named(tmp_path):
    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:1])
    line = path.read_text("utf-8").rstrip("\n").replace('"detail": {', '"detail": {"x": NaN, ', 1)
    path.write_text(line + "\n", encoding="utf-8")

    with pytest.raises(LogError, match="line 1"):
        read(path)


def test_an_error_inside_the_lock_is_not_hidden_by_an_error_while_letting_go_of_it(
    tmp_path, monkeypatch
):
    from advisor.triage import log

    def refuse(handle):
        raise OSError("the unlock failed")

    monkeypatch.setattr(log, "release", refuse)

    with pytest.raises(ValueError, match="the real error"), locked(tmp_path / "triage.jsonl"):
        raise ValueError("the real error")


def test_an_append_that_fails_part_way_through_the_write_leaves_the_file_as_it_was(
    tmp_path, monkeypatch
):
    from pathlib import Path

    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:1])
    before = path.read_bytes()
    real_open = Path.open

    class Cut:
        def __init__(self, handle):
            self.handle = handle

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.handle.close()

        def write(self, text):
            self.handle.write(text[: len(text) // 2])
            self.handle.flush()
            raise OSError(28, "No space left on device")

    def cut(self, mode="r", *args, **kwargs):
        handle = real_open(self, mode, *args, **kwargs)
        return Cut(handle) if "a" in mode else handle

    monkeypatch.setattr(Path, "open", cut)

    with pytest.raises(LogError, match="could not be written"):
        append(path, found[1:])
    monkeypatch.undo()
    assert path.read_bytes() == before


def test_a_rollback_that_also_fails_is_named_and_does_not_hide_the_write_error(
    tmp_path, monkeypatch
):
    from pathlib import Path

    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:1])
    real_open = Path.open

    class Broken:
        def __init__(self, handle):
            self.handle = handle

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.handle.close()

        def write(self, text):
            self.handle.write(text[:10])
            self.handle.flush()
            raise OSError(28, "No space left on device")

        def truncate(self, size=None):
            raise OSError(5, "Input/output error")

    def broken(self, mode="r", *args, **kwargs):
        handle = real_open(self, mode, *args, **kwargs)
        return Broken(handle) if mode in ("a", "r+b") and self == path else handle

    monkeypatch.setattr(Path, "open", broken)

    with pytest.raises(LogError, match="may end in a partial line"):
        append(path, found[1:])


def run_event(**changes):
    from dataclasses import replace

    from triage_world import log_world

    from advisor.triage.events import snapshot_events

    return replace(snapshot_events([], "shop", log_world())[0], **changes)


def test_a_run_event_survives_a_round_trip_through_the_file(tmp_path):
    path = tmp_path / "triage.jsonl"
    event = run_event()

    append(path, [event])

    assert read(path) == [event]


@pytest.mark.parametrize("date", ["2026-1-5", "zzz", "2026-02-30", ""])
def test_a_run_event_whose_snapshot_date_is_not_a_real_day_is_refused_and_named(tmp_path, date):
    path = tmp_path / "triage.jsonl"
    bad = run_event(detail={"snapshot_id": "abc", "snapshot_date": date, "newest": True})

    with pytest.raises(LogError, match="snapshot_date"):
        append(path, [bad])
    assert not path.exists()


@pytest.mark.parametrize("date", ["2026-1-5", "zzz", "2026-02-30", ""])
def test_a_verified_event_whose_snapshot_date_is_not_a_real_day_is_refused_and_named(
    tmp_path, date
):
    from dataclasses import replace

    path = tmp_path / "triage.jsonl"
    bad = replace(
        run_event(),
        event="verified",
        package="django",
        advisory_id="GHSA-x",
        detail={"snapshot_id": "abc", "snapshot_date": date},
    )

    with pytest.raises(LogError, match="verified event whose snapshot_date"):
        append(path, [bad])
    assert not path.exists()


def test_a_run_event_with_no_snapshot_id_or_a_package_is_refused(tmp_path):
    path = tmp_path / "triage.jsonl"

    with pytest.raises(LogError, match="snapshot_id"):
        append(path, [run_event(detail={"snapshot_date": "2026-12-19", "newest": True})])
    with pytest.raises(LogError, match="package"):
        append(path, [run_event(package="django")])


def test_a_run_event_that_was_cut_short_at_the_end_of_the_log_is_dropped_like_any_other(tmp_path):
    path = tmp_path / "triage.jsonl"
    found = log_run([])
    append(path, found[:1])
    whole = json.dumps(run_event().to_json(), sort_keys=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(whole[:-1])

    assert read(path) == found[:1]


def test_a_snapshot_date_written_in_other_digits_is_not_a_day():
    from advisor.triage.log import logged_date

    assert logged_date("٢٠٢٦-١٢-١٩") is None
    assert logged_date("2026-12-19") == "2026-12-19"

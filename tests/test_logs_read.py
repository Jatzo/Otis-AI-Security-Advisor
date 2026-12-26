"""Reading a log file: line numbers match grep, what cannot be read is said and a bad file is one
plain error. `describe` is run as a person runs it, with its output sent to a file."""

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from advisor.logs import read
from advisor.logs.__main__ import main
from advisor.logs.read import LogError, LogFile

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "data" / "log-samples"
HEAD = b"Nov  3 08:00:03 web1 sshd[700]: "
FAILED = HEAD + b"Failed password for root from 192.0.2.1 port 22 ssh2\n"


def lines_of(tmp_path, data: bytes) -> list[read.Line]:
    path = tmp_path / "a.txt"
    path.write_bytes(data)
    return list(LogFile(path).lines())


def describe(tmp_path, capsys, data: bytes) -> dict:
    path = tmp_path / "a.txt"
    path.write_bytes(data)
    assert main(["describe", str(path), "--json"]) == 0
    return json.loads(capsys.readouterr().out)


def test_lines_split_on_newline_only_so_a_number_matches_grep(tmp_path):
    data = "one\x0cstill one\u2028and\x85here\rtoo\r\ntwo\n\nfour".encode()

    lines = lines_of(tmp_path, data)

    assert [line.number for line in lines] == [1, 2, 3, 4]
    assert lines[0].text == "one\x0cstill one\u2028and\x85here\rtoo"
    assert [line.text for line in lines[1:]] == ["two", "", "four"]


@pytest.mark.skipif(shutil.which("grep") is None, reason="grep is not on this machine")
@pytest.mark.parametrize("name", ["small-server.txt", "newest-first.txt", "two-readings.txt"])
def test_line_numbers_are_the_ones_grep_gives(name):
    done = subprocess.run(  # noqa: S603
        ["grep", "-an", "", str(SAMPLES / name)],  # noqa: S607
        capture_output=True, check=True,
    )  # fmt: skip
    from_grep = [row.rstrip("\r") for row in done.stdout.decode("utf-8").split("\n")[:-1]]

    assert [f"{li.number}:{li.text}" for li in LogFile(SAMPLES / name).lines()] == from_grep


def test_a_byte_that_does_not_decode_spoils_its_own_line_only(tmp_path):
    lines = lines_of(tmp_path, b"one\nb\xff\xfed\nthree\n")

    assert [line.readable for line in lines] == [True, False, True]
    assert read.shown(lines[1].text) == "b\\xff\\xfed"


def test_a_line_over_the_limit_is_unreadable_and_does_not_move_the_next(tmp_path):
    at_limit = b"a" * read.LONGEST_LINE
    lines = lines_of(tmp_path, at_limit + b"\r\n" + at_limit + b"a\n" + b"b" * 3_000_000 + b"\nend")

    assert [line.readable for line in lines] == [True, False, False, True]
    assert lines[3].number == 4 and lines[3].text == "end"
    assert len(lines[2].text) < 2 * read.LONGEST_LINE  # the rest of it is not held


@pytest.mark.parametrize(
    ("codec", "mark"), [("utf-16-le", b"\xff\xfe"), ("utf-16-be", b"\xfe\xff")]
)
def test_utf_16_is_read_and_a_newline_byte_inside_a_character_is_not_a_line(tmp_path, codec, mark):
    # U+0A00 and U+000A share bytes. U+010A followed by U+0041 holds 0A 01 41 00.
    text = "one \u0a00\u0a0a\u010aA\r\ntwo\nthree"

    lines = lines_of(tmp_path, mark + text.encode(codec))

    assert [line.text for line in lines] == ["one \u0a00\u0a0a\u010aA", "two", "three"]
    assert all(line.readable for line in lines)


def test_half_a_character_in_utf_16_spoils_its_own_line_only(tmp_path):
    data = b"\xff\xfe" + "one\n".encode("utf-16-le") + b"\x41\xd8" + "\nthree".encode("utf-16-le")

    assert [line.readable for line in lines_of(tmp_path, data)] == [True, False, True]


def test_chunks_do_not_change_what_is_read(tmp_path, monkeypatch):
    data = b"\xff\xfe" + ("Nov \u0a0a x\r\n" * 50).encode("utf-16-le")
    whole = lines_of(tmp_path, data)
    monkeypatch.setattr(read, "CHUNK", 7)

    assert lines_of(tmp_path, data) == whole and len(whole) == 50


def test_a_utf_8_byte_order_mark_is_not_part_of_the_first_line(tmp_path):
    assert lines_of(tmp_path, b"\xef\xbb\xbfone\n")[0].text == "one"


def test_the_hash_and_size_are_of_the_bytes_on_disk(tmp_path, capsys):
    data = b"\xef\xbb\xbf" + FAILED + b"\r\n"

    answer = describe(tmp_path, capsys, data)

    assert answer["file"] == {
        "name": "a.txt", "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data),
    }  # fmt: skip


def test_a_log_that_grows_while_it_is_read_is_read_to_its_first_size(tmp_path):
    path = tmp_path / "a.txt"
    path.write_bytes(FAILED * 3)
    log = LogFile(path)
    numbers = []
    for line in log.lines():
        numbers.append(line.number)
        with path.open("ab") as more:
            more.write(FAILED)

    assert numbers == [1, 2, 3]
    assert log.sha256 == hashlib.sha256(FAILED * 3).hexdigest()


def test_the_five_counts_add_up_and_each_unreadable_kind_is_counted(tmp_path, capsys):
    data = (
        FAILED
        + b"\n \t\x0c\n"
        + b"no header at all\n"
        + b"Nov  3 08:00:03 web1 CRON[1]: a \xff b\n"
        + b"Nov  3 08:00:04 web1 CRON[1]: fine\n"
        + b" " * (read.LONGEST_LINE + 1)
        + b"\n"
        + HEAD
        + b"Server listening on :: port 22.\n"
    )

    lines = describe(tmp_path, capsys, data)["lines"]

    assert lines == {
        "total": 8, "login": 1, "known": 1, "unrecognised": 3, "other": 1, "blank": 2,
    }  # fmt: skip


@pytest.mark.parametrize("name", ["small-server.txt", "newest-first.txt", "two-readings.txt"])
def test_describe_counts_what_was_planted_in_the_development_logs(name, capsys):
    planted = json.loads((SAMPLES / "planted.json").read_text(encoding="ascii"))

    assert main(["describe", str(SAMPLES / name), "--json"]) == 0

    assert json.loads(capsys.readouterr().out)["lines"] == planted[name]["lines"]


def test_describe_gives_the_first_and_last_time_as_written(capsys):
    main(["describe", str(SAMPLES / "newest-first.txt"), "--json"])
    answer = json.loads(capsys.readouterr().out)

    assert answer["first_time"] == "2026-11-04T09:00:24.000000+00:00"
    assert answer["last_time"] == "2026-11-04T09:00:03.000000+00:00"
    assert answer["order"] == "backward"


def test_a_file_with_no_header_has_no_times(tmp_path, capsys):
    answer = describe(tmp_path, capsys, b"hello\n")

    assert (answer["first_time"], answer["last_time"], answer["order"]) == (None, None, "unknown")


def stamped(*times: str) -> bytes:
    return "".join(f"{t} web1 CRON[1]: x\n" for t in times).encode()


@pytest.mark.parametrize(
    ("times", "order"),
    [
        (["Dec 31 23:59:58", "Dec 31 23:59:59", "Jan  1 00:00:00", "Jan  1 00:00:01"], "forward"),
        # New Year is the only change of time, in a file saved each way round.
        (["Dec 31 23:59:59", "Dec 31 23:59:59", "Jan  1 00:00:00"], "forward"),
        (["Jan  1 00:00:00", "Dec 31 23:59:59"], "backward"),
        # The shorter way round the year, with every month taken as 31 days.
        (["Jul 30 10:00:00", "Jan  2 10:00:00"], "forward"),
        (["Jan  2 10:00:00", "Jul 30 10:00:00"], "backward"),
        (["Jan 30 10:00:00", "Jul  2 10:00:00"], "forward"),
        (["Jul  2 10:00:00", "Jan 30 10:00:00"], "backward"),
        (["Jun 30 10:00:00", "Jan  2 10:00:00"], "backward"),
        (["Aug  1 10:00:00", "Jan  2 10:00:00"], "forward"),
        (["2026-07-30T10:00:00Z", "2026-01-02T10:00:00Z"], "backward"),
        (["2026-12-31T23:59:59Z", "2027-01-01T00:00:00Z"], "forward"),
        (["Nov  3 08:00:01", "Nov  3 08:00:01"], "unknown"),
        (["Nov  3 08:00:02", "Nov  3 08:00:01", "Nov  3 08:00:02"], "unknown"),
        # One moment in two zones, then an hour earlier although the clock reads later.
        (["2026-11-03T08:00:00Z", "2026-11-03T09:00:00+01:00", "2026-11-03T08:30:00+0130"],
         "backward"),
        # A leap second is a time in both forms.
        (["2016-12-31T23:59:58Z", "2016-12-31T23:59:60Z"], "forward"),
        (["Dec 31 23:59:58", "Dec 31 23:59:60"], "forward"),
        # A time with a zone and one without cannot be compared, so neither is a step.
        (["2026-11-03T08:00:00Z", "2026-11-03T07:00:00", "Nov  3 06:00:00"], "unknown"),
    ],
)  # fmt: skip
def test_the_order_comes_from_neighbouring_times(tmp_path, capsys, times, order):
    assert describe(tmp_path, capsys, stamped(*times))["order"] == order


@pytest.mark.parametrize(
    ("data", "words"),
    [
        (b"", "is empty"),
        (b"\xff\xfe", "is empty"),
        (b"\xef\xbb\xbf", "is empty"),
        (b"PK\x03\x04\x00\x00", "binary"),
        (b"\xef\xbb\xbfab\x00c", "binary"),
        ("Nov  3".encode("utf-16-le"), "binary"),
    ],
)
def test_a_file_that_is_not_a_text_log_is_one_plain_error(tmp_path, capsys, data, words):
    path = tmp_path / "a.txt"
    path.write_bytes(data)

    assert main(["describe", str(path), "--json"]) == 2

    out, err = capsys.readouterr()
    assert out == "" and words in err and err.count("\n") == 1


def test_a_missing_file_and_a_folder_are_one_plain_error_each(tmp_path, capsys):
    for path, words in ((tmp_path / "nope.txt", "no file"), (tmp_path, "folder")):
        assert main(["describe", str(path)]) == 2
        out, err = capsys.readouterr()
        assert out == "" and words in err and err.count("\n") == 1


def test_a_path_that_is_there_and_is_not_a_file_is_not_called_missing(tmp_path, monkeypatch):
    path = tmp_path / "pipe"
    path.write_bytes(FAILED)
    pipe = os.stat_result([stat.S_IFIFO, *[0] * 9])

    with monkeypatch.context() as patch:
        patch.setattr(Path, "stat", lambda self, **kwargs: pipe)
        with pytest.raises(LogError, match="not a regular file"):
            list(LogFile(path).lines())


def test_a_null_byte_after_the_first_8_kb_is_not_a_binary_file(tmp_path):
    assert len(lines_of(tmp_path, FAILED * 200 + b"a\x00b\n")) == 201


@pytest.mark.parametrize("call", ["open", "stat"])
def test_a_file_that_cannot_be_opened_or_looked_at_is_a_log_error(tmp_path, monkeypatch, call):
    path = tmp_path / "a.txt"
    path.write_bytes(FAILED)

    def refuse(*args, **kwargs):
        raise PermissionError(13, "Permission denied")

    with monkeypatch.context() as patch:
        patch.setattr(Path, call, refuse)
        if call == "stat":  # from Python 3.14 these hide the error and say no
            for name in ("is_dir", "is_file", "exists"):
                patch.setattr(Path, name, lambda self: False)
        with pytest.raises(LogError, match="Permission denied"):
            list(LogFile(path).lines())


def run_to_file(tmp_path, *args: str) -> tuple[int, bytes, str]:
    """The real command with its output sent to a file, on whatever encoding the machine uses."""
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONIOENCODING", "PYTHONUTF8")}
    env["PYTHONPATH"] = str(ROOT / "src")
    out = tmp_path / "out.txt"
    with out.open("wb") as stream:
        done = subprocess.run(  # noqa: S603
            [sys.executable, "-m", "advisor.logs", *args],
            stdout=stream, stderr=subprocess.PIPE, env=env, timeout=60, check=False,
        )  # fmt: skip
    return done.returncode, out.read_bytes(), done.stderr.decode(errors="replace")


@pytest.mark.parametrize("form", [[], ["--json"]])
def test_output_sent_to_a_file_works_with_a_name_outside_ascii(tmp_path, form):
    path = tmp_path / "журнал-日志.txt"
    path.write_bytes(HEAD + "Failed password for дима from 192.0.2.1 port 22 ssh2\n".encode())

    for command in (["describe"], ["find"], ["count", "--by", "user"], ["logins"]):
        code, out, err = run_to_file(tmp_path, command[0], str(path), *command[1:], *form)
        assert (code, err) == (0, "") and out

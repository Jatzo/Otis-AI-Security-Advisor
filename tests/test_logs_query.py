"""find, count and logins over made-up logs: what is counted, what is refused and what is said
when nothing matches."""

import errno
import json
import sys
from pathlib import Path

import pytest

from advisor.logs import query
from advisor.logs.__main__ import main

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "data" / "log-samples" / "small-server.txt"
BACKWARD = ROOT / "data" / "log-samples" / "newest-first.txt"
A, B = "203.0.113.50", "198.51.100.9"


def write(tmp_path, *messages: str) -> Path:
    """A log with one sshd message a second. "7|text" sets the process id, which is 1 without it."""
    rows = []
    for i, message in enumerate(messages):
        pid, _, text = message.rpartition("|")
        rows.append(f"Nov  3 08:{i // 60:02d}:{i % 60:02d} web1 sshd[{pid or 1}]: {text}\n")
    path = tmp_path / "a.txt"
    path.write_text("".join(rows), encoding="utf-8", newline="\n")
    return path


def failed(user="root", source=A, port=5, method="password") -> str:
    return f"Failed {method} for {user} from {source} port {port} ssh2"


def accepted(user="root", source=A, port=6, method="password") -> str:
    return f"Accepted {method} for {user} from {source} port {port} ssh2"


def closed(user="root", source=A, port=5) -> str:
    return f"Connection closed by authenticating user {user} {source} port {port} [preauth]"


def ask(capsys, *args) -> dict:
    assert main([*map(str, args), "--json"]) == 0
    return json.loads(capsys.readouterr().out)


def text_of(capsys, *args) -> str:
    assert main([*map(str, args)]) == 0
    return capsys.readouterr().out


def refused(capsys, *args) -> str:
    """The error, after checking that it is one plain line and nothing was printed."""
    assert main([*map(str, args)]) == 2
    out, err = capsys.readouterr()
    assert out == "" and err.count("\n") == 1 and err.strip()
    return err


# --- probes ---


def outcomes(capsys, path) -> list[tuple]:
    return [(m["line"], m["outcome"]) for m in ask(capsys, "find", path)["matches"]]


def test_a_connection_that_names_a_user_and_gives_up_is_one_probe(tmp_path, capsys):
    path = write(tmp_path, "Invalid user bob from 192.0.2.1 port 5",
                 "Connection closed by invalid user bob 192.0.2.1 port 5 [preauth]")  # fmt: skip

    assert outcomes(capsys, path) == [(1, "probe")]


def test_a_repeated_line_can_be_the_only_sign_of_a_probe_and_still_counts_once(tmp_path, capsys):
    path = write(tmp_path, f"message repeated 3 times: [ {closed()}]")

    match = ask(capsys, "find", path)["matches"][0]

    assert (match["outcome"], match["count"]) == ("probe", 1)


def test_a_login_line_before_or_after_cancels_a_probe(tmp_path, capsys):
    assert outcomes(capsys, write(tmp_path, failed(), closed())) == [(1, "failed")]
    assert outcomes(capsys, write(tmp_path, closed(), failed())) == [(2, "failed")]
    assert outcomes(capsys, write(tmp_path, closed(), accepted(port=5), closed())) == [
        (2, "accepted")
    ]


def test_another_process_port_or_address_is_another_connection(tmp_path, capsys):
    path = write(
        tmp_path, failed(), "2|" + closed(), closed(port=9), closed(source=B), closed(source=B)
    )

    assert outcomes(capsys, path) == [(1, "failed"), (2, "probe"), (3, "probe"), (4, "probe")]


def test_failed_none_does_not_stop_a_connection_being_a_probe(tmp_path, capsys):
    path = write(tmp_path, failed(method="none"), closed())

    assert outcomes(capsys, path) == [(2, "probe")]


def test_with_no_port_on_the_line_a_probe_is_the_process_address_and_name(tmp_path, capsys):
    invalid = f"Invalid user bob from {A}"
    login = failed(user="invalid user bob")

    assert outcomes(capsys, write(tmp_path, invalid, invalid)) == [(1, "probe")]
    assert outcomes(capsys, write(tmp_path, invalid, login)) == [(2, "failed")]
    assert outcomes(capsys, write(tmp_path, login, invalid)) == [(1, "failed")]
    assert outcomes(capsys, write(tmp_path, invalid, "2|" + login, failed(source=B))) == [
        (1, "probe"), (2, "failed"), (3, "failed"),
    ]  # fmt: skip


def test_a_login_cancels_a_probe_by_name_when_its_port_was_used_before(tmp_path, capsys):
    names = ("alice", "bob")
    pairs = [(failed(user=f"invalid user {n}"), f"Invalid user {n} from {A}") for n in names]
    path = write(tmp_path, *[line for pair in pairs for line in pair])

    assert outcomes(capsys, path) == [(1, "failed"), (3, "failed")]


def test_the_cap_covers_names_held_for_one_connection(tmp_path, capsys, monkeypatch):
    path = write(tmp_path, *[failed(user=f"u{i}") for i in range(4)])
    monkeypatch.setattr(query, "MOST_HELD", 3)

    assert "users" in refused(capsys, "find", path)


def test_a_log_with_no_process_ids_and_no_ports_keeps_two_names_apart(tmp_path, capsys):
    path = write(tmp_path, f"Invalid user bob from {A}", f"Invalid user 5 from {A}", accepted())
    path.write_text(path.read_text().replace("sshd[1]", "sshd"))

    assert outcomes(capsys, path) == [(1, "probe"), (2, "probe"), (3, "accepted")]


# --- find ---


def test_find_filters_and_keeps_file_order(capsys):
    guest = ask(capsys, "find", SERVER, "--source", B)
    both = ask(capsys, "find", SERVER, "--user", "backup", "--outcome", "accepted")

    assert [m["line"] for m in guest["matches"]] == [23, 25]
    assert [(m["line"], m["method"]) for m in both["matches"]] == [(19, "password")]


def test_the_limit_keeps_the_first_lines_even_when_a_probe_is_settled_last(tmp_path, capsys):
    path = write(tmp_path, closed(port=1), "2|" + failed(), "3|" + failed(port=7), closed(port=8))

    answer = ask(capsys, "find", path, "--limit", 2)

    assert (answer["matched"], answer["shown"]) == (4, 2)
    assert [m["line"] for m in answer["matches"]] == [1, 2]
    assert "Showing 2 of 4" in text_of(capsys, "find", path, "--limit", 2)


def test_find_by_lines_shows_them_whatever_they_are(capsys):
    answer = ask(capsys, "find", SERVER, "--lines", "20-22")

    assert answer["matched"] == 3
    assert [(m["line"], m["group"]) for m in answer["matches"]] == [
        (20, "known"), (21, "blank"), (22, "login"),
    ]  # fmt: skip
    assert set(answer["matches"][0]) == {"line", "group", "text"}


def test_a_range_past_the_end_says_how_long_the_file_is(capsys):
    assert ask(capsys, "find", SERVER, "--lines", "900-910")["matched"] == 0
    assert "The file has 27 lines" in text_of(capsys, "find", SERVER, "--lines", "900-910")


def test_no_match_says_how_much_was_read_and_never_that_there_were_none(capsys):
    for args in (["find", SERVER, "--user", "nobody"],
                 ["count", SERVER, "--by", "user", "--user", "nobody"]):  # fmt: skip
        text = text_of(capsys, *args)

        assert "No match in the 10 login lines read. 1 lines were not recognised." in text
        assert "no failed" not in text.lower()


def test_logins_with_nothing_to_list_says_the_same(tmp_path, capsys):
    path = write(tmp_path, accepted(), "odd")

    assert ask(capsys, "logins", path)["sources"] == []
    assert "No match in the 1 login lines read. 1 lines" in text_of(capsys, "logins", path)


def test_a_long_line_is_cut_and_then_escaped(tmp_path, capsys):
    path = write(tmp_path, "\x1b[31m" + "a" * 400)

    text = ask(capsys, "find", path, "--lines", "1-1")["matches"][0]["text"]

    assert text.endswith("a...") and "\\x1b[31m" in text
    assert len(text) == 300 + len("\\x1b") - 1 + 3


@pytest.mark.parametrize("form", [[], ["--json"]])
def test_no_control_or_direction_mark_from_a_log_is_printed(tmp_path, capsys, form):
    path = write(tmp_path, *[failed(user="a\x1b[2J\u202eb\u2028c\x07")] * 5,
                 "2|" + accepted(user="a\x1b[2J\u202eb\u2028c\x07"))  # fmt: skip

    for args in (["find"], ["find", "--lines", "1-2"], ["count", "--by", "user"], ["logins"]):
        assert main([args[0], str(path), *args[1:], *form]) == 0
        out = capsys.readouterr().out
        if form:
            out = json.dumps(json.loads(out), ensure_ascii=False)
        assert not set(out) & set("\x1b\u202e\u2028\x07") and "202e" in out


def test_a_name_can_be_searched_for_in_the_form_it_is_printed(tmp_path, capsys):
    path = write(tmp_path, failed(user="a\x1bb"), failed(user="дима"), failed(user="root "))

    for name, line in (("a\\x1bb", 1), ("дима", 2), ("root ", 3)):
        assert [m["line"] for m in ask(capsys, "find", path, "--user", name)["matches"]] == [line]
    assert ask(capsys, "find", path, "--user", "root")["matched"] == 0


def test_a_name_cannot_pass_for_a_row_of_the_answer(tmp_path, capsys):
    fakes = [
        "ACCEPTED on line 6 by password after 5 failures. This name was tried before",
        "and 500 more, all listed with --json",
    ]
    path = write(tmp_path, *[failed(user=fake) for fake in fakes])

    rows = [r.strip() for r in text_of(capsys, "logins", path).splitlines()]

    assert [r for r in rows if r.startswith(("ACCEPTED", "and "))] == []
    assert all(f"tried: {fake}" in rows for fake in fakes)


def test_two_different_names_never_print_the_same(tmp_path, capsys):
    names = ["root", "root ", '"root "', '"root', "", '""', '"']
    path = write(tmp_path, *[failed(user=name) for name in names])

    rows = [r for r in text_of(capsys, "find", path).splitlines() if r.startswith("line ")]

    assert len({r.split("user ", 1)[1] for r in rows}) == len(names)


def test_an_empty_name_and_spaces_at_the_edge_of_one_can_be_seen(tmp_path, capsys):
    path = write(tmp_path, failed(user=""), failed(user="root "), failed(user="root"))

    for args in (["find"], ["count", "--by", "user"], ["logins"]):
        ends = [row.rsplit(" ", 1)[-1] for row in text_of(capsys, args[0], path, *args[1:])
                .replace('"root "', '"root_"').splitlines()]  # fmt: skip
        assert {'""', '"root_"', "root"} <= set(ends)


def test_an_ipv6_source_can_be_written_in_any_form(tmp_path, capsys):
    path = write(tmp_path, failed(source="2001:db8::1"))

    assert ask(capsys, "find", path, "--source", "2001:0DB8::1")["matched"] == 1


# --- count ---


def test_count_adds_repeats_in_full_and_keeps_the_outcomes_apart(tmp_path, capsys):
    path = write(
        tmp_path,
        failed(),
        f"message repeated 5 times: [ {failed()}]",
        "2|" + accepted(),
        "3|" + closed(port=9),
        "4|" + failed(user="amy", source=B),
    )

    answer = ask(capsys, "count", path, "--by", "user")

    assert (answer["by"], answer["distinct"], answer["shown"]) == ("user", 2, 2)
    assert answer["values"] == [
        {"value": "root", "failed": 6, "accepted": 1, "probe": 1, "first_line": 1, "last_line": 4},
        {"value": "amy", "failed": 1, "accepted": 0, "probe": 0, "first_line": 5, "last_line": 5},
    ]


def test_count_covers_only_what_matches_the_filters(tmp_path, capsys):
    path = write(tmp_path, accepted(), failed(), failed(source=B), accepted())

    answer = ask(capsys, "count", path, "--by", "source", "--outcome", "failed")

    assert [(v["value"], v["failed"], v["accepted"], v["first_line"], v["last_line"])
            for v in answer["values"]] == [(B, 1, 0, 3, 3), (A, 1, 0, 2, 2)]  # fmt: skip


def test_count_says_when_the_limit_cut_it(capsys):
    answer = ask(capsys, "count", SERVER, "--by", "user", "--limit", 1)

    assert (answer["distinct"], answer["shown"]) == (9, 1)
    assert answer["values"][0]["value"] == "backup"
    assert "Showing 1 of 9" in text_of(capsys, "count", SERVER, "--by", "user", "--limit", 1)


def test_a_name_that_looks_like_columns_is_last_on_its_row(tmp_path, capsys):
    fake = "root  failed 0  accepted 9"
    path = write(tmp_path, failed(user=fake))

    row = next(r for r in text_of(capsys, "count", path, "--by", "user").splitlines() if fake in r)

    assert row.endswith(fake) and row.index("failed 1") < row.index(fake)


# --- logins ---


def test_logins_shows_an_accepted_login_after_enough_failures(capsys):
    answer = ask(capsys, "logins", SERVER)

    assert answer["min_failures"] == 5
    assert [s["source"] for s in answer["sources"]] == [A, "192.0.2.10", B]
    assert answer["sources"][0] == {
        "source": A,
        "failed": 9,
        "failed_by_method": {"password": 9},
        "probes": 0,
        "users_tried": ["admin", "backup", "oracle", "root from 192.0.2.10 port 22 ssh2", "test"],
        "first_line": 9,
        "last_line": 22,
        "first_time": "Nov  3 08:00:27",
        "last_time": "Nov  3 08:01:03",
        "accepted_after": [
            {"line": 19, "user": "backup", "method": "password", "failures_before": 8,
             "user_was_tried": True},
        ],
    }  # fmt: skip
    assert (answer["sources"][2]["probes"], answer["sources"][2]["failed_by_method"]) == (2, {})


def test_a_login_before_the_failures_is_not_after_them(tmp_path, capsys):
    path = write(tmp_path, accepted(), *[failed()] * 5)

    assert ask(capsys, "logins", path)["sources"][0]["accepted_after"] == []


def test_failures_from_another_address_do_not_count(tmp_path, capsys):
    path = write(tmp_path, *[failed(source=B)] * 5, *[failed()] * 4, accepted())

    assert [s["accepted_after"] for s in ask(capsys, "logins", path)["sources"]] == [[], []]


def test_the_threshold_is_at_least_n_over_every_method(tmp_path, capsys):
    path = write(tmp_path, failed(), failed(method="publickey"), failed(), accepted())

    three = ask(capsys, "logins", path, "--min-failures", 3)["sources"][0]
    four = ask(capsys, "logins", path, "--min-failures", 4)["sources"][0]

    assert three["accepted_after"][0]["failures_before"] == 3
    assert three["failed_by_method"] == {"password": 2, "publickey": 1}
    assert four["accepted_after"] == []


def test_a_user_was_tried_only_by_an_earlier_failure_or_a_probe_that_stands(tmp_path, capsys):
    guesses = [failed(user="other")] * 5

    def tried(*rest: str) -> bool:
        source = ask(capsys, "logins", write(tmp_path, *guesses, *rest))["sources"][0]
        return source["accepted_after"][0]["user_was_tried"]

    login = "2|" + accepted(user="deploy")
    probe = "3|" + closed(user="deploy", port=9)
    assert tried(login) is False
    assert tried(probe, login) is True
    assert tried(login, probe) is False
    # The failure that comes later takes the probe away and it is not before the login.
    assert tried(probe, login, "3|" + failed(user="deploy", port=9)) is False


def test_logins_refuses_a_file_that_runs_newest_first(capsys):
    error = refused(capsys, "logins", BACKWARD, "--json")

    assert error == "newest-first.txt runs newest first. Export it oldest first.\n"


def test_logins_says_when_the_order_is_not_known(tmp_path, capsys):
    path = tmp_path / "a.txt"
    path.write_text(
        "".join(f"Nov  3 08:00:01 web1 sshd[1]: {m}\n" for m in [accepted(), *[failed()] * 6])
    )

    assert "could not be worked out" in text_of(capsys, "logins", path)
    assert "could not be worked out" not in text_of(capsys, "logins", SERVER)


def test_every_logins_answer_says_what_it_does_not_detect(tmp_path, capsys):
    for path in (SERVER, write(tmp_path, accepted())):
        text = text_of(capsys, "logins", path)
        assert "spread over many addresses" in text
        assert "attack" not in text.lower()


# --- limits and errors ---


@pytest.mark.parametrize(
    ("args", "words"),
    [
        (["count", "--by", "user", "--outcome", "failed"], "users"),
        (["count", "--by", "source", "--outcome", "failed"], "addresses"),
        (["find"], "connections"),
        (["logins"], "connections"),
    ],
)
def test_past_the_cap_there_is_an_error_and_no_partial_answer(
    tmp_path, capsys, monkeypatch, args, words
):
    messages = [failed(user=f"u{i}", source=f"192.0.2.{i}", port=i) for i in range(1, 5)]
    path = write(tmp_path, *messages)
    command = [args[0], path, *args[1:]]
    monkeypatch.setattr(query, "MOST_HELD", 4)
    assert main([*map(str, command)]) == 0
    capsys.readouterr()

    monkeypatch.setattr(query, "MOST_HELD", 3)
    assert words in refused(capsys, *command)


def test_the_cap_covers_names_held_for_each_address(tmp_path, capsys, monkeypatch):
    path = write(tmp_path, *[failed(user=f"u{i}") for i in range(4)])
    monkeypatch.setattr(query, "MOST_HELD", 3)

    assert "users" in refused(capsys, "logins", path)


def test_a_question_that_needs_no_connections_does_not_hold_them(tmp_path, capsys, monkeypatch):
    path = write(tmp_path, *[failed(port=i) for i in range(1, 9)])
    monkeypatch.setattr(query, "MOST_HELD", 3)

    assert ask(capsys, "find", path, "--outcome", "failed")["matched"] == 8
    assert ask(capsys, "describe", path)["lines"]["login"] == 8
    assert ask(capsys, "find", path, "--lines", "1-8")["matched"] == 8


@pytest.mark.parametrize(
    ("args", "words"),
    [
        ([], "command"),
        (["nope", SERVER], "nope"),
        (["find"], "FILE"),
        (["find", SERVER, "--outcome", "maybe"], "maybe"),
        (["find", SERVER, "--limit", "0"], "--limit"),
        (["find", SERVER, "--limit", "x"], "--limit"),
        (["find", SERVER, "--limit", "9" * 16], "up to 15 digits"),
        (["count", SERVER], "--by"),
        (["logins", SERVER, "--min-failures", "0"], "--min-failures"),
        (["find", SERVER, "--source", "203.0.113.0/24"], "203.0.113.0/24"),
        (["find", SERVER, "--lines", "5"], "--lines"),
        (["find", SERVER, "--lines", "0-5"], "--lines"),
        (["find", SERVER, "--lines", "9-5"], "--lines"),
        (["find", SERVER, "--lines", "1-" + "9" * 5000], "--lines"),
        (["find", SERVER, "--lines", "1-5", "--user", "root"], "--lines"),
        (["find", SERVER, "--lines", "1-5", "--outcome", "failed"], "--lines"),
    ],
)
def test_an_argument_that_cannot_be_used_is_one_plain_line(capsys, args, words):
    assert words in refused(capsys, *args)


def test_a_closed_pipe_is_exit_1_and_a_full_disk_is_an_error(capsys, monkeypatch):
    class Broken:
        def __init__(self, code: int) -> None:
            self.code = code

        def write(self, text: str) -> None:
            raise OSError(self.code, "refused")

        def flush(self) -> None: ...

    for code, exit_code in ((errno.EPIPE, 1), (errno.EINVAL, 1), (errno.ENOSPC, 2)):
        with monkeypatch.context() as patch:
            patch.setattr(sys, "stdout", Broken(code))
            assert main(["describe", str(SERVER)]) == exit_code
        assert ("refused" in capsys.readouterr().err) == (exit_code == 2)


def test_the_example_and_the_grep_counts_in_the_write_up_are_real(capsys):
    write_up = (ROOT / "docs" / "logs.md").read_text(encoding="utf-8")
    command = "$ python -m advisor.logs logins data/log-samples/small-server.txt\n"
    assert f"```\n{command}{text_of(capsys, 'logins', SERVER)}```\n" in write_up

    failures = [x for x in SERVER.read_text(encoding="utf-8").split("\n") if "Failed password" in x]
    matches = sum("from 192.0.2.10" in line for line in failures)
    assert f'`grep -c "Failed password"` gives {len(failures)}.' in write_up
    assert f'`grep "Failed password" | grep -c "from 192.0.2.10"` gives {matches}.' in write_up

    counted = {s["source"]: s["failed"] for s in ask(capsys, "logins", SERVER)["sources"]}
    assert f"The tool counts {sum(counted.values())} failures" in write_up
    assert f"Only {counted['192.0.2.10']} of those came from that address" in write_up

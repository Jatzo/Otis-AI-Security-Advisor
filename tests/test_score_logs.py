"""Scoring the frozen log questions once, and the guard on them, in throwaway git repositories.

A fake reader stands in, so these check the scorer alone.
"""

import json
import subprocess

import pytest
from git_repo import commit, git, write
from script_loader import load_script

guard = load_script("check_eval_logs_frozen", "scripts/check_eval_logs_frozen.py")
scorer = load_script("score_logs", "scripts/score_logs.py")

ASKED = {
    "id": "q01", "question": "Who failed?", "args": ["count", "a.txt", "--by", "user"], "exit": 0,
    "expect": {"distinct": 1, "values": [{"value": "root", "failed": 3}]},
    "trap": None, "partial": False,
}  # fmt: skip
REFUSED = {
    "id": "q02", "question": "Who got in?", "args": ["logins", "b.txt"], "exit": 2,
    "expect": {"error": "newest first"}, "trap": "order", "partial": True,
}  # fmt: skip
RIGHT = {"distinct": 1, "order": "forward", "values": [{"value": "root", "failed": 3, "probe": 0}]}


def right(args):
    if args[0] == "logins":
        return 2, "", "This file runs newest first. Export it oldest first.\n"
    return 0, json.dumps(RIGHT), ""


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    write(tmp_path, guard.QUESTIONS, json.dumps({"questions": [ASKED, REFUSED]}))
    write(tmp_path, guard.SCORER, "scorer\n")
    commit(tmp_path, "freeze")
    git(tmp_path, "tag", guard.TAG)
    write(tmp_path, f"{guard.READER}/logs/__main__.py", "reader\n")
    commit(tmp_path, "reader")
    git(tmp_path, "tag", guard.READER_TAG)
    return tmp_path


def test_a_right_answer_passes_and_keys_the_question_does_not_list_are_ignored():
    row = scorer.score_question(ASKED, right)

    assert row["passed"] and row["wrong"] == []


@pytest.mark.parametrize(
    ("answer", "said"),
    [
        ({**RIGHT, "distinct": 2}, "answer.distinct is 2 and not 1"),
        ({**RIGHT, "distinct": True}, "answer.distinct is true and not 1"),
        ({"distinct": 1}, "answer.values is missing"),
        ({**RIGHT, "values": []}, "answer.values has 0 entries and not 1"),
        ({**RIGHT, "values": [{"value": "root", "failed": 4}]}, "answer.values[0].failed is 4"),
    ],
)
def test_a_wrong_answer_fails_and_says_where(answer, said):
    row = scorer.score_question(ASKED, lambda _: (0, json.dumps(answer), ""))

    assert not row["passed"]
    assert said in row["wrong"][0]


@pytest.mark.parametrize(
    "answer",
    [
        (0, "{}", ""),
        (2, "", "ValueError: something else"),
        (2, "", "Traceback (most recent call last):\n  newest first"),
        (2, '{"sources": []}', "a.txt runs newest first."),
    ],
)
def test_a_refusal_needs_its_exit_code_and_its_own_words_on_one_line(answer):
    assert not scorer.score_question(REFUSED, lambda _: answer)["passed"]


@pytest.mark.parametrize("key", ["lines", "failed_by_method"])
def test_an_extra_count_or_method_is_a_wrong_answer(key):
    asked = {**ASKED, "expect": {key: {"password": 5}}}
    answer = {key: {"password": 5, "magic": 1}}

    row = scorer.score_question(asked, lambda _: (0, json.dumps(answer), ""))

    assert row["wrong"] == [f"answer.{key}.magic was not expected"]


def test_a_new_reader_file_is_seen_even_when_git_is_set_to_hide_untracked_files(repo):
    git(repo, "config", "status.showUntrackedFiles", "no")
    write(repo, f"{guard.READER}/logs/new.py", "extra\n")

    assert any("uncommitted" in p for p in scorer.freeze_problems(repo))


def hangs(_):
    raise subprocess.TimeoutExpired("reader", 1)


@pytest.mark.parametrize(
    "start",
    [
        lambda _: (1, "", "No module named advisor.logs"),
        lambda _: (0, "usage: advisor.logs", ""),  # it starts and cannot answer
        hangs,
    ],
)
def test_a_reader_that_cannot_answer_does_not_use_up_the_run(start, monkeypatch, capsys):
    monkeypatch.setattr(scorer, "start", start)
    monkeypatch.setattr(scorer, "run", lambda _: pytest.fail("it scored"))

    assert scorer.main([]) == 1
    err = capsys.readouterr().err
    assert err.startswith("FAIL: The reader does not work") and len(err.splitlines()) == 1


def test_a_reader_that_answers_a_development_log_goes_on_to_be_scored(monkeypatch):
    asked = []
    monkeypatch.setattr(scorer, "start", lambda args: asked.append(args) or (0, "{}", ""))
    monkeypatch.setattr(scorer, "run", lambda _: {"passed": 1, "total": 1})

    assert scorer.main([]) == 0
    assert asked == [["describe", str(scorer.ROOT / "data/log-samples/small-server.txt"), "--json"]]


def test_the_reader_is_told_to_write_utf_8(monkeypatch):
    seen = {}

    def record(command, **options):
        seen.update(options["env"])
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(scorer.subprocess, "run", record)
    scorer.start(["--help"])

    assert seen["PYTHONIOENCODING"] == "utf-8"


@pytest.mark.parametrize("name", ["check_eval_logs_frozen.py", "frozen_check.py"])
def test_an_uncommitted_edit_to_the_guard_stops_the_run(repo, name):
    write(repo, f"scripts/{name}", "looser\n")

    assert any(name in p for p in scorer.freeze_problems(repo))


def test_a_text_question_needs_each_sentence_in_the_printed_answer():
    asked = {**ASKED, "expect": {"says": ["No match in 0 lines."], "never_says": ["Failed login"]}}

    assert scorer.score_question(asked, lambda _: (0, "No match in 0 lines.", ""))["passed"]
    for said in ("No match.", "No match in 0 lines. There were no Failed Logins."):
        assert not scorer.score_question(asked, lambda _, s=said: (0, s, ""))["passed"]


def test_asking_for_help_does_not_score(monkeypatch):
    monkeypatch.setattr(scorer, "run", lambda _: pytest.fail("it scored"))

    with pytest.raises(SystemExit) as stopped:
        scorer.main(["--help"])
    assert stopped.value.code == 0


def test_a_committed_result_that_was_deleted_or_renamed_is_not_scored_again(repo):
    scorer.run(repo, right)
    commit(repo, "score")
    (repo / scorer.RESULTS).unlink()
    with pytest.raises(scorer.NotReady, match="scored once"):
        scorer.run(repo, right)

    git(repo, "checkout", "--", scorer.RESULTS)
    git(repo, "mv", scorer.RESULTS, f"{guard.FOLDER}/results/first.json")
    commit(repo, "rename")
    assert any("run.json was deleted" in p for p in guard.check(repo))


def test_the_questions_must_be_frozen_before_a_reader_exists(repo):
    git(repo, "tag", "-f", guard.TAG)

    assert any("were not frozen first" in p for p in guard.check(repo))


def test_a_reader_that_hangs_or_prints_no_json_fails_the_question():
    assert not scorer.score_question(ASKED, hangs)["passed"]
    assert not scorer.score_question(ASKED, lambda _: (0, "not json", ""))["passed"]


def test_it_scores_once_and_the_guard_accepts_the_result(repo):
    done = scorer.run(repo, right)

    assert (done["passed"], done["total"]) == (2, 2)
    commit(repo, "score")
    assert guard.check(repo) == []
    with pytest.raises(scorer.NotReady, match="scored once"):
        scorer.run(repo, right)


@pytest.mark.parametrize(
    ("path", "said"),
    [
        (guard.QUESTIONS, "was changed after"),
        (guard.SCORER, "is not the one in"),
        (f"{guard.READER}/triage/report.py", "was changed after eval-freeze-logs-reader-v1"),
    ],
)
def test_it_refuses_when_the_questions_the_scorer_or_the_reader_moved(repo, path, said):
    write(repo, path, "changed\n")
    commit(repo)

    with pytest.raises(scorer.NotReady, match=said):
        scorer.run(repo, right)
    assert not (repo / scorer.RESULTS).exists()


def test_it_refuses_an_uncommitted_reader_and_a_missing_reader_tag(repo):
    write(repo, f"{guard.READER}/logs/new.py", "extra\n")
    with pytest.raises(scorer.NotReady, match="uncommitted"):
        scorer.run(repo, right)

    git(repo, "tag", "-d", guard.READER_TAG)
    with pytest.raises(scorer.NotReady, match="does not exist"):
        scorer.run(repo, right)


def test_the_guard_reports_a_missing_tag_and_a_result_changed_after_it_was_added(repo):
    assert "does not exist" in guard.check(repo, "no-such-tag")[0]
    scorer.run(repo, right)
    commit(repo, "score")
    saved = repo / scorer.RESULTS
    saved.write_text(saved.read_text().replace('"passed": 2', '"passed": 3'))
    commit(repo, "edit")

    assert any("changed after it was added" in p for p in guard.check(repo))


def test_the_guard_refuses_a_result_from_another_reader(repo):
    scorer.run(repo, right)
    saved = repo / scorer.RESULTS
    saved.write_text(json.dumps({**json.loads(saved.read_text()), "reader_tree": "0" * 40}))
    commit(repo, "score")

    assert guard.check(repo) == ["run.json has a reader_tree that is not the tagged one."]

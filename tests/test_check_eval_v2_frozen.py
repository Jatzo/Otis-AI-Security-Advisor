"""The Test v2 freeze guard, run against small throwaway git repositories. No network."""

import pytest
from git_repo import commit, git, write
from script_loader import load_script

frozen_check = load_script("frozen_check", "scripts/frozen_check.py")
guard = load_script("check_eval_v2_frozen", "scripts/check_eval_v2_frozen.py")


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    write(tmp_path, "eval-v2/questions.jsonl", "q1\n")
    write(tmp_path, "eval-v2/errata.jsonl", '{"id": "v2-lk-000"}\n')
    write(tmp_path, "eval/questions.jsonl", "v1\n")
    commit(tmp_path, "freeze")
    git(tmp_path, "tag", "eval-freeze-test-v2")
    return tmp_path


def test_a_repo_that_matches_its_tag_passes(repo):
    assert guard.check(repo) == []


def test_a_change_to_v1_is_not_this_guards_business(repo):
    write(repo, "eval/questions.jsonl", "v1 changed\n")
    commit(repo)

    assert guard.check(repo) == []


def test_results_and_appended_errata_are_allowed(repo):
    write(repo, "eval-v2/results/run.jsonl", "{}\n")
    write(repo, "eval-v2/errata.jsonl", '{"id": "v2-lk-000"}\n{"id": "v2-lk-001"}\n')
    commit(repo)
    write(
        repo,
        "eval-v2/errata.jsonl",
        '{"id": "v2-lk-000"}\n{"id": "v2-lk-001"}\n{"id": "v2-lk-002"}\n',
    )
    commit(repo)

    assert guard.check(repo) == []


def test_a_frozen_file_edited_after_the_tag_is_named(repo):
    write(repo, "eval-v2/questions.jsonl", "q1 changed\n")
    commit(repo)

    (problem,) = guard.check(repo)

    assert "eval-v2/questions.jsonl was changed after eval-freeze-test-v2" in problem


def test_a_new_file_and_a_deleted_file_are_named(repo):
    write(repo, "eval-v2/extra.jsonl", "x\n")
    (repo / "eval-v2" / "questions.jsonl").unlink()
    commit(repo)

    problems = guard.check(repo)

    assert any("eval-v2/extra.jsonl is new" in p for p in problems)
    assert any("eval-v2/questions.jsonl was deleted" in p for p in problems)


def test_edited_errata_is_named(repo):
    write(repo, "eval-v2/errata.jsonl", '{"id": "v2-lk-999"}\n')
    commit(repo)

    assert any("edited, not appended to" in p for p in guard.check(repo))


def test_a_missing_tag_fails(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    write(tmp_path, "eval-v2/questions.jsonl", "q1\n")
    commit(tmp_path)

    (problem,) = guard.check(tmp_path)

    assert "does not exist" in problem


def test_an_edit_that_is_not_committed_yet_is_named_too(repo):
    write(repo, "eval-v2/questions.jsonl", "q1 edited, not committed\n")
    write(repo, "eval-v2/added_later.py", "x = 1\n")

    problems = guard.check(repo)

    assert len(problems) == 2
    assert all("uncommitted" in problem for problem in problems)
    assert any("eval-v2/questions.jsonl" in problem for problem in problems)
    assert any("eval-v2/added_later.py" in problem for problem in problems)


def test_uncommitted_results_and_errata_are_not_a_problem(repo):
    write(repo, "eval-v2/results/new-run.jsonl", "{}\n")
    errata = (repo / "eval-v2/errata.jsonl").read_text(encoding="utf-8")
    write(repo, "eval-v2/errata.jsonl", errata + '{"id": "later"}\n')

    assert guard.check(repo) == []


def test_a_rewritten_history_that_drops_the_tag_commit_fails(repo):
    git(repo, "checkout", "-q", "--orphan", "rewritten")
    commit(repo, "same files, new history")

    assert any("not an ancestor" in p for p in guard.check(repo))


def test_a_failing_git_is_a_failure_and_not_a_pass(tmp_path):
    problems = frozen_check.uncommitted(
        tmp_path, "eval-v2", "eval-v2/errata.jsonl", "eval-v2/results/"
    )

    assert problems and "git" in problems[0]


def test_an_uncommitted_rewrite_of_an_errata_line_fails_though_the_file_is_still_there(repo):
    write(repo, "eval-v2/errata.jsonl", '{"id": "v2-lk-999"}\n')

    assert any("uncommitted edit to lines already committed" in p for p in guard.check(repo))


def test_an_uncommitted_line_added_to_the_errata_is_allowed(repo):
    write(repo, "eval-v2/errata.jsonl", '{"id": "v2-lk-000"}\n{"id": "v2-lk-001"}\n')

    assert guard.check(repo) == []


def test_a_change_of_file_mode_alone_is_a_change(repo):
    git(repo, "update-index", "--chmod=+x", "eval-v2/questions.jsonl")
    commit(repo, "mode only")

    assert any("questions.jsonl was changed" in p for p in guard.check(repo))

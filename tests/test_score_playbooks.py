"""The playbook question set: its checks, its one-time scoring and its guard against late edits.

Each test builds a small library and a small git repository in tmp_path, so none needs the real
data, the real questions or the network."""

import json
from pathlib import Path

import pytest
from git_repo import commit, git, write
from script_loader import load_script
from test_triage_playbooks import build

from advisor.triage.playbooks import STOP_WORDS, load

scorer = load_script("score_playbooks", "scripts/score_playbooks.py")
guard = load_script("check_eval_playbooks_frozen", "scripts/check_eval_playbooks_frozen.py")

TAG = scorer.TAG
QUESTIONS = "eval-playbooks/questions.json"
CODE = guard.CODE
SCORER = guard.SCORER

IN = {
    "id": "q01",
    "question": "disconnect infected machines",
    "in_scope": True,
    "right_answers": [{"source": "irm", "file": "IRM-17.pdf"}],
}
PAGE_ONLY = {
    "id": "q02",
    "question": "disconnect infected machines",
    "in_scope": True,
    "right_answers": [{"source": "irm", "file": "IRM-17.pdf", "places": ["PDF page 3"]}],
}
OUT = {"id": "q03", "question": "sourdough bread recipe", "in_scope": False, "right_answers": []}


@pytest.fixture
def library(tmp_path):
    build(tmp_path)
    return load(tmp_path)


def document(library, *questions, **changes):
    doc = {
        "schema_version": 1,
        "rule": "see the guard",
        "manifest_sha256": library.manifest_sha256,
        "stop_words": sorted(STOP_WORDS),
        "questions": list(questions),
    }
    doc.update(changes)
    return doc


# --- scoring one question


def test_an_in_scope_question_passes_when_a_right_file_is_in_the_top_three(library):
    got = scorer.score_question(library, IN)

    assert got["passed"] is True
    assert got["rank"] == 1
    assert got["top"][0] == {"source": "irm", "file": "IRM-17.pdf", "place": "PDF page 3"}


def test_a_place_entry_needs_that_page_and_not_just_the_file(library):
    wrong_page = {**PAGE_ONLY, "right_answers": [
        {"source": "irm", "file": "IRM-17.pdf", "places": ["PDF page 4"]}
    ]}  # fmt: skip

    assert scorer.score_question(library, PAGE_ONLY)["passed"] is True
    assert scorer.score_question(library, wrong_page)["passed"] is False


def test_the_cut_decides_the_pass_and_the_rank_is_still_recorded(library):
    got = {}
    for page in ("PDF page 3", "PDF page 4"):
        question = {**IN, "question": "ransomware", "right_answers": [
            {"source": "irm", "file": "IRM-17.pdf", "places": [page]}
        ]}  # fmt: skip
        result = scorer.score_question(library, question, top=1)
        got[page] = (result["rank"], result["passed"])

    assert sorted(rank for rank, _ in got.values()) == [1, 2]
    assert [passed for rank, passed in got.values() if rank == 1] == [True]
    assert [passed for rank, passed in got.values() if rank == 2] == [False]


def test_a_question_with_no_right_hit_has_no_rank_and_fails(library):
    nothing = {**IN, "right_answers": [{"source": "aws", "file": "IRP-Cred.md"}]}

    got = scorer.score_question(library, nothing)

    assert got["rank"] is None
    assert got["passed"] is False


def test_an_out_of_scope_question_passes_only_on_no_result(library):
    assert scorer.score_question(library, OUT)["passed"] is True

    leaking = {**OUT, "question": "disconnect infected machines"}
    got = scorer.score_question(library, leaking)
    assert got["passed"] is False
    assert got["top"]


def test_a_question_with_no_usable_word_is_a_miss_and_not_a_crash(library):
    got = scorer.score_question(library, {**IN, "question": "it is"})

    assert got["passed"] is False
    assert got["top"] == []
    assert "no usable word" in got["error"]


# --- the question file checks itself against the library, without searching


def test_a_gold_entry_naming_an_unknown_file_or_page_is_reported(library):
    bad_file = {**IN, "right_answers": [{"source": "irm", "file": "IRM-99.pdf"}]}
    bad_page = {
        **IN,
        "id": "q04",
        "right_answers": [{"source": "irm", "file": "IRM-17.pdf", "places": ["PDF page 1"]}],
    }

    problems = scorer.gold_problems(document(library, bad_file, bad_page), library, minimum_out=0)

    assert any("q01" in p and "IRM-99.pdf" in p for p in problems)
    assert any("q04" in p and "PDF page 1" in p for p in problems)


def test_the_shape_is_checked_in_scope_needs_gold_and_out_of_scope_must_have_none(library):
    no_gold = {**IN, "right_answers": []}
    gold_on_out = {**OUT, "id": "q05", "right_answers": [{"source": "irm", "file": "IRM-17.pdf"}]}
    twin = {**IN}

    problems = scorer.gold_problems(
        document(library, no_gold, gold_on_out, twin), library, minimum_out=0
    )

    assert any("q01" in p and "no right answer" in p for p in problems)
    assert any("q05" in p and "out of scope" in p for p in problems)
    assert any("twice" in p for p in problems)


def test_a_question_with_no_usable_word_is_reported_before_scoring(library):
    stops = {**OUT, "id": "q06", "question": "what is it"}

    problems = scorer.gold_problems(document(library, IN, stops), library, minimum_out=0)

    assert any("q06" in p and "no usable" in p for p in problems)


def test_the_recorded_hits_follow_the_cut_that_judged_the_pass(library):
    got = scorer.score_question(library, {**IN, "question": "ransomware"}, top=1)

    assert len(got["top"]) == 1


def test_a_good_file_has_no_problems(library):
    assert scorer.gold_problems(document(library, IN, PAGE_ONLY, OUT), library, minimum_out=0) == []


def test_the_set_needs_five_out_of_scope_questions(library):
    problems = scorer.gold_problems(document(library, IN, OUT), library, minimum_out=5)

    assert any("out of scope" in p and "5" in p for p in problems)


# --- the freeze


@pytest.fixture
def repo(tmp_path, library):
    git(tmp_path, "init", "-q", "-b", "main")
    doc = document(library, IN, OUT)
    write(tmp_path, QUESTIONS, json.dumps(doc, indent=2) + "\n")
    write(tmp_path, CODE, "# the search\n")
    write(tmp_path, SCORER, "# the scorer\n")
    commit(tmp_path, "freeze")
    git(tmp_path, "tag", TAG)
    return tmp_path, doc


def test_a_frozen_untouched_set_has_no_freeze_problems(repo, library):
    path, doc = repo

    assert scorer.freeze_problems(path, doc, library) == []


def test_a_missing_tag_is_a_problem(repo, library):
    path, doc = repo
    git(path, "tag", "-d", TAG)

    (problem,) = scorer.freeze_problems(path, doc, library)

    assert TAG in problem


def test_a_question_file_never_committed_is_a_problem(tmp_path, library):
    git(tmp_path, "init", "-q", "-b", "main")
    doc = document(library, IN, OUT)
    write(tmp_path, CODE, "# the search\n")
    write(tmp_path, SCORER, "# the scorer\n")
    commit(tmp_path, "code only")
    git(tmp_path, "tag", TAG)
    write(tmp_path, QUESTIONS, json.dumps(doc) + "\n")

    problems = scorer.freeze_problems(tmp_path, doc, library)

    assert any(QUESTIONS in p for p in problems)


def test_an_edit_to_the_question_file_after_the_tag_is_a_problem_even_if_committed(repo, library):
    path, doc = repo
    write(path, QUESTIONS, json.dumps({**doc, "rule": "changed"}) + "\n")
    commit(path, "quiet edit")

    problems = scorer.freeze_problems(path, doc, library)

    assert any("changed after" in p for p in problems)


def test_an_uncommitted_edit_to_the_question_file_is_a_problem(repo, library):
    path, doc = repo
    write(path, QUESTIONS, json.dumps({**doc, "rule": "changed"}) + "\n")

    problems = scorer.freeze_problems(path, doc, library)

    assert any(QUESTIONS in p and "uncommitted" in p for p in problems)


def test_an_uncommitted_edit_to_the_search_code_is_a_problem(repo, library):
    path, doc = repo
    write(path, CODE, "# a different search\n")

    problems = scorer.freeze_problems(path, doc, library)

    assert any(CODE in p and "uncommitted" in p for p in problems)


@pytest.mark.parametrize("name", [CODE, SCORER])
def test_search_code_or_scorer_committed_again_after_the_tag_is_a_problem(repo, library, name):
    path, doc = repo
    write(path, name, "# tuned after the freeze\n")
    commit(path, "tuned")

    problems = scorer.freeze_problems(path, doc, library)

    assert any(name in p and "committed again" in p for p in problems)


def test_a_manifest_or_stop_word_list_that_differs_from_the_frozen_file_is_a_problem(repo, library):
    path, doc = repo

    manifest = scorer.freeze_problems(path, {**doc, "manifest_sha256": "0" * 64}, library)
    stops = scorer.freeze_problems(path, {**doc, "stop_words": ["a"]}, library)

    assert any("manifest" in p for p in manifest)
    assert any("stop word" in p for p in stops)


# --- scoring once


def test_a_run_scores_every_question_and_records_what_it_ran_against(repo, library):
    path, doc = repo
    results = path / "eval-playbooks" / "results" / "run.json"

    done = scorer.run(path, results, library=library, minimum_out=0)

    saved = json.loads(results.read_text(encoding="utf-8"))
    assert saved == done
    assert [q["id"] for q in saved["questions"]] == ["q01", "q03"]
    assert saved["passed"] == {
        "in_scope": 1,
        "in_scope_total": 1,
        "out_of_scope": 1,
        "out_of_scope_total": 1,
    }
    assert saved["manifest_sha256"] == library.manifest_sha256
    assert saved["questions_blob"] == git(path, "rev-parse", f"{TAG}:{QUESTIONS}").strip()
    assert saved["code_blob"] == git(path, "rev-parse", f"HEAD:{CODE}").strip()
    assert saved["head"] == git(path, "rev-parse", "HEAD").strip()
    assert saved["tag"] == TAG


def test_a_second_run_is_refused_and_leaves_the_first_result_alone(repo, library):
    path, _ = repo
    results = path / "eval-playbooks" / "results" / "run.json"
    scorer.run(path, results, library=library, minimum_out=0)
    first = results.read_bytes()

    with pytest.raises(scorer.NotReady, match="already"):
        scorer.run(path, results, library=library, minimum_out=0)

    assert results.read_bytes() == first


def test_a_failure_part_way_leaves_no_result_file(repo, library, monkeypatch):
    path, _ = repo
    results = path / "eval-playbooks" / "results" / "run.json"

    def boom(*args, **kwargs):
        raise RuntimeError("disk on fire")

    monkeypatch.setattr(scorer, "score_question", boom)

    with pytest.raises(RuntimeError):
        scorer.run(path, results, library=library, minimum_out=0)

    assert not results.exists()


def test_a_run_refuses_when_the_freeze_does_not_hold(repo, library):
    path, doc = repo
    write(path, QUESTIONS, json.dumps({**doc, "rule": "changed"}) + "\n")
    results = path / "eval-playbooks" / "results" / "run.json"

    with pytest.raises(scorer.NotReady):
        scorer.run(path, results, library=library, minimum_out=0)

    assert not results.exists()


@pytest.mark.parametrize("bad", ["{}", "[]", '{"questions": 3}', "not json"])
def test_a_question_file_of_the_wrong_shape_is_refused_and_not_a_crash(repo, library, bad):
    path, _ = repo
    write(path, QUESTIONS, bad + "\n")

    with pytest.raises(scorer.NotReady):
        scorer.run(
            path, path / "eval-playbooks" / "results" / "run.json", library=library, minimum_out=0
        )


def test_a_library_that_cannot_be_loaded_is_a_refusal_and_not_a_traceback(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    write(
        tmp_path, QUESTIONS, json.dumps({"manifest_sha256": "x", "stop_words": [], "questions": []})
    )
    commit(tmp_path, "no library")

    with pytest.raises(scorer.NotReady, match="library cannot be used"):
        scorer.run(tmp_path, tmp_path / "eval-playbooks" / "results" / "run.json")


@pytest.mark.parametrize(
    "answer",
    [
        {"source": "irm", "file": "IRM-17.pdf", "place": ["PDF page 3"]},
        {"source": "irm", "file": "IRM-17.pdf", "places": []},
        {"source": "irm", "file": "IRM-17.pdf", "places": "PDF page 3"},
        {"source": "irm", "file": "IRM-17.pdf", "places": [3]},
        {"source": "irm"},
    ],
)
def test_a_right_answer_with_a_typo_or_an_empty_places_list_is_refused(library, answer):
    doc = document(library, {**IN, "right_answers": [answer]})

    assert scorer.shape_problems(doc) == ["Question number 1 is not in the expected shape."]


def test_an_unknown_key_on_a_question_is_refused(library):
    doc = document(library, {**IN, "note": "easy"})

    assert scorer.shape_problems(doc)


def test_a_run_needs_five_out_of_scope_questions_unless_told_otherwise(repo, library):
    path, _ = repo

    with pytest.raises(scorer.NotReady, match="out of scope"):
        scorer.run(path, path / "eval-playbooks" / "results" / "run.json", library=library)


def test_a_question_missing_a_key_is_named_by_its_number(library):
    doc = document(library, {"id": "q01", "question": "x", "in_scope": True})

    assert scorer.shape_problems(doc) == ["Question number 1 is not in the expected shape."]


def test_the_command_refuses_with_exit_one_and_a_plain_line_when_the_freeze_is_missing(
    tmp_path, library, monkeypatch, capsys
):
    git(tmp_path, "init", "-q", "-b", "main")
    write(tmp_path, QUESTIONS, json.dumps(document(library, IN, OUT)))
    write(tmp_path, CODE, "# the search\n")
    write(tmp_path, SCORER, "# the scorer\n")
    commit(tmp_path, "not tagged")
    monkeypatch.setattr(scorer, "ROOT", tmp_path)

    assert scorer.main() == 1

    assert f"FAIL: The freeze tag {TAG} does not exist" in capsys.readouterr().err
    assert not (tmp_path / scorer.RESULTS).exists()


def test_the_command_scores_a_frozen_set_with_five_out_of_scope_questions_and_prints_the_tally(
    tmp_path, library, monkeypatch, capsys
):
    outs = [{**OUT, "id": f"o{i}"} for i in range(5)]
    git(tmp_path, "init", "-q", "-b", "main")
    write(tmp_path, QUESTIONS, json.dumps(document(library, IN, *outs)))
    write(tmp_path, CODE, "# the search\n")
    write(tmp_path, SCORER, "# the scorer\n")
    commit(tmp_path, "freeze")
    git(tmp_path, "tag", TAG)
    monkeypatch.setattr(scorer, "ROOT", tmp_path)

    assert scorer.main() == 0

    printed = json.loads(capsys.readouterr().out)
    assert printed["in_scope"] == 1 and printed["out_of_scope"] == 5
    assert (tmp_path / scorer.RESULTS).is_file()


# --- the guard that runs in CI


def test_the_guard_passes_on_a_repo_that_matches_its_tag(repo):
    path, _ = repo

    assert guard.check(path) == []


def test_the_guard_names_a_question_edit_made_after_the_tag(repo):
    path, doc = repo
    write(path, QUESTIONS, json.dumps({**doc, "rule": "changed"}) + "\n")
    commit(path, "quiet edit")

    (problem,) = guard.check(path)

    assert QUESTIONS in problem


def test_the_guard_allows_results_to_be_added(repo, library):
    path, _ = repo
    scorer.run(
        path, path / "eval-playbooks" / "results" / "run.json", library=library, minimum_out=0
    )
    commit(path, "scored")

    assert guard.check(path) == []


def test_the_guard_names_a_result_scored_from_another_question_file(repo, library):
    path, _ = repo
    results = path / "eval-playbooks" / "results" / "run.json"
    scorer.run(path, results, library=library, minimum_out=0)
    forged = json.loads(results.read_text(encoding="utf-8"))
    forged["questions_blob"] = "0" * 40
    results.write_text(json.dumps(forged), encoding="utf-8")
    commit(path, "forged result")

    problems = guard.check(path)

    assert any("run.json" in p and "not" in p for p in problems)


@pytest.mark.parametrize(
    ("key", "wrong"),
    [("code_blob", "1" * 40), ("scorer_blob", "2" * 40), ("manifest_sha256", "3" * 64)],
)
def test_the_guard_names_a_result_scored_on_other_code_or_another_manifest(
    repo, library, key, wrong
):
    path, _ = repo
    results = path / "eval-playbooks" / "results" / "run.json"
    scorer.run(path, results, library=library, minimum_out=0)
    changed = json.loads(results.read_text(encoding="utf-8"))
    changed[key] = wrong
    results.write_text(json.dumps(changed), encoding="utf-8")
    commit(path, "different run")

    problems = guard.check(path)

    assert any("run.json" in p for p in problems)


def test_the_guard_names_a_result_that_was_deleted_after_it_was_added(repo, library):
    path, _ = repo
    results = path / "eval-playbooks" / "results" / "run.json"
    scorer.run(path, results, library=library, minimum_out=0)
    commit(path, "scored")
    results.unlink()
    commit(path, "removed to score again")

    problems = guard.check(path)

    assert any("run.json" in p and "deleted or changed" in p for p in problems)


def test_the_guard_says_the_tag_is_missing_and_does_not_blame_the_result(repo):
    path, _ = repo
    write(path, "eval-playbooks/results/run.json", "{}")
    git(path, "tag", "-d", TAG)

    problems = guard.result_problems(path, path / "eval-playbooks" / "results" / "run.json")

    assert problems == [f"{TAG} does not hold {QUESTIONS}, so run.json cannot be checked."]


def test_a_question_with_an_empty_id_or_a_kind_that_is_not_text_is_refused(library):
    for change in ({"id": ""}, {"kind": 5}):
        assert scorer.shape_problems(document(library, {**IN, **change}))


def test_the_command_prints_one_line_and_exits_one_when_the_result_cannot_be_written(
    tmp_path, library, monkeypatch, capsys
):
    outs = [{**OUT, "id": f"o{i}"} for i in range(5)]
    git(tmp_path, "init", "-q", "-b", "main")
    write(tmp_path, QUESTIONS, json.dumps(document(library, IN, *outs)))
    write(tmp_path, CODE, "# the search\n")
    write(tmp_path, SCORER, "# the scorer\n")
    commit(tmp_path, "freeze")
    git(tmp_path, "tag", TAG)
    monkeypatch.setattr(scorer, "ROOT", tmp_path)

    def refuse(*args, **kwargs):
        raise OSError("read-only folder")

    monkeypatch.setattr(scorer.saved, "write_result", refuse)

    assert scorer.main() == 1

    assert "FAIL: read-only folder" in capsys.readouterr().err


def test_the_guard_names_a_result_file_that_cannot_be_read(repo):
    path, _ = repo
    write(path, "eval-playbooks/results/run.json", "not json")
    commit(path, "broken result")

    (problem,) = guard.check(path)

    assert "cannot be read" in problem


def test_a_saved_result_names_the_blob_of_the_question_file_it_came_from(repo, library):
    path, _ = repo
    results = path / "eval-playbooks" / "results" / "run.json"
    scorer.run(path, results, library=library, minimum_out=0)
    commit(path, "scored")

    assert guard.result_problems(path, results) == []

    write(path, QUESTIONS, "{}\n")
    commit(path, "later edit")

    assert guard.result_problems(path, results)


# --- the real question file, checked without searching

HERE = Path(__file__).resolve().parents[1]
REAL = HERE / "eval-playbooks" / "questions.json"


def test_the_real_question_file_is_well_formed_and_every_right_answer_is_an_indexed_passage():
    doc = json.loads(REAL.read_text(encoding="utf-8"))

    assert scorer.shape_problems(doc) == []
    assert scorer.gold_problems(doc, load(), minimum_out=scorer.MINIMUM_OUT) == []


def test_every_saved_real_result_comes_from_the_committed_and_tagged_question_file():
    saved = sorted((HERE / "eval-playbooks" / "results").glob("*.json"))
    tagged = guard.blob(HERE, TAG, scorer.QUESTIONS)
    if not saved or tagged is None:
        pytest.skip("no saved result, or the freeze tag is not in this checkout")

    for path in saved:
        assert guard.result_problems(HERE, path) == []

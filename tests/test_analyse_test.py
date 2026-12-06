"""The cross-row analysis: run end to end on small synthetic rows, and once on the saved dev
results copied into a scratch folder."""

import csv
import importlib.util
import json
import shutil
import sys
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "analyse_test_for_tests", Path("scripts/analyse_test.py")
)
analysis = importlib.util.module_from_spec(spec)
sys.modules["analyse_test_for_tests"] = analysis
spec.loader.exec_module(analysis)


def committed_questions(split):
    lines = Path("eval/questions.jsonl").read_text("utf-8").splitlines()
    return [q for q in map(json.loads, filter(str.strip, lines)) if q["split"] == split]


def scored(question, outcome, abstained=False, run=1):
    """The fields summarise() and the analysis read from one scored reply."""
    return {
        "id": question["id"], "type": question["type"], "subtype": question["subtype"],
        "split": question["split"], "slice": question["slice"],
        "ecosystem": question["ecosystem"], "stale_risk": question["stale_risk"],
        "maven_release": question["maven_release"], "answers_with": question["answers_with"],
        "run": run, "outcome": outcome, "abstained": abstained, "over_abstained": False,
        "f1": None, "echoed": [], "labels": {}, "problem": None, "cost_usd": None,
        "latency_s": None, "gold_verdict": None,
    }  # fmt: skip


def write_lines(path, rows):
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")


def run_analysis(monkeypatch, tmp_path, *argv):
    monkeypatch.setattr(analysis, "RESULTS", tmp_path)
    monkeypatch.setattr(sys, "argv", ["analyse_test.py", *argv])
    assert analysis.main() == 0
    report = json.loads((tmp_path / f"{argv[1]}-rows-analysis.json").read_text("utf-8"))
    table = list(csv.DictReader((tmp_path / f"{argv[1]}-per-question.csv").open(encoding="utf-8")))
    return report, table


def outcomes(questions, pattern):
    return [
        scored(q, "correct" if c == "c" else "wrong")
        for q, c in zip(questions, pattern, strict=True)
    ]


def test_the_rows_are_compared_on_the_questions_both_answered_and_listed_per_question(
    monkeypatch, tmp_path
):
    dev = committed_questions("dev")
    six = dev[:6]
    g_raw = outcomes(six, "cwcwcw")
    g_raw[3]["abstained"] = True
    write_lines(tmp_path / "baseline-dev.scored.jsonl", outcomes(six, "ccwwcw"))
    write_lines(tmp_path / "generation-dev-raw.scored.jsonl", g_raw)
    write_lines(tmp_path / "generation-dev-checked.scored.jsonl", outcomes(six, "cwcccc"))
    write_lines(
        tmp_path / "generation-dev-checked.jsonl",
        [{"id": six[0]["id"], "run": 1, "checker": {"route": "pass", "verdict": "supported"}}],
    )

    report, table = run_analysis(monkeypatch, tmp_path, "--split", "dev")

    assert report["rows_run"] == ["B", "G", "G_raw"] and report["rows_not_run"] == ["L", "S"]
    # G is right and B wrong on questions 2, 3 and 5; B is right and G wrong on question 1.
    assert report["comparisons"]["G against B"] == {
        "shared_questions": 6, "only_first_right": 3, "only_second_right": 1,
        "exact_mcnemar_p": 0.625,
    }  # fmt: skip
    assert report["comparisons"]["G_raw against B"]["only_first_right"] == 1
    assert set(report["comparisons"]) == {"G against B", "G_raw against B"}  # no L or S pairs
    assert len(table) == len(dev)  # every question gets a line, asked or not
    by_id = {row["id"]: row for row in table}
    first = by_id[six[0]["id"]]
    assert (first["B"], first["G"], first["G_raw"]) == ("correct", "correct", "correct")
    assert first["checker_route"] == "pass/supported"
    assert by_id[six[3]["id"]]["G_raw"] == "wrong*"  # an abstention is starred
    assert by_id[six[1]["id"]]["B"] == "correct" and by_id[six[1]["id"]]["G"] == "wrong"
    assert by_id[dev[10]["id"]]["B"] == "not_asked"


def test_long_context_is_listed_with_the_questions_it_was_not_asked(monkeypatch, tmp_path):
    dev = committed_questions("dev")
    write_lines(tmp_path / "baseline-dev.scored.jsonl", outcomes(dev[:4], "cccw"))
    write_lines(tmp_path / "generation-dev-checked.scored.jsonl", outcomes(dev[:4], "cwcc"))
    write_lines(tmp_path / "phase5-l-smoke-dev-raw.scored.jsonl", outcomes(dev[:2], "cw"))
    (tmp_path / "phase5-l-smoke-dev-notasked.json").write_text(json.dumps(["lk-099"]))

    report, _ = run_analysis(monkeypatch, tmp_path, "--split", "dev")

    assert "G against L" in report["comparisons"]
    assert report["long_context_not_asked"] == ["lk-099"]
    # Every row is counted on the two questions long context was asked, not on all four.
    assert report["on_the_long_context_questions"] == {"questions": 2, "B": 2, "G": 1, "L": 1}


def test_only_the_first_run_is_read_unless_another_is_asked_for(monkeypatch, tmp_path):
    dev = committed_questions("dev")[:3]
    rows = outcomes(dev, "ccc") + [scored(q, "wrong", run=2) for q in dev]
    write_lines(tmp_path / "baseline-dev.scored.jsonl", rows)
    checked = [
        {"id": dev[0]["id"], "run": number, "checker": {"route": f"route{number}", "verdict": "v"}}
        for number in (1, 2)
    ]
    write_lines(tmp_path / "generation-dev-checked.jsonl", checked)

    first, table = run_analysis(monkeypatch, tmp_path, "--split", "dev")
    assert [row["B"] for row in table[:3]] == ["correct"] * 3
    assert table[0]["checker_route"] == "route1/v"
    assert first["run"] == 1

    (tmp_path / "dev-per-question.csv").unlink()
    (tmp_path / "dev-rows-analysis.json").unlink()
    second, table = run_analysis(monkeypatch, tmp_path, "--split", "dev", "--run", "2")
    assert [row["B"] for row in table[:3]] == ["wrong"] * 3
    assert table[0]["checker_route"] == "route2/v"
    assert second["run"] == 2


def test_retrieval_and_the_system_are_checked_to_have_shown_the_same_ten_documents(
    monkeypatch, tmp_path
):
    dev = committed_questions("dev")
    one, two = dev[0]["id"], dev[1]["id"]
    ten = [f"unit-{n}" for n in range(10)]
    rows = [
        {"id": one, "top20": [*ten, "extra"], "all@10": True},
        {"id": two, "top20": [*ten, "extra"], "all@10": False},
    ]
    (tmp_path / "retrieval-dev.json").write_text(json.dumps({"results": {"R1": {"rows": rows}}}))
    write_lines(
        tmp_path / "generation-dev-raw.jsonl",
        [
            {"id": one, "run": 1, "shown": ten},
            {"id": two, "run": 1, "shown": [*ten[:9], "other"]},
        ],
    )
    write_lines(tmp_path / "generation-dev-raw.scored.jsonl", outcomes(dev[:2], "cc"))

    report, table = run_analysis(monkeypatch, tmp_path, "--split", "dev")

    assert report["retrieval_matches_system"] == {"questions_compared": 2, "different": [two]}
    assert [row["r1_had_all_evidence"] for row in table[:3]] == ["True", "False", ""]


def test_the_test_split_reads_its_own_files_and_its_flat_retrieval_file(monkeypatch, tmp_path):
    test = committed_questions("test")
    one = test[0]["id"]
    ten = [f"unit-{n}" for n in range(10)]
    write_lines(tmp_path / "baseline-test.scored.jsonl", outcomes(test[:2], "cw"))
    write_lines(tmp_path / "baseline-dev.scored.jsonl", outcomes(test[:2], "ww"))  # not read
    (tmp_path / "test-retrieval.json").write_text(
        json.dumps({"rows": [{"id": one, "top20": ten, "all@10": True}]})
    )
    write_lines(tmp_path / "test-generation-raw.jsonl", [{"id": one, "run": 1, "shown": ten}])
    write_lines(tmp_path / "test-generation-raw.scored.jsonl", outcomes(test[:1], "c"))

    report, table = run_analysis(monkeypatch, tmp_path, "--split", "test")

    assert report["split"] == "test" and report["rows_run"] == ["B", "G_raw"]
    assert len(table) == len(test)
    assert table[0]["B"] == "correct" and table[1]["B"] == "wrong"
    assert report["retrieval_matches_system"] == {"questions_compared": 1, "different": []}


def test_the_saved_dev_results_give_a_per_question_file_and_the_named_comparisons(
    tmp_path, monkeypatch
):
    results = Path("eval/results")
    names = (
        "baseline-dev.scored.jsonl", "generation-dev-raw.scored.jsonl",
        "generation-dev-checked.scored.jsonl", "generation-dev-checked.jsonl",
        "generation-dev-raw.jsonl", "retrieval-dev.json",
    )  # fmt: skip
    if not all((results / name).exists() for name in names):
        pytest.skip("the saved dev results are not in this checkout")
    for name in names:
        shutil.copy(results / name, tmp_path / name)
    dev = committed_questions("dev")
    retrieval = json.loads((results / "retrieval-dev.json").read_text("utf-8"))
    retrieved = {r["id"] for r in retrieval["results"]["R1"]["rows"]}
    shown = {r["id"] for r in analysis.read_lines(results / "generation-dev-raw.jsonl")}

    report, rows = run_analysis(monkeypatch, tmp_path, "--split", "dev")

    assert report["rows_run"] == ["B", "G", "G_raw"] and report["rows_not_run"] == ["L", "S"]
    assert len(rows) == len(dev) and {"id", "B", "G", "G_raw", "checker_route"} <= set(rows[0])
    assert report["comparisons"]["G against B"]["shared_questions"] == len(dev)
    assert report["retrieval_matches_system"] == {
        "questions_compared": len(retrieved & shown),
        "different": [],
    }

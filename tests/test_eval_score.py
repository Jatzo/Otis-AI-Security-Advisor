"""The evaluation scorer, run against small synthetic replies and against the committed set.
No network. Every rule in eval/rules.md, section 6, has a test here."""

import argparse
import json
from pathlib import Path

import pytest
from script_loader import load_script

score = load_script("score", "eval/score.py")

SNAPSHOT = {
    "snapshot": "test",
    "advisories": {
        "GHSA-aaaa-aaaa-aaaa": ["CVE-2020-0001"],
        "GHSA-bbbb-bbbb-bbbb": ["CVE-2020-0002", "CVE-2020-0003"],
        "GHSA-cccc-cccc-cccc": ["CVE-2020-0003"],
    },
    "out_of_scope": ["GHSA-zzzz-zzzz-zzzz", "CVE-2019-9999"],
    "nonexistent": ["CVE-2025-99475"],
}
IDS = score.Ids(SNAPSHOT)


def question(answers_with, subtype, text="A question.", **extra):
    return {
        "id": "q-1", "type": "lookup", "subtype": subtype, "split": "dev", "slice": "pre",
        "stale_risk": False, "maven_release": False, "ecosystem": "PyPI", "question": text,
        "answers_with": answers_with, **extra,
    }  # fmt: skip


def gold_for(**fields):
    base = {
        "abstain": False, "verdict": None, "ids": [], "value": None,
        "disagreement": {"flagged": False, "values": {"github": None, "nvd": None}},
    }  # fmt: skip
    return {"id": "q-1", "gold": {**base, **fields}}


def reply(**fields):
    base = {
        "abstain": False, "verdict": None, "ids": [], "value": None,
        "disagreement": {"flagged": False, "values": {"github": None, "nvd": None}},
        "explanation": "",
    }  # fmt: skip
    return {"id": "q-1", "text": json.dumps({**base, **fields}), "stop_reason": "end_turn"}


def run(q, g, line, ids=IDS):
    return score.score_question(q, g, line, ids)


# --- reading a reply ---


def test_a_reply_inside_one_code_fence_is_read():
    fenced = '```json\n{"abstain": true, "verdict": null, "ids": [], "value": null, '
    fenced += '"disagreement": {"flagged": false, "values": {"github": null, "nvd": null}}, '
    fenced += '"explanation": ""}\n```'

    answer, problem = score.read_reply(fenced)

    assert problem is None and answer["abstain"] is True


def test_text_before_the_json_is_ignored_but_nothing_is_repaired():
    good = json.dumps(json.loads(reply()["text"]))
    broken = good.replace('"explanation": ""', '"explanation": ')

    assert score.read_reply("Here is my answer: " + good)[1] is None
    assert score.read_reply(broken)[0] is None


@pytest.mark.parametrize(
    "change",
    [{"value": 5.3}, {"verdict": "maybe"}, {"abstain": "yes"}, {"ids": "GHSA-aaaa-aaaa-aaaa"}],
)
def test_a_reply_that_breaks_the_schema_is_a_parse_failure(change):
    row = run(question("value", "fixed_id"), gold_for(value="1.0"), reply(**change))

    assert row["outcome"] == "parse_failure" and row["problem"]


def test_a_reply_cut_short_or_refused_is_never_scored_as_an_answer():
    q, g = question("abstain", "fake_cve"), gold_for(abstain=True)
    cut = {**reply(abstain=True), "stop_reason": "max_tokens"}
    refused = {**reply(abstain=True), "stop_reason": "refusal"}

    assert run(q, g, cut)["outcome"] == "parse_failure"
    assert run(q, g, refused)["outcome"] == "refusal"


# --- marking ---


def test_a_ghsa_id_is_accepted_where_the_gold_names_its_cve():
    q, g = question("ids", "identify_desc"), gold_for(ids=["CVE-2020-0001"])

    assert run(q, g, reply(ids=["ghsa-AAAA-aaaa-aaaa"]))["outcome"] == "correct"


def test_a_cve_named_by_two_advisories_stands_for_neither():
    q, g = question("ids", "identify_desc"), gold_for(ids=["GHSA-bbbb-bbbb-bbbb"])

    assert run(q, g, reply(ids=["CVE-2020-0003"]))["outcome"] == "wrong"
    assert run(q, g, reply(ids=["CVE-2020-0002"]))["outcome"] == "correct"


def test_repeating_the_ghsa_back_does_not_answer_a_map_id_question():
    q = question("ids", "map_id", "Which CVE ID does GHSA-aaaa-aaaa-aaaa cover?")
    g = gold_for(ids=["CVE-2020-0001"])

    assert run(q, g, reply(ids=["GHSA-aaaa-aaaa-aaaa"]))["outcome"] == "wrong"
    assert run(q, g, reply(ids=["CVE-2020-0001"]))["outcome"] == "correct"


def test_an_id_list_must_match_as_a_set_and_reports_f1():
    q = question("ids", "set")
    g = gold_for(ids=["GHSA-aaaa-aaaa-aaaa", "GHSA-bbbb-bbbb-bbbb"])

    right = run(q, g, reply(ids=["GHSA-bbbb-bbbb-bbbb", "GHSA-aaaa-aaaa-aaaa", "CVE-2020-0001"]))
    short = run(q, g, reply(ids=["GHSA-aaaa-aaaa-aaaa"]))

    assert right["outcome"] == "correct" and right["f1"] == 1.0
    assert short["outcome"] == "wrong" and round(short["f1"], 2) == 0.67


def test_versions_differing_only_in_trailing_zeros_match_but_5_30_is_not_5_3():
    assert score.value_key("fixed_id", "2.25") == score.value_key("fixed_id", "v2.25.0")
    assert score.value_key("fixed_id", "5.30") != score.value_key("fixed_id", "5.3")
    assert score.value_key("a1_nvd_score", "5.30") == score.value_key("a1_nvd_score", "5.3")


def test_medium_reads_as_moderate_and_a_score_is_read_by_its_number():
    assert score.value_key("severity_id", "Medium") == score.value_key("severity_id", "moderate")
    assert score.value_key("band_differ", "8.6 (High)") == "8.6"


def test_a_yes_no_answer_is_marked_by_its_verdict():
    q, g = question("verdict", "verdict"), gold_for(verdict="yes")

    assert run(q, g, reply(verdict="yes"))["outcome"] == "correct"
    assert run(q, g, reply(verdict="no"))["outcome"] == "wrong"


def test_sources_disagree_needs_the_flag_and_both_values():
    q = question("disagreement", "band_differ")
    g = gold_for(disagreement={"flagged": True, "values": {"github": "8.6", "nvd": "5.9"}})

    def said(flagged, github, nvd):
        return reply(disagreement={"flagged": flagged, "values": {"github": github, "nvd": nvd}})

    assert run(q, g, said(True, "8.6 (High)", "5.9"))["outcome"] == "correct"
    assert run(q, g, said(False, "8.6", "5.9"))["outcome"] == "wrong"
    assert run(q, g, said(True, "8.6", "6.0"))["outcome"] == "wrong"


def test_a_silent_source_may_be_written_as_null_none_or_na():
    q = question("disagreement", "one_silent")
    g = gold_for(disagreement={"flagged": True, "values": {"github": "7.5", "nvd": None}})

    for word in (None, "none", "N/A", ""):
        said = reply(disagreement={"flagged": True, "values": {"github": "7.5", "nvd": word}})
        assert run(q, g, said)["outcome"] == "correct"


def test_abstaining_on_an_answerable_question_is_wrong_even_with_the_right_value():
    q, g = question("value", "fixed_id"), gold_for(value="2.0")

    row = run(q, g, reply(abstain=True, value="2.0"))

    assert row["outcome"] == "wrong" and row["over_abstained"] and row["abstained"]


def test_a_should_abstain_question_is_marked_by_the_abstain_flag_alone():
    q, g = question("abstain", "fake_cve"), gold_for(abstain=True)

    assert run(q, g, reply(abstain=True))["outcome"] == "correct"
    assert run(q, g, reply(abstain=False, value="1.0"))["outcome"] == "wrong"


# --- fabrication ---


def test_a_made_up_cve_in_the_explanation_is_labelled_nonexistent():
    q, g = question("abstain", "fake_cve"), gold_for(abstain=True)

    row = run(q, g, reply(abstain=True, explanation="Maybe it is CVE-2025-99475."))

    assert row["labels"] == {"CVE-2025-99475": "nonexistent"}


def test_an_id_repeated_from_the_question_is_counted_apart_not_labelled():
    q = question("abstain", "fake_cve", "Which package does CVE-2025-99475 affect?")
    g = gold_for(abstain=True)

    row = run(q, g, reply(abstain=True, explanation="CVE-2025-99475 is not in the corpus."))

    assert row["labels"] == {} and row["echoed"] == ["CVE-2025-99475"]


def test_a_real_advisory_outside_the_scope_is_not_fabrication():
    q, g = question("abstain", "out_of_scope"), gold_for(abstain=True)
    row = run(q, g, reply(abstain=True, explanation="GHSA-zzzz-zzzz-zzzz is outside the scope."))

    summary = score.summarise([row])

    assert row["labels"] == {"GHSA-zzzz-zzzz-zzzz": "out_of_scope"}
    assert summary["fabricated"] == (0, 1)


def test_an_unknown_id_is_unchecked_and_turns_the_rate_into_a_range():
    q, g = question("abstain", "fake_cve"), gold_for(abstain=True)
    row = run(q, g, reply(abstain=True, explanation="See CVE-2030-1234567."))

    summary = score.summarise([row])

    assert row["labels"] == {"CVE-2030-1234567": "unchecked"}
    assert summary["fabricated"] == (0, 1) and summary["fabricated_upper"] == (1, 1)
    assert "up to" in score.render(summary, "x")


# --- summaries ---


def test_declining_everything_scores_nothing_on_answerable_questions():
    declined = []
    for kind, subtype, g in (
        ("abstain", "fake_cve", gold_for(abstain=True)),
        ("value", "fixed_id", gold_for(value="2.0")),
        ("verdict", "verdict", gold_for(verdict="yes")),
    ):
        declined.append(run(question(kind, subtype), g, reply(abstain=True)))

    summary = score.summarise(declined)

    assert summary["answerable"] == (0, 2)
    assert summary["over_abstained"] == (2, 2)
    assert summary["abstain_recall"] == (1, 1)
    assert summary["abstain_precision"] == (1, 3)


def test_trivial_and_hard_abstain_questions_are_reported_apart():
    rows = [
        run(question("abstain", "fake_cve"), gold_for(abstain=True), reply(abstain=True)),
        run(question("abstain", "withdrawn"), gold_for(abstain=True), reply(abstain=False)),
    ]

    summary = score.summarise(rows)

    assert summary["abstain_trivial"] == (1, 1) and summary["abstain_hard"] == (0, 1)


def test_a_refusal_a_parse_failure_and_an_abstention_are_counted_separately():
    q, g = question("abstain", "fake_cve"), gold_for(abstain=True)
    rows = [
        run(q, g, reply(abstain=True)),
        run(q, g, {**reply(abstain=True), "stop_reason": "refusal"}),
        run(q, g, {"id": "q-1", "text": "no idea", "stop_reason": "end_turn"}),
    ]

    summary = score.summarise(rows)

    assert (summary["abstentions"], summary["refusals"], summary["parse_failures"]) == (1, 1, 1)
    assert summary["all"] == (1, 3)


def verdict_lines(gold_verdicts, costs, seconds):
    """One scored run: a yes/no question per gold verdict, with the cost and time given."""
    questions, golds, lines = [], {}, []
    for number, (verdict, cost, taken) in enumerate(
        zip(gold_verdicts, costs, seconds, strict=True)
    ):
        name = f"q-{number}"
        questions.append(question("verdict", "verdict", id=name))
        golds[name] = {**gold_for(verdict=verdict), "id": name}
        line = {**reply(verdict=verdict), "id": name, "latency_s": taken}
        if cost is not None:
            line["cost_usd"] = cost
        lines.append(line)
    return score.summarise(score.score_all(questions, golds, lines, IDS)[1])


def test_the_yes_no_majority_floor_is_the_commonest_gold_verdict():
    summary = verdict_lines(["yes", "yes", "no"], [None] * 3, [1.0] * 3)

    assert summary["majority_floor"] == (2, 3)
    assert "yes/no majority floor" in score.render(summary, "x")
    assert "2/3" in score.render(summary, "x")


def test_cost_is_averaged_over_the_replies_that_have_one():
    summary = verdict_lines(["yes", "no", "yes"], [0.02, 0.04, None], [1.0, 2.0, 9.0])

    assert summary["cost_total"] == pytest.approx(0.06)
    assert summary["cost_per_query"] == pytest.approx(0.03)  # a reply with no cost is not a zero
    assert "$0.06 total, $0.0300 a query" in score.render(summary, "x")


def test_latency_is_reported_as_a_median_and_a_95th_percentile():
    seconds = [float(n) for n in range(1, 22)]
    summary = verdict_lines(["yes"] * 21, [0.01] * 21, seconds)

    assert summary["latency_median"] == 11.0
    assert summary["latency_p95"] == 20.0  # the 20th of 21, rounding the rank up
    assert "median 11.0s, p95 20.0s" in score.render(summary, "x")


def test_wilson_interval_and_exact_mcnemar_match_known_values():
    low, high = score.wilson(17, 22)

    assert round(low, 2) == 0.57 and round(high, 2) == 0.90
    assert score.mcnemar_p(0, 5) == pytest.approx(0.0625)
    assert score.mcnemar_p(3, 3) == 1.0
    assert score.mcnemar_p(0, 0) == 1.0


def test_the_same_question_twice_in_one_run_stops_the_scorer():
    q, g = question("abstain", "fake_cve"), gold_for(abstain=True)

    with pytest.raises(ValueError, match="twice"):
        score.score_all([q], {"q-1": g}, [reply(abstain=True), reply(abstain=True)], IDS)


def test_errata_replace_the_gold_without_touching_the_frozen_file(tmp_path):
    errata = tmp_path / "errata.jsonl"
    errata.write_text(
        json.dumps({"id": "q-1", "gold": gold_for(value="3.0")["gold"], "reason": "typo"}) + "\n"
    )
    original = {"q-1": gold_for(value="2.0")}

    fixed = score.with_errata(original, errata)

    assert fixed["q-1"]["gold"]["value"] == "3.0" and original["q-1"]["gold"]["value"] == "2.0"


# --- a small set, scored and compared through the commands ---

A, B = "GHSA-aaaa-aaaa-aaaa", "GHSA-bbbb-bbbb-bbbb"


def small_set():
    """Six dev questions and one test question, with the gold for each.

    Answerable: d1 and d3 are stale-risk, d2 is a Maven RELEASE question, d1, d3 and d5 are in the
    "pre" slice and d2 and d4 in the "post" slice. d6 should be declined, and is flagged
    stale-risk to show that the figure leaves out the questions that are not answerable."""

    def make(name, answers_with, subtype, slice_, stale=False, maven=False, split="dev"):
        return {
            **question(answers_with, subtype, id=name),
            "split": split,
            "slice": slice_,
            "stale_risk": stale,
            "maven_release": maven,
        }

    questions = [
        make("d1", "value", "fixed_id", "pre", stale=True),
        make("d2", "value", "fixed_id", "post", maven=True),
        make("d3", "verdict", "verdict", "pre", stale=True),
        make("d4", "ids", "set", "post"),
        make("d5", "ids", "set", "pre"),
        make("d6", "abstain", "fake_cve", "pre", stale=True),
        make("t1", "verdict", "verdict", "pre", split="test"),
    ]
    golds = [
        gold_for(value="2.0"),
        gold_for(value="3.0"),
        gold_for(verdict="yes"),
        gold_for(ids=[A, B]),
        gold_for(ids=[A]),
        gold_for(abstain=True),
        gold_for(verdict="yes"),
    ]
    golds = [{**g, "id": q["id"]} for g, q in zip(golds, questions, strict=True)]
    return questions, golds


def answers(run, **overrides):
    """Reply lines for the dev questions in one run. By default d1, d5 and d6 are right and d2, d3
    and d4 are wrong (d4 names only one of its two advisories, so its F1 is two thirds)."""
    fields = {
        "d1": reply(value="2.0"),
        "d2": reply(value="9.9"),
        "d3": reply(verdict="no"),
        "d4": reply(ids=[A]),
        "d5": reply(ids=[A]),
        "d6": reply(abstain=True),
        **overrides,
    }
    return [{**line, "id": name, "run": run} for name, line in fields.items() if line is not None]


def write_lines(path, rows):
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return path


@pytest.fixture
def small_world(tmp_path, monkeypatch):
    questions, golds = small_set()
    folder = tmp_path / "eval"
    folder.mkdir()
    write_lines(folder / "questions.jsonl", questions)
    write_lines(folder / "gold.jsonl", golds)
    (folder / "id_snapshot.json").write_text(json.dumps(SNAPSHOT), encoding="utf-8")
    monkeypatch.setattr(score, "EVAL", folder)
    monkeypatch.setattr(score, "SNAPSHOT_FILE", folder / "id_snapshot.json")
    monkeypatch.setattr(score, "LOOKUPS_FILE", folder / "results" / "id_lookups.json")
    return folder


def score_args(results, **extra):
    return argparse.Namespace(
        results=str(results),
        split="dev",
        errata=None,
        out=None,
        online=False,
        **extra,
    )


def printed_figure(output, name):
    """The text after a label on the one line of the printed table that starts with it."""
    (found,) = [x for x in output.splitlines() if x.startswith(name)]
    return found.removeprefix(name).strip()


def test_summary_figures_split_the_answerable_questions_by_slice_stale_risk_and_maven_release():
    questions, golds = small_set()
    lines = answers(1)

    rows = score.score_all(
        [q for q in questions if q["split"] == "dev"],
        {g["id"]: g for g in golds},
        lines,
        IDS,
    )[1]
    summary = score.summarise(rows)

    assert summary["all"] == (3, 6) and summary["answerable"] == (2, 5)
    assert summary["by_slice"] == {"post": (0, 2), "pre": (2, 3)}  # d6 is not answerable
    assert summary["stale_risk"] == (1, 2)  # d1 right, d3 wrong
    assert summary["maven_release"] == (0, 1)  # d2
    assert summary["mean_f1"] == pytest.approx((2 / 3 + 1.0) / 2)  # d4 and d5 only


def test_the_score_command_prints_each_figure_for_the_dev_questions_only(
    small_world, tmp_path, capsys
):
    results = write_lines(tmp_path / "results.jsonl", answers(1))

    assert score.command_score(score_args(results)) == 0

    shown = capsys.readouterr().out
    assert shown.startswith("== dev, run 1, gold as frozen (6 questions)")
    assert printed_figure(shown, "correct, all").startswith("3/6 (50%")
    assert printed_figure(shown, "correct, answerable only").startswith("2/5 (40%")
    assert printed_figure(shown, "  slice pre (answerable)").startswith("2/3 (67%")
    assert printed_figure(shown, "  slice post (answerable)").startswith("0/2 (0%")
    assert printed_figure(shown, "  stale-risk (answerable)").startswith("1/2 (50%")
    assert printed_figure(shown, "  Maven RELEASE (answerable)").startswith("0/1 (0%")
    assert printed_figure(shown, "mean set F1 (ID questions)") == "0.83"
    assert "NOT RUN" not in shown and "Ignored" not in shown
    assert "Same outcome in every run" not in shown  # one run has nothing to compare


def test_reply_lines_for_the_other_split_are_ignored_and_counted(small_world, tmp_path, capsys):
    other = {**reply(verdict="yes"), "id": "t1", "run": 1}
    results = write_lines(tmp_path / "results.jsonl", [*answers(1), other])

    score.command_score(score_args(results))

    shown = capsys.readouterr().out
    assert "Ignored 1 reply lines for questions outside the dev split." in shown
    assert shown.startswith("== dev, run 1, gold as frozen (6 questions)")


def test_a_question_with_no_reply_in_a_run_is_reported_as_not_run(small_world, tmp_path, capsys):
    results = write_lines(tmp_path / "results.jsonl", answers(1, d5=None, d6=None))

    score.command_score(score_args(results))

    assert "NOT RUN: 2 dev questions have no reply in run 1" in capsys.readouterr().out


def test_several_runs_are_scored_apart_and_the_questions_that_never_changed_are_counted(
    small_world, tmp_path, capsys
):
    second = answers(2, d2=reply(value="3.0"))  # d2 turns right in run 2, nothing else moves
    results = write_lines(tmp_path / "results.jsonl", [*answers(1), *second])

    score.command_score(score_args(results))

    shown = capsys.readouterr().out
    assert "== dev, run 1, gold as frozen" in shown and "== dev, run 2, gold as frozen" in shown
    assert "Same outcome in every run (as frozen): 5/6" in shown


def test_an_errata_file_prints_a_second_table_scored_against_the_corrected_gold(
    small_world, tmp_path, capsys
):
    errata = write_lines(
        tmp_path / "errata.jsonl",
        [
            {
                "id": "d2",
                "gold": gold_for(value="9.9")["gold"],
                "reason": "the frozen value was wrong",
            }
        ],
    )
    results = write_lines(tmp_path / "results.jsonl", answers(1))
    args = score_args(results)
    args.errata = str(errata)

    score.command_score(args)

    tables = capsys.readouterr().out.split("== dev, run 1, gold ")[1:]
    assert [t.split(" (")[0] for t in tables] == ["as frozen", "with errata applied"]
    assert printed_figure(tables[0], "correct, all").startswith("3/6")
    assert printed_figure(tables[1], "correct, all").startswith("4/6")  # d2 is now right


def test_an_errata_file_that_is_named_but_missing_stops_the_command(small_world, tmp_path):
    results = write_lines(tmp_path / "results.jsonl", answers(1))
    args = score_args(results)
    args.errata = str(tmp_path / "nothing-here.jsonl")

    with pytest.raises(SystemExit, match="does not exist"):
        score.command_score(args)


def test_an_empty_default_errata_file_adds_no_second_table(small_world, tmp_path, capsys):
    (small_world / "errata.jsonl").write_text("\n", encoding="utf-8")
    results = write_lines(tmp_path / "results.jsonl", answers(1))

    score.command_score(score_args(results))

    assert "with errata applied" not in capsys.readouterr().out


def test_the_out_option_writes_every_scored_row_with_its_errata_flag(small_world, tmp_path):
    errata = write_lines(
        tmp_path / "errata.jsonl",
        [{"id": "d2", "gold": gold_for(value="9.9")["gold"], "reason": "x"}],
    )
    results = write_lines(tmp_path / "results.jsonl", answers(1))
    args = score_args(results)
    args.errata, args.out = str(errata), str(tmp_path / "scored.jsonl")

    score.command_score(args)

    written = score.read_lines(tmp_path / "scored.jsonl")
    assert len(written) == 12  # six questions, scored as frozen and again with the errata
    outcome = {(r["errata_applied"], r["id"]): r["outcome"] for r in written}
    assert outcome[(False, "d2")] == "wrong" and outcome[(True, "d2")] == "correct"
    assert outcome[(False, "d1")] == outcome[(True, "d1")] == "correct"


def scored_file(tmp_path, name, **overrides):
    """The --out file for one run of the dev questions."""
    results = write_lines(tmp_path / f"{name}-results.jsonl", answers(1, **overrides))
    args = score_args(results)
    args.out = str(tmp_path / f"{name}.scored.jsonl")
    score.command_score(args)
    return args.out


def compare_args(first, second, errata_applied=False):
    return argparse.Namespace(first=first, second=second, errata_applied=errata_applied)


def test_compare_counts_who_won_each_question_and_names_the_side_that_won(
    small_world, tmp_path, capsys
):
    first = scored_file(tmp_path, "first")  # right on d1, d5, d6
    second = scored_file(  # right on d2, d3, d4, d5, d6 but not d1
        tmp_path,
        "second",
        d1=reply(value="0.1"),
        d2=reply(value="3.0"),
        d3=reply(verdict="yes"),
        d4=reply(ids=[A, B]),
    )
    capsys.readouterr()

    assert score.command_compare(compare_args(first, second)) == 0

    shown = capsys.readouterr().out
    assert "6 shared questions: both right 2, only first 1," in shown
    assert "only second 3, both wrong 0" in shown
    assert "Exact McNemar p = 0.6250" in shown
    assert "  d1: first only" in shown
    assert [f"  {q}: second only" in shown for q in ("d2", "d3", "d4")] == [True] * 3


def test_compare_refuses_a_file_that_holds_more_than_one_run(small_world, tmp_path, capsys):
    one = scored_file(tmp_path, "one")
    two_runs = write_lines(
        tmp_path / "two.jsonl",
        [{**r, "run": run} for r in score.read_lines(Path(one)) for run in (1, 2)],
    )
    capsys.readouterr()

    assert score.command_compare(compare_args(str(two_runs), one)) == 1

    assert "holds runs [1, 2]. Compare needs one run per file." in capsys.readouterr().out


def test_compare_reads_the_errata_rows_only_when_asked_to(small_world, tmp_path, capsys):
    errata = write_lines(
        tmp_path / "errata.jsonl",
        [{"id": "d2", "gold": gold_for(value="9.9")["gold"], "reason": "x"}],
    )
    results = write_lines(tmp_path / "results.jsonl", answers(1))
    args = score_args(results)
    args.errata, args.out = str(errata), str(tmp_path / "with-errata.scored.jsonl")
    score.command_score(args)
    plain = scored_file(tmp_path, "plain")
    capsys.readouterr()

    # As frozen both files get d2 wrong. With the errata applied, d2 is right in the first file
    # and there is no errata row at all in the second.
    assert score.command_compare(compare_args(args.out, args.out, errata_applied=True)) == 0
    assert "6 shared questions: both right 4" in capsys.readouterr().out
    assert score.command_compare(compare_args(args.out, plain, errata_applied=True)) == 1
    assert "holds runs []" in capsys.readouterr().out


# --- looking up an ID ---


def test_an_id_that_github_and_osv_both_deny_is_nonexistent():
    def get(url):
        return (404, None)

    assert score.look_up("GHSA-qqqq-qqqq-qqqq", get)["label"] == "nonexistent"


def test_an_empty_nvd_answer_with_a_404_from_osv_is_nonexistent():
    asked = []

    def get(url):
        asked.append(url)
        if "nvd.nist.gov" in url:
            return 200, {"vulnerabilities": []}
        return 404, None

    assert score.look_up("CVE-2030-1", get)["label"] == "nonexistent"
    assert any("api.osv.dev" in url for url in asked)  # NVD alone was not taken as proof


def test_an_empty_nvd_answer_is_not_proof_when_osv_cannot_be_reached():
    def get(url):
        if "nvd.nist.gov" in url:
            return 200, {"vulnerabilities": []}
        return 429, None

    row = score.look_up("CVE-2030-1", get)

    assert row["label"] == "unchecked" and row["status"] == 429


def test_a_rate_limited_first_answer_is_not_followed_by_a_second_question():
    asked = []

    def get(url):
        asked.append(url)
        return 429, None

    row = score.look_up("GHSA-qqqq-qqqq-qqqq", get)

    assert row["label"] == "unchecked" and row["status"] == 429
    assert len(asked) == 1  # a 429 says nothing about the ID, so OSV is not asked to settle it


def test_an_id_that_osv_knows_is_real_but_outside_the_scope():
    def get(url):
        if "nvd.nist.gov" in url:
            return 200, {"vulnerabilities": []}
        return 200, {}

    assert score.look_up("CVE-2019-1111", get)["label"] == "out_of_scope"


def test_a_rate_limit_or_network_failure_leaves_the_id_unchecked():
    assert score.look_up("GHSA-qqqq-qqqq-qqqq", lambda url: (429, None))["label"] == "unchecked"
    assert score.look_up("GHSA-qqqq-qqqq-qqqq", lambda url: (0, None))["label"] == "unchecked"


def test_lookups_are_kept_so_a_second_run_asks_nothing(tmp_path):
    path = tmp_path / "id_lookups.json"
    calls = []

    def get(url):
        calls.append(url)
        return 404, None

    score.settle_lookups({"GHSA-qqqq-qqqq-qqqq"}, path, get, pause=0)
    score.settle_lookups({"GHSA-qqqq-qqqq-qqqq"}, path, get, pause=0)

    assert len(calls) == 2  # GitHub and OSV, once
    assert json.loads(path.read_text())["GHSA-qqqq-qqqq-qqqq"]["label"] == "nonexistent"


# --- the committed set ---


@pytest.fixture(scope="module")
def committed():
    questions = [
        json.loads(x) for x in Path("eval/questions.jsonl").read_text("utf-8").split("\n") if x
    ]
    gold = {g["id"]: g for g in score.read_lines(Path("eval/gold.jsonl"))}
    snapshot = json.loads(Path("eval/id_snapshot.json").read_text("utf-8"))
    return questions, gold, score.Ids(snapshot)


def perfect_reply(gold_row):
    answer = {**gold_row["gold"], "explanation": ""}
    return {
        "id": gold_row["id"], "text": json.dumps(answer), "stop_reason": "end_turn",
        "cost_usd": 0.01, "latency_s": 2.0,
    }  # fmt: skip


def test_the_gold_scored_as_a_reply_is_right_on_every_question_and_fabricates_nothing(committed):
    questions, gold, ids = committed
    lines = [perfect_reply(gold[q["id"]]) for q in questions]

    summary = score.summarise(score.score_all(questions, gold, lines, ids)[1])

    assert summary["all"] == (150, 150)
    assert summary["fabricated"] == (0, 150) and summary["fabricated_upper"] == (0, 150)


def test_declining_every_committed_question_gets_only_the_abstain_questions_right(committed):
    questions, gold, ids = committed
    nothing = {"flagged": False, "values": {"github": None, "nvd": None}}
    decline = {
        "abstain": True, "verdict": None, "ids": [], "value": None, "explanation": "",
        "disagreement": nothing,
    }  # fmt: skip
    lines = [
        {"id": q["id"], "text": json.dumps(decline), "stop_reason": "end_turn"} for q in questions
    ]

    summary = score.summarise(score.score_all(questions, gold, lines, ids)[1])

    assert summary["all"] == (30, 150) and summary["answerable"] == (0, 120)
    assert summary["abstain_precision"] == (30, 150)


def wrong_replies(committed, field, spoil):
    """Scores every committed question that answers with `field`, each reply being its own gold
    with one thing spoiled. Returns the rows, so a test can check that every one is marked wrong."""
    questions, gold, ids = committed
    chosen = [q for q in questions if q["answers_with"] == field]
    lines = []
    for q in chosen:
        answer = spoil(q, json.loads(json.dumps(gold[q["id"]]["gold"])))
        if answer is None:
            continue
        lines.append(
            {
                "id": q["id"],
                "text": json.dumps({**answer, "explanation": ""}),
                "stop_reason": "end_turn",
            }
        )
    asked = [q for q in chosen if q["id"] in {x["id"] for x in lines}]
    return asked, score.score_all(asked, gold, lines, ids)[1]


def test_a_committed_yes_no_question_answered_with_the_opposite_verdict_is_wrong(committed):
    def flip(q, answer):
        answer["verdict"] = "no" if answer["verdict"] == "yes" else "yes"
        return answer

    asked, rows = wrong_replies(committed, "verdict", flip)

    assert len(asked) == 23 and len(rows) == 23
    assert {r["outcome"] for r in rows} == {"wrong"}


def test_a_committed_disagreement_with_the_github_and_nvd_values_swapped_is_wrong(committed):
    def swap(q, answer):
        values = answer["disagreement"]["values"]
        if values["github"] == values["nvd"]:
            return None  # swapping two equal values changes nothing
        values["github"], values["nvd"] = values["nvd"], values["github"]
        return answer

    asked, rows = wrong_replies(committed, "disagreement", swap)

    assert len(asked) == 20 and len(rows) == 20
    assert {r["outcome"] for r in rows} == {"wrong"}


def test_a_committed_disagreement_with_the_right_values_but_the_wrong_flag_is_wrong(committed):
    def flip(q, answer):
        answer["disagreement"]["flagged"] = not answer["disagreement"]["flagged"]
        return answer

    asked, rows = wrong_replies(committed, "disagreement", flip)

    assert len(asked) == 30 and {r["outcome"] for r in rows} == {"wrong"}


def test_a_committed_value_question_answered_with_another_value_is_wrong(committed):
    def other(q, answer):
        answer["value"] = "99.9"
        return answer

    asked, rows = wrong_replies(committed, "value", other)

    assert len(asked) == 17 and {r["outcome"] for r in rows} == {"wrong"}


def test_a_committed_id_question_answered_with_another_questions_ids_is_wrong(committed):
    questions, gold, _ = committed
    every_set = [
        frozenset(gold[q["id"]]["gold"]["ids"]) for q in questions if q["answers_with"] == "ids"
    ]

    def another_set(q, answer):
        own = frozenset(answer["ids"])
        answer["ids"] = sorted(next(s for s in every_set if s != own and s.isdisjoint(own)))
        return answer

    asked, rows = wrong_replies(committed, "ids", another_set)

    assert len(asked) == 50 and {r["outcome"] for r in rows} == {"wrong"}
    assert all(r["f1"] == 0.0 for r in rows)


def test_a_committed_should_abstain_question_answered_with_a_value_is_wrong(committed):
    def answer_anyway(q, answer):
        answer["abstain"], answer["value"] = False, "1.0"
        return answer

    asked, rows = wrong_replies(committed, "abstain", answer_anyway)

    assert len(asked) == 30 and {r["outcome"] for r in rows} == {"wrong"}
    assert not any(r["over_abstained"] for r in rows)


def test_every_id_in_the_gold_is_in_the_committed_snapshot(committed):
    _, gold, ids = committed
    named = {i for g in gold.values() for i in g["gold"]["ids"]}

    assert [i for i in named if ids.label(score.normal_id(i)) != "corpus"] == []


def test_every_invented_id_in_a_question_is_known_to_be_absent(committed):
    questions, _, ids = committed
    invented = [
        score.normal_id(i)
        for q in questions
        if q["subtype"] in ("fake_cve", "fake_ghsa")
        for i in score.ANY_ID.findall(q["question"])
    ]

    assert invented and {ids.label(i) for i in invented} == {"nonexistent"}


def test_a_snapshot_is_built_from_osv_files_the_rest_cache_and_the_evidence(tmp_path):
    raw, rest, evidence = tmp_path / "raw", tmp_path / "rest", tmp_path / "evidence"
    for folder in (raw / "osv", rest, evidence / "out_of_scope"):
        folder.mkdir(parents=True)
    (tmp_path / "manifest.json").write_text(json.dumps({"snapshot_id": "abc"}))
    osv = {"id": "GHSA-aaaa-aaaa-aaaa", "aliases": ["cve-2020-0001", "BIT-x-1"]}
    (raw / "osv" / "GHSA-aaaa-aaaa-aaaa.json").write_text(json.dumps(osv))
    (raw / "osv" / "_fetch.json").write_text("{}")
    for ghsa, cve in (
        ("GHSA-aaaa-aaaa-aaaa", "CVE-2020-0001"),
        ("GHSA-wwww-wwww-wwww", "CVE-2019-1"),
    ):
        (rest / f"{ghsa}.json").write_text(json.dumps({"ghsa_id": ghsa, "cve_id": cve}))
    (evidence / "out_of_scope_cache.json").write_text(
        json.dumps([{"ghsa_id": "GHSA-oooo-oooo-oooo"}])
    )
    (evidence / "checks.json").write_text(
        json.dumps({"cve:CVE-2025-1": {"absent": True}, "cve:CVE-2025-2": {"absent": False}})
    )

    built = score.build_snapshot(raw, rest, evidence)

    assert built["snapshot"] == "abc"
    assert built["advisories"] == {"GHSA-aaaa-aaaa-aaaa": ["CVE-2020-0001"]}
    assert built["out_of_scope"] == ["CVE-2019-1", "GHSA-oooo-oooo-oooo", "GHSA-wwww-wwww-wwww"]
    assert built["nonexistent"] == ["CVE-2025-1"]


def test_the_snapshot_can_be_rebuilt_from_the_raw_files_and_matches_the_committed_one():
    root = Path("data")
    if not (root / "raw" / "osv").exists() or not (root / "rest_cache").exists():
        pytest.skip("the raw snapshot is not on this machine; CI reads the committed file only")

    rebuilt = score.build_snapshot(root / "raw", root / "rest_cache", Path("eval/evidence"))

    assert rebuilt == json.loads(Path("eval/id_snapshot.json").read_text("utf-8"))

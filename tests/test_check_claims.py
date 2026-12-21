"""The claim checker catches a wrong figure, a figure with no claim, and a source that moved."""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import check_claims as cc  # noqa: E402
import claims_data  # noqa: E402

TEXT = "The checked system was right on 66 of 110 test questions."


def toy(shows, text=TEXT):
    return cc.Claim(text, shows)


def test_a_figure_that_matches_its_computation_passes():
    claim = toy([("66", lambda: 66), ("110", lambda: 110)])
    problems, uncovered = cc.run([claim], TEXT, {})
    assert problems == []
    assert uncovered == []


def test_a_figure_that_differs_from_its_computation_is_reported():
    claim = toy([("66", lambda: 65), ("110", lambda: 110)])
    problems, _ = cc.run([claim], TEXT, {})
    assert len(problems) == 1
    assert "'66'" in problems[0]
    assert "65" in problems[0]


def test_a_number_with_no_claim_is_reported_as_uncovered():
    claim = toy([("66", lambda: 66)])
    _, uncovered = cc.run([claim], TEXT, {})
    assert len(uncovered) == 1
    assert uncovered[0].startswith("110")


def test_claim_text_that_is_not_in_the_readme_is_reported():
    claim = toy([("66", lambda: 66)], text="right on 67 of them")
    problems, _ = cc.run([claim], TEXT, {})
    assert "Text not in README" in problems[0]


def test_a_figure_is_compared_to_the_decimals_the_readme_shows():
    assert cc.same("6.3", 6.25)
    assert cc.same("60%", 60.0)
    assert cc.same("1,164", 1164)
    assert not cc.same("0.0303", 0.0313)


def test_dates_versions_and_adr_numbers_are_not_counted_as_figures():
    readme = "Closed on 5 November 2026 under ADR 0014, with PEP 440 and Maven 3.9.9 ordering."
    _, uncovered = cc.run([], readme, {})
    assert uncovered == []


def test_a_source_that_changed_since_it_was_pinned_is_reported(tmp_path, monkeypatch):
    source = tmp_path / "result.jsonl"
    source.write_text('{"a": 1}\n', encoding="utf-8")
    monkeypatch.setattr(cc, "ROOT", tmp_path)
    claim = cc.Claim(TEXT, [("66", lambda: 66), ("110", lambda: 110)], ["result.jsonl"])
    pinned = {"result.jsonl": cc.sha256(source)}
    assert cc.run([claim], TEXT, pinned)[0] == []
    source.write_text('{"a": 2}\n', encoding="utf-8")
    problems, _ = cc.run([claim], TEXT, pinned)
    assert "changed or not pinned" in problems[0]


def test_windows_and_unix_line_endings_give_the_same_pin(tmp_path):
    unix = tmp_path / "unix.txt"
    windows = tmp_path / "windows.txt"
    unix.write_bytes(b"one\ntwo\n")
    windows.write_bytes(b"one\r\ntwo\r\n")
    assert cc.sha256(unix) == cc.sha256(windows)


def test_the_real_readme_has_a_claim_for_every_figure():
    sys.path.insert(0, str(ROOT / "scripts"))
    from claims_data import CLAIMS  # noqa: PLC0415

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    problems, uncovered = cc.run(CLAIMS, readme, cc.load_pins())
    assert problems == []
    assert uncovered == []


def test_a_wrong_retrieval_depth_is_not_waved_through_as_a_label():
    _, uncovered = cc.run([], "The top 10 go to the model, and the top 12 do not.", {})
    assert len(uncovered) == 1
    assert uncovered[0].startswith("12")


def small_run():
    """A saved run with two findings, closed by the fixed file and not by the unchanged one, so the
    tests do not depend on what docs/triage-run.json holds today."""

    def rows():
        return [
            {"package": "jinja2", "advisory_id": "GHSA-a", "line": 2},
            {"package": "requests", "advisory_id": "GHSA-b", "line": 1},
        ]

    def section(**more):
        return {
            "verified": [],
            "not_verified": [],
            "not_checkable": [],
            "already_verified": 0,
            "option_lines_not_followed": 0,
            **more,
        }

    return {
        "run": {"findings": rows()},
        "verify_fixed_file": section(verified=rows()),
        "verify_unchanged_file": section(not_verified=rows()),
    }


def triage_all_closed_with(monkeypatch, change):
    """The triage claim's figure, over a small saved run after `change` has been made to it."""
    run = small_run()
    change(run)
    monkeypatch.setattr(claims_data, "doc", lambda path: run)
    return claims_data.triage_all_closed()


def refused(monkeypatch, change, message):
    with pytest.raises(ValueError, match=message):
        triage_all_closed_with(monkeypatch, change)


def test_the_triage_claim_gives_the_count_when_the_closed_findings_are_the_runs_findings(
    monkeypatch,
):
    assert triage_all_closed_with(monkeypatch, lambda run: None) == 2


def test_the_triage_claim_holds_for_the_run_that_is_saved_in_the_repository():
    assert claims_data.triage_all_closed() == 11


def test_the_triage_claim_refuses_when_the_fixed_file_closed_fewer_findings_than_were_found(
    monkeypatch,
):
    def close_fewer(run):
        run["verify_fixed_file"]["verified"].pop()

    refused(monkeypatch, close_fewer, "did not close exactly")


def test_the_triage_claim_refuses_when_the_run_found_more_than_was_closed(monkeypatch):
    def add_finding(run):
        run["run"]["findings"].append({"package": "x", "advisory_id": "GHSA-c", "line": 3})

    refused(monkeypatch, add_finding, "did not close exactly")


def test_the_triage_claim_refuses_when_one_finding_is_closed_twice_and_another_not_at_all(
    monkeypatch,
):
    def close_twice(run):
        closed = run["verify_fixed_file"]["verified"]
        closed[-1] = dict(closed[0])

    refused(monkeypatch, close_twice, "did not close exactly")


def test_the_triage_claim_refuses_when_an_extra_row_is_unverified_though_all_closed(monkeypatch):
    def add_row(run):
        run["verify_fixed_file"]["not_verified"].append({"package": "x"})

    refused(monkeypatch, add_row, "unverified or not checkable")


def test_the_triage_claim_refuses_when_the_fixed_file_has_a_finding_not_checkable(monkeypatch):
    def add_unchecked(run):
        run["verify_fixed_file"]["not_checkable"].append({"name": "x"})

    refused(monkeypatch, add_unchecked, "unverified or not checkable")


def test_the_triage_claim_refuses_when_the_unchanged_file_closed_something(monkeypatch):
    def close_early(run):
        run["verify_unchanged_file"]["verified"].append(run["verify_fixed_file"]["verified"][0])

    refused(monkeypatch, close_early, "closed or skipped")


def test_the_triage_claim_refuses_when_the_unchanged_run_left_a_finding_not_checkable(monkeypatch):
    def add_unchecked(run):
        run["verify_unchanged_file"]["not_checkable"].append({"name": "x"})

    refused(monkeypatch, add_unchecked, "closed or skipped")


def test_the_triage_claim_refuses_when_the_unchanged_run_skipped_a_finding_as_already_verified(
    monkeypatch,
):
    def skip_one(run):
        run["verify_unchanged_file"]["already_verified"] = 1

    refused(monkeypatch, skip_one, "closed or skipped")


def test_the_triage_claim_refuses_when_the_unchanged_run_examined_nothing(monkeypatch):
    def examine_nothing(run):
        run["verify_unchanged_file"]["not_verified"] = []

    refused(monkeypatch, examine_nothing, "did not examine")


@pytest.mark.parametrize("section", ["verify_fixed_file", "verify_unchanged_file"])
def test_the_triage_claim_refuses_when_verify_skipped_option_lines_in_either_run(
    monkeypatch, section
):
    def skip_lines(run):
        run[section]["option_lines_not_followed"] = 1

    refused(monkeypatch, skip_lines, "option lines")


def test_the_triage_claim_refuses_when_the_fixed_run_skipped_a_finding_as_already_verified(
    monkeypatch,
):
    def skip_one(run):
        run["verify_fixed_file"]["already_verified"] = 1

    refused(monkeypatch, skip_one, "skipped a finding")


def test_the_triage_claim_refuses_when_the_unchanged_run_examined_an_extra_finding(monkeypatch):
    def add_extra(run):
        run["verify_unchanged_file"]["not_verified"].append(
            {"package": "x", "advisory_id": "GHSA-z", "line": 9}
        )

    refused(monkeypatch, add_extra, "did not examine")


def test_the_triage_claim_refuses_when_the_unchanged_run_examined_a_different_advisory(
    monkeypatch,
):
    def swap_advisory(run):
        run["verify_unchanged_file"]["not_verified"][0]["advisory_id"] = "GHSA-other"

    refused(monkeypatch, swap_advisory, "did not examine")

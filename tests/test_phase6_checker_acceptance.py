"""The Phase 6 acceptance script's check that the committed checked files have not moved."""

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "phase6_checker_acceptance", Path("scripts/phase6_checker_acceptance.py")
)
acceptance = importlib.util.module_from_spec(spec)
sys.modules["phase6_checker_acceptance"] = acceptance
spec.loader.exec_module(acceptance)


def test_a_git_failure_stops_the_run_instead_of_reading_as_no_change(monkeypatch):
    def broken(command, **kwargs):
        return subprocess.CompletedProcess(command, 128, stdout="", stderr="fatal: boom")

    monkeypatch.setattr(acceptance.subprocess, "run", broken)

    with pytest.raises(SystemExit) as stopped:
        acceptance.moved_files(("eval/results/x.jsonl",))

    assert "git status failed" in str(stopped.value) and "boom" in str(stopped.value)


def test_a_changed_file_is_reported_and_a_clean_tree_reports_nothing(monkeypatch):
    def status(command, **kwargs):
        return subprocess.CompletedProcess(
            command, 0, stdout=" M eval/results/x.jsonl\n", stderr=""
        )

    monkeypatch.setattr(acceptance.subprocess, "run", status)
    assert acceptance.moved_files(("eval/results/x.jsonl",)) == "M eval/results/x.jsonl"

    monkeypatch.setattr(
        acceptance.subprocess, "run", lambda c, **k: subprocess.CompletedProcess(c, 0, "", "")
    )
    assert acceptance.moved_files(("eval/results/x.jsonl",)) == ""


def test_a_file_edited_and_committed_since_the_baseline_counts_as_moved(monkeypatch):
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        out = "eval/results/x.jsonl\n" if command[1] == "diff" else ""
        return subprocess.CompletedProcess(command, 0, stdout=out, stderr="")

    monkeypatch.setattr(acceptance.subprocess, "run", run)

    moved = acceptance.moved_files(("eval/results/x.jsonl",), since="abc123")

    assert moved == "eval/results/x.jsonl"
    assert ["git", "diff", "--name-only", "abc123", "--", "eval/results/x.jsonl"] in calls

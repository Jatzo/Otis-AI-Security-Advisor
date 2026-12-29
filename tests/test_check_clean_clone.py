"""The clean-clone check, run against small throwaway git repositories. No network."""

from git_repo import commit, git, write
from script_loader import load_script

check = load_script("check_clean_clone", "scripts/check_clean_clone.py")


def make_repo(path, test_body):
    git(path, "init", "-q", "-b", "main")
    write(path, ".gitignore", "data/raw/\n")
    write(path, "src/advisor/__init__.py", 'MARK = "clone"\n')
    write(path, "tests/test_one.py", test_body)
    commit(path, "start")
    return path


def test_a_suite_that_only_needs_committed_files_passes(tmp_path, capsys):
    repo = make_repo(tmp_path, "def test_ok():\n    assert True\n")
    assert check.run(repo, timeout=300) == 0
    out = capsys.readouterr().out
    assert git(repo, "rev-parse", "HEAD").strip()[:12] in out and "Passed" in out


def test_a_test_that_needs_a_gitignored_file_fails_in_the_clone(tmp_path):
    body = (
        "from pathlib import Path\n\n"
        'def test_reads_raw():\n    assert Path("data/raw/x.txt").is_file()\n'
    )
    repo = make_repo(tmp_path, body)
    write(repo, "data/raw/x.txt", "here, not in git\n")
    assert check.run(repo, timeout=300) != 0


def test_imports_come_from_the_clone_not_the_editable_install(tmp_path):
    body = "import advisor\n\ndef test_clone_package():\n    assert advisor.MARK == 'clone'\n"
    assert check.run(make_repo(tmp_path, body), timeout=300) == 0


def test_uncommitted_changes_are_left_out_and_named(tmp_path, capsys):
    repo = make_repo(tmp_path, "def test_ok():\n    assert True\n")
    write(repo, "tests/test_one.py", "def test_ok():\n    assert False\n")
    assert check.run(repo, timeout=300) == 0
    assert "not committed" in capsys.readouterr().out


def test_a_run_past_the_time_limit_fails_and_says_so(tmp_path, capsys):
    body = "import time\n\ndef test_slow():\n    time.sleep(30)\n"
    assert check.run(make_repo(tmp_path, body), timeout=3) == 1
    assert "did not finish" in capsys.readouterr().err


def test_a_timed_out_run_whose_test_left_a_process_in_the_clone_still_fails_cleanly(
    tmp_path, capsys
):
    body = (
        "import subprocess, sys, time\n\n"
        "def test_slow():\n"
        "    subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(20)'])\n"
        "    time.sleep(30)\n"
    )
    assert check.run(make_repo(tmp_path, body), timeout=3) == 1
    assert "did not finish" in capsys.readouterr().err


def test_the_callers_pytest_options_cannot_turn_a_failure_into_a_pass(tmp_path, monkeypatch):
    body = "def test_ok():\n    assert True\n\ndef test_broken():\n    assert False\n"
    monkeypatch.setenv("PYTEST_ADDOPTS", "-k test_ok")
    assert check.run(make_repo(tmp_path, body), timeout=300) != 0

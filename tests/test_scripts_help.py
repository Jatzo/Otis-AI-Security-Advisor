"""Every script answers --help with its own description and does nothing else.

Nine scripts used to ignore the flag and run in full, which rewrote tracked files and, for one of
them, called the network. The check runs each one with --help and then looks at the repository
status, which must not have moved.
"""

import hashlib
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = [
    "make_brief", "make_figures", "make_replay_gif", "make_search_gif", "count_package_tokens",
    "split_reserve", "draw_gold_sample", "measure_ingest_check", "scan_records",
]  # fmt: skip


def status() -> tuple[str, dict[str, str]]:
    """The porcelain status, and a hash of every modified or untracked file, so that a file already
    marked modified and then rewritten still shows."""

    def run(*args: str) -> str:
        return subprocess.run(  # noqa: S603
            ["git", *args],  # noqa: S607
            cwd=ROOT, capture_output=True, text=True, check=True,
        ).stdout  # fmt: skip

    names = run("ls-files", "--modified", "--others", "--exclude-standard").splitlines()
    hashes = {
        n: hashlib.sha256((ROOT / n).read_bytes()).hexdigest()
        for n in names
        if (ROOT / n).is_file()
    }
    return run("status", "--porcelain"), hashes


@pytest.mark.parametrize("name", SCRIPTS)
def test_help_prints_usage_and_changes_nothing(name):
    before = status()

    done = subprocess.run(  # noqa: S603
        [sys.executable, str(ROOT / "scripts" / f"{name}.py"), "--help"],
        cwd=ROOT, capture_output=True, text=True, timeout=30, check=False,
    )  # fmt: skip

    assert done.returncode == 0, done.stderr[-300:]
    assert "usage:" in done.stdout
    assert status() == before

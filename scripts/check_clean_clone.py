"""Runs the test suite in a fresh clone of the last commit, the way CI sees the repo.

CI has none of the gitignored data (data/raw, data/*.db), so a test that passes here because
it reads one fails there. Run this after committing and before pushing: it tests HEAD, not the
working tree, and says so when the tree holds changes it leaves out. The clone is made with
core.autocrlf=false, because converted line endings make the hash tests fail for no real
reason. PYTHONPATH puts the clone's src ahead of the editable install, so imports come from
the clone. pytest's own output is shown as it runs, and the run stops at the time limit. A
process a test started and left running can keep part of the clone in the temp folder.

Usage: python scripts/check_clean_clone.py [--repo PATH] [--timeout SECONDS]
"""

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# A git hook's GIT_DIR would point every git call, the tests' own included, at the source repo,
# and the caller's PYTEST_ADDOPTS could deselect a failing test.
ENV = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") and k != "PYTEST_ADDOPTS"}


def git(repo: Path, *args: str) -> str:
    done = subprocess.run(  # noqa: S603
        ["git", "-C", str(repo), *args],  # noqa: S607
        env=ENV,
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    return done.stdout.strip()


def run(repo: Path, timeout: int) -> int:
    head = git(repo, "rev-parse", "HEAD")[:12]
    print(f"Testing commit {head} of {repo} in a fresh clone.", flush=True)
    if git(repo, "status", "--porcelain"):
        print("Changes that are not committed are left out of this run.", flush=True)
    with tempfile.TemporaryDirectory(prefix="clean-clone-", ignore_cleanup_errors=True) as folder:
        clone = Path(folder) / "repo"
        subprocess.run(  # noqa: S603
            ["git", "clone", "-q", "--no-hardlinks", "-c", "core.autocrlf=false",  # noqa: S607
             str(repo), str(clone)],
            env=ENV, check=True, timeout=600,
        )  # fmt: skip
        path = [str(clone / "src"), ENV.get("PYTHONPATH")]
        env = {**ENV, "PYTHONPATH": os.pathsep.join(filter(None, path))}
        command = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
        try:
            done = subprocess.run(command, cwd=clone, env=env, timeout=timeout)  # noqa: S603
        except subprocess.TimeoutExpired:
            print(f"pytest did not finish in {timeout} seconds; the check fails.", file=sys.stderr)
            return 1
        code = done.returncode
        print(f"{'Passed' if code == 0 else f'Failed (pytest exit {code})'} in a clean clone.")
        return code


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", type=Path, default=ROOT)
    parser.add_argument(
        "--timeout", type=int, default=1800, help="seconds before the pytest run is stopped"
    )
    args = parser.parse_args()
    return run(args.repo.resolve(), args.timeout)


if __name__ == "__main__":
    sys.exit(main())

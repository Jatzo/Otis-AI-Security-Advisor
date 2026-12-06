"""Small real git repositories for the tests of the freeze guards and the run guards.

The identity and the signing settings are passed on each call, so a test never reads or changes
the user's own git configuration, and hooks are switched off.
"""

import os
import subprocess


def git(repo, *args):
    done = subprocess.run(  # noqa: S603
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.test", "-c",  # noqa: S607
         "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "-C", str(repo), *args],
        capture_output=True, text=True, check=True,
    )  # fmt: skip
    return done.stdout


def write(repo, name, text):
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def commit(repo, message="change"):
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", message)


def commit_mode_change(repo, name, message="mode only"):
    """Commit making one file executable and nothing else. On Linux git reads the mode from the
    disk, so the file is changed there as well as in the index (which is all Windows has); and the
    commit does not run `add -A`, which would put the disk's mode back."""
    os.chmod(repo / name, 0o744)  # git only reads the owner's executable bit
    git(repo, "update-index", "--chmod=+x", name)
    git(repo, "commit", "-q", "-m", message)

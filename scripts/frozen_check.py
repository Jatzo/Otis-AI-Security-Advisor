"""What the freeze guards share: the git calls, the blobs of a frozen folder, the errata rule and
the working-tree check.

It uses the standard library only, because CI runs the guards with plain python3 and installs
nothing. Each guard keeps its own tag, folder and message. The v1 guard stays a separate file
because it follows several tags (ADR 0009), and the Test v2 and Dev-R guards are one function here
with a different folder and tag.
"""

import subprocess
from pathlib import Path


def git(repo: Path, *args: str, binary: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(  # noqa: S603
        ["git", "-C", str(repo), *args],  # noqa: S607
        capture_output=True, text=not binary, check=False,
    )  # fmt: skip


def blobs(repo: Path, ref: str, folder: str, errata: str, results_prefix: str) -> dict[str, str]:
    """Path to "file mode and blob id" for every frozen file under the folder at a commit. The mode
    is kept so that making a file executable counts as a change."""
    listing = git(repo, "ls-tree", "-r", "--full-tree", ref, "--", folder).stdout
    result = {}
    for line in listing.splitlines():
        meta, path = line.split("\t", 1)
        if path != errata and not path.startswith(results_prefix):
            result[path] = " ".join((meta.split()[0], meta.split()[2]))
    return result


def blob(repo: Path, ref: str, path: str) -> str | None:
    """The git blob id of a file at a commit or tag, or None when it is not there."""
    got = git(repo, "rev-parse", f"{ref}:{path}")
    return got.stdout.strip() if got.returncode == 0 else None


def rewritten_results(repo: Path, folder: str) -> list[str]:
    """A result file that history shows was deleted or changed after it was added. The set is
    scored once, so a saved result may be added and then left alone."""
    log = git(
        repo,
        "log",
        "--no-renames",
        "--diff-filter=DM",
        "--name-only",
        "--format=",
        "--",
        f"{folder}/results",
    )
    names = sorted(set(log.stdout.split()))
    return [f"{name} was deleted or changed after it was added." for name in names]


def show_errata(repo: Path, ref: str, errata: str) -> bytes:
    shown = git(repo, "show", f"{ref}:{errata}", binary=True)
    return shown.stdout if shown.returncode == 0 else b""


def uncommitted(repo: Path, folder: str, errata: str, results_prefix: str) -> list[str]:
    """Every frozen file whose working copy differs from HEAD, or that is new and not committed.

    The guards compare HEAD with the tag, so without this a local run passes on an edit that has
    not been committed yet. In CI the checkout is clean and this finds nothing. The errata file may
    grow but not change, so an uncommitted edit to its existing lines is reported too."""
    status = git(repo, "status", "--porcelain", "--untracked-files=all", "--", folder)
    if status.returncode != 0:
        return [f"git status failed, so uncommitted edits cannot be ruled out: {status.stderr}"]
    listing = status.stdout
    problems = []
    working = repo / errata
    if working.is_file():
        on_disk = working.read_bytes().replace(b"\r\n", b"\n")
        committed = show_errata(repo, "HEAD", errata).replace(b"\r\n", b"\n")
        if not on_disk.startswith(committed):
            problems.append(f"{errata} has an uncommitted edit to lines already committed.")
    for line in listing.splitlines():
        path = line[3:].split(" -> ")[-1].strip('"')
        if path != errata and not path.startswith(results_prefix):
            problems.append(
                f"{path} has an uncommitted change. A frozen file changes only under a new tag."
            )
    return problems


def check_one_tag(repo: Path, tag: str, folder: str) -> list[str]:
    """Every reason a folder does not match its single freeze tag, or an empty list."""
    errata, results_prefix = f"{folder}/errata.jsonl", f"{folder}/results/"
    if tag not in git(repo, "tag", "--list", tag).stdout.split():
        return [
            f"The freeze tag {tag} does not exist in this checkout. "
            "Fetch the tags (git fetch --tags, or fetch-depth 0 in CI), or tag the freeze."
        ]
    problems = []
    if git(repo, "merge-base", "--is-ancestor", tag, "HEAD").returncode != 0:
        problems.append(f"{tag} is not an ancestor of HEAD: the history was rewritten.")
    frozen = blobs(repo, tag, folder, errata, results_prefix)
    now = blobs(repo, "HEAD", folder, errata, results_prefix)
    for path in sorted(set(frozen) | set(now)):
        if path not in now:
            problems.append(f"{path} was deleted after {tag}.")
        elif path not in frozen:
            problems.append(f"{path} is new since {tag}. Anything added needs a new freeze tag.")
        elif frozen[path] != now[path]:
            problems.append(f"{path} was changed after {tag}. Append the fix to {errata} instead.")
    if not show_errata(repo, "HEAD", errata).startswith(show_errata(repo, tag, errata)):
        problems.append(f"{errata} was edited, not appended to, since {tag}.")
    return problems + uncommitted(repo, folder, errata, results_prefix)

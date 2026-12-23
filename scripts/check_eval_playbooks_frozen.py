"""Fails when anything frozen under eval-playbooks/ differs from the playbook freeze tag.

The playbook question set (docs/playbooks-spec.md, "Done when") is written down and frozen before
it is scored. The tag is the receipt, so this check compares git blobs with the tag and needs no
network. It fails if the tag is missing.

Frozen: every file under eval-playbooks/ except eval-playbooks/results/ and
eval-playbooks/errata.jsonl. The errata file may only grow. A saved result must also name the
blob of the question file that is tagged and committed now, so it cannot have come from another.

The tag is eval-freeze-playbooks-v1. Its name matches the repository ruleset for eval-freeze-*, so
once it is pushed it cannot be moved or deleted.

Usage: python scripts/check_eval_playbooks_frozen.py [--tag eval-freeze-playbooks-v1]
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import frozen_check  # noqa: E402  (the sibling file scripts/frozen_check.py)

TAG = "eval-freeze-playbooks-v1"
FOLDER = "eval-playbooks"
QUESTIONS = f"{FOLDER}/questions.json"
CODE = "src/advisor/triage/playbooks.py"
SCORER = "scripts/score_playbooks.py"
GUARDED = (CODE, SCORER)


def blob(repo: Path, ref: str, path: str) -> str | None:
    """The git blob id of a file at a commit or tag, or None when it is not there."""
    got = frozen_check.git(repo, "rev-parse", f"{ref}:{path}")
    return got.stdout.strip() if got.returncode == 0 else None


def result_problems(repo: Path, results: Path, tag: str = TAG) -> list[str]:
    """A saved result must come from the question file, the search code, the scorer and the
    manifest that were tagged: a result scored from anything else proves nothing."""
    shown = frozen_check.git(repo, "show", f"{tag}:{QUESTIONS}")
    if shown.returncode != 0:
        return [f"{tag} does not hold {QUESTIONS}, so {results.name} cannot be checked."]
    try:
        saved = json.loads(results.read_text(encoding="utf-8"))
        asked = json.loads(shown.stdout)
        scored_from = {
            "questions_blob": QUESTIONS,
            "code_blob": CODE,
            "scorer_blob": SCORER,
        }
        problems = [
            f"{results.name} has a {key} that is not the one in {tag}."
            for key, path in scored_from.items()
            if saved[key] != blob(repo, tag, path)
        ]
        if saved["manifest_sha256"] != asked["manifest_sha256"]:
            problems.append(
                f"{results.name} was scored on a manifest the question file does not name."
            )
    except (OSError, ValueError, KeyError, TypeError):
        return [f"{results.name} cannot be read as a saved result."]
    if blob(repo, "HEAD", QUESTIONS) != saved["questions_blob"]:
        problems.append(f"{results.name} was scored from a question file that is not HEAD's.")
    return problems


def rewritten_results(repo: Path) -> list[str]:
    """A result file that history shows was deleted or changed after it was added. The set is
    scored once, so a saved result may be added and then left alone."""
    log = frozen_check.git(
        repo, "log", "--diff-filter=DM", "--name-only", "--format=", "--", f"{FOLDER}/results"
    )
    names = sorted(set(log.stdout.split()))
    return [f"{name} was deleted or changed after it was added." for name in names]


def check(repo: Path, tag: str = TAG) -> list[str]:
    """Every reason the freeze does not hold, or an empty list."""
    problems = frozen_check.check_one_tag(repo, tag, FOLDER) + rewritten_results(repo)
    for results in sorted((repo / FOLDER / "results").glob("*.json")):
        problems += result_problems(repo, results, tag)
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", default=TAG, help="the tag to hold HEAD to")
    args = parser.parse_args()
    problems = check(Path.cwd(), args.tag)
    for problem in problems:
        print(f"FAIL: {problem}", file=sys.stderr)
    if not problems:
        print("OK: everything frozen under eval-playbooks/ matches the freeze tag.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

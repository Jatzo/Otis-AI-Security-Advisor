"""Fails when anything frozen under eval-logs/ differs from the log freeze tag.

The logs, the questions and their answers are written down before the reader exists
(docs/logs-spec.md, "Done when"). The tag is the receipt, so this check compares git blobs with the
tag and needs no network. It fails if the tag is missing.

Frozen: every file under eval-logs/ except eval-logs/results/ and eval-logs/errata.jsonl, and the
scorer. The errata file may only grow. A saved result must name the questions and the scorer in
that tag and the reader in the reader tag, and it may not be changed once it is added.

Usage: python scripts/check_eval_logs_frozen.py [--tag eval-freeze-logs-v1]
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import frozen_check  # noqa: E402  (the sibling file scripts/frozen_check.py)
from frozen_check import blob  # noqa: E402

TAG = "eval-freeze-logs-v1"
READER_TAG = "eval-freeze-logs-reader-v1"
FOLDER = "eval-logs"
QUESTIONS = f"{FOLDER}/questions.json"
SCORER = "scripts/score_logs.py"
READER = "src/advisor"  # all of it, because the reader uses code outside its own folder


def result_problems(repo: Path, results: Path, tag: str) -> list[str]:
    """A saved result must come from the tagged questions, scorer and reader."""
    wanted = {
        "questions_blob": blob(repo, tag, QUESTIONS),
        "scorer_blob": blob(repo, tag, SCORER),
        "reader_tree": blob(repo, READER_TAG, READER),
    }
    try:
        saved = json.loads(results.read_text(encoding="utf-8"))
        return [
            f"{results.name} has a {key} that is not the tagged one."
            for key, tagged in wanted.items()
            if tagged is None or saved[key] != tagged
        ]
    except (OSError, ValueError, KeyError, TypeError):
        return [f"{results.name} cannot be read as a saved result."]


def check(repo: Path, tag: str = TAG) -> list[str]:
    """Every reason the freeze does not hold, or an empty list."""
    problems = frozen_check.check_one_tag(repo, tag, FOLDER)
    if (tagged := blob(repo, tag, SCORER)) is None or tagged != blob(repo, "HEAD", SCORER):
        problems.append(f"{SCORER} is not the one in {tag}.")
    if blob(repo, tag, f"{READER}/logs") is not None:
        problems.append(f"{tag} already holds a reader, so the questions were not frozen first.")
    problems += frozen_check.rewritten_results(repo, FOLDER)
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
        print("OK: everything frozen under eval-logs/ matches the freeze tag.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

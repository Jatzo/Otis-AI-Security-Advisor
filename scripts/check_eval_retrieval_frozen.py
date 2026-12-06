"""Fails when anything frozen under eval-retrieval/ differs from the Dev-R freeze tag.

Dev-R is the retrieval-only development set of the evidence round (docs/evidence-round-plan.md,
step 2). It lives apart from eval/ and eval-v2/ so that their guards are left as they were. The
same claim is made for it: the questions, the gold and the split were fixed before any candidate
was run on them. The tag is the receipt, so this check compares git blobs with the tag and needs
no network. It fails if the tag is missing.

Frozen: every file under eval-retrieval/ except eval-retrieval/results/ and
eval-retrieval/errata.jsonl. The errata file may only grow.

The tag is eval-freeze-retrieval-v1. Its name matches the repository ruleset for eval-freeze-* (so
it cannot be moved or deleted), and not the v1 guard's pattern (so the v1 guard never mistakes it
for a newer version of the v1 freeze).

Usage: python scripts/check_eval_retrieval_frozen.py [--tag eval-freeze-retrieval-v1]
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import frozen_check  # noqa: E402  (the sibling file scripts/frozen_check.py)

TAG = "eval-freeze-retrieval-v1"
FOLDER = "eval-retrieval"


def check(repo: Path, tag: str = TAG) -> list[str]:
    """Every reason the freeze does not hold, or an empty list."""
    return frozen_check.check_one_tag(repo, tag, FOLDER)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", default=TAG, help="the tag to hold HEAD to")
    args = parser.parse_args()
    problems = check(Path.cwd(), args.tag)
    for problem in problems:
        print(f"FAIL: {problem}", file=sys.stderr)
    if not problems:
        print("OK: everything frozen under eval-retrieval/ matches the freeze tag.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

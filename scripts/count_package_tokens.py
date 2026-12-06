"""Measures, with the API's free token-counting call, how big each package's long-context prompt is.

The prompt for a package does not depend on any question, so this reads no question at all. It
sets the long-context row's worst-case cost before the cap is chosen (docs/test-plan.md). The
counts go to eval/results/phase5-package-tokens.json.

Usage:
    python scripts/count_package_tokens.py
"""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import anthropic  # noqa: E402

from advisor import store  # noqa: E402
from advisor.generation import answer  # noqa: E402
from advisor.longcontext import package_records, system_blocks  # noqa: E402
from advisor.packages import PACKAGES  # noqa: E402
from advisor.retrieval.units import build_units  # noqa: E402
from advisor.saved import write_result  # noqa: E402

OUT = ROOT / "eval" / "results" / "phase5-package-tokens.json"
STORE = ROOT / "data" / "advisor.db"


def main() -> int:
    argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    ).parse_args()  # --help prints this script's docstring and exits, and nothing else runs
    key = answer.read_key()
    if not key:
        print("No ANTHROPIC_API_KEY. Add it to .env (gitignored), then run again.")
        return 1
    client = anthropic.Anthropic(api_key=key, max_retries=2)
    db = store.open_readonly(STORE)
    units = build_units(db)
    counts = {}
    for _, name in PACKAGES:
        blocks = system_blocks(package_records(units, [name]))
        result = client.messages.count_tokens(
            model=answer.MODEL, system=blocks, messages=[{"role": "user", "content": "Question: ?"}]
        )
        counts[name] = result.input_tokens
        print(f"{name:<45}{result.input_tokens:>9}")
    write_result(OUT, json.dumps(counts, indent=1, sort_keys=True) + "\n")
    print(f"Written to {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

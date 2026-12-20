"""Run triage over the example in docs/triage-example and save what it printed.

It runs the three commands in order on the 19 December 2026 snapshot, with the clocks pinned so the
output is the same every time: `run --log` on the old pins, `verify` on the same file (nothing has
moved, so nothing closes), `verify` on the file with the pins past their fixes, and `report`. The
log lives in a temporary folder and is thrown away. The result is docs/triage-run.json, which the
README's figures are checked against, because CI has no store to run triage on.

Needs the store for the 19 December snapshot, so it runs on my machine and not in CI. An existing
docs/triage-run.json is left alone if the output is the same and refused if it is not.

    python scripts/make_triage_run.py
"""

import json
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from advisor.saved import write_result  # noqa: E402
from advisor.triage import log, metrics  # noqa: E402
from advisor.triage.run import run_triage  # noqa: E402
from advisor.triage.verify import run_verify  # noqa: E402

EXAMPLE = ROOT / "docs" / "triage-example"
SNAPSHOT = "2026-12-19"
RUN_AT = datetime(2026, 12, 20, 9, 0, tzinfo=UTC)
VERIFY_AT = datetime(2026, 12, 20, 11, 0, tzinfo=UTC)
OUT = ROOT / "docs" / "triage-run.json"


def main() -> None:
    project = EXAMPLE / "project.toml"
    old, fixed = EXAMPLE / "requirements.txt", EXAMPLE / "requirements-fixed.txt"
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "triage.jsonl"
        report, added = run_triage(old, project, SNAPSHOT, RUN_AT, path)
        before, _ = run_verify(old, project, path, SNAPSHOT, VERIFY_AT, str)
        after, _ = run_verify(fixed, project, path, SNAPSHOT, VERIFY_AT, str)
        figures = metrics.compute(log.read(path), "example")
        events_in_log = len(log.read(path))
    result = {
        "snapshot": SNAPSHOT,
        "run_at": RUN_AT.isoformat(),
        "verify_at": VERIFY_AT.isoformat(),
        "events_added_by_run": added,
        "events_in_log": events_in_log,
        "run": report.to_json(),
        "verify_unchanged_file": before.to_json(),
        "verify_fixed_file": after.to_json(),
        "report": figures.to_json(),
    }
    write_result(OUT, json.dumps(result, indent=1, sort_keys=True) + "\n")
    print(f"Wrote {OUT.relative_to(ROOT)}: {len(report.to_json()['findings'])} findings.")  # noqa: T201


if __name__ == "__main__":
    main()

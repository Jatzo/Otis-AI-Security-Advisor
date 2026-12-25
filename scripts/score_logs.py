"""Scores the frozen SSH log questions, once.

Each question is a real command line. It passes when the exit code is right and the JSON holds
every value the question expects: a key the question does not list is ignored, except inside
`lines` and `failed_by_method`, and a list must match in full and in order. An error question
passes when the expected words are in one plain line on standard error and nothing is on standard
output. A text question passes when the printed answer holds each expected sentence as it is
written and none of the forbidden phrases, whatever their capitals. There is no partial credit.

It refuses to run unless both freezes hold: the logs, questions and this script are the ones in
eval-freeze-logs-v1 and all of src/advisor is the one in eval-freeze-logs-reader-v1. It asks the
reader about a development log first, so a broken setup does not use up the one run. It refuses a
second run, and it writes the result only after every question has been asked.

Usage: python scripts/score_logs.py
"""

import argparse
import json
import os
import subprocess  # noqa: S404
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

import check_eval_logs_frozen as guard  # noqa: E402
import frozen_check  # noqa: E402

from advisor import saved  # noqa: E402

RESULTS = f"{guard.FOLDER}/results/run.json"
TRIAL_LOG = "data/log-samples/small-server.txt"
# The scripts that decide whether the freeze holds. An edit to one has to be committed to count.
CHECKERS = (guard.SCORER, "scripts/check_eval_logs_frozen.py", "scripts/frozen_check.py")
TIME_LIMIT = 60  # seconds for one question
EXACT = ("lines", "failed_by_method")  # an extra key here is an extra claim, so it is wrong

Answer = tuple[int, str, str]  # exit code, standard output, standard error


class NotReady(ValueError):
    """A reason the set cannot be scored now."""


def differences(expected: Any, actual: Any, where: str = "answer") -> list[str]:
    """Every place the answer does not hold what was expected."""
    if isinstance(expected, dict) and isinstance(actual, dict):
        found = []
        for key, value in expected.items():
            if key not in actual:
                found.append(f"{where}.{key} is missing")
            else:
                found += differences(value, actual[key], f"{where}.{key}")
            if key in EXACT and isinstance(actual.get(key), dict):
                extra = sorted(actual[key].keys() - value.keys())
                found += [f"{where}.{key}.{name} was not expected" for name in extra]
        return found
    if isinstance(expected, list) and isinstance(actual, list):
        if len(expected) != len(actual):
            return [f"{where} has {len(actual)} entries and not {len(expected)}"]
        pairs = enumerate(zip(expected, actual, strict=True))
        return [d for i, (e, a) in pairs for d in differences(e, a, f"{where}[{i}]")]
    if type(expected) is not type(actual) or expected != actual:
        return [f"{where} is {json.dumps(actual)[:200]} and not {json.dumps(expected)[:200]}"]
    return []


def start(args: list[str]) -> Answer:
    """Runs the real command, as a person would."""
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "PYTHONIOENCODING": "utf-8"}
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "advisor.logs", *args],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
        timeout=TIME_LIMIT, env=env,
    )  # fmt: skip
    return done.returncode, done.stdout, done.stderr


def run_reader(args: list[str]) -> Answer:
    """Asks one question of a frozen log."""
    command, name, *rest = args
    return start([command, str(ROOT / guard.FOLDER / name), *rest])


def score_question(question: dict[str, Any], reader: Callable[[list[str]], Answer]) -> dict:
    """One row of the result. A reader that hangs or prints no JSON fails the question."""
    try:
        code, out, err = reader(question["args"])
    except subprocess.TimeoutExpired:
        code, out, err = -1, "", f"no answer in {TIME_LIMIT} seconds"
    wrong = []
    if code != question["exit"]:
        wrong.append(f"exit code {code} and not {question['exit']}: {err.strip()[:300]}")
    elif "error" in question["expect"]:
        if question["expect"]["error"] not in err or len(err.strip().splitlines()) != 1:
            wrong.append(f"standard error was {err.strip()[:300]!r}")
        if out.strip():
            wrong.append("it printed an answer and refused as well")
    elif "says" in question["expect"]:
        wrong += [f"it does not say {s!r}" for s in question["expect"]["says"] if s not in out]
        wrong += [
            f"it says {s!r}" for s in question["expect"]["never_says"] if s.lower() in out.lower()
        ]
    else:
        try:
            wrong += differences(question["expect"], json.loads(out))
        except ValueError:
            wrong.append("standard output was not JSON")
    return {
        "id": question["id"],
        "question": question["question"],
        "trap": question["trap"],
        "partial": question["partial"],
        "passed": not wrong,
        "wrong": wrong,
    }


def freeze_problems(repo: Path) -> list[str]:
    """Every reason the questions, this script or the reader are not the tagged ones."""
    problems = guard.check(repo)
    tag, reader = guard.READER_TAG, guard.READER
    if guard.blob(repo, tag, reader) is None:
        problems.append(f"The reader tag {tag} does not exist or does not hold {reader}.")
    elif guard.blob(repo, tag, reader) != guard.blob(repo, "HEAD", reader):
        problems.append(f"{reader} was changed after {tag}.")
    if frozen_check.git(repo, "merge-base", "--is-ancestor", guard.TAG, tag).returncode != 0:
        problems.append(f"{guard.TAG} does not come before {tag}.")
    for path in (reader, *CHECKERS):
        status = frozen_check.git(
            repo, "status", "--porcelain", "--untracked-files=all", "--", path
        )
        if status.returncode != 0:
            problems.append(f"git status failed, so edits cannot be ruled out: {status.stderr}")
        elif status.stdout.strip():
            problems.append(f"{path} has an uncommitted change.")
    return problems


def run(repo: Path, reader: Callable[[list[str]], Answer] = run_reader) -> dict[str, Any]:
    results = repo / RESULTS
    if results.exists() or guard.blob(repo, "HEAD", RESULTS) is not None:
        raise NotReady(f"{RESULTS} already exists. The set is scored once.")
    if problems := freeze_problems(repo):
        raise NotReady("\n".join(problems))
    doc = json.loads((repo / guard.QUESTIONS).read_text(encoding="utf-8"))
    rows = [score_question(q, reader) for q in doc["questions"]]
    done = {
        "schema_version": 1,
        "head": frozen_check.git(repo, "rev-parse", "HEAD").stdout.strip(),
        "questions_blob": guard.blob(repo, "HEAD", guard.QUESTIONS),
        "scorer_blob": guard.blob(repo, "HEAD", guard.SCORER),
        "reader_tree": guard.blob(repo, "HEAD", guard.READER),
        "passed": sum(r["passed"] for r in rows),
        "total": len(rows),
        "questions": rows,
    }
    results.parent.mkdir(parents=True, exist_ok=True)
    saved.write_result(results, json.dumps(done, indent=2) + "\n")
    return done


def check_reader_works() -> None:
    """Raises NotReady unless the reader gives JSON for a log that is not in the frozen set."""
    try:
        code, out, err = start(["describe", str(ROOT / TRIAL_LOG), "--json"])
        if code != 0:
            raise NotReady(f"The reader does not work: {' '.join(err.split())[-300:]}")
        json.loads(out)
    except subprocess.TimeoutExpired as error:
        raise NotReady(f"The reader does not work: no answer in {TIME_LIMIT} seconds.") from error
    except json.JSONDecodeError as error:
        raise NotReady("The reader does not work: it printed no JSON.") from error


def main(argv: list[str] | None = None) -> int:
    argparse.ArgumentParser(description=__doc__).parse_args(argv)
    try:
        check_reader_works()
        done = run(ROOT)
    except (NotReady, OSError) as error:
        for line in str(error).splitlines():
            print(f"FAIL: {line}", file=sys.stderr)
        return 1
    print(f"{done['passed']} of {done['total']} passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

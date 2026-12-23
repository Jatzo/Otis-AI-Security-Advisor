"""Scores the frozen playbook question set, once.

Each in-scope question passes if a right passage is in the top three results of the real search
(`advisor.triage.playbooks.search`). A right answer is a source and a file, with an optional list of
places: without places it matches any indexed passage of that file. Each out-of-scope question
passes only if the search returns nothing. The rank of the first right passage (up to ten) is
recorded for every in-scope question, whether or not it passed.

It refuses to run unless the freeze holds: the freeze guard passes, the question file, the search
code and this script are the same blob at the tag, at HEAD and on disk, and the manifest and the
stop word list are the ones the question file names. It refuses a second run, and it writes the
result file only after every question has been scored, so a failure part way leaves nothing
behind. It trusts scripts/frozen_check.py and the freeze guard, which CI runs too.
A miss whose top three holds a correct passage that is not listed is read by hand
afterwards and written up as a gold gap. This script does not judge that.

Usage: python scripts/score_playbooks.py
"""

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

import check_eval_playbooks_frozen as guard  # noqa: E402
import frozen_check  # noqa: E402  (the sibling file scripts/frozen_check.py)

from advisor import saved  # noqa: E402
from advisor.triage import playbooks  # noqa: E402

TAG = guard.TAG
QUESTIONS = guard.QUESTIONS
CODE, SCORER, GUARDED = guard.CODE, guard.SCORER, guard.GUARDED
RESULTS = f"{guard.FOLDER}/results/run.json"
TOP = 3  # the pass cut: a right passage must be among this many hits
MINIMUM_OUT = 5
QUESTION_KEYS = {"id", "question", "in_scope", "kind", "right_answers"}
ANSWER_KEYS = {"source", "file", "places"}


class NotReady(RuntimeError):
    """The set cannot be scored, with every reason."""


def matches(hit: playbooks.Hit, entry: dict[str, Any]) -> bool:
    return (
        hit.source_id == entry["source"]
        and hit.file == entry["file"]
        and ("places" not in entry or hit.place in entry["places"])
    )


def score_question(
    library: playbooks.Library, question: dict[str, Any], top: int = TOP
) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": question["id"],
        "question": question["question"],
        "in_scope": question["in_scope"],
        "kind": question.get("kind"),
        "passed": False,
        "rank": None,
        "top": [],
        "error": None,
    }
    try:
        found = playbooks.search(library, question["question"], limit=playbooks.MAX_RESULTS)
    except playbooks.PlaybookError as error:
        row["error"] = str(error)
        return row
    row["top"] = [
        {"source": h.source_id, "file": h.file, "place": h.place} for h in found.results[:top]
    ]
    if not question["in_scope"]:
        row["passed"] = not found.results
        return row
    for hit in found.results:
        if any(matches(hit, entry) for entry in question["right_answers"]):
            row["rank"] = hit.rank
            break
    row["passed"] = row["rank"] is not None and row["rank"] <= top
    return row


def shape_problems(doc: Any) -> list[str]:
    """What is wrong with the shape of the question file, so later code can index it safely."""
    if not isinstance(doc, dict):
        return ["The question file is not a JSON object."]
    problems = [
        f"The question file lacks {key}."
        for key in ("manifest_sha256", "stop_words", "questions")
        if key not in doc
    ]
    if not isinstance(doc.get("questions"), list):
        return problems + ["The question file has no list of questions."]
    for index, q in enumerate(doc["questions"], start=1):
        if not (isinstance(q, dict) and question_shape_ok(q)):
            problems.append(f"Question number {index} is not in the expected shape.")
    return problems


def question_shape_ok(q: dict[str, Any]) -> bool:
    answers = q.get("right_answers")
    return (
        set(q) <= QUESTION_KEYS
        and isinstance(q.get("id"), str)
        and bool(q["id"])
        and isinstance(q.get("kind", ""), str)
        and isinstance(q.get("question"), str)
        and isinstance(q.get("in_scope"), bool)
        and isinstance(answers, list)
        and all(answer_shape_ok(a) for a in answers)
    )


def answer_shape_ok(answer: Any) -> bool:
    """`places`, when present, is a non-empty list of strings: a typo or an empty list would
    otherwise turn a page answer into a whole-file one, or one that can never match."""
    if not (isinstance(answer, dict) and set(answer) <= ANSWER_KEYS):
        return False
    if not (isinstance(answer.get("source"), str) and isinstance(answer.get("file"), str)):
        return False
    if "places" not in answer:
        return True
    places = answer["places"]
    return isinstance(places, list) and bool(places) and all(isinstance(p, str) for p in places)


def gold_problems(
    doc: dict[str, Any], library: playbooks.Library, minimum_out: int = MINIMUM_OUT
) -> list[str]:
    """Faults in the question file itself, found without searching."""
    files = {(c.source_id, c.file) for c in library.chunks}
    places = {(c.source_id, c.file, c.place) for c in library.chunks}
    problems, seen = [], set()
    for q in doc["questions"]:
        name = q["id"]
        if name in seen:
            problems.append(f"{name} appears twice.")
        seen.add(name)
        if not playbooks.query_words(playbooks.cut_query(q["question"])):
            problems.append(f"{name} has no usable query word, so the search would refuse it.")
        if q["in_scope"] and not q["right_answers"]:
            problems.append(f"{name} is in scope but lists no right answer.")
        if not q["in_scope"] and q["right_answers"]:
            problems.append(f"{name} is out of scope but lists a right answer.")
        for entry in q["right_answers"]:
            if (entry["source"], entry["file"]) not in files:
                problems.append(
                    f"{name} names {entry['file']} in {entry['source']}, which is not an "
                    "indexed file."
                )
                continue
            for place in entry.get("places", []):
                if (entry["source"], entry["file"], place) not in places:
                    problems.append(
                        f"{name} names {place} of {entry['file']}, which is not an indexed page."
                    )
    out = sum(1 for q in doc["questions"] if not q["in_scope"])
    if out < minimum_out:
        problems.append(
            f"Only {out} questions are out of scope. At least {minimum_out} are needed."
        )
    return problems


def freeze_problems(repo: Path, doc: dict[str, Any], library: playbooks.Library) -> list[str]:
    """Every reason the questions, the search code or this script is not the frozen one."""
    problems = frozen_check.check_one_tag(repo, TAG, guard.FOLDER)
    if problems:
        return problems
    for path in GUARDED:
        at_tag = guard.blob(repo, TAG, path)
        if at_tag is None:
            problems.append(f"{path} is not in {TAG}.")
        elif at_tag != guard.blob(repo, "HEAD", path):
            problems.append(f"{path} was committed again after {TAG}.")
    loose = frozen_check.git(repo, "status", "--porcelain", "--untracked-files=all", "--", *GUARDED)
    if loose.returncode != 0:
        return [f"git status failed, so uncommitted edits cannot be ruled out: {loose.stderr}"]
    for line in loose.stdout.splitlines():
        problems.append(f"{line[3:].strip()} has an uncommitted change.")
    if doc["manifest_sha256"] != library.manifest_sha256:
        problems.append("The manifest hash in the question file is not the manifest in use.")
    if doc["stop_words"] != sorted(playbooks.STOP_WORDS):
        problems.append("The stop word list in the question file is not the one in use.")
    return problems


def tally(rows: list[dict[str, Any]]) -> dict[str, int]:
    inside = [r for r in rows if r["in_scope"]]
    outside = [r for r in rows if not r["in_scope"]]
    return {
        "in_scope": sum(r["passed"] for r in inside),
        "in_scope_total": len(inside),
        "out_of_scope": sum(r["passed"] for r in outside),
        "out_of_scope_total": len(outside),
    }


def run(
    repo: Path,
    results: Path,
    library: playbooks.Library | None = None,
    minimum_out: int = MINIMUM_OUT,
) -> dict[str, Any]:
    if results.exists():
        raise NotReady(f"{results} already exists. The set is scored once.")
    try:
        doc = json.loads((repo / QUESTIONS).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise NotReady(f"{QUESTIONS} cannot be read: {error}") from error
    if bad := shape_problems(doc):
        raise NotReady("\n".join(bad))
    try:
        library = library or playbooks.load(repo)
    except playbooks.PlaybookError as error:
        raise NotReady(f"The playbook library cannot be used: {error}") from error
    problems = gold_problems(doc, library, minimum_out) + freeze_problems(repo, doc, library)
    if problems:
        raise NotReady("\n".join(problems))
    rows = [score_question(library, q) for q in doc["questions"]]
    done = {
        "schema_version": 1,
        "tag": TAG,
        "head": frozen_check.git(repo, "rev-parse", "HEAD").stdout.strip(),
        "questions_blob": guard.blob(repo, "HEAD", QUESTIONS),
        "code_blob": guard.blob(repo, "HEAD", CODE),
        "scorer_blob": guard.blob(repo, "HEAD", SCORER),
        "manifest_sha256": library.manifest_sha256,
        "stop_words": sorted(playbooks.STOP_WORDS),
        "passed": tally(rows),
        "questions": rows,
    }
    results.parent.mkdir(parents=True, exist_ok=True)
    saved.write_result(results, json.dumps(done, indent=2) + "\n")
    return done


def main() -> int:
    try:
        done = run(ROOT, ROOT / RESULTS)
    except (NotReady, OSError) as error:
        for line in str(error).splitlines():
            print(f"FAIL: {line}", file=sys.stderr)
        return 1
    print(json.dumps(done["passed"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())

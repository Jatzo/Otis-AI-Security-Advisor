"""The live search on the replay page must find, rank and refuse the same way the real search does.

The ranking is only the real one if the words are. The expected words come from SQLite FTS5 itself,
dumped into tests/fixtures/search-tokens.json by scripts/build_search_index.py. The expected
answers (the gate, the query terms, the top 100 with scores) come from the real code, dumped into
tests/fixtures/search-golden.json, so these tests need no database and run in CI. The Node tests in
tests/js run the page's own code against both files. Rebuilding the files from the store skips
where the store is not present.

Nothing here calls a model.
"""

import json
import math
import re
import shutil
import sqlite3
import subprocess
import sys
import unicodedata
from pathlib import Path

import pytest
from script_loader import load_script

from advisor import store
from advisor.generation.reading import ANY_ID
from advisor.retrieval.bm25 import IDS, Bm25Index, match_expression
from advisor.retrieval.pipeline import DEPTH, Pipeline
from advisor.retrieval.units import Doc, build_units, whole_docs
from advisor.web.limits import on_topic, question_problem
from advisor.web.service import R1, SHOWN
from advisor.web.view import GITHUB, NVD

ROOT = Path(__file__).resolve().parent.parent
build_search_index = load_script("build_search_index", ROOT / "scripts" / "build_search_index.py")
CORPUS = build_search_index.CORPUS
TOKENS = build_search_index.TOKENS
GOLDEN = build_search_index.GOLDEN
STORE = ROOT / "data" / "advisor.db"


def corpus() -> dict:
    return json.loads(CORPUS.read_text(encoding="utf-8"))


def golden() -> dict:
    return json.loads(GOLDEN.read_text(encoding="utf-8"))


def docs_from_corpus() -> list[Doc]:
    """The documents the page searches, as the real index would hold them."""
    return [Doc(u["id"], u["id"], u["header"], u["body"]) for u in corpus()["units"]]


def run_node(name: str) -> None:
    node = shutil.which("node")
    assert node, "Node is needed for this test. Install it, or add it to the CI job."
    done = subprocess.run(  # noqa: S603 - Node, and a test file from this repository
        [node, "--test", str(ROOT / "tests" / "js" / name)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=ROOT, check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stdout[-3000:] + done.stderr[-1000:]


def test_ci_sets_up_a_pinned_node_and_runs_the_page_tests_as_a_step_of_their_own():
    """The Node tests also run inside pytest, so a missing Node fails them there. The workflow
    still installs Node on purpose, from a pinned action, and runs the tests where a failure is
    named as Node's."""
    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    job = text[text.index("  test:") : text.index("  eval-frozen:")]
    # A step that has been commented out is gone, so whole-line comments are not read.
    job = "\n".join(line for line in job.splitlines() if not line.lstrip().startswith("#"))
    setup = re.search(r"uses: actions/setup-node@([0-9a-f]{40}) # v\d+\.\d+\.\d+", job)
    assert setup, "setup-node must be pinned to a full commit hash with its version beside it"
    assert re.search(r'node-version: "\d+"', job)
    step = job.index("run: node --test tests/js/*.test.js")
    assert job.index("setup-node") < step, "Node must be set up before its tests run"
    assert job.index("run: uv run pytest -q") < step, "pytest keeps its own output when Node fails"
    # Actions skips the steps after a failed one. pytest runs these tests too, so without this the
    # step would never run when they fail, and the step would report nothing.
    assert re.search(
        r"run: node --test tests/js/\*\.test\.js\n\s+if: \$\{\{ !cancelled\(\) \}\}", job
    )


@pytest.mark.parametrize("name", sorted(p.name for p in (ROOT / "tests" / "js").glob("*.test.js")))
def test_the_page_code_passes_its_node_tests(name):
    """Every Node test file runs, so a new file in tests/js is picked up without being listed."""
    run_node(name)


def test_the_corpus_has_one_entry_per_shipped_unit_and_no_email_address():
    data = corpus()
    units = data["units"]
    ids = [u["id"] for u in units]
    assert ids == sorted(ids) and len(set(ids)) == len(ids) == 1174
    assert {s: sum(u["source"] == s for u in units) for s in ("ghsa", "kev", "nvd")} == {
        "ghsa": 588, "kev": 10, "nvd": 576,
    }  # fmt: skip
    for unit in units:
        assert set(unit) == {"id", "source", "header", "body", "url"}
        assert unit["id"].startswith(unit["source"] + ":")
        assert unit["url"].startswith((GITHUB, NVD))
        for text in (unit["header"], unit["body"]):
            assert not build_search_index.EMAIL.search(text), unit["id"]
            assert build_search_index.scrub(text) == text, unit["id"]


def test_scrub_replaces_emails_and_quoted_example_credentials_and_leaves_other_text_alone():
    scrub = build_search_index.scrub
    assert (
        scrub("Credits: A. Person (a.person@example.com)") == "Credits: A. Person ([email removed])"
    )
    assert scrub('password = "hunter2hunter2"') == 'password = "[example value removed]"'
    assert scrub("apiKey: 'abcdefghijkl'") == "apiKey: '[example value removed]'"
    for untouched in (
        'token = "short"',
        "reset the password for lodash@4.17.21 or spring-webmvc@5.2.20.RELEASE",
        "secret scanning is on by default",
    ):
        assert scrub(untouched) == untouched


def test_scrub_also_replaces_basic_and_bearer_headers_and_unquoted_example_values():
    scrub = build_search_index.scrub
    removed = "[example value removed]"
    assert scrub("Authorization: Basic dXNlcjpwYXNz") == f"Authorization: Basic {removed}"
    assert scrub("Authorization: Bearer sk-test-1234567890") == f"Authorization: Bearer {removed}"
    assert scrub("apiKey: sk-secret-internal-key") == f"apiKey: {removed}"
    assert scrub("XSRF-TOKEN=secret-csrf-token-abc123") == f"XSRF-TOKEN={removed}"
    assert scrub("authorization: basic dXNlcjpwYXNzd29yZA") == f"authorization: basic {removed}"
    assert scrub("Use Bearer token1234567890. Then") == f"Use Bearer {removed}. Then"
    assert scrub("Set password=hunter2hunter2.") == f"Set password={removed}."
    assert (
        scrub("token=" + "abcd1234-" + "efgh5678-ijkl") == f"token={removed}"
    )  # hyphens inside a value
    assert scrub("secretKey=" + "abcd1234" + "efgh5678") == f"secretKey={removed}"
    # the decoded form and a bare copy of the encoded text go too, in the same text
    header = "Authorization: Basic dXNlcjpwYXNz\nDecoded: user:pass\nCopy: dXNlcjpwYXNz"
    assert scrub(header) == (f"Authorization: Basic {removed}\nDecoded: {removed}\nCopy: {removed}")
    for untouched in (
        "Basic authentication sends the name and password in every request",
        "Basic Zm9vYmFy",  # decodes to "foobar": no colon, so not a name and a password
        "Basic Settings",  # does not decode to text at all
        "tokenizer=sentence-transformers",  # the name is a longer word
        "token = refresh_token_v2(x)",  # a call, not a value
        "token = my-long-function2-name(x)",  # a call with hyphens: no part of it is a value
        "secret=abcdef123456-789xyz.json",  # a file name: all of it stays, or all of it goes
        "send a Bearer token in the header",
        "Authorization: Bearer VALID_USER_TOKEN",  # a placeholder: no digit
        "password = configAuth.password",
        "token: this.auth?.password",
        "password = confirmPassword",
        "authorization: req.headers.authorization",
    ):
        assert scrub(untouched) == untouched


def test_the_fold_table_holds_only_non_ascii_characters_and_text_or_null():
    fold = corpus()["fold"]
    assert fold and all(len(c) == 1 and ord(c) > 127 for c in fold)
    assert all(v is None or isinstance(v, str) for v in fold.values())


def test_the_token_fixture_has_a_count_and_a_hash_for_every_unit():
    expected = json.loads(TOKENS.read_text(encoding="utf-8"))
    assert set(expected) == {u["id"] for u in corpus()["units"]}
    for count, digest in expected.values():
        assert isinstance(count, int) and count > 0
        assert len(digest) == 64


def test_the_page_rule_for_ascii_is_what_fts5_does_with_each_ascii_character():
    characters = [chr(i) for i in range(1, 128)]
    found = build_search_index.probes(characters)
    for character in characters:
        if character.isascii() and character.isalnum():
            expected = [f"{build_search_index.PROBE}{character.lower()}{build_search_index.PROBE}"]
        else:
            expected = ["q", "q"]
        assert found[character] == expected, repr(character)


def test_the_build_script_uses_the_tokenizer_the_real_search_uses():
    wanted = "unicode61 remove_diacritics 2"
    real = (ROOT / "src" / "advisor" / "retrieval" / "bm25.py").read_text(encoding="utf-8")
    assert wanted in real and wanted in build_search_index.CREATE_PROBE


def test_the_token_fixture_matches_the_real_index_unit_by_unit():
    counts = json.loads(TOKENS.read_text(encoding="utf-8"))
    found = build_search_index.tokens_of(docs_from_corpus())
    assert counts == {
        doc_id: [len(words), build_search_index.fingerprint(words)]
        for doc_id, words in found.items()
    }


def test_the_id_pattern_the_alphabet_is_probed_with_is_the_one_the_gate_uses():
    assert (IDS.pattern, IDS.flags) == (ANY_ID.pattern, ANY_ID.flags)


def test_every_gate_name_is_a_real_name():
    names = build_search_index.gate_names()
    assert names == corpus()["names"] and all(names) and len(names) == len(set(names))


def code_points(ranges: list[list[int]]) -> set[int]:
    return {code for first, last in ranges for code in range(first, last + 1)}


def assigned(code: int) -> bool:
    return unicodedata.category(chr(code)) != "Cn"


def words_that_differ(in_file: list[list[int]], current: list[list[int]]) -> set[int]:
    """The code points the two word lists disagree on, leaving out any this Python has not
    assigned. A Python on an older Unicode than the one that built the file cannot know the
    characters added since, and they are not a difference."""
    return {code for code in code_points(in_file) ^ code_points(current) if assigned(code)}


def test_the_word_comparison_ignores_unassigned_code_points_and_sees_assigned_ones():
    unassigned = [[0x0378, 0x0379]]
    assert not assigned(0x0378) and assigned(0x4E00)
    assert words_that_differ([[0x4E01, 0x4E02], *unassigned], [[0x4E01, 0x4E02]]) == set()
    assert words_that_differ([[0x4E01, 0x4E03]], [[0x4E01, 0x4E02]]) == {0x4E03}
    assert words_that_differ([[0x4E01, 0x4E02]], [[0x4E01, 0x4E03]]) == {0x4E03}


def test_the_id_and_word_alphabets_are_what_this_python_accepts():
    """The page is given Python's ID and word characters, found by trying every code point. They
    depend on the Unicode version of the Python that built them (3.12 has 15.0, 3.13 has 15.1).
    The ID alphabet is the same on 15.0 and 15.1 (15.1 added no decimal digit and no case
    folding), so it is compared on both. A newer Unicode is not known to give the same one, so
    the test skips there. The word list is compared on the same version, and on an older one over
    the code points that older Python has assigned. On a newer one it skips."""
    data = corpus()
    if unicodedata.unidata_version not in ("15.0.0", "15.1.0"):
        pytest.skip(
            f"ID alphabet known for Unicode 15.0 and 15.1, this is {unicodedata.unidata_version}"
        )
    assert data["ids"] == build_search_index.id_alphabet()
    version = tuple(map(int, unicodedata.unidata_version.split(".")))
    if version > tuple(map(int, data["unicode"].split("."))):
        pytest.skip(f"words made with Unicode {data['unicode']}, this is newer")
    assert words_that_differ(data["words"], build_search_index.word_ranges()) == set()


def test_the_golden_file_was_made_from_the_corpus_file():
    assert golden()["corpus_hash"] == build_search_index.corpus_hash(corpus()["units"])


def test_the_golden_file_holds_the_dev_questions_and_the_awkward_queries_it_claims_to():
    dev = build_search_index.dev_questions()
    held = golden()["queries"]
    assert [(q["id"], q["q"]) for q in held if "id" in q] == [(q["id"], q["question"]) for q in dev]
    made_up = [q["q"] for q in held if "id" not in q]
    assert len(dev) == 40 and len(made_up) >= 50
    assert len(set(made_up)) == len(made_up)
    # no query is a question from the test split or from Test v2, which this file must never hold
    kept_back = set()
    for name in ("eval", "eval-v2"):
        text = (ROOT / name / "questions.jsonl").read_text(encoding="utf-8")
        kept_back |= {
            q["question"] for q in map(json.loads, text.splitlines()) if q["split"] != "dev"
        }
    assert kept_back and not kept_back & {q["q"] for q in held}
    # the shapes that break a port are in it
    assert any(len(q) == 500 for q in made_up) and any(len(q) == 501 for q in made_up)
    assert any("\ud800" in q for q in made_up)
    assert any(q.count("GHSA-") >= 65 for q in made_up)
    assert any(len(q["top"]) == 100 for q in held)
    assert any(q["problem"] for q in held) and any(not q["on_topic"] for q in held)
    assert any(q["expression"].count(" OR ") + 1 == 64 for q in held)


def test_the_golden_answers_are_what_the_real_code_says_now():
    index = Bm25Index(docs_from_corpus(), with_header=True)
    for query in golden()["queries"]:
        text = query["q"]
        assert query["problem"] == question_problem(text), text[:40]
        assert query["on_topic"] == on_topic(text), text[:40]
        assert query["expression"] == match_expression(text), text[:40]
        found = index.search(text, DEPTH)
        assert [d for d, _ in found] == [d for d, _ in query["top"]], text[:40]
        for (_, score), (_, saved) in zip(found, query["top"], strict=True):
            assert math.isclose(score, saved, rel_tol=1e-12), text[:40]


def test_the_page_searches_what_the_adopted_rung_searches():
    assert R1.bm25 == "header" and not (R1.dense or R1.rerank or R1.split or R1.decompose)
    assert (SHOWN, DEPTH) == (10, 100)


def test_the_adopted_rung_glue_ranks_like_the_plain_index_without_the_store():
    """Not the whole pipeline: it seeds the documents from the corpus file, so it covers the glue
    between R1 and the index (the fetch depth, collapse, the cut at SHOWN) and not how units are
    built from the store. The next test covers that where the store is."""
    docs = docs_from_corpus()
    pipeline = Pipeline([])
    # Pipeline builds each index the first time a rung asks, from self.docs, so seeding the
    # documents is enough. If it ever builds them in __init__, this test ranks nothing and fails.
    pipeline.docs = {False: docs, True: []}
    plain = Bm25Index(docs, with_header=True)
    for query in golden()["queries"]:
        text = query["q"]
        assert pipeline.rank(R1, text)[:SHOWN] == [d for d, _ in plain.search(text, DEPTH)[:SHOWN]]


def test_the_adopted_rung_ranks_like_the_plain_index_the_page_ports():
    if not STORE.exists():
        pytest.skip("The local store is not here.")
    units = build_units(store.open_readonly(STORE))
    pipeline = Pipeline(units)
    plain = Bm25Index(whole_docs(units), with_header=True)
    for query in golden()["queries"]:
        text = query["q"]
        assert pipeline.rank(R1, text)[:SHOWN] == [d for d, _ in plain.search(text, DEPTH)[:SHOWN]]


def test_the_replacements_move_the_top_ten_of_exactly_two_dev_questions():
    """A record that loses an email or a sample password has fewer words, which can swap two
    records that score almost the same at the edge of the top 10. This pins the two that move
    (docs/live-search-plan.md), so a change in the data or the rule shows up."""
    if not STORE.exists():
        pytest.skip("The local store is not here.")
    db = store.open_readonly(STORE)
    original = Bm25Index(whole_docs(build_units(db)), with_header=True)
    published = Bm25Index(build_search_index.published_docs(db), with_header=True)
    dev = build_search_index.dev_questions()
    moved = [
        q["id"]
        for q in dev
        if [d for d, _ in original.search(q["question"], DEPTH)[:SHOWN]]
        != [d for d, _ in published.search(q["question"], DEPTH)[:SHOWN]]
    ]
    assert len(dev) == 40
    # tests/js/search.test.js pins the lists the page gives for the same two questions
    assert sorted(moved) == ["ab-005", "vr-001"]


def test_rebuilding_from_the_local_store_reproduces_the_committed_files(tmp_path, monkeypatch):
    if not STORE.exists():
        pytest.skip("The local store is not here, so the files cannot be rebuilt.")
    if corpus()["unicode"] != unicodedata.unidata_version:
        pytest.skip(
            f"made with Unicode {corpus()['unicode']}, this is {unicodedata.unidata_version}"
        )
    if golden()["sqlite"] != sqlite3.sqlite_version:
        pytest.skip(
            f"golden made with SQLite {golden()['sqlite']}, this is {sqlite3.sqlite_version}"
        )
    out = {name: tmp_path / f"{name}.json" for name in ("corpus", "tokens", "golden")}
    monkeypatch.setattr(
        sys, "argv",
        ["build_search_index.py", *(f"--{name}={path}" for name, path in out.items())],
    )  # fmt: skip
    assert build_search_index.main() == 0
    for name, committed in (("corpus", CORPUS), ("tokens", TOKENS), ("golden", GOLDEN)):
        assert out[name].read_text(encoding="utf-8") == committed.read_text(encoding="utf-8"), name

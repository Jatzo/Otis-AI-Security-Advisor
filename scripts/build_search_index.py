"""Builds the files behind the live search on the replay page.

It writes three files from the local store, with no model call and no key:

  docs/demo/corpus.json
      every unit's text, as it is published, the fold table the page needs to split that text into
      the same words SQLite does, the characters Python accepts inside an ID, and the package
      names the topic gate looks for
  tests/fixtures/search-tokens.json
      for each unit, how many words SQLite FTS5 finds in it and a hash of them, so the page's
      splitting is checked without the store
  tests/fixtures/search-golden.json
      for 40 dev questions and a list of made-up queries, what the real code says: the gate's
      answer, the FTS5 expression and the real index's top 100 with scores, so the page's ranking
      is checked without the store. It carries a hash of the unit text, so a golden file that has
      drifted from corpus.json is caught

Email addresses (with the rule the replay build uses) and example credentials are replaced
first, so the text published is the text indexed here. The words come from the real FTS5 index
over that text, not from a copy of its rules. docs/live-search-plan.md says why.

Usage:
    python scripts/build_search_index.py
    python scripts/build_search_index.py --snapshot 2026-12-19

With no --snapshot it rebuilds the files for the pinned snapshot, the ones the replay page and its
saved answers use. With one, it reads that snapshot's store and writes that snapshot's own files
(corpus-DATE.json and the two fixtures with the same suffix), and the pinned files are left alone
unless the snapshot named is the pinned one itself. A corpus must keep the name corpus-DATE.json,
the shape the page will fetch.
"""

import argparse
import base64
import functools
import hashlib
import json
import re
import sqlite3
import sys
import unicodedata
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

from build_replay import EMAIL  # noqa: E402

from advisor import snapshots, store  # noqa: E402
from advisor.generation.facts import FOLDED_NAMES, PLAIN_NAMES  # noqa: E402
from advisor.generation.reading import normal_id  # noqa: E402
from advisor.retrieval.bm25 import IDS, Bm25Index, match_expression  # noqa: E402
from advisor.retrieval.pipeline import DEPTH  # noqa: E402
from advisor.retrieval.units import Doc, build_units, whole_docs  # noqa: E402
from advisor.web.limits import on_topic, question_problem  # noqa: E402
from advisor.web.view import link_for  # noqa: E402

CORPUS = ROOT / "docs" / "demo" / "corpus.json"
TOKENS = ROOT / "tests" / "fixtures" / "search-tokens.json"
GOLDEN = ROOT / "tests" / "fixtures" / "search-golden.json"
QUESTIONS = ROOT / "eval" / "questions.jsonl"
WORD_CHARACTER = re.compile(r"\w")
# The ID pattern's fixed letters, each with a slot to try a character in. The S of GHSA is not here:
# a character that stands for it is expected, and goes in the alphabet.
FIXED_LETTERS = (
    "{c}HSA-aaaa-aaaa-aaaa",
    "G{c}SA-aaaa-aaaa-aaaa",
    "GHS{c}-aaaa-aaaa-aaaa",
    "{c}VE-2020-9402",
    "C{c}E-2020-9402",
    "CV{c}-2020-9402",
)
PROBE = "q"  # a letter put either side of a character, to see what SQLite does with it
# Fixed statements, so no SQL is built from a variable. The tokenizer is the one in
# src/advisor/retrieval/bm25.py, and a test holds the two to the same string.
CREATE_PROBE = (
    "CREATE VIRTUAL TABLE probe USING fts5(text, tokenize = 'unicode61 remove_diacritics 2')"
)
VOCAB = {
    "docs": "CREATE VIRTUAL TABLE temp.vocab USING fts5vocab(main, docs, 'instance')",
    "probe": "CREATE VIRTUAL TABLE temp.vocab USING fts5vocab(main, probe, 'instance')",
}


# Example code in an advisory often sets a password or key to a sample value. The page has no use
# for the value, and a secret scanner cannot tell it from a real one, so it is replaced. The name
# and the quotes stay, so the line still reads as code. Four shapes are covered: a quoted value
# after a name, an unquoted value after a name, a Basic header that decodes to a name and a
# password (the encoded and the decoded text are both replaced wherever they appear in the same
# text), and a Bearer token that has a digit in it. Anything shorter or plainer stays. Not
# covered: a token with a dot in it after a name (a JWT), a password made of symbols, a value in
# backticks, an all-lower-case `secretkey`, and a scheme such as `Token ghp_...`. None is in the
# corpus now, and the corpus test would show one.
REMOVED = "[example value removed]"
KEYWORD = r"(?:api[_-]?key|secret|token|passw(?:or)?d)"
AFTER_NAME = r"\w{0,40}[\"']?\s*[:=]\s*"  # bounded, so a long run of one name stays fast
CREDENTIAL = re.compile(rf"({KEYWORD}{AFTER_NAME}[\"'])[^\"'\s]{{12,}}([\"'])", re.IGNORECASE)
# A name that carries on in lower case (tokenizer) is another word; secretKey is not. The value
# run is possessive (+), so a value that fails the check after it is left whole, not cut short.
UNQUOTED = re.compile(
    rf"({KEYWORD}(?-i:(?![a-z])){AFTER_NAME})([A-Za-z0-9_+/=-]{{12,}}+)(?!\w|\.\w|[(\[])",
    re.IGNORECASE,
)
BASIC = re.compile(r"\b(basic\s+)([A-Za-z0-9+/]{8,}={0,2})", re.IGNORECASE)
BEARER = re.compile(r"\b(bearer\s+)([A-Za-z0-9._~+/=-]{11,}[A-Za-z0-9_~+/=-])", re.IGNORECASE)
# The value after a name is replaced only when it has a digit or starts like a key (sk- or pk-).
LOOKS_REAL = re.compile(r"[0-9]|^[sp]k-")


def _name_and_password(encoded: str) -> str | None:
    """The text a Basic header carries (printable, with a colon), or None if this is not one."""
    try:
        padded = encoded + "=" * (-len(encoded) % 4)
        decoded = base64.b64decode(padded, validate=True).decode("ascii")
    except ValueError:  # bad padding, or bytes that are not ASCII
        return None
    return decoded if ":" in decoded and decoded.isprintable() else None


def scrub(text: str) -> str:
    """Email addresses and example credentials replaced, as the page publishes the text."""
    text = CREDENTIAL.sub(r"\1" + REMOVED + r"\2", EMAIL.sub("[email removed]", text))
    text = UNQUOTED.sub(lambda m: m[1] + (REMOVED if LOOKS_REAL.search(m[2]) else m[2]), text)
    for match in BASIC.finditer(text):
        if decoded := _name_and_password(match[2]):
            text = text.replace(decoded, REMOVED).replace(match[2], REMOVED)
    return BEARER.sub(lambda m: m[1] + (REMOVED if re.search(r"[0-9]", m[2]) else m[2]), text)


def published_docs(db: sqlite3.Connection) -> list[Doc]:
    """The documents as the page publishes them: the units, with email addresses replaced and with
    example passwords, keys and tokens replaced (the comment above CREDENTIAL says which). A
    value of 11 characters or fewer stays."""
    return [
        Doc(d.doc_id, d.unit_id, scrub(d.header), scrub(d.body))
        for d in whole_docs(build_units(db))
    ]


def instances(db: sqlite3.Connection, table: str) -> dict[int, list[str]]:
    """Every word SQLite found in each row of a full-text table, in order, by row number."""
    db.execute(VOCAB[table])
    try:
        found: dict[int, list[str]] = {}
        rows = db.execute('SELECT doc, term FROM temp.vocab ORDER BY doc, "offset"')
        for row, term in rows:
            found.setdefault(row, []).append(term)
        return found
    finally:
        db.execute("DROP TABLE temp.vocab")


def tokens_of(docs: list[Doc]) -> dict[str, list[str]]:
    """The words FTS5 finds in each document of the real index, by doc id."""
    index = Bm25Index(docs, with_header=True)
    by_row = instances(index.db, "docs")
    ids = dict(index.db.execute("SELECT rowid, doc_id FROM docs"))
    return {ids[row]: by_row.get(row, []) for row in ids}


def probes(characters: list[str]) -> dict[str, list[str]]:
    """What FTS5 makes of each character when it sits between two letters."""
    db = sqlite3.connect(":memory:")
    db.execute(CREATE_PROBE)
    db.executemany(
        "INSERT INTO probe (rowid, text) VALUES (?, ?)",
        [(i, f"{PROBE}{c}{PROBE}") for i, c in enumerate(characters, start=1)],
    )
    by_row = instances(db, "probe")
    return {c: by_row.get(i, []) for i, c in enumerate(characters, start=1)}


@functools.cache
def id_alphabet() -> dict[str, str]:  # cached and shared: callers must not change the result
    """The non-ASCII characters Python's ID pattern accepts, found by trying every code point.
    A query is searched by what Python accepts, and the page must accept the same characters and
    no others. A Unicode table in Node can be newer than Python's, so the page builds its pattern
    from this list and not from \\p{Nd}. Decimal digits go in the year and the number of a CVE,
    four letters (capital I with a dot, dotless i, long s, the Kelvin sign) can sit in the body of
    a GHSA ID because the pattern ignores case, and the long s can stand for the S of GHSA."""
    found: dict[str, list[str]] = {"digits": [], "letters": [], "s": []}
    for code in range(0x80, 0x110000):
        if 0xD800 <= code <= 0xDFFF:
            continue
        c = chr(code)
        if IDS.fullmatch(f"CVE-{c}999-99999"):
            found["digits"].append(c)
        if IDS.fullmatch(f"GHSA-{c}aaa-aaaa-aaaa"):
            found["letters"].append(c)
        if IDS.fullmatch(f"GH{c}A-aaaa-aaaa-aaaa"):
            found["s"].append(c)
        if any(IDS.fullmatch(t.format(c=c)) for t in FIXED_LETTERS):
            raise SystemExit(
                f"U+{ord(c):04X} stands for a letter of GHSA or CVE: the page does not know it."
            )
    for c in found["digits"]:
        if unicodedata.category(c) != "Nd":
            raise SystemExit(f"U+{ord(c):04X} is in an ID and is not a decimal digit.")
    return {kind: "".join(chars) for kind, chars in found.items()}


@functools.cache
def word_ranges() -> list[list[int]]:  # cached and shared: callers must not change the result
    """The non-ASCII code points Python's \\w accepts, as [first, last] pairs. The topic gate's
    name check looks at the characters round a name with \\w, and the browser's own tables can be
    newer than Python's, so the page is given the set and does not work it out."""
    ranges: list[list[int]] = []
    for code in range(0x80, 0x110000):
        if WORD_CHARACTER.fullmatch(chr(code)):
            if ranges and ranges[-1][1] == code - 1:
                ranges[-1][1] = code
            else:
                ranges.append([code, code])
    return ranges


def gate_names() -> list[str]:
    """The names the topic gate looks for: the keys of both name tables, as the gate reads them."""
    names = sorted({*PLAIN_NAMES, *FOLDED_NAMES})
    if not all(names):
        raise SystemExit("A package name in the gate's tables is empty.")
    return names


def fold_table(docs: list[Doc], extra: str) -> dict[str, str | None]:
    """For each non-ASCII character in the corpus, and in extra: the text it becomes inside a word
    (empty when it is a diacritic that is dropped), or None when it ends a word."""
    characters = sorted({c for d in docs for c in d.text if ord(c) > 127} | set(extra))
    table: dict[str, str | None] = {}
    for character, words in probes(characters).items():
        if words == [PROBE, PROBE]:
            table[character] = None
        elif len(words) == 1 and words[0].startswith(PROBE) and words[0].endswith(PROBE):
            table[character] = words[0][len(PROBE) : -len(PROBE)]
        else:
            raise SystemExit(f"Unexpected tokens {words!r} for U+{ord(character):04X}.")
    return table


def fingerprint(tokens: list[str]) -> str:
    return hashlib.sha256("\n".join(tokens).encode("utf-8")).hexdigest()


def corpus_file(
    docs: list[Doc],
    fold: dict[str, str | None],
    alphabet: dict[str, str],
    names: list[str],
    words: list[list[int]],
) -> str:
    units = [
        {
            "id": d.doc_id, "source": d.doc_id.split(":", 1)[0], "header": d.header,
            "body": d.body, "url": link_for(normal_id(d.doc_id.split(":", 1)[1]))["url"],
        }
        for d in docs
    ]  # fmt: skip
    data = {
        "fold": fold,
        "ids": alphabet,
        "names": names,
        "unicode": unicodedata.unidata_version,
        "units": units,
        "words": words,
    }
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n"


def corpus_hash(units: list[dict]) -> str:
    """A hash of the parsed unit text: not of the file's bytes, which a checkout may change."""
    rows = [[u["id"], u["header"], u["body"]] for u in units]
    text = json.dumps(rows, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def token_file(tokens: dict[str, list[str]]) -> str:
    data = {doc_id: [len(words), fingerprint(words)] for doc_id, words in tokens.items()}
    return json.dumps(data, separators=(",", ":"), sort_keys=True) + "\n"


def dev_questions() -> list[dict]:
    """The dev questions only, in file order. The file also holds the test split, which is read to
    be skipped and never kept. Test v2 is a different file and is not opened here."""
    lines = QUESTIONS.read_text(encoding="utf-8").splitlines()
    return [q for q in map(json.loads, lines) if q["split"] == "dev"]


def made_up_queries(docs: list[Doc], tokens: dict[str, list[str]]) -> list[str]:
    """Queries chosen to break a port: a gate that cannot be read, an ID in several shapes, a
    query that runs past the 64 term cap, a character no corpus text holds. Real IDs are taken
    from the corpus, so the same list is made from the same store."""
    ghsa = sorted(d.doc_id.split(":", 1)[1] for d in docs if d.doc_id.startswith("ghsa:"))
    cve = sorted(d.doc_id.split(":", 1)[1] for d in docs if d.doc_id.startswith("nvd:"))
    one, other = ghsa[0], ghsa[1]
    frequency = Counter(
        w for words in tokens.values() for w in set(words) if w.isascii() and w.isalpha()
    )
    common = [w for w, _ in sorted(frequency.items(), key=lambda kv: (-kv[1], kv[0]))]
    fullwidth = "".join(chr(0xFF10 + int(ch)) for ch in "20209402")
    arabic = "".join(chr(0x0660 + int(ch)) for ch in "20209402")
    unreadable = [
        "",
        "   ",
        "\t\n",
        "\x1f",
        "\x85",
        "\ufeff",
        "a\x00b",
        "requests \ud800",
        "x" * 500,
        "x" * 501,
        "django " + "x" * 600,
    ]
    names = [
        "django",
        "Django 3.0.4",
        "DJANGO django Django",
        "spring-webmvc 5.3.0",
        "org.springframework:spring-webmvc 5.3.0",
        "Spring-Webmvc 5.3.0",
        "lodash prototype pollution",
        "PyYAML 5.1 yaml.load",
        "flask",
        "which advisories affect log4j-core 2.14.1?",
    ]
    off_topic = ["how do I cook an egg", "the of and", "a", "10.0 9.0 1.2.3"]
    ids = [
        one.lower(),
        one.upper(),
        f"{one} {one}",
        f"{one.lower()} {one.upper()}",
        f"{one} {other}",
        cve[0],
        f"{cve[0]} {cve[0]}",
        "CVE-2021-44228",
        "CVE-1999-0001",
        "GHSA-xxxx-xxxx-xxxx",
    ]
    odd_text = [
        "caf\u00e9 django",
        "na\u00efve requests",
        "django \U0001f600",
        "django \u2603",
        "\u00e9requests",
        "requests\u00e9",
        "requests\u2160",
        "requests\u212a",
        "\u0130requests",
        "requests\u0130",
        "django AND flask NOT requests",
        "django*",
        "NEAR(django flask)",
        "'; DROP TABLE docs; --",
        "django\nflask\tnumpy",
        "\uff24\uff2a\uff21\uff2e\uff27\uff2f",
    ]
    long_queries = [
        "requests 2.25 " * 40,
        "django " * 5 + "flask",
        " ".join(common[:63]),
        " ".join(common[:64]),
        " ".join(common[:65]),
        " ".join(common[:70]),
        f"{one} " + " ".join(common[:70]),
        " ".join(f"zzword{i}" for i in range(80)),
        " ".join(ghsa[:64]),
        " ".join(ghsa[:65]),
        " ".join(ghsa[:3]) + " " + " ".join(common[:62]),
    ]
    unicode_ids = [
        one.replace("GHSA", "GH\u017fA"),
        one[:5] + "\u212a" + one[6:],
        one[:-1] + "\u212a",
        "GHSA-a\u0131\u0131a-bbbb-cccc",
        "GHSA-a\u0130\u0130a-bbbb-cccc",
        f"CVE-{arabic[:4]}-{arabic[4:]}",
        f"CVE-{fullwidth[:4]}-{fullwidth[4:]}",
        f"CVE-2020-{fullwidth[4:]}",
        "CVE\u20102020\u20109402",
    ]
    return unreadable + names + off_topic + ids + odd_text + long_queries + unicode_ids


def golden_file(docs: list[Doc], queries: list[dict], hash_of_text: str) -> str:
    """For each query, what the real code says, as the page must reproduce it."""
    index = Bm25Index(docs, with_header=True)
    entries = []
    for query in queries:
        text = query["q"]
        entries.append(
            {
                # id first, then q: the order the committed file was written in
                **{k: v for k, v in query.items() if k != "q"},
                "q": text,
                "problem": question_problem(text),
                "on_topic": on_topic(text),
                "expression": match_expression(text),
                "top": [[doc_id, score] for doc_id, score in index.search(text, DEPTH)],
            }
        )
    data = {
        "sqlite": sqlite3.sqlite_version,
        "corpus_hash": hash_of_text,
        "queries": entries,
    }
    # ASCII only, so a lone surrogate in a query is written as an escape and read back as one.
    return json.dumps(data, ensure_ascii=True, separators=(",", ":")) + "\n"


def paths_for(name: str | None) -> dict[str, Path]:
    """The store to read and the three files to write. No name means the pinned snapshot. A named
    snapshot's fixtures carry the suffix its corpus file has (corpus-DATE.json), so two snapshots
    never share a file."""
    if name is None:
        return {
            "db": ROOT / "data" / "advisor.db",
            "corpus": CORPUS,
            "tokens": TOKENS,
            "golden": GOLDEN,
        }
    found = snapshots.find(name, ROOT)
    suffix = found.corpus.stem.removeprefix("corpus")
    return {
        "db": found.store,
        "corpus": found.corpus,
        "tokens": TOKENS.with_name(f"search-tokens{suffix}.json"),
        "golden": GOLDEN.with_name(f"search-golden{suffix}.json"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", help="a date or ID from data/snapshots.json")
    for flag in ("db", "corpus", "tokens", "golden"):
        parser.add_argument(f"--{flag}", help="overrides the path the snapshot gives")
    args = parser.parse_args()
    try:
        chosen = paths_for(args.snapshot)
    except snapshots.SnapshotError as error:
        parser.error(str(error))
    for flag in chosen:
        if getattr(args, flag) is None:
            setattr(args, flag, str(chosen[flag]))
    db = store.open_readonly(args.db)
    docs = published_docs(db)
    alphabet = id_alphabet()
    fold = fold_table(docs, "".join(alphabet.values()))
    corpus = corpus_file(docs, fold, alphabet, gate_names(), word_ranges())
    found_tokens = tokens_of(docs)
    tokens = token_file(found_tokens)
    queries = [{"q": q["question"], "id": q["id"]} for q in dev_questions()]
    queries += [{"q": q} for q in made_up_queries(docs, found_tokens)]
    hash_of_text = corpus_hash(json.loads(corpus)["units"])
    golden = golden_file(docs, queries, hash_of_text)
    for path, text in ((args.corpus, corpus), (args.tokens, tokens), (args.golden, golden)):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(text, encoding="utf-8", newline="\n")
        print(f"Wrote {path} ({len(text.encode('utf-8')) / 1024:.0f} KB).")
    print(f"{len(docs)} units.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

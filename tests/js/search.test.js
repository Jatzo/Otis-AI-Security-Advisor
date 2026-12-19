"use strict";
// The page's search against what the real Python code says, for the 40 dev questions and a list
// of made-up queries. tests/fixtures/search-golden.json was dumped by
// scripts/build_search_index.py from the real index (SQLite FTS5 BM25), the real match_expression
// and the real gate, so this needs no database and runs in CI.

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const root = path.join(__dirname, "..", "..");
const core = path.join(root, "docs", "demo", "search-core.js");
const { createSearch, questionProblem } = require(core);
const read = (...parts) => JSON.parse(fs.readFileSync(path.join(root, ...parts), "utf8"));
// OTIS_SNAPSHOT names a date from data/snapshots.json: the files built for that snapshot are used.
// Without it these are the pinned snapshot's files, which the saved replay answers belong to.
const snapshot = process.env.OTIS_SNAPSHOT;
const suffix = snapshot ? "-" + snapshot : "";
const corpus = read("docs", "demo", `corpus${suffix}.json`);
const golden = read("tests", "fixtures", `search-golden${suffix}.json`);
const replay = read("docs", "demo", "data.json");
const engine = createSearch(corpus);

// The two dev questions whose top 10 the published text moves: replacing the emails and example
// credentials in the text changes two rankings. Each is the saved list with one unit dropped
// and one added.
// tests/test_search_parity.py pins the same two questions against the original index.
const MOVED = {
  "vr-001": {
    drop: "ghsa:GHSA-v6wp-4m6f-gcjg",
    add: { at: 9, id: "ghsa:GHSA-4grg-w6v8-c28g" },
  },
  "ab-005": {
    drop: "nvd:CVE-2026-42308",
    add: { at: 6, id: "ghsa:GHSA-pq67-6m6q-mj2v" },
  },
};

function shortText(text) {
  return JSON.stringify(text.length > 40 ? text.slice(0, 40) + "..." : text);
}

// JSON.stringify and Python's json.dumps(ensure_ascii=False) write the same text unless a unit
// holds a lone surrogate, which the corpus does not.
test("the golden file was made from this corpus", () => {
  const rows = corpus.units.map((unit) => [unit.id, unit.header, unit.body]);
  const hash = crypto.createHash("sha256").update(JSON.stringify(rows), "utf8").digest("hex");
  assert.equal(hash, golden.corpus_hash);
});

test("the query terms are the ones Python builds", () => {
  for (const query of golden.queries) {
    assert.equal(engine.expression(query.q), query.expression, shortText(query.q));
  }
});

test("the gate says what Python says", () => {
  for (const query of golden.queries) {
    assert.equal(questionProblem(query.q), query.problem, "problem: " + shortText(query.q));
    assert.equal(engine.onTopic(query.q), query.on_topic, "on topic: " + shortText(query.q));
  }
});

test("the top 100 is the same units in the same order, with the same scores", () => {
  for (const query of golden.queries) {
    const found = engine.search(query.q, 100);
    assert.deepEqual(
      found.map((row) => row[0]),
      query.top.map((row) => row[0]),
      shortText(query.q)
    );
    found.forEach((row, place) => {
      const want = query.top[place][1];
      const close = Math.abs(row[1] - want) <= 1e-12 * Math.abs(want);
      assert.ok(close, shortText(query.q) + " score " + place);
    });
  }
});

test("a query with no terms finds nothing, and a long one is cut at 64 terms", () => {
  assert.deepEqual(engine.search("", 100), []);
  assert.deepEqual(engine.search("!!! ???", 100), []);
  const words = Array.from({ length: 70 }, (_, i) => "word" + i).join(" ");
  assert.equal(engine.expression(words).split(" OR ").length, 64);
});

test("a word in another case is one term, an ID in another case is two phrases", () => {
  assert.equal(engine.expression("Django django DJANGO"), '"Django"');
  const id = "GHSA-3gh2-xw74-jmcw";
  assert.equal(
    engine.expression(id + " " + id.toLowerCase()),
    '"GHSA 3gh2 xw74 jmcw" OR "ghsa 3gh2 xw74 jmcw" OR "GHSA" OR "3gh2" OR "xw74" OR "jmcw"'
  );
});

test("an empty package name is skipped and cannot hang the gate", () => {
  const odd = createSearch({ ...corpus, names: ["", "requests"] });
  assert.equal(odd.onTopic("how do I cook an egg"), false);
  assert.equal(odd.onTopic("requests 2.25"), true);
});

test("the gate lower-cases like Python and not like the browser", () => {
  // U+A7CB is a capital in Unicode 16 and unknown to Python 3.12 and 3.13: Python leaves it, so it
  // is not a word character beside a name there, and the page must say the same.
  assert.equal(engine.onTopic("requests\ua7cb"), true);
  assert.equal(engine.onTopic("requests\u212a"), false);
  assert.equal(engine.onTopic("\u0130requests"), true);
  assert.equal(engine.onTopic("requests\u0130"), false);
});

test("the gate on a few plain cases", () => {
  assert.equal(questionProblem(""), "Type a question about an advisory or a package.");
  assert.equal(questionProblem("\u0085\u001f "), "Type a question about an advisory or a package.");
  assert.equal(questionProblem("\ufeff"), null);
  assert.equal(questionProblem("a".repeat(500)), null);
  assert.equal(questionProblem("a".repeat(501)), "Keep the question under 500 characters.");
  assert.equal(questionProblem("\u{1f600}".repeat(500)), null);
  assert.equal(questionProblem("a\u0000b"), "The question has characters that cannot be read.");
  assert.equal(questionProblem("a\nb\tc"), null);
  assert.equal(questionProblem("a\ud800"), "The question has characters that cannot be read.");
  assert.equal(questionProblem(null), "Type a question about an advisory or a package.");
  assert.equal(engine.onTopic("Is requests 2.25 affected?"), true);
  assert.equal(engine.onTopic("how do I cook an egg"), false);
  assert.equal(engine.onTopic("xrequests and requests2"), false);
  assert.equal(engine.onTopic("what is ghsa-3gh2-xw74-jmcw"), true);
});

// The saved top 10 lists were made on the pinned snapshot, so only its files can be held to them.
test("38 of the 40 dev questions show the saved top 10, and the other two are pinned", { skip: Boolean(snapshot) }, () => {
  const seen = [];
  for (const query of golden.queries.filter((q) => q.id !== undefined)) {
    const saved = replay.questions.find((q) => q.id === query.id);
    assert.equal(query.q, saved.question, query.id + " text");
    const found = engine.search(query.q, 10).map((row) => row[0]);
    if (MOVED[query.id] === undefined) {
      assert.deepEqual(found, saved.shown, query.id);
      continue;
    }
    seen.push(query.id);
    const { drop, add } = MOVED[query.id];
    assert.ok(saved.shown.includes(drop), query.id + " drop is in the saved list");
    const expected = saved.shown.filter((id) => id !== drop);
    expected.splice(add.at, 0, add.id);
    assert.deepEqual(found, expected, query.id + " moved list");
  }
  assert.deepEqual(seen.sort(), ["ab-005", "vr-001"]);
});

test("the limit is a whole number, 0 or more, and the default is 100", () => {
  const query = "django flask requests";
  assert.equal(engine.search(query).length, 100);
  assert.equal(engine.search(query, 0).length, 0);
  assert.equal(engine.search(query, 3).length, 3);
  for (const bad of [-1, 2.5, null, "3", NaN]) {
    assert.throws(() => engine.search(query, bad), RangeError, String(bad));
  }
});

test("the gate reads the characters round a name with Python's word characters", () => {
  assert.equal(engine.onTopic("requests"), true);
  assert.equal(engine.onTopic("(requests)"), true);
  assert.equal(engine.onTopic("\u00e9requests"), false);
  assert.equal(engine.onTopic("requests\u2160"), false);
  assert.equal(engine.onTopic("\u{1f600}requests\u{1f600}"), true);
  assert.equal(engine.onTopic("my-requests"), false);
  assert.equal(engine.onTopic("requests-lib"), false);
  assert.equal(engine.onTopic("a.requests"), false);
  assert.equal(engine.onTopic("xrequests requests"), true);
});

test("a huge paste is refused by length without being counted by character", () => {
  assert.equal(questionProblem("x".repeat(5000000)), "Keep the question under 500 characters.");
  assert.equal(questionProblem("\u{1f600}".repeat(501)), "Keep the question under 500 characters.");
});

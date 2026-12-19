# 0017: Search the corpus in the browser, with the ranking checked against the real index

- Status: accepted
- Date: 2026-12-19

## Context
[ADR 0014](0014-close-the-project-as-a-portfolio-piece-and-record-where-it-misses-the-bar.md) closed the live model demo, and [ADR 0015](0015-publish-the-replay-demo-on-github-pages.md) published a replay of the saved dev answers. A reader could click through 40 answers but could not try the one thing the project measured best: that retrieval decides how many answers can be right ([ADR 0005](0005-keyword-search-over-headed-records.md)).

[ADR 0019](0019-close-the-evidence-round-on-its-end-date-and-name-what-it-did-not-finish.md) recorded the live search as unfinished when the evidence round ended on 30 November 2026. I built step 1 (the tokeniser) during the round, and steps 2 to 4 afterwards, on 18 and 19 December. The later steps sit outside the round: it calls no model, spends nothing, and changes no scored result. This ADR is the decision record that [the plan](../live-search-plan.md) reserved under this number.

## Decision
The replay page gets a live keyword search. A visitor types a query, or presses a button on one of the 40 dev questions, and sees the 10 records that the shipped retrieval (the rung called R1) would hand the model, best first, with a link to each source. The ranking runs in the browser from a published file, `docs/demo/corpus.json`, so there is no backend, no key and no model call. The answers on the page stay a replay.

The search is a port of the real thing, so it is held to it. `docs/demo/search-core.js` reproduces SQLite FTS5's tokeniser, the query terms from `match_expression`, and FTS5's BM25 with its tie order. The checks are committed, so CI can run them without the store:
- **Words.** The page's words match FTS5's on all 1,174 units, in count and order (`tests/fixtures/search-tokens.json`).
- **Ranking.** A golden file holds the real index's top 100 for 111 queries (the 40 dev questions and 71 made up: IDs, versions, non-ASCII text, an empty query, 70 words, repeated words). The page gives the same units in the same order for all of them. Scores agree to a relative 3.6e-16 at worst and the test allows 1e-12. The lists hold 1,196 adjacent pairs with equal scores, so the tie rule is exercised.
- **Saved lists.** For 38 of the 40 dev questions the page's top 10 equals the list the saved run was shown. The other two, `vr-001` and `ab-005`, differ by one record each, because the published text has email addresses and example credentials replaced and that changes a record's length and words. Each is pinned to its exact list.
- **The question gate.** The page refuses what the full app refuses before it retrieves anything: a blank query, one over 500 characters, one with unreadable characters, and one that names none of the 18 packages and no advisory or CVE ID.
- **Hostile text.** Thirty payloads go through the corpus fields, the address and the box in a real browser, under the page's own policy. None becomes an element, a script or a link outside the two allowed hosts.

## Alternatives not taken
- **SQLite compiled to WebAssembly.** It would give the same ranking with no port. It needs `wasm-unsafe-eval` in the policy and about 1 MB of vendored library, and it makes the security story longer. The corpus is small enough to port and check.
- **A hosted search route.** I built one for the AWS learning plan as a Lambda route and a zip builder, tested locally and never deployed. A public page that calls it needs a deployed service and a cost cap, and I wanted a page with nothing behind it.
- **Shipping postings instead of text.** The ID phrases need word positions, and the saving is small. Full text also lets the page show an excerpt.
- **A looser search, labelled as an approximation.** I would have done this only if the parity checks had failed and I could not fix them. They passed.

## Consequences
- **`corpus.json` is 1,874,111 bytes** and the whole page is about 2.2 MB, so the size cap in `tests/test_replay_demo.py` went from 2 MB to 5 MB on purpose. It holds each record's full text, which is CC BY 4.0 for GitHub advisories and public domain for NVD. The page footer and `data/ATTRIBUTION.md` now say so, with the changes made.
- **Text is replaced before it is published:** email addresses, and example passwords, keys and tokens in advisory code. gitleaks 8.30.1 finds nothing in the history or the staged files. The credential scrub was widened after a review, and it does not catch eight shapes, listed in `scripts/build_search_index.py` and the plan (a JWT, a symbol-only password, a `Token ghp_` scheme, a value in backticks, an all-lower-case `secretkey`, a name over 40 characters, a plural name such as `tokens`, and the decoded text of a `Basic` header inside a longer word). I would not trust it to catch a secret in a shape I did not think of.
- **What the tests do not cover.** CI checks the page against committed fixtures and not against SQLite, because the store is not in git. Node's `Math.log` can differ from the C library's in the last digit, and other browsers' `\w` and `Math.log` are untested. The word list built from Python's Unicode 15.1 is compared only on the same Unicode version, so CI on Python 3.12 (Unicode 15.0) skips that check and checks the ID alphabet only. The page tests run in Chromium. Safari and Firefox are untested, and Safari limits how often a page may rewrite its address, which the page guards against but I have not seen run.
- **An exact-ID query ranks one result by relevance.** The other nine score 0.00, matching only the very common word `ghsa`, so their order is the tie rule. The page says so under the status line. That is what the real system hands the model.
- **CI** now sets up a pinned Node and runs the Node tests as a step of their own. They also still run inside pytest, where a missing Node fails the test.
- **Not checked:** the published page. That needs a push, which I have not done.
- The search does not make Otis more accurate. It shows how the existing retrieval behaves, and it will not answer a typed question.

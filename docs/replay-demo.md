# Replay demo: saved answers on a static page

This is a replay, published at https://jatzo.github.io/Otis-AI-Security-Advisor/demo/. No model is called and nothing you do on the page is sent anywhere. The page reads two kinds of its own file: `data.json`, and, when you search, the records file you pick (`corpus-2026-12-19.json` or `corpus.json`). It replaces the live demo I first planned, which needs money for the model and a server, and Otis is a portfolio project and not a product.

## Run it

```powershell
python -m http.server -d docs/demo
```

Then open `http://localhost:8000`. The page loads its files with `fetch`, so it needs a server and will not work from a file path. `#dg-003` after the address opens one question, and `#search=django%203.0.4` opens a search.

To rebuild the data files, which needs the local store:

```powershell
python scripts/build_replay.py        # data.json, the saved answers
python scripts/build_search_index.py  # corpus.json and the search fixtures
python scripts/build_search_index.py --snapshot 2026-12-19  # the same for the newer snapshot
```

## What it shows

The 40 dev questions, answered by run 1 of the 3 saved dev runs (2 November 2026, `claude-sonnet-5-5`, $1.18 for the 40 calls). For each question:

- the gold answer the question is scored against;
- the model's own reply, as a visitor would be shown it, and whether the frozen scorer marks it right or wrong;
- what the Phase 5 checker did with it (tag `phase5-system-v1`), with each claim and the rule that refused it, if one did;
- the same replies run through the Phase 6 checker (tag `phase6-system-v1`), with no new model call. It says when the result is the same as the Phase 5 checker's;
- the 10 records the model was shown, each with a link built from its ID, a header and a short excerpt;
- the cost and time of the call.

Run 1 scores 31 of 40 for the model alone, 27 for the Phase 5 checker and 30 for the Phase 6 checker. Wrong and refused answers are shown as they happened.

## The live search

Above the question list is a search box. It runs in your browser over the records of the snapshot you pick: the 19 December 2026 one by default (`corpus-2026-12-19.json`, 1,261 records), or the 1 November one (`corpus.json`, 1,174 records, 1,164 advisories and NVD records and 10 KEV entries). The saved answers below it were made on the 1 November records, so a saved question's own search button uses those, and every result list says which snapshot it is from. A shared `#search=` link holds the query only, so it opens on the latest records ([ADR 0020](adr/0020-name-each-data-snapshot-pin-the-evals-to-one-and-run-the-tool-on-the-newest.md)). The box shows the 10 records the shipped retrieval would hand the model for that query, best first. It is the keyword search the real system uses (rung R1), ported to JavaScript and checked against the real SQLite index on 111 queries ([ADR 0017](adr/0017-search-the-corpus-in-the-browser.md), [the plan](live-search-plan.md)). It needs no backend and calls no model.

- A blank query shows nothing. A query over 500 characters, or with unreadable characters, shows the same message the full app gives. A query that names none of the 18 packages and no advisory or CVE ID is refused with a sentence, as the full app declines it before it retrieves anything.
- Each dev question's answer view has a button that searches with that question. On the 1 November records, a query that equals a dev question's text marks the results that question needs, and lists any needed record outside the top 10. On the latest records nothing is marked, because the gold records belong to the saved answers' snapshot. For the questions Otis should decline, the related records are marked "Related", because none of them answers the question.
- `#search=` followed by an encoded query opens a search. The last change to the address wins, so a question link and a search link do not mix. Clearing the box puts the open question's link back.
- When a result scores 0.00 (an exact-ID query gives one real match and nine of these), the status line says that those records match only very common words, so their order is a tie-break.
- For two dev questions, `vr-001` and `ab-005`, the live top 10 differs from the saved list by one record, because the published text has email addresses and example credentials replaced.

## What it does not show

- **Dev questions only.** These are the dev questions, the set the system was tuned on. The test results are in [test-results.md](test-results.md). The Phase 6 figure comes from fixing faults seen on dev and test rows, so it is a repair figure ([checker-fixes.md](checker-fixes.md)).
- **Saved answers only.** A question you type is not answered, only searched. The answers hold the 40 saved questions, and one run of the three.
- **Cut records in the replay.** Each is cut to a header and a short excerpt, with a link to the source. The search file holds each record's full text, with email addresses and example credentials replaced. The advisory text is CC BY 4.0 from the GitHub Advisory Database, with those changes, and NVD and CISA data carry the notices the page footer gives ([data/ATTRIBUTION.md](../data/ATTRIBUTION.md)).
- **A replay, not a live service.** It is published on GitHub Pages from the `docs` folder of `main` ([ADR 0015](adr/0015-publish-the-replay-demo-on-github-pages.md)), and no model sits behind it. Nothing you type is answered.

## How it was kept safe

All text goes in with `textContent`, every class comes from a fixed table, and the only links are built in the page from an advisory or CVE ID to two fixed addresses. The page carries a Content-Security-Policy in a meta tag with no inline script. `tests/test_replay_demo.py` checks, with no model call:

- the data file's shape, that it holds the 40 dev questions and no test or Test v2 question, and that it is under 2 MB (the whole page is held under 5 MB);
- that its totals and every checked reply match the saved results files;
- that hostile text (30 payloads) in every field of the data, in a real browser, makes no element, attribute or link the page did not make and runs no script, and that all 40 real questions render the same way;
- that the build script cannot reach a model, a key or an `.env` file, and that rebuilding from the local store reproduces the committed file and opens neither an `.env` file nor any test-split file. That last test skips where the store is not present, which includes CI.

`tests/test_search_page.py` loads a copy of the page over http in a real Chromium, drives it with a probe script (typing, links, the button, the refusals, a malformed address, a late answer) and puts hostile text through the corpus, the address and the box. `tests/test_search_parity.py` and `tests/js/` hold the ranking to the real index's answers.

Files: `docs/demo/` (the page, `data.json`, `corpus.json`, `corpus-2026-12-19.json` and `search-core.js`), `scripts/build_replay.py`, `scripts/build_search_index.py`, `tests/test_replay_demo.py`, `tests/test_search_page.py`, `tests/test_search_parity.py`, `tests/test_search_snapshots.py`, `tests/replay_harness.html`, `tests/search_probe.js`.

# 0020: Name each data snapshot, pin the evals to one, and run the tool on the newest

- Status: accepted
- Date: 2026-12-19

## Context
Every result in this project was made on one data snapshot, fetched on 1 November 2026 (`2d04b933ea7b`). On 19 December it was seven weeks old. A security tool that answers from seven-week-old advisories is a weak tool, so I fetched a second snapshot the same day (`4777ee79202c`) and compared the two.

| | 1 November | 19 December |
|---|---|---|
| GitHub advisories | 588 | 630 (42 new, none removed, 18 edited) |
| NVD records | 578 | 621 (43 new, 37 changed) |
| KEV entries | 1,766 | 1,861 (95 added, none for a CVE in the corpus) |
| Units in the search corpus | 1,174 | 1,261 |

Of the 37 changed NVD records, 16 changed analysis status and 13 changed their scoring data (one score moved, from 6.3 to 7.4 for CVE-2024-12797, and the others gained a score or a new scoring block). Two records that NVD did not hold in November now exist. The registry release lists grew for nine packages, for example `ws` from 190 to 205 versions.

The old snapshot cannot just be replaced. The frozen evals, the saved answers, the red team run and about 25 scripts read `data/advisor.db`, and their gold answers are records of that snapshot. Replacing it would make every one of those results unreproducible.

## Decision
Snapshots have names, and nothing is replaced.
- **A registry.** `data/snapshots.json` lists each snapshot and binds its raw records, manifest, store, release lists, search corpus, sample and data report in one entry. `src/advisor/snapshots.py` picks one. With no name it takes the newest whose store is on disk. A name given as an argument or in `ADVISOR_SNAPSHOT` is used as it is or refused, and never falls back to another snapshot, because a security tool that quietly answers from older data than you asked for is worse than one that stops.
- **The 1 November snapshot keeps every path it had.** `data/advisor.db`, `data/manifest.json`, `data/sample`, `data/releases`, `docs/demo/corpus.json` and the two search fixtures are unchanged. The ingest commands and the search build default to it. The new snapshot is written only to suffixed paths, and only when `--snapshot` names it.
- **The tool runs on the newest.** `service.from_environment()` with no store resolves the newest snapshot, and each answer carries the snapshot it came from. The replay page's search box starts on the 19 December records and has a picker for the 1 November ones. A saved question's own search button forces the 1 November records, because the saved answer next to it was made from those.
- **A later snapshot is one registry entry and these commands,** each with `--snapshot DATE`: `osv`, `kev`, `nvd`, `manifest`, `build`, `releases`, `sample` (add `--allow-unmatched` if a case has gone), `report`, then `scripts/build_search_index.py`.
- **The new snapshot is held to the same checks.** Its sample is built and tested the way the old one is. Its search corpus, token fixture and golden file are checked against the real code: the browser ranks the same units, in the same order, as SQLite FTS5 for all 111 queries (the 40 dev questions and 71 made up). The published text has no email address or example credential left, and gitleaks finds nothing in it.

## Alternatives not taken
- **Rebuild `data/advisor.db` from the new records.** It is the simplest change and it breaks the frozen evals, the saved answers and the 38 of 40 match between the page and the saved lists.
- **A single "latest" folder with no registry.** Nothing would say which data an answer came from, and nothing would stop a script reading the wrong one.
- **Move the evals to the new snapshot.** That is a new freeze and a new paid run, and I have not decided to do it.
- **A scheduled refresh.** It needs an NVD key and automatic commits to a public repo. I would do it by hand until I trust it.

## Consequences
- **Nothing was measured on the new snapshot.** No eval and no model call ran on it, so no accuracy figure in this repository applies to it. Retrieval and the checker are the same code. Whether they behave the same on 42 new advisories is not known.
- **The sample lost a case.** One of its 15 rules, "an advisory whose CVE NVD does not hold", matches nothing now, because NVD holds every CVE the advisories name. The new sample (11 advisories, 289 KB) says so in `chosen.json`, and only the 1 November sample is required to meet every rule.
- **"Latest" is as new as the last fetch.** Nothing refreshes it by itself.
- **Not done:** the AWS Lambda package still ships `data/advisor.db`, the 1 November store.
- **The fixed-version check (ADR 0011) over the new data, run on 20 December, read-only and with nothing saved:** all 42 new advisories have a fixed version the 19 December release lists hold, none is held back, 22 agree with NVD and 20 cannot be checked against it. Over the whole new store the first rule flags 16 records and the refined rule 5, the same as on 1 November. `scripts/measure_ingest_check.py` still reads the 1 November lists on purpose, because it writes the frozen result in `eval/results`.
- **The records picker added a row to the page.** The GIF scene's scroll offset for the end of the results moved from 1250 to 1310 px. The committed GIFs were recorded before it and are unchanged. A new recording would open on the latest records.
- The raw records of the new snapshot (15 MB) stay out of git, as the old ones do. What is committed is the manifest with a hash for every record, an 11-advisory sample, the release lists, the search files and the data report, so a reader can check the data against the hashes.

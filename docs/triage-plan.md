# Plan: patch triage for Otis, version 1

Source spec: [triage-spec.md](triage-spec.md), approved 19 December 2026, with the amendments at its end. Stop date for the whole round: 31 January 2027, or the end of step 3 if that comes first. Revised once after a review that found the first plan could pass a wrong "not affected".

## In short
Four steps, each ending with something I can run. Step 0 comes first because it is the part a sceptical reviewer attacks first. Every step is built test first. Each checkpoint runs the full suite, `ruff check`, `ruff format --check`, `check_claims.py` and the three frozen guards, then a fresh review before I commit. I commit once per step, not per task, and push only when I say.

## How it ended
15 of the 16 tasks are done. T0.4 is partly done and stays unticked. The round is closed ([ADR 0025](adr/0025-close-the-triage-and-playbook-rounds-and-name-what-they-did-not-do.md)). I ticked them on 24 December 2026, after checking each one against the files and tests in the repository. The tasks below are as I first wrote them. The build differs from them here:
- **T0.3a.** `records_for` became `advisories_for`. `TriageData` also takes the data-quality counts.
- **T0.4.** The check that runs in CI compares `match` with the versions OSV lists as affected. It does not use `univers` or `semver`, which other tests in the repository do use. The check against the gold rests on 4 dev questions. It is skipped where the raw advisories are not on disk, which includes CI. The planned comparison on versions either side of each sample range's bounds was not built. The tests in `test_triage_matching.py` cover both sides of a bound on hand-made ranges.
- **T1.1.** The project file also takes an optional `name` (amendment 10).
- **T1.2a.** An old KEV list flags only findings where KEV said "none". Act and actively exploited findings are not flagged (amendment 12 of the spec).
- **T1.2b.** Severity takes the highest v3 score across GitHub and NVD, not NVD's first (amendment 12). Several advisories on one CVE stay separate findings, each with its own severity.
- **T1.4a.** There is no `tests/test_triage_report.py`. The report's tests are in `test_triage_run.py` and `test_triage_cli.py`. The text report groups findings by package (amendment 9).
- **T2.1.** The event id also hashes the time (amendment 7). There is a fifth event, `run` (amendment 15). `run --log` refuses a project file with no `name` (amendment 10).
- **T2.2.** The median counts from the disclosure date, or from the latest `reopened` event. It does not count from `opened` (amendment 11).
- **T3.1.** `verify` also closes a finding whose range has only a last affected version, when the pin's release part is above it (amendment 14). It refuses a project file with no `name`.

## What I read to plan this
- `src/advisor/versions.py`: the right orderings, but an open range accepts any string and no ranges returns false. It stays unchanged and triage wraps it.
- `src/advisor/store.py`: `corpus_affected`, `kev`, `records` (with the scores), `spans(events)` (a load-time parser, not a lookup). The `source_pairs` view inner-joins NVD, so a GitHub advisory whose CVE NVD lacks drops out of it. Severity must not come from that view. There is no metadata table. The store keeps nothing for an advisory that names a package but yields no ranges (GIT ranges and `versions`-only entries produce no rows).
- `src/advisor/generation/facts.py`: `canonical_package` maps every corpus name, npm and Maven too. `ECOSYSTEM_OF` gives the ecosystem. `Facts.spans` and `corpus_affected` filter by package name only. `generation` is frozen: I import it and never edit it.
- `src/advisor/snapshots.py`: the registry and `resolve()`. The gold answers belong to the pinned snapshot, but `resolve()` with no name now returns the newest.
- `packaging` is a pinned runtime dependency and `tomllib` is in Python 3.12, so nothing new is needed.

## Architecture decisions
- **A new package, `src/advisor/triage/`,** that nothing existing imports. Deleting it leaves Otis as it was.
- **A finding is a (package, advisory) pair.** One pin meets several advisories, so `match` returns one result per advisory, each with its record and range. The roll-up rule: every affected advisory is its own finding; any cannot-tell result is always shown; `not_affected` is given for a package only when every advisory for it was read cleanly.
- **Ecosystem is part of every query.** A name from a requirements file is looked up as (PyPI, name). A name the corpus holds for npm or Maven, such as `express` or `log4j-core`, is `not_covered` with that reason. It is never matched against another ecosystem's advisories.
- **Results are frozen dataclasses that carry their reason,** including an empty `rationale` field kept for the later model step.
- **One data class, `TriageData(db, snapshot_info, as_of)`.** The tests build it from a tiny store made with `store.SCHEMA`. A real run builds it from a resolved snapshot. The clock is injected, so staleness and replay are testable.
- **The decision table is a data structure with a version hash.**
- **No network, no model, no new dependency** in steps 0 to 3.

## Task list

### Step 0: the part a sceptic attacks first
- [x] **T0.1 ADR 0021 and ADR 0022.** 0021 reopens the project for depth: the stop date, no production operations work, and what "not affected" means. 0022 records "wrap `versions.py`, give three answers", with the alternative not taken (change `versions.py`, which has its own tests and callers).
  - Acceptance: 0021 names ADRs 0014, 0016 and 0019. Both carry the alternative not taken. No banned characters.
  - Verify: grep, `check_claims.py`. Files: two ADRs, `README.md` (one sentence).
- [x] **T0.2 Requirements reader.** `requirements.py`.
  - Acceptance: `name==1.2.3` gives a pin. These give "no pin" with a reason: `>=`, `~=`, `==1.0.*`, `===`, a URL or path, `-e`, a missing version. Handled: comments, blanks, extras, markers, `--hash` lines, continuations. Recorded as notes and never ignored: `-r`, `-c`, `-i`, `--index-url`, `--extra-index-url` (a private index changes what a name means). A UTF-16 file (PowerShell writes one) is decoded or refused with a clear error. A file with no dependencies, or none readable, is an error and never "nothing affected". The same package pinned twice, and two spellings of one package, are reported as a conflict.
  - Verify: `pytest tests/test_triage_requirements.py`. Files: `triage/__init__.py`, `requirements.py`, the test.
- [x] **T0.3a Data class and test world.** `data.py` with `TriageData` and `records_for(ecosystem, package)`, plus `tests/triage_world.py`, a tiny store built with `store.SCHEMA`.
  - Acceptance: queries filter by ecosystem and package. The constructor takes `(db, snapshot_info, as_of)`.
  - Verify: `pytest tests/test_triage_data.py`. Files: `data.py`, `tests/triage_world.py`, the test.
- [x] **T0.3b Matching.** `matching.py`: `match(name, pin, data)` returns a list of per-advisory results, and a roll-up per package.
  - Rule for risky pins, written down here: evaluate the verdict for the pin and for its release-only form (`Version.base_version`). If they differ, or either raises, the answer is cannot tell. `1.0.dev1` against `introduced 1.0` is the example. A `policy` argument turns this check off, so a test can switch it off and assert the test then fails. That is the mutation check, automated.
  - Acceptance, each its own test: `latest` and an empty pin are rejected before any range is tried; an open range with a nonsense pin is cannot tell; mixed range kinds are cannot tell; a bound that is itself unparseable (`3.0.x`) is cannot tell and does not hide a later span; pre-release, dev, post, local and epoch pins on both sides of a bound; `last_affected` inclusive; a pin on its fixed version is not affected; a pin inside a branch of an advisory with several fix branches uses the covering span's own fixed value; `express`, `axios`, `log4j-core` and `spring-webmvc` pins are `not_covered` with the ecosystem reason; a package outside the 18 is `not_covered`; affected plus affected gives two findings; affected plus unreadable gives the affected one and a cannot-tell one; not-affected plus unreadable gives cannot tell for the package.
  - Verify: `pytest tests/test_triage_matching.py`, and the switch-off test. Files: `matching.py`, the test.
- [x] **T0.3c Data-quality check.** `quality.py`: read the raw OSV entries for corpus packages and count any that yield zero ranges (GIT-only, `versions`-only, empty events). The count goes in the report banner.
  - Acceptance: a hand-made raw entry with no readable ranges is counted. A test over the committed sample (`data/sample` and the 2026-12-19 sample) asserts zero today, so a change in ingest that starts dropping advisories fails a test. The wording "no GitHub-reviewed advisory covers this version" is only used when the count is zero for that package, and otherwise the package is cannot tell.
  - Verify: `pytest tests/test_triage_quality.py`. Files: `quality.py`, the test.
- [ ] **T0.4 Check against the gold, two ways.**
  - Real store: open the pinned snapshot explicitly, `snapshots.find(PINNED)`, never `resolve()`. Over the dev questions that name a package and a version, `match` agrees with the gold, or says cannot tell. It asserts a minimum number of agreements and a maximum cannot-tell rate, so "always cannot tell" fails. Skipped with a stated reason where the store is absent, as the parity tests are.
  - CI twin: build a store from the committed sample into `tmp_path`, and compare `match` with the independent oracles already in the dev group (`univers`, a semver package) on versions chosen around each sample range's bounds.
  - Verify: `pytest tests/test_triage_gold.py`. Files: the test.

**Checkpoint, step 0.** All the checks above. A fresh `code-review` at high. I show you the table of risky cases and the guard for each.

### Step 1: a ranked run
- [x] **T1.1 Project file.** `project.py`: read TOML with `exposure`, `importance`, optional per-package overrides and the windows.
  - Acceptance: defaults 24 hours, 7, 30 and 90 days, all overridable. An unknown key or bad value is an error naming it.
  - Verify: `pytest tests/test_triage_project.py`. Files: `project.py`, the test.
- [x] **T1.2a Exploitation and freshness.** `kev_entry`, and `freshness` from the manifest: the snapshot id and date, and the fetch time of KEV, NVD and GHSA each, with its age against the injected `as_of`.
  - Acceptance: an empty KEV table sets exploitation to unknown and raises the banner. A snapshot that is not the newest raises it too. The stale flag comes from the stored as-of time, so a replay later gives the same flag. The 2-day KEV rule is tested on the Act and Attend paths.
  - Verify: `pytest tests/test_triage_freshness.py`. Files: `data.py` additions, the test.
- [x] **T1.2b Severity.** Critical from NVD Primary when present, otherwise the GitHub advisory, read from `records` directly and not from `source_pairs`.
  - Acceptance: a GitHub advisory whose CVE NVD lacks still gets its GitHub score. A v4-only record is never critical and says so. A disagreement across 9.0 uses the higher and records both. Several CVEs on one advisory, or several advisories on one CVE, take the most severe and record which.
  - Verify: `pytest tests/test_triage_severity.py`. Files: `severity.py`, the test.
- [x] **T1.3 Decision table.** `decide.py`: R1 to R4, the table hash, the `Decision` dataclass with raw inputs, source records, due time and `overdue`.
  - Acceptance: one test per rule, one for rule order, one for unknown exploitation never lowering a decision, one for a critical flaw on an internal system being noted, and a replay test that rebuilds a decision from its stored inputs.
  - Verify: `pytest tests/test_triage_decide.py`. Files: `decide.py`, the test.
- [x] **T1.4a Report.** `report.py`: the banner (snapshot, source ages, data-quality count, "direct pins only, transitive dependencies not scanned"), the ranked findings, a "not affected" section with the caveat sentence, a cannot-tell section with a reason each, and a not-covered section, as text and JSON.
  - Verify: `pytest tests/test_triage_report.py`. Files: `report.py`, the test.
- [x] **T1.4b Run.** `__main__.py` with `run`, wiring the reader, data, matching, decision and report. A real run against the 19 December snapshot, shown in full.
  - Acceptance: a file of corpus packages gives ranked findings with rule ids and due times, and the not-covered and not-followed lines.
  - Verify: a test over a small file and tiny store, then the real run. Files: `__main__.py`, the test.

**Checkpoint, step 1.** The real run shown. Fresh review.

### Step 2: the log and the median
- [x] **T2.1 Log.** `log.py`: events `opened`, `decided`, `verified`, `reopened` as JSON lines, `schema_version`, `ts`. A finding is a (package, advisory) pair, so `event_id` hashes project, package, advisory id and event type. `run` appends, and a repeat run does not duplicate `opened`.
  - Acceptance: round trip; idempotent `opened`; two CVE-less advisories do not collide; `reopened` when a verified finding is affected again; cannot-tell findings open an event.
  - Verify: `pytest tests/test_triage_log.py`. Files: `log.py`, the test, `__main__.py`.
- [x] **T2.2 Median.** `metrics.py` and `report --log`: median disclosure to verified fix per verification level, with n, the number still open and a small-sample label under 3. A reopened finding counts from its latest `opened` or `reopened` event to its next verification, and is open until then.
  - Acceptance: a hand-made log gives known medians, open findings are counted and not dropped, and an empty log says so.
  - Verify: `pytest tests/test_triage_metrics.py`. Files: `metrics.py`, the test, `__main__.py`.

**Checkpoint, step 2.** A run, a pin edit, a second run, and the log shown. Fresh review.

### Step 3: verify
- [x] **T3.1 Verify at lockfile level.** `verify.py` and the command: the pin is at or above the covering span's own fixed value and no advisory covers it, on the same or a newer snapshot, at level `lockfile`, with a line saying no environment or host was checked.
  - Acceptance: a fixed pin passes and logs `verified`. A pin still below the fix fails. A package removed from the file is not verified. A pin loosened to `>=` or otherwise cannot tell fails. An older snapshot than the decision's is refused. A finding with no `opened` event is refused. A newer snapshot with a new advisory that covers the fixed pin fails. A pin on a later branch (3.0.1 against a fix at 2.2.5) is judged by its own branch's span and never by the lowest fix.
  - Verify: `pytest tests/test_triage_verify.py`, then a real before-and-after on a copy of a requirements file. Files: `verify.py`, the test, `__main__.py`.
- [x] **T3.2 Write-up.** A README section and `docs/triage.md` in plain first person: what it does, what it does not, what I would not trust. Figures come from a small committed run output, because `check_claims.py` reads committed files and CI has no store. Update the spec's status. If a non-trivial bug turns up along the way, a `docs/debug-log.md` entry with its regression test.
  - Verify: `check_claims.py`, a read against the voice file. Files: `README.md`, `docs/triage.md`, `docs/triage-run.json`, `scripts/claims_data.py`.

**Checkpoint, step 3.** Full suite, the other checks, secrets scan, a fresh `code-review` at high on the whole package, and a feature map. I show you the end-to-end run, then stop for your decision on step 4.

## Notes on process
- `PROGRESS.md` was removed in an earlier commit, so there is none to update. The ADRs and the debug log carry the record.
- Commits: one per step, batched, to keep the public history natural.

## Risks and what I do about them
| Risk | Impact | What I do |
|---|---|---|
| A wrong "not affected" from an ordering edge, a wrong ecosystem or a dropped advisory | High | Step 0 first. The ecosystem filter, per-advisory results, the data-quality count, an automated mutation check and the gold comparison |
| The corpus covers few of a real project's packages, so most findings are "not covered" | Medium | The report says so plainly. Live lookups are step 4 and not in this version |
| The tiny test store drifts from the real schema | Medium | The test world is built with `store.SCHEMA`, and the CI twin builds a store from the committed sample |
| Scope grows (EPSS, npm, Splunk) | Medium | They are deferred. Any of them is a new ask |
| Reopening the project with no end | Medium | ADR 0021 carries the stop date |

## Open questions
- None for step 0. The windows and the KEV limit stay drafts until step 1 shows real output.

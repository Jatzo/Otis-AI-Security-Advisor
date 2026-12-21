# Spec: patch triage for Otis, version 1

Status: approved on 19 December 2026 and built through step 3 on 20 December 2026. The write-up is [triage.md](triage.md), and the amendments at the end record what changed on the way. Revised once, before approval, after a review that found the first draft overclaimed what "not affected" means.

## In short
I want Otis to do more than answer questions. Given a project's pinned dependency file, it should say what to patch first, by when and why, and later check that the fix is in. The ranking is plain code with no model, so every decision can be replayed from the inputs it stored. A model that explains a ranking with cited records, checked by the existing checker, comes later and is not part of this version.

This is an extra inside Otis, not a second product. It reopens the project, which [ADR 0014](adr/0014-close-the-project-as-a-portfolio-piece-and-record-where-it-misses-the-bar.md) closed, [ADR 0016](adr/0016-reopen-for-a-bounded-evidence-round.md) reopened for a bounded round, and [ADR 0019](adr/0019-close-the-evidence-round-on-its-end-date-and-name-what-it-did-not-finish.md) closed again with work unfinished. I do not want a second open-ended reopening, so the new ADR (0021) sets a stop date, and no production operations work is in it.

## Assumptions I am making
1. The first input is a pinned `requirements.txt` (PyPI only). Other formats are later.
2. Exposure and importance come from a small TOML file per project, because Otis cannot work them out. TOML, not YAML, because Python 3.12 reads it with no new dependency.
3. The data is the corpus: GitHub-reviewed advisories for 18 packages, in the chosen snapshot. Packages outside it are "not covered" in version 1.
4. "SSVC-style" means a small decision table of my own in the spirit of CISA's SSVC. It is not CISA's published tree, and the output never says it is.
5. The article's 24 hours runs from the patch's release. Version 1 cannot use that date, because the release lists hold versions only, so the clock starts at the advisory's published date and says so. The article's metric is the median time from disclosure to a verified fix in production. I log the dates for it and report its limits.
6. The article never mentions KEV, and it fixes only "24 hours" and "days". KEV is my addition, and the 7, 30 and 90 days are my defaults.

## Objective
Read a pinned dependency file and a project file. For each dependency say affected, not affected or cannot tell. For each affected finding give a decision (Act, Attend, Track* or Track), a due time, and the inputs and rule behind it. A sceptical reader can replay any decision from its stored inputs and get the same answer.

## What the three answers mean
- **Affected:** the pinned version lies inside a range of an advisory for that package, by that ecosystem's own ordering.
- **Not affected:** only for a package in `corpus_packages`, and it means exactly this: no GitHub-reviewed advisory in snapshot X covers this version. It does not mean the version is safe. The data holds only GHSA records, so PYSEC and malware records, NVD-only CVEs, and CPE-based ranges are not in it. The report says this next to every such answer.
- **Cannot tell:** everything else, including:
  - a package the data does not hold ("not covered", never "not affected");
  - an unpinned, unparseable, pre-release, dev, epoch or `===` pin where the answer would depend on it;
  - an advisory that names the package but has no stored ranges, or ranges of mixed kinds;
  - a record whose ranges the code cannot read.

  These are listed in their own section, each with a reason, and are never dropped.

## Version matching, and what I will not trust
`src/advisor/versions.py` has the right orderings but does not protect the caller. I checked its code:
- On an open range (`introduced` of 0 or none, no `fixed`) it returns true for any string, including `latest`.
- With no ranges at all it returns false without reading the version.
- `structured.affected` also returns false when an advisory has no stored ranges.

So `versions.py` stays as it is (changing it needs me to ask first), and triage wraps it:
1. Parse the pin with `packaging` and with the ecosystem comparator (`compare(v, v)`) before any range is tried. A failure is "cannot tell".
2. An advisory that names the package with zero ranges is "cannot tell", never false.
3. A pin that is a pre-release, dev build, post-release, local version or epoch, next to a range bound, is "cannot tell" when the answer would depend on it. `2.0.0rc1` against an `introduced` of `2.0.0` reads as before the range, but the flaw was usually already there.
4. Names go through `canonical_package` (`Pillow`, `PyYAML`, `typing_extensions`), and `==1.0.*` and `===` pins are "cannot tell".
5. Only `corpus_affected` is used. The `affected` table holds partial rows for packages outside the 18.

## Tools (the layer a model can call later)
Each is a plain function with a typed input and output, and a "cannot tell" answer where one can arise.

| Tool | Answers | Data |
|---|---|---|
| `records_for(package)` | advisories and CVEs for a package | the store of the chosen snapshot |
| `is_affected(package, version)` | affected, not affected or cannot tell, with the record and range that decided it | the wrapper above |
| `kev_entry(cve)` | the KEV entry and its added date, or none | the KEV table, checked against the manifest |
| `decide(finding, project)` | decision, due time, rule id and every input used | the table below |

EPSS is not in version 1. The store has no EPSS table, and a live lookup is a later step with its own cache and date. Until then exploitation has three values only: active (on KEV), none (the KEV table is present and the CVE is not on it), and unknown (no CVE, or the KEV table is missing or empty). **Unknown never lowers a decision.**

## Decision table, version 1 (draft, for review)
Inputs: **exploitation** from KEV. **Exposure**, open or internal, and **importance**, high or normal, from the project file. **Critical** is a CVSS v3 base score of 9.0 or more: the highest of the GitHub advisory's score and the Primary score of every CVE the advisory names, so a source that is missing or lower never lowers it. A CVSS v4-only record is never critical by this rule, and the output says so. Both sources are recorded, so a reader can see where they disagree.

Rules run in order and the first to match decides, so the rule id is part of the output:

| Rule | When | Decision | Default due |
|---|---|---|---|
| R1 | exposure open, and critical | Act | 24 hours |
| R2 | exploitation active, or unknown with exposure open | Attend | 7 days |
| R3 | exposure open, or critical, or importance high | Track* | 30 days |
| R4 | anything else | Track | 90 days |

The article asks for 24 hours only for critical flaws on internet-facing systems, and "days" for other exploited or reachable ones. R2 follows that for exploited flaws. It treats unknown exploitation on an open system like an exploited one, because a missing source must not lower a decision. R3 uses "exposure open" for what the article calls "reachable", and those are not the same thing. Reachability of the vulnerable code is out of scope. The windows are defaults in the project file. A critical flaw on an internal system lands in R3, and the output notes it.

The decision carries a due time, not a date, so 24 hours is expressible. The clock starts at the advisory's published date, and a first run on an old pin will show findings already overdue. The output has an `overdue` field and a first-seen date next to the disclosure date.

## Verify
`verify` re-reads the dependency file and checks that the pinned version is at or above the fix and that no advisory in the data still covers it. It runs on the same snapshot or a newer one, and the output says which. The only level in version 1 is `lockfile`, the declared version. It cannot see an installed environment or a running host, and says so. A closed ticket is not evidence, and a requirements edit alone is the weakest evidence there is. Checking an exported environment (`pip list --format=json`) is a later step.

## Log
Append-only JSON lines, one event per line, with `schema_version`, a deterministic `event_id` (a hash of project, package, CVE and first-seen time), `ts` in UTC (the field a Splunk source would use for time), the project, package, version, CVE and the event. Events are `opened`, `decided`, `verified` and `reopened`. A `reopened` event is written when a run finds a verified finding affected again.
- Every finding opens an event, cannot-tell ones included, so they stay in the metric.
- `opened` carries `disclosed_at`, `patch_available_at` (empty in version 1) and `first_seen_at`.
- `decided` carries the raw inputs and thresholds, the rule id, the as-of time, a hash of the decision table, the record that supplied each value, the snapshot id and the age of each source.
- The report gives the median time from disclosure to a verified fix, per verification level, with the number of findings it rests on and the number still open. Open findings are counted and not hidden, because leaving them out makes the median look better than it is. With a handful of my own projects the sample is small, and the report says so.

## Data age
Every report prints the snapshot id and date, the KEV catalogue version and its fetch time (from the manifest, because the store has no metadata table), and a banner above the findings saying "direct pins only, transitive dependencies not scanned". Triage refuses to run, or puts a banner on every finding, when the KEV table is empty or the chosen snapshot is not the newest one. The stale flag is worked out from the stored as-of time and not from today's date, so replaying a decision later gives the same output. A KEV list more than 2 days old puts a stale flag on every finding rated Track* or Track on a KEV answer of none, because a newly listed CVE could be hidden there. Act and Attend rows do not need it, and a longer age is shown as an age. These limits are drafts.

## Commands (draft)
```
python -m advisor.triage run --requirements requirements.txt --project project.toml [--snapshot DATE]
python -m advisor.triage verify --requirements requirements.txt --project project.toml
python -m advisor.triage report --log triage.jsonl
pytest -q
```

## Project structure
```
src/advisor/triage/        matching wrapper, decision table, project file, log, report
src/advisor/triage/__main__.py
tests/test_triage_*.py
docs/triage-spec.md        this file
docs/adr/0021-...md        reopening for depth, with a stop date (step 0)
```
Nothing under `eval/`, `eval-v2/`, `eval-retrieval/`, `redteam/`, `src/advisor/generation` or `src/advisor/retrieval` changes, and `versions.py` and the store schema do not change.

## Code style
One typed function per tool, a frozen dataclass per result, and the reason carried with the answer:

```python
@dataclass(frozen=True)
class Decision:
    rule: str  # "R1" to "R4"
    decision: str  # "Act", "Attend", "Track*" or "Track"
    due: datetime
    clock_from: str  # "advisory_published" now, "patch_released" later
    inputs: Mapping[str, str]  # every raw value, threshold and source record the rule read
```

## Testing strategy
- **Decision table:** one test per rule, one for rule order, one for unknown exploitation never lowering a decision, and a replay test that feeds a stored decision's inputs back in and expects the same decision and due time.
- **Version matching:** pre-releases on both sides of a bound, post-releases, epochs, local versions, a range with `last_affected`, an open range with a nonsense pin, an advisory with no ranges, mixed range kinds, odd package names, a `==1.0.*` pin and a package the data does not hold. Each must give the stated answer and never "not affected" by default.
- **Freshness:** an empty KEV table and a non-newest snapshot give the banner or the refusal. A replay later gives the same stale flag.
- **Verify:** a fixed pin passes at level `lockfile`. A pin below the fix fails.
- **Log:** an event survives a round trip, a hand-made log gives the right median per level, open findings are counted, and fewer than three findings are labelled as a small sample.
- **Against the corpus:** the dev questions' packages and versions are run through `is_affected` and compared with the gold answers where the dev set has them, with no model.

## Boundaries
- **Always:** return "cannot tell" before guessing. Store inputs with every decision. Print data ages. Keep new code under `src/advisor/triage/` and `tests/`.
- **Ask first:** adding a dependency, changing `versions.py` or the store schema, fetching a new data source, any paid call.
- **Never:** edit a frozen folder, call a model in this version, commit a fetched cache or a key, or say "not affected" for a package the data does not cover.

## Success criteria
1. For a pinned `requirements.txt` of the 18 packages, every dependency gets one of the three answers, and every affected one gets a decision, a due time and a rule id.
2. Replaying any stored decision from its inputs gives the same output, whenever it is replayed.
3. An unreadable or risky pin, a package the data does not hold, and an advisory with no ranges are listed as cannot tell and never as not affected.
4. The report names the snapshot and the age of every source and carries the direct-pins-only banner.
5. `verify` reports the level it reached and fails when the pin is still below the fix.
6. The log loads as JSON lines with a schema version and gives a median per level with its sample size and the number still open.
7. The existing suite and the three frozen guards still pass.

## Steps
0. The ADR (with a stop date) and the matching wrapper with its tests. This is the part a sceptic attacks first, so it comes first.
1. `records_for`, `kev_entry`, `decide` and `run`, with the project file and the report.
2. The log, the replay test and the median.
3. `verify` at lockfile level.
4. Later, each its own step and its own ask: live lookups and EPSS for packages outside the corpus, environment-export verify, other file formats, Splunk packaging, the model explanation.

## Out of scope (deferred)
- The model that explains a ranking with cited records, checked by the existing checker. The output keeps an empty `rationale` field for it.
- EPSS and live lookups (step 4 above), npm, Maven, `uv.lock`, `package-lock.json` and `pom.xml` input, the environment export.
- Reachability of the vulnerable code, transitive dependency graphs, distribution backports, and splitting active work from waiting time in the median.
- Scheduling, alerting and any hosted service.

## Open questions
1. The stop date for the new ADR. I suggest 31 January 2027, or the end of step 3, whichever comes first.
2. The windows (24 hours, 7, 30 and 90 days) and the 2-day KEV limit are drafts for you to set.
3. Whether the corpus's coverage is enough for the first run, or you want a short list of extra packages added to the corpus first.

## Amendments after the plan review (19 December 2026)
These refine the approved spec and change none of its decisions.
1. **Ecosystem is part of every lookup.** A requirements file is PyPI. A name the corpus holds for npm or Maven (`express`, `log4j-core`) is "not covered", never matched against another ecosystem's advisories.
2. **A finding is a (package, advisory) pair.** A pin usually meets several advisories, so matching returns one result per advisory. Every affected advisory is its own finding, any cannot-tell result is always shown, and "not affected" is given for a package only when every advisory for it was read cleanly.
3. **Advisories with no readable ranges** cannot be seen in the store, which keeps no row for them. A snapshot-level check reads the raw advisory files for corpus packages and counts any that yield no ranges. The count goes in the report banner, and the "not affected" wording is used only where it is zero.
4. **The pre-release rule is a test, not a judgement.** The answer is worked out for the pin and for its release-only form. If they differ, or either cannot be worked out, the answer is cannot tell.
5. **Severity is read from the records directly,** because the view that pairs GitHub and NVD scores drops an advisory whose CVE NVD lacks.
6. **`verify` is stricter:** a package removed from the file, a pin loosened to a range, an older snapshot than the decision's, and a finding that was never opened all fail or are refused.
7. **Event identity** is the project, the package, the advisory id, the event type and the time, because a GitHub advisory can have no CVE or several, and two decisions about one finding must keep two ids.
8. **Unknown exploitation on an open system is Attend, and that is a known limit.** KEV can only list an advisory that has a CVE, so "unknown" means no data. Treating it as Attend errs towards acting early. On the 19 December snapshot with my example project it applied to 1 finding in 107. EPSS is what would fill the gap, and it is a later step.
9. **The text report groups findings by package.** Each package gets one line with its finding count and its worst decision, and the advisories sit beneath it, keeping their overall rank numbers. The JSON stays one row per advisory, because the log needs a row per finding.
10. **The log's rules.** The project file takes an optional `name`, and `run --log` refuses a project with none, so two projects never share events. `opened` is written once per finding. `decided` is written again only when the rule, the table or an input that feeds it changes, not when only the clock, the snapshot or the KEV fetch time moves. A cannot-tell dependency opens an event with an empty advisory id when the package itself is the problem. A line that cannot be read has no package and opens nothing. A run never writes `verified`: only `verify` does, in step 3, so a pin edit alone closes nothing.
11. **The median counts a finding once.** It runs from the advisory's disclosure date, or from the latest `reopened` event if there is one, to the finding's latest verification. A finding that was fixed and came back is measured from the day it came back, and is open until it is verified again. A verified finding with no disclosure date, or one verified before its start, is left out of the median and counted by reason, never dropped quietly.
12. **Two sentences of the first draft were wrong and are now corrected in place.** The stale flag goes on Track* and Track findings with a KEV answer of none, not on Act and Attend ones, because Act never reads KEV and a finding KEV already lists has nothing more a fresher list could add. Severity takes the highest v3 score across GitHub and NVD instead of NVD's Primary score first, which is the safer way round and is what the code does. Neither changes a rule, a window or a stored input.
13. **Two limits the report now says out loud.** Environment markers (`; python_version < "3.0"`) are stored and not evaluated, so a line that would never be installed still gets ranked, and the banner says markers are not evaluated. An advisory with no published date has no fixed start, so its clock starts at the run's own time and restarts on every run. The log keeps the true first-seen time in the `opened` event, and using it as the start is a later step.
14. **How `verify` was built** ([ADR 0023](adr/0023-close-a-finding-only-on-a-pinned-version-past-its-fix.md)). It reads the same pinned requirements file as `run`, so there is no new input format. It checks open findings only, closes one only when the package is listed once with an exact pin, no advisory covers the pin and every advisory for the package was read cleanly, and the pin is at or above the fix of the range that covered the old pin. It exits 0 when every finding it could check passed, 3 when one did not, and 2 on an error. A range that names neither a fix nor a last affected version, an advisory that has left the data, a clock earlier than the finding's newest event, a file with an include line or a line it cannot read, and a decision whose snapshot the registry no longer holds each fail the finding with a reason, and a snapshot older than the decision's is refused. A range with only a last affected version closes on a pin whose release part is above it. `verify` renders its report before it writes. Findings opened as cannot tell are listed as not checkable. A verified finding is not checked again: `run --log` reopens one that has come back.
15. **A `run` event records the snapshot of every logged run.** `run --log` writes one `run` event, with no package or advisory, the first time a project is run on a given snapshot, naming its id, date and whether it was the newest. A repeat on the same snapshot writes nothing. `verify` takes the newest date among a project's `run` and `verified` events as a floor and refuses a snapshot older than it, so an older snapshot cannot be used after a newer run that changed no decision. The schema version stays at 1. A tool that does not know the `run` kind refuses a log that holds one, and a log written before it has no such record. See [ADR 0023](adr/0023-close-a-finding-only-on-a-pinned-version-past-its-fix.md).
16. **`changes` compares two snapshots.** `python -m advisor.triage changes [--from] [--to] [--requirements] [--json]` reads two stores read-only and reports by advisory, not by CVE. An advisory is present when `records` holds it, and in scope when it has a range row for a package both stores list, so a record whose package moved out of the 18, or whose ranges stopped being readable, is reported as leaving scope and not as gone. A CVE is reported as newly known-exploited when an advisory names it, it is on the new KEV list, and the same advisory and CVE pair was not linked to the old KEV list. It exits 0 when the comparison ran, 2 on an error and 1 on a closed pipe. The first draft was criticised by a fresh reviewer, and the changes it forced were: presence from `records`, not from range rows; KEV judged per advisory and CVE pair; the stores' package lists intersected; every printed value escaped, not only ids; the effective score read the way `run` reads it, across GitHub and NVD; a requirements file filtered by ecosystem as well as name, and refused when it matches nothing; and `--project` dropped, because the project file names no packages.
17. **`lookup` answers coverage and exploitation separately.** `python -m advisor.triage lookup CVE-ID [--snapshot] [--json]` reads one store read-only. Coverage is `ranges`, `named_no_ranges` (an advisory or an NVD record names the CVE and there are no readable ranges for the corpus packages) or `none`. Exploitation is `listed`, `not_listed` or `unknown` (no KEV list loaded), judged against the whole catalogue and not the corpus. A fresh reviewer's critique of the first draft changed four things: the single "effective score" became each score shown side by side, because an advisory that names two CVEs can take its worst score from the other one; the fix versions stay with their own range and are ordered as versions; the answer line became two keys, because one enum hid KEV whenever an advisory existed; and the CVE argument is strictly ASCII, trimmed of spaces and tabs only, with a bad one echoed escaped and cut short. It uses no clock, and it exits 0 whenever it ran.

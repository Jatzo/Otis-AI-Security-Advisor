# Patch triage

## In short
Given a project's pinned `requirements.txt` and a small file saying how exposed the project is, triage tells me which known vulnerabilities to deal with first, by when and why. Later, `verify` checks that a pin has moved past the fix and writes that down. It is plain code. It calls no model and no network, it adds no dependency, and every decision stores the inputs it used, so I can replay it and get the same answer.

I built `run`, `verify` and `report` on 19 and 20 December 2026, as the first slice of making Otis more than a question-answering demo ([ADR 0021](adr/0021-reopen-the-project-for-depth-and-add-patch-triage.md)). `changes`, `lookup` and `playbook` followed on 21 and 22 December. The work is closed and [ADR 0025](adr/0025-close-the-triage-and-playbook-rounds-and-name-what-they-did-not-do.md) lists what it leaves out. The design is in [the spec](triage-spec.md) and [the plan](triage-plan.md).

## What it does
Six commands. They read files and the stored snapshots, and the log is the only thing any of them writes.

```
python -m advisor.triage run    --requirements requirements.txt --project project.toml [--log triage.jsonl]
python -m advisor.triage verify --requirements requirements.txt --project project.toml --log triage.jsonl
python -m advisor.triage report --log triage.jsonl
python -m advisor.triage changes [--from DATE] [--to DATE] [--requirements requirements.txt] [--json]
python -m advisor.triage lookup CVE-2021-44228 [--snapshot DATE] [--json]
python -m advisor.triage playbook [--source ID] [--limit N] [--json] -- ransomware
```

**`run`** gives every dependency one of three answers: affected, not affected or cannot tell, plus "not covered" for a package the corpus does not hold. Each affected pin and advisory pair is a finding with a decision from a four-rule table, a due time and the rule that fired:

| Rule | When | Decision | Due |
|---|---|---|---|
| R1 | open to the internet, and critical | Act | 24 hours |
| R2 | exploited, or unknown on an open system | Attend | 7 days |
| R3 | open, or critical, or high importance | Track* | 30 days |
| R4 | anything else | Track | 90 days |

"Exploited" means the CVE is on CISA's KEV list. "Critical" is a CVSS v3 score of 9.0 or more, taking the higher of GitHub's and NVD's. The windows are defaults in the project file. The table is my own, written in the spirit of CISA's SSVC, and the output never calls it SSVC.

**`--log`** appends events to a JSON-lines file: `opened` once per finding, `decided` when the rule, the table or an input that feeds it changes, and `reopened` when a closed finding is affected again. A repeat run adds nothing.

**`verify`** closes a finding only when the pin in the file is at or above the fix of the range that covered the old pin, and no advisory in the data covers the new pin. It writes `verified` at level `lockfile`, which means the declared version and nothing else. [ADR 0023](adr/0023-close-a-finding-only-on-a-pinned-version-past-its-fix.md) has the reasoning and what it refuses.

**`report`** prints the median time from disclosure to a verified fix, per level, with how many findings it rests on and how many are still open. Open findings are counted and never left out, because leaving them out makes the median look better than it is.

**`changes`** compares two local snapshots and says what moved in the 18 packages' advisories. It lists advisories that are new to the data, ones that stopped being returned, ones that moved in or out of the 18 packages, ones whose ranges, label, score or CVEs changed, and CVEs that joined the KEV list. It opens both stores read-only, calls no network and writes nothing. With no arguments it compares the newest snapshot with the one before it, and it never reads `ADVISOR_SNAPSHOT`. With `--requirements` it limits itself to the PyPI packages that file lists, and it refuses a file with none of them, or one with an `-r` or `-c` line it does not follow, rather than print an all-clear it cannot stand behind. The count is of advisories, not CVEs. A record that is no longer in the data is never called withdrawn, because the store does not record why: the usual cause is withdrawal upstream, and the output says "usually". A new advisory published before the older snapshot's date is marked, which suggests the older data missed it, though the store cannot say why. [`changes-2026-11-01-to-2026-12-19.txt`](triage-example/changes-2026-11-01-to-2026-12-19.txt) is the real output on my two snapshots. I made it by hand, because CI has no stores.

**`lookup`** takes one CVE id and says what one snapshot knows about it, in one screen, from one store opened read-only. It answers two questions separately, because they have different scopes. Coverage is about the 18 corpus packages: which advisories name the CVE, and the version ranges each gives, with the ecosystem, the fix paired with its own range, and the scores from GitHub and from NVD side by side and never merged into one number. Exploitation is about the whole KEV catalogue, which the store keeps in full: listed with its date, or not listed, or unknown when no KEV list is loaded. It uses no clock, so the same snapshot gives the same text, and it prints the fetch dates and leaves the judging of how old they are to the reader. It exits 0 whenever the lookup ran, including when it finds nothing, so a script reads the `coverage` and `exploitation` keys of the JSON. [`lookup-examples-2026-12-19.txt`](triage-example/lookup-examples-2026-12-19.txt) is real output on four CVEs: one with an advisory on KEV, one with an advisory and no KEV entry, Log4Shell, and one the data does not hold. I made it by hand, because CI has no stores. The real run cannot reach the case of an NVD record with no advisory, nor an advisory with no readable ranges. Both are covered by the tests over fake stores only.

**`playbook`** searches four public incident response playbook sets that are kept in the repository as text: the CERT Societe Generale IRM sheets, the CISA incident and vulnerability response playbooks, NIST SP 800-61 Rev. 3 and the AWS incident response playbooks. It prints the best passages in the source's own words, with the source, the page or section, and the licence and credit that source asks for. It is plain keyword search with no model and no network. Nothing is written for you: if no passage matches, it says so. [ADR 0024](adr/0024-add-a-cited-playbook-search-and-never-answer-from-memory.md) has the decision, and [the spec](playbooks-spec.md) has the design. [`playbook-examples-2026-12-22.txt`](triage-example/playbook-examples-2026-12-22.txt) is real output for six questions, and it shows where the search is weak. [`playbooks-results.md`](playbooks-results.md) scores a frozen set of 22 questions: 9 of the 15 in-scope questions found a right passage in the top three, and all 7 out-of-scope questions returned nothing. `python scripts/make_playbooks.py --check` verifies the committed text against its hashes and runs in CI.

## What a run looks like
The example is three old pins in [`docs/triage-example`](triage-example/): `requests` 2.25.0, `jinja2` 2.11.0 and `pyyaml` 5.3, for a project open to the internet. [`triage-run.json`](triage-run.json) holds the real output, made by `python scripts/make_triage_run.py` on the 19 December snapshot with the clocks pinned.

- `run --log` found 11 findings: 2 Act (the `pyyaml` advisories, open and critical) and 9 Track*. It added 23 events: an `opened` and a `decided` for each finding, and one `run` event that records which snapshot the run used.
- `verify` on the same file closed none and exited 3. Every reason said the pin was still covered.
- `verify` on a file with the pins at `requests` 2.33.0, `jinja2` 3.1.6 and `pyyaml` 5.4 closed all 11, one `verified` event each, and exited 0.
- `report` then gave one level, `lockfile`, over 11 findings, 0 still open. The median is 957.9 days, and that number is mostly how old those advisories are. It says nothing about how fast anyone fixed anything. I would not quote it as a result.

## What it does not do
- It reads direct pins only. Transitive dependencies are not scanned, and the banner says so on every report.
- It reads PyPI requirements files only. A package the corpus holds as npm or Maven is "not covered", never matched against another ecosystem.
- It knows 18 packages. For a real project most dependencies will be "not covered". That is the first limit I would raise.
- Its data is GitHub-reviewed advisories, NVD records and the KEV list. PYSEC and malware records, NVD-only CVEs and CPE-based ranges are not in it.
- It does not weigh reachability of the vulnerable code, and it has no EPSS. A flaw that is on no list scores as "unknown", and on an open system unknown is treated as Attend. On the 19 December snapshot with my own example project that applied to 1 finding in 107. EPSS is what would fill the gap.
- It does not evaluate environment markers (`; python_version < "3.0"`), so a line that would never be installed still gets ranked. It does not follow `-r` or `-c` lines, and says how many it skipped. `verify` closes nothing on a file with an `-r` line or a line it cannot read, because the package could be listed again there at another pin.
- An advisory with no published date has no start for its clock, so its clock restarts on every run. The log keeps the true first-seen time in the `opened` event.
- Removing a dependency does not close its findings: with no pin left to check, `verify` fails them and exits 3 every time. Exit 0 means every finding it could check passed. It does not mean nothing is open, because findings opened as cannot tell are not checkable.
- `verify` does not check a verified finding again. Only `run --log` reopens one, so a clean `verify` does not say nothing has come back.
- `verify` refuses a snapshot older than any snapshot the log has seen: one an open finding's latest decision was made on, or one a logged run or a verification used. A snapshot that is not the newest is still allowed, with a warning. A log written before the `run` event existed has no such record, and a run without `--log` records nothing, so the older-snapshot check cannot see those. The default is the newest.
- `changes` sees the GitHub advisories and the NVD scores that sit under them, and nothing else. It does not say whether a project's pins are hit: run `run` on each snapshot for that. A CVE that left the KEV list is not reported. When either store has no KEV list, it says so and skips that section, because every CVE would look new. A score that moved because NVD analysed a CVE shows as a score change on the advisory that names it. The comparison is between two snapshot dates, so a date in it is the snapshot's and not the advisory's. An advisory that was only edited, with nothing else different, is counted and not listed, and not counted at all when `--requirements` limits the packages, because its raw file covers all of its packages.

- `lookup` says nothing about whether a version is affected: use `run` for that. "No advisory" means none of the 18 corpus packages names the CVE, which does not mean the CVE does not exist or is not exploited. NVD is only fetched for CVEs that corpus advisories name, so "no NVD record here" never means NVD lacks it. A KEV "not listed" is against the catalogue as fetched, and the fetch date is printed. The ransomware field is CISA's own and `Unknown` there is not a statement that none was used. A rejected CVE is flagged as that. Scores are recomputed from the vectors, not copied.

- `playbook` matches whole words and does not stem, so "leaked" does not find "leak" or "leakage". Ranking is BM25, which favours a long document that repeats a word, so a long AWS appendix can outrank the short IRM sheet that is the better answer. A plain question such as "what do I do when my files are encrypted" ranked unrelated AWS passages above the IRM ransomware page in my first real run, and I have not tuned for it. Two-letter words without a digit are ignored. A passage is shown with repeated running headers and footers dropped and its line breaks joined, and on a Windows console set to a legacy code page a bullet character can print as a question mark. The AWS sheets are cloud specific. The check proves the manifest and the text agree and does not prove the text came from the PDF.

## What I would not trust
- **"Not affected" is narrow.** It means no GitHub-reviewed advisory in this snapshot covers this version. The report says so beside every one. It does not mean the version is safe.
- **The decision windows and the KEV age limit are my drafts.** 24 hours, 7, 30 and 90 days, and 2 days for the KEV list are what I chose. They are not a standard, and the article that prompted this only fixes "24 hours" and "days".
- **The median needs a sample.** With a handful of my own projects it will rest on a few findings, and the report labels fewer than 3 findings as a small sample.
- **The metric stops at the file.** `lockfile` is when the declared version moved. It is not when the fix was running anywhere. An exported environment would be a stronger level, and it is a later step.
- **Version matching is wrapped, not rewritten.** `versions.py` answers a corpus question, not a safety question: on an open range it says yes to any string, and with no ranges it says no without reading the version. I left it alone and wrapped it ([ADR 0022](adr/0022-wrap-version-matching-and-give-three-answers.md)), so a pre-release or a post-release pin comes out as "cannot tell" instead of a guess.
- **The log refuses damage it cannot be sure of.** A write cut short in the middle of a word, a number or an escape cannot be told from corruption, so the tool stops with one line and leaves the file as it was. I cut the repair down to the two cuts that are always safe after about twelve review rounds each found a fault in the last version ([the debug log](debug-log.md)).
- **The lock is basic.** On Windows a second run waits about three seconds and then says the log is in use. On Linux it waits for as long as it takes.

## What it cost
No money: no model, no network, no paid service. The cost was review time. The log repair took the most: about twelve fresh reviews each found a fault in the version before.

## Run it
```
python scripts/make_triage_run.py
python -m advisor.triage run --requirements docs/triage-example/old-pins.txt --project docs/triage-example/project.toml
```
The example files are ordinary pinned requirements files with other names, so Dependabot does not read them as a project and open pull requests that would bump the old pins. Any file name works. The script needs the store for the 19 December snapshot, which is built from the raw data and is not in the repository, so CI cannot run it. The figures above are checked against the committed `triage-run.json` instead.

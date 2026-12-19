# 0022: Wrap version matching and give three answers

- Status: accepted
- Date: 2026-12-19

## Context
Triage has to say whether a pinned version is affected. `src/advisor/versions.py` orders versions the way PyPI, npm and Maven do, and the corpus checker already uses it. Reading its code for this work, I found it answers a corpus question and not a safety question:
- On an open range (an `introduced` of 0 or none and no `fixed`) it returns true for any string, including `latest`.
- With no ranges at all it returns false without reading the version.
- `structured.affected` also returns false when an advisory has no stored ranges.
- The store keeps no row for an advisory that names a package but yields no ranges, such as a GIT-only range or a `versions`-only entry.
- A pre-release such as `2.0.0rc1` sorts below `2.0.0`. Against a range that starts at `2.0.0` that reads as "before the range", although the flaw was usually already in the pre-release.

For the checker these cases do not matter, because the corpus has no open ranges today. For a tool that tells someone a dependency is fine, each one is a way to be wrong with no error.

## Decision
Leave `versions.py` and the store schema as they are, and wrap them in `src/advisor/triage/matching.py`. The wrapper gives one of three answers for each advisory:
- **affected**, with the record and range that decided it;
- **not affected**, only for a package in the corpus, and only when every advisory for it was read cleanly and the snapshot-level check found none with unreadable ranges;
- **cannot tell**, with a reason: a pin that does not parse, is a pre-release, dev, post, local or epoch build next to a bound, or is not a plain `==` pin; a bound that does not parse; ranges of mixed kinds; an advisory with no readable ranges.

The pre-release rule is mechanical. The wrapper works out the answer for the pin and for its release-only form, and if they differ, or either cannot be worked out, the answer is cannot tell. A pin is always parsed before any range is tried. Matching is per advisory, and every query is filtered by ecosystem as well as name, because the name table maps npm and Maven names too.

## Alternatives not taken
- **Change `versions.py`.** It has its own tests and is used by the corpus checker, so a change there risks the saved results and needs a decision about the frozen answers. The wrapper keeps the two jobs apart.
- **Trust the comparator and add tests.** A test for each case passes today and says nothing about the next advisory ingest drops.
- **Two answers, affected and not affected.** Every unreadable case would then be forced into one of them, and the wrong one looks like a clean report.

## Consequences
- **More cannot-tell than a tool that guesses.** Some pins that are in fact fine will be listed as cannot tell. I accept that, because the other error is the dangerous one.
- **The wrapper is only as good as the data.** The corpus holds GitHub-reviewed advisories. PYSEC and malware records, NVD-only CVEs and CPE-based ranges are not in it, and no wrapper can find what is not there. The report says so beside every "not affected".
- **One more check.** A snapshot-level count of advisories with no readable ranges appears in every report banner.

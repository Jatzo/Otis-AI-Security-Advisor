# 0021: Reopen the project for depth and add patch triage

- Status: accepted
- Date: 2026-12-19

## Context
[ADR 0014](0014-close-the-project-as-a-portfolio-piece-and-record-where-it-misses-the-bar.md) closed Otis as a portfolio piece on 5 November 2026. [ADR 0016](0016-reopen-for-a-bounded-evidence-round.md) reopened it for a bounded evidence round, and [ADR 0019](0019-close-the-evidence-round-on-its-end-date-and-name-what-it-did-not-finish.md) closed that round on its end date with the live search and the Test v2 run unfinished. I built the search afterwards ([ADR 0017](0017-search-the-corpus-in-the-browser.md)) and added named data snapshots ([ADR 0020](0020-name-each-data-snapshot-pin-the-evals-to-one-and-run-the-tool-on-the-newest.md)).

I would rather make one in-depth piece than several short ones. Otis answers questions about advisories. It does not yet help someone decide what to patch first. I want it to read a project's pinned dependency file and say what to patch, by when and why, and later check that the fix is in. [The spec](../triage-spec.md) and [the plan](../triage-plan.md) describe it.

## Decision
Reopen the project for patch triage, as an extra inside Otis and not a second product.
- **A stop date.** The round ends on 31 January 2027, or when step 3 of the plan is written up, whichever comes first. ADR 0016 had an end date and ended with work unfinished. A reopening with no end date would repeat that, so this one has one and says what happens at the end: whatever is not done is named in a closing ADR, as 0019 did.
- **No model, no paid call.** Steps 0 to 3 are plain code over the stored snapshots. The model explaining a ranking with cited records is deferred and costs money, so it is a separate decision.
- **No production operations work.** No scheduling, alerting, hosting or Splunk packaging beyond writing the log as JSON lines.
- **Nothing frozen changes.** The evals, the saved answers and the red team stay on the 1 November snapshot. New code lives in `src/advisor/triage/`, and `versions.py` and the store schema do not change ([ADR 0022](0022-wrap-version-matching-and-give-three-answers.md)).
- **A narrow meaning for "not affected".** The data holds GitHub-reviewed advisories for 18 packages. "Not affected" means no such advisory in the chosen snapshot covers that version. It does not mean the version is safe. Anything else, a package outside the 18, an unpinned or unreadable version, is "cannot tell" or "not covered", and is listed and never dropped.

## Alternatives not taken
- **Leave Otis as an answerer.** It is finished, but it shows less than a tool that decides something.
- **Start a second project for triage.** It would be shorter and shallower than adding the same work to a system that already has a checker, a store, snapshots and a replay page.
- **Reopen with no end date.** That is how the last round ended with two steps undone.
- **Rank with a model from the start.** I could not then replay a ranking from its inputs, which is the property I most want to show.

## Consequences
- **The README's status line changes** from closed to reopened until the stop date, and I change it back at the end.
- **Most of a real project's packages will come out "not covered",** because the corpus holds 18. The report says so. Live lookups for other packages are a later step and not in this round.
- **Nothing here is scored.** There is no evaluation of triage against a gold set of decisions, so any claim about it is about what the code does and not about how often it is right.

# 0019: Close the evidence round on its end date and name what it did not finish

- Status: accepted
- Date: 2026-12-06

## Context
[ADR 0016](0016-reopen-for-a-bounded-evidence-round.md) reopened the project until 30 November 2026 and said the round ends when steps 0 to 3 and 5 are written up, on 30 November, or when I stop it. The date has passed, and I did not write a record that closes the round. So the README, PROGRESS and ADR 0016 all still say the project is reopened, which is a false status line on the first page.

What the repository shows about the plan's steps:
- **Done and written up.** Step 0, the ledger ([ledger.md](../ledger.md)) and the banner. In step 1, the Maven check (the debug log of 16 November: real Maven gives the same cycle as the port), `scripts/check_claims.py`, which CI runs, the Dev-R pool count, and R1's misses by type. Step 2: Dev-R built and tagged `eval-freeze-retrieval-v1`, three candidates run once with no model ([retrieval-study2.md](../retrieval-study2.md), nothing adopted), and on 24 November the dev generation check of R9 with the completeness rule, 120 calls for $2.81 ([generation-results-3.md](../generation-results-3.md)).
- **Not finished.** Step 3, the live search: only step 1 of its 5 is built. The tokeniser matches SQLite FTS5 on all 1,174 units, but the replay page has no search box. Step 4, the Test v2 run: it was not run, so Test v2 is still unscored. It needed credit, and the plan allowed it to be deferred.
- **No record found.** The plan's blind second-person review of 30 Test v2 gold rows. I found no record of it. The README says plainly that independence is weaker than if a second person had checked the gold.

By ADR 0016's own rule the round could still count as complete without step 4, but step 3 was not finished either. So it ended on its date, with steps unfinished.

## Decision
Record that the evidence round ended on 30 November 2026. The project stands as ADR 0014 describes it, with this round's results kept as written: the ledger, the claims check, the Dev-R study, and the R9 dev generation check.

The README banner, its status table and PROGRESS now say the round ended, and name what is not done.

This record schedules no work. Finishing the live search, running Test v2 or getting a second review of the gold would each need its own plan and its own record, and the Test v2 run needs credit.

## Alternatives not taken
- **Extend the window.** That needs a new end date, a reason and a plan, and the repository holds none of the three.
- **Leave the banner as it is.** It states a window that has passed.
- **Edit ADR 0016 to say it ended.** A decision record is not changed after the fact. ADR 0014 stays as the record of the closing, ADR 0016 stays as the record of the reopening, and this one is the record of the ending.

## Consequences
- A reader of the README sees the project as closed, with the round's result and its three unfinished parts named.
- The live-search plan keeps its steps 2 to 5 as not built. The number 0017 stays reserved for its decision record, and I write that record only if I build it.
- Nothing in this record changes a figure. The R9 dev result is a development result on 40 questions, not a test result, and no system has been scored on Test v2.
- What would change this: a funded Test v2 run, or a decision to finish the live search. Either starts with a plan.

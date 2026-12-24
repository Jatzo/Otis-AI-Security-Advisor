# 0025: Close the triage and playbook rounds and name what they did not do

- Status: accepted
- Date: 2026-12-24

## Context
[ADR 0021](0021-reopen-the-project-for-depth-and-add-patch-triage.md) reopened the project for patch triage until 31 January 2027, or until step 3 of the plan was written up, whichever came first. [ADR 0024](0024-add-a-cited-playbook-search-and-never-answer-from-memory.md) added a playbook search with its own end: 28 February 2027, or when the spec's done-when was met. Both said a closing record would name whatever was not done. Both ends have been reached early.

- **Triage.** Step 3 was written up on 20 December 2026 ([triage.md](../triage.md)), so by its own rule the round ended that day.
- **Playbooks.** The done-when was met on 23 December 2026. The command's real output is saved, its tests run in CI and the questions were frozen, scored once and written up with their misses ([playbooks-results.md](../playbooks-results.md)): 9 of 15 in-scope questions found a right passage in the top three and all 7 out-of-scope questions returned nothing.

I also added three things to triage on 21 December, after its round had ended: the `run` event that stops `verify` going back to an older snapshot, the `changes` command and the `lookup` command. They kept ADR 0021's limits (no model, no spending, nothing frozen changed) and the spec records them as amendments 15 to 17. For the `run` event I also edited [ADR 0023](0023-close-a-finding-only-on-a-pinned-version-past-its-fix.md) in place, the day after I accepted it. No ADR extended the round for them.

## Decision
Both rounds are closed. The project goes back to being closed as [ADR 0014](0014-close-the-project-as-a-portfolio-piece-and-record-where-it-misses-the-bar.md) describes it, with triage and the playbook search added.

Not done in triage:
- **EPSS and live lookups** for packages outside the 18. `lookup` reads a stored snapshot and is not a live lookup.
- **Other inputs.** npm, Maven, lock files and the export of an installed environment. `verify` stops at the `lockfile` level.
- **What a pin does not show.** Transitive dependencies, whether the vulnerable code is reached and fixes that a distribution has backported.
- **Environment markers.** They are stored and not evaluated, so a line that would never be installed is still ranked.
- **A clock from the patch's release.** The due time runs from the date the advisory was published. An advisory with no published date has its clock restarted on every run.
- **A median that splits active work from waiting time.**
- **A model that explains a ranking.** The `rationale` field is still empty.
- **Scheduling, alerting, hosting and Splunk packaging.** ADR 0021 ruled these out from the start.
- **Part of task T0.4.** The plan wanted `match` compared in CI with `univers` and `semver` on versions either side of each sample range's bounds. I did not build that. CI compares it with the versions OSV lists as affected.
- **Any score for the decisions.** Nothing measures how often a ranking is right.

Not done in the playbook search:
- **The six misses.** In each one the best right passage held too few of the question's words. I changed nothing after the score.
- **Stemming, a looser word rule and dense or hybrid search.**
- **A model that summarises the passages.**
- **More sources, or a command that fetches new copies of the four there are.** `scripts/make_playbooks.py` rebuilds the text from files I have already downloaded.

This record schedules none of it. Each would need its own ADR with its own end. A change to the search would also need a new question set, because this one is spent.

## Alternatives not taken
- **Leave both rounds open until their dates.** The README would say work was under way when it was not, which is the fault ADR 0019 had to correct.
- **Tune the search first and then close.** I would be tuning on the 22 questions I had just scored. The new figure would mean nothing.
- **Use the time left to add EPSS.** It is a new source with its own licence and its own age to track. The triage spec left it out. It deserves its own decision.
- **Edit ADR 0021 and ADR 0024 to say they ended.** The ending is its own decision. Those two records should still read as they did when I made them.

## Consequences
- The README says both rounds are closed and links here for what is missing.
- [The triage plan](../triage-plan.md) now has 15 of its 16 tasks ticked, with a list of where the build differs from it.
- The three late additions stay in. The end rule did not stop me adding them, so I would not trust "whichever comes first" to stop me by itself next time. A new round should have its closing record written on the day it ends.
- What would change this: a decision to take up one of the items above, which starts with a plan.

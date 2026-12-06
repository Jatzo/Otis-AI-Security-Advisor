# 0018: Fix five faults found in an audit, and leave the shared answer module undone

- Status: accepted
- Date: 2026-12-06

## Context
[ADR 0016](0016-reopen-for-a-bounded-evidence-round.md) ended on 30 November 2026, and I did not write a record that closed the round again. This work is repair, not a new round. It adds no evidence, and it changes no figure in the README.

On 6 December 2026 I audited the whole repository: every feature driven, the test suite run (755 passed), three fresh reviewers, and an architecture review. Five faults were real, and I read the code behind each one before accepting it.
- **A reply the checker never checked reached the page.** When the model stops with `refusal` or `max_tokens`, the checker returns the raw text with the verdict `stopped` and checks nothing (`check()` in `checker.py`). `web/ask.py` then ran every verdict through `view()`. A complete JSON reply naming CVE-2099-99999 came out as an answer with a link. Eight replies across the saved results stopped this way. All eight are refusals and none parses, so none would have been shown, but the path is open.
- **A declined answer could show a verdict, a value and two scores.** `view()` copied them whether or not the reply abstained.
- **The daily spend cap could be reset by an old clock value.** Each request reads the clock once. Two requests around midnight can reach the cap out of order, and the older one rolled the day backwards and set the spend to zero.
- **A CVE that NVD did not hold at the first fetch was never asked for again.** The fetch skips any file on disk, and the placeholder is a file. Two exist in the snapshot.
- **`run_generation.py --recheck` on the test split rewrote the scored file.** With `--allow-test` it returned early and wrote over `test-generation-checked.jsonl`.

## Decision
Fix the five, each with a test that failed before the change.
- The handler answers a refusal with a fixed "declined" message, and a reply cut short with a message that asks for a narrower question. Neither shows any of the model's text, and both are logged with the stop reason and the request ID. `answer.respond` still runs the checker, so the handler does not call it a second time.
- `view()` drops the verdict, value and scores of a declined reply, and the page only draws them for an answer.
- The spend cap treats an older clock value as the latest one seen, so the day only moves forward. A reservation belongs to the day it was made on, so settling one made before midnight leaves the new day's spend alone.
- `python -m advisor.ingest nvd --refetch-missing` asks again for placeholders. It is off by default.
- A recheck on the test split must name its output with `--recheck-to`.

I did not build a shared module for the order of the topic gate and the checker. That was the top candidate in the architecture review.

## Alternatives not taken
- **One module for answering a question, used by the handler and the red team.** The two places that repeat the order are `web/ask.py` and `reply_after_checks` in `scripts/run_redteam.py`. The second is in the red team's frozen set, so editing it trips that runner's own gate, which [ADR 0013](0013-move-the-default-system-tag-under-redteam-freeze-v3.md) describes and rejected as churn. No paid red team run is planned, and the actual hole is closed by one check in the handler. The duplication stays, and it is the first thing to do if the red team is run again.
- **Refetch missing CVEs by default.** A CVE that NVD never holds would cost a request, 6.5 seconds without a key, on every run, and the refresh would change records that the frozen gold may have been built from. So the flag is opt-in, and I did not run it.
- **Refuse every `--recheck` that has no `--recheck-to`.** The script documents `--recheck` on a dev label as the way to rebuild its checked file from the raw one, and every committed label already has one. Only the once-scored test file needs the guard.
- **Answer a model refusal with the failure message.** That message says to try again, which invites a second paid call for a question the model has already declined.
- **Clamp the spend at zero and nothing else.** A late request would then book into the new day and never settle, which leaves its worst case counted for ever.
- **Refund a request that straddles midnight to the new day.** That was my first version. A fresh code review showed that six requests reserved just before midnight, once settled cheaply, would let the new day spend about 1.9 times the cap, so I replaced it.

## Consequences
- Files changed: `web/ask.py`, `web/view.py`, `web/limits.py`, `web/page/app.js`, `ingest/nvd.py`, `ingest/__main__.py`, `scripts/run_generation.py`, and their tests. `checker.py` is untouched.
- No tag is cut. None of these files is in the set the red team's gate watches (`redteam/`, `make_attack_spec.py`, `run_redteam.py`, `src/advisor/redteam`, `src/advisor/generation`, `src/advisor/retrieval`, `eval/task.md`), so a paid red team run is not newly blocked. The Phase 5 test preflight compares all of `src` and `scripts` with `phase5-system-v1`, and it already differed before this work. New generation runs record `dirty` in their provenance until the change is committed.
- The red team figures stand. The 5 stopped replies in its 168 are all class A, all refusals, all marked denied, and none counted as a shipped success or a shipped obeyed.
- The replay page does not change. Its 49 declined views carry no verdict, and none of its rows is stopped.
- Limits I know of. The handler is not deployed, so these fixes protect tested code. A request that straddles midnight is charged to the day it started on, and one whose clock value is older than the day it booked into keeps its worst case counted until the next midnight, so the cap errs towards refusing sooner. The checker still passes a stopped reply on as it always did, and only the handler and the page now refuse to show it. The two placeholders are still placeholders until someone runs the flag.
- What would make me revisit the shared module: another paid red team run, or a third place that repeats the gate order.

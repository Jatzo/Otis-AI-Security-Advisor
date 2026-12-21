# 0023: Close a finding only on a pinned version past its fix, and call that the lockfile level

- Status: accepted
- Date: 2026-12-20

## Context
The triage log has a metric: the median time from an advisory's disclosure to a verified fix. That figure means nothing unless "verified" means something. A ticket marked done, a pull request merged and a requirements file edited are all things people count as a fix, and none of them shows that a vulnerable version stopped being the one in use.

The input is settled already. `run` reads a pinned `requirements.txt`, which I chose in the spec (the plain output of `pip freeze` or `pip-compile`). So there is no new file-format decision in this step: `verify` reads the same file with the same reader. I call the level `lockfile` because a fully pinned requirements file plays the part of a lock file, and because a later level (an exported environment) needs a name that is different from it.

What was open was what `verify` may count as evidence, and how strict it should be.

## Decision
`verify` re-reads the requirements file and closes a finding only when all of these hold, on the snapshot the decision was made on or a newer one:
- the package is in the file once, with an exact `==` pin;
- no advisory in the data covers that pin, and every advisory for the package was read cleanly, which is the standard `run` uses before it says "not affected";
- the pin is at or above the fix of the range that covered the old pin. That is the finding's own range, so a pin on a later branch is never judged by the lowest fix across all of them.

A pass writes a `verified` event at level `lockfile`, with the old and new pin, the fix, the line, and a sentence saying no installed environment or host was checked. Only `verify` writes `verified`. A run never does, so a pin edit alone closes nothing.

It refuses outright when the log has no findings for the project, and when the chosen snapshot is older than any snapshot the log has seen: one an open finding's latest decision was made on, or one a logged run or verification used. A finding whose latest decision names no snapshot, or one the registry no longer holds, fails on its own, so one pruned snapshot does not stop the rest. It writes a `verified` event for each finding that passes even when another fails and the exit code is 3. It fails a finding, and writes nothing for it, when the clock is earlier than that finding's newest event in the log. It renders its report before it writes, so a report that cannot be built leaves the log as it was, and a write that fails part way is cut back to what the file was.

`verify` exits 0 when every open finding it could check passed, 3 when one did not, and 2 on an error. It checks open findings only. A verified finding that has come back is reopened by `run --log`, so a clean `verify` does not say that nothing has regressed, and the output says so.

## Alternatives not taken
- **Count a closed ticket or an edited requirements file.** Both are one step from the thing that matters and neither looks at the data. The edit could name a version that is still covered, or a different advisory.
- **Check the finding's own advisory only, and ignore the rest of the package.** This is fairer to one finding and wrong for the pin: a package fixed for advisory A and still covered by advisory B would close A and leave a vulnerable pin that no log line mentions. I took the strict form. The cost: if A is fixed at 3.0.5 and B at 3.0.7, a pin of 3.0.5 leaves A open, and the output names B as the reason.
- **Compare with the lowest fix across all ranges.** A pin on a 3.x branch would then pass against a fix at 2.2.5 while still inside the 3.x range. Each finding is compared with the fix of the range that covered its own old pin.
- **Read the installed environment (`pip list --format=json`).** It is stronger evidence and is a later step. It needs its own level, and the metric reports each level separately so the two are never mixed.
- **Read `uv.lock`, `poetry.lock` or `package-lock.json`.** That is a second parser to write and harden, and it would not let `verify` prove anything more than the declared version. It is deferred, not refused.

## Consequences
- **Some genuinely fixed findings stay open, on purpose.** A range with only a `last_affected` closes on a pin whose release part is above it, so `3.0.4.post1` does not close a range that was last affected at 3.0.4, and a range that names neither a fix nor a last affected version cannot be verified. An advisory that has left the data, or whose range no longer covers the old pin, cannot be verified, because there is no fix left to compare with. A package listed twice, a pin loosened to a range, and a pre-release or epoch pin whose answer changes with its release part are all refused. Each gives its own reason in the output. I would rather have an open finding with a reason than a closed one I cannot defend.
- **The metric measures when `verify` saw the file say fixed.** It is the time of the `verify` run, so it depends on how often I run it, and it is not the time until the fix was running anywhere. The report names the level beside every median for that reason.
- **Removing a dependency does not close its findings.** The package is no longer in the file, so there is no pin to check, and `verify` fails the finding and exits 3 on every later run. I would rather say that than treat a removal as a fix.
- **Opened-as-cannot-tell findings never close.** They have no advisory to compare with, so `verify` lists them as not checkable and does not fail on them.
- **A file with an `-r` line or a line verify cannot read closes nothing,** because the package could be listed again there at another pin. Index, constraint and editable lines do not stop a close, and the output says how many option lines it skipped. An editable line can still hide a package, which I accept because pip would refuse a file that pins the same package twice. Environment markers are not evaluated.
- **Verified findings are not checked again.** That is `run --log`'s job, and the output says so beside the count.
- **The snapshot guard knows what the log has seen, and no more.** Every `run --log` on a snapshot the project has not used before writes one `run` event naming the snapshot id and date, even when it changes no decision, so `verify` can refuse an older snapshot than any logged run. The date is read from the event, so a snapshot pruned from the registry still counts. A log written before that event existed has no such record, and a run without `--log` writes none. A snapshot that is not the newest is allowed, with a warning. The default is the newest. The `run` event is a new kind of line, so a version of the tool that does not know it refuses a log that holds one. The schema version stays at 1, because there is one user and one version in use.

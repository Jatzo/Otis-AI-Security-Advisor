# 0027: Close the SSH log round and name what it did not do

- Status: accepted
- Date: 2026-12-26

## Context
[ADR 0026](0026-read-ssh-login-logs-with-fixed-questions-and-say-what-was-not-read.md) opened a round on SSH login logs. It was to end on 28 February 2027, or when the work was scored and written up, whichever came first. The reader was scored once on 26 December 2026 and passed 21 of 21 ([the results](../logs-results.md)). [The write-up](../logs.md) was finished the same day, so the round ends today.

The score is weak evidence. I wrote the logs, the questions, the answers and the reader. The frozen logs hold 14 of the 52 shapes of non-login line the reader knows. The better evidence is one real log of my own: the first run did not recognise 8,309 of its 35,598 lines and the count of unread lines is what told me.

## Decision
The round is closed with the reader as it was scored. The project goes back to being closed as [ADR 0014](0014-close-the-project-as-a-portfolio-piece-and-record-where-it-misses-the-bar.md) describes it, with the log tools added.

Not done:
- **A test I did not write.** That needs a log from someone else's server, with answers worked out by someone who has not read the code. I do not have one.
- **A score for what came after the freeze.** The rows added from the real log and from the later reviews have unit tests and source links and no frozen question.
- **A fair test of failures on a real log.** Mine had 11 login lines and 1 of them was a failure.
- **Windows logins.** They were always to be a separate piece of work with their own spec.
- **Guessing spread over many addresses.** Each address is judged alone.
- **A login after probes alone.** `logins` prints probes but only failed logins count towards its threshold, so on a server that takes keys only it can miss the case I most wanted. I found this while writing up, after the score. The reader stays as it was scored and [the write-up](../logs.md#what-it-does-not-do) says how to look for it with the other commands. No frozen question asks for it.
- **The faked probe address in a journal export.** [The spec](../logs-spec.md#reading-the-address) says how it works. I found no way to tell it from a real one in the file.
- **Known wrong readings of a file's order.** One late line as the only step makes `logins` refuse a good file. Two logs joined with the newer one first still read as oldest first.
- **Protocol 1 login lines** and any wording of sshd that is not in the spec's tables. They are counted as not recognised.
- **Everything the spec left out from the start:** web access logs, gzip, a live file, time filters, joining files, geolocation, address reputation, Splunk and a model that writes queries or explains results.

This record schedules none of it. Each would need its own ADR with its own end. A change to the reader would also need a new question set, because this one is spent.

## Alternatives not taken
- **Write harder questions now and score again.** I know the reader too well. I would be choosing questions around what it does.
- **Keep the round open until February and start on Windows logins.** The end rule was "whichever comes first". Windows has more ways to be quietly wrong and it deserves its own decision.
- **Leave the score out of the README.** Leaving it out would hide that it was run. It is shown beside what it does not cover.

## Consequences
- The README says the round is closed and links here for what is missing.
- `src/advisor` still matches the tag `eval-freeze-logs-reader-v1`. Any later change to it, for any part of Otis, means the scored reader is the tagged one and not the newest.
- The count of lines not recognised stays the first thing to read in any answer. A server that words things differently from mine will show up there.
- What would change this: a real log from another server that I am allowed to use, or a decision to take up one of the items above.

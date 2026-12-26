# SSH log tools

## In short
Given one SSH login log, these commands answer four fixed questions about it. `find` gives the line number of each match. `count` and `logins` give the range of lines to look in. The one I wanted first was "did anyone get in after guessing passwords and show me the lines". Every answer also says how many lines it did not recognise. It is plain code. It calls no model and no network, it writes nothing and it adds no dependency.

I scored it once on 26 December 2026 and it passed 21 of 21 questions. I wrote the logs, the questions, the answers and the reader, so that says the reader does what I meant. It does not say I was right about what sshd writes. The frozen logs hold only 14 of the 52 shapes of non-login line the reader knows. The one real log I ran was the harder test and the first run left 8,309 of its 35,598 lines unrecognised.

The work is closed. [ADR 0026](adr/0026-read-ssh-login-logs-with-fixed-questions-and-say-what-was-not-read.md) has the decision, [ADR 0027](adr/0027-close-the-ssh-log-round-and-name-what-it-did-not-do.md) lists what it leaves out, [the spec](logs-spec.md) has every line shape with a link to the source that writes it and [the results](logs-results.md) have the questions.

## What it does
```
python -m advisor.logs describe FILE
python -m advisor.logs find     FILE [--user U] [--source ADDRESS] [--outcome failed|accepted|probe] [--lines A-B] [--limit N]
python -m advisor.logs count    FILE --by user|source [--user U] [--source ADDRESS] [--outcome ...] [--limit N]
python -m advisor.logs logins   FILE [--min-failures N]
```
All four take `--json`. Exit code 0 means an answer was printed, whatever it found. An error is one plain line and exit code 2. A closed pipe is 1.

**`describe`** says what the file is: its size, its SHA-256, the first and last times as written, which way round it runs and how its lines divide into five groups. The groups are login lines, other known sshd lines, lines not recognised, lines from other programs and blank lines. They add up to the total. A line with no header it can read, one that does not decode and one over 65,536 bytes count as not recognised whichever program wrote them.

**`find`** prints each failed login, accepted login or probe with its line number. A probe is a connection that named a user and gave up with no login line. A server that takes keys only shows guessing that way, so leaving probes out would make a busy server look quiet. `--lines 20-23` prints those lines whether they could be read or not and takes no other filter.

**`count`** gives totals per user or per address, with the first and last line for each. Both `find` and `count` stop at 50 rows unless `--limit` says otherwise. The output says when it was cut.

**`logins`** takes each address that failed or probed. It says which names it tried and whether a login from it was accepted after at least 5 failures. The 5 is my number and not a standard. `--min-failures` changes it. It describes a pattern and never calls it an attack. The text shows only the first few names an address tried and `--json` has all of them.

When nothing matches, the answer is "No match in the 7 login lines read. 0 lines were not recognised." with the real numbers. It never says there were no failed logins, because it can only speak for the lines it read.

## What a run looks like
This is the real output on [`small-server.txt`](../data/log-samples/small-server.txt), a made-up log of 27 lines. A test fails if the command stops printing it.

```
$ python -m advisor.logs logins data/log-samples/small-server.txt
small-server.txt: 2,581 bytes, SHA-256 e807ca7e9b2790cae8a8ee41b80088152768a44ad60986b6fb459fc477a71985
27 lines: 10 login, 14 other known sshd, 1 not recognised, 1 from other programs, 1 blank

203.0.113.50: 9 failed (password 9), 0 probes
  lines 9 to 22, Nov  3 08:00:27 to Nov  3 08:01:03
  user names tried (5):
    tried: admin
    tried: backup
    tried: oracle
    tried: root from 192.0.2.10 port 22 ssh2
    tried: test
  ACCEPTED on line 19 by password after 8 failures. This name was tried before: backup

192.0.2.10: 1 failed (password 1), 0 probes
  lines 5 to 5, Nov  3 08:00:15 to Nov  3 08:00:15
  user names tried (1):
    tried: tom
  No accepted login read after 5 or more failures.

198.51.100.9: 0 failed, 2 probes
  lines 23 to 25, Nov  3 08:01:06 to Nov  3 08:01:12
  user names tried (2):
    tried: pi
    tried: root
  No accepted login read after 5 or more failures.

"After" means later in the file. Each address is judged alone, so guessing spread over many addresses does not show here.
```

The first address got in as `backup` on line 19 after 8 failures. Someone at that address also tried the user name `root from 192.0.2.10 port 22 ssh2`, which puts another machine's address into the log. The tool reads the address from the end of the line, where sshd writes it, so the attempt is counted against the address that made it.

## When to use grep instead
For one line shape you already know, grep and awk are better: they are quicker, they are on every server and there is nothing of mine to trust. This is for the three things they do not do by themselves. On the same log:

- **Repeated lines.** `grep -c "Failed password"` gives 7. The tool counts 10 failures, because one of the 7 lines says "message repeated 4 times".
- **Fake addresses.** `grep "Failed password" | grep -c "from 192.0.2.10"` gives 2. Only 1 of those came from that address. The other is the fake user name.
- **What was not read.** grep says nothing about the lines it did not match. The tool says 1 line was not recognised.

## The result
- **21 of 21, scored once.** 15 of the questions hold a trap and 6 have no match or no complete answer. The questions, answers and scorer were frozen under a git tag before the reader existed and the reader was tagged before it was scored. I have not changed it since.
- **I would not quote that as an accuracy.** I chose the questions and wrote both sides of the test. A wrong belief about sshd would be wrong in the logs, the answers and the reader together. The score would still be full marks.
- **14 of 52 line shapes.** The other 38 rest on unit tests and on the links to the OpenSSH and Linux-PAM source. Nothing I added after the questions were frozen is in the frozen logs either.
- **One real log, counts only.** It is an SSH log of my own with 35,598 lines. The first run did not recognise 8,309 of them, so I added seven rows to the known list and that left 1. None of the 8,309 was a login, so no answer about logins changed. The 1 is not a test result, because I added the rows after reading that same log. The log has 11 login lines and 1 of them is a failure, so it says little about how well failures are read.

A reader that skips what it does not know would have said nothing. Here the gap was a number in the answer.

## What it does not do
- **It does not see guessing spread over many addresses.** Each address is judged alone. The text answer of `logins` says so every time and the JSON does not.
- **`logins` does not flag a login that follows probes alone.** Only failed logins count towards the 5. An address with 20 probes and then an accepted login is listed with its probes and the words "No accepted login read after 5 or more failures", which is true and easy to misread. On a server that takes keys only, that is the usual shape of guessing. To look for one, run `find --outcome accepted` and note each address and line, with a higher `--limit` if the output says it was cut. Then run `find --source ADDRESS --outcome probe`. It prints the earliest probes first, so any before the login are at the top.
- **It reads one kind of log.** That is sshd lines in a syslog file or a journal export with the same header. It does not read Windows logins, web access logs, gzip or a live file.
- **It does not filter by time or compare times across files.** The older header has no year and no zone, so times are printed as written and "after" means later in the file.
- **It refuses `logins` on a file that runs newest first,** because "after" would mean "before". It says to export it again. Two logs joined with the newer one first still read as oldest first, so join them oldest first.
- **It cannot count what sshd did not log.** At the default log level, a refused key for a user that exists is never logged by itself and a failed second factor only from about the fourth. `LogLevel VERBOSE` shows them.
- **It does not guess.** A line that reads two ways, a line that does not decode and a message long enough for sshd to have cut it are all counted as not recognised.
- **It is for a log from one server.** The host name in the header is not used to tell connections apart.
- **It stops at 100,000 distinct users, addresses or connections** with an error and prints no partial ranking.

## What I would not trust
- **A quiet answer beside a high count of lines not recognised.** Read that count first. If it is high, the reader does not know your server's wording and the rest of the answer covers only part of the log.
- **The reader on a server unlike mine.** I have seen one real log. Another version of OpenSSH may write lines that are not on the list.
- **A probe's address in a log exported from the journal.** It can be faked. journald drops spaces from the end of a message, which lets a client hide the cut that would have given the fake away. [The spec](logs-spec.md#reading-the-address) has the detail. A failed or accepted login does not have this problem.
- **`logins` as a detector.** Five typos over a month and then a login look the same as a burst until you read the first and last times. Someone with several keys can fail a few times and then get in, so failures are split by method.
- **A first guess with an empty password.** sshd writes it the same way as a client asking what it may try, so it is counted as known and not as a failure.

## Real logs
Use it only on a log you are allowed to read. Keep real logs in `private-logs/`, which git ignores, or outside the repository. A log saved anywhere else in it could be committed.

People type passwords into the user name box. `find`, `count` and `logins` can print one, so treat the output like the log itself.

Everything committed here is made up. The addresses are reserved for documentation, loopback or the "listen on everything" address. A test fails on any other in the made-up logs and their answer files. From my own log I give only counts and which line shapes the reader was missing.

## What it cost
No money: no model, no paid service and no new dependency. It did cost the question set. It has been scored, so a change to the reader needs new questions before I could say anything new about it.

## Run it
```
uv sync
uv run python -m advisor.logs describe data/log-samples/small-server.txt
uv run python -m advisor.logs logins data/log-samples/small-server.txt
uv run python -m advisor.logs find data/log-samples/small-server.txt --source 203.0.113.50
```
`python scripts/check_eval_logs_frozen.py` checks that the frozen questions and the saved result have not changed.

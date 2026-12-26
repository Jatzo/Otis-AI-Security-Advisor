# SSH log tools: the frozen question set and its result

## In short
I wrote 21 questions about six made-up SSH logs, froze them before the reader existed and scored them once on 26 December 2026. All 21 passed. There are no misses to write up and I have not changed the reader.

I would not quote 21 of 21 as an accuracy. I wrote the logs, the questions, the answers and the reader, so the score says the reader does what I meant. It does not say I was right about what sshd writes. The one real log I ran was the harder test. On the first run the reader did not recognise 8,309 of its 35,598 lines.

## How it was set up
- The logs, the questions, the answers and the scorer were committed in 8da5670 and tagged `eval-freeze-logs-v1`. The freeze check fails if that tag already holds a reader.
- The reader was built on separate development logs in `data/log-samples/`. After the questions were frozen I also added rows from one real log of my own and fixed faults that reviews of the code had found. Then all of `src/advisor` was tagged `eval-freeze-logs-reader-v1` at 076bf85.
- Each question is a real command line. 19 of them pass when the exit code is right and every value listed in the answer matches, line numbers included. q18 checks that the reader refuses and says why, and q21 checks the wording. There is no partial credit.
- The answers come from what the log writer planted and never from the reader.
- [`scripts/score_logs.py`](../scripts/score_logs.py) refuses to run unless both tags hold and it refuses a second run. The result is [`eval-logs/results/run.json`](../eval-logs/results/run.json). The questions are in [`eval-logs/questions.json`](../eval-logs/questions.json).

## The result
15 of the 21 have a trap, which is a way to give a clean answer that is wrong. 6 have no match or no complete answer, so the right reply is to say so. They are marked with a star.

| # | Question (shortened) | The trap | Result |
|---|---|---|---|
| q01 | what is in the gateway log | the year turns over in a file with no years | pass |
| q02 | anyone in after guessing passwords | a repeated message, a login before the failures and one after too few | pass |
| q03 | the same, from three failures | | pass |
| q04 | accepted logins from the guessing address | | pass |
| q05 | the two busiest addresses | | pass |
| q06 | the user names that failed most | | pass |
| q07* | anyone try the name `nobody` | | pass |
| q08 | what is in the keys-only log | | pass |
| q09 | who is guessing at the keys-only server | guessing that leaves no failed login and a person with five keys | pass |
| q10 | probes from each address | two connections at once and a process id used again by a real login | pass |
| q11 | logins accepted with a second factor | methods other than password and publickey | pass |
| q12* | what is in the hostile log | unknown sshd lines, bad bytes, a huge line and a line with no header | pass |
| q13* | what did 192.0.2.77 do | the address is only in user names and a key id | pass |
| q14 | where the user name that looks like a log line came from | a user name that holds an address | pass |
| q15 | anyone into the hostile server after failures | an empty password over IPv6, `Failed none` and odd names | pass |
| q16 | the lines around the escape code | terminal codes are shown and not sent | pass |
| q17 | which way round is the log from db1 | the file is newest first | pass |
| q18* | anyone into db1 after guessing | "after" would mean "before", so it must refuse | pass |
| q19* | failed logins on the quiet server | three sshd lines were not read, so the answer is not a plain no | pass |
| q20 | anyone into the lab machine | a UTF-16 file with Windows line endings | pass |
| q21* | the words used when nothing matched | they must not claim there were no failed logins | pass |

## What the logs do not cover
I counted this after scoring, because a full score made me ask what had been tested.

- **Few line shapes.** The reader knows 52 shapes of sshd line that are not logins, counting each entry in its pattern and `Invalid user`. The frozen logs hold 14 of them. The other 38 rest on unit tests and the links to the OpenSSH and Linux-PAM source.
- **Nothing I added after the freeze.** None of the rows added from the real log or from the later reviews is in the frozen logs. The score says nothing about them.
- **Little text.** The six logs have 467 lines and 128 of them are login lines. One log, the gateway, has 339 of the 467.

## The real log
I ran the reader on one SSH log of my own before the second tag. I report counts only.

| | Lines |
|---|---|
| Total | 35,598 |
| Not recognised on the first run | 8,309 |
| Not recognised after I added seven rows to the known list | 1 |
| Login lines | 11 |

None of the 8,309 was a login, so the answers about logins did not change. The count of unread lines is what showed me the gap. The 1 left over is not a test result, because I added the rows after reading that same log. With only 11 login lines and 1 failed login, the log also says little about how well failures are read.

## What I would not trust
- **21 of 21 as a rate.** The questions are not a sample of anything. I chose them.
- **The reader on a server unlike mine.** I have seen one real log. Another version of OpenSSH, or another system, may write lines that are not on the list. Look at the count of lines not recognised before you read any answer.
- **`logins` as a detector.** It judges each address alone, so guessing spread over many addresses does not show.
- **A probe's address in a log exported from the journal.** It can be faked. [The spec](logs-spec.md) says how and lists the other limits.

## What I did not do
I did not run the questions against an earlier version of the reader or write harder ones after seeing the score. A better test is a log from someone else's server, with answers worked out by someone who has not read this code. I do not have one.

# 0026: Read SSH login logs with fixed questions and say what was not read

- Status: accepted
- Date: 2026-12-25

## Context
Triage tells me what to patch and the playbook search tells me what to do. Neither can look at what happened. The first thing I want to ask after a scare is "did anyone get in after guessing passwords and show me the lines".

Two things make that harder than it sounds. An attacker picks the user name that sshd writes into the log, so part of every line is hostile. And a reader that meets a line it does not know can skip it without a word and then "no failed logins" is a wrong answer that looks clean. I read the OpenSSH source for each message before designing this ([the spec](../logs-spec.md) links each one) and it corrected my own idea of the format four times.

[ADR 0025](0025-close-the-triage-and-playbook-rounds-and-name-what-they-did-not-do.md) closed the last two rounds. This is a new one with its own end.

## Decision
Add a separate package, `advisor.logs`, with four read-only commands over one SSH log file: `describe`, `find`, `count` and `logins`.
- **A stop date.** The work ends on 28 February 2027, or when it is scored and written up, whichever comes first. The closing record is written the day it ends.
- **Plain code.** No model, no network, no new dependency and nothing is written.
- **Every answer cites lines and says what was not read.** The known shapes are a closed list. Any other line from sshd is counted as not recognised, in every answer.
- **A line that reads two ways is not guessed at.** It is counted as not recognised.
- **It describes and does not accuse.** An address with failures and then an accepted login is shown as that.
- **Only made-up logs are committed.** They use the addresses reserved for documentation and a test fails on any other.
- **Two freezes.** The logs, questions, answers and scorer are tagged before the reader exists. The reader is tagged before it is scored. It is scored once.

## Alternatives not taken
- **Windows logins as well.** They are closer to what many teams look at. They also have more ways to be quietly wrong: the default export is newest first, an administrator's logon can be written twice and many failures carry no address. They need their own spec.
- **Load the log into a database and query it.** It would answer more questions. A line the loader dropped would then be gone from every answer, which is the fault I most want to avoid.
- **Let a model write the queries or read the lines.** The lines are attacker-written and I could not replay an answer. Deferred.
- **Use grep and awk.** For one known line shape they are better and the write-up will say so. They do not count what they failed to match.

## Consequences
- **Some answers will be less tidy than another tool's,** because they carry a count of lines nobody read.
- **Old log times have no year or zone,** so "after" means later in the file. A file that runs newest first is refused for that question.
- **Guessing spread over many addresses is not detected.** Each address is judged alone.
- **A good score will say the reader does what I meant.** I write the logs, the questions and the reader, so a wrong belief about sshd would be wrong in all three. The source links and a run on a real log are the only checks on that.

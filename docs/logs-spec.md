# SSH log tools: spec

Decision and stop date: [ADR 0026](adr/0026-read-ssh-login-logs-with-fixed-questions-and-say-what-was-not-read.md). This is the design I built from. The work is closed ([write-up](logs.md), [closing record](adr/0027-close-the-ssh-log-round-and-name-what-it-did-not-do.md)). The commands and the JSON below are frozen with the question set, so a change to them after that needs a new set.

## What it is
```
python -m advisor.logs describe FILE
python -m advisor.logs find     FILE [--user U] [--source ADDRESS] [--outcome failed|accepted|probe] [--lines A-B] [--limit N]
python -m advisor.logs count    FILE --by user|source [--user U] [--source ADDRESS] [--outcome ...] [--limit N]
python -m advisor.logs logins   FILE [--min-failures N]
```
Four fixed questions about one SSH log file. All take `--json`. It reads the file and prints an answer. It calls no model and no network, writes nothing and adds no dependency.

- **`describe`** says what the file is and how much of it could be read.
- **`find`** prints the matching events with their line numbers. `--lines` prints the lines in a range as they are, readable or not and takes no other filter. `--limit` and `--json` still apply.
- **`count`** gives totals per user or per address.
- **`--limit`** defaults to 50, for `find` and for `count`. It is 1 or more, as N is for `logins`.
- **`--source`** takes one numeric address. An IPv6 address given in a longer form is also looked for in its short one, which sshd writes.
- **`logins`** takes each address with a failure or a probe and says what it tried and whether a login from it was accepted after at least N failures. N defaults to 5, which is my number and not a standard.

If a question needs one line shape and no count of what was missed, grep is the better tool.

## Lines and what they become
Every line falls in exactly one of five groups and the five add up to the total.

| Group | What is in it |
|---|---|
| `login` | A failed or accepted login, or the "message repeated" form of one |
| `known` | An sshd line on the list below that is not a login |
| `unrecognised` | An sshd line on neither list, a line with no syslog header, a line that does not decode, a line over 65,536 bytes, an sshd message of 500 bytes or more and a line that reads two ways |
| `other` | A line with a syslog header from another program |
| `blank` | Nothing but white space |

A program counts as sshd when its name is `sshd`, `sshd-session` or `sshd-auth`. OpenSSH split the server into those in 9.8 and 10.0.

### Login lines
Links are to OpenSSH 10.0p1. Text in capitals stands for a value. `ADDRESS` is a numeric IPv4 or IPv6 address, so a login line with anything else there, such as `UNKNOWN`, is `unrecognised`.

| Line | Becomes | Source |
|---|---|---|
| `Failed METHOD for [invalid user ]USER from ADDRESS port N ssh2[: KEY]` | a failure, unless the method is `none` | [auth.c 296](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/auth.c#L296) |
| `Accepted METHOD for USER from ADDRESS port N ssh2[: KEY]` | an accepted login, whatever the method | the same |
| `message repeated N times: [ LINE]` | N more of that line. sshd's first one is already in the log, so the total is N plus 1. An N of 0 or of more than 9 digits is `unrecognised` | [rsyslog ratelimit.c 63](https://github.com/rsyslog/rsyslog/blob/v8.2412.0/runtime/ratelimit.c#L63) and 82 to 105 |

- **Protocol 1 is not read.** OpenSSH 7.2 can end a login line in `ssh1` ([auth.c 305](https://github.com/openssh/openssh-portable/blob/V_7_2_P1/auth.c#L305)). That line is `unrecognised`, so a failed login over it can show as a probe.
- **Any method counts.** A server with a second factor writes `keyboard-interactive/pam` and not `password`.
- **`Failed none` is known and not a failure.** sshd writes it when the first password it gets is empty. On a server that allows empty passwords that is how a client asks what it may try, and other servers do not log it ([monitor.c 1019](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/monitor.c#L1019)). A real guess of an empty password looks the same and that is a limit. `Accepted none` is an accepted login.
- **Failed keys are failures and not password guesses.** Someone with several keys can fail a few times and then get in. `logins` splits failures by method for that reason. For a user that exists and at the default log level, sshd never logs a refused key by itself and logs a failed second factor only from about the fourth ([auth.c 277](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/auth.c#L277) and [monitor.c 1336](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/monitor.c#L1336)). So those are missing or too few, and `LogLevel VERBOSE` is what shows them.

### Known lines that are not logins
A leading `error: ` or `fatal: ` ([log.c 359](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/log.c#L359)) and a trailing ` [preauth]` or ` [postauth]` ([monitor.c 472](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/monitor.c#L472)) are taken off first, from a login line as well.

| Line starts with | Source |
|---|---|
| `Failed none for`, `Partial METHOD for`, `Postponed METHOD for` | [auth.c 284](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/auth.c#L284) |
| `Invalid user USER from ADDRESS port N` and the same with no port from OpenSSH 7.2 and older | [auth.c 497](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/auth.c#L497) and [642 in 7.2](https://github.com/openssh/openssh-portable/blob/V_7_2_P1/auth.c#L642) |
| `User USER not allowed because`, `User USER from HOST not allowed because` | [auth.c 111 to 207](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/auth.c#L111) |
| `ROOT LOGIN REFUSED FROM` | [auth.c 369](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/auth.c#L369) |
| `maximum authentication attempts exceeded for` | [auth.c 337](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/auth.c#L337) |
| `Connection closed by`, `Connection reset by`, `Disconnected from`, `Unable to negotiate with` | [packet.c 2001](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/packet.c#L2001) |
| `Received disconnect from` | [packet.c 1826](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/packet.c#L1826) |
| `Disconnecting` | [packet.c 2084](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/packet.c#L2084) |
| `kex_exchange_identification:`, `kex_protocol_error:` | [kex.c 1235](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/kex.c#L1235) and 236 |
| `banner exchange: Connection from`, `ssh_dispatch_run_fatal: Connection from` | [packet.c 2038](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/packet.c#L2038), [sshd-session.c 1275](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/sshd-session.c#L1275) and [dispatch.c 133](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/dispatch.c#L133) |
| `Timeout, client not responding from`, `Read error from remote host` | [serverloop.c 117](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/serverloop.c#L117) and 273 |
| `Access denied for user` | [auth2.c 425](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/auth2.c#L425) |
| `Authentication refused for` | [auth.c 434](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/auth.c#L434) |
| `Did not receive identification string from`, `Bad protocol version identification` | older servers, [sshd.c 387 in 7.4](https://github.com/openssh/openssh-portable/blob/V_7_4_P1/sshd.c#L387) and 416 |
| `input_userauth_request: invalid user` | older servers, [auth2.c 240 in 7.4](https://github.com/openssh/openssh-portable/blob/V_7_4_P1/auth2.c#L240) |
| `PAM: MESSAGE for` | [auth-pam.c 939](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/auth-pam.c#L939) |
| `Accepted certificate ID` | [auth2-pubkey.c 600](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/auth2-pubkey.c#L600) |
| `Connection from` | [sshd-session.c 1245](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/sshd-session.c#L1245) |
| `User child is on pid`, `Transferred:`, `Closing connection to` | [sshd-session.c 446](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/sshd-session.c#L446), 1356 and 1359 |
| `Starting session:`, `Close session:` | [session.c 709](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/session.c#L709) and 2423 |
| `Server listening on`, `Received signal`, `Received SIGHUP` | [sshd.c 873](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/sshd.c#L873), 960 and 518 |
| `Timeout before authentication for`, `drop connection #` | [sshd.c 388](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/sshd.c#L388) and 625 |
| `srclimit_penalise:` | [srclimit.c 430](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/srclimit.c#L430) and 449 |
| `PerSourcePenalties logging rate-limited:`, `Maxstartups logging rate-limited:` | [sshd.c 633](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/sshd.c#L633) |
| `Accepted key TYPE FINGERPRINT found at` | [auth2-pubkeyfile.c 333](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/auth2-pubkeyfile.c#L333) |
| `userauth_pubkey: parse publickey packet:`, `userauth_pubkey: parse publickey-hostbound-v00@openssh.com packet:` | [auth2-pubkey.c 113](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/auth2-pubkey.c#L113) |
| `Protocol major versions differ:`, `Protocol major versions differ for` | [kex.c 1407](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/kex.c#L1407) and older servers, [sshd.c 460 in 7.4](https://github.com/openssh/openssh-portable/blob/V_7_4_P1/sshd.c#L460) |
| `padding error: need` | [packet.c 1651](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/packet.c#L1651) |
| `syslogin_perform_logout:` | [loginrec.c 1489](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/loginrec.c#L1489) |
| `beginning MaxStartups throttling`, `in MaxStartups throttling`, `exited MaxStartups throttling` | older servers, [sshd.c 868 in 9.7](https://github.com/openssh/openssh-portable/blob/V_9_7_P1/sshd.c#L868), 874 and 858 |
| `Bad packet length`, `Corrupted MAC on input` | [packet.c 1599](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/packet.c#L1599) and 1677 |
| `Nasty PTR record` | [packet.c 585](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/packet.c#L585) |
| `reverse mapping checking getaddrinfo for`, `Address ADDRESS maps to` | older servers, [canohost.c 117 in 7.2](https://github.com/openssh/openssh-portable/blob/V_7_2_P1/canohost.c#L117) and 132 |
| `subsystem request for` | [session.c 1975](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/session.c#L1975) |
| `pam_NAME(sshd:TYPE):`, from any PAM module | [pam_syslog.c 79](https://github.com/linux-pam/linux-pam/blob/v1.7.0/libpam/pam_syslog.c#L79) |
| `PAM N more authentication failure`, `PAM service(sshd) ignoring max retries` | [pam_unix support.c 311](https://github.com/linux-pam/linux-pam/blob/v1.7.0/modules/pam_unix/support.c#L311) and 326 |

The "message repeated" form of a known line is known too. `last message repeated N times` (or `1 time`), which BSD syslog writes, has no program name and means whatever came before it. It is `unrecognised` when the last line that was not blank came from sshd and `other` when it did not. Several in a row all mean the line before the first.

## Probes
A server that takes keys only shows guessing as connections that name a user and give up. Reading that as nothing would make a busy server look quiet.

A connection is the process id, the address and the port together. It is a **probe** when it has an `Invalid user` line, or a `Connection closed by`, `Connection reset by` or `Disconnected from` line that says `invalid user` or `authenticating user` and it has no login line. It counts once and takes its line, user and address from its first such line. A login line anywhere in the file for the same connection cancels it. An `Invalid user` line with no port is matched by the process id, the address and the name, because sshd allows one name on a connection. Two connections that share all three then count as one. A log with no process ids and no ports has only the address and the name to go by, so every guess of one name from one address is one probe and a login line for that name removes it. The host name in the header is not part of a connection, so this is only right for a log from one server. No OpenSSH version I read writes both forms, so a line with a port and one without are not matched to each other. `Failed none` is not a login line, so it does not stop a connection being a probe.

## Reading the address
The user name is whatever the client sent, except that sshd stops it at the first colon. It can be `root from 192.0.2.1 port 22 ssh2`.

- **For `password`, `keyboard-interactive` (with or without a `/` part) and `none`** sshd writes nothing after `ssh2`. The address is the last ` from ADDRESS port N ssh2` and the line must end there.
- **For every other method** sshd can add `: ` and text after `ssh2`: the key, or a Kerberos name ([monitor.c 2061](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/monitor.c#L2061)). A certificate's key id is text the client chose. A line with more than one ` from ADDRESS port N ssh2` reads two ways, so it is `unrecognised`. An ending with `UNKNOWN` or anything else for the address counts as one of them, or a line whose real address is `UNKNOWN` would be read from the client's text. So does one with the port `-1`, which sshd writes when it cannot read the port ([canohost.c 179](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/canohost.c#L179)).
- **For `Invalid user` and the three connection lines a probe can cite** the address is the ` ADDRESS port N` that ends the line, or the ` from ADDRESS` that ends an `Invalid user` line with no port. Nothing is read from any other line, because several end in text the client sent.
- **A message of 500 bytes or more is `unrecognised`.** sshd cuts a message at 500 ([log.c 421](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/log.c#L421)) and writes an odd byte in the name as four characters or more, so a client can push the real address off the end and leave its own there. The length is the bytes in the file after `PROGRAM[PID]: `, prefix and suffix included, or the bytes inside the brackets of a repeated message. In a UTF-16 file it is the bytes the message would be in UTF-8, because sshd cut it before the file was converted.

**A limit I cannot close: a probe's address can be faked in a log exported from the journal.** journald drops spaces from the end of a message ([journald-syslog.c 345](https://github.com/systemd/systemd/blob/v257/src/journal/journald-syslog.c#L345)). The three connection lines hold up to 200 bytes of the name ([packet.c 1984](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/packet.c#L1984)), so a client can send a fake ending, odd bytes and then enough spaces for sshd's cut to fall inside them. The line left behind is short and looks right. A failed or accepted login and `Invalid user` hold 100 bytes of the name ([auth.c 296](https://github.com/openssh/openssh-portable/blob/V_10_0_P1/auth.c#L296) and 497), which is too few to do it. A log that rsyslog wrote from sshd itself keeps the spaces, so there the line is `unrecognised`.

sshd writes control characters and bytes outside ASCII as text such as `\033`. A raw one means the file was changed or came through something else, and it is escaped all the same.

## Times and order
Two header forms are read: `Dec 24 10:00:01` and ISO 8601. Times are printed as written. The first form has no year and no zone, so no times are compared across files and none are converted.

The order of a file is worked out from neighbouring times: `backward` when more steps go back than forward, `forward` when more go forward and `unknown` when neither does. Every line with a header counts, whatever its group. With no year in the time, a jump of more than six months counts as passing New Year, so December to January is a step forward. Every month is taken as 31 days, so a gap within a few days of six months can be read the wrong way. The day counts as well as the month, so July 30 to January 2 is a step forward and July 2 to January 30 is a step back. `logins` refuses a `backward` file, because "after" would mean "before" and prints "FILE runs newest first. Export it oldest first." When the order is `unknown` it answers and says so. One large step back does not show. When nearly every line has the same time, one late line can be the only step, and then `logins` refuses a file that does run oldest first. A two-line file saved newest first looks the same, so I left it to refuse. Two logs joined with the newer one first still read as `forward`, so join them oldest first or a login can be listed after failures that came later.

## Reading the file
Lines split on `\n` only, so a line number matches `grep -n` and a `\r` before it is dropped. UTF-16 is read when the file has a byte order mark. A UTF-8 mark is dropped. An empty file is an error. A null byte in the first 8 KB without a UTF-16 mark means a binary file, which is an error. A line that does not decode is `unrecognised` and the rest is read. It reads up to the size the file had when it was opened.

It holds up to 100,000 distinct users, 100,000 addresses and 100,000 connections. `logins` counts a user once for each address that tried it. A connection with a login line holds its user as well and those stop at 100,000 too. Only what the question needs is held, so `describe`, `--lines` and `--outcome failed` do not count connections. Past the limit it stops with an error and prints no partial ranking.

## Output
Every value from a log is escaped the way the triage report does it, in text and in JSON. A line is cut to 300 characters, then escaped, and ends in `...` when it was cut. A byte that does not decode is shown as `\xNN`. In text, a user name that is empty or has a space or a quote mark at either end is put in quotes. A letter that prints as nothing is not, but sshd writes bytes outside ASCII as text, so only a changed file can hold one. Output is UTF-8. Exit code 0 means an answer was printed, whatever it found, 2 is an error and 1 is a closed pipe.

When nothing matches, the text says "No match in the 12 login lines read. 3 lines were not recognised." with the real numbers. It never says there were no failed logins. When `--limit` cuts the output it says how many of how many are shown.

### JSON
Every answer has these:
```
{"schema_version": 1, "command": "...",
 "file": {"name": "...", "sha256": "...", "bytes": 0},
 "lines": {"total": 0, "login": 0, "known": 0, "unrecognised": 0, "other": 0, "blank": 0},
 "order": "forward|backward|unknown"}
```
`name` is the file's name without its folder.

- **`describe`** adds `first_time` and `last_time`, from the first and last lines with a header, or null.
- **`find`** adds `matched`, `shown` and `matches`, in file order: `line`, `time`, `outcome`, `method`, `user`, `source`, `count` and `text`. `matched` is the number of events, or of lines with `--lines`. `count` is how many logins the line stands for. With `--lines` each match has `line`, `group` and `text` only. A probe has a null method.
- **`count`** adds `by`, `distinct`, `shown` and `values`: `value`, `failed`, `accepted`, `probe`, `first_line` and `last_line`. The totals are of the matching events only, and so are the lines. The largest sum of the three comes first, then the value in text order.
- **`logins`** adds `min_failures` and `sources`: `source`, `failed`, `failed_by_method`, `probes`, `users_tried`, `first_line`, `last_line`, `first_time`, `last_time` and `accepted_after`. `users_tried` is a sorted list of the names in failures and probes. Names and addresses are compared, filtered and sorted in the form that is printed, after escaping. The first and last lines and times cover the address's failures and probes. `accepted_after` lists each accepted login with at least `min_failures` failures from that address on earlier lines: `line`, `user`, `method`, `failures_before`, over every method, and `user_was_tried`, which is true when that name failed or probed on an earlier line. The most failures come first, then the most probes, then the address in text order.

An error with `--json` is the same one plain line on standard error and exit code 2.

## Real logs
Everything committed is made up, with addresses from 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 and 2001:db8::/32, loopback and invented names. A test fails on any other. `private-logs/` is git-ignored. A log saved anywhere else in the repository is not. People type passwords into the user name box, so `count --by user` on a real log can print one.

## Done when
The 21 questions and their exact answers are frozen under the tag `eval-freeze-logs-v1`, before the reader is written. At least 6 are traps and at least 4 have no match or no complete answer. The reader is built on separate development logs, tagged, scored once and written up with its misses. Before that tag I ran it on a real log of my own. That added seven rows to the known list, from `srclimit_penalise:` to `syslogin_perform_logout:`, and changed nothing else. After that I fixed faults that reviews of the reader had found, still before the tag. That added the wordings of older servers, the line with no port and the rows from `beginning MaxStartups throttling` to `subsystem request for`. The questions were already frozen, so if one holds such a line as `unrecognised` the reader misses it.

## Not in this version
Windows logins, web access logs, gzip, following a live file, time filters, joining two files, geolocation, address reputation, Splunk and a model that writes queries or explains results.

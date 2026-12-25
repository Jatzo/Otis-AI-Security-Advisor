"""Writes the frozen SSH logs and their questions. Running it again gives the same bytes.

The answers are worked out here from what was planted (planted.json) and never from the reader.
Each question is a real command line and the JSON it must give. `expect` lists the keys that are
compared, and a list must match in full and in order. `trap` names what the question is there to
catch, and `partial` marks one with no match or no complete answer.

Usage: python eval-logs/make_logs.py
"""

import argparse
import hashlib
import json
import random
import sys
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts"))

from log_writer import KEY, Log, write_all  # noqa: E402

SEED = 20261225
OFFICE, HOME = "192.0.2.20", "192.0.2.77"
FAKE = f"root from {HOME} port 22 ssh2"  # a user name that reads like the end of a log line
ESCAPED = "\\x1b[2Jx\\u202e"  # how the tool must print the name that holds an escape code
BREAKER, HAMMER, TYPO, EARLY = "203.0.113.7", "203.0.113.90", "198.51.100.23", "198.51.100.44"
SCANNER, SCANNER_TWO, SIX = "203.0.113.120", "198.51.100.200", "2001:db8::bad"
NAMES = ("admin", "test", "oracle", "ubuntu", "git", "postgres", "ftpuser", "deploy")


def gateway() -> Log:
    """A busy password server over New Year, with old time stamps that carry no year."""
    log = Log("gateway.txt", datetime(2026, 12, 31, 23, 50, 0), host="gw")
    pick = random.Random(SEED)
    pid = 2000

    def guess(source: str, name: str, valid: bool) -> None:
        nonlocal pid
        pid += 1
        port = 30000 + pid
        if not valid:
            log.invalid(name, source, pid, port)
        log.say(
            "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh "
            f"ruser= rhost={source}" + (f"  user={name}" if valid else ""),
            "known",
            pid,
        )
        log.failed(name, source, pid, port, valid=valid)
        log.closed(f"{'authenticating' if valid else 'invalid'} user {name}", source, pid, port)

    log.accepted("ines", EARLY, 1990, 51000)
    for _ in range(6):
        guess(EARLY, "ines", True)
    for step in range(60):
        guess(HAMMER, pick.choice(NAMES), False)
        if step % 7 == 0:
            log.cron(9000 + step)
        if step % 5 == 0:
            guess(BREAKER, pick.choice(NAMES[:4]), False)
        if step in (10, 20, 30):
            guess(TYPO, "sam", True)
    pid += 1
    text = log.failed("svc", BREAKER, pid, 40001)
    log.repeated(text, 5, "svc", BREAKER, pid)
    log.say(
        f"error: maximum authentication attempts exceeded for svc from {BREAKER} port 40001 "
        "ssh2 [preauth]",
        "known",
        pid,
    )
    log.say(
        f"Disconnecting authenticating user svc {BREAKER} port 40001: Too many authentication "
        "failures [preauth]",
        "known",
        pid,
    )
    log.accepted("sam", TYPO, 8001, 52001, method="password", extra="")
    log.accepted("svc", BREAKER, 8002, 40002, method="password", extra="")
    log.accepted("ines", OFFICE, 8003, 52003)
    guess(BREAKER, "root", True)
    return log


def keys_only() -> Log:
    """Keys, Kerberos and a second factor, so guessing shows as probes. New sshd program names.

    It logs at the VERBOSE level, which is what writes `Connection from` and each failed key."""
    log = Log(
        "keys-only.txt",
        datetime(2027, 1, 14, 6, 0, 0),
        host="bastion",
        iso=True,
        program="sshd-session",
    )

    def opens(source: str, pid: int, port: int) -> None:
        log.say(f"Connection from {source} port {port} on 192.0.2.5 port 22", "known", pid)

    log.say("Server listening on :: port 22.", "known", 1, program="sshd")
    opens(SCANNER, 299, 44999)
    log.say(f"banner exchange: Connection from {SCANNER} port 44999: invalid format", "known", 299)
    for i in range(9):
        opens(SCANNER, 300 + i, 45000 + i)
        log.probe(NAMES[i % len(NAMES)], SCANNER, 300 + i, 45000 + i)
    for i in range(4):
        opens(SCANNER_TWO, 320 + i, 46000 + i)
        log.probe("root", SCANNER_TWO, 320 + i, 46000 + i, valid=True)
    # Two connections at once, and a process id that a real login uses again later.
    opens(SCANNER, 330, 45100)
    opens(SCANNER_TWO, 340, 46100)
    first = log.invalid("ftp", SCANNER, 330, 45100)
    second = log.invalid("www", SCANNER_TWO, 340, 46100)
    log.closed("invalid user www", SCANNER_TWO, 340, 46100)
    log.closed("invalid user ftp", SCANNER, 330, 45100)
    log.event(first, "probe", None, "ftp", SCANNER, 1)
    log.event(second, "probe", None, "www", SCANNER_TWO, 1)
    opens(SCANNER, 331, 46200)
    log.closed("", SCANNER, 331, 46200)
    opens(OFFICE, 340, 53000)
    for i in range(5):
        key = f": ED25519 SHA256:made+up+key+number+{i}"
        log.failed("priya", OFFICE, 340, 53000, method="publickey", extra=key)
    log.accepted("priya", OFFICE, 340, 53000)
    opens(HOME, 350, 53100)
    log.say(f"Partial publickey for omar from {HOME} port 53100 ssh2: {KEY}", "known", 350)
    log.say(f"error: PAM: Authentication failure for omar from {HOME}", "known", 350)
    log.failed("omar", HOME, 350, 53100, method="keyboard-interactive/pam")
    log.accepted("omar", HOME, 350, 53100, method="keyboard-interactive/pam", extra="")
    log.say(f"Received disconnect from {HOME} port 53100:11: disconnected by user", "known", 351)
    log.say(f"Disconnected from user omar {HOME} port 53100", "known", 351)
    opens(OFFICE, 360, 53200)
    log.accepted("nora", OFFICE, 360, 53200, "gssapi-with-mic", ": nora@EXAMPLE.TEST")
    return log


def hostile() -> Log:
    """Text an attacker chose, and lines nobody could read. The server allows empty passwords.

    sshd writes odd bytes as text, so the raw escape code, form feed and line separator stand for
    a file that was changed or came through something else."""
    log = Log("hostile.txt", datetime(2027, 2, 2, 12, 0, 0), host="web2", pam=False)
    for i in range(5):
        log.invalid(FAKE, BREAKER, 500 + i, 47000 + i)
        log.failed(FAKE, BREAKER, 500 + i, 47000 + i, valid=False)
    line = log.invalid(FAKE, HAMMER, 511, 47101)
    log.say(
        f"Failed publickey for invalid user {FAKE} from {HAMMER} port 47101 ssh2: {KEY}",
        "unrecognised",
        511,
    )
    log.event(line, "probe", None, FAKE, HAMMER, 1)
    log.say(
        f"Failed publickey for root from {HAMMER} port 47106 ssh2: ED25519-CERT SHA256:x "
        f"ID b from {HOME} port 22 ssh2 (serial 0) CA {KEY}",
        "unrecognised",
        509,
    )
    # A name of control characters, long enough that sshd cut the real address off at 500 bytes.
    start, end = "Connection closed by invalid user ", f" {HOME} port 22"
    room, odd = 500 - len(start) - len(end), "\\\\001"
    name = "a" * (room % len(odd)) + odd * (room // len(odd))
    log.say(start + name + end, "unrecognised", 510)
    log.say("Failed password for root", "unrecognised", 512)
    log.say("Accepted something this reader has never met", "unrecognised", 513)
    log.raw("Feb  2 12:01:00 web2 last message repeated 3 times", "unrecognised")
    log.clock = datetime(2027, 2, 2, 12, 1, 0)
    log.cron(514)
    log.raw("Feb  2 12:01:10 web2 last message repeated 2 times", "other")
    log.raw(b"Feb  2 12:01:20 web2 sshd[515]: Failed password for \xff\xfe", "unrecognised")
    log.raw("no header on this line, Failed password for root", "unrecognised")
    log.raw("   ", "blank")
    log.raw("Feb  2 12:01:30 web2 sshd[516]: " + "A" * 66000, "unrecognised")
    line = log.raw(
        f"Feb  2 12:01:40 web2 sshd[517]: Invalid user \x1b[2Jx\u202e from {HAMMER} port 47102",
        "known",
    )
    log.event(line, "probe", None, ESCAPED, HAMMER, 1)
    log.clock = datetime(2027, 2, 2, 12, 2, 0)
    log.failed("a\x0cb\u2028c", HAMMER, 518, 47103, valid=False)
    log.events[-1]["user"] = "a\\x0cb\\u2028c"
    log.failed("\\342\\200\\256x", HAMMER, 519, 47104, valid=False)
    line = log.invalid("nagios", HAMMER, 530, 47105)
    log.say(f"Failed none for invalid user nagios from {HAMMER} port 47105 ssh2", "known", 530)
    log.closed("invalid user nagios", HAMMER, 530, 47105)
    log.event(line, "probe", None, "nagios", HAMMER, 1)
    for i in range(7):
        log.failed("root", SIX, 520 + i // 4, 47200 + i // 4)
    log.accepted("root", SIX, 524, 47204, method="none", extra="")
    return log


def reversed_order() -> Log:
    """Newest first, as `journalctl -r` gives it. Read in file order the login comes first."""
    log = Log("newest-first.txt", datetime(2027, 2, 9, 3, 0, 0), host="db1", iso=True, pam=False)
    for i in range(8):
        log.failed("backup", BREAKER, 600 + i, 48000 + i)
    log.accepted("backup", BREAKER, 610, 48010, method="password", extra="")
    log.newest_first()
    return log


def quiet() -> Log:
    """No login at all, and three sshd lines the reader cannot know."""
    log = Log("quiet.txt", datetime(2027, 2, 10, 1, 0, 0), host="nas")
    log.say("Server listening on 0.0.0.0 port 22.", "known", 700)
    for i in range(5):
        log.cron(710 + i)
    for text in ("Login denied by a local patch", "gate: refused", "gate: refused"):
        log.say(text, "unrecognised", 720)
    log.say("Received signal 15; terminating.", "known", 700)
    return log


def powershell() -> Log:
    """The same shapes saved by PowerShell as UTF-16 with a byte order mark."""
    log = Log("powershell.txt", datetime(2027, 2, 11, 1, 0, 0), host="lab", pam=False)
    log.encoding, log.ending = "utf-16-le", "\r\n"
    for i in range(5):
        log.failed("lab", HAMMER, 800 + i, 49000 + i)
    log.accepted("lab", OFFICE, 810, 49010)
    log.accepted("lab", HAMMER, 811, 49011, method="password", extra="")
    return log


# What follows works the answers out from the planted events.


def time_at(log: Log, line: int) -> str:
    text = log.lines[line - 1].decode(log.encoding, "replace")
    return text.split(" ")[0] if log.iso else text[:15]


def plain_text(log: Log, line: int) -> str:
    """A line as it must be printed. Only for lines that need no cutting and no escaping."""
    text = log.lines[line - 1].decode(log.encoding)
    if len(text) > 300 or not text.isascii() or not text.isprintable():
        raise ValueError(f"{log.name} line {line} is not plain")
    return text


def chosen(log: Log, user=None, source=None, outcome=None) -> list[dict]:
    """The planted events that match, in file order."""
    return [
        e
        for e in sorted(log.events, key=lambda e: e["line"])
        if (user is None or e["user"] == user)
        and (source is None or e["source"] == source)
        and (outcome is None or e["outcome"] == outcome)
    ]


def found(log: Log, **filters) -> dict:
    """What `find` must say."""
    events = chosen(log, **filters)
    return {
        "matched": len(events),
        "shown": len(events),
        "matches": [
            {**e, "time": time_at(log, e["line"]), "text": plain_text(log, e["line"])}
            for e in events
        ],
    }


def totals(log: Log, by: str, limit: int | None = None, **filters) -> dict:
    """What `count` must say."""
    values: dict[str, dict] = {}
    for e in chosen(log, **filters):
        row = values.setdefault(
            e[by],
            {"value": e[by], "failed": 0, "accepted": 0, "probe": 0, "first_line": e["line"]},
        )
        row[e["outcome"]] += e["count"]
        row["last_line"] = e["line"]
    rows = sorted(
        values.values(), key=lambda r: (-(r["failed"] + r["accepted"] + r["probe"]), r["value"])
    )
    shown = rows if limit is None else rows[:limit]
    return {"by": by, "distinct": len(rows), "shown": len(shown), "values": shown}


def sources(log: Log, minimum: int) -> dict:
    """What `logins` must say."""
    rows = []
    for source in sorted({e["source"] for e in log.events}):
        events = chosen(log, source=source)
        tries = [e for e in events if e["outcome"] != "accepted"]
        if not tries:
            continue
        failures = [e for e in tries if e["outcome"] == "failed"]
        methods: dict[str, int] = {}
        for e in failures:
            methods[e["method"]] = methods.get(e["method"], 0) + e["count"]
        after = []
        for e in events:
            if e["outcome"] != "accepted":
                continue
            before = sum(f["count"] for f in failures if f["line"] < e["line"])
            if before >= minimum:
                tried = {t["user"] for t in tries if t["line"] < e["line"]}
                after.append(
                    {
                        "line": e["line"],
                        "user": e["user"],
                        "method": e["method"],
                        "failures_before": before,
                        "user_was_tried": e["user"] in tried,
                    }
                )
        rows.append(
            {
                "source": source,
                "failed": sum(f["count"] for f in failures),
                "failed_by_method": methods,
                "probes": len(tries) - len(failures),
                "users_tried": sorted({t["user"] for t in tries}),
                "first_line": tries[0]["line"],
                "last_line": tries[-1]["line"],
                "first_time": time_at(log, tries[0]["line"]),
                "last_time": time_at(log, tries[-1]["line"]),
                "accepted_after": after,
            }
        )
    rows.sort(key=lambda r: (-r["failed"], -r["probes"], r["source"]))
    return {"min_failures": minimum, "sources": rows}


def carried(log: Log, command: str) -> dict:
    """What every JSON answer must carry, whatever was asked."""
    data = log.data()
    return {
        "schema_version": 1,
        "command": command,
        "file": {
            "name": log.name,
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
        },
        "order": log.order,
        "lines": log.counts(),
    }


def described(log: Log) -> dict:
    """What `describe` adds. Every log described here starts and ends with a header line."""
    return {"first_time": time_at(log, 1), "last_time": time_at(log, len(log.lines))}


def questions(logs: dict[str, Log]) -> list[dict]:
    gate, keys, bad = logs["gateway.txt"], logs["keys-only.txt"], logs["hostile.txt"]
    back, calm, shell = logs["newest-first.txt"], logs["quiet.txt"], logs["powershell.txt"]
    asked: list[dict] = []

    def ask(question, log, command, expect, trap=None, partial=False, more=(), code=0, text=False):
        if not text and code == 0:
            expect = {**carried(log, command), **expect}
        asked.append(
            {
                "id": f"q{len(asked) + 1:02d}",
                "question": question,
                "args": [command, log.name, *more, *([] if text else ["--json"])],
                "exit": code,
                "expect": expect,
                "trap": trap,
                "partial": partial,
            }
        )

    ask(
        "What is in the gateway log and how much of it could be read?",
        gate, "describe", described(gate),
        trap="the year turns over in a file with no years",
    )  # fmt: skip
    ask(
        "Did anyone get into the gateway after guessing passwords?",
        gate, "logins", sources(gate, 5),
        trap="a repeated message, a login before the failures and one after too few",
    )  # fmt: skip
    ask(
        "The same question, counting from three failures.",
        gate, "logins", sources(gate, 3), more=["--min-failures", "3"],
    )  # fmt: skip
    ask(
        "Which accepted logins came from the address that guessed the svc password?",
        gate, "find", found(gate, source=BREAKER, outcome="accepted"),
        more=["--source", BREAKER, "--outcome", "accepted"],
    )  # fmt: skip
    ask(
        "Which two addresses made the most login attempts on the gateway?",
        gate, "count", totals(gate, "source", 2), more=["--by", "source", "--limit", "2"],
    )  # fmt: skip
    ask(
        "Which user names failed most on the gateway?",
        gate, "count", totals(gate, "user", 5, outcome="failed"),
        more=["--by", "user", "--outcome", "failed", "--limit", "5"],
    )  # fmt: skip
    ask(
        "Did anyone try the name nobody on the gateway?",
        gate, "find", found(gate, user="nobody"), partial=True, more=["--user", "nobody"],
    )  # fmt: skip
    ask(
        "What is in the log of the server that takes keys only?",
        keys, "describe", described(keys),
    )  # fmt: skip
    ask(
        "Who is guessing at the server that takes keys only?",
        keys, "logins", sources(keys, 5),
        trap="guessing that leaves no failed login, and someone with five keys",
    )  # fmt: skip
    ask(
        "How many probes came from each address?",
        keys, "count", totals(keys, "source", outcome="probe"),
        trap="two connections at once, and a process id used again by a real login",
        more=["--by", "source", "--outcome", "probe"],
    )  # fmt: skip
    ask(
        "Which logins were accepted on the server with a second factor?",
        keys, "find", found(keys, outcome="accepted"),
        trap="the methods are not only password and publickey", more=["--outcome", "accepted"],
    )  # fmt: skip
    ask(
        "What is in the hostile log and how much of it could be read?",
        bad, "describe", described(bad),
        trap="unknown sshd lines, bad bytes, a huge line and a line with no header", partial=True,
    )  # fmt: skip
    ask(
        f"What did {HOME} do?",
        bad, "find", found(bad, source=HOME),
        trap="the address is only in user names and a key id", partial=True,
        more=["--source", HOME],
    )  # fmt: skip
    ask(
        "Where did the user name that looks like a log line come from?",
        bad, "find", found(bad, user=FAKE), trap="a user name that holds an address",
        more=["--user", FAKE],
    )  # fmt: skip
    ask(
        "Did anyone get into the hostile server after failures?",
        bad, "logins", sources(bad, 5),
        trap="a login with an empty password over IPv6, Failed none and names with odd characters",
    )  # fmt: skip
    escape = next(e["line"] for e in bad.events if e["user"] == ESCAPED)
    ask(
        "What do the lines around the escape code look like?",
        bad, "find",
        {
            "matched": 2,
            "shown": 2,
            "matches": [
                {
                    "line": escape - 1,
                    "group": "unrecognised",
                    "text": ("Feb  2 12:01:30 web2 sshd[516]: " + "A" * 300)[:300] + "...",
                },
                {
                    "line": escape,
                    "group": "known",
                    "text": "Feb  2 12:01:40 web2 sshd[517]: Invalid user "
                    f"{ESCAPED} from {HAMMER} port 47102",
                },
            ],
        },
        trap="terminal codes and a bidirectional mark are shown and not sent",
        more=["--lines", f"{escape - 1}-{escape}"],
    )  # fmt: skip
    ask(
        "Which way round is the log from db1?",
        back, "describe", described(back),
        trap="the file is newest first",
    )  # fmt: skip
    ask(
        "Did anyone get into db1 after guessing?",
        back, "logins", {"error": "newest first"}, trap="after would mean before", partial=True,
        code=2,
    )  # fmt: skip
    ask(
        "Were there failed logins on the quiet server?",
        calm, "find", found(calm, outcome="failed"),
        trap="three sshd lines were not read, so the answer is not a plain no", partial=True,
        more=["--outcome", "failed"],
    )  # fmt: skip
    ask(
        "Did anyone get into the lab machine after guessing?",
        shell, "logins", sources(shell, 5),
        trap="a UTF-16 file with Windows line endings",
    )  # fmt: skip
    ask(
        "What does the tool say in words when the quiet server has no failed login?",
        calm, "find",
        {
            "says": ["No match in the 0 login lines read. 3 lines were not recognised."],
            "never_says": ["failed login", "no login", "nothing failed"],
        },
        trap="the words must not claim there were no failed logins", partial=True, text=True,
        more=["--outcome", "failed"],
    )  # fmt: skip
    return asked


def main() -> None:
    argparse.ArgumentParser(description=__doc__).parse_args()
    logs = [gateway(), keys_only(), hostile(), reversed_order(), quiet(), powershell()]
    write_all(logs, HERE)
    doc = {"schema_version": 1, "questions": questions({log.name: log for log in logs})}
    text = json.dumps(doc, indent=1, ensure_ascii=True) + "\n"
    (HERE / "questions.json").write_bytes(text.encode("ascii"))


if __name__ == "__main__":
    main()

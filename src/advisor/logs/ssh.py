"""What one line of a syslog file says about SSH.

The shapes are a closed list, each linked to the source that writes it in docs/logs-spec.md. A
line from sshd that is not on it is `unrecognised`, so a shape that was missed shows up as a
number. The user name and a certificate's key id are the client's own text and can hold a whole
fake ending, so the address is taken only from where sshd writes it. A line that could be read two
ways is not read.
"""

import ipaddress
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache

from advisor.logs.read import Line

SSHD = ("sshd", "sshd-session", "sshd-auth")
SSHD_CUTS_AT = 500  # bytes: a message this long may have lost its end and the address with it
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
HALF_A_YEAR = 6 * 31  # days, with every month taken as 31

HEADER = re.compile(
    r"(?P<time>(?P<month>[A-Z][a-z]{2}) {1,2}(?P<day>[0-9]{1,2}) "
    r"(?P<clock>[0-9]{2}:[0-9]{2}:[0-9]{2})"
    r"|[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?)"
    r" \S+ (?:(?P<again>last message repeated [0-9]+ times?)"
    r"|(?P<program>[^\s:\[\]]+\]?)(?:\[(?P<pid>[0-9]+)\])?:(?: (?P<message>.*))?)",
    re.DOTALL,
)  # fmt: skip
LEAP_SECOND = re.compile(r"(T[0-9]{2}:[0-9]{2}):60")
REPEATED = re.compile(r"message repeated ([1-9][0-9]{0,8}) times: \[ (.*)\]", re.DOTALL)
WRAPPING = re.compile(r"(?:error: |fatal: )?(.*?)(?: \[(?:preauth|postauth)\])?", re.DOTALL)

LOGIN = re.compile(r"(Failed|Accepted) (\S+) for (.*)", re.DOTALL)
# -1 is a port sshd could not read.
ENDING = re.compile(r" from (\S+) port (-?[0-9]+) ssh2")
# After these methods sshd writes nothing past "ssh2". After any other it can add the client's text.
ENDS_THERE = ("password", "keyboard-interactive", "none")

NAMED = (
    re.compile(r"Invalid user (.*) from (\S+)(?: port ([0-9]+))?", re.DOTALL),
    re.compile(
        r"(?:Connection closed by|Connection reset by|Disconnected from) "
        r"(?:invalid user|authenticating user) (.*) (\S+) port ([0-9]+)",
        re.DOTALL,
    ),
)
KNOWN = re.compile(
    r"Failed none for |(?:Partial|Postponed) \S+ for "
    r"|User .* not allowed because|ROOT LOGIN REFUSED FROM"
    r"|maximum authentication attempts exceeded for"
    r"|Connection closed by|Connection reset by|Disconnected from|Unable to negotiate with"
    r"|Received disconnect from|Disconnecting"
    r"|kex_exchange_identification:|kex_protocol_error:"
    r"|(?:banner exchange|ssh_dispatch_run_fatal): Connection from"
    r"|Timeout, client not responding from|Read error from remote host"
    r"|Access denied for user|Authentication refused for"
    r"|Did not receive identification string from|Bad protocol version identification"
    r"|input_userauth_request: invalid user"
    r"|PAM: .* for |Accepted certificate ID|Connection from"
    r"|User child is on pid|Transferred:|Closing connection to|Starting session:|Close session:"
    r"|Server listening on|Received signal|Received SIGHUP"
    r"|Timeout before authentication for|drop connection #"
    r"|srclimit_penalise:|(?:PerSourcePenalties|Maxstartups) logging rate-limited:"
    r"|Accepted key \S+ \S+ found at|userauth_pubkey: parse publickey\S* packet:"
    r"|Protocol major versions differ(?::| for )|padding error: need|syslogin_perform_logout:"
    r"|(?:beginning|in|exited) MaxStartups throttling"
    r"|Bad packet length|Corrupted MAC on input"
    r"|reverse mapping checking getaddrinfo for|Address \S+ maps to|Nasty PTR record"
    r"|subsystem request for"
    r"|pam_[^\s(]+\(sshd:\w+\):"
    r"|PAM [0-9]+ more authentication failure|PAM service\(sshd\) ignoring max retries",
    re.DOTALL,
)


@dataclass(frozen=True, slots=True)
class Login:
    """A failed or accepted login. `count` is how many the line stands for."""

    outcome: str
    method: str
    user: str
    source: str
    port: str
    count: int


@dataclass(frozen=True, slots=True)
class Named:
    """A line that names a user and is not a login. A connection with only these is a probe.
    OpenSSH 7.2 and older write no port."""

    user: str
    source: str
    port: str | None


Said = Login | Named | None


@dataclass(frozen=True, slots=True)
class Entry:
    """A line of the file with its group and what it says. `moment` is only for comparing."""

    number: int
    text: str
    group: str
    time: str | None = None
    moment: tuple | None = None
    pid: str | None = None
    said: Said = None


def read_lines(lines: Iterable[Line]) -> Iterator[Entry]:
    from_sshd = False  # whether the last line that was not blank came from sshd
    for line in lines:
        if line.readable and not line.text.strip():
            yield Entry(line.number, line.text, "blank")
            continue
        header = HEADER.fullmatch(line.text)
        if header is None:
            from_sshd = False
        elif header["again"] is None:
            from_sshd = header["program"] in SSHD
        moment = moment_of(header) if header else None
        if header is None or moment is None:
            yield Entry(line.number, line.text, "unrecognised")
            continue
        said: Said = None
        if not line.readable:
            group = "unrecognised"
        elif not from_sshd:
            group = "other"
        elif header["again"] is not None:
            group = "unrecognised"
        else:
            group, said = read_message(header["message"] or "")
        yield Entry(line.number, line.text, group, header["time"], moment, header["pid"], said)


def moment_of(header: re.Match[str]) -> tuple | None:
    """A time that can be compared with its neighbour when the first parts match. None when the
    text only looks like a time. The old form has no year, so it is held as it is written."""
    if header["month"] is None:
        try:
            # datetime has no leap second, so 23:59:60 is compared as 23:59:59.
            when = datetime.fromisoformat(LEAP_SECOND.sub(r"\1:59", header["time"]))
        except ValueError:
            return None
        return ("local" if when.tzinfo is None else "zoned", when)
    day, hour, minute, second = int(header["day"]), *map(int, header["clock"].split(":"))
    if header["month"] not in MONTHS or not 1 <= day <= 31:
        return None
    if hour > 23 or minute > 59 or second > 60:
        return None
    return ("no year", (MONTHS.index(header["month"]), day, hour, minute, second))


def step(before: tuple, after: tuple) -> int:
    """1 when time goes forward, -1 when it goes back and 0 when it does neither or the two cannot
    be compared. With no year, a jump of more than six months is taken as passing New Year."""
    if before[0] != after[0]:
        return 0
    way = (after > before) - (after < before)
    if after[0] == "no year":
        (month, day, *_), (month_before, day_before, *_) = after[1], before[1]
        if abs((month - month_before) * 31 + day - day_before) > HALF_A_YEAR:
            return -way
    return way


def read_message(message: str) -> tuple[str, Said]:
    """The group of an sshd message and the login or the user it names."""
    times = 1
    if again := REPEATED.fullmatch(message):
        times, message = int(again[1]), again[2]
    if len(message.encode()) >= SSHD_CUTS_AT:
        return "unrecognised", None
    message = WRAPPING.fullmatch(message)[1]
    if login := read_login(message, times):
        return "login", login
    for shape in NAMED:
        if (found := shape.fullmatch(message)) and is_address(found[2]):
            return "known", Named(*found.groups())
    return ("known" if KNOWN.match(message) else "unrecognised"), None


def read_login(message: str, times: int) -> Login | None:
    start = LOGIN.fullmatch(message)
    if start is None or start[1] == "Failed" and start[2] == "none":
        return None
    outcome, method, rest = start[1].lower(), start[2], " " + start[3]
    # Every ending is counted, whatever its address says. If only numeric ones were, a line whose
    # real address is UNKNOWN would be read from the fake one in the client's text.
    endings = list(ENDING.finditer(rest))
    if not endings:
        return None
    last = endings[-1]
    after = rest[last.end() :]
    if method.split("/")[0] in ENDS_THERE:
        fits = after == ""
    else:
        fits = len(endings) == 1 and (after == "" or after.startswith(": "))
    if not fits or not is_address(last[1]):
        return None
    user = rest[1 : last.start()] if last.start() else ""
    if outcome == "failed":
        user = user.removeprefix("invalid user ")
    return Login(outcome, method, user, last[1], last[2], times)


@lru_cache(maxsize=10_000)  # a log names the same few addresses over and over
def is_address(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True

"""Writes made-up SSH logs and remembers what it planted, for the development and frozen sets.

A `Log` is a list of lines. Every line is added with the group it belongs to (docs/logs-spec.md,
"Lines and what they become") and, for a login or a probe, the event it stands for. The answers to
the frozen questions come from that memory and never from the reader. The message shapes follow
the OpenSSH source linked from the spec.
"""

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

KEY = "ED25519 SHA256:made+up+key+for+a+test+log+000000000000000000"


@dataclass
class Log:
    """One log file being written. `iso` picks the time form and `program` the sshd name."""

    name: str
    clock: datetime
    host: str = "web1"
    iso: bool = False
    program: str = "sshd"
    encoding: str = "utf-8"
    ending: str = "\n"
    pam: bool = True  # whether the server uses PAM, which adds a line to each accepted login
    order: str = "forward"
    lines: list[bytes] = field(default_factory=list)
    groups: list[str] = field(default_factory=list)
    events: list[dict] = field(default_factory=list)

    def stamp(self) -> str:
        if self.iso:
            return self.clock.isoformat(timespec="microseconds") + "+00:00"
        return f"{self.clock:%b} {self.clock.day:2d} {self.clock:%H:%M:%S}"

    def raw(self, line: str | bytes, group: str) -> int:
        """Adds one line as it is and returns its number."""
        self.lines.append(line if isinstance(line, bytes) else line.encode(self.encoding))
        self.groups.append(group)
        return len(self.lines)

    def say(self, message: str, group: str, pid: int, program: str | None = None) -> int:
        """Adds one line with a syslog header, a few seconds after the last."""
        self.clock += timedelta(seconds=3)
        tag = f"{program or self.program}[{pid}]"
        return self.raw(f"{self.stamp()} {self.host} {tag}: {message}", group)

    def event(
        self, line: int, outcome: str, method: str | None, user: str, source: str, count: int
    ) -> None:
        self.events.append(
            {
                "line": line,
                "outcome": outcome,
                "method": method,
                "user": user,
                "source": source,
                "count": count,
            }
        )

    def failed(
        self, user: str, source: str, pid: int, port: int,
        method: str = "password", valid: bool = True, extra: str = "",
    ) -> str:  # fmt: skip
        """Adds one failed login and returns its message, which `repeated` can repeat."""
        named = user if valid else f"invalid user {user}"
        text = f"Failed {method} for {named} from {source} port {port} ssh2{extra}"
        line = self.say(text, "login", pid)
        self.event(line, "failed", method, user, source, 1)
        return text

    def accepted(
        self, user: str, source: str, pid: int, port: int,
        method: str = "publickey", extra: str = f": {KEY}",
    ) -> None:  # fmt: skip
        line = self.say(
            f"Accepted {method} for {user} from {source} port {port} ssh2{extra}", "login", pid
        )
        self.event(line, "accepted", method, user, source, 1)
        if not self.pam:
            return
        uid = 0 if user == "root" else 1000
        self.say(
            f"pam_unix(sshd:session): session opened for user {user}(uid={uid}) by (uid=0)",
            "known",
            pid,
        )

    def repeated(
        self, text: str, times: int, user: str, source: str, pid: int, method: str = "password"
    ) -> None:
        """rsyslog's form for `times` more copies of a failure that is already in the log."""
        line = self.say(f"message repeated {times} times: [ {text}]", "login", pid)
        self.event(line, "failed", method, user, source, times)

    def invalid(self, user: str, source: str, pid: int, port: int) -> int:
        return self.say(f"Invalid user {user} from {source} port {port}", "known", pid)

    def closed(self, who: str, source: str, pid: int, port: int) -> int:
        """The end of a connection before login. `who` is such as "invalid user bob" or empty."""
        middle = f"{who} " if who else ""
        return self.say(
            f"Connection closed by {middle}{source} port {port} [preauth]", "known", pid
        )

    def probe(self, user: str, source: str, pid: int, port: int, valid: bool = False) -> None:
        """A connection that names a user and gives up with no login line."""
        if valid:
            line = self.closed(f"authenticating user {user}", source, pid, port)
        else:
            line = self.invalid(user, source, pid, port)
            self.closed(f"invalid user {user}", source, pid, port)
        self.event(line, "probe", None, user, source, 1)

    def cron(self, pid: int) -> None:
        self.say(
            "pam_unix(cron:session): session closed for user root", "other", pid, program="CRON"
        )

    def newest_first(self) -> None:
        """Turns the finished log round, as `journalctl -r` does."""
        self.order = "backward"
        self.lines.reverse()
        self.groups.reverse()
        self.events.reverse()
        for event in self.events:
            event["line"] = len(self.lines) + 1 - event["line"]

    def data(self) -> bytes:
        end = self.ending.encode(self.encoding)
        mark = b"\xff\xfe" if self.encoding == "utf-16-le" else b""
        return mark + b"".join(line + end for line in self.lines)

    def counts(self) -> dict[str, int]:
        names = ("login", "known", "unrecognised", "other", "blank")
        return {"total": len(self.lines)} | {n: self.groups.count(n) for n in names}


def write_all(logs: list[Log], folder: Path) -> None:
    """Writes each log and one planted.json that says what is in them."""
    folder.mkdir(parents=True, exist_ok=True)
    for log in logs:
        (folder / log.name).write_bytes(log.data())
    planted = {
        log.name: {"lines": log.counts(), "groups": log.groups, "events": log.events}
        for log in logs
    }
    text = json.dumps(planted, indent=1, ensure_ascii=True) + "\n"
    (folder / "planted.json").write_bytes(text.encode("ascii"))

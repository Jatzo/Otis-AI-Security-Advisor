"""The log file: append-only JSON lines, one event to a line.

This module is the format: reading, checking, locking and appending. What a run adds to the log is
decided in `events.py`.

A finding is a (package, advisory) pair, so the event id is a hash of the project, the package, the
advisory id, the event type and the time, and for a decision also of the decision itself. Two
advisories with no CVE never share an id, a package with two advisories gives two findings, and two
decisions about one finding get two ids, so a consumer that drops repeated ids loses no history.
Events are `opened`, `decided`, `verified`, `reopened` and `run`. A `run` event belongs to a project
and not to a finding: it has no package, and records the snapshot a run used, so a later check can
tell that the log has already seen it. A tool that does not know `run` refuses a log that has one.

Events are applied in the order they stand in the file, and that order is the contract. `ts` is a
UTC time with its offset, which is the field a Splunk source would use for time.
"""

import errno
import hashlib
import json
import re
import sys
import time
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any, NamedTuple

from packaging.utils import canonicalize_name

from advisor.triage.clock import parse_aware, parse_utc

SCHEMA_VERSION = 1
EVENTS = ("opened", "decided", "verified", "reopened", "run")
FIELDS = (
    "event_id",
    "ts",
    "event",
    "project",
    "package",
    "version",
    "advisory_id",
    "cves",
    "detail",
)
BLANK = " \t\r\n\x00"  # what can stand where a write was to go, and means nothing
DECIDED_KEYS = ("rule", "decision", "table_version", "inputs")
LOCK_OFFSET = 1 << 40  # on Windows a lock stops other handles reading the bytes it covers
LOCK_TRIES = 30


class FindingKey(NamedTuple):
    project: str
    package: str  # in its canonical form
    advisory_id: str


class LogError(ValueError):
    """A line of the log cannot be read, or the log cannot be written."""


def finding_key(project: str, package: str, advisory_id: str) -> FindingKey:
    return FindingKey(project, str(canonicalize_name(package)), advisory_id)


@dataclass(frozen=True)
class Event:
    schema_version: int
    event_id: str
    ts: str
    event: str
    project: str
    package: str
    version: str | None
    advisory_id: str
    cves: tuple[str, ...]
    detail: Mapping[str, Any]

    def to_json(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "event_id": self.event_id,
            "ts": self.ts,
            "event": self.event,
            "project": self.project,
            "package": self.package,
            "version": self.version,
            "advisory_id": self.advisory_id,
            "cves": list(self.cves),
            "detail": dict(self.detail),
        }

    @property
    def key(self) -> FindingKey:
        return finding_key(self.project, self.package, self.advisory_id)


def event_id(
    project: str, package: str, advisory_id: str, event: str, ts: str, discriminator: str = ""
) -> str:
    parts = (project, str(canonicalize_name(package)), advisory_id, event, ts, discriminator)
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()[:16]


def read(path: Path | str) -> list[Event]:
    """Every event in the file, in file order. A file that is not there yet is an empty log.

    A last line with no newline is skipped when it stops where a write would stop: at the very end
    of the text, or inside a string that was never closed. Any other damage is a LogError.
    """
    path = Path(path)
    if not path.exists():
        return []
    try:
        text = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as error:
        raise LogError(f"{path} is not UTF-8 text: {error}") from error
    lines = text.split("\n")
    torn = lines.pop()  # the text after the last newline: empty when the file ends in one
    found = [
        parse_line(line, f"{path} line {number}")
        for number, line in enumerate(lines, 1)
        if line.strip(BLANK)
    ]
    torn = torn.strip(BLANK)  # a crash can leave null bytes where the rest of a write was to go
    if torn and not cut_short(torn):
        found.append(parse_line(torn, f"{path} line {len(lines) + 1}"))
    return found


def stopped_short(text: str, error: json.JSONDecodeError) -> bool:
    """Whether this parse error is where a write stopped: at the very end of the text, or inside a
    string that was never closed. Those two are the only cuts that are always a cut. A stop in the
    middle of a word, a number or an escape cannot be told from damage, and is refused."""
    if error.pos >= len(text):
        return True
    # A line that closed its object but lost a quote is a whole line with a fault, not a cut.
    return error.msg.startswith("Unterminated string") and not text.rstrip().endswith("}")


def cut_short(text: str) -> bool:
    """Whether an unterminated last line is half a write: the start of a JSON object that stops
    short. Anything else, including a whole line that is wrong in its content, is damage, and is
    refused and left in the file, never dropped. A refused line is mended by hand."""
    stripped = text.strip()
    if not stripped.startswith("{"):
        return False
    try:
        json.loads(stripped)
    except json.JSONDecodeError as error:
        return stopped_short(stripped, error)
    except (ValueError, RecursionError):  # a number too long to read, or nesting too deep
        return False
    return False


def reject_constant(name: str) -> None:
    """JSON has no NaN or Infinity. Python writes and reads them, and jq and Splunk do not."""
    raise ValueError(f"{name} is not a JSON value")


def parse_line(line: str, where: str) -> Event:
    try:
        data = json.loads(line, parse_constant=reject_constant)
    except (ValueError, RecursionError) as error:
        raise LogError(f"{where} is not JSON: {error}") from error
    if not isinstance(data, dict):
        raise LogError(f"{where} is not a JSON object.")
    version = data.get("schema_version")
    if not isinstance(version, int) or isinstance(version, bool):
        raise LogError(f"{where} has no schema version.")
    if version != SCHEMA_VERSION:
        raise LogError(
            f"{where} uses schema version {version}, and this tool reads version {SCHEMA_VERSION}."
        )
    for name in FIELDS:
        if name not in data:
            raise LogError(f"{where} is missing {name}.")
    if data["event"] not in EVENTS:
        raise LogError(f"{where} has event {data['event']!r}, not one of {', '.join(EVENTS)}.")
    stamp = parse_stamp(data["ts"], where)
    if not isinstance(data["detail"], dict) or not isinstance(data["cves"], list):
        raise LogError(f"{where} has a detail that is not an object or cves that is not a list.")
    for name in ("event_id", "project", "package", "advisory_id"):
        if not isinstance(data[name], str):
            raise LogError(f"{where} has a {name} that is not text.")
    check_fields(data, where)
    return Event(
        version,
        data["event_id"],
        stamp.isoformat(),
        data["event"],
        data["project"],
        data["package"],
        data["version"],
        data["advisory_id"],
        tuple(data["cves"]),
        data["detail"],
    )


def check_fields(data: dict, where: str) -> None:
    """The fields read later, checked once here, so a damaged line is named and not a crash."""
    detail = data["detail"]
    if data["event"] == "decided":
        if any(k not in detail for k in DECIDED_KEYS) or not isinstance(detail["inputs"], dict):
            raise LogError(f"{where} is a decided event without {', '.join(DECIDED_KEYS)}.")
        published = detail["inputs"].get("published")
        if published:
            parse_text_time(published, f"{where} inputs.published")
    if data["event"] == "run":
        check_run(data, where)
    if data["event"] == "verified" and "snapshot_date" in detail:
        if logged_date(detail["snapshot_date"]) is None:
            raise LogError(
                f"{where} is a verified event whose snapshot_date is not a YYYY-MM-DD day."
            )
    if data["event"] == "opened" and detail.get("disclosed_at") is not None:
        parse_stamp(detail["disclosed_at"], f"{where} disclosed_at")
    if not all(isinstance(c, str) for c in data["cves"]):
        raise LogError(f"{where} has cves that are not all text.")
    if data["version"] is not None and not isinstance(data["version"], str):
        raise LogError(f"{where} has a version that is not text.")


def check_run(data: dict, where: str) -> None:
    """A run event names the snapshot it used and has no package. Its date is checked as a real day,
    because a later check compares it with another snapshot's date."""
    detail = data["detail"]
    if data["package"] != "" or data["advisory_id"] != "":
        raise LogError(f"{where} is a run event with a package or an advisory id.")
    if not isinstance(detail.get("snapshot_id"), str) or not detail["snapshot_id"]:
        raise LogError(f"{where} is a run event without a snapshot_id.")
    if logged_date(detail.get("snapshot_date")) is None:
        raise LogError(f"{where} is a run event whose snapshot_date is not a YYYY-MM-DD day.")


def logged_date(value: Any) -> str | None:
    """The text if it is a real YYYY-MM-DD day, else None."""
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        return None
    try:
        date.fromisoformat(value)
    except ValueError:
        return None
    return value


def parse_text_time(value: Any, where: str) -> datetime:
    """A stored time that may have no zone, read as UTC, or a LogError that names the place."""
    if not isinstance(value, str):
        raise LogError(f"{where} is not a time: {value!r}.")
    try:
        return parse_utc(value)
    except (ValueError, OverflowError) as error:
        raise LogError(f"{where} is not a time: {value!r}.") from error


def parse_stamp(value: Any, where: str) -> datetime:
    """A stored time that must carry its zone, or a LogError that names the place."""
    if not isinstance(value, str):
        raise LogError(f"{where} is not a time: {value!r}.")
    try:
        return parse_aware(value, where)
    except ValueError as error:
        raise LogError(str(error)) from error


@contextmanager
def locked(path: Path | str) -> Iterator[None]:
    """Hold an exclusive lock on the log, so two runs cannot read it and then both add to it."""
    try:
        handle = Path(path).open("a+b")
    except OSError as error:
        raise LogError(f"The log at {path} cannot be opened: {error}") from error
    with handle:
        take(handle)
        try:
            yield
        finally:
            try:
                release(handle)
            except OSError:
                pass  # the lock goes with the handle, and this must not hide an error in flight


def take(handle) -> None:
    if sys.platform == "win32":
        import msvcrt

        handle.seek(LOCK_OFFSET)
        for attempt in range(LOCK_TRIES):
            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                return
            except OSError as error:
                if error.errno not in (errno.EACCES, errno.EDEADLK):
                    raise LogError(f"The log cannot be locked: {error}") from error
                if attempt == LOCK_TRIES - 1:
                    raise LogError("The log is in use by another run.") from None
                time.sleep(0.1)
    else:
        import fcntl

        fcntl.flock(handle, fcntl.LOCK_EX)


def release(handle) -> None:
    if sys.platform == "win32":
        import msvcrt

        handle.seek(LOCK_OFFSET)
        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)


def append(path: Path | str, events: Sequence[Event]) -> None:
    """Add the events to the end of the file, creating it if it is not there. A last line that was
    cut short is dropped first, a last line that is padded with blank or null bytes is rewritten
    clean, and a last line that is whole but has no newline gets one. The caller holds `locked()`.
    If the write fails part way, the file is cut back to what it was before the append."""
    path = Path(path)
    if not events:
        return
    try:
        lines = "".join(
            json.dumps(e.to_json(), sort_keys=True, allow_nan=False) + "\n" for e in events
        )
    except (TypeError, ValueError) as error:
        raise LogError(f"An event cannot be written as JSON: {error}") from error
    for number, line in enumerate(lines.splitlines(), 1):
        parse_line(line, f"new event {number}")  # nothing is written that the log would refuse
    if path.exists():
        repair_tail(path)  # only once the new events are known to be good
    size = path.stat().st_size if path.exists() else 0
    try:
        with path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(lines)
    except OSError as error:
        try:
            if path.exists():
                with path.open("r+b") as handle:
                    handle.truncate(size)
        except OSError:
            raise LogError(
                f"The events could not be written to {path} ({error}), and the log may end in a "
                "partial line. The next run drops a cut-short last line, or refuses it with its "
                "place named."
            ) from error
        raise LogError(f"The events could not be written to {path}: {error}") from error


def repair_tail(path: Path) -> None:
    data = path.read_bytes()
    if not data or data.endswith(b"\n"):
        return
    cut = data.rfind(b"\n") + 1
    try:
        tail = data[cut:].decode("utf-8")
    except UnicodeDecodeError as error:
        raise LogError(f"{path} ends in text that is not UTF-8: {error}") from error
    tail = tail.strip(BLANK)
    if not tail or cut_short(tail):
        with path.open("r+b") as handle:  # blank space, or a write cut short: drop the fragment
            handle.truncate(cut)
        return
    parse_line(tail, "the last line")
    clean = tail.encode("utf-8")
    if data[cut:] == clean:  # a whole line that only lacks its newline: add it, change nothing
        with path.open("ab") as handle:
            handle.write(b"\n")
        return
    with path.open("r+b") as handle:  # padded with blank or null bytes: rewrite it clean
        handle.seek(cut)
        # Written first, so a crash never loses the event. A crash between the write and the
        # truncate leaves a line that read() refuses, which is loud and loses nothing.
        handle.write(clean + b"\n")
        handle.truncate()

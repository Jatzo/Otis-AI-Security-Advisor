"""The median time from disclosure to a verified fix, per verification level.

A finding is open from its `opened` event, or from its latest `reopened` event, until it is
verified. It counts once, from its latest start to its latest verification: a finding that was
fixed and then came back is timed from the day it came back, and the report says how many were.
Open findings are counted and never left out, because leaving them out would make the median look
better than it is. Findings that cannot be timed are counted by reason and shown, not dropped.

Events are applied in the order they stand in the file, which is the log's contract.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from statistics import median
from typing import Any, Literal

from advisor.triage.log import Event, FindingKey, parse_stamp, parse_text_time

SCHEMA_VERSION = 1  # the version of this report's JSON, apart from the log's
SMALL_SAMPLE = 3  # fewer findings than this and the median is labelled a small sample
SECONDS_PER_DAY = 86_400
MEDIAN_DECIMALS = 4
LEFT_OUT = {
    "no_disclosure_date": "verified, but the advisory has no disclosure date",
    "verified_before_start": "verified before the day it started, so the dates disagree",
    "never_opened": "verified, but never opened in this log",
}


@dataclass(frozen=True)
class Level:
    level: str
    n: int
    median_days: float
    small_sample: bool
    from_reopening: int  # how many of the n were timed from a reopening, not from disclosure


@dataclass(frozen=True)
class Metrics:
    findings: int
    open: int
    cannot_tell: int  # findings opened because a dependency could not be judged
    levels: tuple[Level, ...]
    excluded: dict[str, int]
    project: str | None  # the project asked for, or None for all
    other_project_events: int  # events of projects other than the one asked for

    def to_json(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "project": self.project,
            "findings": self.findings,
            "open": self.open,
            "cannot_tell": self.cannot_tell,
            "levels": [
                {
                    "level": level.level,
                    "n": level.n,
                    "median_days": level.median_days,
                    "small_sample": level.small_sample,
                    "from_reopening": level.from_reopening,
                }
                for level in self.levels
            ],
            "excluded": dict(self.excluded),
        }


@dataclass
class Track:
    status: Literal["open", "verified", "never_opened"] = "open"
    start: datetime | None = None
    from_reopening: bool = False
    cannot_tell: bool = False
    verified_at: datetime | None = None
    level: str = "unknown"


def tracks_of(events: Sequence[Event], project: str | None) -> dict[FindingKey, Track]:
    tracks: dict[FindingKey, Track] = {}
    for e in events:
        if project is not None and e.project != project:
            continue
        stamp = parse_stamp(e.ts, "an event")
        track = tracks.get(e.key)
        if e.event == "decided":
            fill_missing_start(track, e)
            if track is not None:
                track.cannot_tell = False  # a decision means the advisory could be read
        elif e.event == "opened" and track is None:
            disclosed = e.detail.get("disclosed_at")
            start = parse_stamp(disclosed, "an opened event") if disclosed else None
            tracks[e.key] = Track(start=start, cannot_tell=e.detail.get("kind") == "cannot_tell")
        elif e.event == "reopened":
            tracks[e.key] = Track(start=stamp, from_reopening=True)
        elif e.event == "verified":
            if track is None:
                tracks[e.key] = Track(status="never_opened")
            else:
                track.status = "verified"
                track.verified_at = stamp
                track.level = str(e.detail.get("level") or "unknown")
    return tracks


def fill_missing_start(track: Track | None, decided: Event) -> None:
    """A finding opened while its advisory could not be read has no date. Its decision has one."""
    published = decided.detail["inputs"].get("published")
    if track is not None and track.start is None and published:
        track.start = parse_text_time(published, "a decided event")


def exclusion(track: Track) -> str | None:
    if track.status == "never_opened":
        return "never_opened"
    if track.start is None:
        return "no_disclosure_date"
    if track.verified_at < track.start:
        return "verified_before_start"
    return None


def compute(events: Sequence[Event], project: str | None = None) -> Metrics:
    tracks = tracks_of(events, project)
    excluded: dict[str, int] = {}
    timed: dict[str, list[tuple[float, bool]]] = {}
    for track in tracks.values():
        if track.status == "open":
            continue
        reason = exclusion(track)
        if reason is None:
            seconds = (track.verified_at - track.start).total_seconds()
            timed.setdefault(track.level, []).append((seconds, track.from_reopening))
        else:
            excluded[reason] = excluded.get(reason, 0) + 1
    levels = tuple(
        Level(
            name,
            len(values),
            round(median(seconds for seconds, _ in values) / SECONDS_PER_DAY, MEDIAN_DECIMALS),
            len(values) < SMALL_SAMPLE,
            sum(reopened for _, reopened in values),
        )
        for name, values in sorted(timed.items())
    )
    counted = [t for t in tracks.values() if t.status != "never_opened"]
    return Metrics(
        len(counted),
        sum(t.status == "open" for t in counted),
        sum(t.cannot_tell for t in counted),
        levels,
        excluded,
        project,
        sum(e.project != project for e in events) if project is not None else 0,
    )


def render_text(metrics: Metrics) -> str:
    if metrics.findings == 0 and not metrics.excluded:
        if metrics.project is not None and metrics.other_project_events:
            count = metrics.other_project_events
            noun = "event" if count == 1 else "events"
            return (
                f"No findings for project {metrics.project!r}, though the log holds "
                f"{count} {noun} for other projects.\n"
            )
        return "The log has no findings.\n"
    plural = "" if metrics.findings == 1 else "s"
    tell = f" ({metrics.cannot_tell} of them cannot tell)" if metrics.cannot_tell else ""
    lines = [f"{metrics.findings} finding{plural} in the log{tell}, {metrics.open} still open."]
    if not metrics.levels:
        lines.append(
            "No verified finding can be timed, so there is no median."
            if metrics.excluded
            else "No finding has been verified yet, so there is no median."
        )
    for level in metrics.levels:
        label = f", a small sample (fewer than {SMALL_SAMPLE})" if level.small_sample else ""
        back = f", {level.from_reopening} timed from a reopening" if level.from_reopening else ""
        lines.append(
            f"  {level.level}: median {level.median_days:.1f} days from disclosure to a "
            f"verified fix, n={level.n}{label}{back}"
        )
    for reason, count in sorted(metrics.excluded.items()):
        lines.append(f"  left out of the median: {count} {LEFT_OUT[reason]}")
    lines.append("Open findings are counted above and are not in any median.")
    return "\n".join(lines) + "\n"

"""The median time from disclosure to a verified fix, per verification level.

A finding is open from its `opened` event, or from its latest `reopened` event, until it is
verified. It counts once, from its latest start to its latest verification: a finding that was
fixed and then came back is measured from the day it came back. Open findings are counted and never
left out, because leaving them out would make the median look better than it is. Findings that
cannot be measured are counted by reason and shown, not dropped quietly.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from statistics import median
from typing import Any

from advisor.triage.decide import parse_time
from advisor.triage.log import SCHEMA_VERSION, Event, parse_stamp

SMALL_SAMPLE = 3  # fewer findings than this and the median is labelled a small sample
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


@dataclass(frozen=True)
class Metrics:
    findings: int
    open: int
    levels: tuple[Level, ...]
    excluded: dict[str, int]

    def to_json(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "findings": self.findings,
            "open": self.open,
            "levels": [
                {
                    "level": x.level,
                    "n": x.n,
                    "median_days": x.median_days,
                    "small_sample": x.small_sample,
                }
                for x in self.levels
            ],
            "excluded": dict(self.excluded),
        }


@dataclass
class Track:
    start: datetime | None = None
    is_open: bool = True
    never_opened: bool = False
    verified_at: datetime | None = None
    level: str = "unknown"


def tracks_of(events: Sequence[Event], project: str | None) -> dict[tuple, Track]:
    tracks: dict[tuple, Track] = {}
    for e in events:
        if project is not None and e.project != project:
            continue
        stamp = parse_stamp(e.ts, "an event")
        track = tracks.get(e.key)
        if e.event == "decided":
            fill_missing_start(track, e)
            continue
        if e.event == "opened" and track is None:
            disclosed = e.detail.get("disclosed_at")
            start = parse_stamp(disclosed, "an opened event") if disclosed else None
            tracks[e.key] = Track(start=start)
        elif e.event == "reopened":
            tracks[e.key] = Track(start=stamp)
        elif e.event == "verified":
            if track is None:
                tracks[e.key] = Track(is_open=False, never_opened=True)
            else:
                track.is_open = False
                track.verified_at = stamp
                track.level = str(e.detail.get("level") or "unknown")
    return tracks


def fill_missing_start(track: Track | None, decided: Event) -> None:
    """A finding opened while its advisory could not be read has no date. Its decision has one."""
    published = decided.detail["inputs"].get("published")
    if track is not None and track.start is None and published:
        track.start = parse_time(published)


def compute(events: Sequence[Event], project: str | None = None) -> Metrics:
    tracks = tracks_of(events, project)
    excluded: dict[str, int] = {}
    seconds: dict[str, list[float]] = {}
    for track in tracks.values():
        if track.is_open:
            continue
        if track.never_opened:
            reason = "never_opened"
        elif track.start is None:
            reason = "no_disclosure_date"
        elif track.verified_at < track.start:
            reason = "verified_before_start"
        else:
            seconds.setdefault(track.level, []).append(
                (track.verified_at - track.start).total_seconds()
            )
            continue
        excluded[reason] = excluded.get(reason, 0) + 1
    levels = tuple(
        Level(name, len(values), round(median(values) / 86400, 4), len(values) < SMALL_SAMPLE)
        for name, values in sorted(seconds.items())
    )
    counted = [t for t in tracks.values() if not t.never_opened]
    return Metrics(len(counted), sum(t.is_open for t in counted), levels, excluded)


def render_text(metrics: Metrics) -> str:
    if metrics.findings == 0 and not metrics.excluded:
        return "The log has no findings.\n"
    plural = "" if metrics.findings == 1 else "s"
    lines = [f"{metrics.findings} finding{plural} in the log, {metrics.open} still open."]
    if not metrics.levels:
        lines.append("No finding has been verified yet, so there is no median.")
    for x in metrics.levels:
        label = f", a small sample (fewer than {SMALL_SAMPLE})" if x.small_sample else ""
        lines.append(
            f"  {x.level}: median {x.median_days:.1f} days from disclosure to a verified fix, "
            f"n={x.n}{label}"
        )
    for reason, count in sorted(metrics.excluded.items()):
        lines.append(f"  left out of the median: {count} {LEFT_OUT[reason]}")
    lines.append("Open findings are counted above and are not in any median.")
    return "\n".join(lines) + "\n"

"""One way to read a stored time, so every part of triage agrees on what a time means."""

from datetime import UTC, datetime


def parse_utc(text: str) -> datetime:
    """A stored time, as UTC. A time with no zone is read as UTC."""
    parsed = datetime.fromisoformat(text)
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)).astimezone(UTC)


def parse_aware(text: str, what: str) -> datetime:
    """A time that must carry its own zone. The error names what the time was."""
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as error:
        raise ValueError(f"{what} is not a time: {text!r}.") from error
    if parsed.tzinfo is None:
        raise ValueError(
            f"{what} needs a time zone, for example 2026-12-19T12:00:00+00:00, not {text!r}."
        )
    return parsed

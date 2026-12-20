"""One way to read a stored time: no zone means UTC, unless the caller insists on a zone."""

from datetime import UTC, datetime

import pytest

from advisor.triage.clock import parse_aware, parse_utc


def test_a_stored_time_is_read_as_utc_whatever_its_offset_or_lack_of_one():
    expected = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)

    assert parse_utc("2026-12-19T12:00:00Z") == expected
    assert parse_utc("2026-12-19T13:00:00+01:00") == expected
    assert parse_utc("2026-12-19T12:00:00") == expected
    assert parse_utc("2026-12-19T13:00:00+01:00").tzinfo == UTC


def test_a_time_that_must_carry_a_zone_is_refused_without_one_and_the_error_names_it():
    with pytest.raises(ValueError, match="--as-of needs a time zone"):
        parse_aware("2026-12-19T12:00:00", "--as-of")
    with pytest.raises(ValueError, match="--as-of is not a time"):
        parse_aware("yesterday", "--as-of")
    assert parse_aware("2026-12-19T12:00:00Z", "--as-of").utcoffset().total_seconds() == 0

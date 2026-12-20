"""KEV, and how old everything a decision rests on is. A missing source says so and never reads as
"nothing is exploited"."""

from datetime import UTC, datetime, timedelta

import pytest
from triage_world import NOW, advisory, affected_entry, data_of, events

from advisor.triage.freshness import KEV_LIMIT_HOURS, age_hours, exploitation, freshness

ONE_KEV = [
    {"cve": "CVE-2026-0001", "dateAdded": "2026-12-01", "vendorProject": "v", "product": "p"}
]


def data(kev=(), fetched=None, newest=True, as_of=NOW):
    django = advisory(
        "GHSA-mmmm-mmmm-mmmm", affected_entry("PyPI", "django", ("ECOSYSTEM", events("1", "2")))
    )
    return data_of(
        [django],
        kev=kev,
        fetched={} if fetched is None else fetched,
        newest=newest,
        as_of=as_of,
    )


def test_a_cve_on_kev_has_its_added_date_and_one_that_is_not_has_none():
    found = data(kev=ONE_KEV)

    assert found.kev_entry("CVE-2026-0001").date_added == "2026-12-01"
    assert found.kev_entry("CVE-2026-9999") is None


def test_exploitation_is_active_for_a_cve_on_kev_and_none_for_one_that_is_not():
    found = data(kev=ONE_KEV)

    assert exploitation(found, ["CVE-2026-0001", "CVE-2026-5"]) == ("active", ["CVE-2026-0001"])
    assert exploitation(found, ["CVE-2026-5"]) == ("none", [])


def test_exploitation_is_unknown_when_there_is_no_cve_to_look_up():
    assert exploitation(data(kev=ONE_KEV), []) == ("unknown", [])


def test_exploitation_is_unknown_and_never_none_when_the_kev_table_is_empty():
    assert exploitation(data(kev=()), ["CVE-2026-0001"]) == ("unknown", [])


def test_age_is_worked_out_from_a_stored_fetch_time_and_a_stored_clock():
    assert age_hours("2026-12-17T12:00:00Z", datetime(2026, 12, 19, 12, 0, tzinfo=UTC)) == 48.0
    assert age_hours("2026-12-19T11:30:00Z", datetime(2026, 12, 19, 12, 0, tzinfo=UTC)) == 0.5


def test_a_fresh_snapshot_has_no_banner():
    found = freshness(data(kev=ONE_KEV, fetched={"kev": "2026-12-19T09:00:00Z"}))

    assert found.banners == () and found.ages_hours["kev"] == 3.0
    assert found.kev_catalogue == "test"


def test_an_empty_kev_table_raises_a_banner():
    found = freshness(data(kev=(), fetched={"kev": "2026-12-19T09:00:00Z"}))

    assert any("KEV" in b and "empty" in b for b in found.banners)


def test_a_snapshot_that_is_not_the_newest_raises_a_banner():
    found = freshness(data(kev=ONE_KEV, fetched={"kev": "2026-12-19T09:00:00Z"}, newest=False))

    assert any("not the newest" in b for b in found.banners)


def test_a_kev_list_past_the_limit_raises_a_banner_and_the_age_is_stored():
    old = (NOW - timedelta(hours=KEV_LIMIT_HOURS + 1)).strftime("%Y-%m-%dT%H:%M:%SZ")

    found = freshness(data(kev=ONE_KEV, fetched={"kev": old}))

    assert found.ages_hours["kev"] == KEV_LIMIT_HOURS + 1
    assert any("older than" in b for b in found.banners)


def test_an_unknown_kev_fetch_time_raises_a_banner_and_gives_no_age():
    found = freshness(data(kev=ONE_KEV, fetched={}))

    assert "kev" not in found.ages_hours
    assert any("fetch time" in b for b in found.banners)


@pytest.mark.parametrize("source", ["kev", "nvd", "osv"])
def test_every_sources_age_is_reported_when_its_fetch_time_is_known(source):
    found = freshness(data(kev=ONE_KEV, fetched={source: "2026-12-19T06:00:00Z"}))

    assert found.ages_hours[source] == 6.0


def test_a_snapshot_fetched_after_the_run_clock_raises_a_banner():
    found = freshness(data(kev=ONE_KEV, fetched={"kev": "2026-12-20T09:00:00Z"}))

    assert found.ages_hours["kev"] < 0
    assert any("after the run's clock" in b for b in found.banners)


def test_the_old_kev_banner_names_only_what_is_really_flagged():
    old = (NOW - timedelta(hours=KEV_LIMIT_HOURS + 1)).strftime("%Y-%m-%dT%H:%M:%SZ")

    banner = next(
        b for b in freshness(data(kev=ONE_KEV, fetched={"kev": old})).banners if "old" in b
    )

    assert "Act" not in banner
    assert "Track" in banner


def test_an_unknown_kev_fetch_time_says_which_findings_are_marked_stale():
    banner = next(b for b in freshness(data(kev=ONE_KEV, fetched={})).banners if "fetch time" in b)

    assert "Track*" in banner and "stale" in banner

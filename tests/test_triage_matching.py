"""Matching a pin against the advisories: affected, not affected, or cannot tell, per advisory.

The dangerous error is a wrong "not affected", so most of these tests are about the ways a pin or
a range could be misread. `versions.py` returns true for any string on an open range and false
without reading the version when there are no ranges, so the wrapper has to guard both.
"""

from datetime import datetime

import pytest
from triage_world import INFO, NOW, advisory, affected_entry, build, events, quality_of

from advisor.triage.data import TriageData
from advisor.triage.matching import Policy, match
from advisor.triage.quality import Quality

CHECKED = {}  # the data-quality check ran, for this snapshot, and found nothing


def world(*advisories, unreadable=CHECKED):
    """A store of these advisories. `unreadable` is the counts the check found, or None when it
    was not run. The check is made to have read exactly these advisories."""
    db = build(list(advisories))
    quality = None if unreadable is None else quality_of(db, unreadable)
    return TriageData(db, INFO, NOW, unreadable=quality)


def django(record_id, *ranges, kind="ECOSYSTEM"):
    return advisory(
        record_id,
        affected_entry("PyPI", "django", *[(kind, r) for r in ranges]),
    )


def status(result):
    return [(a.advisory_id[-4:], a.status) for a in result.advisories]


def test_a_pin_inside_a_span_is_affected_and_names_the_range_that_decided_it():
    found = match("django", "3.0.4", world(django("GHSA-aaaa-aaaa-aaaa", events("3.0", "3.0.5"))))

    assert found.status == "affected"
    (only,) = found.advisories
    assert only.status == "affected" and only.span == ("3.0", "3.0.5", None)


@pytest.mark.parametrize(
    ("pin", "expected"), [("3.0.5", "not_affected"), ("2.9", "not_affected"), ("3.0", "affected")]
)
def test_the_fixed_version_and_anything_before_the_start_are_not_affected(pin, expected):
    found = match("django", pin, world(django("GHSA-aaaa-aaaa-aaaa", events("3.0", "3.0.5"))))

    assert found.status == expected


@pytest.mark.parametrize(("pin", "expected"), [("1.5", "affected"), ("1.5.1", "not_affected")])
def test_last_affected_is_inclusive(pin, expected):
    found = match("django", pin, world(django("GHSA-aaaa-aaaa-aaaa", events("1.0", None, "1.5"))))

    assert found.status == expected


def test_an_open_range_covers_every_real_version_after_its_start():
    found = match("django", "9.9", world(django("GHSA-aaaa-aaaa-aaaa", events("2.0"))))

    assert found.status == "affected"


@pytest.mark.parametrize("pin", ["latest", "", "1.0.x", "not a version"])
def test_a_pin_that_does_not_parse_is_cannot_tell_even_on_an_open_range(pin):
    open_range = world(django("GHSA-aaaa-aaaa-aaaa", events(None)))

    found = match("django", pin, open_range)

    assert found.status == "cannot_tell"


def test_ranges_of_mixed_kinds_in_one_advisory_are_cannot_tell():
    mixed = advisory(
        "GHSA-aaaa-aaaa-aaaa",
        affected_entry(
            "PyPI",
            "django",
            ("ECOSYSTEM", events("3.0", "3.0.5")),
            ("SEMVER", events("1.0.0", "1.2.0")),
        ),
    )

    found = match("django", "3.0.4", world(mixed))

    assert found.status == "cannot_tell" and found.advisories[0].reason == "mixed range kinds"


def test_a_bound_that_does_not_parse_makes_the_advisory_cannot_tell_and_hides_no_later_span():
    candidates = advisory(
        "GHSA-aaaa-aaaa-aaaa",
        affected_entry(
            "PyPI",
            "django",
            ("ECOSYSTEM", events("3.0.x", "3.1")),
            ("ECOSYSTEM", events("0", "2.0")),
        ),
    )

    found = match("django", "1.0", world(candidates))

    assert found.status == "cannot_tell" and found.advisories[0].reason == "a bound does not parse"


@pytest.mark.parametrize(
    ("pin", "introduced", "fixed", "last"),
    [
        ("2.0.0rc1", "2.0.0", "2.0.5", None),  # reads as before the range, but the flaw was there
        ("1.0.dev1", "1.0", "1.5", None),
        ("2.0.5rc1", "2.0", "2.0.5", None),  # reads as affected, but the release is not
        ("3.0.4.post1", "3.0", None, "3.0.4"),  # after last_affected, as a release it is not
        ("3.0.4+local", "3.0", None, "3.0.4"),
    ],
)
def test_a_pre_release_dev_post_or_local_pin_is_cannot_tell_when_the_answer_depends_on_it(
    pin, introduced, fixed, last
):
    candidates = world(django("GHSA-aaaa-aaaa-aaaa", events(introduced, fixed, last)))

    assert match("django", pin, candidates).status == "cannot_tell"


def test_with_the_release_only_check_off_a_pre_release_pin_gets_a_wrong_answer():
    candidates = world(django("GHSA-aaaa-aaaa-aaaa", events("2.0.0", "2.0.5")))

    guarded = match("django", "2.0.0rc1", candidates)
    unguarded = match("django", "2.0.0rc1", candidates, Policy(release_only_check=False))

    assert guarded.status == "cannot_tell"
    assert unguarded.status == "not_affected"  # the wrong answer the check exists to prevent


def test_a_pre_release_pin_whose_answer_does_not_change_is_not_made_cannot_tell():
    far_below = world(django("GHSA-aaaa-aaaa-aaaa", events("0", "1.5")))

    assert match("django", "2.0.0rc1", far_below).status == "not_affected"


def test_an_epoch_pin_is_cannot_tell():
    assert (
        match(
            "django", "1!3.0.4", world(django("GHSA-aaaa-aaaa-aaaa", events("3.0", "3.0.5")))
        ).status
        == "cannot_tell"
    )


def test_each_branch_of_an_advisory_is_judged_by_its_own_fix():
    branches = world(django("GHSA-aaaa-aaaa-aaaa", events("2.2", "2.2.5"), events("3.0", "3.0.2")))

    on_later = match("django", "3.0.1", branches)
    fixed_later = match("django", "3.0.2", branches)
    between = match("django", "2.9", branches)

    assert on_later.status == "affected" and on_later.advisories[0].span == ("3.0", "3.0.2", None)
    assert fixed_later.status == "not_affected" and between.status == "not_affected"


def test_two_affected_advisories_are_two_findings():
    found = match(
        "django",
        "3.0.4",
        world(
            django("GHSA-aaaa-aaaa-aaaa", events("3.0", "3.0.5")),
            django("GHSA-bbbb-bbbb-bbbb", events("3.0", "3.0.9")),
        ),
    )

    assert found.status == "affected" and status(found) == [
        ("aaaa", "affected"),
        ("bbbb", "affected"),
    ]


def test_an_affected_advisory_and_an_unreadable_one_are_both_shown():
    unreadable = advisory(
        "GHSA-bbbb-bbbb-bbbb",
        affected_entry("PyPI", "django", ("ECOSYSTEM", events("3.0.x", "3.1"))),
    )

    found = match(
        "django", "3.0.4", world(django("GHSA-aaaa-aaaa-aaaa", events("3.0", "3.0.5")), unreadable)
    )

    assert found.status == "affected" and status(found) == [
        ("aaaa", "affected"),
        ("bbbb", "cannot_tell"),
    ]


def test_not_affected_plus_unreadable_is_cannot_tell_for_the_package():
    unreadable = advisory(
        "GHSA-bbbb-bbbb-bbbb",
        affected_entry("PyPI", "django", ("ECOSYSTEM", events("3.0.x", "3.1"))),
    )

    found = match(
        "django", "5.0", world(django("GHSA-aaaa-aaaa-aaaa", events("3.0", "3.0.5")), unreadable)
    )

    assert found.status == "cannot_tell"


@pytest.mark.parametrize(
    ("name", "ecosystem"),
    [("express", "npm"), ("axios", "npm"), ("log4j-core", "Maven"), ("spring-webmvc", "Maven")],
)
def test_a_name_the_corpus_holds_for_another_ecosystem_is_not_covered_and_never_matched(
    name, ecosystem
):
    npm_and_maven = world(
        advisory(
            "GHSA-aaaa-aaaa-aaaa",
            affected_entry("npm", "express", ("SEMVER", events("4.0.0", "4.17.3"))),
        ),
        advisory(
            "GHSA-bbbb-bbbb-bbbb",
            affected_entry("npm", "axios", ("SEMVER", events("0.1.0", "1.6.0"))),
        ),
    )

    found = match(name, "4.17.1", npm_and_maven)

    assert found.status == "not_covered" and ecosystem in found.reason and not found.advisories


def test_a_package_outside_the_eighteen_is_not_covered():
    found = match("numpy", "1.20.0", world())

    assert found.status == "not_covered" and "not in the corpus" in found.reason


def test_a_corpus_package_with_no_advisories_at_all_is_cannot_tell_because_the_data_may_be_short():
    found = match("django", "3.0.4", world())

    assert found.status == "cannot_tell" and "no advisories" in found.reason


@pytest.mark.parametrize("spelling", ["Django", "DJANGO"])
def test_the_name_is_matched_however_it_is_spelled(spelling):
    assert (
        match(
            spelling, "3.0.4", world(django("GHSA-aaaa-aaaa-aaaa", events("3.0", "3.0.5")))
        ).status
        == "affected"
    )


def test_a_semver_range_on_a_pypi_package_is_read_as_semver_and_a_non_semver_pin_is_cannot_tell():
    semver = world(django("GHSA-aaaa-aaaa-aaaa", events("1.0.0", "1.2.0"), kind="SEMVER"))

    assert match("django", "1.1.0", semver).status == "affected"
    assert match("django", "1.1", semver).status == "cannot_tell"


def test_not_affected_is_only_given_when_the_data_quality_check_ran_and_found_nothing_unreadable():
    advisories = [django("GHSA-aaaa-aaaa-aaaa", events("3.0", "3.0.5"))]

    assert match("django", "5.0", world(*advisories, unreadable=None)).status == "cannot_tell"
    assert (
        match(
            "django",
            "5.0",
            world(*advisories, unreadable={("PyPI", "django"): 2}),
        ).status
        == "cannot_tell"
    )
    clean = match("django", "5.0", world(*advisories, unreadable={("PyPI", "django"): 0}))
    assert clean.status == "not_affected"
    assert "no GitHub-reviewed advisory in snapshot 2026-12-19" in clean.reason


def test_an_absurdly_long_pin_is_cannot_tell_and_does_not_stop_the_run():
    open_range = world(django("GHSA-aaaa-aaaa-aaaa", events(None)))

    assert match("django", "9" * 5000, open_range).status == "cannot_tell"


def test_counts_made_for_one_snapshot_are_refused_for_another():
    from advisor.triage.quality import Quality

    other = Quality(snapshot_id="999999999999", counts={}, shas={})

    with pytest.raises(ValueError, match="another snapshot"):
        TriageData(build([]), INFO, NOW, unreadable=other)


def test_counts_made_from_other_files_than_the_store_was_built_from_are_refused():
    db = build([django("GHSA-aaaa-aaaa-aaaa", events("3.0", "3.0.5"))])
    same_count_other_file = Quality(INFO.id, {}, {"GHSA-aaaa-aaaa-aaaa": "f" * 64})

    with pytest.raises(ValueError, match="not made from this store"):
        TriageData(db, INFO, NOW, unreadable=same_count_other_file)


def test_counts_made_over_an_advisory_the_store_does_not_hold_are_refused():
    db = build([django("GHSA-aaaa-aaaa-aaaa", events("3.0", "3.0.5"))])
    shas = dict(quality_of(db).shas) | {"GHSA-bbbb-bbbb-bbbb": "0" * 64}

    with pytest.raises(ValueError, match="not made from this store"):
        TriageData(db, INFO, NOW, unreadable=Quality(INFO.id, {}, shas))


def test_a_clock_with_no_time_zone_is_refused():
    with pytest.raises(ValueError, match="time zone"):
        TriageData(build([]), INFO, datetime(2026, 12, 19, 12, 0), unreadable=None)


def test_one_advisory_is_not_called_advisories():
    found = match("django", "3.0.4", world(django("GHSA-aaaa-aaaa-aaaa", events("3.0", "3.0.5"))))

    assert found.reason == "1 advisory covers it"

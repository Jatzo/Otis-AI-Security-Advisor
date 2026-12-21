"""The median from disclosure to a verified fix, per verification level, from a hand-made log.

Open findings are counted and never dropped, because leaving them out makes the median look better
than it is. A reopened finding is open until verified again, then counts from its reopening.
"""

from datetime import UTC, datetime, timedelta

from triage_world import log_run, log_world

from advisor.triage.events import snapshot_events
from advisor.triage.log import SCHEMA_VERSION, Event, event_id
from advisor.triage.metrics import SMALL_SAMPLE, compute, render_text

DAY0 = datetime(2026, 1, 1, tzinfo=UTC)


def at(days: float) -> str:
    return (DAY0 + timedelta(days=days)).isoformat()


def ev(event_name, advisory, days, project="shop", package="django", **detail):
    return Event(
        SCHEMA_VERSION,
        event_id(project, package, advisory, event_name, at(days)),
        at(days),
        event_name,
        project,
        package,
        "3.0.4",
        advisory,
        (),
        detail,
    )


def opened(advisory, disclosed_days, seen_days=0, **kw):
    disclosed = None if disclosed_days is None else at(disclosed_days)
    return ev("opened", advisory, seen_days, disclosed_at=disclosed, **kw)


def verified(advisory, days, level="lockfile", **kw):
    return ev("verified", advisory, days, level=level, **kw)


def closed(advisory, disclosed, fixed, level="lockfile", **kw):
    return [opened(advisory, disclosed, **kw), verified(advisory, fixed, level, **kw)]


def test_an_empty_log_says_so_and_has_no_median():
    found = compute([])

    assert found.findings == 0
    assert found.levels == ()
    assert "no findings" in render_text(found)


def test_one_verified_finding_gives_its_duration_and_is_labelled_a_small_sample():
    found = compute(closed("GHSA-a", disclosed=0, fixed=10))

    (level,) = found.levels
    assert (level.level, level.n, level.median_days) == ("lockfile", 1, 10.0)
    assert level.small_sample is True
    assert "small sample" in render_text(found)


def test_the_median_of_three_is_the_middle_one_and_is_not_labelled_small():
    log = closed("GHSA-a", 0, 2) + closed("GHSA-b", 0, 4) + closed("GHSA-c", 0, 10)

    (level,) = compute(log).levels

    assert (level.n, level.median_days, level.small_sample) == (SMALL_SAMPLE, 4.0, False)


def test_the_median_of_an_even_number_is_the_mean_of_the_middle_two():
    log = closed("GHSA-a", 0, 2) + closed("GHSA-b", 0, 4)

    (level,) = compute(log).levels

    assert level.median_days == 3.0


def test_each_verification_level_has_its_own_median():
    log = closed("GHSA-a", 0, 2, "lockfile") + closed("GHSA-b", 0, 20, "deployed")

    found = compute(log)

    assert {(x.level, x.median_days) for x in found.levels} == {
        ("lockfile", 2.0),
        ("deployed", 20.0),
    }


def test_open_findings_are_counted_and_stay_out_of_the_median():
    log = closed("GHSA-a", 0, 2) + [opened("GHSA-b", 0), opened("GHSA-c", None)]

    found = compute(log)

    assert (found.findings, found.open) == (3, 2)
    assert found.levels[0].n == 1
    assert "2 still open" in render_text(found)


def test_a_reopened_finding_is_open_until_verified_again():
    log = [*closed("GHSA-a", 0, 5), ev("reopened", "GHSA-a", 20, disclosed_at=at(0))]

    found = compute(log)

    assert (found.findings, found.open, found.levels) == (1, 1, ())


def test_a_reopened_finding_counts_once_from_its_reopening_to_its_next_verification():
    log = [*closed("GHSA-a", 0, 5), ev("reopened", "GHSA-a", 20), verified("GHSA-a", 30)]

    found = compute(log)

    (level,) = found.levels
    assert (found.findings, found.open, level.n, level.median_days) == (1, 0, 1, 10.0)


def test_a_verified_finding_with_no_disclosure_date_is_excluded_and_counted():
    found = compute(closed("GHSA-a", None, 5))

    assert found.levels == ()
    assert found.excluded == {"no_disclosure_date": 1}
    assert "no disclosure date" in render_text(found)


def test_a_verification_before_its_start_is_excluded_and_counted_and_never_made_negative():
    found = compute(closed("GHSA-a", 10, 5))

    assert found.levels == ()
    assert found.excluded == {"verified_before_start": 1}


def test_a_verification_with_no_opened_event_is_excluded_and_counted():
    found = compute([verified("GHSA-a", 5)])

    assert found.excluded == {"never_opened": 1}
    assert found.findings == 0


def test_findings_in_another_project_are_kept_apart_when_a_project_is_named():
    log = closed("GHSA-a", 0, 2, project="shop") + closed("GHSA-a", 0, 40, project="blog")

    assert compute(log).levels[0].median_days == 21.0
    assert compute(log, project="blog").levels[0].median_days == 40.0
    assert compute(log, project="shop").findings == 1


def test_the_same_advisory_for_two_packages_is_two_findings():
    log = closed("GHSA-a", 0, 2, package="django") + closed("GHSA-a", 0, 4, package="flask")

    assert compute(log).findings == 2


def test_the_json_form_has_a_schema_version_and_the_open_count():
    found = compute(closed("GHSA-a", 0, 2) + [opened("GHSA-b", 0)])

    data = found.to_json()

    assert data["schema_version"] == SCHEMA_VERSION
    assert data["findings"] == 2
    assert data["open"] == 1
    assert data["levels"] == [
        {
            "level": "lockfile",
            "n": 1,
            "median_days": 2.0,
            "small_sample": True,
            "from_reopening": 0,
        }
    ]


def test_a_finding_opened_without_a_date_takes_it_from_its_decision_once_the_data_is_readable():
    log = [
        opened("GHSA-a", None),
        ev(
            "decided",
            "GHSA-a",
            1,
            inputs={"published": at(0)},
            rule="R3",
            decision="Track*",
            table_version="x",
        ),
        verified("GHSA-a", 6),
    ]

    found = compute(log)

    assert found.excluded == {}
    assert found.levels[0].median_days == 6.0


def test_a_single_finding_and_a_single_open_one_read_in_the_singular():
    text = render_text(compute([opened("GHSA-a", 0)]))

    assert "1 finding in the log, 1 still open" in text


def test_an_empty_project_name_filters_to_nothing_and_never_means_every_project():
    log = closed("GHSA-a", 0, 2, project="shop")

    assert compute(log, project="").findings == 0


def test_a_project_name_the_log_does_not_hold_says_so_and_does_not_claim_the_log_is_empty():
    text = render_text(compute(closed("GHSA-a", 0, 2, project="shop"), project="shpo"))

    assert "No findings for project 'shpo'" in text
    assert "2 events" in text


def test_a_log_whose_only_verified_findings_cannot_be_timed_does_not_say_none_were_verified():
    text = render_text(compute([verified("GHSA-a", 5)]))

    assert "No verified finding can be timed" in text
    assert "has been verified yet" not in text


def test_the_findings_opened_for_a_dependency_that_could_not_be_judged_are_counted_apart():
    log = [opened("GHSA-a", 0), opened("", None, kind="cannot_tell")]

    found = compute(log)
    text = render_text(found)

    assert (found.findings, found.cannot_tell) == (2, 1)
    assert "(1 of them cannot tell)" in text


def test_a_finding_timed_from_a_reopening_is_counted_and_said_so():
    log = [*closed("GHSA-a", 0, 5), ev("reopened", "GHSA-a", 20), verified("GHSA-a", 30)]

    (level,) = compute(log).levels

    assert level.from_reopening == 1
    assert "1 timed from a reopening" in render_text(compute(log))


def test_a_finding_opened_as_cannot_tell_is_not_counted_so_once_it_is_decided():
    log = [
        opened("GHSA-a", 0, kind="cannot_tell"),
        ev(
            "decided",
            "GHSA-a",
            1,
            inputs={"published": at(0)},
            rule="R3",
            decision="Track*",
            table_version="x",
        ),
    ]

    assert compute(log).cannot_tell == 0


def test_a_run_event_changes_none_of_the_figures():
    found = log_run([])
    runs = snapshot_events([], "shop", log_world())

    assert compute([*found, *runs], "shop").to_json() == compute(found, "shop").to_json()


def test_a_log_holding_only_run_events_says_it_has_no_findings_and_not_that_others_exist():
    runs = snapshot_events([], "shop", log_world())

    assert render_text(compute(runs, "shop")) == "The log has no findings.\n"


def test_events_of_another_project_are_counted_for_the_no_findings_message_and_run_events_too():
    other = [*log_run([], name="other"), *snapshot_events([], "other", log_world())]

    text = render_text(compute(other, "shop"))

    assert f"holds {len(other)} events for other projects" in text


def test_a_project_with_only_run_events_beside_another_projects_events_counts_only_the_others():
    own = snapshot_events([], "shop", log_world())
    other = log_run([], name="other")

    text = render_text(compute([*own, *other], "shop"))

    assert f"holds {len(other)} events for other projects" in text


def test_one_event_for_another_project_is_not_called_events():
    other = log_run([], name="other")[:1]

    text = render_text(compute(other, "shop"))

    assert "holds 1 event for other projects" in text

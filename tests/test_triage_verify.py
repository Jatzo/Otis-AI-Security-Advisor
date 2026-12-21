"""Verify at lockfile level: a finding closes only when the pinned version in the file is at or
above its own fix and nothing in the data covers it, on the decision's snapshot or a newer one."""

from dataclasses import replace
from datetime import UTC, datetime

import pytest
from triage_world import (
    INFO,
    NOW,
    OPEN_PROJECT,
    V3_HIGH,
    advisory,
    affected_entry,
    data_of,
    events,
    log_run,
    log_world,
)

from advisor.triage import log, metrics, requirements
from advisor.triage.data import SnapshotInfo
from advisor.triage.events import new_events, snapshot_events
from advisor.triage.findings import triage
from advisor.triage.log import Event
from advisor.triage.verify import LEVEL, VerifyError, verify

LATER = datetime(2026, 12, 25, 12, 0, tzinfo=UTC)
KNOWN = {INFO.id: INFO.date}
FIXED = "django==3.0.5\nflask==1.5\n"


def logged(text="django==3.0.4\nflask==1.2\n"):
    return log_run([], text)


def check(history, text, data=None, known=KNOWN, name="shop"):
    return verify(history, name, requirements.parse(text), data or log_world(as_of=LATER), known)


def by_package(result):
    return {(c.key.package, c.key.advisory_id): c for c in result.checks}


def test_a_pin_at_the_fix_is_verified_for_every_finding_it_closes_and_logs_one_event_each():
    result = check(logged(), FIXED)

    assert all(c.verified for c in result.checks) and len(result.checks) == 3
    assert [e.event for e in result.events] == ["verified"] * 3
    event = next(e for e in result.events if e.package == "flask")
    assert event.version == "1.5"
    assert event.detail["level"] == LEVEL == "lockfile"
    assert event.detail["old_pin"] == "1.2" and event.detail["fixed_in"] == "1.5"
    assert "No installed environment or host was checked" in event.detail["evidence"]
    assert event.ts == LATER.isoformat()


def test_a_pin_still_below_the_fix_fails_and_writes_nothing():
    result = check(logged(), "django==3.0.4\nflask==1.2\n")

    assert not any(c.verified for c in result.checks)
    assert result.events == ()
    assert all("still covered" in c.reason for c in result.checks)


def test_one_package_fixed_and_one_not_closes_only_the_fixed_one():
    result = check(logged(), "django==3.0.5\nflask==1.2\n")

    assert {c.key.package: c.verified for c in result.checks} == {"django": True, "flask": False}
    assert {e.package for e in result.events} == {"django"}


def test_a_package_removed_from_the_file_is_not_verified():
    result = check(logged(), "django==3.0.5\n")

    gone = by_package(result)[("flask", "GHSA-cccc-cccc-cccc")]
    assert not gone.verified and "no longer in the requirements file" in gone.reason


@pytest.mark.parametrize("line", ["django>=3.0.5", "django", "django~=3.0.5", "django==3.0.*"])
def test_a_pin_loosened_to_anything_but_an_exact_version_fails(line):
    result = check(logged(), f"{line}\nflask==1.5\n")

    django = [c for c in result.checks if c.key.package == "django"]
    assert django and not any(c.verified for c in django)
    assert all("no exact pin" in c.reason for c in django)


def test_a_package_listed_twice_is_never_verified_because_the_pin_is_unclear():
    result = check(logged(), "django==3.0.5\ndjango==3.0.4\nflask==1.5\n")

    django = [c for c in result.checks if c.key.package == "django"]
    assert not any(c.verified for c in django)
    assert all("2 times" in c.reason for c in django)


def test_a_pin_below_the_fix_that_is_outside_every_range_is_still_not_a_fix():
    result = check(logged("django==3.0.4\n"), "django==2.9\n")

    assert not any(c.verified for c in result.checks)
    assert all("below the fix 3.0.5" in c.reason for c in result.checks)


def test_a_snapshot_older_than_the_decision_is_refused():
    older = log_world(as_of=LATER)
    older.snapshot = SnapshotInfo("old000old000", "2026-12-01", newest=False)
    known = {**KNOWN, "old000old000": "2026-12-01"}

    with pytest.raises(VerifyError, match="older than the snapshot 2026-12-19"):
        check(logged(), FIXED, data=older, known=known)


def test_a_decision_made_on_a_snapshot_the_registry_does_not_hold_fails_that_finding_only():
    result = check(logged(), FIXED, known={})

    assert result.events == () and result.failed
    assert all(
        "abc123abc123, which is not in data/snapshots.json" in c.reason for c in result.checks
    )


def test_a_newer_snapshot_is_accepted_and_the_output_says_which_one_decided():
    newer = log_world(as_of=LATER)
    newer.snapshot = SnapshotInfo("new111new111", "2026-12-24", newest=True)

    result = check(logged(), FIXED, data=newer, known={**KNOWN, "new111new111": "2026-12-24"})

    assert result.decided_on == ("2026-12-19",)
    assert all(c.verified for c in result.checks)
    assert all(e.detail["snapshot_id"] == "new111new111" for e in result.events)


def test_a_log_with_no_findings_for_the_project_is_refused():
    with pytest.raises(VerifyError, match="no findings for the project 'other'"):
        check(logged(), FIXED, name="other")
    with pytest.raises(VerifyError, match="no findings"):
        check([], FIXED)


def test_a_finding_that_was_never_opened_is_not_verified_even_though_the_file_is_clean():
    only_django = [e for e in logged() if e.package == "django"]

    result = check(only_django, FIXED)

    assert {c.key.package for c in result.checks} == {"django"}
    assert {e.package for e in result.events} == {"django"}


def test_a_new_advisory_in_a_newer_snapshot_that_covers_the_fixed_pin_fails():
    django = affected_entry("PyPI", "django", ("ECOSYSTEM", events("3.0.5", "3.1")))
    newer = log_world(as_of=LATER, extra=[advisory("GHSA-dddd-dddd-dddd", django, vector=V3_HIGH)])

    result = check(logged(), FIXED, data=newer)

    django_checks = [c for c in result.checks if c.key.package == "django"]
    assert not any(c.verified for c in django_checks)
    assert all("GHSA-dddd-dddd-dddd" in c.reason for c in django_checks)
    assert all(c.verified for c in result.checks if c.key.package == "flask")


def two_branches(as_of=NOW):
    both = [{"introduced": "2.0"}, {"fixed": "2.2.5"}, {"introduced": "3.0"}, {"fixed": "3.0.5"}]
    entry = affected_entry("PyPI", "django", ("ECOSYSTEM", both))
    return data_of([advisory("GHSA-llll-llll-llll", entry, vector=V3_HIGH)], as_of=as_of)


def test_a_pin_on_a_later_branch_is_judged_by_its_own_span_and_never_by_the_lowest_fix():
    history = log_run([], "django==3.0.1\n", data=two_branches())
    later = two_branches(LATER)

    short = verify(history, "shop", requirements.parse("django==3.0.3\n"), later, KNOWN)
    right = verify(history, "shop", requirements.parse("django==3.0.5\n"), later, KNOWN)

    assert not short.checks[0].verified  # above 2.2.5, still inside 3.0 to 3.0.5
    assert right.checks[0].verified and right.checks[0].fixed_in == "3.0.5"


def test_a_jump_from_the_earlier_branch_into_the_later_branchs_range_fails():
    history = log_run([], "django==2.1\n", data=two_branches())

    result = verify(
        history, "shop", requirements.parse("django==3.0.1\n"), two_branches(LATER), KNOWN
    )

    assert not result.checks[0].verified and "still covered" in result.checks[0].reason


def test_a_second_verify_adds_nothing_and_counts_what_was_already_closed():
    history = logged()
    first = check(history, FIXED)

    again = check([*history, *first.events], FIXED)

    assert again.events == () and again.checks == ()
    assert again.already_verified == 3


def test_a_finding_that_comes_back_is_reopened_by_a_run_and_verified_again_by_a_later_verify():
    history = logged()
    history += check(history, FIXED).events
    data = log_world(as_of=LATER)
    back = new_events(
        history, "shop", triage(requirements.parse("django==3.0.4\n"), OPEN_PROJECT, data), data
    )
    history += back
    assert "reopened" in {e.event for e in back}

    result = check(history, FIXED)

    assert {c.key.package for c in result.checks} == {"django"} and all(
        c.verified for c in result.checks
    )


def test_an_opened_cannot_tell_dependency_is_listed_as_not_checkable_and_does_not_fail():
    history = log_run([], "django==3.0.4\naiohttp>=1\n")

    result = check(history, "django==3.0.5\naiohttp>=1\n")

    assert all(c.verified for c in result.checks)
    assert [e.name for e in result.not_checkable] == ["aiohttp"]


def test_without_the_data_quality_check_nothing_is_verified():
    data = log_world(as_of=LATER)
    data.unreadable = None

    result = check(logged(), FIXED, data=data)

    assert not any(c.verified for c in result.checks)
    assert all("not run" in c.reason for c in result.checks)


def test_another_projects_findings_are_left_alone():
    mixed = logged() + log_run([], "django==3.0.4\n", name="other")

    result = check(mixed, FIXED, name="shop")

    assert {e.project for e in result.events} == {"shop"}


def test_a_verified_event_survives_the_log_and_gives_a_median_at_the_lockfile_level(tmp_path):
    history = logged()
    path = tmp_path / "t.jsonl"
    log.append(path, history)
    log.append(path, check(history, FIXED).events)

    figures = metrics.compute(log.read(path), "shop")

    assert [level.level for level in figures.levels] == ["lockfile"]
    assert figures.levels[0].n == 3


def test_the_report_in_text_and_json_says_the_level_and_what_was_not_checked():
    result = check(logged(), "django==3.0.5\nflask==1.2\n")

    text = result.to_text()
    data = result.to_json()

    assert "level lockfile" in text and "No installed environment or host was checked" in text
    assert "Verified (2)" in text and "Not verified (1)" in text
    assert data["schema_version"] == 1 and data["level"] == "lockfile"
    assert len(data["verified"]) == 2 and len(data["not_verified"]) == 1
    assert data["snapshot"]["date"] == INFO.date


def django_world(*ranges, as_of=NOW):
    """One django advisory per (id, introduced, fixed, last_affected) given."""
    records = [
        advisory(
            record_id,
            affected_entry("PyPI", "django", ("ECOSYSTEM", events(introduced, fixed, last))),
            vector=V3_HIGH,
        )
        for record_id, introduced, fixed, last in ranges
    ]
    return data_of(records, as_of=as_of)


def test_a_pin_that_clears_one_advisory_but_lands_in_another_names_the_one_in_the_way():
    ab = [
        ("GHSA-aaaa-aaaa-aaaa", "3.0", "3.0.5", None),
        ("GHSA-bbbb-bbbb-bbbb", "3.0", "3.0.7", None),
    ]
    history = log_run([], "django==3.0.4\n", data=django_world(*ab))

    result = verify(
        history,
        "shop",
        requirements.parse("django==3.0.5\n"),
        django_world(*ab, as_of=LATER),
        KNOWN,
    )

    assert not any(c.verified for c in result.checks)
    assert all("still covered by GHSA-bbbb-bbbb-bbbb" in c.reason for c in result.checks)


@pytest.mark.parametrize("pin", ["3.0.5rc1", "1!3.0.5"])
def test_a_pin_whose_answer_changes_with_its_release_part_is_never_verified(pin):
    history = log_run([], "django==3.0.4\n")

    result = check(history, f"django=={pin}\n")

    assert not any(c.verified for c in result.checks)
    assert result.events == ()


@pytest.mark.parametrize("pin", ["3.0.5.post1", "3.0.5+local"])
def test_a_post_or_local_build_of_the_fixed_release_is_still_a_fix(pin):
    result = check(log_run([], "django==3.0.4\n"), f"django=={pin}\n")

    assert all(c.verified for c in result.checks)


def test_an_advisory_that_has_left_the_data_does_not_count_as_a_fix():
    history = log_run([], "django==3.0.4\nflask==1.2\n")
    other = affected_entry("PyPI", "flask", ("ECOSYSTEM", events("1.0", "1.5")))
    gone = data_of([advisory("GHSA-zzzz-zzzz-zzzz", other, vector=V3_HIGH)], as_of=LATER)

    result = verify(history, "shop", requirements.parse("flask==1.5\n"), gone, KNOWN)

    flask = [c for c in result.checks if c.key.package == "flask"]
    assert flask and not flask[0].verified
    assert "no longer in the data" in flask[0].reason


def last_affected_only(pin):
    world = ("GHSA-aaaa-aaaa-aaaa", "3.0", None, "3.0.4")
    history = log_run([], "django==3.0.2\n", data=django_world(world))
    return verify(
        history,
        "shop",
        requirements.parse(f"django=={pin}\n"),
        django_world(world, as_of=LATER),
        KNOWN,
    )


def test_a_range_with_only_a_last_affected_version_is_closed_by_a_pin_above_it():
    result = last_affected_only("3.0.5")

    check_ = result.checks[0]
    assert check_.verified and check_.fixed_in is None and check_.last_affected == "3.0.4"
    assert result.events[0].detail["last_affected"] == "3.0.4"
    assert "above the last affected version 3.0.4" in result.to_text()


@pytest.mark.parametrize("pin", ["3.0.4", "3.0.4.post1", "3.0.4+local", "3.0.3"])
def test_a_pin_at_or_below_the_last_affected_release_or_a_post_build_of_it_is_not_a_fix(pin):
    result = last_affected_only(pin)

    assert not result.checks[0].verified


def test_a_package_with_an_advisory_the_store_could_not_keep_is_never_verified():
    data = log_world(as_of=LATER)
    data.unreadable = type(data.unreadable)(
        data.unreadable.snapshot_id, {("PyPI", "django"): 1}, data.unreadable.shas
    )

    result = check(logged(), FIXED, data=data)

    assert {c.key.package for c in result.checks if c.verified} == {"flask"}
    assert all("no readable ranges" in c.reason for c in result.checks if c.key.package == "django")


def test_a_clock_earlier_than_the_finding_was_opened_verifies_nothing():
    early = log_world(as_of=datetime(2026, 12, 1, tzinfo=UTC))

    result = check(logged(), FIXED, data=early)

    assert result.events == () and not any(c.verified for c in result.checks)
    assert all("earlier than the finding's latest event" in c.reason for c in result.checks)


def test_a_clock_between_the_opening_and_a_later_decision_verifies_nothing():
    history = [
        replace(e, ts="2026-12-22T12:00:00+00:00") if e.event == "decided" else e for e in logged()
    ]

    result = check(history, FIXED, data=log_world(as_of=datetime(2026, 12, 21, tzinfo=UTC)))

    assert result.events == () and not any(c.verified for c in result.checks)


def test_a_log_with_decisions_that_name_no_snapshot_fails_each_finding_with_that_reason():
    stripped = [
        Event(**{**vars(e), "detail": {k: v for k, v in e.detail.items() if k != "snapshot_id"}})
        for e in logged()
    ]

    result = check(stripped, FIXED)

    assert result.events == () and result.failed
    assert all("names no snapshot" in c.reason for c in result.checks)


def test_a_pruned_snapshot_named_only_by_a_closed_finding_or_an_old_decision_blocks_nothing():
    history = logged()
    history += check(history, "django==3.0.4\nflask==1.5\n").events  # flask closes
    gone = lambda e: replace(e, detail={**e.detail, "snapshot_id": "gone00gone00"})  # noqa: E731
    history = [gone(e) if e.event == "verified" else e for e in history]
    early = next(e for e in history if e.event == "decided" and e.package == "django")
    history = [gone(early), *history]  # an older decision of django, on a pruned snapshot

    result = check(history, "django==3.0.5\nflask==1.5\n")

    assert {c.key.package for c in result.checks if c.verified} == {"django"}


def test_every_event_id_stays_distinct_when_a_finding_is_reopened_and_verified_on_one_clock():
    history = logged()
    history += check(history, FIXED).events
    data = log_world(as_of=LATER)
    history += new_events(
        history, "shop", triage(requirements.parse("django==3.0.4\n"), OPEN_PROJECT, data), data
    )
    history += check(history, FIXED).events

    assert len({e.event_id for e in history}) == len(history)
    assert [e.event for e in history].count("verified") == 5


def test_option_lines_that_were_not_followed_are_counted_and_said():
    result = check(logged(), "-r base.txt\n" + FIXED)

    assert result.not_followed == 1
    assert "1 option lines in the file" in result.to_text()
    assert result.to_json()["option_lines_not_followed"] == 1


@pytest.mark.parametrize("extra", ["-r base.txt\n", "aiohttp==latest\n"])
def test_a_file_with_an_include_or_a_line_it_cannot_read_closes_nothing(extra):
    result = check(logged(), extra + FIXED)

    assert result.events == () and result.failed
    assert all("cannot read or follow" in c.reason for c in result.checks)


@pytest.mark.parametrize(
    "extra", ["--index-url https://example.org/simple\n", "-c cons.txt\n", "-e .\n"]
)
def test_an_index_a_constraint_or_an_editable_line_does_not_stop_a_close(extra):
    result = check(logged(), extra + FIXED)

    assert all(c.verified for c in result.checks)


def test_the_text_says_already_verified_findings_are_not_checked_again():
    history = logged()
    history += check(history, FIXED).events

    text = check(history, FIXED).to_text()

    assert "Already verified: 3" in text and "reopens" in text


def test_a_revised_advisory_that_no_longer_covers_the_old_pin_is_not_a_fix():
    revised = django_world(
        ("GHSA-aaaa-aaaa-aaaa", "3.1", "3.2", None),
        ("GHSA-bbbb-bbbb-bbbb", "3.0", "3.0.5", None),
        as_of=LATER,
    )

    result = verify(
        log_run([], "django==3.0.4\n"),
        "shop",
        requirements.parse("django==3.0.5\n"),
        revised,
        KNOWN,
    )

    state = {c.key.advisory_id: c for c in result.checks}
    assert not state["GHSA-aaaa-aaaa-aaaa"].verified
    assert "3.0.4 is no longer covered by the advisory" in state["GHSA-aaaa-aaaa-aaaa"].reason
    assert state["GHSA-bbbb-bbbb-bbbb"].verified


def test_an_old_pin_in_the_log_that_is_not_a_version_leaves_the_finding_open_with_a_reason():
    history = [replace(e, version="latest") if e.package == "flask" else e for e in logged()]

    result = check(history, FIXED)

    flask = next(c for c in result.checks if c.key.package == "flask")
    assert not flask.verified and "not a version" in flask.reason


def test_an_old_pin_that_cannot_be_judged_is_not_reported_as_no_longer_covered():
    history = [
        replace(e, version="3.0.5rc1") if e.package == "django" else e
        for e in logged("django==3.0.4\n")
    ]

    result = check(history, "django==3.0.6\n")

    reasons = [c.reason for c in result.checks if not c.verified]
    assert reasons and all("cannot be judged" in r for r in reasons)
    assert not any("no longer covered" in r for r in reasons)


def test_a_log_with_only_cannot_tell_findings_has_nothing_to_check_and_is_not_a_refusal():
    history = log_run([], "aiohttp>=1\n")

    result = check(history, "aiohttp>=1\n")

    assert result.checks == () and result.events == () and not result.failed
    assert [u.name for u in result.not_checkable] == ["aiohttp"]
    assert "made on ." not in result.to_text()


def test_a_package_name_or_advisory_id_from_the_log_is_shown_escaped():
    result = check(logged(), FIXED)
    odd = replace(
        result.checks[0],
        key=result.checks[0].key._replace(package="dj\x1b[2Jango", advisory_id="GHSA-\x07bell"),
    )

    shown = replace(result, checks=(odd, *result.checks[1:])).to_text()

    assert "\x1b" not in shown and "\x07" not in shown
    assert "dj\\x1b[2Jango" in shown and "GHSA-\\x07bell" in shown


def test_a_snapshot_id_from_the_log_is_shown_escaped_in_the_reason():
    odd = [
        replace(e, detail={**e.detail, "snapshot_id": "x\x1b[2J"}) if e.event == "decided" else e
        for e in logged()
    ]

    shown = check(odd, FIXED).to_text()

    assert "\x1b" not in shown and "x\\x1b[2J" in shown


def test_the_text_does_not_say_nothing_is_open_when_only_cannot_tell_findings_are():
    text = check(log_run([], "aiohttp>=1\n"), "aiohttp>=1\n").to_text()

    assert "No open finding with an advisory to check." in text
    assert "Not checkable (1)" in text


def unreadable_world(as_of=NOW):
    odd = affected_entry("PyPI", "django", ("ECOSYSTEM", events("3.0.x", "3.1")))
    return log_world(as_of=as_of, extra=[advisory("GHSA-hhhh-hhhh-hhhh", odd, vector=V3_HIGH)])


def test_a_finding_opened_for_one_unreadable_advisory_is_not_checked_and_blocks_the_package():
    history = log_run([], "django==3.0.4\n", data=unreadable_world())

    result = check(history, "django==3.0.5\n", data=unreadable_world(LATER))

    assert "GHSA-hhhh-hhhh-hhhh" not in {c.key.advisory_id for c in result.checks}
    assert [u.name for u in result.not_checkable] == ["django"]
    assert result.failed and len(result.checks) == 2  # the two readable ones cannot close either
    assert all("GHSA-hhhh-hhhh-hhhh" in c.reason for c in result.checks)


def test_a_log_holding_only_findings_opened_for_unreadable_advisories_is_not_a_refusal():
    history = [
        e
        for e in log_run([], "django==3.0.4\n", data=unreadable_world())
        if e.advisory_id == "GHSA-hhhh-hhhh-hhhh"
    ]

    result = check(history, "django==3.0.5\n", data=unreadable_world(LATER))

    assert result.checks == () and not result.failed
    assert len(result.not_checkable) == 1


def test_a_finding_opened_as_cannot_tell_is_checked_once_its_advisory_can_be_read():
    unreadable = unreadable_world()
    history = log_run([], "django==3.0.4\n", data=unreadable)
    fixed_advisory = affected_entry("PyPI", "django", ("ECOSYSTEM", events("3.0", "3.1")))
    readable = log_world(extra=[advisory("GHSA-hhhh-hhhh-hhhh", fixed_advisory, vector=V3_HIGH)])
    history += log_run(history, "django==3.0.4\n", data=readable)

    later = log_world(
        as_of=LATER, extra=[advisory("GHSA-hhhh-hhhh-hhhh", fixed_advisory, vector=V3_HIGH)]
    )
    result = check(history, "django==3.1\n", data=later)

    assert result.not_checkable == ()
    assert {c.key.advisory_id for c in result.checks if c.verified} == {
        "GHSA-aaaa-aaaa-aaaa",
        "GHSA-bbbb-bbbb-bbbb",
        "GHSA-hhhh-hhhh-hhhh",
    }


def test_the_old_pin_is_the_one_the_latest_decision_judged_and_not_the_one_the_finding_opened_at():
    history = log_run([], "django==2.1\n", data=two_branches())
    history += log_run(history, "django==3.0.1\n", data=two_branches())

    gap = verify(
        history, "shop", requirements.parse("django==2.3\n"), two_branches(LATER), KNOWN
    )  # clear of both ranges, above the first fix, below the second
    fixed = verify(
        history, "shop", requirements.parse("django==3.0.5\n"), two_branches(LATER), KNOWN
    )

    assert not gap.checks[0].verified and "below the fix 3.0.5" in gap.checks[0].reason
    assert fixed.checks[0].verified
    assert fixed.events[0].detail["old_pin"] == "3.0.1"
    assert fixed.events[0].detail["fixed_in"] == "3.0.5"


def test_a_decision_with_no_pin_does_not_wipe_out_the_pin_the_finding_opened_at():
    history = [replace(e, version=None) if e.event == "decided" else e for e in logged()]

    result = check(history, FIXED)

    assert all(c.old_pin for c in result.checks) and all(c.verified for c in result.checks)


def test_a_last_affected_bound_in_a_range_that_is_not_an_ecosystem_range_is_never_compared():
    entry = affected_entry("PyPI", "django", ("SEMVER", events("3.0.0", None, "3.0.4")))
    world = data_of([advisory("GHSA-aaaa-aaaa-aaaa", entry, vector=V3_HIGH)])
    history = log_run([], "django==3.0.2\n", data=world)

    result = verify(
        history,
        "shop",
        requirements.parse("django==3.1.0\n"),
        data_of([advisory("GHSA-aaaa-aaaa-aaaa", entry, vector=V3_HIGH)], as_of=LATER),
        KNOWN,
    )

    assert not result.checks[0].verified
    assert "not an ecosystem range" in result.checks[0].reason


def test_a_failed_check_still_reports_the_last_affected_version_it_compared_with():
    result = last_affected_only("2.9")  # outside the range, but not above its last affected version

    check_ = result.checks[0]
    assert not check_.verified and check_.last_affected == "3.0.4"
    assert result.to_json()["not_verified"][0]["last_affected"] == "3.0.4"


def run_on(date, snapshot_id="new111new111", project="shop"):
    data = log_world()
    data.snapshot = SnapshotInfo(snapshot_id, date, newest=True)
    return snapshot_events([], project, data)


def test_a_snapshot_older_than_a_logged_run_is_refused_though_no_decision_names_the_newer_one():
    history = logged() + run_on("2026-12-24")  # that run changed no decision, so only it records B

    with pytest.raises(VerifyError, match="older than the snapshot 2026-12-24"):
        check(history, FIXED)


def test_a_run_on_a_newer_snapshot_then_a_run_on_an_older_one_still_refuses_the_older():
    history = logged() + run_on("2026-12-24", "bbb111bbb111") + run_on("2026-12-19", "aaa111aaa111")

    with pytest.raises(VerifyError, match="older than the snapshot 2026-12-24"):
        check(history, FIXED)


def test_a_snapshot_of_the_same_date_as_the_newest_logged_run_is_allowed():
    result = check(logged() + run_on("2026-12-19"), FIXED)

    assert all(c.verified for c in result.checks)


def test_another_projects_run_on_a_newer_snapshot_does_not_block_this_project():
    result = check(logged() + run_on("2026-12-24", project="other"), FIXED)

    assert all(c.verified for c in result.checks)


def test_a_verified_event_on_a_newer_snapshot_also_raises_the_floor():
    history = logged()
    closed = check(history, FIXED).events
    later = [replace(e, detail={**e.detail, "snapshot_date": "2026-12-24"}) for e in closed]

    with pytest.raises(VerifyError, match="older than the snapshot 2026-12-24"):
        check([*history, *later], FIXED)


def test_a_log_holding_only_run_events_for_the_project_is_still_a_log_with_no_findings():
    with pytest.raises(VerifyError, match="no findings for the project 'shop'"):
        check(run_on("2026-12-19"), FIXED)

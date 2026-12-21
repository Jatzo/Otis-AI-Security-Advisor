"""What a run adds to the log: a finding opens once, a decision is written again only when it
changes, and a verified finding that turns up affected again is reopened."""

from datetime import timedelta

from triage_world import INTERNAL_PROJECT, NOW, STAMP, log_run, log_world

from advisor.triage.data import SnapshotInfo
from advisor.triage.events import snapshot_events
from advisor.triage.log import SCHEMA_VERSION, Event, append, event_id, read


def kinds(found):
    return [(e.event, e.package, e.advisory_id) for e in found]


def test_a_first_run_opens_every_finding_and_records_one_decision_for_each():
    found = log_run([])

    assert sorted(kinds(found)) == sorted(
        [
            ("opened", p, a)
            for p, a in (
                ("django", "GHSA-aaaa-aaaa-aaaa"),
                ("django", "GHSA-bbbb-bbbb-bbbb"),
                ("flask", "GHSA-cccc-cccc-cccc"),
            )
        ]
        + [
            ("decided", p, a)
            for p, a in (
                ("django", "GHSA-aaaa-aaaa-aaaa"),
                ("django", "GHSA-bbbb-bbbb-bbbb"),
                ("flask", "GHSA-cccc-cccc-cccc"),
            )
        ]
    )


def test_a_repeat_run_adds_nothing_because_opened_and_decided_are_already_there():
    first = log_run([])

    assert log_run(first) == []


def test_a_repeat_run_on_a_later_clock_adds_nothing_either():
    first = log_run([])
    later = log_world(as_of=NOW + timedelta(days=3))

    assert log_run(first, data=later) == []


def test_a_changed_decision_adds_a_decided_event_and_nothing_else():
    first = log_run([])

    again = log_run(first, project=INTERNAL_PROJECT)

    assert {e.event for e in again} == {"decided"}
    assert len(again) == 3


def test_the_opened_event_carries_the_dates_and_leaves_the_patch_date_empty():
    opened = next(e for e in log_run([]) if e.event == "opened")

    assert opened.detail["disclosed_at"]
    assert opened.detail["first_seen_at"] == NOW.isoformat()
    assert opened.detail["patch_available_at"] is None
    assert opened.detail["kind"] == "finding"


def test_the_decided_event_carries_the_inputs_the_rule_and_the_table_version():
    decided = next(e for e in log_run([]) if e.event == "decided")

    assert decided.detail["rule"] in {"R1", "R2", "R3", "R4"}
    assert decided.detail["table_version"]
    assert decided.detail["snapshot_id"]
    assert decided.detail["inputs"]["exposure"] == "open"
    assert "kev" in decided.detail["source_ages_hours"]


def test_a_cannot_tell_dependency_opens_an_event_so_it_stays_in_the_metric():
    found = log_run([], text="flask>=1.0\n")

    assert kinds(found) == [("opened", "flask", "")]
    assert found[0].detail["kind"] == "cannot_tell"
    assert found[0].detail["disclosed_at"] is None


def test_a_line_that_cannot_be_read_opens_nothing_because_it_has_no_package():
    found = log_run([], text="aiohttp==latest\nflask==9.9\n")

    assert found == []


def test_two_advisories_with_no_cve_do_not_share_an_event_id():
    first, second = (e for e in log_run([]) if e.event == "opened" and e.package == "django")

    assert first.event_id != second.event_id


def test_the_event_id_depends_on_project_package_advisory_and_event_type():
    base = event_id("shop", "django", "GHSA-aaaa-aaaa-aaaa", "opened", STAMP)

    assert base == event_id("shop", "django", "GHSA-aaaa-aaaa-aaaa", "opened", STAMP)
    assert base != event_id("blog", "django", "GHSA-aaaa-aaaa-aaaa", "opened", STAMP)
    assert base != event_id("shop", "flask", "GHSA-aaaa-aaaa-aaaa", "opened", STAMP)
    assert base != event_id("shop", "django", "GHSA-bbbb-bbbb-bbbb", "opened", STAMP)
    assert base != event_id("shop", "django", "GHSA-aaaa-aaaa-aaaa", "decided", STAMP)


def test_another_project_with_the_same_dependency_opens_its_own_events():
    first = log_run([], name="shop")

    assert len(log_run(first, name="blog")) == len(first)


def test_a_verified_finding_that_is_affected_again_is_reopened():
    first = log_run([])
    verified = Event(
        SCHEMA_VERSION,
        event_id("shop", "flask", "GHSA-cccc-cccc-cccc", "verified", STAMP),
        (NOW + timedelta(days=1)).isoformat(),
        "verified",
        "shop",
        "flask",
        "1.5",
        "GHSA-cccc-cccc-cccc",
        (),
        {"level": "lockfile"},
    )

    again = log_run([*first, verified], text="flask==1.2\n")

    assert [e.event for e in again] == ["reopened"]
    assert again[0].advisory_id == "GHSA-cccc-cccc-cccc"


def test_the_same_decision_event_on_two_runs_gets_two_ids_so_no_history_is_lost_on_dedupe():
    first = log_run([])
    later = log_world(as_of=NOW + timedelta(days=1))
    changed = log_run(first, project=INTERNAL_PROJECT, data=later)

    before = {e.event_id for e in first if e.event == "decided"}
    after = {e.event_id for e in changed if e.event == "decided"}

    assert before.isdisjoint(after)


def test_a_published_time_with_no_zone_is_written_as_utc_so_the_log_can_always_be_read(tmp_path):
    data = log_world()
    data.db.execute(
        "UPDATE records SET published = '2021-04-12' WHERE record_id = 'GHSA-aaaa-aaaa-aaaa'"
    )
    found = log_run([], data=data)

    opened = next(
        e for e in found if e.event == "opened" and e.advisory_id == "GHSA-aaaa-aaaa-aaaa"
    )
    append(tmp_path / "triage.jsonl", [opened])

    assert read(tmp_path / "triage.jsonl")[0].detail["disclosed_at"] == "2021-04-12T00:00:00+00:00"


def test_a_second_decision_on_a_pinned_clock_still_gets_its_own_event_id():
    first = log_run([])
    again = log_run(first, project=INTERNAL_PROJECT)

    old = {e.event_id for e in first if e.event == "decided"}
    new = {e.event_id for e in again if e.event == "decided"}

    assert new and old.isdisjoint(new)


def newer_world(date="2026-12-24", snapshot_id="new111new111"):
    data = log_world()
    data.snapshot = SnapshotInfo(snapshot_id, date, newest=True)
    return data


def test_a_run_records_its_snapshot_once_and_a_repeat_on_the_same_snapshot_records_nothing():
    data = log_world()

    first = snapshot_events([], "shop", data)

    assert [(e.event, e.package, e.advisory_id, e.version, e.cves) for e in first] == [
        ("run", "", "", None, ())
    ]
    assert first[0].detail == {
        "snapshot_id": data.snapshot.id,
        "snapshot_date": data.snapshot.date,
        "newest": True,
    }
    assert snapshot_events(first, "shop", data) == []


def test_a_second_snapshot_on_the_same_clock_is_recorded_under_its_own_event_id():
    first = snapshot_events([], "shop", log_world())

    second = snapshot_events(first, "shop", newer_world())

    assert len(second) == 1 and second[0].ts == first[0].ts
    assert second[0].event_id != first[0].event_id


def test_another_projects_run_does_not_count_as_this_projects():
    other = snapshot_events([], "other", log_world())

    assert len(snapshot_events(other, "shop", log_world())) == 1


def test_a_run_event_has_no_effect_on_what_a_run_adds_for_its_findings():
    with_run = snapshot_events([], "shop", log_world())

    assert log_run(with_run) == log_run([])

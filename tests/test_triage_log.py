"""The log: append-only JSON lines, one finding opened once, a decision recorded when it changes,
and a verified finding that turns up affected again reopened."""

import json
from datetime import timedelta

import pytest
from triage_world import (
    NOW,
    V3_CRITICAL,
    V3_HIGH,
    advisory,
    affected_entry,
    data_of,
    events,
)

from advisor.triage import requirements
from advisor.triage.findings import triage
from advisor.triage.log import (
    SCHEMA_VERSION,
    Event,
    LogError,
    append,
    event_id,
    new_events,
    read,
)
from advisor.triage.project import parse

OPEN = parse('exposure = "open"\nimportance = "normal"\n')
STAMP = "2026-12-19T12:00:00+00:00"
INTERNAL = parse('exposure = "internal"\nimportance = "normal"\n')


def world(as_of=NOW):
    django = affected_entry("PyPI", "django", ("ECOSYSTEM", events("3.0", "3.0.5")))
    flask = affected_entry("PyPI", "flask", ("ECOSYSTEM", events("1.0", "1.5")))
    records = [
        advisory("GHSA-aaaa-aaaa-aaaa", django, vector=V3_HIGH),
        advisory("GHSA-bbbb-bbbb-bbbb", django, vector=V3_CRITICAL),
        advisory("GHSA-cccc-cccc-cccc", flask, vector=V3_HIGH),
    ]
    return data_of(records, as_of=as_of)


def run(history, text="django==3.0.4\nflask==1.2\n", project=OPEN, data=None, name="shop"):
    data = data or world()
    outcome = triage(requirements.parse(text), project, data)
    return new_events(history, name, outcome, data)


def kinds(found):
    return [(e.event, e.package, e.advisory_id) for e in found]


def test_a_first_run_opens_every_finding_and_records_one_decision_for_each():
    found = run([])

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
    first = run([])

    assert run(first) == []


def test_a_repeat_run_on_a_later_clock_adds_nothing_either():
    first = run([])
    later = world(as_of=NOW + timedelta(days=3))

    assert run(first, data=later) == []


def test_a_changed_decision_adds_a_decided_event_and_nothing_else():
    first = run([])

    again = run(first, project=INTERNAL)

    assert {e.event for e in again} == {"decided"}
    assert len(again) == 3


def test_the_opened_event_carries_the_dates_and_leaves_the_patch_date_empty():
    opened = next(e for e in run([]) if e.event == "opened")

    assert opened.detail["disclosed_at"]
    assert opened.detail["first_seen_at"] == NOW.isoformat()
    assert opened.detail["patch_available_at"] is None
    assert opened.detail["kind"] == "finding"


def test_the_decided_event_carries_the_inputs_the_rule_and_the_table_version():
    decided = next(e for e in run([]) if e.event == "decided")

    assert decided.detail["rule"] in {"R1", "R2", "R3", "R4"}
    assert decided.detail["table_version"]
    assert decided.detail["snapshot_id"]
    assert decided.detail["inputs"]["exposure"] == "open"
    assert "kev" in decided.detail["source_ages_hours"]


def test_a_cannot_tell_dependency_opens_an_event_so_it_stays_in_the_metric():
    found = run([], text="flask>=1.0\n")

    assert kinds(found) == [("opened", "flask", "")]
    assert found[0].detail["kind"] == "cannot_tell"
    assert found[0].detail["disclosed_at"] is None


def test_a_line_that_cannot_be_read_opens_nothing_because_it_has_no_package():
    found = run([], text="aiohttp==latest\nflask==9.9\n")

    assert found == []


def test_two_advisories_with_no_cve_do_not_share_an_event_id():
    first, second = (e for e in run([]) if e.event == "opened" and e.package == "django")

    assert first.event_id != second.event_id


def test_the_event_id_depends_on_project_package_advisory_and_event_type():
    base = event_id("shop", "django", "GHSA-aaaa-aaaa-aaaa", "opened", STAMP)

    assert base == event_id("shop", "django", "GHSA-aaaa-aaaa-aaaa", "opened", STAMP)
    assert base != event_id("blog", "django", "GHSA-aaaa-aaaa-aaaa", "opened", STAMP)
    assert base != event_id("shop", "flask", "GHSA-aaaa-aaaa-aaaa", "opened", STAMP)
    assert base != event_id("shop", "django", "GHSA-bbbb-bbbb-bbbb", "opened", STAMP)
    assert base != event_id("shop", "django", "GHSA-aaaa-aaaa-aaaa", "decided", STAMP)


def test_another_project_with_the_same_dependency_opens_its_own_events():
    first = run([], name="shop")

    assert len(run(first, name="blog")) == len(first)


def test_a_verified_finding_that_is_affected_again_is_reopened():
    first = run([])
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

    again = run([*first, verified], text="flask==1.2\n")

    assert [e.event for e in again] == ["reopened"]
    assert again[0].advisory_id == "GHSA-cccc-cccc-cccc"


def test_events_survive_a_round_trip_through_the_file(tmp_path):
    path = tmp_path / "triage.jsonl"
    found = run([])

    append(path, found)

    assert read(path) == found


def test_appending_twice_keeps_the_first_lines_and_ends_every_line_with_a_newline(tmp_path):
    path = tmp_path / "triage.jsonl"
    found = run([])

    append(path, found[:2])
    append(path, found[2:])

    assert read(path) == found
    text = path.read_text("utf-8")
    assert text.endswith("\n")
    assert all(json.loads(line)["schema_version"] == SCHEMA_VERSION for line in text.splitlines())


def test_a_log_that_is_not_there_yet_reads_as_empty(tmp_path):
    assert read(tmp_path / "none.jsonl") == []


def test_a_line_that_is_not_json_is_refused_and_named(tmp_path):
    path = tmp_path / "triage.jsonl"
    append(path, run([])[:1])
    with path.open("a", encoding="utf-8") as handle:
        handle.write("{not json\n")

    with pytest.raises(LogError, match="line 2"):
        read(path)


def test_a_log_from_a_newer_schema_is_refused_and_not_guessed_at(tmp_path):
    path = tmp_path / "triage.jsonl"
    line = json.loads(json.dumps({"schema_version": SCHEMA_VERSION + 1}))
    path.write_text(json.dumps(line) + "\n", encoding="utf-8")

    with pytest.raises(LogError, match="schema"):
        read(path)


def test_a_line_with_a_missing_field_or_an_unknown_event_is_refused(tmp_path):
    path = tmp_path / "triage.jsonl"
    good = run([])[0].to_json()
    path.write_text(json.dumps({**good, "event": "closed"}) + "\n", encoding="utf-8")
    with pytest.raises(LogError, match="event"):
        read(path)
    del good["package"]
    path.write_text(json.dumps(good) + "\n", encoding="utf-8")
    with pytest.raises(LogError, match="package"):
        read(path)


def test_a_time_without_a_zone_is_refused(tmp_path):
    path = tmp_path / "triage.jsonl"
    good = run([])[0].to_json()
    path.write_text(json.dumps({**good, "ts": "2026-12-19T12:00:00"}) + "\n", encoding="utf-8")

    with pytest.raises(LogError, match="time zone"):
        read(path)


def test_the_same_decision_event_on_two_runs_gets_two_ids_so_no_history_is_lost_on_dedupe():
    first = run([])
    changed = run(first, project=INTERNAL, data=world(as_of=NOW + timedelta(days=1)))

    before = {e.event_id for e in first if e.event == "decided"}
    after = {e.event_id for e in changed if e.event == "decided"}

    assert before.isdisjoint(after)


def test_a_published_time_with_no_zone_is_written_as_utc_so_the_log_can_always_be_read(tmp_path):
    data = world()
    data.db.execute(
        "UPDATE records SET published = '2021-04-12' WHERE record_id = 'GHSA-aaaa-aaaa-aaaa'"
    )
    found = run([], data=data)

    opened = next(
        e for e in found if e.event == "opened" and e.advisory_id == "GHSA-aaaa-aaaa-aaaa"
    )
    append(tmp_path / "triage.jsonl", [opened])

    assert read(tmp_path / "triage.jsonl")[0].detail["disclosed_at"] == "2021-04-12T00:00:00+00:00"


def test_a_decided_line_with_no_inputs_is_refused_and_not_a_crash(tmp_path):
    path = tmp_path / "triage.jsonl"
    good = next(e for e in run([]) if e.event == "decided").to_json()
    path.write_text(json.dumps({**good, "detail": {}}) + "\n", encoding="utf-8")

    with pytest.raises(LogError, match="decided"):
        read(path)


@pytest.mark.parametrize(
    ("event", "change", "word"),
    [
        (
            "decided",
            {"detail": {"rule": "R1", "decision": "Act", "table_version": "x", "inputs": []}},
            "inputs",
        ),
        ("opened", {"detail": {"disclosed_at": "yesterday"}}, "disclosed_at"),
        ("opened", {"detail": {"disclosed_at": "2026-01-01T00:00:00"}}, "disclosed_at"),
        ("opened", {"cves": [1]}, "cves"),
        ("opened", {"version": 5}, "version"),
    ],
)
def test_a_line_with_a_field_the_tool_reads_that_is_the_wrong_shape_is_refused_and_named(
    tmp_path, event, change, word
):
    path = tmp_path / "triage.jsonl"
    good = next(e for e in run([]) if e.event == event).to_json()
    path.write_text(json.dumps({**good, **change}) + "\n", encoding="utf-8")

    with pytest.raises(LogError, match=word):
        read(path)

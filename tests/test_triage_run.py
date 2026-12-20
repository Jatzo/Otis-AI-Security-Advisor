"""A whole run on a small store: the ranking, the sections, and the report, as data and as text."""

import json
from datetime import UTC, datetime

from triage_world import (
    INFO,
    NOW,
    V3_CRITICAL,
    V3_HIGH,
    advisory,
    affected_entry,
    data_of,
    events,
    log_world,
    quality_of,
)

from advisor import store
from advisor.triage import requirements
from advisor.triage.data import SnapshotInfo, TriageData
from advisor.triage.findings import EXPLOITATION_ORDER, ORDER, triage
from advisor.triage.project import parse
from advisor.triage.report import SCHEMA_VERSION, build_report, render_text

KEV = [{"cve": "CVE-2026-0001", "dateAdded": "2026-12-10", "vendorProject": "v", "product": "p"}]


def make_data(**fetched):
    django = affected_entry("PyPI", "django", ("ECOSYSTEM", events("3.0", "3.0.5")))
    flask = affected_entry("PyPI", "flask", ("ECOSYSTEM", events("1.0", "1.5")))
    requests = affected_entry("PyPI", "requests", ("ECOSYSTEM", events("2.0", "2.5")))
    jinja = affected_entry("PyPI", "jinja2", ("ECOSYSTEM", events("1.0", "2.0")))
    records = [
        advisory("GHSA-mmmm-mmmm-mmmm", django, cves=("CVE-2026-0001",), vector=V3_HIGH),
        advisory("GHSA-ffff-ffff-ffff", flask, vector=V3_CRITICAL),
        advisory("GHSA-gggg-gggg-gggg", requests, cves=("CVE-2026-0003",), vector=V3_HIGH),
        advisory("GHSA-jjjj-jjjj-jjjj", jinja, vector=V3_HIGH),
    ]
    return data_of(records, kev=KEV, fetched=fetched or None)


TEXT = (
    "django==3.0.4\n"
    "flask==1.2\n"
    "requests==2.3\n"
    "numpy==1.26.4\n"
    "express==4.17.1\n"
    "urllib3>=1.0\n"
    "pyyaml==5.1\n"
    "jinja2==2.5\n"
    "-r base.txt\n"
)
OPEN = parse('exposure = "open"\nimportance = "normal"\n')


GROUPED = "django==3.0.4\nflask==1.2\n"


def report_of(found, data, text=TEXT):
    return build_report(found, data, OPEN, requirements.parse(text))


def outcome(project=OPEN, text=TEXT, data=None):
    return triage(requirements.parse(text), project, data or make_data())


def test_findings_are_ranked_act_first_then_attend_then_track():
    found = outcome().findings

    assert [(f.package, f.decision.decision) for f in found] == [
        ("flask", "Act"),
        ("django", "Attend"),
        ("requests", "Track*"),
    ]


def test_every_dependency_lands_in_exactly_one_section_and_none_is_dropped():
    result = outcome()
    seen = (
        {f.line for f in result.findings}
        | {c.line for c in result.cannot_tell}
        | {n.line for n in result.not_affected}
        | {n.line for n in result.not_covered}
    )

    assert seen == {1, 2, 3, 4, 5, 6, 7, 8}  # line 9 is the -r option, which is a note


def test_the_sections_say_why():
    result = outcome()
    reasons = {
        i.name: i.reason for i in [*result.not_covered, *result.cannot_tell, *result.not_affected]
    }

    assert "not in the corpus" in reasons["numpy"]
    assert "npm" in reasons["express"]
    assert "range" in reasons["urllib3"]
    assert "no advisories" in reasons["pyyaml"]
    assert "GitHub-reviewed advisory in snapshot 2026-12-19" in reasons["jinja2"]


def test_an_unread_advisory_for_an_affected_package_is_listed_as_cannot_tell_beside_the_finding():
    unreadable = affected_entry("PyPI", "django", ("ECOSYSTEM", events("3.0.x", "3.1")))
    data = make_data()
    store.load_ghsa(data.db, advisory("GHSA-hhhh-hhhh-hhhh", unreadable), "0" * 64)
    data = TriageData(data.db, data.snapshot, NOW, unreadable=quality_of(data.db))

    result = outcome(data=data)

    assert any(f.package == "django" for f in result.findings)
    assert any(
        c.name == "django" and c.advisory_id == "GHSA-hhhh-hhhh-hhhh" for c in result.cannot_tell
    )


def test_the_report_has_the_banner_the_sections_and_a_schema_version():
    data = make_data()
    report = report_of(outcome(data=data), data)

    as_json = report.to_json()
    assert as_json["schema_version"] == SCHEMA_VERSION
    assert as_json["banner"]["direct_pins_only"].startswith("Direct pins only")
    assert as_json["banner"]["snapshot"] == {"id": INFO.id, "date": INFO.date}
    assert {
        "findings",
        "cannot_tell",
        "not_affected",
        "not_covered",
        "not_followed",
        "conflicts",
    } <= set(as_json)
    json.dumps(as_json)  # it is plain data


def test_the_text_report_says_the_data_is_direct_pins_only_and_what_not_affected_means():
    data = make_data()

    text = render_text(report_of(outcome(data=data), data))

    assert "Direct pins only" in text and "2026-12-19" in text
    assert "markers are not evaluated" in text
    assert "does not mean the version is safe" in text
    assert "Act" in text and "flask" in text


def test_a_banner_line_is_carried_into_the_report():
    data = make_data()
    data.snapshot = SnapshotInfo(INFO.id, INFO.date, newest=False, fetched={})

    report = report_of(outcome(data=data), data)

    assert any("not the newest" in b for b in report.to_json()["banner"]["warnings"])


def test_without_the_quality_check_nothing_is_called_not_affected():
    data = make_data()
    unchecked = TriageData(data.db, data.snapshot, NOW, unreadable=None)

    result = outcome(data=unchecked)

    assert result.not_affected == ()
    assert any(c.name == "jinja2" and "not run" in c.reason for c in result.cannot_tell)
    seen = (
        {f.line for f in result.findings}
        | {c.line for c in result.cannot_tell}
        | {n.line for n in result.not_covered}
    )
    assert seen == {1, 2, 3, 4, 5, 6, 7, 8}  # nothing dropped when the check was not run


def test_the_clock_is_part_of_the_stored_inputs_so_the_same_run_gives_the_same_ranking_later():
    first = outcome().findings
    data = make_data()
    later = TriageData(
        data.db, data.snapshot, datetime(2027, 6, 1, tzinfo=UTC), unreadable=data.unreadable
    )

    assert [f.decision.inputs["as_of"] for f in first] != [
        f.decision.inputs["as_of"] for f in outcome(data=later).findings
    ]
    assert [f.decision.rule for f in first] == [
        f.decision.rule for f in outcome(data=later).findings
    ]


def test_a_kev_listed_finding_ranks_ahead_of_an_unexploited_one_in_the_same_tier_even_if_newer():
    data = make_data()
    # both flask (critical, no CVE) and django (kev) are open; make django critical and listed
    data.db.execute("UPDATE records SET cvss3_score = 9.8 WHERE record_id = 'GHSA-mmmm-mmmm-mmmm'")
    older = "UPDATE records SET published = '2020-01-01T00:00:00Z' WHERE record_id = ?"
    data.db.execute(older, ("GHSA-ffff-ffff-ffff",))

    found = outcome(data=data).findings

    acts = [f for f in found if f.decision.decision == "Act"]
    assert [f.package for f in acts] == [
        "django",
        "flask",
    ]  # exploited first, though flask is older


def test_a_line_that_cannot_be_read_is_shown_as_its_own_text_and_never_as_none():
    found = outcome(text="django==3.0.4\naiohttp==latest\n")

    shown = render_text(report_of(found, make_data(), "django==3.0.4\naiohttp==latest\n"))
    entry = next(e for e in found.cannot_tell if e.name is None)

    assert "None" not in shown
    assert "aiohttp==latest" in shown
    assert entry.raw == "aiohttp==latest"


def test_the_text_report_groups_findings_by_package_and_keeps_the_rank_numbers():
    data = log_world()
    found = outcome(text=GROUPED, data=data)

    text = render_text(report_of(found, data, GROUPED))
    lines = text.splitlines()

    heads = [line for line in lines if line.startswith(("django", "flask"))]
    assert heads == [
        "django 3.0.4 (line 1): 2 findings, worst Act (R1)",
        "flask 1.2 (line 2): 1 finding, worst Attend (R2)",
    ]
    shown = {
        line.split()[3].rstrip(","): line.split(".")[0].strip()
        for line in lines
        if line.startswith("  ") and "GHSA" in line
    }
    stored = {
        r["advisory_id"]: str(r["rank"])
        for r in report_of(found, data, GROUPED).to_json()["findings"]
    }
    assert shown == stored
    assert text.count("GHSA-aaaa-aaaa-aaaa") == 1


def test_the_json_report_stays_one_row_per_advisory():
    data = log_world()
    found = outcome(text=GROUPED, data=data)

    rows = report_of(found, data, GROUPED).to_json()["findings"]

    assert [r["advisory_id"] for r in rows] == [
        "GHSA-bbbb-bbbb-bbbb",
        "GHSA-aaaa-aaaa-aaaa",
        "GHSA-cccc-cccc-cccc",
    ]


def test_the_findings_come_in_the_order_the_decision_table_lists_its_rules():
    assert list(ORDER) == ["Act", "Attend", "Track*", "Track"]
    assert list(EXPLOITATION_ORDER) == ["active", "unknown", "none"]


def test_control_characters_from_the_requirements_file_are_shown_escaped_and_never_sent_raw():
    data = make_data()
    text = "django==3.0.4\n--extra-index-url https://x.example/\x1b[2Jgone\n"
    found = outcome(text=text, data=data)

    shown = render_text(report_of(found, data, text))

    assert "\x1b" not in shown
    assert "\\x1b[2Jgone" in shown


def test_the_unreadable_count_is_worded_as_advisory_and_package_pairs():
    data = make_data()
    data.unreadable = type(data.unreadable)(
        data.unreadable.snapshot_id, {("PyPI", "django"): 2}, data.unreadable.shas
    )

    warnings = report_of(outcome(data=data), data).banner["warnings"]

    assert any("2 advisory and package pairs" in w for w in warnings)


def test_unicode_controls_that_reorder_or_act_on_a_line_are_escaped_too():
    from advisor.triage.report import plain

    shown = plain("a\u009bb\u202ec\u2028d\u200be")

    assert shown == "a\\u009bb\\u202ec\\u2028d\\u200be"
    assert plain("django 3.0.4") == "django 3.0.4"


def test_a_character_beyond_the_basic_plane_is_escaped_with_all_its_digits():
    from advisor.triage.report import plain

    assert plain("a\U000e0001b") == "a\\U000e0001b"


def test_text_from_the_data_is_escaped_in_the_report_too_and_not_only_the_requirements_lines():
    from dataclasses import replace

    data = make_data()
    found = outcome(data=data)
    first = replace(found.findings[0], fixed_in="1.0\x1b[2J", advisory_id="GHSA-\x07bell")
    odd = replace(found, findings=(first, *found.findings[1:]))

    shown = render_text(report_of(odd, data))

    assert "\x1b" not in shown and "\x07" not in shown
    assert "\\x1b[2J" in shown and "GHSA-\\x07bell" in shown

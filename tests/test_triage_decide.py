"""The decision table. Every rule has a test, the order is tested, and a stored decision can be
rebuilt from its own inputs and give the same answer whenever it is replayed."""

from datetime import UTC, datetime

import pytest
from triage_world import (
    V3_CRITICAL,
    V3_HIGH,
    advisory,
    affected_entry,
    data_of,
    events,
    nvd_record,
)

from advisor.triage import decide as module
from advisor.triage.decide import RULES, TABLE_VERSION, apply_table, decide
from advisor.triage.project import parse

BASE = {
    "package": "django",
    "advisory_id": "GHSA-mmmm-mmmm-mmmm",
    "pin": "3.0.4",
    "exposure": "internal",
    "importance": "normal",
    "critical": "false",
    "exploitation": "none",
    "published": "2026-12-19T00:00:00Z",
    "as_of": "2026-12-19T12:00:00+00:00",
    "kev_fetched_at": "2026-12-19T09:00:00Z",
    "act_hours": "24",
    "attend_days": "7",
    "track_star_days": "30",
    "track_days": "90",
    "v4_only": "false",
    "score": "",
}


def table(**changes):
    return apply_table({**BASE, **changes})


@pytest.mark.parametrize(
    ("changes", "rule", "decision"),
    [
        ({"exposure": "open", "critical": "true"}, "R1", "Act"),
        ({"exposure": "open", "critical": "true", "exploitation": "active"}, "R1", "Act"),
        ({"exploitation": "active"}, "R2", "Attend"),
        ({"exposure": "open", "exploitation": "unknown"}, "R2", "Attend"),
        ({"exposure": "open"}, "R3", "Track*"),
        ({"critical": "true"}, "R3", "Track*"),
        ({"importance": "high"}, "R3", "Track*"),
        ({}, "R4", "Track"),
        ({"exploitation": "unknown"}, "R4", "Track"),
    ],
)
def test_each_rule_fires_for_its_own_case_and_names_itself(changes, rule, decision):
    found = table(**changes)

    assert (found.rule, found.decision) == (rule, decision)


def test_the_rules_are_in_order_so_a_critical_open_exploited_flaw_is_act_and_not_attend():
    assert [r.rule for r in RULES] == ["R1", "R2", "R3", "R4"]
    assert table(exposure="open", critical="true", exploitation="active").rule == "R1"


def test_unknown_exploitation_never_lowers_a_decision_below_what_none_would_give():
    order = ["Act", "Attend", "Track*", "Track"]
    for changes in ({}, {"exposure": "open"}, {"importance": "high"}, {"critical": "true"}):
        unknown = table(exploitation="unknown", **changes).decision
        none = table(exploitation="none", **changes).decision
        assert order.index(unknown) <= order.index(none), changes


def test_the_due_time_is_the_window_after_the_advisory_was_published():
    act = table(exposure="open", critical="true")
    attend = table(exploitation="active")

    assert act.due == datetime(2026, 12, 20, 0, 0, tzinfo=UTC)
    assert attend.due == datetime(2026, 12, 26, 0, 0, tzinfo=UTC)
    assert act.clock_from == "advisory_published"


def test_a_decision_past_its_due_time_is_overdue_and_one_inside_it_is_not():
    late = table(published="2026-01-01T00:00:00Z", exploitation="active")
    in_time = table(exploitation="active")

    assert late.overdue and not in_time.overdue


def test_with_no_published_date_the_clock_starts_when_the_finding_is_first_seen():
    found = table(published="", exposure="open", critical="true")

    assert found.clock_from == "first_seen"
    assert found.due == datetime(2026, 12, 20, 12, 0, tzinfo=UTC)


def test_the_windows_come_from_the_inputs_so_a_project_can_change_them():
    found = table(exploitation="active", attend_days="3")

    assert found.due == datetime(2026, 12, 22, 0, 0, tzinfo=UTC)


def test_a_critical_flaw_on_an_internal_system_is_noted_and_not_given_24_hours():
    found = table(critical="true")

    assert found.rule == "R3" and any("internal" in n for n in found.notes)


def test_a_v4_only_finding_and_unknown_exploitation_are_noted():
    found = table(v4_only="true", exploitation="unknown")

    assert any("v4" in n for n in found.notes) and any("unknown" in n for n in found.notes)


@pytest.mark.parametrize(
    ("changes", "stale"),
    [
        # "none" from an old list could hide a CVE listed since, so it is flagged
        ({"kev_fetched_at": "2026-12-16T00:00:00Z"}, True),
        ({"kev_fetched_at": ""}, True),
        ({"exposure": "open", "kev_fetched_at": "2026-12-16T00:00:00Z"}, True),
        ({"kev_fetched_at": "2026-12-19T09:00:00Z"}, False),
        # a list fetched after the run's clock does not fit the clock, which is also flagged
        ({"kev_fetched_at": "2026-12-20T09:00:00Z"}, True),
        # Act never reads KEV, and an active finding is already at the top of what KEV can say
        ({"exposure": "open", "critical": "true", "kev_fetched_at": "2026-12-16T00:00:00Z"}, False),
        ({"exploitation": "active", "kev_fetched_at": "2026-12-16T00:00:00Z"}, False),
        # unknown exploitation is already said, and a banner covers an empty table
        ({"exploitation": "unknown", "kev_fetched_at": "2026-12-16T00:00:00Z"}, False),
    ],
)
def test_a_finding_is_stale_when_an_old_kev_list_could_be_hiding_a_newly_listed_cve(changes, stale):
    assert table(**changes).stale_inputs is stale


def test_the_stale_flag_depends_on_the_stored_clock_so_a_replay_later_gives_the_same_flag():
    stored = table(kev_fetched_at="2026-12-19T09:00:00Z")

    replayed = apply_table(stored.inputs)

    assert replayed == stored and not replayed.stale_inputs


def test_the_decision_carries_a_table_version_and_an_empty_rationale_for_a_later_step():
    found = table()

    assert found.table_version == TABLE_VERSION and len(TABLE_VERSION) == 12
    assert found.rationale == ""


def make_data(record, nvd=(), kev=(), fetched=None):
    return data_of([record], nvd=list(nvd), kev=list(kev), fetched=fetched)


def test_a_decision_gathered_from_a_store_can_be_replayed_from_its_stored_inputs():
    entry = affected_entry("PyPI", "django", ("ECOSYSTEM", events("3.0", "3.0.5")))
    record = advisory("GHSA-mmmm-mmmm-mmmm", entry, cves=("CVE-2026-0001",), vector=V3_CRITICAL)
    kev = [
        {"cve": "CVE-2026-0001", "dateAdded": "2026-12-10", "vendorProject": "v", "product": "p"}
    ]
    project = parse('exposure = "open"\nimportance = "high"\n')

    found = decide(make_data(record, kev=kev), project, "django", "3.0.4", "GHSA-mmmm-mmmm-mmmm")

    assert (found.rule, found.decision) == ("R1", "Act")
    assert found.inputs["exploitation"] == "active" and found.inputs["kev_cves"] == "CVE-2026-0001"
    assert found.inputs["score"] == "9.8" and found.inputs["basis"] == "github"
    assert apply_table(found.inputs) == found


def test_a_package_override_in_the_project_file_changes_the_decision():
    entry = affected_entry("PyPI", "django", ("ECOSYSTEM", events("3.0", "3.0.5")))
    record = advisory("GHSA-mmmm-mmmm-mmmm", entry, cves=("CVE-2026-0002",), vector=V3_HIGH)
    other_on_kev = [{"cve": "CVE-2026-0001", "dateAdded": "2026-12-10", "vendorProject": "v"}]
    project = parse(
        'exposure = "internal"\nimportance = "normal"\n[packages.django]\nexposure = "open"\n'
    )

    found = decide(make_data(record, kev=other_on_kev), project, "django", "3.0.4", record["id"])

    assert found.inputs["exposure"] == "open" and found.rule == "R3"
    assert found.inputs["exploitation"] == "none"


def test_a_cve_nvd_has_scored_critical_makes_an_open_system_act():
    entry = affected_entry("PyPI", "django", ("ECOSYSTEM", events("3.0", "3.0.5")))
    record = advisory("GHSA-mmmm-mmmm-mmmm", entry, cves=("CVE-2026-0001",), vector=V3_HIGH)
    nvd = [nvd_record("CVE-2026-0001", V3_CRITICAL)]
    project = parse('exposure = "open"\nimportance = "normal"\n')

    found = decide(make_data(record, nvd=nvd), project, "django", "3.0.4", "GHSA-mmmm-mmmm-mmmm")

    assert found.rule == "R1" and found.inputs["basis"] == "nvd:CVE-2026-0001"


def test_a_missing_v3_score_is_noted_so_a_quiet_not_critical_is_never_silent():
    assert any("no CVSS v3 score" in n for n in table(score="").notes)
    assert not any("no CVSS v3 score" in n for n in table(score="7.5").notes)
    assert not any("no CVSS v3 score" in n for n in table(score="", v4_only="true").notes)


def test_a_due_time_is_always_in_utc_whatever_offset_the_clock_had():
    found = table(published="", as_of="2026-12-19T12:00:00+05:00", exposure="open", critical="true")

    assert found.due == datetime(2026, 12, 20, 7, 0, tzinfo=UTC)
    assert found.due.utcoffset().total_seconds() == 0


def test_the_first_seen_clock_is_said_in_a_note():
    assert any("restarts every run" in n for n in table(published="").notes)


def test_the_table_version_changes_when_the_thresholds_it_depends_on_change():
    assert module.table_version(critical=9.0, kev_limit=48) != module.table_version(
        critical=8.0, kev_limit=48
    )
    assert module.table_version(critical=9.0, kev_limit=48) != module.table_version(
        critical=9.0, kev_limit=24
    )
    assert module.table_version(critical=9.0, kev_limit=48) == TABLE_VERSION


def test_the_table_version_also_changes_when_code_that_gathers_an_input_changes(monkeypatch):
    before = module.table_version(module.CRITICAL, module.KEV_LIMIT_HOURS)

    def another_helper():
        return "a changed input"

    monkeypatch.setattr(module, "DECISION_PATH", (*module.DECISION_PATH, another_helper))

    assert module.table_version(module.CRITICAL, module.KEV_LIMIT_HOURS) != before


def test_the_table_version_covers_the_code_that_reads_the_published_date_and_the_decision_itself():
    names = {getattr(f, "__qualname__", "") for f in module.DECISION_PATH}

    assert {"decide", "TriageData.published", "TriageData.kev_entry"} <= names


def test_a_comment_or_a_blank_line_does_not_change_what_the_version_hash_sees_but_logic_does():
    plain = "def f(x):\n    return x + 1\n"
    commented = "def f(x):  # adds one\n\n    # a note\n    return x + 1\n"
    changed = "def f(x):\n    return x + 2\n"

    assert module.normalised_source(plain) == module.normalised_source(commented)
    assert module.normalised_source(plain) != module.normalised_source(changed)


def test_the_version_form_of_a_function_does_not_depend_on_the_python_that_parses_it():
    source = "def f(x):\n    # why\n    return [y for y in x if y]  # keep\n"

    assert module.normalised_source(source) == module.normalised_source(
        "def f(x):\n    return [y for y in x if y]\n"
    )
    assert "ast" not in module.normalised_source(source)
    assert module.normalised_source("def f():\n    return 1\n") != module.normalised_source(
        "def f():\n    if True:\n        return 1\n"
    )


def test_a_function_whose_source_is_not_available_still_has_a_form_that_follows_its_code():
    def first():
        return 1

    def second():
        return 2

    assert module.code_form(first) != module.code_form(second)


def test_the_no_source_form_has_no_address_path_or_line_number_in_it():
    def holds_a_generator(items):
        return sum(1 for item in items if item)

    form = module.code_form(holds_a_generator)

    assert "0x" not in form and "file" not in form and "line" not in form
    assert module.code_form(holds_a_generator) == module.code_form(holds_a_generator)


def test_rewording_a_docstring_does_not_change_the_version_form_but_logic_does():
    before = 'def f(x):\n    """Adds one."""\n    return x + 1\n'
    after = 'def f(x):\n    """Adds one to x, in the plain way."""\n    return x + 1\n'
    logic = 'def f(x):\n    """Adds one."""\n    return x + 2\n'

    assert module.normalised_source(before) == module.normalised_source(after)
    assert module.normalised_source(before) != module.normalised_source(logic)


def test_a_function_that_is_not_plain_code_still_gets_a_form_and_never_stops_the_import():
    from functools import cached_property

    class Holder:
        @cached_property
        def value(self):
            return 1

    assert module.source_of(Holder.__dict__["value"])

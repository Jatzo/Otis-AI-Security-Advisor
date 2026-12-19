"""How severe a finding is, for the one rule that needs it: critical is a CVSS v3 score of 9.0 or
more. The score is read from the records directly, because the view that pairs GitHub and NVD
drops an advisory whose CVE NVD does not hold."""

import pytest
from triage_world import (
    INFO,
    NOW,
    V3_CRITICAL,
    V3_HIGH,
    V4_ONLY,
    advisory,
    affected_entry,
    build,
    events,
    nvd_record,
    quality_of,
)

from advisor.triage.data import TriageData
from advisor.triage.severity import CRITICAL, cves_of, severity_for

ENTRY = affected_entry("PyPI", "django", ("ECOSYSTEM", events("1", "2")))
GHSA = "GHSA-mmmm-mmmm-mmmm"


def data(record, nvd=()):
    db = build([record], nvd=list(nvd))
    return TriageData(db, INFO, NOW, unreadable=quality_of(db))


def test_a_github_score_of_9_8_is_critical_even_when_nvd_does_not_hold_the_cve():
    found = severity_for(
        data(advisory(GHSA, ENTRY, cves=("CVE-2026-0001",), vector=V3_CRITICAL)), GHSA
    )

    assert found.critical and found.score == 9.8 and found.basis == "github"
    assert found.github_v3 == 9.8 and dict(found.nvd_v3) == {}


def test_nvd_critical_over_a_github_high_is_critical_and_both_are_recorded():
    record = advisory(GHSA, ENTRY, cves=("CVE-2026-0001",), vector=V3_HIGH)

    found = severity_for(data(record, [nvd_record("CVE-2026-0001", V3_CRITICAL)]), GHSA)

    assert found.critical and found.basis == "nvd:CVE-2026-0001"
    assert (found.github_v3, dict(found.nvd_v3)) == (7.5, {"CVE-2026-0001": 9.8})


def test_github_critical_over_an_nvd_high_uses_the_higher_and_records_both():
    record = advisory(GHSA, ENTRY, cves=("CVE-2026-0001",), vector=V3_CRITICAL)

    found = severity_for(data(record, [nvd_record("CVE-2026-0001", V3_HIGH)]), GHSA)

    assert found.critical and found.basis == "github"
    assert (found.github_v3, dict(found.nvd_v3)) == (9.8, {"CVE-2026-0001": 7.5})


def test_several_cves_on_one_advisory_take_the_most_severe_and_say_which():
    record = advisory(GHSA, ENTRY, cves=("CVE-2026-0001", "CVE-2026-0002"), vector=V3_HIGH)
    nvds = [nvd_record("CVE-2026-0001", V3_HIGH), nvd_record("CVE-2026-0002", V3_CRITICAL)]

    found = severity_for(data(record, nvds), GHSA)

    assert found.critical and found.basis == "nvd:CVE-2026-0002"
    assert sorted(cves_of(data(record, nvds), GHSA)) == ["CVE-2026-0001", "CVE-2026-0002"]


def test_a_score_below_the_threshold_is_not_critical():
    found = severity_for(data(advisory(GHSA, ENTRY, vector=V3_HIGH)), GHSA)

    assert not found.critical and found.score == 7.5


def test_a_v4_only_record_is_never_critical_and_says_so():
    found = severity_for(data(advisory(GHSA, ENTRY, v4=V4_ONLY)), GHSA)

    assert not found.critical and found.v4_only and found.score is None


def test_an_nvd_record_with_only_a_v4_score_counts_as_v4_only():
    record = advisory(GHSA, ENTRY, cves=("CVE-2026-0001",))

    found = severity_for(data(record, [nvd_record("CVE-2026-0001", v4=V4_ONLY)]), GHSA)

    assert not found.critical and found.v4_only


def test_no_score_at_all_is_not_critical_and_has_no_basis():
    found = severity_for(data(advisory(GHSA, ENTRY)), GHSA)

    assert (found.critical, found.score, found.basis, found.v4_only) == (False, None, "none", False)


@pytest.mark.parametrize(("score", "expected"), [(9.0, True), (8.9, False), (10.0, True)])
def test_the_threshold_is_nine_and_inclusive(score, expected):
    assert (score >= CRITICAL) is expected

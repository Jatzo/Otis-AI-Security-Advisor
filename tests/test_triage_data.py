"""The triage data class: ranges per advisory, filtered by ecosystem as well as by name."""

from triage_world import INFO, NOW, advisory, affected_entry, build, events, log_world

from advisor.triage.data import SnapshotInfo, TriageData


def data(*advisories):
    return TriageData(build(list(advisories)), INFO, NOW)


def test_advisories_for_a_package_come_back_one_per_advisory_with_their_ranges():
    found = data(
        advisory(
            "GHSA-aaaa-aaaa-aaaa",
            affected_entry("PyPI", "django", ("ECOSYSTEM", events("3.0", "3.0.5"))),
        ),
        advisory(
            "GHSA-bbbb-bbbb-bbbb",
            affected_entry(
                "PyPI",
                "django",
                ("ECOSYSTEM", events("2.0", "2.2.5")),
                ("ECOSYSTEM", events("3.0", "3.0.2")),
            ),
        ),
    ).advisories_for("PyPI", "django")

    assert [a.advisory_id for a in found] == ["GHSA-aaaa-aaaa-aaaa", "GHSA-bbbb-bbbb-bbbb"]
    assert found[1].range_types == {"ECOSYSTEM"}
    assert sorted(found[1].spans) == [("2.0", "2.2.5", None), ("3.0", "3.0.2", None)]


def test_a_name_in_another_ecosystem_is_never_matched():
    found = data(
        advisory(
            "GHSA-cccc-cccc-cccc",
            affected_entry("npm", "express", ("SEMVER", events("4.0.0", "4.17.3"))),
        )
    )

    assert found.advisories_for("PyPI", "express") == []
    assert [a.advisory_id for a in found.advisories_for("npm", "express")] == [
        "GHSA-cccc-cccc-cccc"
    ]


def test_an_advisory_that_lists_several_ecosystems_gives_only_the_rows_asked_for():
    found = data(
        advisory(
            "GHSA-dddd-dddd-dddd",
            affected_entry("PyPI", "django", ("ECOSYSTEM", events("1.0", "1.5"))),
            affected_entry("npm", "lodash", ("SEMVER", events("1.0.0", "1.5.0"))),
        )
    )

    assert [a.spans for a in found.advisories_for("PyPI", "django")] == [(("1.0", "1.5", None),)]
    assert [a.spans for a in found.advisories_for("npm", "lodash")] == [(("1.0.0", "1.5.0", None),)]


def test_an_advisory_gives_its_cves_its_published_date_and_its_scores():
    found = log_world()

    assert found.cves("GHSA-aaaa-aaaa-aaaa") == []
    assert found.published("GHSA-aaaa-aaaa-aaaa")
    assert found.published("GHSA-none-none-none") is None
    score, v4_vector = found.scores("ghsa", "GHSA-bbbb-bbbb-bbbb")
    assert score >= 9.0 and v4_vector is None
    assert found.scores("ghsa", "GHSA-none-none-none") == (None, None)
    assert found.scores("nvd", "CVE-2026-9999") == (None, None)


def test_a_package_outside_the_corpus_has_no_advisories_even_if_one_names_it():
    found = data(
        advisory(
            "GHSA-eeee-eeee-eeee",
            affected_entry("PyPI", "notpackage", ("ECOSYSTEM", events("1.0", "2.0"))),
        )
    )

    assert found.advisories_for("PyPI", "notpackage") == []


def test_the_spans_of_an_advisory_come_back_in_one_fixed_order():
    found = data(
        advisory(
            "GHSA-ffff-ffff-ffff",
            affected_entry(
                "PyPI",
                "django",
                ("ECOSYSTEM", events("1.0", None, "2.0")),
                ("ECOSYSTEM", events("1.0", None, "1.5")),
            ),
        )
    ).advisories_for("PyPI", "django")

    assert found[0].spans == (("1.0", None, "1.5"), ("1.0", None, "2.0"))


def test_whether_a_snapshot_is_the_newest_must_be_said_and_is_never_assumed():
    import pytest

    with pytest.raises(TypeError):
        SnapshotInfo("abc123abc123", "2026-12-19")

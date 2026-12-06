"""The evidence-round retrieval candidates, on a small made-up corpus. No store, no network."""

import pytest

from advisor.retrieval import candidates
from advisor.retrieval.units import Unit

PACKAGES = ["django", "org.apache.logging.log4j:log4j-core", "axios"]


def unit(unit_id: str, packages=(), aliases=()) -> Unit:
    source = unit_id.split(":")[0]
    return Unit(
        unit_id, source, f"header {unit_id}", "body", frozenset(packages),
        frozenset({unit_id.split(":")[1].upper(), *aliases}),
    )  # fmt: skip


def corpus() -> list[Unit]:
    return [
        unit("ghsa:GHSA-aaaa-1", ["django"], ["CVE-2026-1"]),
        unit("ghsa:GHSA-aaaa-2", ["django"], ["CVE-2026-1", "CVE-2026-2"]),
        unit("ghsa:GHSA-bbbb-1", ["axios"]),
        unit("nvd:CVE-2026-1", ["django"]),
        unit("nvd:CVE-2026-2", ["django"]),
        unit("kev:CVE-2026-1", ["django"]),
    ]


def test_an_advisory_is_followed_by_its_nvd_record_then_its_kev_entry():
    links = candidates.Links(corpus())

    assert links.of("ghsa:GHSA-aaaa-2") == ["nvd:CVE-2026-1", "nvd:CVE-2026-2", "kev:CVE-2026-1"]


def test_an_nvd_record_links_to_its_advisories_and_a_kev_entry_to_the_nvd_record_first():
    links = candidates.Links(corpus())

    assert links.of("nvd:CVE-2026-1") == ["ghsa:GHSA-aaaa-1", "ghsa:GHSA-aaaa-2"]
    assert links.of("kev:CVE-2026-1") == ["nvd:CVE-2026-1", "ghsa:GHSA-aaaa-1", "ghsa:GHSA-aaaa-2"]


def test_a_link_to_a_unit_that_does_not_exist_is_left_out():
    # Each of these names a CVE, so a link is built for it and then has to be dropped: the NVD
    # record and the KEV entry of CVE-2026-9 are not in the corpus, nor is the NVD record of
    # CVE-2026-8 and the advisory of CVE-2026-7.
    units = [
        *corpus(),
        unit("ghsa:GHSA-cccc-1", ["django"], ["CVE-2026-9", "CVE-2026-1"]),
        unit("kev:CVE-2026-8", ["django"]),
        unit("nvd:CVE-2026-7", ["django"]),
    ]
    links = candidates.Links(units)

    assert links.of("ghsa:GHSA-cccc-1") == ["nvd:CVE-2026-1", "kev:CVE-2026-1"]
    assert links.of("kev:CVE-2026-8") == []
    assert links.of("nvd:CVE-2026-7") == []
    assert links.of("ghsa:GHSA-bbbb-1") == []  # no CVE at all, so nothing to link


def test_r9_walks_the_ranking_and_stops_at_the_limit():
    links = candidates.Links(corpus())
    ranked = ["ghsa:GHSA-bbbb-1", "ghsa:GHSA-aaaa-1", "nvd:CVE-2026-2"]

    assert candidates.r9(ranked, links, 4) == [
        "ghsa:GHSA-bbbb-1", "ghsa:GHSA-aaaa-1", "nvd:CVE-2026-1", "kev:CVE-2026-1",
    ]  # fmt: skip


def test_r9_never_repeats_a_unit_and_keeps_r1s_order_for_what_r1_found():
    links = candidates.Links(corpus())
    ranked = ["nvd:CVE-2026-1", "ghsa:GHSA-aaaa-1"]

    out = candidates.r9(ranked, links, 10)

    assert out[0] == "nvd:CVE-2026-1"
    assert len(out) == len(set(out))


def test_r9_with_no_links_is_r1():
    links = candidates.Links(corpus())
    ranked = ["ghsa:GHSA-bbbb-1"]

    assert candidates.r9(ranked, links, 10) == ranked


def test_a_question_naming_one_package_is_scoped_and_two_or_none_are_not():
    assert candidates.names_one_package("Is django 4.2 affected?", PACKAGES) == "django"
    assert candidates.names_one_package("django or axios?", PACKAGES) is None
    assert candidates.names_one_package("Is anything affected?", PACKAGES) is None


def test_package_matching_reads_the_short_name_of_a_long_one_and_not_log4j_core_wording():
    assert candidates.names_one_package("Which log4j-core advisories?", PACKAGES) == PACKAGES[1]
    assert candidates.names_one_package("Which Log4j Core advisories?", PACKAGES) is None


@pytest.mark.parametrize(
    "question",
    [
        "xdjango issues",  # a letter before
        "2django issues",  # a digit before
        "my-django issues",  # a hyphen before
        "py.django issues",  # a dot before
        "djangorestframework issues",  # a letter after
        "django2 issues",  # a digit after
        "django-rest issues",  # a hyphen after
    ],
)
def test_a_package_name_inside_a_longer_word_is_not_matched(question):
    assert candidates.names_one_package(question, PACKAGES) is None


@pytest.mark.parametrize(
    "question",
    ["django", "(django)", "Django, please", "Is django?", "Anything in django."],
)
def test_a_package_name_with_a_space_or_punctuation_around_it_is_matched(question):
    assert candidates.names_one_package(question, PACKAGES) == "django"


def test_r10_lists_the_packages_records_in_r1_order_then_by_id_and_cuts_at_the_cap():
    units = corpus()
    ranked = ["nvd:CVE-2026-2", "ghsa:GHSA-bbbb-1", "ghsa:GHSA-aaaa-2"]

    out, scoped = candidates.r10(ranked, units, "What affects django?", PACKAGES, cap=4)

    assert scoped
    assert out == ["nvd:CVE-2026-2", "ghsa:GHSA-aaaa-2", "ghsa:GHSA-aaaa-1", "kev:CVE-2026-1"]


def test_r10_leaves_an_unscoped_question_at_r1s_top_ten():
    ranked = [f"ghsa:X{i}" for i in range(30)]

    out, scoped = candidates.r10(ranked, corpus(), "Anything at all?", PACKAGES)

    assert not scoped
    assert out == ranked[:10]

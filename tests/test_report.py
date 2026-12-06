"""The data report, run against a store small enough to count by hand. Records are synthetic."""

import sqlite3

import pytest

from advisor import report, store
from advisor.packages import PACKAGES

V30 = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8
V31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8, same metrics as V30
V31_HARDER = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 8.1
V4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"


def advisory(record_id, aliases, ecosystem, name, fixed, label, vector=None, kind="CVSS_V3"):
    return {
        "id": record_id,
        "aliases": aliases,
        "database_specific": {"severity": label},
        "severity": [{"type": kind, "score": vector}] if vector else [],
        "affected": [
            {
                "package": {"ecosystem": ecosystem, "name": name},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}
                ],
            }
        ],
    }


def cve(cve_id, status, metrics=None, end_excluding=None):
    cpe = {"criteria": "cpe:2.3:a:x:y:*:*:*:*:*:*:*:*", "vulnerable": True}
    if end_excluding:
        cpe["versionEndExcluding"] = end_excluding
    return {
        "id": cve_id,
        "vulnStatus": status,
        "metrics": metrics or {},
        "configurations": [{"nodes": [{"cpeMatch": [cpe]}]}],
    }


def metric(vector, kind="Primary", key="cvssMetricV31"):
    return {key: [{"type": kind, "cvssData": {"vectorString": vector}}]}


@pytest.fixture
def db():
    connection = sqlite3.connect(":memory:")
    connection.executescript(store.SCHEMA)
    connection.executemany("INSERT INTO corpus_packages VALUES (?,?)", PACKAGES)
    outside_corpus = {
        "package": {"ecosystem": "RubyGems", "name": "foo"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0"}]}],
    }
    two_cves = advisory(
        "GHSA-1", ["CVE-2020-0001", "CVE-2020-0002"], "PyPI", "pyyaml", "5.2", "HIGH", V30
    )
    lodash = advisory("GHSA-2", ["CVE-2021-0003"], "npm", "lodash", "4.17.21", "CRITICAL", V31)
    lodash["affected"].append(outside_corpus)
    advisories = [
        two_cves,
        lodash,
        advisory(
            "GHSA-3",
            ["CVE-2021-0004"],
            "Maven",
            "org.apache.logging.log4j:log4j-core",
            "2.17.1",
            "MODERATE",
            V4,
            "CVSS_V4",
        ),
        advisory("GHSA-4", [], "PyPI", "flask", "2.0", "LOW"),
        advisory("GHSA-5", ["CVE-2022-0005"], "PyPI", "requests", "2.31", "HIGH", V31),
    ]
    nvd_records = [
        cve("CVE-2020-0001", "Analyzed", metric(V31), "5.2"),
        cve("CVE-2020-0002", "Awaiting Analysis"),
        cve("CVE-2021-0003", "Analyzed", metric(V31_HARDER), "4.17.20"),
        cve("CVE-2021-0004", "Modified", metric(V31)),
        cve("CVE-2022-0005", "Modified", metric(V31, kind="Secondary")),
    ]
    for record in advisories:
        store.load_ghsa(connection, record, "hash")
    for record in nvd_records:
        store.load_nvd(connection, record, "hash")
    store.load_kev(
        connection,
        {
            "catalogVersion": "test",
            "vulnerabilities": [{"cveID": "CVE-2020-0002"}, {"cveID": "CVE-2021-0003"}],
        },
    )
    yield connection
    connection.close()


def test_package_counts_ignore_ranges_for_packages_outside_the_corpus(db):
    per_package = {name: total for _, name, total in report.counts_per_package(db)}

    assert per_package["lodash"] == 1
    assert per_package["django"] == 0  # a corpus package with no advisories still has a row
    counts = report.source_counts(db)
    assert counts["Version ranges for packages outside the corpus (ignored)"] == 1
    assert counts["Corpus ranges with no fix and no last affected version"] == 0


def test_a_corpus_range_with_no_fix_and_no_last_affected_version_is_counted():
    connection = pair_store(set(), set())  # one pyyaml range that only says where it begins

    counts = report.source_counts(connection)

    assert counts["Corpus ranges with no fix and no last affected version"] == 1
    connection.close()


def test_an_advisory_naming_two_cves_makes_two_pairs(db):
    comparison = report.cvss_comparison(db)

    assert comparison["pairs"] == 5
    assert sum(comparison["shape"].values()) == comparison["pairs"]  # each pair counted once
    assert comparison["shape"] == {
        "both have a v3 score": 2,
        "GitHub has v3, NVD has no v3 score": 2,
        "NVD has v3, GitHub has no v3 score": 1,
    }


def test_a_v30_vector_and_a_v31_vector_with_the_same_metrics_agree_on_score(db):
    comparison = report.cvss_comparison(db)

    assert comparison["versions"]["CVSS:3.0 vs CVSS:3.1"] == 1
    assert comparison["same_vector"] == 0  # the strings differ by their prefix only
    assert comparison["same_metrics"] == 1
    assert comparison["same_score"] == 1


def test_a_score_gap_that_crosses_a_severity_band_is_counted(db):
    comparison = report.cvss_comparison(db)

    assert comparison["band_changes"] == 1  # 9.8 critical against 8.1 high
    assert comparison["mean_gap"] == pytest.approx(1.7)


def scored_pair(github_vector, nvd_vector):
    """One advisory and its one CVE, each carrying the given v3 vector."""
    connection = sqlite3.connect(":memory:")
    connection.executescript(store.SCHEMA)
    connection.executemany("INSERT INTO corpus_packages VALUES (?,?)", PACKAGES)
    record = advisory("GHSA-8", ["CVE-2023-0008"], "PyPI", "pyyaml", "1.0", "HIGH", github_vector)
    store.load_ghsa(connection, record, "hash")
    store.load_nvd(connection, cve("CVE-2023-0008", "Analyzed", metric(nvd_vector)), "hash")
    return connection


def test_a_score_gap_inside_one_severity_band_is_a_gap_and_not_a_band_change():
    nine_one = "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H"
    connection = scored_pair(V31, nine_one)

    comparison = report.cvss_comparison(connection)

    assert report.severity_band(9.8) == report.severity_band(9.1) == "critical"
    assert comparison["same_score"] == 0 and comparison["band_changes"] == 0
    assert comparison["mean_gap"] == pytest.approx(0.7)
    connection.close()


def test_v4_scores_are_counted_and_not_dropped(db):
    assert report.cvss_comparison(db)["v4"]["GitHub has a v4 score"] == 1


def test_github_moderate_and_cvss_medium_are_the_same_band(db):
    assert report.github_labels_vs_nvd_band(db)[("medium", "critical")] == 1


def test_a_missing_nvd_score_says_why(db):
    assert dict(report.why_no_v3(db)) == {
        "no score at all": 1,
        "only the reporter's score (Secondary)": 1,
    }


@pytest.mark.parametrize(
    ("metrics", "expected"),
    [
        ({"cvssMetricV2": [{"type": "Primary"}]}, "only a v2 score"),
        ({"cvssMetricV40": [{"type": "Primary"}]}, "only a v4 score"),
        (
            {"cvssMetricV40": [{"type": "Secondary"}], "ssvcV203": [{}]},
            "only the reporter's score (Secondary)",
        ),
        ({}, "no score at all"),
    ],
)
def test_no_v3_reason_names_what_nvd_does_have(metrics, expected):
    assert store.no_v3_reason({"metrics": metrics}) == expected


def test_kev_counts_an_advisory_once_through_whichever_cve_is_listed(db):
    total, by_package = report.kev_hits(db)

    assert total == 2
    assert {name: n for _, name, n in by_package} == {"pyyaml": 1, "lodash": 1}


def test_an_advisory_with_two_cves_on_kev_is_still_counted_once(db):
    # GHSA-1 names CVE-2020-0001 and CVE-2020-0002, and the fixture lists only the second.
    store.load_kev(db, {"catalogVersion": "test", "vulnerabilities": [{"cveID": "CVE-2020-0001"}]})

    total, by_package = report.kev_hits(db)

    assert total == 2  # GHSA-1 and GHSA-2, not three rows
    assert {name: n for _, name, n in by_package} == {"pyyaml": 1, "lodash": 1}


def test_fixed_versions_are_compared_as_sets_of_text(db):
    assert report.fixed_version_strings(db) == {
        "same set of fixed versions": 1,
        "NVD names no end-excluding version": 3,
        "no version in common": 1,
    }


def pair_store(github_fixed, nvd_ends):
    """One advisory with one CVE: GitHub fixes it in each of github_fixed, NVD ends its range
    before each of nvd_ends."""
    connection = sqlite3.connect(":memory:")
    connection.executescript(store.SCHEMA)
    connection.executemany("INSERT INTO corpus_packages VALUES (?,?)", PACKAGES)
    events = [{"introduced": "0"}] if not github_fixed else []
    for number, fixed in enumerate(sorted(github_fixed)):
        events += [{"introduced": str(number)}, {"fixed": fixed}]
    record = advisory("GHSA-9", ["CVE-2023-0009"], "PyPI", "pyyaml", "unused", "HIGH")
    record["affected"][0]["ranges"][0]["events"] = events
    nvd_record = cve("CVE-2023-0009", "Analyzed")
    nvd_record["configurations"] = [
        {
            "nodes": [
                {
                    "cpeMatch": [
                        {
                            "criteria": "cpe:2.3:a:x:y:*:*:*:*:*:*:*:*",
                            "vulnerable": True,
                            "versionEndExcluding": end,
                        }
                        for end in sorted(nvd_ends)
                    ]
                }
            ]
        }
    ]
    store.load_ghsa(connection, record, "hash")
    store.load_nvd(connection, nvd_record, "hash")
    return connection


@pytest.mark.parametrize(
    ("github_fixed", "nvd_ends", "relation"),
    [
        (set(), set(), "GitHub names no fixed version"),
        (set(), {"1.0"}, "GitHub names no fixed version"),
        ({"1.0"}, set(), "NVD names no end-excluding version"),
        ({"1.0", "2.0"}, {"1.0", "2.0"}, "same set of fixed versions"),
        ({"1.0"}, {"1.0", "2.0"}, "GitHub's versions are a subset of NVD's"),
        ({"1.0", "2.0"}, {"2.0"}, "NVD's versions are a subset of GitHub's"),
        ({"1.0", "2.0"}, {"2.0", "3.0"}, "the sets overlap but neither contains the other"),
        ({"1.0"}, {"2.0"}, "no version in common"),
    ],
)
def test_each_way_the_two_sets_of_fixed_versions_can_relate_has_its_own_count(
    github_fixed, nvd_ends, relation
):
    connection = pair_store(github_fixed, nvd_ends)

    assert report.fixed_version_strings(connection) == {relation: 1}
    connection.close()


def test_nvd_statuses_count_records_and_those_with_no_primary_v3_score(db):
    rows = report.nvd_statuses(db)

    assert {status: (total, missing) for status, total, missing in rows} == {
        "Analyzed": (2, 0),
        "Modified": (2, 1),  # CVE-2022-0005 has only the reporter's score
        "Awaiting Analysis": (1, 1),
    }
    assert [total for _, total, _ in rows] == [2, 2, 1]  # the biggest group first


def test_the_report_has_every_section_and_names_the_snapshot_and_the_counts(db):
    text = report.render(db, "abc123def456")

    headings = [line for line in text.splitlines() if line.startswith("## ")]
    assert headings == [
        "## Records per source",
        "## GitHub advisories per package",
        "## CVSS v3: GitHub against NVD",
        "## GitHub's label against NVD's computed band",
        "## NVD analysis status",
        "## CISA KEV",
        "## Fixed versions, compared as text",
    ]
    assert text.startswith("# Data report\n\nSnapshot `abc123def456`, generated by")
    assert "5 (advisory, CVE) pairs where NVD has a record." in text
    assert "2 GitHub advisories name a CVE that is on KEV" in text
    kev_section = text.split("## CISA KEV")[1].split("## Fixed versions")[0]
    # The per-package table above prints the same pyyaml row, so only this section can vouch for it.
    assert "| PyPI | pyyaml | 1 |" in kev_section and "| npm | lodash | 1 |" in kev_section
    assert "| Awaiting Analysis | 1 | 1 |" in text
    assert text.endswith("|\n")


def test_table_cells_cannot_break_out_of_the_row():
    text = report.table(["Status"], [["a | b\nc"]])

    assert text.splitlines()[-1] == "| a \\| b c |"


def test_a_github_advisory_with_no_label_is_counted_not_a_crash(db):
    db.execute("UPDATE records SET severity = NULL WHERE record_id = 'GHSA-1'")

    assert report.github_labels_vs_nvd_band(db)[("none", "critical")] == 1


def test_markup_in_upstream_text_is_shown_as_text():
    text = report.table(["Status"], [["<img src=x onerror=alert(1)>"]])

    assert text.splitlines()[-1] == "| &lt;img src=x onerror=alert(1)&gt; |"


@pytest.mark.parametrize(
    ("score", "band"),
    [
        (None, "none"), (0, "none"), (0.1, "low"), (3.9, "low"), (4.0, "medium"),
        (6.9, "medium"), (7.0, "high"), (8.9, "high"), (9.0, "critical"), (10.0, "critical"),
    ],
)  # fmt: skip
def test_severity_band_follows_the_nvd_cut_points(score, band):
    assert report.severity_band(score) == band

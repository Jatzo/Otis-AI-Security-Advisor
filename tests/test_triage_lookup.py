"""`lookup`: what one snapshot knows about one CVE, from one store, read-only."""

import json
import sqlite3

import pytest
from triage_world import (
    V3_CRITICAL,
    V3_HIGH,
    V4_ONLY,
    advisory,
    affected_entry,
    data_of,
    events,
    nvd_record,
)

from advisor import snapshots
from advisor.triage import __main__ as module
from advisor.triage.__main__ import main
from advisor.triage.lookup import CveLookupError, lookup, parse_cve, render_text

DJANGO = affected_entry("PyPI", "django", ("ECOSYSTEM", events("3.0", "3.0.5")))
CVE = "CVE-2026-1001"
KEV = {
    "cve": CVE,
    "dateAdded": "2026-12-01",
    "knownRansomwareCampaignUse": "Known",
    "vendorProject": "Django",
    "product": "Django",
    "vulnerabilityName": "Django flaw",
}


def found(records=(), nvd=(), kev=()):
    return lookup(data_of(list(records), nvd=nvd, kev=kev), CVE)


def test_an_advisory_with_ranges_gives_coverage_ranges_and_shows_the_range_with_its_ecosystem():
    result = found([advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, cves=(CVE,), vector=V3_HIGH)])

    assert result.coverage == "ranges"
    text = render_text(result)
    assert "GHSA-aaaa-aaaa-aaaa" in text
    assert "PyPI django ECOSYSTEM 3.0..<3.0.5" in text
    assert "7.5" in text


def test_two_advisories_naming_one_cve_are_both_listed_once_each():
    one = advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, cves=(CVE,))
    two = advisory("GHSA-bbbb-bbbb-bbbb", DJANGO, cves=(CVE,))

    result = found([two, one])

    assert [a.advisory_id for a in result.advisories] == [
        "GHSA-aaaa-aaaa-aaaa",
        "GHSA-bbbb-bbbb-bbbb",
    ]


def test_a_duplicate_alias_row_does_not_list_an_advisory_twice():
    data = data_of([advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, cves=(CVE,))])
    data.db.execute("INSERT INTO aliases VALUES ('GHSA-aaaa-aaaa-aaaa', ?)", (CVE,))

    assert len(lookup(data, CVE).advisories) == 1


def test_an_advisory_that_names_the_cve_but_has_no_readable_ranges_is_named_without_ranges():
    git_only = affected_entry("PyPI", "django", ("GIT", events("3.0", "3.0.5")))

    result = found([advisory("GHSA-aaaa-aaaa-aaaa", git_only, cves=(CVE,))])

    assert result.coverage == "named_no_ranges"
    assert "no readable ranges for the 18 packages" in render_text(result)


def test_a_range_only_on_a_package_outside_the_eighteen_counts_as_no_readable_ranges():
    other = affected_entry("PyPI", "not-in-the-eighteen", ("ECOSYSTEM", events("1.0", "2.0")))

    result = found([advisory("GHSA-aaaa-aaaa-aaaa", other, cves=(CVE,))])

    assert result.coverage == "named_no_ranges"


def test_two_cves_with_different_scores_are_shown_side_by_side_and_not_merged():
    record = advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, cves=(CVE, "CVE-2026-1002"), vector=V3_HIGH)
    nvd = [nvd_record(CVE, vector=V3_HIGH), nvd_record("CVE-2026-1002", vector=V3_CRITICAL)]

    text = render_text(found([record], nvd=nvd))

    assert "CVE-2026-1001 7.5" in text
    assert "CVE-2026-1002 9.8" in text
    assert "also names" in text


def test_an_nvd_record_with_no_advisory_is_named_but_cannot_tell_which_versions():
    result = found(nvd=[nvd_record(CVE, vector=V3_HIGH)])

    assert result.coverage == "named_no_ranges"
    assert result.advisories == ()
    assert "NVD" in render_text(result)


def test_a_rejected_nvd_record_is_flagged_and_not_read_as_a_plain_find():
    data = data_of([advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, cves=(CVE,))], nvd=[nvd_record(CVE)])
    data.db.execute("UPDATE records SET status = 'Rejected' WHERE source = 'nvd'")

    text = render_text(lookup(data, CVE))

    assert "Rejected" in text
    assert "rejected" in text.lower()


def test_an_nvd_record_with_only_a_v4_score_says_so_and_prints_no_v3_score():
    text = render_text(found(nvd=[nvd_record(CVE, v4=V4_ONLY)]))

    assert "v4" in text
    assert "no v3 score" in text


def test_a_cve_on_kev_with_an_advisory_reports_both_independently():
    result = found([advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, cves=(CVE,))], kev=[KEV])

    assert result.coverage == "ranges"
    assert result.exploitation == "listed"
    text = render_text(result)
    assert "2026-12-01" in text
    assert "CISA ransomware field: Known" in text
    assert "Django flaw" in text


def test_a_cve_on_kev_with_no_advisory_says_so():
    result = found(kev=[KEV])

    assert result.coverage == "none"
    assert result.exploitation == "listed"
    assert "no advisory" in render_text(result)


def test_a_cve_not_on_a_loaded_kev_list_is_not_listed_and_the_catalogue_is_named():
    other = {**KEV, "cve": "CVE-2026-1099"}

    result = found([advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, cves=(CVE,))], kev=[other])

    assert result.exploitation == "not_listed"
    assert "not on the KEV list" in render_text(result)


def test_an_empty_kev_table_makes_exploitation_unknown_even_when_nothing_else_is_found():
    result = found()

    assert result.coverage == "none"
    assert result.exploitation == "unknown"
    text = render_text(result)
    assert "unknown" in text
    assert "not exploited" not in text


def test_a_cve_the_snapshot_does_not_hold_says_the_scope_and_does_not_claim_absence_is_proof():
    text = render_text(found(kev=[{**KEV, "cve": "CVE-2026-1099"}]))

    assert "no advisory for the 18 corpus packages" in text
    assert "does not mean" in text
    assert "NVD was only asked" in text


def test_a_missing_kev_vendor_prints_unknown():
    bare = {"cve": CVE, "dateAdded": "2026-12-01"}

    assert "unknown" in render_text(found(kev=[bare]))


def test_a_fix_in_a_second_branch_stays_with_its_own_range_and_versions_sort_as_versions():
    branches = affected_entry(
        "PyPI",
        "django",
        ("ECOSYSTEM", events("3.2", "3.2.4")),
        ("ECOSYSTEM", events("4.2", "4.2.10")),
        ("ECOSYSTEM", events("4.1", "4.1.9")),
    )

    text = render_text(found([advisory("GHSA-aaaa-aaaa-aaaa", branches, cves=(CVE,))]))

    assert text.index("3.2..<3.2.4") < text.index("4.1..<4.1.9") < text.index("4.2..<4.2.10")


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        ("CVE-2021-44228", "CVE-2021-44228"),
        ("cve-2021-44228", "CVE-2021-44228"),
        ("  CVE-2021-44228\t", "CVE-2021-44228"),
        ("CVE-2021-1234567", "CVE-2021-1234567"),
        ("CVE-2021-044228", "CVE-2021-044228"),
    ],
)
def test_a_well_formed_cve_id_is_accepted(given, expected):
    assert parse_cve(given) == expected


@pytest.mark.parametrize(
    "given",
    [
        "",
        "CVE-1-2",
        "GHSA-aaaa-aaaa-aaaa",
        "CVE-2021-44228\n",
        "CVE-2021-44 228",
        "CVE-２０２１-４４２２８",
        "CVE\u20112021\u201144228",
        "CVE-2021-44228\x1b]0;x\x07",
        "x" * 100_000,
    ],
)
def test_a_malformed_cve_id_is_refused_with_a_short_ascii_message(given):
    with pytest.raises(CveLookupError) as raised:
        parse_cve(given)

    message = str(raised.value)
    assert message.isascii()
    assert len(message) < 300
    assert "\x1b" not in message


def test_hostile_text_in_every_printed_field_is_shown_by_its_code():
    bad = "\x1b]0;x\x07"
    entry = affected_entry("PyPI", "django", ("ECOSYSTEM", events("3.0", "3.0.9" + bad)))
    record = advisory("GHSA-aaa" + bad, entry, cves=(CVE,), label="HIGH" + bad)
    hostile_kev = {**KEV, "vendorProject": bad, "product": bad, "vulnerabilityName": bad}
    data = data_of([record], nvd=[nvd_record(CVE)], kev=[hostile_kev])
    data.db.execute("UPDATE records SET status = ? WHERE source = 'nvd'", (bad,))

    text = render_text(lookup(data, CVE))

    assert "\x1b" not in text
    assert "\x07" not in text
    assert "\\x1b" in text


def test_the_json_comes_from_the_same_result_and_names_both_answers_by_a_stable_key():
    result = found([advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, cves=(CVE,))], kev=[KEV])

    figures = result.to_json()

    assert figures["schema_version"] == 1
    assert figures["coverage"] == "ranges"
    assert figures["exploitation"] == "listed"
    assert figures["advisories"][0]["advisory_id"] == "GHSA-aaaa-aaaa-aaaa"


def test_the_output_is_the_same_on_two_runs():
    records = [
        advisory("GHSA-bbbb-bbbb-bbbb", DJANGO, cves=(CVE,)),
        advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, cves=(CVE,)),
    ]

    assert render_text(found(records, kev=[KEV])) == render_text(found(records, kev=[KEV]))


# The command, over one small snapshot of its own.


@pytest.fixture
def snap(tmp_path, monkeypatch):
    folder = tmp_path / "snap"
    folder.mkdir()
    target = sqlite3.connect(folder / "advisor.db")
    data_of([advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, cves=(CVE,))], kev=[KEV]).db.backup(target)
    target.close()
    (folder / "manifest.json").write_text(
        json.dumps({"sources": {"kev": {"fetched_at": "2026-12-19T09:00:00Z"}}}), encoding="utf-8"
    )
    here = folder / "x"
    found_snapshot = snapshots.Snapshot(
        "abc123abc123",
        "2026-12-19",
        folder / "raw",
        folder / "manifest.json",
        folder / "advisor.db",
        here,
        here,
        here,
        here,
    )
    newer = snapshots.Snapshot(
        "new999new999",
        "2026-12-25",
        folder / "raw",
        folder / "manifest.json",
        folder / "missing.db",
        here,
        here,
        here,
        here,
    )
    monkeypatch.setattr(snapshots, "load", lambda root=snapshots.ROOT: [found_snapshot, newer])
    monkeypatch.delenv("ADVISOR_SNAPSHOT", raising=False)
    return found_snapshot


def test_lookup_on_the_command_line_prints_the_answer_and_exits_0(snap, capsys):
    assert main(["lookup", CVE]) == 0

    out = capsys.readouterr().out
    assert "GHSA-aaaa-aaaa-aaaa" in out
    assert "2026-12-19" in out


def test_lookup_of_an_unknown_cve_exits_0_and_json_says_none(snap, capsys):
    assert main(["lookup", "CVE-2026-7777", "--json"]) == 0

    assert json.loads(capsys.readouterr().out)["coverage"] == "none"


def test_a_bad_id_is_exit_2_with_nothing_on_stdout_even_with_json(snap, capsys):
    assert main(["lookup", "GHSA-aaaa-aaaa-aaaa", "--json"]) == 2

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "CVE-" in captured.err


def test_the_snapshot_argument_and_the_environment_pick_the_snapshot(snap, capsys, monkeypatch):
    monkeypatch.setenv("ADVISOR_SNAPSHOT", "2026-12-25")
    assert main(["lookup", CVE]) == 2  # the environment names a snapshot with no store
    capsys.readouterr()
    assert main(["lookup", CVE, "--snapshot", "abc123abc123"]) == 0
    assert "2026-12-19" in capsys.readouterr().out


def test_an_unknown_snapshot_or_one_with_no_store_is_exit_2_and_each_says_why(snap, capsys):
    assert main(["lookup", CVE, "--snapshot", "1999-01-01"]) == 2
    assert "1999-01-01" in capsys.readouterr().err
    assert main(["lookup", CVE, "--snapshot", "2026-12-25"]) == 2
    assert "no store" in capsys.readouterr().err


def test_a_snapshot_that_is_not_the_newest_says_so(snap, capsys):
    assert main(["lookup", CVE, "--snapshot", "2026-12-19"]) == 0

    assert "not the newest" in capsys.readouterr().out


def test_a_closed_pipe_ends_lookup_with_exit_1(snap, monkeypatch):
    def broken(content):
        raise BrokenPipeError

    monkeypatch.setattr(module, "emit", broken)

    assert main(["lookup", CVE]) == 1


def test_the_store_is_not_written(snap):
    before = snap.store.read_bytes()

    assert main(["lookup", CVE]) == 0

    assert snap.store.read_bytes() == before


def test_the_error_class_is_one_the_command_line_knows():
    assert CveLookupError in module.KNOWN


def test_the_coverage_line_counts_only_the_advisories_that_have_ranges():
    git_only = affected_entry("PyPI", "django", ("GIT", events("3.0", "3.0.5")))
    records = [
        advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, cves=(CVE,)),
        advisory("GHSA-bbbb-bbbb-bbbb", git_only, cves=(CVE,)),
    ]

    text = render_text(found(records))

    assert "version ranges for 1 of 2 advisories" in text


def test_a_duplicate_alias_row_does_not_repeat_a_cve_in_the_text():
    data = data_of([advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, cves=(CVE, "CVE-2026-1002"))])
    for alias in (CVE, "CVE-2026-1002"):
        data.db.execute("INSERT INTO aliases VALUES ('GHSA-aaaa-aaaa-aaaa', ?)", (alias,))

    text = render_text(lookup(data, CVE))

    assert text.count("CVE-2026-1002 none") == 1
    assert text.count("also names: CVE-2026-1002\n") == 1


def test_two_ranges_with_the_same_start_print_in_the_same_order_whatever_was_inserted_first():
    wide = affected_entry(
        "PyPI",
        "django",
        ("ECOSYSTEM", events("3.0", "3.0.5")),
        ("ECOSYSTEM", events("3.0", "3.0.2")),
    )
    swapped = affected_entry(
        "PyPI",
        "django",
        ("ECOSYSTEM", events("3.0", "3.0.2")),
        ("ECOSYSTEM", events("3.0", "3.0.5")),
    )

    one = render_text(found([advisory("GHSA-aaaa-aaaa-aaaa", wide, cves=(CVE,))]))
    two = render_text(found([advisory("GHSA-aaaa-aaaa-aaaa", swapped, cves=(CVE,))]))

    assert one == two


def test_a_github_score_that_is_only_v4_says_so_and_does_not_read_as_no_score():
    text = render_text(found([advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, cves=(CVE,), v4=V4_ONLY)]))

    assert "GitHub none (v4 only)" in text


def test_the_packages_count_in_the_no_ranges_line_is_the_stores_own_count():
    git_only = affected_entry("PyPI", "django", ("GIT", events("3.0", "3.0.5")))
    data = data_of([advisory("GHSA-aaaa-aaaa-aaaa", git_only, cves=(CVE,))])
    data.db.execute("DELETE FROM corpus_packages WHERE package = 'flask'")

    assert "no readable ranges for the 17 packages" in render_text(lookup(data, CVE))


def test_a_refused_argument_is_shown_with_single_backslashes_and_a_mark_when_cut():
    with pytest.raises(CveLookupError) as raised:
        parse_cve("CVE-2021-44228\x1b]0;x")
    assert "\\x1b" in str(raised.value)
    assert "\\\\x1b" not in str(raised.value)

    with pytest.raises(CveLookupError) as cut:
        parse_cve("x" * 100)
    assert "..." in str(cut.value)


def test_npm_ranges_with_a_from_zero_range_still_sort_as_versions():
    ws = affected_entry(
        "npm",
        "ws",
        ("SEMVER", events("10.0.0", "11.0.0")),
        ("SEMVER", events("9.0.0", "10.0.0")),
        ("SEMVER", events(None, "9.0.0")),
    )

    text = render_text(found([advisory("GHSA-aaaa-aaaa-aaaa", ws, cves=(CVE,))]))

    assert text.index("0..<9.0.0") < text.index("9.0.0..<10.0.0") < text.index("10.0.0..<11.0.0")


def test_two_ranges_that_start_together_are_ordered_by_their_fix_as_versions():
    both = affected_entry(
        "PyPI",
        "django",
        ("ECOSYSTEM", events("3.0", "3.0.10")),
        ("ECOSYSTEM", events("3.0", "3.0.9")),
    )

    text = render_text(found([advisory("GHSA-aaaa-aaaa-aaaa", both, cves=(CVE,))]))

    assert text.index("<3.0.9") < text.index("<3.0.10")


def test_a_cve_that_is_not_on_the_list_names_the_catalogue_it_was_checked_against():
    other = {**KEV, "cve": "CVE-2026-1099"}

    text = render_text(found(kev=[other]))

    assert "not on the KEV list (test)" in text


def test_an_advisory_that_names_a_cve_nvd_has_no_record_for_does_not_say_nvd_was_never_asked():
    text = render_text(found([advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, cves=(CVE,))]))

    assert "though an advisory names it" in text
    assert "NVD was only asked" not in text


def test_the_text_says_the_data_quality_check_that_run_makes_is_not_made_here():
    assert "data-quality check" in render_text(
        found([advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, cves=(CVE,))])
    )

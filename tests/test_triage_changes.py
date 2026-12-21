"""`changes`: what moved between two snapshots, read from two stores and changing neither."""

import json
import sqlite3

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

from advisor import snapshots
from advisor.triage import __main__ as module
from advisor.triage.__main__ import main
from advisor.triage.changes import ChangesError, compare, render_text

DJANGO = affected_entry("PyPI", "django", ("ECOSYSTEM", events("3.0", "3.0.5")))
FLASK = affected_entry("PyPI", "flask", ("ECOSYSTEM", events("1.0", "1.5")))
WS = affected_entry("npm", "ws", ("SEMVER", events("1.0.0", "1.0.5")))
KEV = {"cve": "CVE-2026-1", "dateAdded": "2026-12-01", "knownRansomwareCampaignUse": "Known"}


def pair(before, after, **kw):
    """The comparison of two stores built from these advisory lists."""
    return compare(
        data_of(before, kev=kw.get("kev_before", [KEV]), nvd=kw.get("nvd_before", ())),
        data_of(after, kev=kw.get("kev_after", [KEV]), nvd=kw.get("nvd_after", ())),
        kw.get("only"),
    )


def ids(items):
    return [item.advisory_id for item in items]


def test_two_identical_stores_report_nothing():
    same = [advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, vector=V3_HIGH)]

    result = pair(same, same)

    assert result.total == 0
    assert "Nothing changed" in render_text(result)


def test_an_advisory_only_the_new_store_holds_is_added():
    old = [advisory("GHSA-aaaa-aaaa-aaaa", DJANGO)]
    new = [*old, advisory("GHSA-bbbb-bbbb-bbbb", FLASK, published="2026-12-10T00:00:00Z")]

    result = pair(old, new)

    assert ids(result.added) == ["GHSA-bbbb-bbbb-bbbb"]
    assert result.added[0].published == "2026-12-10T00:00:00Z"
    assert result.counts["added"] == 1


def test_an_advisory_the_new_store_no_longer_holds_is_gone_and_not_called_withdrawn():
    old = [advisory("GHSA-aaaa-aaaa-aaaa", DJANGO), advisory("GHSA-bbbb-bbbb-bbbb", FLASK)]
    new = [old[0]]

    result = pair(old, new)

    assert ids(result.gone) == ["GHSA-bbbb-bbbb-bbbb"]
    text = render_text(result)
    assert "no longer in the data" in text
    assert "usually withdrawn" in text  # named as the usual cause, not as a fact the store holds


def test_a_record_that_moves_out_of_the_packages_in_scope_is_not_called_gone():
    other = affected_entry("PyPI", "not-in-the-eighteen", ("ECOSYSTEM", events("1.0", "2.0")))
    old = [advisory("GHSA-aaaa-aaaa-aaaa", DJANGO)]
    new = [advisory("GHSA-aaaa-aaaa-aaaa", other)]

    result = pair(old, new)

    assert result.gone == ()
    assert ids(result.left_scope) == ["GHSA-aaaa-aaaa-aaaa"]


def test_a_record_that_moves_into_the_packages_in_scope_is_not_called_added():
    other = affected_entry("PyPI", "not-in-the-eighteen", ("ECOSYSTEM", events("1.0", "2.0")))
    old = [advisory("GHSA-aaaa-aaaa-aaaa", other, published="2026-01-01T00:00:00Z")]
    new = [advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, published="2026-01-01T00:00:00Z")]

    result = pair(old, new)

    assert result.added == ()
    assert ids(result.entered_scope) == ["GHSA-aaaa-aaaa-aaaa"]


def test_a_moved_fix_is_a_change_with_the_old_and_new_range_named():
    moved = affected_entry("PyPI", "django", ("ECOSYSTEM", events("3.0", "3.0.7")))
    old = [advisory("GHSA-aaaa-aaaa-aaaa", DJANGO)]
    new = [advisory("GHSA-aaaa-aaaa-aaaa", moved)]

    result = pair(old, new)

    assert ids(result.changed) == ["GHSA-aaaa-aaaa-aaaa"]
    detail = " ".join(result.changed[0].what)
    assert "3.0.5" in detail
    assert "3.0.7" in detail


def test_a_changed_label_is_a_change():
    old = [advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, label="MODERATE")]
    new = [advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, label="CRITICAL")]

    result = pair(old, new)

    assert "MODERATE" in " ".join(result.changed[0].what)
    assert "CRITICAL" in " ".join(result.changed[0].what)


def test_an_nvd_score_that_arrives_is_a_change_even_when_the_advisory_itself_is_the_same():
    record = advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, cves=("CVE-2026-9",))

    result = pair(
        [record],
        [record],
        nvd_before=[nvd_record("CVE-2026-9")],
        nvd_after=[nvd_record("CVE-2026-9", vector=V3_CRITICAL)],
    )

    assert ids(result.changed) == ["GHSA-aaaa-aaaa-aaaa"]
    assert "9.8" in " ".join(result.changed[0].what)


def test_a_gained_alias_is_a_change():
    old = [advisory("GHSA-aaaa-aaaa-aaaa", DJANGO)]
    new = [advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, cves=("CVE-2026-2",))]

    result = pair(old, new)

    assert "CVE-2026-2" in " ".join(result.changed[0].what)


def test_a_record_with_one_open_span_and_one_fixed_span_compares_without_error():
    mixed = affected_entry(
        "PyPI", "django", ("ECOSYSTEM", events("3.0", "3.0.5")), ("ECOSYSTEM", events("4.0"))
    )
    plain_fixed = affected_entry("PyPI", "django", ("ECOSYSTEM", events("3.0", "3.0.5")))

    result = pair(
        [advisory("GHSA-aaaa-aaaa-aaaa", mixed)], [advisory("GHSA-aaaa-aaaa-aaaa", plain_fixed)]
    )

    assert ids(result.changed) == ["GHSA-aaaa-aaaa-aaaa"]


def test_an_advisory_that_is_only_edited_is_counted_and_not_listed():
    old = [advisory("GHSA-aaaa-aaaa-aaaa", DJANGO)]
    new = [advisory("GHSA-aaaa-aaaa-aaaa", DJANGO)]
    data_old, data_new = data_of(old), data_of(new)
    data_new.db.execute("UPDATE records SET raw_sha256 = ?", ("1" * 64,))

    result = compare(data_old, data_new)

    assert result.counts["text_edited_only"] == 1
    assert result.changed == ()
    assert result.total == 1


def test_a_cve_that_joins_kev_is_reported_with_its_date_and_ransomware_use():
    record = advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, cves=("CVE-2026-1",))
    other = {
        "cve": "CVE-2026-8",
        "dateAdded": "2026-12-02",
        "knownRansomwareCampaignUse": "Unknown",
    }

    result = pair([record], [record], kev_before=[other], kev_after=[other, KEV])

    assert [(k.advisory_id, k.cve, k.date_added, k.ransomware) for k in result.kev] == [
        ("GHSA-aaaa-aaaa-aaaa", "CVE-2026-1", "2026-12-01", "Known")
    ]


def test_a_cve_in_kev_in_both_is_not_reported():
    record = advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, cves=("CVE-2026-1",))

    assert pair([record], [record]).kev == ()


def test_an_advisory_that_gains_an_alias_already_in_kev_is_reported_as_kev():
    old = [advisory("GHSA-aaaa-aaaa-aaaa", DJANGO)]
    new = [advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, cves=("CVE-2026-1",))]

    result = pair(old, new)

    assert [k.cve for k in result.kev] == ["CVE-2026-1"]


def test_an_added_advisory_whose_cve_was_already_in_kev_is_reported_as_kev():
    new = [advisory("GHSA-bbbb-bbbb-bbbb", FLASK, cves=("CVE-2026-1",))]

    result = pair([], new)

    assert ids(result.added) == ["GHSA-bbbb-bbbb-bbbb"]
    assert [k.cve for k in result.kev] == ["CVE-2026-1"]


def test_an_old_store_with_no_kev_list_does_not_make_every_kev_cve_new():
    record = advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, cves=("CVE-2026-1",))

    result = pair([record], [record], kev_before=[])

    assert result.kev == ()
    assert result.kev_note is not None
    assert "no KEV" in render_text(result)


def test_a_record_for_a_package_outside_the_eighteen_is_ignored():
    other = affected_entry("PyPI", "not-in-the-eighteen", ("ECOSYSTEM", events("1.0", "2.0")))

    assert pair([], [advisory("GHSA-aaaa-aaaa-aaaa", other)]).total == 0


def test_the_package_filter_keeps_only_the_named_packages():
    new = [advisory("GHSA-aaaa-aaaa-aaaa", DJANGO), advisory("GHSA-bbbb-bbbb-bbbb", WS)]

    result = pair([], new, only=frozenset({"django"}))

    assert ids(result.added) == ["GHSA-aaaa-aaaa-aaaa"]


def test_a_record_with_two_packages_is_judged_on_the_packages_that_are_kept():
    both = advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, FLASK)
    moved_flask = affected_entry("PyPI", "flask", ("ECOSYSTEM", events("1.0", "1.9")))
    after = advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, moved_flask)

    assert pair([both], [after], only=frozenset({"django"})).total == 0
    assert ids(pair([both], [after], only=frozenset({"flask"})).changed) == ["GHSA-aaaa-aaaa-aaaa"]


def test_packages_the_two_stores_do_not_share_are_named_and_not_compared():
    old = data_of([advisory("GHSA-aaaa-aaaa-aaaa", DJANGO)])
    new = data_of([advisory("GHSA-aaaa-aaaa-aaaa", DJANGO), advisory("GHSA-bbbb-bbbb-bbbb", FLASK)])
    old.db.execute("DELETE FROM corpus_packages WHERE package = 'flask'")

    result = compare(old, new)

    assert result.added == ()
    assert result.packages_differ == ("PyPI flask",)
    assert "PyPI flask" in render_text(result)


def test_hostile_text_in_every_printed_field_is_shown_by_its_code():
    bad = "\x1b]0;x\x07"
    old = [advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, label="HIGH")]
    moved = affected_entry("PyPI", "django", ("ECOSYSTEM", events("3.0", "3.0.9" + bad)))
    new = [
        advisory("GHSA-aaaa-aaaa-aaaa", moved, label="HIGH" + bad, cves=("CVE-2026-1" + bad,)),
        advisory("GHSA-bbb" + bad, FLASK, published="2026" + bad),
    ]
    kev = {"cve": "CVE-2026-1" + bad, "dateAdded": "2026" + bad, "knownRansomwareCampaignUse": bad}

    text = render_text(pair(old, new, kev_before=[KEV], kev_after=[KEV, kev]))

    assert "\x1b" not in text
    assert "\x07" not in text
    assert "\\x1b" in text


def test_the_text_and_the_json_come_from_one_result_and_agree_on_the_counts():
    old = [advisory("GHSA-aaaa-aaaa-aaaa", DJANGO)]
    new = [*old, advisory("GHSA-bbbb-bbbb-bbbb", FLASK)]

    result = pair(old, new)
    figures = result.to_json()

    assert figures["counts"]["added"] == 1
    assert figures["total"] == result.total == 1
    assert figures["added"][0]["advisory_id"] == "GHSA-bbbb-bbbb-bbbb"
    assert "1 added" in render_text(result)


def test_the_output_is_the_same_whatever_order_the_rows_were_inserted_in():
    one = [advisory("GHSA-aaaa-aaaa-aaaa", DJANGO), advisory("GHSA-bbbb-bbbb-bbbb", FLASK)]

    forward = render_text(pair([], one))
    backward = render_text(pair([], list(reversed(one))))

    assert forward == backward


def test_the_text_says_what_the_unit_is_and_gives_the_snapshot_dates():
    text = render_text(pair([], [advisory("GHSA-aaaa-aaaa-aaaa", DJANGO)]))

    assert "advisories, not CVEs" in text
    assert "2026-12-19" in text


def test_the_stores_are_opened_so_that_nothing_can_be_written_through_them(tmp_path):
    from advisor import store

    path = tmp_path / "a.db"
    target = sqlite3.connect(path)
    data_of([advisory("GHSA-aaaa-aaaa-aaaa", DJANGO)]).db.backup(target)
    target.close()
    before = path.read_bytes()

    db = store.open_readonly(path)
    with pytest.raises(sqlite3.OperationalError):
        db.execute("DELETE FROM records")
    db.close()

    assert path.read_bytes() == before


# The command, over two small stores of its own.


@pytest.fixture
def two(tmp_path, monkeypatch):
    def snap(name, date, advisories, kev):
        folder = tmp_path / name
        folder.mkdir()
        target = sqlite3.connect(folder / "advisor.db")
        data_of(advisories, kev=kev).db.backup(target)
        target.close()
        (folder / "manifest.json").write_text(
            json.dumps({"sources": {"kev": {"fetched_at": f"{date}T09:00:00Z"}}}), encoding="utf-8"
        )
        here = folder / "x"
        return snapshots.Snapshot(
            name,
            date,
            folder / "raw",
            folder / "manifest.json",
            folder / "advisor.db",
            here,
            here,
            here,
            here,
        )

    found = [
        snap("old111old111", "2026-11-01", [advisory("GHSA-aaaa-aaaa-aaaa", DJANGO)], [KEV]),
        snap(
            "new222new222",
            "2026-12-19",
            [advisory("GHSA-aaaa-aaaa-aaaa", DJANGO), advisory("GHSA-bbbb-bbbb-bbbb", FLASK)],
            [KEV],
        ),
    ]
    monkeypatch.setattr(snapshots, "load", lambda root=snapshots.ROOT: found)
    return tmp_path, found


def test_changes_with_no_arguments_compares_the_two_newest_and_exits_0(two, capsys):
    code = main(["changes"])

    out = capsys.readouterr().out
    assert code == 0
    assert "2026-11-01" in out
    assert "GHSA-bbbb-bbbb-bbbb" in out


def test_changes_json_has_counts_and_a_total(two, capsys):
    assert main(["changes", "--json"]) == 0

    figures = json.loads(capsys.readouterr().out)
    assert figures["total"] == 1
    assert figures["counts"]["added"] == 1


def test_the_same_snapshot_named_by_date_and_by_id_is_refused(two, capsys):
    code = main(["changes", "--from", "2026-12-19", "--to", "new222new222"])

    assert code == 2
    assert "same snapshot" in capsys.readouterr().err


def test_a_from_that_is_newer_than_the_to_is_refused(two, capsys):
    assert main(["changes", "--from", "2026-12-19", "--to", "2026-11-01"]) == 2
    assert "older" in capsys.readouterr().err


def test_the_oldest_snapshot_has_no_one_before_it(two, capsys):
    assert main(["changes", "--to", "2026-11-01"]) == 2
    assert "no snapshot before" in capsys.readouterr().err


def test_a_snapshot_with_no_store_is_refused_and_says_how_to_build_it(two, capsys):
    _, found = two
    found[0].store.unlink()

    assert main(["changes"]) == 2
    assert "ingest build" in capsys.readouterr().err


def test_the_environment_snapshot_is_ignored(two, capsys, monkeypatch):
    monkeypatch.setenv("ADVISOR_SNAPSHOT", "2026-11-01")

    assert main(["changes"]) == 0
    assert "GHSA-bbbb-bbbb-bbbb" in capsys.readouterr().out


def test_a_store_with_no_tables_is_one_plain_line_and_exit_2(two, capsys):
    _, found = two
    found[1].store.write_bytes(b"")

    assert main(["changes"]) == 2
    assert capsys.readouterr().err.strip() != ""


def test_a_requirements_file_limits_the_packages_and_names_what_it_skipped(two, capsys):
    folder, _ = two
    reqs = folder / "requirements.txt"
    reqs.write_text("django==3.0.4\nnumpy==1.26.4\nws==1.0.0\n", encoding="utf-8")

    code = main(["changes", "--requirements", str(reqs)])

    out = capsys.readouterr().out
    assert code == 0
    assert "GHSA-bbbb-bbbb-bbbb" not in out  # a flask advisory, and flask is not in the file
    assert "1 package" in out
    assert "numpy" in out  # named as not covered


def test_a_requirements_file_with_no_covered_package_is_refused_not_an_all_clear(two, capsys):
    folder, _ = two
    reqs = folder / "requirements.txt"
    reqs.write_text("numpy==1.26.4\n", encoding="utf-8")

    assert main(["changes", "--requirements", str(reqs)]) == 2
    assert "none of the packages" in capsys.readouterr().err


def test_a_pypi_name_that_is_also_an_npm_package_matches_only_the_pypi_one(two, capsys):
    folder, _ = two
    reqs = folder / "requirements.txt"
    reqs.write_text("ws==1.0.0\n", encoding="utf-8")

    assert main(["changes", "--requirements", str(reqs)]) == 2


def test_a_closed_pipe_ends_changes_with_exit_1(two, monkeypatch):
    def broken(content):
        raise BrokenPipeError

    monkeypatch.setattr(module, "emit", broken)

    assert main(["changes"]) == 1


def test_the_error_class_is_one_the_command_line_knows():
    assert ChangesError in module.KNOWN


def test_an_added_advisory_published_before_the_older_snapshot_is_marked_as_missed_by_it():
    early = advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, published="2026-01-01T00:00:00Z")

    text = render_text(pair([], [early]))

    assert "before the older snapshot" in text


def test_a_filter_that_leaves_no_package_in_both_stores_is_refused_not_called_unchanged():
    old = data_of([advisory("GHSA-aaaa-aaaa-aaaa", DJANGO)])
    new = data_of([advisory("GHSA-aaaa-aaaa-aaaa", DJANGO), advisory("GHSA-bbbb-bbbb-bbbb", FLASK)])
    old.db.execute("DELETE FROM corpus_packages WHERE package = 'flask'")

    with pytest.raises(ChangesError, match="flask"):
        compare(old, new, frozenset({"flask"}))


def test_an_advisory_that_is_both_added_and_known_exploited_is_one_in_the_total():
    new = [advisory("GHSA-bbbb-bbbb-bbbb", FLASK, cves=("CVE-2026-1",))]

    result = pair([], new)

    assert result.counts["added"] == 1
    assert result.counts["kev"] == 1
    assert result.total == 1


def test_a_known_exploited_line_lists_only_the_packages_the_run_was_limited_to():
    both = advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, FLASK, cves=("CVE-2026-1",))
    old = advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, FLASK)

    result = pair([old], [both], only=frozenset({"django"}))

    assert result.kev[0].packages == ("django",)


def test_a_change_of_range_type_names_the_type_so_the_change_can_be_seen():
    as_ecosystem = affected_entry("PyPI", "django", ("ECOSYSTEM", events("3.0", "3.0.5")))
    as_semver = affected_entry("PyPI", "django", ("SEMVER", events("3.0", "3.0.5")))

    result = pair(
        [advisory("GHSA-aaaa-aaaa-aaaa", as_ecosystem)],
        [advisory("GHSA-aaaa-aaaa-aaaa", as_semver)],
    )

    text = " ".join(result.changed[0].what)
    assert "ECOSYSTEM" in text
    assert "SEMVER" in text


def test_a_requirements_line_that_could_not_be_read_is_named_and_not_dropped(two, capsys):
    folder, _ = two
    reqs = folder / "requirements.txt"
    reqs.write_text("django==3.0.4\n???\n", encoding="utf-8")

    assert main(["changes", "--requirements", str(reqs)]) == 0
    assert "line 2" in capsys.readouterr().out


def test_an_empty_from_is_refused_by_the_name_of_the_option_given(two, capsys):
    assert main(["changes", "--from", ""]) == 2
    assert "--from is empty" in capsys.readouterr().err


def test_the_default_older_snapshot_skips_one_with_no_store_and_uses_the_one_before(
    two, capsys, monkeypatch
):
    from dataclasses import replace

    folder, found = two
    middle = replace(found[0], id="mid333mid333", date="2026-12-05", store=folder / "gone.db")
    monkeypatch.setattr(snapshots, "load", lambda root=snapshots.ROOT: [found[0], middle, found[1]])

    assert main(["changes"]) == 0
    assert "from 2026-11-01" in capsys.readouterr().out


@pytest.mark.parametrize("line", ["-r base.txt", "-c constraints.txt"])
def test_a_requirements_file_that_includes_another_is_refused_not_taken_as_complete(
    two, capsys, line
):
    folder, _ = two
    reqs = folder / "requirements.txt"
    reqs.write_text(f"{line}\ndjango==3.0.4\n", encoding="utf-8")

    assert main(["changes", "--requirements", str(reqs)]) == 2
    assert "does not follow" in capsys.readouterr().err


def test_an_edit_to_a_package_outside_the_filter_is_not_counted_as_an_edit_of_the_filtered_ones():
    both = advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, FLASK)
    old, new = data_of([both]), data_of([both])
    new.db.execute("UPDATE records SET raw_sha256 = ?", ("1" * 64,))

    limited = compare(old, new, frozenset({"django"}))

    assert limited.total == 0
    assert "No change found" in render_text(limited)
    assert compare(old, new).counts["text_edited_only"] == 1


def test_a_limited_run_does_not_claim_zero_edits_or_nothing_changed_when_it_did_not_count_them():
    both = advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, FLASK)
    old, new = data_of([both]), data_of([both])
    new.db.execute("UPDATE records SET raw_sha256 = ?", ("1" * 64,))

    limited = compare(old, new, frozenset({"django"}))
    text = render_text(limited)

    assert limited.counts["text_edited_only"] is None
    assert limited.to_json()["counts"]["text_edited_only"] is None
    assert "0 edited" not in text
    assert "not counted" in text
    assert "Nothing changed." not in text
    assert limited.covered == ("django",)


def test_a_hostile_include_line_is_shown_by_its_code_in_the_error(two, capsys):
    folder, _ = two
    reqs = folder / "requirements.txt"
    reqs.write_text("-r \x1b]0;owned\x07\ndjango==3.0.4\n", encoding="utf-8")

    assert main(["changes", "--requirements", str(reqs)]) == 2

    err = capsys.readouterr().err
    assert "\x1b" not in err
    assert "\x07" not in err
    assert "\\x1b" in err


def test_a_comparison_that_skipped_part_does_not_end_on_a_bare_nothing_changed():
    record = advisory("GHSA-aaaa-aaaa-aaaa", DJANGO, cves=("CVE-2026-1",))

    text = render_text(pair([record], [record], kev_before=[]))

    assert "KEV was not compared" in text
    assert "Nothing changed." not in text
    assert "No change found in what was compared" in text

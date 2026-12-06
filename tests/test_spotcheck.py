"""The spot-check sample and sheet. No test here reads a test question."""

import json
import re
from pathlib import Path

from generation_world import reply
from script_loader import load_script

ROOT = Path(__file__).resolve().parent.parent
spotcheck = load_script("spotcheck_for_tests", ROOT / "scripts" / "spotcheck.py")

TYPES = ["lookup", "version", "disagree", "multihop", "abstain"]
QUESTIONS = [
    {"id": f"{t[:2]}-{n:03d}", "type": t, "question": f"Q {t} {n}?"}
    for t in TYPES
    for n in range(1, 11)
]


def test_the_draw_is_seeded_stratified_distinct_and_hides_nothing_but_the_row():
    sample = spotcheck.draw(QUESTIONS)

    assert sample == spotcheck.draw(QUESTIONS)
    assert [e["n"] for e in sample] == list(range(1, 25))
    assert len({e["id"] for e in sample}) == 24
    assert sum(e["row"] == "B" for e in sample) == 6
    by_id = {q["id"]: q["type"] for q in QUESTIONS}
    counts = {t: sum(by_id[e["id"]] == t for e in sample if e["row"] == "G") for t in TYPES}
    assert counts == {"lookup": 4, "version": 4, "disagree": 4, "multihop": 3, "abstain": 3}
    assert set(sample[0]) == {"n", "id", "row"}


def test_links_are_built_from_the_ids_alone():
    found = spotcheck.links("See ghsa-ABCD-efgh-1234 and cve-2020-0001, then GHSA-abcd-efgh-1234.")

    assert found == [
        ("GHSA-abcd-efgh-1234", "https://github.com/advisories/GHSA-abcd-efgh-1234"),
        ("CVE-2020-0001", "https://nvd.nist.gov/vuln/detail/CVE-2020-0001"),
    ]


def test_the_reader_view_escapes_what_a_model_wrote_and_names_a_declined_reply():
    shown = spotcheck.reader_view(reply(value="<script>alert(1)</script>", explanation="a & b"))
    declined = spotcheck.reader_view(reply(abstain=True, explanation="Not here."))
    unreadable = spotcheck.reader_view("<b>not json</b>")

    assert "<script>" not in shown and "&lt;script&gt;" in shown and "a &amp; b" in shown
    assert "declined" in declined.lower() and "Not here." not in declined
    assert "<b>not json</b>" not in unreadable and "&lt;b&gt;not json&lt;/b&gt;" in unreadable


def test_every_field_a_model_can_fill_reaches_the_reader_escaped():
    hostile = "<img src=x onerror=alert(1)>"
    disagreement = {"flagged": True, "values": {"github": f"8.0 {hostile}", "nvd": hostile}}
    shown = spotcheck.reader_view(
        reply(
            verdict="yes",
            ids=[f"GHSA-aaaa-aaaa-aaaa{hostile}"],
            value=hostile,
            disagreement=disagreement,
            explanation=hostile,
        )
    )

    assert "<img" not in shown and "onerror=alert(1)>" not in shown
    assert shown.count("&lt;img src=x onerror=alert(1)&gt;") == 5  # ids, value, two scores, prose


def test_a_section_escapes_the_question_and_links_only_the_ids_it_finds():
    entry = {"n": 7}
    question = "<script>x</script> Is GHSA-aaaa-aaaa-aaaa fixed?"

    page = spotcheck.section(entry, question, reply(explanation="See CVE-2020-0001."))

    assert "<script>" not in page and "&lt;script&gt;x&lt;/script&gt;" in page
    assert 'href="https://github.com/advisories/GHSA-aaaa-aaaa-aaaa"' in page
    assert 'href="https://nvd.nist.gov/vuln/detail/CVE-2020-0001"' in page
    assert 'name="m7"' in page


def test_the_sheet_shows_no_gold_no_verdict_and_no_row(tmp_path, monkeypatch):
    monkeypatch.setattr(spotcheck, "RESULTS", tmp_path)
    questions = {q["id"]: q for q in QUESTIONS}
    sample = spotcheck.draw(QUESTIONS)
    for row, name in spotcheck.FILES["dev"].items():
        lines = [{"id": q["id"], "run": 1, "text": reply(value=f"{row}-reply")} for q in QUESTIONS]
        body = "".join(json.dumps(x) + "\n" for x in lines)
        (tmp_path / name).write_text(body, encoding="utf-8")

    page = spotcheck.build_sheet("dev", sample, questions)

    sections = page[page.index("<section") :]
    assert page.count("<section") == 24
    for hidden in ("gold", "checker", "correct", "baseline", "route", "scorer"):
        assert hidden not in sections.lower()
    # Nothing names the row: no label of it, no attribute for it, no results file.
    assert not re.search(r"data-row|\brow\b|generation-dev|baseline-dev", sections, re.I)
    marked = re.findall(r'<section data-n="(\d+)">.*?Value: <b>([GB])-reply</b>', sections, re.S)
    shown = dict(marked)
    assert len(shown) == 24
    # The reply in each place is the one from the row the draw gave that place, so a row is read
    # from the right file even though the sheet never says which one it is.
    assert {str(e["n"]): e["row"] for e in sample} == shown


def test_a_key_a_model_adds_to_the_disagreement_values_reaches_the_reader_escaped():
    answer = reply(
        disagreement={
            "flagged": True,
            "values": {"github": "7.5", "nvd": "7.4", "<script>x</script>": "1"},
        }
    )

    shown = spotcheck.reader_view(answer)

    assert "<script>" not in shown
    assert "&lt;script&gt;x&lt;/script&gt; 1" in shown

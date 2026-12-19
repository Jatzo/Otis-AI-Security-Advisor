"""The live search on the replay page, driven the way a visitor drives it.

The page is copied to a temporary folder with a small probe script (search_probe.js), served over
http because a browser will not let a file page fetch another file, and loaded in a real
Chromium. The probe types, changes the address and clicks, and writes down what the page shows
after each step. Hostile text goes in through the corpus, the address and the box, and none of it
may become an element, a script or a link outside the two allowed hosts. The page's own policy is
in force, so a payload that became an element would still be caught by looking for the element.
"""

import contextlib
import functools
import http.server
import json
import re
import shutil
import threading
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import quote, unquote

import pytest
from test_render import PAYLOADS, Collect, dump_url
from test_replay_demo import harness

from advisor.web.view import GITHUB, NVD

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "docs" / "demo"
PROBE = Path(__file__).parent / "search_probe.js"
ERRORS = Path(__file__).parent / "search_errors.js"

OFF_TOPIC = (
    "This search covers 18 open-source packages and advisory or CVE IDs. "
    "Name one of them, for example django 3.0.4."
)
DECLINE_NOTE = (
    "These records are about the question, but none of them answers it, so Otis should decline it."
)
TOO_LONG = "Keep the question under 500 characters."
RENDER_FAILED = "The results could not be shown."
ZERO_NOTE = (
    "Records scored 0.00 match only words found in most records, so their order is a tie-break "
    "and not relevance."
)
NOTHING_TYPED = "Type a question about an advisory or a package."

RESULT_TAGS = {"ol", "li", "p", "a", "span", "ul"}
RESULT_ATTRIBUTES = {"class", "href", "rel", "target"}
# Every element the search section may hold, and the attributes each may carry.
# The pinned snapshot's records, which the saved answers and every golden file below belong to.
SAVED_RECORDS = "corpus.json"
LATEST_RECORDS = "corpus-2026-12-19.json"
SECTION_ATTRIBUTES = {
    "h2": {"id"}, "p": {"id", "class", "role"}, "label": {"for"}, "div": {"id", "class"},
    "input": {"id", "type", "autocomplete", "spellcheck", "placeholder"},
    "select": {"id"}, "option": {"value", "data-snapshot", "selected"},
    "ol": {"class"}, "ul": {"class"}, "li": {"class"}, "span": {"class"},
    "a": {"class", "href", "rel", "target"},
}  # fmt: skip


@pytest.fixture(scope="module")
def data() -> dict:
    return json.loads((DEMO / "data.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def golden() -> dict:
    found = json.loads((ROOT / "tests" / "fixtures" / "search-golden.json").read_text("utf-8"))
    return {q["q"]: q for q in found["queries"]}


def bare(unit_id: str) -> str:
    return unit_id.split(":", 1)[1]


def question(data: dict, qid: str) -> dict:
    return next(q for q in data["questions"] if q["id"] == qid)


# --- serving the page and reading what it shows -----------------------------------------------


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args) -> None:
        pass


@contextlib.contextmanager
def served(folder: Path):
    server = http.server.ThreadingHTTPServer(
        ("127.0.0.1", 0), functools.partial(Quiet, directory=str(folder))
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def session(
    tmp_path: Path,
    fragment: str,
    plan: list[dict],
    corpus: dict | None = None,
    saved: dict | None = None,
    search_script: bool = True,
    saved_file: bool = True,
    early: list[dict] | None = None,
    size: tuple[int, int] | None = None,
    records: str = SAVED_RECORDS,
):
    """Loads the page at `#fragment`, runs the plan, and returns the probe's notes: one after the
    load and one after each step. `corpus` and `saved` replace corpus.json and data.json in the
    copy, `search_script=False` leaves search-core.js out of it, and `saved_file=False` leaves
    data.json out. `early` steps run at once, before the saved answers have loaded. `size` is the
    window's width and height, with no scrollbars. `records` is the file the picker starts on: the
    pinned snapshot's, unless a test is about the default."""
    site = tmp_path / "site"
    shutil.copytree(DEMO, site)
    shutil.copy(PROBE, site / "search_probe.js")
    shutil.copy(ERRORS, site / "search_errors.js")
    script = (
        "window.__plan = "
        + json.dumps(plan)
        + "; window.__early = "
        + json.dumps(early or [])
        + ";"
    )
    (site / "plan.js").write_text(script, encoding="utf-8")
    page = (site / "index.html").read_text(encoding="utf-8")
    scripts = '<script src="plan.js"></script><script src="search_probe.js"></script></body>'
    page = page.replace("</body>", scripts)
    # The error counter goes first, so it also sees what the page's own scripts do on load.
    page = page.replace("</head>", '<script src="search_errors.js"></script></head>')
    if records != LATEST_RECORDS:
        # The page starts on the latest records. Move "selected" to the file the test is about.
        latest = f'<option value="{LATEST_RECORDS}"'
        wanted = f'<option value="{records}"'
        assert latest in page and wanted in page
        page = page.replace(" selected>", ">", 1).replace(wanted, wanted + " selected", 1)
    if not search_script:
        page = page.replace('<script src="search-core.js"></script>', "")
    (site / "index.html").write_text(page, encoding="utf-8")
    if corpus is not None:
        for name in (SAVED_RECORDS, LATEST_RECORDS):
            (site / name).write_text(json.dumps(corpus), encoding="utf-8")
    if saved is not None:
        (site / "data.json").write_text(json.dumps(saved), encoding="utf-8")
    if not saved_file:
        (site / "data.json").unlink()
    with served(site) as port:
        html = dump_url(
            f"http://127.0.0.1:{port}/index.html#{fragment}", tmp_path / "profile", size
        )
    page_flags = Collect()
    page_flags.feed(html)
    assert page_flags.html_flags.get("data-done") == "1", "the probe did not finish"
    return json.loads(page_flags.html_flags["data-notes"])


def assert_page_made_it(note: dict) -> None:
    """Everything in the search section is an element the page makes, with the attributes it
    sets, and a link only to the two allowed hosts."""
    assert note["errors"] == 0, note["label"]
    for node in note["structure"]:
        tag, attributes = node["tag"], set(node["attributes"])
        assert tag in SECTION_ATTRIBUTES, (
            f"{note['label']}: an element the page did not make: {tag}"
        )
        assert attributes <= SECTION_ATTRIBUTES[tag], f"{note['label']}: {tag} has {attributes}"
        if node["inResults"]:
            assert tag in RESULT_TAGS and attributes <= RESULT_ATTRIBUTES
        if tag == "a":
            assert node["href"].startswith((GITHUB, NVD)), f"{note['label']}: {node['href']}"
            assert node["rel"] == "noopener noreferrer"


# --- a visitor's session ----------------------------------------------------------------------


def test_a_search_link_a_typed_query_and_the_buttons_behave_like_the_real_search(
    tmp_path, data, golden
):
    corpus_size = len(json.loads((DEMO / "corpus.json").read_text("utf-8"))["units"])
    vr5, mh4, lk3, ab6 = (question(data, q) for q in ("vr-005", "mh-004", "lk-003", "ab-006"))
    top = {
        q["question"]: [bare(u) for u, _ in golden[q["question"]]["top"][:10]]
        for q in (vr5, mh4, lk3, ab6)
    }
    plan = [
        {"set": ""},
        {"set": "requests proxy"},
        {"hash": "#lk-003"},
        {"hash": "#search=django%203.0.4"},
        {"set": mh4["question"]},
        {"hash": "#lk-003"},
        {"click": "#detail .try"},
        {"set": "how do I cook an egg"},
        {"set": "django " + "x" * 501},
        {"set": "   "},
        {"set": ab6["question"]},
        {"set": lk3["question"] + " "},
    ]
    notes = session(tmp_path, "search=" + quote(vr5["question"], safe=""), plan)
    named = {n["label"]: n for n in notes}
    for note in notes:
        assert_page_made_it(note)

    # The link opens the search, is not overwritten by the first question, and is marked.
    load = named["load"]
    assert unquote(load["hash"][len("#search=") :]) == vr5["question"]
    assert load["query"] == vr5["question"]
    assert load["ids"] == top[vr5["question"]]
    assert load["added"] == 0, "opening a search link must not add a history entry"
    assert load["status"].startswith(f"The top 10 of {corpus_size:,} records")
    assert len(load["needed"]) == len(vr5["evidence"]) == 1 and load["missing"] == []

    # An empty box shows nothing and clears the address.
    assert (named["step 0"]["ids"], named["step 0"]["status"]) == ([], "")
    first_question = data["questions"][0]["id"]
    assert named["step 0"]["hash"] == "#" + first_question  # the question shown, not nothing
    # Typing searches, and the address follows it.
    assert (
        len(named["step 1"]["ids"]) == 10 and named["step 1"]["hash"] == "#search=requests%20proxy"
    )
    # A question link changes the question and leaves the box alone: the last action wins.
    assert "lk-003" in named["step 2"]["kicker"] and named["step 2"]["query"] == "requests proxy"
    # A pasted or followed search link is applied while the page is open.
    assert named["step 3"]["query"] == "django 3.0.4" and len(named["step 3"]["ids"]) == 10
    # A dev question typed in full is marked, and what it needs outside the top 10 is listed.
    typed = named["step 4"]
    outside = [bare(u) for u in mh4["evidence"] if bare(u) not in top[mh4["question"]]]
    assert typed["ids"] == top[mh4["question"]] and typed["missing"] == outside and outside
    assert len(typed["needed"]) == len(mh4["evidence"]) - len(outside)
    # The button in the answer view searches with that question.
    pressed = named["step 6"]
    assert pressed["query"] == lk3["question"] and pressed["ids"] == top[lk3["question"]]
    assert unquote(pressed["hash"][len("#search=") :]) == lk3["question"]
    # Off topic, too long and blank queries are refused with the messages the page promises.
    assert (named["step 7"]["status"], named["step 7"]["ids"]) == (OFF_TOPIC, [])
    assert (named["step 8"]["status"], named["step 8"]["ids"]) == (TOO_LONG, [])
    assert named["step 8"]["hash"] == "#lk-003"  # the question open at the time
    assert (named["step 9"]["status"], named["step 9"]["ids"]) == (NOTHING_TYPED, [])
    # A question Otis should decline has a related record, which is not "needed" for an answer.
    declined = named["step 10"]
    assert declined["ids"] == top[ab6["question"]]
    assert declined["needed"] == ["Related"] * len(ab6["evidence"]) and declined["missing"] == []
    assert declined["notes"] == [DECLINE_NOTE]
    # A question pasted with a trailing space is still recognised.
    pasted = named["step 11"]
    assert len(pasted["needed"]) == len(lk3["evidence"]) and pasted["notes"] != []


@pytest.fixture(scope="module")
def latest_golden() -> dict:
    path = ROOT / "tests" / "fixtures" / "search-golden-2026-12-19.json"
    return {q["q"]: q for q in json.loads(path.read_text("utf-8"))["queries"]}


def top_ten(golden_for: dict, text: str) -> list[str]:
    return [bare(u) for u, _ in golden_for[text]["top"][:10]]


def test_the_page_starts_on_the_latest_records_and_the_picker_switches_between_snapshots(
    tmp_path, data, golden, latest_golden
):
    asked = question(data, "vr-005")["question"]
    plan = [{"choose": SAVED_RECORDS}, {"choose": LATEST_RECORDS}, {"set": ""}]
    notes = session(tmp_path, "search=" + quote(asked, safe=""), plan, records=LATEST_RECORDS)
    named = {n["label"]: n for n in notes}
    for note in notes:
        assert_page_made_it(note)

    load, saved, latest, emptied = (named[k] for k in ("load", "step 0", "step 1", "step 2"))
    assert load["records"] == LATEST_RECORDS
    assert load["ids"] == top_ten(latest_golden, asked)
    assert load["status"] == "The top 10 of 1,261 records, best first."
    # The marks for the records a question needs belong to the saved answers' records only.
    assert load["needed"] == [] and load["missing"] == [] and load["notes"] == []
    assert load["stamp"] == "Records as of 2026-12-19 (4777ee79202c)."
    # Choosing the saved answers' records searches those, with the same query and the same box.
    assert saved["records"] == SAVED_RECORDS and saved["query"] == asked
    assert saved["ids"] == top_ten(golden, asked)
    assert saved["status"] == "The top 10 of 1,174 records, best first."
    assert len(saved["needed"]) == len(question(data, "vr-005")["evidence"]) == 1
    assert saved["stamp"] == "Records as of 2026-11-01 (2d04b933ea7b)."
    assert latest["ids"] == load["ids"] and latest["stamp"] == load["stamp"]
    # With the box empty there is no result list, so there is no snapshot line either.
    assert emptied["stamp"] == "" and emptied["ids"] == []


def test_a_saved_questions_own_search_uses_the_records_it_was_answered_from(tmp_path, data, golden):
    asked = question(data, "lk-003")["question"]
    notes = session(tmp_path, "lk-003", [{"click": "#detail .try"}], records=LATEST_RECORDS)
    named = {n["label"]: n for n in notes}

    assert named["load"]["records"] == LATEST_RECORDS  # nothing has been searched yet
    pressed = named["step 0"]
    assert pressed["records"] == SAVED_RECORDS and pressed["query"] == asked
    assert pressed["ids"] == top_ten(golden, asked)
    assert pressed["stamp"] == "Records as of 2026-11-01 (2d04b933ea7b)."


def test_a_records_name_that_is_not_one_of_the_pickers_is_never_fetched(tmp_path):
    notes = session(
        tmp_path,
        "",
        [{"choose": "../../secret.json"}, {"set": "django 3.0.4"}],
        records=LATEST_RECORDS,
    )
    after = notes[-1]

    assert after["errors"] == 0 and len(after["ids"]) == 10
    assert after["records"] in ("", SAVED_RECORDS)  # no option matches, so none is selected
    assert after["status"] == "The top 10 of 1,174 records, best first."


def test_a_slow_answer_does_not_appear_after_the_box_was_cleared(tmp_path):
    # The first query starts the corpus loading and the box is emptied before it arrives.
    notes = session(tmp_path, "", [{"sequence": [{"set": "django"}, {"set": ""}]}])
    cleared = notes[1]
    assert (cleared["query"], cleared["ids"], cleared["status"]) == ("", [], "")
    assert cleared["errors"] == 0


def test_the_search_works_when_the_saved_answers_cannot_be_loaded(tmp_path):
    notes = session(
        tmp_path, "search=django%203.0.4", [{"set": "requests proxy"}], saved_file=False
    )
    assert len(notes[0]["ids"]) == 10 and notes[0]["query"] == "django 3.0.4"
    assert len(notes[1]["ids"]) == 10 and notes[1]["query"] == "requests proxy"
    assert all(note["errors"] == 0 for note in notes)


def test_a_query_typed_before_the_saved_answers_arrive_keeps_its_address(tmp_path):
    notes = session(tmp_path, "", [], early=[{"set": "django 3.0.4"}])
    assert notes[0]["hash"] == "#search=django%203.0.4", "the first question took over the address"
    assert notes[0]["query"] == "django 3.0.4" and len(notes[0]["ids"]) == 10


def test_a_search_link_with_a_line_break_searches_what_the_box_shows(tmp_path):
    notes = session(tmp_path, "search=requests%0Aproxy", [])
    assert unquote(notes[0]["hash"][len("#search=") :]) == notes[0]["query"]


def test_an_excerpt_is_never_cut_in_the_middle_of_a_character(tmp_path):
    corpus = json.loads((DEMO / "corpus.json").read_text(encoding="utf-8"))
    corpus["units"][0]["header"] += " zzquery django"
    corpus["units"][0]["body"] = "a" + "\U0001f600" * 300 + " zzquery django"
    notes = session(tmp_path, "search=zzquery%20django", [], corpus)
    cut = notes[0]["excerpts"][0]
    assert cut.endswith("...") and not re.search("[\ud800-\udbff]\\.\\.\\.$", cut)


def test_the_probe_counts_a_failure_inside_a_promise_callback_and_not_only_script_errors(tmp_path):
    """Every errors == 0 in this file means something only if a rejected promise would count."""
    notes = session(tmp_path, "", [], early=[{"rejectUnhandled": True}])
    assert notes[0]["errors"] >= 1


def test_a_failure_while_building_the_results_is_said_so_and_does_not_leave_loading_on_screen(
    tmp_path,
):
    notes = session(tmp_path, "", [], early=[{"breakSearch": True}, {"set": "django 3.0.4"}])
    assert notes[0]["status"] == RENDER_FAILED
    assert notes[0]["ids"] == [] and notes[0]["errors"] == 0


def test_a_failure_after_the_hits_are_drawn_takes_them_off_the_page(tmp_path, data):
    needs_a_list = question(data, "mh-004")["question"]
    plan = [{"breakRender": True}, {"set": needs_a_list}]
    notes = session(tmp_path, "", plan)
    assert notes[-1]["status"] == RENDER_FAILED
    assert notes[-1]["ids"] == [] and notes[-1]["errors"] == 0


def test_an_id_query_says_why_most_of_its_results_score_zero_and_an_ordinary_one_does_not(
    tmp_path,
):
    by_id = session(tmp_path / "id", "search=GHSA-3gh2-xw74-jmcw", [])[0]
    assert by_id["status"].startswith("The top 10 of") and ZERO_NOTE in by_id["status"]
    ordinary = session(tmp_path / "words", "search=django%203.0.4", [])[0]
    assert ZERO_NOTE not in ordinary["status"]


def test_clearing_the_box_puts_the_open_question_back_in_the_address(tmp_path):
    plan = [{"set": "django 3.0.4"}, {"set": ""}, {"set": "django 3.0.4"}, {"set": "x" * 501}]
    notes = session(tmp_path, "lk-003", plan)
    assert [n["hash"] for n in notes[2::2]] == ["#lk-003", "#lk-003"]
    assert "lk-003" in notes[2]["kicker"] and "lk-003" in notes[4]["kicker"]


def test_a_page_with_no_question_yet_clears_the_address_when_the_box_is_cleared(tmp_path):
    notes = session(tmp_path, "", [], saved_file=False, early=[{"set": "django"}, {"set": ""}])
    assert notes[0]["hash"] == ""


def test_a_refused_address_write_does_not_stop_the_search(tmp_path):
    plan = [{"breakHistory": True}, {"set": "django 3.0.4"}]
    notes = session(tmp_path, "", plan)
    assert notes[2]["errors"] == 0 and len(notes[2]["ids"]) == 10


def test_the_count_is_worded_for_one_record_and_for_several(tmp_path):
    corpus = json.loads((DEMO / "corpus.json").read_text(encoding="utf-8"))
    several = session(tmp_path / "several", "search=jsonwebtoken", [], corpus)
    assert several[0]["status"] == "8 records match, best first."
    units = corpus["units"]
    word = re.compile("jsonwebtoken", re.IGNORECASE)
    hit = next(u for u in units if word.search(u["header"] + u["body"]))
    rest = [u for u in units if not word.search(u["header"] + u["body"])][:20]
    one = session(tmp_path / "one", "search=jsonwebtoken", [], {**corpus, "units": [hit, *rest]})
    assert one[0]["status"] == "1 record matches, best first."


def test_a_corpus_that_cannot_be_read_says_so_and_does_not_throw(tmp_path):
    notes = session(tmp_path, "", [{"set": "django"}], corpus={})
    assert notes[1]["status"].startswith("The records could not be loaded.")
    assert notes[1]["ids"] == [] and notes[1]["errors"] == 0


def test_a_page_without_the_search_script_says_so_and_does_not_throw(tmp_path):
    notes = session(tmp_path, "", [{"set": "django"}], search_script=False)
    assert notes[1]["status"] == "The search could not start on this page."
    assert notes[1]["errors"] == 0


def test_saved_answers_with_no_questions_still_say_so(tmp_path, data):
    notes = session(tmp_path, "", [], saved={**data, "questions": None})
    assert "The saved answers hold no questions." in notes[0]["detail"]
    assert notes[0]["errors"] == 0


def test_a_malformed_search_link_does_not_break_the_page(tmp_path, data):
    notes = session(tmp_path, "search=%E0%A4%A", [])
    assert notes[0]["errors"] == 0 and notes[0]["ids"] == [] and notes[0]["status"] == ""
    assert data["questions"][0]["id"] in notes[0]["kicker"]


def test_a_question_link_still_opens_that_question_and_starts_no_search(tmp_path):
    notes = session(tmp_path, "lk-003", [])
    assert "lk-003" in notes[0]["kicker"] and notes[0]["hash"] == "#lk-003"
    assert (notes[0]["ids"], notes[0]["status"], notes[0]["query"]) == ([], "", "")


# --- hostile text -----------------------------------------------------------------------------


def hostile_corpus(chunk: int) -> dict:
    """The real corpus with ten payloads in the fields of ten records that match the query."""
    corpus = json.loads((DEMO / "corpus.json").read_text(encoding="utf-8"))
    for slot, payload in enumerate(PAYLOADS[chunk * 10 : chunk * 10 + 10]):
        text = f"{payload} zzquery django"
        unit = corpus["units"][slot]
        unit.update(header=text, body=text + " " + payload, source=payload, url=payload)
        if slot % 5 == 4:
            unit["id"] = "ghsa:" + payload
    return corpus


@pytest.mark.parametrize("chunk", [0, 1, 2])
def test_hostile_text_in_the_corpus_cannot_become_markup_script_or_a_link(tmp_path, chunk):
    notes = session(tmp_path, "search=zzquery%20django", [], hostile_corpus(chunk))
    assert len(notes[0]["ids"]) >= 1
    for note in notes:
        assert_page_made_it(note)


def test_hostile_text_in_the_address_and_the_box_cannot_become_markup_script_or_a_link(tmp_path):
    chosen = [PAYLOADS[i] for i in (0, 1, 13, 15, 19, 24, 25, 28)]
    plan = [{"set": payload + " django"} for payload in chosen]
    notes = session(tmp_path, "search=" + quote(PAYLOADS[1], safe=""), plan)
    assert len(notes) == len(chosen) + 1
    for note in notes:
        assert_page_made_it(note)


def results_case(payload: str, needed: list[str] | None, declines: bool = False) -> dict:
    hostile = {"source": payload, "header": payload, "excerpt": payload, "score": payload}
    entries = [
        {**hostile, "unit": "ghsa:GHSA-aaaa-aaaa-aaaa"},
        {**hostile, "unit": "ghsa:" + payload},
        {**hostile, "unit": payload},
        {**hostile, "unit": "kev:CVE-2020-9402", "score": 1.5},
    ]
    return {"what": "results", "results": entries, "needed": needed, "declines": declines}


def test_the_result_list_makes_only_its_own_elements_whatever_the_fields_hold(tmp_path):
    cases = []
    for payload in PAYLOADS:
        cases.append(results_case(payload, ["ghsa:GHSA-aaaa-aaaa-aaaa", payload]))
        cases.append(results_case(payload, ["ghsa:GHSA-aaaa-aaaa-aaaa", payload], declines=True))
        cases.append(results_case(payload, None))
    found = harness(cases, {}, tmp_path)
    assert found.html_flags.get("data-done") == "1", "the harness did not finish"
    assert found.html_flags.get("data-pwned") == "0", "a payload ran script"
    assert len(found.boxes) == len(cases)
    for box, elements in found.boxes.items():
        for tag, attributes in elements:
            assert tag in RESULT_TAGS, f"{box}: an element the page did not make: {tag}"
            assert set(attributes) <= RESULT_ATTRIBUTES, f"{box}: {tag} has {set(attributes)}"
            if tag == "a":
                assert attributes["href"].startswith((GITHUB, NVD)), f"{box}: {attributes['href']}"
                assert attributes["rel"] == "noopener noreferrer"


def test_the_search_button_is_made_only_when_the_page_can_search(tmp_path, data):
    real = {**data, "questions": data["questions"][:2]}
    cases = [
        {"data": real, "question": real["questions"][0]},
        {"data": real, "question": real["questions"][1], "withSearch": True},
    ]
    found = harness(cases, real, tmp_path)
    assert found.html_flags.get("data-done") == "1"
    buttons = {box: [a for t, a in els if t == "button"] for box, els in found.boxes.items()}
    assert buttons["v0"] == []
    assert buttons["v1"] == [{"class": "try", "type": "button"}]


# --- the markup and the files -----------------------------------------------------------------


class Markup(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.elements: list[tuple[str, dict]] = []

    def handle_starttag(self, tag, attrs):
        self.elements.append((tag, dict(attrs)))


def test_the_search_section_is_the_fixed_markup_and_the_scripts_load_in_order():
    page = (DEMO / "index.html").read_text(encoding="utf-8")
    markup = Markup()
    markup.feed(page)
    scripts = [a["src"] for t, a in markup.elements if t == "script"]
    assert scripts == ["search-core.js", "app.js"]
    inputs = [a for t, a in markup.elements if t == "input"]
    assert len(inputs) == 1
    assert inputs[0]["type"] == "search" and inputs[0]["id"] == "query"
    assert "maxlength" not in inputs[0], "a limit in the box would hide the 500-character refusal"
    labels = [a for t, a in markup.elements if t == "label"]
    assert labels == [{"for": "search-data"}, {"for": "query"}]
    assert "<form" not in page, "the policy has form-action 'none', so the search uses input events"
    start = page.rindex("<section", 0, page.index('id="search"'))
    inside = Markup()
    inside.feed(page[start : page.index("</section>", start)])
    outer, *children = inside.elements
    assert outer[0] == "section" and set(outer[1]) <= {"id", "class", "aria-labelledby"}
    assert children, "the search section is empty"
    for tag, attributes in children:
        assert tag in SECTION_ATTRIBUTES, tag
        assert set(attributes) <= SECTION_ATTRIBUTES[tag], (tag, attributes)


def test_the_picker_offers_every_snapshot_with_a_corpus_newest_first_and_starts_on_the_latest():
    from advisor import snapshots

    page = (DEMO / "index.html").read_text(encoding="utf-8")
    options = re.findall(r"<option ([^>]*)>([^<]*)</option>", page)
    found = {
        re.search(r'value="([^"]+)"', attrs).group(1): (
            re.search(r'data-snapshot="([^"]+)"', attrs).group(1),
            "selected" in attrs.split(),
        )
        for attrs, _ in options
    }
    registered = [s for s in reversed(snapshots.load()) if s.corpus.is_file()]

    assert list(found) == [s.corpus.name for s in registered]
    assert [found[s.corpus.name][0] for s in registered] == [s.label() for s in registered]
    assert [name for name, (_, chosen) in found.items() if chosen] == [registered[0].corpus.name]
    assert SAVED_RECORDS in found  # the records the saved answers belong to can always be picked


def test_the_page_holds_no_test_or_test_v2_question_text_or_id():
    elsewhere = [q for q in read_questions("eval") if q["split"] != "dev"] + read_questions(
        "eval-v2"
    )
    assert elsewhere, "no held-out questions were found to check against"
    for path in DEMO.iterdir():
        if path.suffix not in {".json", ".js", ".html", ".css"}:
            continue
        text = path.read_text(encoding="utf-8")
        for held in elsewhere:
            assert held["question"] not in text, (path.name, held["id"])
            assert not re.search(rf"(?<![\w-]){re.escape(held['id'])}(?![\w-])", text), (
                path.name,
                held["id"],
            )


def read_questions(folder: str) -> list[dict]:
    path = ROOT / folder / "questions.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def test_the_page_script_builds_links_only_from_ids_and_never_reads_a_record_url():
    source = (DEMO / "app.js").read_text(encoding="utf-8")
    assert not re.search(r"\.url\b|\[[\"']url[\"']\]", source)

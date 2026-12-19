"""The replay GIF script: the scroll expression it hands to ffmpeg, the scene list, and the fixed
scroll offsets, which are checked against the real page in a real browser. The picture itself is
checked by looking at it."""

import json
import os
import re
from pathlib import Path
from urllib.parse import unquote

import pytest
from script_loader import load_script
from test_search_page import session

ROOT = Path(__file__).resolve().parent.parent
make_replay_gif = load_script("make_replay_gif", ROOT / "scripts" / "make_replay_gif.py")
SAVED = ROOT / "docs" / "demo" / "data.json"
SHOT = (make_replay_gif.WIDTH, make_replay_gif.TALL)
VIEW = make_replay_gif.VIEW

WAYPOINTS = ((0, 0), (1.6, 0), (2.6, 330), (5.6, 330), (6.8, 1000), (8.0, 1000))


def position(waypoints: tuple, seconds: float) -> float:
    """Evaluates the expression the way ffmpeg would, with its if and lt functions."""
    expression = make_replay_gif.scroll(waypoints).replace("if(", "choose(").replace("lt(", "less(")
    names = {
        "choose": lambda test, yes, no: yes if test else no,
        "less": lambda a, b: a < b,
        "t": seconds,
    }
    return eval(expression, names)  # noqa: S307 - an expression this test's own script built


def test_the_window_holds_at_each_waypoint_and_ends_where_the_last_one_says():
    expected = ((0, 0), (1.6, 0), (2.6, 330), (4.0, 330), (5.6, 330), (6.8, 1000), (8.0, 1000))
    for seconds, where in expected:
        assert abs(position(WAYPOINTS, seconds) - where) < 1e-6, seconds


def test_the_window_moves_down_smoothly_and_stays_between_the_two_ends_of_a_move():
    steps = [position(WAYPOINTS, 1.6 + i * 0.05) for i in range(21)]
    assert steps == sorted(steps)
    assert min(steps) >= 0 and max(steps) <= 330
    assert 0 < steps[10] < 330


def test_a_move_eases_in_and_out_instead_of_running_at_one_speed():
    # Smoothstep: a quarter of the way through a move it has covered about 16% of the distance,
    # half way 50% and three quarters 84%. A straight ramp would read 25%, 50% and 75%.
    for seconds, share in ((1.85, 0.15625), (2.1, 0.5), (2.35, 0.84375)):
        assert position(WAYPOINTS, seconds) == pytest.approx(330 * share)


def test_a_scene_with_one_hold_stays_where_it_starts():
    hold = ((0, 330), (4.0, 330))
    assert position(hold, 0) == position(hold, 2) == position(hold, 4) == 330


# --- the scenes and the offsets ---------------------------------------------------------------


@pytest.fixture(scope="module")
def saved() -> dict:
    return json.loads(SAVED.read_text(encoding="utf-8"))


def test_every_scene_names_a_dev_question_and_the_search_scene_comes_last(saved):
    keys = [key for key, _ in make_replay_gif.SCENES]
    assert len(set(keys)) == len(keys)
    assert keys[-1].startswith("search:") and not any(k.startswith("search:") for k in keys[:-1])
    dev = {q["id"]: q["question"] for q in saved["questions"]}
    for key in keys:
        kind, _, qid = key.rpartition(":")
        assert qid in dev, key
        fragment = make_replay_gif.fragment(key, saved)
        if kind:
            assert fragment.startswith("search=")
            assert unquote(fragment[len("search=") :]) == dev[qid]
        else:
            assert fragment == qid


def test_a_scene_that_names_a_question_the_data_does_not_hold_stops_with_a_plain_message(saved):
    with pytest.raises(SystemExit, match="zz-999"):
        make_replay_gif.fragment("search:zz-999", saved)


def test_a_scene_picture_is_named_by_its_position_so_the_name_is_a_valid_file_name():
    for index in range(len(make_replay_gif.SCENES)):
        assert re.fullmatch(r"scene-\d+\.png", make_replay_gif.picture_name(index))


# The GIF is made on a desktop. On CI the fonts differ, lines wrap differently and the offsets
# would move by a line or two, which says nothing about the GIF.
local_only = pytest.mark.skipif(bool(os.environ.get("CI")), reason="layout depends on the fonts")


@local_only
def test_the_scroll_offsets_still_frame_what_each_scene_is_about(tmp_path, saved):
    for index, (key, waypoints) in enumerate(make_replay_gif.SCENES):
        notes = session(
            tmp_path / f"scene-{index}", make_replay_gif.fragment(key, saved), [], size=SHOT
        )
        tops = notes[0]["tops"]
        deepest = max(y for _, y in waypoints) + VIEW
        assert deepest <= make_replay_gif.TALL, f"{key}: the crop runs past the shot ({deepest})"
        assert deepest <= tops["end"], f"{key}: the crop runs past the page ({tops})"
        if key.startswith("search:"):
            continue
        # The cards sit about 215 to 245 px below the scroll position, as they did before the
        # search section existed. A move of more than a line or two means re-measure.
        assert 155 <= tops["cards"] - make_replay_gif.CARDS <= 305, f"{key}: {tops}"
        if key == "dg-003":
            assert 27 <= tops["records"] - make_replay_gif.RECORDS <= 147, f"{key}: {tops}"


@local_only
def test_the_search_scene_shows_a_finished_search_and_ends_on_the_note_below_it(tmp_path, saved):
    key, waypoints = make_replay_gif.SCENES[-1]
    note = session(tmp_path, make_replay_gif.fragment(key, saved), [], size=SHOT)[0]
    assert note["status"].startswith("The top 10"), note["status"]
    assert len(note["ids"]) == 10 and note["needed"] == ["Needed"]
    tops = note["tops"]
    hold, last = make_replay_gif.SEARCH, make_replay_gif.LIST_END
    assert waypoints[-1][1] == last and any(y == hold for _, y in waypoints)
    # The whole first result is in view at the hold, and the note under the list at the end.
    assert hold <= tops["items"][0] <= hold + VIEW - 250, tops
    assert last <= tops["note"] <= last + VIEW - 60, tops


def test_the_recording_starts_on_the_records_the_saved_answers_were_made_on():
    page = (ROOT / "docs" / "demo" / "index.html").read_text(encoding="utf-8")

    started = make_replay_gif.start_on_saved_records(page)

    assert re.findall(r'<option value="([^"]+)"[^>]*selected', started) == ["corpus.json"]
    assert started.count("<option") == page.count("<option")
    with pytest.raises(SystemExit, match="picker"):
        make_replay_gif.start_on_saved_records("<html></html>")

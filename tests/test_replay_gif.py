"""The scroll expression the replay GIF script hands to ffmpeg. The picture itself is checked by
looking at it, so this covers the one piece of arithmetic that can be wrong without any error."""

from pathlib import Path

import pytest
from script_loader import load_script

ROOT = Path(__file__).resolve().parent.parent
make_replay_gif = load_script("make_replay_gif", ROOT / "scripts" / "make_replay_gif.py")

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

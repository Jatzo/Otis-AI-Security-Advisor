"""Makes docs/img/replay-demo.gif: the real replay page, shown on three saved questions and then
on its live search.

The page in docs/demo/ is served on a local port and shot with headless Edge or Chrome at a height
tall enough to hold the part of the page each scene shows. ffmpeg then moves a window over each
shot and joins the scenes into a GIF. Nothing in the picture is drawn by this script: it is the
page as it renders. No API call is made, and the page makes no request except for its own files
(the saved answers and the search corpus).

Needs Edge or Chrome and ffmpeg on the path.

Usage:
    python scripts/make_replay_gif.py
"""

import argparse
import functools
import http.server
import json
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "docs" / "demo"
OUT = ROOT / "docs" / "img" / "replay-demo.gif"
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
WIDTH, VIEW, TALL = 1400, 800, 2900  # the window width, the part of the page shown, the shot height
# 12.5 frames a second is a whole 8 hundredths each, the unit a GIF counts in, so the scroll runs
# evenly.
FPS, OUT_WIDTH, COLOURS = 12.5, 760, 48
# How far down the page to scroll so the three result cards, the list of records, the search box
# and the end of the search results sit in the window. The search section sits above the question
# panel, so these were measured again when it was added (tests/test_replay_gif.py holds them to the
# real page): the panel moved down by 364 px. The records picker adds a row above the search box,
# which puts the end of the results 51 px lower. A recording starts the picker on the saved
# answers' records.
CARDS, RECORDS = 694, 1364
SEARCH, LIST_END = 380, 1310
# A question the Phase 6 checker lets through, one it still refuses, one the model declined, and
# then the live search for a dev question. A key is a question ID, or "search:" and the ID of the
# dev question whose text is searched. Each scene is (key, waypoints), and a waypoint is (seconds,
# how far down the page).
SCENES = (
    ("dg-003", ((0, 0), (1.6, 0), (2.6, CARDS), (5.2, CARDS), (6.4, RECORDS), (7.4, RECORDS))),
    ("lk-001", ((0, CARDS), (3.2, CARDS))),
    ("ab-001", ((0, CARDS), (3.2, CARDS))),
    (
        "search:vr-005",
        ((0, SEARCH), (3.4, SEARCH), (4.8, LIST_END), (6.4, LIST_END)),
    ),
)


def fragment(key: str, saved: dict) -> str:
    """The address fragment that opens a scene: a question ID, or a search for that question."""
    kind, _, question_id = key.rpartition(":")
    if not kind:
        return key
    text = next((q["question"] for q in saved["questions"] if q["id"] == question_id), None)
    if text is None:
        raise SystemExit(f"Scene {key!r} names {question_id}, which is not in data.json.")
    return "search=" + quote(text, safe="")


def picture_name(index: int) -> str:
    """A file name for a scene's shot. A key may hold a colon, which a Windows file name cannot."""
    return f"scene-{index}.png"


def browser() -> str:
    for name in ("msedge", "chrome", "google-chrome", "chromium"):
        found = shutil.which(name)
        if found:
            return found
    if Path(EDGE).exists():
        return EDGE
    raise SystemExit("No Chromium browser found.")


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args) -> None:
        pass


def start_on_saved_records(page: str) -> str:
    """The page with its records picker on the records the saved answers were made on, so a search
    scene shows what the saved answer beside it was made from and not the latest records."""
    latest, saved = " selected>", '<option value="corpus.json"'
    if latest not in page or saved not in page:
        raise SystemExit("The records picker is not in index.html as this script expects.")
    return page.replace(latest, ">", 1).replace(saved, saved + " selected", 1)


def prepare_site(folder: Path) -> None:
    """A copy of the page to record, so the real one is not changed."""
    shutil.copytree(DEMO, folder, dirs_exist_ok=True)
    page = folder / "index.html"
    page.write_text(start_on_saved_records(page.read_text(encoding="utf-8")), encoding="utf-8")


def serve(folder: Path) -> http.server.ThreadingHTTPServer:
    handler = functools.partial(Quiet, directory=str(folder))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def shoot(exe: str, work: Path, port: int, index: int, address: str) -> Path:
    target = work / picture_name(index)
    command = [exe, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run",
               f"--user-data-dir={work / f'profile-{index}'}", f"--window-size={WIDTH},{TALL}",
               "--virtual-time-budget=5000", f"--screenshot={target}",
               f"http://127.0.0.1:{port}/#{address}"]  # fmt: skip
    subprocess.run(  # noqa: S603 - a fixed browser path and a local address we built
        command, capture_output=True, text=True, timeout=120, check=False
    )
    if not target.exists():
        raise SystemExit(f"The browser made no picture for scene {index} ({address[:40]}).")
    return target


def scroll(waypoints: tuple) -> str:
    """An ffmpeg expression for how far down the window is at time t: it eases from one waypoint to
    the next and holds at the last."""
    expression = str(waypoints[-1][1])
    for (start, y0), (end, y1) in reversed(list(zip(waypoints, waypoints[1:], strict=False))):
        if y0 == y1:
            step = str(y0)
        else:
            u = f"(t-{start})/{end - start}"
            step = f"{y0}+({y1}-{y0})*({u})*({u})*(3-2*({u}))"
        expression = f"if(lt(t,{end}),{step},{expression})"
    return expression


def main() -> int:
    argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    ).parse_args()  # --help prints this script's docstring and exits, and nothing else runs
    exe = browser()
    saved = json.loads((DEMO / "data.json").read_text(encoding="utf-8"))
    site = tempfile.TemporaryDirectory()
    server = None
    try:
        prepare_site(Path(site.name))
        server = serve(Path(site.name))
        port = server.server_address[1]
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            inputs, graph, ends = [], [], []
            for index, (key, waypoints) in enumerate(SCENES):
                shot = shoot(exe, work, port, index, fragment(key, saved))
                seconds = waypoints[-1][0]
                inputs += [
                    "-loop",
                    "1",
                    "-framerate",
                    str(FPS),
                    "-t",
                    str(seconds),
                    "-i",
                    str(shot),
                ]
                graph.append(
                    f"[{index}:v]crop={WIDTH}:{VIEW}:0:'{scroll(waypoints)}',fps={FPS},"
                    f"scale={OUT_WIDTH}:-1:flags=lanczos[v{index}]"
                )
                ends.append(f"[v{index}]")
            graph.append(
                f"{''.join(ends)}concat=n={len(SCENES)}:v=1[all];[all]split[a][b];"
                f"[a]palettegen=max_colors={COLOURS}[p];"
                "[b][p]paletteuse=dither=none:diff_mode=rectangle"
            )
            OUT.parent.mkdir(parents=True, exist_ok=True)
            command = ["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", *inputs,
                       "-filter_complex", ";".join(graph), "-loop", "0", str(OUT)]  # fmt: skip
            done = subprocess.run(command, capture_output=True, text=True, check=False)  # noqa: S603, S607
            if done.returncode != 0:
                raise SystemExit("ffmpeg failed:\n" + done.stderr)
    finally:
        if server:
            server.shutdown()
        site.cleanup()
    print(f"Wrote {OUT} ({OUT.stat().st_size / 1024:.0f} KB).")
    return 0


if __name__ == "__main__":
    sys.exit(main())

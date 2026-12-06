"""The brief builder never leaves a half-built or an old PDF in place of the saved one.

The browser is a stand-in that writes the file the real one would be asked to write.
"""

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("make_brief", ROOT / "scripts" / "make_brief.py")
brief = importlib.util.module_from_spec(spec)
sys.modules["make_brief"] = brief
spec.loader.exec_module(brief)

SAVED = b"/Type /Page committed pdf"


@pytest.fixture
def saved(tmp_path, monkeypatch):
    path = tmp_path / "brief.pdf"
    path.write_bytes(SAVED)
    monkeypatch.setattr(brief, "OUT", path)
    monkeypatch.setattr(brief, "browser", lambda: "browser")
    monkeypatch.setattr(sys, "argv", ["make_brief.py"])
    return path


def fake_browser(monkeypatch, code=0, pages=1, body=None):
    def run(command, **kwargs):
        target = next(a for a in command if a.startswith("--print-to-pdf=")).split("=", 1)[1]
        if body is not None:
            Path(target).write_bytes(body)
        elif pages:
            Path(target).write_bytes(b"/Type /Page " * pages)
        return subprocess.CompletedProcess(command, code)

    monkeypatch.setattr(brief.subprocess, "run", run)


def test_a_browser_that_fails_leaves_the_saved_pdf_alone_and_says_so(saved, monkeypatch):
    fake_browser(monkeypatch, code=1, pages=0)

    with pytest.raises(SystemExit) as stopped:
        brief.main()

    assert "exit 1" in str(stopped.value)
    assert saved.read_bytes() == SAVED


def test_a_browser_that_fails_after_writing_a_good_page_is_still_refused(saved, monkeypatch):
    fake_browser(monkeypatch, code=1, pages=1)

    with pytest.raises(SystemExit) as stopped:
        brief.main()

    assert "exit 1" in str(stopped.value)
    assert saved.read_bytes() == SAVED


def test_a_file_with_no_page_in_it_leaves_the_saved_pdf_alone(saved, monkeypatch):
    fake_browser(monkeypatch, body=b"not a pdf")

    with pytest.raises(SystemExit):
        brief.main()

    assert saved.read_bytes() == SAVED


def test_a_pages_tree_object_is_not_counted_as_a_page(saved, monkeypatch):
    fake_browser(monkeypatch, body=b"/Type /Pages /Type /Page ")

    assert brief.main() == 0
    assert saved.read_bytes() == b"/Type /Pages /Type /Page "


def test_a_brief_that_spills_onto_a_second_page_leaves_the_saved_pdf_alone(saved, monkeypatch):
    fake_browser(monkeypatch, pages=2)

    with pytest.raises(SystemExit) as stopped:
        brief.main()

    assert "2 pages" in str(stopped.value)
    assert saved.read_bytes() == SAVED


def test_a_one_page_brief_replaces_the_saved_pdf(saved, monkeypatch):
    fake_browser(monkeypatch, pages=1)

    assert brief.main() == 0
    assert saved.read_bytes() == b"/Type /Page "


def test_a_browser_that_hangs_leaves_the_saved_pdf_alone_and_says_so(saved, monkeypatch):
    def hang(command, **kwargs):
        raise subprocess.TimeoutExpired(command, 90)

    monkeypatch.setattr(brief.subprocess, "run", hang)

    with pytest.raises(SystemExit) as stopped:
        brief.main()

    assert "90 seconds" in str(stopped.value)
    assert saved.read_bytes() == SAVED

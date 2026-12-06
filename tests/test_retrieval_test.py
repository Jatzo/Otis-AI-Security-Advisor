"""The R1 development row never replaces a result that is already saved."""

import importlib.util
import sqlite3
import sys
from pathlib import Path

import pytest
from generation_world import DB

spec = importlib.util.spec_from_file_location("retrieval_test", Path("scripts/retrieval_test.py"))
row = importlib.util.module_from_spec(spec)
sys.modules["retrieval_test"] = row
spec.loader.exec_module(row)


@pytest.fixture
def on_a_small_store(tmp_path, monkeypatch):
    path = tmp_path / "advisor.db"
    disk = sqlite3.connect(path)
    DB.backup(disk)
    disk.close()
    monkeypatch.setattr(row, "RESULTS", tmp_path)
    monkeypatch.setattr(sys, "argv", ["retrieval_test.py", "--split", "dev", "--db", str(path)])
    return tmp_path


def test_a_second_dev_run_that_differs_is_refused_and_leaves_the_saved_row_alone(on_a_small_store):
    saved = on_a_small_store / "retrieval-r1-dev.json"
    assert row.main() == 0
    saved.write_text(saved.read_text(encoding="utf-8") + " \n", encoding="utf-8", newline="\n")
    before = saved.read_bytes()

    with pytest.raises(SystemExit) as stopped:
        row.main()

    assert "saved result" in str(stopped.value)
    assert saved.read_bytes() == before

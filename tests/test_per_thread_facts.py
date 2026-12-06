"""The demo's checker facts keep one read-only connection for each thread."""

import sqlite3
import threading

import pytest
from generation_world import DB

from advisor.web import service


def a_store_on_disk(tmp_path):
    path = tmp_path / "advisor.db"
    disk = sqlite3.connect(path)
    DB.backup(disk)
    disk.close()
    return path


def test_a_thread_gets_the_same_facts_each_time_and_another_thread_gets_its_own(tmp_path):
    facts = service.PerThreadFacts(a_store_on_disk(tmp_path))
    seen = []

    def ask():
        seen.append(facts.current())

    mine = facts.current()
    worker = threading.Thread(target=ask)
    worker.start()
    worker.join()

    assert facts.current() is mine
    assert len(seen) == 1 and seen[0] is not mine


def test_the_store_opens_on_the_first_question_and_a_missing_one_is_an_error(tmp_path):
    facts = service.PerThreadFacts(a_store_on_disk(tmp_path))
    assert facts.current() is not None  # opens the store on the first question

    missing = service.PerThreadFacts(tmp_path / "missing.db")
    with pytest.raises(sqlite3.OperationalError):
        missing.current()

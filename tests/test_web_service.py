"""The demo's wiring to a real store, with a stand-in model client. No test here calls the API."""

import json
import sqlite3
import threading

import pytest
from generation_world import DB, A, B, StubClient, reply

from advisor.generation import answer
from advisor.retrieval.units import build_units
from advisor.web import ask, service
from advisor.web.limits import Limits

PASSES = {"ids": [A], "claims": [{"kind": "package", "record": A, "package": "django"}]}
GOOD = json.dumps({"question": f"Which versions of django does {A} affect?"}).encode()


@pytest.fixture
def store(tmp_path):
    """The small test store, written to a file, as the demo reads its own."""
    path = tmp_path / "advisor.db"
    disk = sqlite3.connect(path)
    DB.backup(disk)
    disk.close()
    return path


def test_the_demo_will_not_start_without_a_store(tmp_path):
    with pytest.raises(service.StartupError, match="no store at"):
        service.build_deps(tmp_path / "missing.db", StubClient())


def test_the_demo_will_not_start_on_a_store_with_no_records(tmp_path):
    empty = tmp_path / "empty.db"
    from advisor import store as schema

    disk = sqlite3.connect(empty)
    disk.executescript(schema.SCHEMA)
    disk.close()
    with pytest.raises(service.StartupError, match="no records"):
        service.build_deps(empty, StubClient())


@pytest.fixture
def no_key_anywhere(tmp_path, monkeypatch):
    """No key in the environment, and no .env for read_key to find."""
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setattr(answer, "ROOT", tmp_path)


def test_the_demo_will_not_start_when_the_environment_and_the_env_file_hold_no_key(
    store, no_key_anywhere
):
    with pytest.raises(service.StartupError, match="ANTHROPIC_API_KEY"):
        service.from_environment(store)


def test_a_key_in_the_environment_is_used_by_the_client_and_shown_nowhere_else(
    store, monkeypatch, caplog
):
    key = "key-for-this-test-only"
    monkeypatch.setenv("ANTHROPIC_API_KEY", key)
    with caplog.at_level("DEBUG"):
        deps = service.from_environment(store, Limits(timeout_s=45))
    assert deps.client.api_key == key
    assert deps.client.timeout == 45 and deps.client.max_retries == 0
    assert key not in repr(deps) and key not in caplog.text


def test_the_index_is_built_at_startup_and_not_on_the_first_question():
    units = build_units(DB)
    _, pipeline = service.build_retrieve(units)
    assert ("header", False) in pipeline.indexes


def test_retrieval_puts_the_record_a_question_names_first_and_returns_at_most_ten():
    retrieve, _ = service.build_retrieve(build_units(DB))
    shown = retrieve(f"Which versions of django does {A} affect?")
    assert shown[0].unit_id == f"ghsa:{A}"
    assert len(shown) <= service.SHOWN
    assert retrieve(f"What does {B} cover?")[0].unit_id == f"ghsa:{B}"


def test_retrieval_stops_at_the_number_shown(monkeypatch):
    """The test store holds fewer than ten records, so the cap is lowered to see it bite."""
    retrieve, _ = service.build_retrieve(build_units(DB))
    question = f"Which versions of django does {A} affect?"
    assert len(retrieve(question)) > 3
    monkeypatch.setattr(service, "SHOWN", 3)
    shown = retrieve(question)
    assert len(shown) == 3 and shown[0].unit_id == f"ghsa:{A}"


def test_a_question_goes_through_the_real_retrieval_to_the_model_and_back(store):
    client = StubClient(reply(explanation="Fixed in 3.0.5.", **PASSES))
    deps = service.build_deps(store, client, clock=lambda: 1_000_000.0)
    status, body = ask.handle(deps, "1.2.3.4", None, GOOD)
    assert status == 200 and body["state"] == "answer"
    sent = client.requests[0]["messages"][0]["content"]
    assert f'<evidence id="ghsa:{A}">' in sent  # the real unit, from the store on disk


class MeetingClient(StubClient):
    """Holds each call at a barrier until every visitor is inside the model call, so the requests
    are truly in flight together. A handler that took one visitor at a time would break the barrier
    and the visitors would be sent the failure line instead of an answer."""

    def __init__(self, text, visitors):
        super().__init__(text)
        self.barrier = threading.Barrier(visitors, timeout=20)

    def create(self, **request):
        self.barrier.wait()
        return super().create(**request)


def test_many_visitors_at_once_all_get_an_answer_from_one_shared_store(store):
    visitors = 12
    client = MeetingClient(reply(explanation="Fixed in 3.0.5.", **PASSES), visitors)
    # A cap high enough that the money held for the requests at once is not what is being tested.
    limits = Limits(daily_spend_usd=1000.0)
    deps = service.build_deps(store, client, clock=lambda: 1_000_000.0, limits=limits)
    results, errors = [], []

    def visitor(number):
        try:
            results.append(ask.handle(deps, f"10.0.0.{number}", None, GOOD))
        except Exception as caught:  # a thread's failure would otherwise vanish
            errors.append(caught)

    threads = [threading.Thread(target=visitor, args=(n,)) for n in range(visitors)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert not any(thread.is_alive() for thread in threads), "a visitor is stuck"
    assert errors == [] and [status for status, _ in results] == [200] * visitors
    assert {body["state"] for _, body in results} == {"answer"}
    assert len(client.requests) == visitors


def test_the_store_is_opened_read_only(store):
    deps = service.build_deps(store, StubClient())
    with pytest.raises(sqlite3.OperationalError, match="readonly"):
        deps.facts.db.execute("DELETE FROM records")


def chosen_snapshot(store):
    from advisor import snapshots

    return snapshots.Snapshot(
        id="bbbbbbbbbbbb",
        date="2026-12-19",
        raw=store.parent / "raw",
        manifest=store.parent / "manifest.json",
        store=store,
        releases=store.parent / "releases",
        corpus=store.parent / "corpus.json",
        sample=store.parent / "sample",
        report=store.parent / "report.md",
    )


def test_with_no_store_named_the_demo_runs_on_the_newest_snapshot_and_says_which(
    store, monkeypatch
):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "key-for-this-test-only")
    monkeypatch.setattr(service.snapshots, "resolve", lambda: chosen_snapshot(store))

    deps = service.from_environment()  # builds a client but sends nothing

    assert deps.snapshot == "2026-12-19 (bbbbbbbbbbbb)"


def test_an_answer_carries_the_snapshot_it_was_made_from_and_only_when_one_is_known(store):
    client = StubClient(reply(explanation="Fixed in 3.0.5.", **PASSES))
    named = service.build_deps(store, client, clock=lambda: 1_000_000.0, snapshot="x (y)")
    plain = service.build_deps(store, StubClient(reply(explanation="Fixed.", **PASSES)))

    _, with_name = ask.handle(named, "1.2.3.4", None, GOOD)
    _, without = ask.handle(plain, "1.2.3.5", None, GOOD)

    assert with_name["state"] == "answer" and with_name["snapshot"] == "x (y)"
    assert "snapshot" not in without


def test_a_snapshot_that_cannot_be_chosen_stops_the_demo_with_the_reason(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "key-for-this-test-only")
    monkeypatch.setenv("ADVISOR_SNAPSHOT", "2020-01-01")

    with pytest.raises(service.StartupError, match="No snapshot named"):
        service.from_environment()

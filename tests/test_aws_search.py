"""The Lambda adapter for the retrieval-only route (step 2 of docs/aws-plan.md).

No AWS call is made: the event is a dictionary in the shape a Function URL sends, and retrieval
runs on the test store."""

import json
import logging
import sqlite3

import pytest
from generation_world import DB, A

from advisor import store
from advisor.aws import search
from advisor.retrieval.units import build_units
from advisor.web import service


def event(method="GET", path="/search", query=None, **extra):
    """A Function URL event, payload format 2.0, with only the fields the adapter reads."""
    found = {
        "version": "2.0",
        "rawPath": path,
        "requestContext": {"http": {"method": method, "sourceIp": "203.0.113.9"}},
        "headers": {},
        "isBase64Encoded": False,
    }
    if query is not None:
        found["queryStringParameters"] = query
    return {**found, **extra}


@pytest.fixture(scope="module")
def retrieve():
    found, _ = service.build_retrieve(build_units(DB))
    return found


def body_of(reply):
    return json.loads(reply["body"])


def test_a_question_that_names_an_advisory_gets_that_advisory_first(retrieve):
    reply = search.route(retrieve, event(query={"q": f"Which versions of django does {A} affect?"}))

    assert reply["statusCode"] == 200
    ids = body_of(reply)["ids"]
    assert ids[0] == f"ghsa:{A}"
    assert 0 < len(ids) <= service.SHOWN


def test_the_reply_is_json_and_carries_the_pages_security_headers(retrieve):
    reply = search.route(retrieve, event(query={"q": f"What does {A} cover?"}))

    assert reply["headers"]["Content-Type"] == "application/json; charset=utf-8"
    assert reply["headers"]["X-Content-Type-Options"] == "nosniff"
    assert reply["headers"]["Cache-Control"] == "no-store"
    assert isinstance(reply["body"], str)
    assert reply["isBase64Encoded"] is False


@pytest.mark.parametrize(
    "query",
    [
        None,
        {},
        {"q": ""},
        {"q": "   "},
        {"q": "x" * 501},
        {"q": "a\x00b"},
        {"q": "requests \ud800"},
    ],
)
def test_a_missing_empty_long_or_unreadable_question_is_a_400_and_retrieval_never_runs(query):
    def never(question):
        raise AssertionError("retrieval ran for a question that should have been refused")

    reply = search.route(never, event(query=query))

    assert reply["statusCode"] == 400
    assert "error" in body_of(reply)


def test_another_path_is_a_404(retrieve):
    assert search.route(retrieve, event(path="/ask", query={"q": "django"}))["statusCode"] == 404
    assert search.route(retrieve, event(path="/", query={"q": "django"}))["statusCode"] == 404


def test_any_method_but_get_is_a_405_that_says_what_is_allowed(retrieve):
    reply = search.route(retrieve, event(method="POST", query={"q": "django"}))

    assert reply["statusCode"] == 405
    assert reply["headers"]["Allow"] == "GET"


def test_an_event_with_no_request_context_is_a_400_and_not_a_crash(retrieve):
    assert search.route(retrieve, {"rawPath": "/search"})["statusCode"] == 400


def test_a_failure_in_retrieval_gives_one_fixed_sentence_and_logs_no_question(caplog):
    def broken(question):
        raise RuntimeError(f"index failed on {question}")

    with caplog.at_level(logging.INFO):
        reply = search.route(broken, event(query={"q": "a secret question about django"}))

    assert reply["statusCode"] == 500
    assert body_of(reply) == {"error": "The search failed."}
    assert "secret question" not in reply["body"]
    assert "secret question" not in caplog.text
    assert "RuntimeError" in caplog.text


def test_the_handler_builds_retrieval_once_and_reuses_it(monkeypatch):
    built = []

    def load():
        built.append(1)
        return lambda question: []

    monkeypatch.setattr(search, "load_retrieve", load)
    monkeypatch.setattr(search, "_retrieve", None)

    first = search.handler(event(query={"q": "django"}), None)
    second = search.handler(event(query={"q": "flask"}), None)

    assert first["statusCode"] == second["statusCode"] == 200
    assert built == [1]


def test_a_start_up_that_cannot_build_the_index_is_a_500_and_is_tried_again(monkeypatch):
    calls = []

    def load():
        calls.append(1)
        raise service.StartupError("There is no store at the path.")

    monkeypatch.setattr(search, "load_retrieve", load)
    monkeypatch.setattr(search, "_retrieve", None)

    assert search.handler(event(query={"q": "django"}), None)["statusCode"] == 500
    assert search.handler(event(query={"q": "django"}), None)["statusCode"] == 500
    assert len(calls) == 2


@pytest.mark.parametrize("method", ["HEAD", "OPTIONS", "PUT", "DELETE"])
def test_other_methods_are_a_405(retrieve, method):
    assert search.route(retrieve, event(method=method, query={"q": "django"}))["statusCode"] == 405


def test_a_trailing_slash_is_another_path(retrieve):
    assert (
        search.route(retrieve, event(path="/search/", query={"q": "django"}))["statusCode"] == 404
    )


def test_the_path_is_judged_before_the_method(retrieve):
    assert search.route(retrieve, event(method="POST", path="/ask"))["statusCode"] == 404


def test_the_question_is_not_in_the_log_at_any_level(caplog):
    def broken(question):
        raise RuntimeError("failed")

    with caplog.at_level(logging.DEBUG):
        search.route(broken, event(query={"q": "a secret question about django"}))

    assert "secret question" not in caplog.text


def test_a_start_up_failure_logs_why_so_a_missing_fts5_can_be_told_from_a_missing_store(
    monkeypatch, caplog
):
    def load():
        raise RuntimeError("no such module: fts5")

    monkeypatch.setattr(search, "load_retrieve", load)
    monkeypatch.setattr(search, "_retrieve", None)

    with caplog.at_level(logging.INFO):
        search.handler(event(query={"q": "django"}), None)

    assert "RuntimeError: no such module: fts5" in caplog.text


def test_the_store_that_ships_with_the_function_gives_working_retrieval(tmp_path, monkeypatch):
    path = tmp_path / "advisor.db"
    disk = sqlite3.connect(path)
    DB.backup(disk)
    disk.close()
    monkeypatch.setattr(service, "STORE", path)

    found = search.load_retrieve()

    assert found(f"Which versions of django does {A} affect?")[0].unit_id == f"ghsa:{A}"


def test_a_missing_store_is_a_start_up_error_that_names_the_path(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "STORE", tmp_path / "missing.db")

    with pytest.raises(service.StartupError, match="missing.db"):
        search.load_retrieve()


def test_a_store_with_no_records_is_a_start_up_error(tmp_path, monkeypatch):
    path = tmp_path / "advisor.db"
    empty = sqlite3.connect(path)
    empty.executescript(store.SCHEMA)
    empty.close()
    monkeypatch.setattr(service, "STORE", path)

    with pytest.raises(service.StartupError, match="no records"):
        search.load_retrieve()


def test_the_store_connection_is_closed_once_the_units_are_read(tmp_path, monkeypatch):
    path = tmp_path / "advisor.db"
    disk = sqlite3.connect(path)
    DB.backup(disk)
    disk.close()
    monkeypatch.setattr(service, "STORE", path)
    opened = []
    real_open = service.open_store

    class Watched:
        def __init__(self, inner):
            self.inner, self.closed = inner, False

        def __getattr__(self, name):
            return getattr(self.inner, name)

        def close(self):
            self.closed = True
            self.inner.close()

    def open_and_watch(where):
        opened.append(Watched(real_open(where)))
        return opened[-1]

    monkeypatch.setattr(service, "open_store", open_and_watch)

    search.load_retrieve()

    assert len(opened) == 1 and opened[0].closed

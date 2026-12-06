"""Retries: rate limits and server errors are retried, anything else fails at once."""

import io
import urllib.error
from http.client import IncompleteRead

import pytest

from advisor.ingest import http


def http_error(code):
    return urllib.error.HTTPError("https://example.invalid", code, "error", {}, None)


def stand_in_urlopen(responses, calls, requests=None):
    def urlopen(request, timeout):
        calls.append(request.full_url)
        if requests is not None:
            requests.append(request)
        outcome = responses.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return io.BytesIO(outcome)

    return urlopen


def test_a_rate_limit_is_retried_and_the_later_answer_returned(monkeypatch):
    calls, waits = [], []
    responses = [http_error(429), b'{"ok": true}']
    monkeypatch.setattr(http.urllib.request, "urlopen", stand_in_urlopen(responses, calls))

    result = http.get_json("https://example.invalid", sleep=waits.append)

    assert result == {"ok": True}
    assert len(calls) == 2
    assert waits == [5]


def test_a_connection_reset_or_a_cut_off_body_is_retried_like_a_server_error(monkeypatch):
    calls, waits = [], []
    responses = [ConnectionResetError("reset"), IncompleteRead(b"{"), b'{"ok": 1}']
    monkeypatch.setattr(http.urllib.request, "urlopen", stand_in_urlopen(responses, calls))

    assert http.get_json("https://example.invalid", sleep=waits.append) == {"ok": 1}
    assert len(calls) == 3
    assert waits == [5, 10]


@pytest.mark.parametrize("status", [403, 500, 502, 503, 504])
def test_every_status_that_means_try_later_is_retried(monkeypatch, status):
    calls, waits = [], []
    responses = [http_error(status), b'{"ok": true}']
    monkeypatch.setattr(http.urllib.request, "urlopen", stand_in_urlopen(responses, calls))

    assert http.get_json("https://example.invalid", sleep=waits.append) == {"ok": True}
    assert len(calls) == 2 and waits == [5]


@pytest.mark.parametrize("failure", [TimeoutError("slow"), urllib.error.URLError("no route")])
def test_a_timeout_or_a_failed_connection_is_retried(monkeypatch, failure):
    calls, waits = [], []
    responses = [failure, b'{"ok": true}']
    monkeypatch.setattr(http.urllib.request, "urlopen", stand_in_urlopen(responses, calls))

    assert http.get_json("https://example.invalid", sleep=waits.append) == {"ok": True}
    assert len(calls) == 2 and waits == [5]


def test_a_body_makes_a_json_post_that_is_sent_again_unchanged_on_a_retry(monkeypatch):
    calls, seen = [], []
    responses = [http_error(503), b'{"ok": true}']
    monkeypatch.setattr(http.urllib.request, "urlopen", stand_in_urlopen(responses, calls, seen))

    http.get_json(
        "https://example.invalid", body={"query": "pyyaml"}, headers={"X-Key": "k"}, sleep=int
    )

    assert len(seen) == 2
    for request in seen:
        assert request.get_method() == "POST"
        assert request.data == b'{"query": "pyyaml"}'
        sent = {name.lower(): value for name, value in request.header_items()}
        assert sent["content-type"] == "application/json"
        assert sent["x-key"] == "k" and sent["user-agent"] == http.USER_AGENT


def test_without_a_body_the_request_is_a_get_with_no_content_type(monkeypatch):
    calls, seen = [], []
    monkeypatch.setattr(
        http.urllib.request, "urlopen", stand_in_urlopen([b'{"ok": true}'], calls, seen)
    )

    http.get_json("https://example.invalid", sleep=int)

    (request,) = seen
    assert request.get_method() == "GET" and request.data is None
    assert "content-type" not in {name.lower() for name, _ in request.header_items()}


def test_a_body_that_is_not_json_is_not_retried(monkeypatch):
    calls, waits = [], []
    monkeypatch.setattr(http.urllib.request, "urlopen", stand_in_urlopen([b"<html>"], calls))

    with pytest.raises(ValueError):
        http.get_json("https://example.invalid", sleep=waits.append)

    assert len(calls) == 1 and waits == []


@pytest.mark.parametrize("status", [400, 401, 404])
def test_a_client_error_that_is_not_a_rate_limit_fails_at_once_without_retrying(
    monkeypatch, status
):
    calls, waits = [], []
    monkeypatch.setattr(
        http.urllib.request, "urlopen", stand_in_urlopen([http_error(status)], calls)
    )

    with pytest.raises(urllib.error.HTTPError):
        http.get_json("https://example.invalid", sleep=waits.append)

    assert len(calls) == 1
    assert waits == []


def test_a_server_that_keeps_failing_raises_after_the_last_attempt(monkeypatch):
    calls, waits = [], []
    responses = [http_error(503)] * 3
    monkeypatch.setattr(http.urllib.request, "urlopen", stand_in_urlopen(responses, calls))

    with pytest.raises(urllib.error.HTTPError):
        http.get_json("https://example.invalid", attempts=3, sleep=waits.append)

    assert len(calls) == 3
    assert waits == [5, 10]

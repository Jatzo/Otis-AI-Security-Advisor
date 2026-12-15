"""The retrieval-only route, for a Lambda Function URL (step 2 of docs/aws-plan.md).

GET /search?q=... returns the IDs of the ten records the keyword search puts first, and calls no
model, so a request costs nothing beyond Lambda itself. It runs the real store and the real index,
which is the point: it shows whether the index builds on Lambda and how long a cold start takes.

The event is the Function URL payload format 2.0. The question is never logged. The index is built
on the first request and kept for the life of the function instance.
"""

import json
import logging
from collections.abc import Callable

from advisor.retrieval.units import build_units
from advisor.web import service
from advisor.web.headers import SECURITY_HEADERS
from advisor.web.limits import question_problem

log = logging.getLogger(__name__)

SEARCH = "/search"
FAILED = "The search failed."

_retrieve: Callable[[str], list] | None = None


def load_retrieve() -> Callable[[str], list]:
    """Retrieval over the store that ships with the function. Raises StartupError without one."""
    path = service.STORE
    if not path.is_file():
        raise service.StartupError(f"There is no store at {path}.")
    db = service.open_store(path)
    try:
        units = build_units(db)
    finally:
        db.close()
    if not units:
        raise service.StartupError(f"The store at {path} holds no records.")
    retrieve, _ = service.build_retrieve(units)
    return retrieve


def reply(status: int, body: dict, **headers: str) -> dict:
    return {
        "statusCode": status,
        "headers": {
            **SECURITY_HEADERS,
            "Content-Type": "application/json; charset=utf-8",
            **headers,
        },
        "body": json.dumps(body),
        "isBase64Encoded": False,
    }


def route(retrieve: Callable[[str], list], event: dict) -> dict:
    """Answers one event. Pure apart from the retrieval it is given, so it is tested without AWS."""
    http = (event.get("requestContext") or {}).get("http") or {}
    method = http.get("method")
    if not method:
        return reply(400, {"error": "This is not a Function URL request."})
    if event.get("rawPath") != SEARCH:
        return reply(404, {"error": "Not found."})
    if method != "GET":
        return reply(405, {"error": "Use GET."}, Allow="GET")
    question = (event.get("queryStringParameters") or {}).get("q")
    problem = question_problem(question)
    if problem:
        return reply(400, {"error": problem})
    try:
        shown = retrieve(question)
    except Exception as error:  # the visitor gets one fixed sentence, and the log the type only
        log.error("A search failed: %s", type(error).__name__)
        return reply(500, {"error": FAILED})
    return reply(200, {"ids": [unit.unit_id for unit in shown]})


def handler(event: dict, context: object) -> dict:
    """The Lambda entry point."""
    global _retrieve  # noqa: PLW0603 - kept between calls on purpose: the index is slow to build
    if _retrieve is None:
        try:
            _retrieve = load_retrieve()
        except Exception as error:  # tried again on the next request, since nothing was kept
            # No visitor text is in a start-up failure, so the reason is kept: it tells a missing
            # FTS5 from a missing store.
            log.error("The search could not start: %s: %s", type(error).__name__, error)
            return reply(500, {"error": FAILED})
    return route(_retrieve, event)

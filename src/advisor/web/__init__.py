"""The parts of a public demo that decide what a visitor can send and what a visitor is shown.

The demo was built to be served and is not (ADR 0014): nothing here serves the live demo,
and the tests drive these parts directly. Nothing here knows about a web framework. The functions
take plain values and return plain values, so the limits and the page's data can be tested without
a server and without the API.
"""

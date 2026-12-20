"""Errors the triage package raises on purpose, with a message that can stand alone on a screen."""


class DataError(ValueError):
    """The data cannot be used as it is: the counts, the store and the raw files do not agree."""

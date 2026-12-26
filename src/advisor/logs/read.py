"""Turns a log file into numbered lines and says which of them could not be read.

A line number has to match `grep -n`, so lines split on the newline alone. Nothing is dropped: a
line that does not decode or is too long is still a line, marked as not readable.
"""

import codecs
import hashlib
import os
import re
import stat
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from advisor.triage.report import plain

LONGEST_LINE = 65_536  # bytes, without the line ending
SHOWN = 300  # characters of a line that are printed
CHUNK = 1 << 20
START = 8_192  # bytes looked at for a null byte
MARKS = {
    codecs.BOM_UTF8: "utf-8",
    codecs.BOM_UTF16_LE: "utf-16-le",
    codecs.BOM_UTF16_BE: "utf-16-be",
}
# A byte that does not decode is held as one of 256 lone surrogates. A decoder never gives those
# for good input, so they cannot be mistaken for something in the log. Python's own
# `surrogateescape` refuses bytes under 0x80, which half a UTF-16 character can hold.
BAD_BYTE = 0xDC00
BAD = re.compile("[\udc00-\udcff]")


class LogError(ValueError):
    """A log that cannot be answered from. The message stands alone."""


@dataclass(frozen=True, slots=True)
class Line:
    number: int
    text: str
    readable: bool


def _keep_bad_bytes(error: UnicodeError) -> tuple[str, int]:
    if not isinstance(error, UnicodeDecodeError):
        raise error
    bad = error.object[error.start : error.end]
    return "".join(chr(BAD_BYTE + byte) for byte in bad), error.end


codecs.register_error("advisor.logs.bad_bytes", _keep_bad_bytes)


def shown(text: str) -> str:
    """A line as it is printed: cut, with bad bytes and control characters written as codes."""
    cut = BAD.sub(lambda bad: f"\\x{ord(bad[0]) - BAD_BYTE:02x}", text[:SHOWN])
    return plain(cut) + ("..." if len(text) > SHOWN else "")


class LogFile:
    """One log on disk, opened for reading only. The size and hash are known once `lines` ends."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.name = plain(path.name)
        self.bytes = 0
        self.sha256 = ""

    def lines(self) -> Iterator[Line]:
        try:
            mode = self.path.stat().st_mode
            if stat.S_ISDIR(mode):
                raise LogError(f"{plain(str(self.path))} is a folder. Name one log file.")
            if not stat.S_ISREG(mode):
                raise LogError(
                    f"{plain(str(self.path))} is not a regular file. Save the log to one first."
                )
            with self.path.open("rb") as stream:
                yield from self._lines(stream)
        except (FileNotFoundError, NotADirectoryError) as error:
            raise LogError(f"There is no file at {plain(str(self.path))}.") from error
        except OSError as error:
            raise LogError(f"{self.name} could not be read: {error.strerror}.") from error

    def _lines(self, stream: BinaryIO) -> Iterator[Line]:
        start = stream.read(START)
        mark = next((m for m in MARKS if start.startswith(m)), b"")
        if len(start) == len(mark):
            raise LogError(f"{self.name} is empty.")
        if b"\0" in start and not MARKS.get(mark, "").startswith("utf-16"):
            raise LogError(f"{self.name} is a binary file and not a text log.")
        encoding = MARKS.get(mark, "utf-8")
        newline, carriage_return = "\n".encode(encoding), "\r".encode(encoding)
        stream.seek(len(mark))
        for number, raw in enumerate(self._split(stream, mark, newline), 1):
            raw = raw.removesuffix(carriage_return)
            text = raw.decode(encoding, "advisor.logs.bad_bytes")
            yield Line(number, text, len(raw) <= LONGEST_LINE and not BAD.search(text))

    def _split(self, stream: BinaryIO, mark: bytes, newline: bytes) -> Iterator[bytes]:
        """The lines as bytes. Of a line over the limit only enough is kept to see that it is."""
        width = len(newline)
        enough = LONGEST_LINE + 2 * width
        digest = hashlib.sha256(mark)
        self.bytes = len(mark)
        # A log that is still being written is read to the size it had at the start.
        left = os.fstat(stream.fileno()).st_size - len(mark)
        held = bytearray()
        while left > 0 and (chunk := stream.read(min(CHUNK, left))):
            left -= len(chunk)
            self.bytes += len(chunk)
            digest.update(chunk)
            held += chunk
            begin = 0
            while (end := _find(held, newline, begin)) >= 0:
                yield bytes(held[begin : min(end, begin + enough)])
                begin = end + width
            del held[:begin]
            # A whole number of characters goes, so the next one still starts where it should.
            del held[enough : len(held) - len(held) % width]
        self.sha256 = digest.hexdigest()
        if held:
            yield bytes(held)


def _find(held: bytearray, newline: bytes, begin: int) -> int:
    """The next newline that starts on a character. In UTF-16 its bytes also occur across two."""
    at = held.find(newline, begin)
    while at >= 0 and at % len(newline):
        at = held.find(newline, at + 1)
    return at

"""Read a requirements file for triage.

A line is a pin only when it says `name==version` and nothing else about the version. Every other
line is kept, with the reason it has no pin, so nothing in the file drops out of the report. An
option that changes what a name means (an include, a constraint file, an index) is recorded and not
followed. A file with nothing to check is an error and never an empty report.
"""

import re
from dataclasses import dataclass
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

OPTIONS = {
    "-r": "include", "--requirement": "include",
    "-c": "constraint", "--constraint": "constraint",
    "-i": "index", "--index-url": "index", "--extra-index-url": "index",
    "-f": "index", "--find-links": "index",
}  # fmt: skip
COMMENT = re.compile(r"(^|\s)#.*$")
PER_REQUIREMENT = re.compile(r"\s--(hash|global-option|config-settings|install-option)\b.*$")


class RequirementsError(ValueError):
    """The file cannot be read, or holds nothing to check."""


@dataclass(frozen=True)
class Dependency:
    line: int
    raw: str
    name: str | None  # as pip normalises it, or None when the line cannot be read
    pin: str | None  # the exact version, or None with a reason
    reason: str | None
    extras: tuple[str, ...] = ()
    marker: str | None = None


@dataclass(frozen=True)
class Note:
    line: int
    raw: str
    kind: str  # include, constraint, index or option


@dataclass(frozen=True)
class Requirements:
    dependencies: tuple[Dependency, ...]
    notes: tuple[Note, ...]
    conflicts: tuple[str, ...]


def read(path: Path | str) -> Requirements:
    """The file's dependencies. UTF-8, UTF-8 with a byte order mark, and UTF-16 (which PowerShell
    writes for `pip freeze > file`) are read. Anything else is an error."""
    path = Path(path)
    if not path.is_file():
        raise RequirementsError(f"There is no file at {path}.")
    data = path.read_bytes()
    try:
        if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
            raise UnicodeDecodeError("utf-32", data, 0, 1, "UTF-32 is not read")
        if data.startswith((b"\xff\xfe", b"\xfe\xff")):
            text = data.decode("utf-16")
        else:
            text = data.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise RequirementsError(f"{path} is not UTF-8 or UTF-16 text.") from error
    return parse(text)


def logical_lines(text: str) -> list[tuple[int, str]]:
    """(first physical line number, text) with comments cut and backslash continuations joined."""
    lines: list[tuple[int, str]] = []
    pending, start = "", 0
    for number, physical in enumerate(text.splitlines(), start=1):
        if not pending:
            start = number
        piece = physical.rstrip()
        code = COMMENT.sub("", piece)
        # A backslash continues the line only when it is code. One inside a comment would join the
        # next requirement onto the comment and lose it with no trace.
        if piece.endswith("\\") and code == piece:
            pending += piece[:-1] + " "
            continue
        joined = (pending + code).strip()
        pending = ""
        if joined:
            lines.append((start, joined))
    if pending.strip():
        lines.append((start, pending.strip()))
    return lines


def parse(text: str) -> Requirements:
    dependencies: list[Dependency] = []
    notes: list[Note] = []
    for number, line in logical_lines(text):
        option = line.split(None, 1)[0].split("=", 1)[0]
        if not option.startswith("--") and option[:2] in (*OPTIONS, "-e"):
            option = option[:2]  # "-rbase.txt" is "-r base.txt"
        if option in OPTIONS:
            notes.append(Note(number, line, OPTIONS[option]))
        elif option in ("-e", "--editable"):
            dependencies.append(Dependency(number, line, None, None, "editable"))
        elif line.startswith("-"):
            notes.append(Note(number, line, "option"))
        else:
            dependencies.append(read_requirement(number, line))
    readable = [dependency for dependency in dependencies if dependency.name is not None]
    if not readable:
        raise RequirementsError(
            f"The file has no dependencies to check ({len(notes)} option lines and "
            f"{len(dependencies)} unreadable lines were not followed)."
        )
    return Requirements(tuple(dependencies), tuple(notes), conflicts(readable))


def read_requirement(number: int, line: str) -> Dependency:
    bare = PER_REQUIREMENT.sub("", line).strip()
    try:
        requirement = Requirement(bare)
    except InvalidRequirement:
        return Dependency(number, line, None, None, "unreadable")
    name = str(canonicalize_name(requirement.name))
    extras = tuple(sorted(requirement.extras))
    marker = str(requirement.marker) if requirement.marker else None
    if requirement.url:
        return Dependency(number, line, name, None, "url", extras, marker)
    pin, reason = classify(requirement)
    return Dependency(number, line, name, pin, reason, extras, marker)


def classify(requirement: Requirement) -> tuple[str | None, str | None]:
    specifiers = list(requirement.specifier)
    if not specifiers:
        return None, "unpinned"
    if len(specifiers) > 1:
        operators = {s.operator for s in specifiers}
        return None, "several specifiers" if "==" in operators else "range"
    (only,) = specifiers
    if only.operator == "===":
        return None, "arbitrary equality"
    if only.operator == "==":
        return (None, "wildcard") if only.version.endswith(".*") else (only.version, None)
    return None, "range"


def conflicts(dependencies: list[Dependency]) -> tuple[str, ...]:
    """A package listed twice under the same environment marker. Different markers are different
    installs and are not a conflict."""
    seen: dict[tuple[str, str | None], list[Dependency]] = {}
    for dependency in dependencies:
        seen.setdefault((dependency.name, dependency.marker), []).append(dependency)
    found = []
    for (name, _), group in sorted(seen.items(), key=lambda item: (item[0][0], item[0][1] or "")):
        if len(group) > 1:
            where = ", ".join(f"line {dep.line} ({dep.pin or dep.reason})" for dep in group)
            found.append(f"{name} appears more than once: {where}")
    return tuple(found)

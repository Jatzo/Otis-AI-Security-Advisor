"""The project file: what Otis cannot work out, and how long each kind of finding is allowed.

A TOML file next to the requirements. `exposure` says whether the system can be reached from
outside (`open`) or not (`internal`), and `importance` how much it matters (`high` or `normal`).
Either can be overridden for one package. The windows are my defaults, not the article's: it fixes
only the 24 hours and says "days" for the rest.
"""

import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from packaging.utils import canonicalize_name

Exposure = Literal["open", "internal"]
Importance = Literal["high", "normal"]
EXPOSURES = ("open", "internal")
IMPORTANCES = ("high", "normal")
WINDOW_NAMES = ("act_hours", "attend_days", "track_star_days", "track_days")
MAX_NAME = 100
MAX_WINDOW = 100_000  # hours or days: far past any real deadline, short of overflowing a date


class ProjectError(ValueError):
    """The project file is missing, is not valid TOML, or holds a value triage cannot use."""


@dataclass(frozen=True)
class Windows:
    act_hours: int = 24
    attend_days: int = 7
    track_star_days: int = 30
    track_days: int = 90


@dataclass(frozen=True)
class Project:
    exposure: Exposure
    importance: Importance
    windows: Windows = field(default_factory=Windows)
    packages: dict[str, dict[str, str]] = field(default_factory=dict)
    name: str | None = None  # what the log calls this project

    def for_package(self, name: str) -> tuple[Exposure, Importance]:
        """(exposure, importance) for a package, with its own override where the file has one."""
        own = self.packages.get(str(canonicalize_name(name)), {})
        return own.get("exposure", self.exposure), own.get("importance", self.importance)


def load(path: Path | str) -> Project:
    path = Path(path)
    if not path.is_file():
        raise ProjectError(f"There is no file at {path}.")
    try:
        text = path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError as error:
        raise ProjectError(f"The project file is not UTF-8 text: {error}") from error
    return parse(text)


def parse(text: str) -> Project:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise ProjectError(f"The project file is not valid TOML: {error}") from error
    exposure = choice(data, "exposure", EXPOSURES, required=True)
    importance = choice(data, "importance", IMPORTANCES, required=True)
    windows = read_windows(table_of(data.pop("windows", {}), "windows"))
    packages = read_packages(table_of(data.pop("packages", {}), "packages"))
    name = read_name(data.pop("name", None))
    unknown = set(data) - {"exposure", "importance"}
    if unknown:
        raise ProjectError(f"The project file has an unknown key: {', '.join(sorted(unknown))}.")
    return Project(exposure, importance, windows, packages, name)


def read_name(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip() or not value.isprintable():
        raise ProjectError(f"name must be a line of text, not {value!r}.")
    if len(value.strip()) > MAX_NAME:
        raise ProjectError(f"name must be at most {MAX_NAME} characters.")
    return value.strip()


def table_of(value: object, name: str) -> dict:
    if not isinstance(value, dict):
        raise ProjectError(f"{name} must be a table, for example [{name}], not {value!r}.")
    return value


def choice(table: dict, key: str, allowed: tuple[str, ...], required: bool = False) -> str | None:
    if key not in table:
        if required:
            raise ProjectError(f"The project file needs {key}, one of: {', '.join(allowed)}.")
        return None
    if table[key] not in allowed:
        raise ProjectError(f"{key} must be one of {', '.join(allowed)}, not {table[key]!r}.")
    return table[key]


def read_windows(table: dict) -> Windows:
    unknown = set(table) - set(WINDOW_NAMES)
    if unknown:
        raise ProjectError(f"[windows] has an unknown key: {', '.join(sorted(unknown))}.")
    for key, value in table.items():
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_WINDOW:
            raise ProjectError(
                f"{key} must be a whole number from 1 to {MAX_WINDOW}, not {value!r}."
            )
    return Windows(**table)


def read_packages(table: dict) -> dict[str, dict[str, str]]:
    found: dict[str, dict[str, str]] = {}
    for name, own in table.items():
        own = table_of(own, f"packages.{name}")
        unknown = set(own) - {"exposure", "importance"}
        if unknown:
            raise ProjectError(
                f"[packages.{name}] has an unknown key: {', '.join(sorted(unknown))}."
            )
        chosen = {}
        if (value := choice(own, "exposure", EXPOSURES)) is not None:
            chosen["exposure"] = value
        if (value := choice(own, "importance", IMPORTANCES)) is not None:
            chosen["importance"] = value
        key = str(canonicalize_name(name))
        if key in found:
            raise ProjectError(f"[packages.{name}] repeats another package table for {key}.")
        found[key] = chosen
    return found

"""Reading saved result files, and writing them without changing one that is already saved."""

import json
from pathlib import Path


def read_lines(path: Path) -> list[dict]:
    """One JSON object a line, blank lines skipped. A file that is not there is an error."""
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


def write_result(path: Path, text: str) -> None:
    """Write a result file. One that is already there is left alone when the new text is the same,
    and refused when it is not, because a saved result is evidence and a rerun must not replace it
    without being asked. Move the old file aside to replace it on purpose."""
    new = text.encode("utf-8")
    if path.exists():
        if path.read_bytes().replace(b"\r\n", b"\n") == new.replace(b"\r\n", b"\n"):
            return
        raise SystemExit(
            f"{path.name} is a saved result and this run would change it. "
            "Move it aside first if you mean to replace it."
        )
    part = path.with_name(path.name + ".part")
    try:
        part.write_text(text, encoding="utf-8", newline="\n")
        part.replace(path)  # the file appears whole or not at all
    finally:
        part.unlink(missing_ok=True)

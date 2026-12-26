"""An answer as text for a person, made from the same data as the JSON.

A user name is the client's own text and can be written to look like another column, so it comes
last on its line and never alone on one.
"""

from typing import Any

NAMES_SHOWN = 10  # names listed for one address; the JSON has them all


def render_text(answer: dict[str, Any], by_lines: bool = False) -> str:
    """`by_lines` says that `find` was asked for a range of lines and not for events."""
    body = {"describe": describe, "find": find, "count": count, "logins": logins}
    body_rows = find_lines(answer) if by_lines else body[answer["command"]](answer)
    return "\n".join([*heading(answer), "", *body_rows]) + "\n"


def heading(answer: dict[str, Any]) -> list[str]:
    file, lines = answer["file"], answer["lines"]
    return [
        f"{file['name']}: {file['bytes']:,} bytes, SHA-256 {file['sha256']}",
        f"{lines['total']:,} lines: {lines['login']:,} login, {lines['known']:,} other known sshd, "
        f"{lines['unrecognised']:,} not recognised, {lines['other']:,} from other programs, "
        f"{lines['blank']:,} blank",
    ]


def describe(answer: dict[str, Any]) -> list[str]:
    if answer["first_time"] is None:
        return ["No line has a time that can be read."]
    order = {
        "forward": "oldest first",
        "backward": "newest first",
        "unknown": "in an order that could not be worked out",
    }[answer["order"]]
    return [
        f"First time {answer['first_time']}, last time {answer['last_time']}, {order}.",
        "Times are as written. The older form has no year and no zone.",
    ]


def no_match(answer: dict[str, Any]) -> str:
    """The spec fixes this sentence, so only the numbers change."""
    lines = answer["lines"]
    return (
        f"No match in the {lines['login']} login lines read. "
        f"{lines['unrecognised']} lines were not recognised."
    )


def named(user: str) -> str:
    """A name that is empty or has a space at either end is quoted, or it could not be seen. One
    with a quote mark there is quoted too, so that no two names print the same."""
    return user if user and user == user.strip().strip('"') else f'"{user}"'


def cut(shown: int, total: int) -> list[str]:
    return [f"Showing {shown:,} of {total:,}. Use --limit to see more."] if shown < total else []


def find(answer: dict[str, Any]) -> list[str]:
    if not answer["matches"]:
        return [no_match(answer)]
    rows = []
    for m in answer["matches"]:
        how = f"{m['outcome']} {m['method']}" if m["method"] else m["outcome"]
        times = f" ({m['count']:,} times)" if m["count"] > 1 else ""
        rows.append(f"line {m['line']}: {how}{times} from {m['source']}, user {named(m['user'])}")
        rows.append(f"    {m['text']}")
    return rows + cut(answer["shown"], answer["matched"])


def find_lines(answer: dict[str, Any]) -> list[str]:
    if not answer["matches"]:
        end = f"The file has {answer['lines']['total']:,} lines and that range is past the last."
        return [end, no_match(answer)]
    rows = [f"{m['line']} [{m['group']}] {m['text']}" for m in answer["matches"]]
    return rows + cut(answer["shown"], answer["matched"])


def count(answer: dict[str, Any]) -> list[str]:
    if not answer["values"]:
        return [no_match(answer)]
    rows = [
        f"failed {v['failed']:,}, accepted {v['accepted']:,}, probes {v['probe']:,}, "
        f"lines {v['first_line']} to {v['last_line']}: {named(v['value'])}"
        for v in answer["values"]
    ]
    return rows + cut(answer["shown"], answer["distinct"])


def logins(answer: dict[str, Any]) -> list[str]:
    rows = []
    for source in answer["sources"]:
        rows += [*source_rows(source, answer["min_failures"]), ""]
    if not rows:
        rows = [no_match(answer), ""]
    if answer["order"] == "unknown":
        rows.append(
            "The order of this file could not be worked out from its times. "
            '"After" is only right if it runs oldest first.'
        )
    rows.append('"After" means later in the file. Each address is judged alone, so guessing '
                "spread over many addresses does not show here.")  # fmt: skip
    return rows


def source_rows(source: dict[str, Any], min_failures: int) -> list[str]:
    methods = ", ".join(f"{name} {n:,}" for name, n in source["failed_by_method"].items())
    rows = [
        f"{source['source']}: {source['failed']:,} failed{f' ({methods})' if methods else ''}, "
        f"{source['probes']:,} probes",
        f"  lines {source['first_line']} to {source['last_line']}, "
        f"{source['first_time']} to {source['last_time']}",
    ]
    tried = source["users_tried"]
    rows.append(f"  user names tried ({len(tried):,}):")
    rows += [f"    tried: {named(name)}" for name in tried[:NAMES_SHOWN]]
    if len(tried) > NAMES_SHOWN:
        rows.append(f"    and {len(tried) - NAMES_SHOWN:,} more, all listed with --json")
    for login in source["accepted_after"]:
        was = "was" if login["user_was_tried"] else "was not"
        user = named(login["user"])
        rows.append(
            f"  ACCEPTED on line {login['line']} by {login['method']} after "
            f"{login['failures_before']:,} failures. This name {was} tried before: {user}"
        )
    if not source["accepted_after"]:
        rows.append(f"  No accepted login read after {min_failures:,} or more failures.")
    return rows

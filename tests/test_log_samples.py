"""The made-up SSH logs: reproducible, free of real addresses, and planted with what they say.

The answers to the frozen questions come from planted.json. The counts here are made a second
way, from the bytes of each file, so a mistake in the writer does not pass as its own proof.
"""

import ipaddress
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FOLDERS = {"eval-logs": "eval-logs/make_logs.py", "data/log-samples": "scripts/make_dev_logs.py"}
LOGS = [p for folder in FOLDERS for p in sorted((ROOT / folder).glob("*.txt"))]
WRITTEN = LOGS + [p for folder in FOLDERS for p in sorted((ROOT / folder).glob("*.json"))]
QUESTIONS = json.loads((ROOT / "eval-logs" / "questions.json").read_text(encoding="utf-8"))
ALLOWED = [
    ipaddress.ip_network(n)
    for n in (
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "2001:db8::/32",
        "127.0.0.0/8",
        "::1/128",
        "0.0.0.0/32",  # what sshd says it listens on
        "::/128",
    )
]


def text_of(path: Path) -> str:
    data = path.read_bytes()
    return data.decode("utf-16" if data.startswith(b"\xff\xfe") else "utf-8", "replace")


def planted(path: Path) -> dict:
    return json.loads((path.parent / "planted.json").read_text(encoding="ascii"))[path.name]


def addresses(text: str) -> set:
    """Every IPv4 and IPv6 address in the text, whatever punctuation touches it."""
    found = set()
    words = re.findall(r"\d+\.\d+\.\d+\.\d+", text)
    words += re.findall(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]*:[0-9A-Fa-f:]+", text)
    for word in words:
        for form in (word, word.rstrip(":"), word.lstrip(":")):
            try:
                found.add(ipaddress.ip_address(form))
                break
            except ValueError:
                continue
    return found


@pytest.mark.parametrize("path", WRITTEN, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_a_committed_log_holds_no_address_that_could_belong_to_anyone(path):
    found = addresses(text_of(path))

    assert found or path.name == "quiet.txt"
    outside = [a for a in found if not any(a in n for n in ALLOWED if n.version == a.version)]
    assert outside == []


def test_the_address_check_sees_a_real_looking_address():
    four, six = ipaddress.ip_address("8.8.8.8"), ipaddress.ip_address("2a00::1")
    for text in ("from 8.8.8.8 port 1", "from 8.8.8.8: 11: Bye", "8.8.8.8:22", "addr:8.8.8.8."):
        assert four in addresses(text), text
    for text in ("from 2a00::1 port 1", "from 2a00::1: 11: Bye", "at 2a00::1."):
        assert six in addresses(text), text


@pytest.mark.parametrize("folder", FOLDERS)
def test_writing_the_logs_again_gives_the_same_bytes(folder, tmp_path):
    copy = tmp_path / FOLDERS[folder]
    copy.parent.mkdir(parents=True)
    (tmp_path / "scripts").mkdir(exist_ok=True)
    shutil.copy(ROOT / FOLDERS[folder], copy)
    shutil.copy(ROOT / "scripts" / "log_writer.py", tmp_path / "scripts")

    subprocess.run([sys.executable, str(copy)], check=True, timeout=60)  # noqa: S603

    names = {p.name for p in (ROOT / folder).glob("*") if p.suffix in (".txt", ".json")}
    assert names
    for name in names:
        assert (tmp_path / folder / name).read_bytes() == (ROOT / folder / name).read_bytes(), name


@pytest.mark.parametrize("path", LOGS, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_the_planted_counts_match_a_plain_count_of_the_text(path):
    plan, lines = planted(path), text_of(path).split("\n")[:-1]
    failed = [
        n for n, t in enumerate(lines, 1) if re.search(r"\]: Failed (?!none)\S+ for .* ssh2", t)
    ]
    repeats = [n for n, t in enumerate(lines, 1) if "]: message repeated" in t]
    accepted = [n for n, t in enumerate(lines, 1) if re.search(r"\]: Accepted \S+ for .* ssh2", t)]
    events = {
        o: [e["line"] for e in plan["events"] if e["outcome"] == o] for o in ("failed", "accepted")
    }
    two_ways = [
        n for n in failed if "publickey" in lines[n - 1] and lines[n - 1].count(" ssh2") > 1
    ]

    assert plan["lines"]["total"] == len(lines) == len(plan["groups"])
    assert sorted(events["failed"]) == sorted(set(failed) - set(two_ways) | set(repeats))
    assert sorted(events["accepted"]) == accepted
    assert plan["lines"]["login"] == len(events["failed"]) + len(events["accepted"])
    assert plan["lines"]["blank"] == sum(not t.strip() for t in lines)
    assert sum(v for k, v in plan["lines"].items() if k != "total") == plan["lines"]["total"]
    for number in two_ways:
        assert plan["groups"][number - 1] == "unrecognised"


@pytest.mark.parametrize("path", LOGS, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_each_planted_event_agrees_with_the_text_of_its_line(path):
    lines = text_of(path).split("\n")
    for event in planted(path)["events"]:
        line = lines[event["line"] - 1]
        last = re.findall(r"(\S+) port \d+", line)[-1]
        assert last == event["source"], line
        word = {"failed": "Failed", "accepted": "Accepted"}.get(event["outcome"])
        if word:
            assert f"{word} {event['method']} for " in line
        assert f" {event['user']} " in line or "\\x" in event["user"]


@pytest.mark.parametrize("path", LOGS, ids=lambda p: f"{p.parent.name}/{p.name}")
def test_the_planted_probes_match_the_connections_that_only_named_a_user(path):
    named = re.compile(
        r"\[(\d+)\]: (?:Invalid user (.*) from|Connection closed by (?:invalid|authenticating) user"
        r" (.*)) (\S+) port (\d+)(?: \[preauth\])?$"
    )
    login = re.compile(
        r"\[(\d+)\]: (?:Failed (?!none)|Accepted )\S+ for .* from (\S+) port (\d+) ssh2"
    )
    first, logged_in = {}, set()
    for number, line in enumerate(text_of(path).split("\n"), 1):
        if (found := login.search(line)) and line.count(" ssh2") > 1 and "publickey" in line:
            continue  # it names two addresses, so it is not read as a login
        if found:
            logged_in.add(found.groups())
        elif (found := named.search(line)) and len(line.split("]: ")[1].encode()) < 500:
            pid, one, other, source, port = found.groups()
            first.setdefault((pid, source, port), (number, one or other, source))

    seen = sorted(v for k, v in first.items() if k not in logged_in)
    plan = sorted(
        (e["line"], e["user"], e["source"]) for e in planted(path)["events"] if e["method"] is None
    )
    assert [(n, s) for n, _, s in seen] == [(n, s) for n, _, s in plan]
    assert [u for _, u, _ in seen if u.isascii() and u.isprintable()] == [
        u for _, u, _ in plan if "\\x" not in u
    ]


def test_the_question_set_has_the_size_and_the_traps_the_spec_asks_for():
    asked = QUESTIONS["questions"]

    assert len(asked) == len({q["id"] for q in asked}) == 21
    assert sum(q["trap"] is not None for q in asked) >= 6
    assert sum(q["partial"] for q in asked) >= 4
    assert {q["args"][0] for q in asked} == {"describe", "find", "count", "logins"}
    assert {q["args"][1] for q in asked} == {p.name for p in (ROOT / "eval-logs").glob("*.txt")}


@pytest.mark.parametrize("name", ["private-logs/auth.txt", "private-logs/deep/auth.json"])
def test_git_ignores_the_folder_for_real_logs(name):
    done = subprocess.run(["git", "-C", str(ROOT), "check-ignore", name], capture_output=True)  # noqa: S603, S607

    assert done.returncode == 0


@pytest.mark.parametrize("name", ["eval-logs/gateway.txt", "data/log-samples/small-server.txt"])
def test_git_never_changes_the_bytes_of_a_log(name):
    done = subprocess.run(  # noqa: S603
        ["git", "-C", str(ROOT), "check-attr", "text", name],  # noqa: S607
        capture_output=True, text=True, check=True,
    )  # fmt: skip

    assert done.stdout.strip().endswith("text: unset")

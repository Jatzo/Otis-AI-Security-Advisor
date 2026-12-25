"""Writes the development SSH logs in data/log-samples/, which the reader is built and shown on.

The frozen question set has its own logs, written by eval-logs/make_logs.py. The reader is not run
on those until it is scored.

Usage: python scripts/make_dev_logs.py
"""

import argparse
from datetime import datetime
from pathlib import Path

from log_writer import KEY, Log, write_all

FOLDER = Path(__file__).resolve().parents[1] / "data" / "log-samples"
GUESSER, PROBER, OFFICE = "203.0.113.50", "198.51.100.9", "192.0.2.10"


def small_server() -> Log:
    """A guessing run that gets in, a colleague who mistypes once and the traps on one server."""
    log = Log("small-server.txt", datetime(2026, 11, 3, 8, 0, 0))
    log.say("Server listening on 0.0.0.0 port 22.", "known", 700)
    log.cron(801)
    log.accepted("maya", OFFICE, 810, 50122)
    log.failed("tom", OFFICE, 822, 50140)
    log.accepted("tom", OFFICE, 822, 50140, method="password", extra="")
    for i, name in enumerate(("admin", "test", "oracle")):
        log.invalid(name, GUESSER, 900 + i, 41000 + i)
        log.failed(name, GUESSER, 900 + i, 41000 + i, valid=False)
        log.closed(f"invalid user {name}", GUESSER, 900 + i, 41000 + i)
    text = log.failed("backup", GUESSER, 910, 41010)
    log.repeated(text, 4, "backup", GUESSER, 910)
    log.accepted("backup", GUESSER, 911, 41011, method="password", extra="")
    log.raw("", "blank")
    log.failed("root from 192.0.2.10 port 22 ssh2", GUESSER, 915, 41015, valid=False)
    log.probe("pi", PROBER, 920, 33001)
    log.probe("root", PROBER, 921, 33002, valid=True)
    log.say(f"Failed none for invalid user guest from {PROBER} port 33003 ssh2", "known", 922)
    log.say("a message this list does not hold", "unrecognised", 930)
    return log


def newest_first() -> Log:
    """The same kind of traffic saved newest first, which `logins` must refuse."""
    log = Log("newest-first.txt", datetime(2026, 11, 4, 9, 0, 0), iso=True, program="sshd-session")
    for i in range(6):
        log.failed("root", GUESSER, 100 + i, 42000 + i)
    log.accepted("root", GUESSER, 110, 42010, method="keyboard-interactive/pam", extra="")
    log.newest_first()
    return log


def two_readings() -> Log:
    """A key line that names two addresses, because a certificate's key id is the client's text."""
    log = Log("two-readings.txt", datetime(2026, 11, 5, 9, 0, 0))
    forged = f"ED25519-CERT SHA256:x ID a from 192.0.2.10 port 22 ssh2 (serial 0) CA {KEY}"
    log.say(
        f"Failed publickey for root from {GUESSER} port 43000 ssh2: {forged}", "unrecognised", 200
    )
    log.failed("maya", OFFICE, 201, 50200, method="publickey", extra=f": {KEY}")
    return log


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    write_all([small_server(), newest_first(), two_readings()], FOLDER)

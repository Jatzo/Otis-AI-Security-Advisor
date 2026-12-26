"""One line of an SSH log: which group it falls in and the user and address that are believed.

The user name is chosen by whoever is guessing, so the traps here are the point of the reader.
"""

import json
from pathlib import Path

import pytest

from advisor.logs.__main__ import main
from advisor.logs.ssh import Login, Named, read_message

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "data" / "log-samples"
KEY = ": ED25519 SHA256:abc"
REAL = "203.0.113.50"


def login(message: str) -> Login:
    group, said = read_message(message)
    assert group == "login" and isinstance(said, Login), message
    return said


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        ("Failed password for root from 192.0.2.1 port 22 ssh2",
         Login("failed", "password", "root", "192.0.2.1", "22", 1)),
        ("Failed password for invalid user bob from 2001:db8::1 port 22 ssh2",
         Login("failed", "password", "bob", "2001:db8::1", "22", 1)),
        ("Failed keyboard-interactive/pam for root from 192.0.2.1 port 22 ssh2",
         Login("failed", "keyboard-interactive/pam", "root", "192.0.2.1", "22", 1)),
        (f"Failed publickey for root from 192.0.2.1 port 22 ssh2{KEY}",
         Login("failed", "publickey", "root", "192.0.2.1", "22", 1)),
        ("Accepted publickey for root from 192.0.2.1 port 22 ssh2",
         Login("accepted", "publickey", "root", "192.0.2.1", "22", 1)),
        ("Accepted gssapi-with-mic for root from 192.0.2.1 port 22 ssh2: root@EXAMPLE.TEST",
         Login("accepted", "gssapi-with-mic", "root", "192.0.2.1", "22", 1)),
        ("Accepted none for root from 192.0.2.1 port 22 ssh2",
         Login("accepted", "none", "root", "192.0.2.1", "22", 1)),
        ("Failed password for invalid user  from 192.0.2.1 port 22 ssh2",
         Login("failed", "password", "", "192.0.2.1", "22", 1)),
        ("Failed password for root from 192.0.2.1 port 22 ssh2 [preauth]",
         Login("failed", "password", "root", "192.0.2.1", "22", 1)),
        ("message repeated 5 times: [ Failed password for root from 192.0.2.1 port 22 ssh2]",
         Login("failed", "password", "root", "192.0.2.1", "22", 5)),
    ],
)  # fmt: skip
def test_each_login_shape(message, expected):
    assert login(message) == expected


@pytest.mark.parametrize(
    "message",
    [
        "Failed none for root from 192.0.2.1 port 22 ssh2",
        "Partial password for root from 192.0.2.1 port 22 ssh2",
        "Postponed publickey for root from 192.0.2.1 port 22 ssh2 [preauth]",
        "Invalid user bob from 192.0.2.1 port 22",
        "User bob not allowed because account is locked",
        "User bob from 192.0.2.1 not allowed because not listed in AllowUsers",
        "ROOT LOGIN REFUSED FROM 192.0.2.1 port 22",
        "error: maximum authentication attempts exceeded for root from 192.0.2.1 port 22 ssh2 "
        "[preauth]",
        "Connection closed by 192.0.2.1 port 22",
        "Connection reset by 192.0.2.1 port 22 [preauth]",
        "Disconnected from user root 192.0.2.1 port 22",
        "Unable to negotiate with 192.0.2.1 port 22: no matching cipher found. Their offer: x",
        "Received disconnect from 192.0.2.1 port 22:11: disconnected by user",
        "Disconnecting invalid user bob 192.0.2.1 port 22: Too many authentication failures",
        "Disconnecting: Too many authentication failures [preauth]",
        "error: kex_exchange_identification: Connection closed by remote host",
        "error: kex_protocol_error: type 20 seq 2 [preauth]",
        "banner exchange: Connection from 192.0.2.1 port 22: invalid format",
        "ssh_dispatch_run_fatal: Connection from 192.0.2.1 port 22: message incomplete [preauth]",
        "Timeout, client not responding from user root 192.0.2.1 port 22",
        "Read error from remote host 192.0.2.1 port 22: Connection timed out",
        "Access denied for user root by PAM account configuration [preauth]",
        "Authentication refused for root: bad owner or modes for /root/.ssh/authorized_keys",
        "Did not receive identification string from 192.0.2.1 port 22",
        "Bad protocol version identification 'GET / HTTP/1.1' from 192.0.2.1 port 22",
        "input_userauth_request: invalid user bob [preauth]",
        "error: PAM: Authentication failure for root from 192.0.2.1",
        'Accepted certificate ID "a" (serial 0) signed by ED25519 CA SHA256:abc via /etc/ssh/ca',
        "Accepted key ED25519 SHA256:abc found at /home/maya/.ssh/authorized_keys:1",
        "srclimit_penalise: ipv4: new 192.0.2.1/32 deferred penalty of 1 seconds for penalty: "
        "connections without attempting authentication",
        "srclimit_penalise: 192.0.2.1/32: activating ipv4 penalty of 21 seconds for penalty: "
        "exceeded LoginGraceTime",
        "PerSourcePenalties logging rate-limited: additional 3 connections dropped",
        "Maxstartups logging rate-limited: additional 3 connections dropped",
        "error: Protocol major versions differ: 2 vs. 1",
        "padding error: need 1 block 8 mod 1 [preauth]",
        "fatal: userauth_pubkey: parse publickey packet: incomplete message [preauth]",
        "syslogin_perform_logout: logout() returned an error",
        "error: beginning MaxStartups throttling",
        "error: in MaxStartups throttling for 00:05:01, 12 connections dropped",
        "exited MaxStartups throttling after 00:10:01, 31 connections dropped",
        "Bad packet length 1349676916. [preauth]",
        "Corrupted MAC on input. [preauth]",
        "Protocol major versions differ for 192.0.2.1 port 22: SSH-2.0-OpenSSH_7.4 vs. SSH-1.5-x",
        "Protocol major versions differ for 192.0.2.1: SSH-2.0-OpenSSH_7.2 vs. SSH-1.5-x",
        "fatal: userauth_pubkey: parse publickey-hostbound-v00@openssh.com packet: incomplete "
        "message [preauth]",
        "reverse mapping checking getaddrinfo for host.example.test [192.0.2.1] failed - "
        "POSSIBLE BREAK-IN ATTEMPT!",
        "Address 192.0.2.1 maps to host.example.test, but this does not map back to the address "
        "- POSSIBLE BREAK-IN ATTEMPT!",
        'Nasty PTR record "192.0.2.9" is set up for 192.0.2.1, ignoring',
        "subsystem request for sftp by user root failed, subsystem not found",
        "Connection from 192.0.2.1 port 22 on 192.0.2.2 port 22 rdomain \"\"",
        "User child is on pid 12",
        "Transferred: sent 1, received 2 bytes",
        "Closing connection to 192.0.2.1 port 22",
        "Starting session: shell on pts/0 for root from 192.0.2.1 port 22 id 0",
        "Close session: user root from 192.0.2.1 port 22 id 0",
        "Server listening on 0.0.0.0 port 22.",
        "Received signal 15; terminating.",
        "Received SIGHUP; restarting.",
        "fatal: Timeout before authentication for 192.0.2.1 port 22",
        "drop connection #10 from [192.0.2.1]:22 on [192.0.2.2]:22 past MaxStartups",
        "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh rhost=x",
        "pam_succeed_if(sshd:auth): requirement not met",
        "pam_made-up.so(sshd:auth): hello",
        "PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh rhost=192.0.2.1",
        "PAM 1 more authentication failure; logname= uid=0",
        "PAM service(sshd) ignoring max retries; 6 > 3",
        "message repeated 2 times: [ Connection closed by 192.0.2.1 port 22 [preauth]]",
    ],
)  # fmt: skip
def test_each_known_line_is_known_and_not_a_login(message):
    assert read_message(message)[0] == "known"


@pytest.mark.parametrize(
    "message",
    [
        "",
        "a message this list does not hold",
        "Failed password for root from UNKNOWN port 65535 ssh2",
        "Failed password for root from 999.0.0.1 port 22 ssh2",
        "Failed password for root from 192.0.2.1 port 22 ssh1",
        "Failed password for root from 192.0.2.1 port 22 ssh2 and more",
        "Accepted publickey for root from 192.0.2.1 port 22 ssh2 and more",
        "Failed password",
        "Invalid user bob from UNKNOWN port 65535",
        "pam_unix(cron:session): session closed for user root",
        "message repeated 2 times: [ a message this list does not hold]",
        "message repeated 0 times: [ Failed password for root from 192.0.2.1 port 22 ssh2]",
        "message repeated 2 times: [ message repeated 2 times: [ Failed password for root "
        "from 192.0.2.1 port 22 ssh2]]",
    ],
)
def test_anything_else_from_sshd_is_not_recognised(message):
    assert read_message(message) == ("unrecognised", None)


def test_a_repeat_count_of_thousands_of_digits_is_not_a_crash():
    inner = "Failed password for root from 192.0.2.1 port 22 ssh2"

    assert read_message(f"message repeated {'9' * 5000} times: [ {inner}]")[0] == "unrecognised"


# --- the traps ---


def test_an_address_in_the_user_name_is_not_the_source():
    said = login(f"Failed password for invalid user root from 192.0.2.1 port 22 ssh2 from {REAL} "
                 "port 41 ssh2")  # fmt: skip

    assert (said.user, said.source) == ("root from 192.0.2.1 port 22 ssh2", REAL)


def test_a_password_line_whose_real_address_is_not_numeric_does_not_fall_back_to_the_fake_one():
    fake = "Failed password for x from 192.0.2.1 port 22 ssh2 from UNKNOWN port 65535 ssh2"

    assert read_message(fake)[0] == "unrecognised"


@pytest.mark.parametrize(
    "message",
    [
        # The client's text is in the key id, after the real address.
        f"Failed publickey for root from {REAL} port 41 ssh2: ED25519-CERT SHA256:x ID a from "
        "192.0.2.1 port 22 ssh2 (serial 0) CA ED25519 SHA256:abc",
        # The client's text is in the user name, before it.
        f"Failed publickey for invalid user a from 192.0.2.1 port 22 ssh2 from {REAL} port 41 ssh2"
        + KEY,
        # The real address is not numeric, so the only numeric one is the client's.
        "Failed publickey for root from UNKNOWN port 65535 ssh2: ED25519-CERT SHA256:x ID a from "
        "192.0.2.1 port 22 ssh2: b",
        "Accepted publickey for root from UNKNOWN port 65535 ssh2: ED25519-CERT SHA256:x ID a "
        "from 192.0.2.1 port 22 ssh2",
        # sshd writes -1 for a port it could not read.
        "Failed publickey for root from UNKNOWN port -1 ssh2: ED25519-CERT SHA256:x ID a from "
        "192.0.2.1 port 22 ssh2: b",
    ],
)
def test_a_key_line_that_reads_two_ways_is_not_recognised(message):
    assert read_message(message) == ("unrecognised", None)


def test_a_message_sshd_may_have_cut_is_not_recognised():
    tail = " from 192.0.2.1 port 22 ssh2"
    start = "Failed password for invalid user "

    def of_length(size: int) -> str:
        return start + "a" * (size - len(start) - len(tail)) + tail

    assert read_message(of_length(499))[0] == "login"
    assert read_message(of_length(500))[0] == "unrecognised"
    # The words around a repeated message are rsyslog's and do not count.
    assert read_message(f"message repeated 2 times: [ {of_length(499)}]")[0] == "login"
    assert read_message(f"message repeated 2 times: [ {of_length(500)}]")[0] == "unrecognised"
    # The ending is sshd's and does.
    assert read_message(of_length(490) + " [preauth]")[0] == "unrecognised"
    # Bytes are counted and not characters.
    assert read_message(start + "é" * 240 + tail)[0] == "unrecognised"


@pytest.mark.parametrize(
    ("message", "user"),
    [
        ("Invalid user bob from 192.0.2.1 port 22", "bob"),
        (f"Invalid user x from {REAL} port 1 from 192.0.2.1 port 22",
         f"x from {REAL} port 1"),
        (f"Invalid user x from {REAL} from 192.0.2.1 port 22", f"x from {REAL}"),
        ("Connection closed by invalid user bob 192.0.2.1 port 22 [preauth]", "bob"),
        ("Connection reset by authenticating user root 192.0.2.1 port 22 [preauth]", "root"),
        ("Disconnected from authenticating user root 192.0.2.1 port 22 [preauth]", "root"),
        (f"Disconnected from invalid user a {REAL} port 1 192.0.2.1 port 22", f"a {REAL} port 1"),
        ("Connection closed by invalid user  192.0.2.1 port 22 [preauth]", ""),
    ],
)  # fmt: skip
def test_a_line_that_names_a_user_and_gives_up_can_be_a_probe(message, user):
    assert read_message(message) == ("known", Named(user, "192.0.2.1", "22"))


@pytest.mark.parametrize(
    ("message", "user"),
    [
        ("Invalid user bob from 192.0.2.1", "bob"),
        ("Invalid user  from 192.0.2.1", ""),
        (f"Invalid user x from {REAL} from 192.0.2.1", f"x from {REAL}"),
        (f"Invalid user x from {REAL} port 1 from 192.0.2.1", f"x from {REAL} port 1"),
    ],
)
def test_an_older_server_names_a_user_with_no_port(message, user):
    assert read_message(message) == ("known", Named(user, "192.0.2.1", None))


@pytest.mark.parametrize("ending", ["UNKNOWN", "UNKNOWN port 65535", "UNKNOWN port -1"])
def test_an_invalid_user_with_no_numeric_address_is_not_read_from_the_name(ending):
    fake = f"Invalid user x from 192.0.2.1 from {ending}"

    assert read_message(fake) == ("unrecognised", None)


@pytest.mark.parametrize(
    "message",
    [
        "Connection closed by 192.0.2.1 port 22 [preauth]",
        "Disconnected from user root 192.0.2.1 port 22",
        "Disconnecting invalid user bob 192.0.2.1 port 22: Too many authentication failures",
        "Failed none for invalid user guest from 192.0.2.1 port 22 ssh2",
    ],
)
def test_other_known_lines_name_nobody(message):
    assert read_message(message) == ("known", None)


# --- whole lines: the header, the program and the line before ---


def groups(tmp_path, capsys, text: str) -> list[str]:
    path = tmp_path / "a.txt"
    path.write_bytes(text.encode("utf-8", "surrogateescape"))
    assert main(["find", str(path), "--lines", "1-50", "--json"]) == 0
    return [m["group"] for m in json.loads(capsys.readouterr().out)["matches"]]


@pytest.mark.parametrize(
    ("line", "group"),
    [
        ("Nov  3 08:00:03 web1 sshd[7]: Server listening on :: port 22.", "known"),
        ("Nov 13 08:00:03 web1 sshd: Server listening on :: port 22.", "known"),
        ("2026-11-03T08:00:03Z web1 sshd-auth[7]: Server listening on :: port 22.", "known"),
        ("2026-11-03T08:00:03+0000 web1 sshd-session[7]: Server listening on :: port 22.", "known"),
        ("Nov  3 08:00:03 web1 sshdx[7]: Failed password for a from 192.0.2.1 port 2 ssh2",
         "other"),
        ("Nov  3 08:00:03 web1 kernel: hello", "other"),
        ("Nov  3 08:00:03 web1 postfix/smtpd[7]: hello", "other"),
        ("Nov  3 08:00:03 web1 gdm-password]: hello", "other"),
        ("Failed password for root from 192.0.2.1 port 22 ssh2", "unrecognised"),
        ("Nov 33 08:00:03 web1 sshd[7]: Server listening on :: port 22.", "unrecognised"),
        ("2026-13-03T08:00:03Z web1 sshd[7]: Server listening on :: port 22.", "unrecognised"),
        ("2026-11-03T08:60:03Z web1 sshd[7]: Server listening on :: port 22.", "unrecognised"),
        ("-- Boot 0123 --", "unrecognised"),
        ("Nov  3 08:00:03 web1 sshd[7]:", "unrecognised"),
    ],
)  # fmt: skip
def test_the_header_decides_which_program_wrote_a_line(tmp_path, capsys, line, group):
    assert groups(tmp_path, capsys, line + "\n") == [group]


def test_last_message_repeated_means_whatever_came_before_it(tmp_path, capsys):
    repeated = "Nov  3 08:00:04 web1 last message repeated 3 times"
    sshd = "Nov  3 08:00:03 web1 sshd[7]: Server listening on :: port 22."
    text = "\n".join(
        [
            repeated,  # nothing before it
            sshd, repeated, "", repeated,  # a blank line and another repeat do not end it
            "Nov  3 08:00:04 web1 last message repeated 1 time", repeated,
            "Nov  3 08:00:03 web1 CRON[7]: x", repeated,
            "Nov  3 08:00:03 web1 sshd[7]: bad \udcff byte", repeated,
            "Nov 33 08:00:03 web1 sshd[7]: Received SIGHUP; restarting.", repeated,
            "Nov 33 08:00:03 web1 CRON[7]: x", repeated,
        ]
    )  # fmt: skip

    assert groups(tmp_path, capsys, text) == [
        "other",
        "known", "unrecognised", "blank", "unrecognised", "unrecognised", "unrecognised",
        "other", "other",
        "unrecognised", "unrecognised",
        "unrecognised", "unrecognised",
        "unrecognised", "other",
    ]  # fmt: skip


@pytest.mark.parametrize("name", ["small-server.txt", "newest-first.txt", "two-readings.txt"])
def test_the_development_logs_read_as_they_were_planted(name, capsys):
    planted = json.loads((SAMPLES / "planted.json").read_text(encoding="ascii"))[name]
    log = str(SAMPLES / name)

    main(["find", log, "--lines", "1-1000", "--json"])
    lines = json.loads(capsys.readouterr().out)["matches"]
    main(["find", log, "--json"])
    events = json.loads(capsys.readouterr().out)["matches"]

    assert [m["group"] for m in lines] == planted["groups"]
    assert [{k: m[k] for k in planted["events"][0]} for m in events] == planted["events"]

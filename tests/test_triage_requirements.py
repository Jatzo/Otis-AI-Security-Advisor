"""Reading a requirements file for triage: a pin is a pin, and anything else says why it is not."""

import pytest

from advisor.triage import requirements
from advisor.triage.requirements import RequirementsError, parse


def only(text: str):
    found = parse(text).dependencies
    assert len(found) == 1, found
    return found[0]


def test_an_exact_pin_gives_a_name_and_a_version():
    dep = only("Django==3.0.4\n")

    assert (dep.name, dep.pin, dep.reason) == ("django", "3.0.4", None)
    assert dep.line == 1


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        ("django>=3.0", "range"),
        ("django~=3.0", "range"),
        ("django<4", "range"),
        ("django>=3.0,<4", "range"),
        ("django==3.0.*", "wildcard"),
        ("django===3.0.4", "arbitrary equality"),
        ("django", "unpinned"),
        ("django==3.0.4,!=3.0.4.post1", "several specifiers"),
    ],
)
def test_a_line_that_is_not_an_exact_pin_says_why_and_gives_no_version(line, reason):
    dep = only(line + "\n")

    assert dep.name == "django" and dep.pin is None and dep.reason == reason


def test_names_are_normalised_the_way_pip_does():
    names = [only(f"{spelling}==1.0\n").name for spelling in ("PyYAML", "typing_extensions")]

    assert names == ["pyyaml", "typing-extensions"]


def test_comments_blank_lines_extras_markers_and_hashes_are_handled():
    text = (
        "# a comment\n"
        "\n"
        "requests[security]==2.25.0  # pinned for now\n"
        "pywin32==306 ; sys_platform == 'win32'\n"
        "flask==2.0.1 \\\n"
        "    --hash=sha256:abcdef\n"
    )

    found = {d.name: d for d in parse(text).dependencies}

    assert found["requests"].pin == "2.25.0" and found["requests"].extras == ("security",)
    assert found["pywin32"].pin == "306" and "win32" in found["pywin32"].marker
    assert found["flask"].pin == "2.0.1" and found["flask"].line == 5


@pytest.mark.parametrize(
    ("line", "kind"),
    [
        ("-r other.txt", "include"),
        ("--requirement other.txt", "include"),
        ("-c constraints.txt", "constraint"),
        ("--constraint constraints.txt", "constraint"),
        ("-i https://pypi.example/simple", "index"),
        ("--index-url https://pypi.example/simple", "index"),
        ("--extra-index-url https://pypi.example/simple", "index"),
        ("-f ./wheels", "index"),
        ("--find-links ./wheels", "index"),
    ],
)
def test_an_option_that_changes_what_is_installed_is_recorded_and_never_ignored(line, kind):
    result = parse("django==3.0.4\n" + line + "\n")

    assert [(n.kind, n.line) for n in result.notes] == [(kind, 2)]


def test_an_editable_install_a_url_and_a_path_are_listed_with_a_reason_and_no_pin():
    text = "-e git+https://example.invalid/pkg.git#egg=pkg\nmypkg @ https://example.invalid/mypkg.zip\n./local/dir\n"

    result = parse("django==3.0.4\n" + text)
    reasons = {d.raw: d.reason for d in result.dependencies if d.pin is None}

    assert set(reasons.values()) == {"editable", "url", "unreadable"}
    assert all(d.pin is None for d in result.dependencies if d.raw != "django==3.0.4")


def test_the_same_package_twice_is_a_conflict_whatever_the_spelling():
    result = parse("Django==3.0.4\ndjango==3.0.5\nflask==2.0\nFlask==2.0\n")

    assert len(result.conflicts) == 2
    assert any("django" in c and "3.0.4" in c and "3.0.5" in c for c in result.conflicts)
    assert any("flask" in c for c in result.conflicts)


def test_a_file_with_nothing_to_check_is_an_error_and_not_an_empty_report():
    for text in ("", "\n\n# only a comment\n", "-r base.txt\n"):
        with pytest.raises(RequirementsError, match="no dependencies"):
            parse(text)


def test_a_file_where_no_line_can_be_read_is_an_error():
    with pytest.raises(RequirementsError, match="no dependencies"):
        parse("./local/dir\nhttps://example.invalid/x.zip\n")


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_a_file_written_by_powershell_or_with_a_byte_order_mark_is_read(tmp_path, encoding):
    path = tmp_path / "requirements.txt"
    path.write_bytes("django==3.0.4\nflask==2.0.1\n".encode(encoding))

    found = requirements.read(path).dependencies

    assert [(d.name, d.pin) for d in found] == [("django", "3.0.4"), ("flask", "2.0.1")]


def test_a_file_in_an_encoding_it_cannot_read_is_an_error(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_bytes(b"django==3.0.4\n\xff\xfe\xfa\xfb garbage\n")

    with pytest.raises(RequirementsError, match="UTF-8 or UTF-16"):
        requirements.read(path)


def test_a_missing_file_is_an_error(tmp_path):
    with pytest.raises(RequirementsError, match="no file"):
        requirements.read(tmp_path / "nope.txt")


def test_a_comment_that_ends_in_a_backslash_does_not_swallow_the_next_line():
    result = parse("# vendored under C:\\\nrequests==2.0\nflask==1.0\n")

    assert [(d.name, d.pin) for d in result.dependencies] == [("requests", "2.0"), ("flask", "1.0")]


def test_a_real_continuation_after_a_trailing_comment_is_not_lost_either():
    result = parse("django==3.0 # note \\\nflask==1.0\n")

    assert {d.name for d in result.dependencies} >= {"django", "flask"}


@pytest.mark.parametrize(
    ("line", "kind"),
    [
        ("-rbase.txt", "include"),
        ("-cconstraints.txt", "constraint"),
        ("-ihttps://x.invalid/s", "index"),
    ],
)
def test_an_option_written_with_no_space_is_recorded_as_the_same_kind(line, kind):
    result = parse("django==3.0.4\n" + line + "\n")

    assert [n.kind for n in result.notes] == [kind]


def test_a_utf_32_file_is_refused_and_not_read_as_utf_16(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_bytes("django==3.0.4\n".encode("utf-32"))

    with pytest.raises(RequirementsError, match="UTF-8 or UTF-16"):
        requirements.read(path)


@pytest.mark.parametrize(
    "line", ["--pre", "--no-binary :all:", "--only-binary :all:", "--trusted-host x.invalid"]
)
def test_an_option_that_is_not_a_file_or_an_index_is_recorded_as_an_option(line):
    result = parse("django==3.0.4\n" + line + "\n")

    assert [n.kind for n in result.notes] == ["option"]


def test_the_same_package_under_different_markers_is_not_a_conflict():
    text = "foo==1.0; python_version < '3'\nfoo==2.0; python_version >= '3'\n"

    assert parse(text).conflicts == ()


def test_the_same_package_twice_under_the_same_marker_is_still_a_conflict():
    assert len(parse("foo==1.0; os_name == 'nt'\nfoo==2.0; os_name == 'nt'\n").conflicts) == 1

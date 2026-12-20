"""The project file: exposure and importance, which Otis cannot work out, and the due windows."""

import pytest

from advisor.triage.project import Project, ProjectError, load, parse


def test_a_minimal_file_gets_the_default_windows():
    project = parse('exposure = "open"\nimportance = "high"\n')

    assert (project.exposure, project.importance) == ("open", "high")
    assert project.windows.act_hours == 24
    assert (project.windows.attend_days, project.windows.track_star_days) == (7, 30)
    assert project.windows.track_days == 90


def test_the_windows_can_be_set_per_project():
    project = parse(
        'exposure = "internal"\nimportance = "normal"\n'
        "[windows]\nact_hours = 12\ntrack_days = 120\n"
    )

    assert (project.windows.act_hours, project.windows.attend_days) == (12, 7)
    assert project.windows.track_days == 120


def test_one_package_can_have_its_own_exposure_and_importance():
    project = parse(
        'exposure = "internal"\nimportance = "normal"\n'
        '[packages.django]\nexposure = "open"\nimportance = "high"\n'
        '[packages.flask]\nexposure = "open"\n'
    )

    assert project.for_package("django") == ("open", "high")
    assert project.for_package("flask") == ("open", "normal")
    assert project.for_package("requests") == ("internal", "normal")


def test_a_package_name_in_the_file_is_matched_however_it_is_spelled():
    project = parse(
        'exposure = "internal"\nimportance = "normal"\n[packages.PyYAML]\nexposure = "open"\n'
    )

    assert project.for_package("pyyaml") == ("open", "normal")


@pytest.mark.parametrize(
    ("text", "complaint"),
    [
        ("", "exposure"),
        ('exposure = "open"\n', "importance"),
        ('exposure = "public"\nimportance = "high"\n', "exposure"),
        ('exposure = "open"\nimportance = "critical"\n', "importance"),
        ('exposure = "open"\nimportance = "high"\nowner = "me"\n', "owner"),
        ('exposure = "open"\nimportance = "high"\n[windows]\nact_days = 1\n', "act_days"),
        ('exposure = "open"\nimportance = "high"\n[windows]\nact_hours = 0\n', "act_hours"),
        ('exposure = "open"\nimportance = "high"\n[windows]\nact_hours = "soon"\n', "act_hours"),
        ('exposure = "open"\nimportance = "high"\n[windows]\nact_hours = true\n', "act_hours"),
        ('exposure = "open"\nimportance = "high"\n[packages.django]\nsize = 3\n', "size"),
        ('exposure = "open"\nimportance = "high"\n[packages.django]\nexposure = "x"\n', "exposure"),
        ("exposure = ", "not valid TOML"),
        ('exposure = "open"\nimportance = "high"\nwindows = 5\n', "windows"),
        ('exposure = "open"\nimportance = "high"\npackages = 3\n', "packages"),
        ('exposure = "open"\nimportance = "high"\n[packages]\ndjango = 3\n', "django"),
        (
            'exposure = "open"\nimportance = "high"\n[windows]\ntrack_days = 99999999999\n',
            "track_days",
        ),
    ],
)
def test_a_missing_or_bad_value_is_an_error_that_names_it(text, complaint):
    with pytest.raises(ProjectError, match=complaint):
        parse(text)


def test_a_file_is_read_from_disk_and_a_missing_one_is_an_error(tmp_path):
    path = tmp_path / "project.toml"
    path.write_text('exposure = "open"\nimportance = "normal"\n', encoding="utf-8")

    assert isinstance(load(path), Project)
    with pytest.raises(ProjectError, match="no file"):
        load(tmp_path / "missing.toml")


def test_a_file_with_a_byte_order_mark_is_read(tmp_path):
    path = tmp_path / "project.toml"
    path.write_bytes(b"\xef\xbb\xbf" + b'exposure = "open"\nimportance = "normal"\n')

    assert load(path).exposure == "open"


def test_a_project_can_be_given_a_name_and_has_none_by_default():
    assert parse('name = "shop"\nexposure = "open"\nimportance = "high"\n').name == "shop"
    assert parse('exposure = "open"\nimportance = "high"\n').name is None


@pytest.mark.parametrize("name", ['""', "5", '"' + "x" * 101 + '"', '"two\\nlines"', '"  "'])
def test_a_project_name_that_is_empty_long_or_not_text_is_refused(name):
    with pytest.raises(ProjectError, match="name"):
        parse(f'name = {name}\nexposure = "open"\nimportance = "high"\n')


def test_two_package_tables_for_one_package_are_refused_and_not_merged_quietly():
    text = (
        'exposure = "open"\nimportance = "high"\n'
        '[packages.PyYAML]\nexposure = "open"\n[packages.pyyaml]\nexposure = "internal"\n'
    )

    with pytest.raises(ProjectError, match="repeats"):
        parse(text)


def test_a_project_file_that_is_not_utf_8_is_refused_in_one_line(tmp_path):
    path = tmp_path / "project.toml"
    path.write_bytes('exposure = "open"\nimportance = "high"\n'.encode("utf-16"))

    with pytest.raises(ProjectError, match="UTF-8"):
        load(path)

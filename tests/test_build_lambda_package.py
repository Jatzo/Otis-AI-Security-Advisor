"""The package that is uploaded to Lambda holds only what the function needs, and never a secret."""

import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
from script_loader import load_script

package = load_script("build_lambda_package", "scripts/build_lambda_package.py")

PYPROJECT = """[project]
dependencies = [
    "anthropic==1.15.0",
    "numpy==2.5.4",
]
"""

LOCK = """
version = 1

[[package]]
name = "anthropic"
version = "1.15.0"
dependencies = [
    { name = "anyio" },
    { name = "colorama", marker = "sys_platform == 'win32'" },
    { name = "typing-extensions", marker = "python_full_version < '3.10'" },
    { name = "pydantic" },
]

[[package]]
name = "anyio"
version = "4.9.0"
dependencies = [
    { name = "idna" },
]

[[package]]
name = "colorama"
version = "0.4.6"

[[package]]
name = "idna"
version = "3.10"

[[package]]
name = "numpy"
version = "2.5.4"

[[package]]
name = "pydantic"
version = "2.11.0"

[[package]]
name = "typing-extensions"
version = "4.13.0"

[[package]]
name = "pytest"
version = "9.0.0"

[[package]]
name = "otis-ai-security-advisor"
version = "0.1.0"
source = { editable = "." }
dependencies = [
    { name = "anthropic" },
    { name = "numpy" },
]

[package.dev-dependencies]
dev = [
    { name = "pytest" },
]
"""


@pytest.fixture
def root(tmp_path):
    """A small copy of the repository's shape, with things that must stay out."""
    files = {
        "src/advisor/__init__.py": "",
        "src/advisor/aws/__init__.py": "",
        "src/advisor/aws/search.py": "def handler(event, context):\n    return 'ok'\n",
        "src/advisor/web/service.py": "x = 1\n",
        "src/advisor/web/page/app.js": "// page\n",
        "src/advisor/generation/addendum.md": "addendum\n",
        "src/advisor/web/__pycache__/service.cpython-312.pyc": "bytes",
        "eval/task.md": "the task\n",
        "eval/questions.jsonl": "{}\n",
        "data/advisor.db": "database",
        "data/raw/osv/x.json": "{}\n",
        ".env": "ANTHROPIC_API_KEY=not-a-real-key\n",
        "README.md": "readme\n",
        "pyproject.toml": PYPROJECT,
        "uv.lock": LOCK,
    }
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp_path


def test_only_the_source_the_task_and_the_store_are_shipped(root):
    assert package.files_to_ship(root) == [
        "data/advisor.db",
        "eval/task.md",
        "src/advisor/__init__.py",
        "src/advisor/aws/__init__.py",
        "src/advisor/aws/search.py",
        "src/advisor/generation/addendum.md",
        "src/advisor/web/page/app.js",
        "src/advisor/web/service.py",
    ]


def test_nothing_unrelated_or_cached_is_shipped(root):
    shipped = " ".join(package.files_to_ship(root))

    for left_out in ("__pycache__", ".pyc", "questions.jsonl", "raw", "README", "pyproject"):
        assert left_out not in shipped


@pytest.mark.parametrize(
    "name",
    [
        ".env",
        ".env.local",
        "prod.env",
        "PROD.ENV",
        "notes.key",
        "server.pem",
        "bundle.PFX",
        "store.p12",
        "id_rsa",
        ".netrc",
        "secrets.json",
        "aws_credentials.txt",
        "Credentials",
    ],
)
def test_a_secret_looking_file_under_src_stops_the_build_and_is_named(root, name):
    (root / "src" / "advisor" / "web" / name).write_text("not-a-real-key\n", encoding="utf-8")

    with pytest.raises(SystemExit) as stopped:
        package.files_to_ship(root)

    assert name in str(stopped.value)


@pytest.mark.parametrize("name", ["service.py", "app.js", "addendum.md", "credential_check.py"])
def test_ordinary_names_are_not_taken_for_secrets(name):
    assert not package.looks_like_a_secret(Path(name))


def test_a_link_inside_src_is_refused_because_it_can_point_outside_the_repository(root):
    outside = root.parent / "outside.txt"
    outside.write_text("not part of the repository\n", encoding="utf-8")
    link = root / "src" / "advisor" / "notes.txt"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("this account may not create symbolic links")

    with pytest.raises(SystemExit) as stopped:
        package.files_to_ship(root)

    assert "notes.txt" in str(stopped.value)


def test_a_missing_store_or_task_stops_the_build_and_names_the_file(root):
    (root / "data" / "advisor.db").unlink()

    with pytest.raises(SystemExit) as stopped:
        package.files_to_ship(root)

    assert "data/advisor.db" in str(stopped.value)


def test_the_zip_holds_exactly_the_shipped_files_and_the_entry_point(root):
    out = package.build(root, skip_dependencies=True)

    with zipfile.ZipFile(out) as built:
        names = sorted(built.namelist())
    assert names == sorted([*package.files_to_ship(root), "handler.py"])


def test_the_entry_point_works_when_the_zip_is_unpacked_and_nothing_else_is_on_the_path(root):
    out = package.build(root, skip_dependencies=True)
    unpacked = root / "deep" / "unpacked"  # nothing named src sits beside or above it
    with zipfile.ZipFile(out) as built:
        built.extractall(unpacked)
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}

    done = subprocess.run(  # noqa: S603
        [sys.executable, "-c", "import handler; print(handler.handler(None, None))"],
        cwd=unpacked, env=env, capture_output=True, text=True, check=False,
    )  # fmt: skip

    assert done.returncode == 0, done.stderr[-300:]
    assert done.stdout.strip() == "ok"


def test_the_same_files_make_the_same_zip_with_a_fixed_date_and_unix_attributes(root):
    first = package.build(root, skip_dependencies=True).read_bytes()
    shutil.rmtree(root / "build")
    second = package.build(root, skip_dependencies=True)

    assert first == second.read_bytes()
    with zipfile.ZipFile(second) as built:
        for entry in built.infolist():
            assert entry.date_time == (1980, 1, 1, 0, 0, 0)
            assert entry.create_system == 3
            assert entry.external_attr >> 16 == 0o644


def test_the_requirements_are_the_locked_ones_for_linux_with_nothing_for_windows_or_old_python(
    root,
):
    assert package.locked_requirements(root / "uv.lock") == [
        "anthropic==1.15.0",
        "anyio==4.9.0",
        "idna==3.10",
        "numpy==2.5.4",
        "pydantic==2.11.0",
    ]


def test_the_requirements_leave_out_the_development_group(root):
    wanted = package.locked_requirements(root / "uv.lock")

    assert not any(line.startswith("pytest") for line in wanted)


def test_a_lock_with_no_project_package_is_refused(tmp_path):
    lock = tmp_path / "uv.lock"
    lock.write_text('version = 1\n\n[[package]]\nname = "anyio"\nversion = "4.9.0"\n')

    with pytest.raises(SystemExit):
        package.locked_requirements(lock)


def test_the_install_takes_exactly_the_locked_wheels_built_for_linux_python_312(root):
    wanted = package.locked_requirements(root / "uv.lock")
    command = package.install_command(root / "build" / "stage", wanted)

    assert "--only-binary=:all:" in command and "--no-deps" in command
    platforms = [command[i + 1] for i, word in enumerate(command) if word == "--platform"]
    assert "manylinux_2_28_x86_64" in platforms and "manylinux2014_x86_64" in platforms
    assert command[command.index("--python-version") + 1] == "3.12"
    assert command[command.index("--implementation") + 1] == "cp"
    assert command[command.index("--target") + 1] == str(root / "build" / "stage")
    assert command[-len(wanted) :] == wanted


def test_files_a_dependency_ships_are_not_mistaken_for_secrets(root, monkeypatch):
    """certifi ships cacert.pem and anthropic ships modules named credentials: both are fine."""
    commands = []

    def fake_pip(command, **kwargs):
        commands.append(command)
        stage = Path(command[command.index("--target") + 1])
        (stage / "certifi").mkdir()
        (stage / "certifi" / "cacert.pem").write_text("public certificates\n", encoding="utf-8")
        (stage / "anthropic").mkdir()
        (stage / "anthropic" / "credentials.py").write_text("# a module\n", encoding="utf-8")
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(package.subprocess, "run", fake_pip)
    monkeypatch.setattr(package.importlib.util, "find_spec", lambda name: object())

    out = package.build(root)

    with zipfile.ZipFile(out) as built:
        names = built.namelist()
    assert "certifi/cacert.pem" in names and "anthropic/credentials.py" in names
    assert len(commands) == 1


def test_a_failed_pip_run_stops_before_a_zip_is_made_and_says_to_remove_build(root, monkeypatch):
    monkeypatch.setattr(
        package.subprocess, "run", lambda command, **kw: subprocess.CompletedProcess(command, 1)
    )
    monkeypatch.setattr(package.importlib.util, "find_spec", lambda name: object())

    with pytest.raises(SystemExit) as stopped:
        package.build(root)

    assert "Remove" in str(stopped.value) and "build" in str(stopped.value)
    assert not (root / "build" / "lambda.zip").exists()


def test_a_python_without_pip_is_named_as_the_problem_and_nothing_is_staged(root, monkeypatch):
    monkeypatch.setattr(package.importlib.util, "find_spec", lambda name: None)

    with pytest.raises(SystemExit) as stopped:
        package.build(root)

    assert "pip" in str(stopped.value)
    assert not (root / "build").exists()


def test_an_existing_build_folder_is_not_deleted_for_you(root):
    package.build(root, skip_dependencies=True)

    with pytest.raises(SystemExit) as stopped:
        package.build(root, skip_dependencies=True)

    assert "already exists" in str(stopped.value)


def test_a_link_is_refused_even_where_links_cannot_be_made(root, monkeypatch):
    """The same check as the symbolic link test, which is skipped for an account without the
    right, so the refusal is exercised everywhere."""
    (root / "src" / "advisor" / "notes.txt").write_text("a note\n", encoding="utf-8")
    monkeypatch.setattr(Path, "is_symlink", lambda self: self.name == "notes.txt")

    with pytest.raises(SystemExit) as stopped:
        package.files_to_ship(root)

    assert "notes.txt" in str(stopped.value)

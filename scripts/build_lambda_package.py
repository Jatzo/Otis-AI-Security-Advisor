"""Builds the zip that is uploaded to Lambda (step 2 of docs/aws-plan.md), from an allowlist.

The zip holds the source under src/advisor, the task prompt eval/task.md and the store
data/advisor.db, with the repository's own layout (the code finds the last two relative to the
package folder), the dependencies that uv.lock pins, built for Linux and Python 3.12, and a small
entry point. It is never "the repository", because that would carry .env, and anyone allowed to
read the function could download the key.

A file in the repository's own source that looks like a secret, or a link that could point outside
the repository, stops the build. The dependencies are not scanned for secret-looking names:
certifi ships a certificate bundle called cacert.pem and anthropic has modules named credentials.

The build folder is not deleted for you. Remove build/ to build again.

Usage (needs a Python that has pip, and a network, for the wheels):
    python scripts/build_lambda_package.py
    python scripts/build_lambda_package.py --no-deps    # the code and data only, for a quick look
"""

import argparse
import importlib.util
import shutil
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

TREES = ("src/advisor",)
FILES = ("eval/task.md", "data/advisor.db")
# Lambda's python3.12 runtime is Amazon Linux 2023 (glibc 2.34), which takes both tags. numpy's
# wheel is tagged manylinux_2_28 and most others manylinux2014, and pip needs to be told of both.
PLATFORMS = ("manylinux_2_28_x86_64", "manylinux2014_x86_64")
PYTHON = "3.12"
TARGET_ENVIRONMENT = {  # what a dependency's marker is read against: Lambda, not this machine
    "sys_platform": "linux",
    "platform_system": "Linux",
    "os_name": "posix",
    "platform_machine": "x86_64",
    "python_version": PYTHON,
    "python_full_version": f"{PYTHON}.0",
    "implementation_name": "cpython",
    "platform_python_implementation": "CPython",
    "extra": "",
}
SECRET_NAMES = ("id_rsa", "id_ed25519", ".netrc", "secrets.json")
SECRET_ENDINGS = (".env", ".key", ".pem", ".pfx", ".p12")

ENTRY_POINT = '''"""Lambda entry point: the code lives under src/, next to this file."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from advisor.aws.search import handler  # noqa: E402, F401
'''


def looks_like_a_secret(path: Path) -> bool:
    name = path.name.lower()
    named = name.startswith(".env") or name.endswith(SECRET_ENDINGS) or name in SECRET_NAMES
    credentials_file = "credentials" in name and not name.endswith(".py")
    return named or credentials_file


def files_to_ship(root: Path) -> list[str]:
    """The allowlisted files, as sorted paths with forward slashes, relative to the root."""
    found: set[str] = set()
    for tree in TREES:
        for path in (root / tree).rglob("*"):
            relative = path.relative_to(root)
            if "__pycache__" in relative.parts or path.suffix == ".pyc":
                continue
            if path.is_symlink():
                raise SystemExit(f"{relative.as_posix()} is a link, which could point outside.")
            if not path.is_file():
                continue
            if looks_like_a_secret(path):
                raise SystemExit(f"{relative.as_posix()} looks like a secret. Remove it first.")
            found.add(relative.as_posix())
    for name in FILES:
        if not (root / name).is_file():
            raise SystemExit(f"{name} is missing, and the function cannot start without it.")
        found.add(name)
    return sorted(found)


def locked_requirements(lock: Path) -> list[str]:
    """Every package the project needs at run time, as name==version, from uv.lock: the project's
    own dependencies and theirs, for Linux and Python 3.12, and not the development group."""
    from packaging.markers import Marker  # noqa: PLC0415 - a runtime dependency of the project

    data = tomllib.loads(lock.read_text(encoding="utf-8"))
    packages = data["package"]
    projects = [p for p in packages if (p.get("source") or {}).get("editable") == "."]
    if len(projects) != 1:
        raise SystemExit(f"{lock.name} has no single project package to start from.")

    def entry(dependency: dict) -> dict:
        found = [p for p in packages if p["name"] == dependency["name"]]
        if "version" in dependency:
            found = [p for p in found if p["version"] == dependency["version"]]
        if len(found) != 1:
            raise SystemExit(f"{dependency['name']} is not in {lock.name} exactly once.")
        return found[0]

    wanted: dict[str, str] = {}
    todo = list(projects[0].get("dependencies", []))
    while todo:
        dependency = todo.pop()
        marker = dependency.get("marker")
        if marker and not Marker(marker).evaluate(TARGET_ENVIRONMENT):
            continue
        package = entry(dependency)
        if package["name"] in wanted:
            continue
        wanted[package["name"]] = package["version"]
        todo.extend(package.get("dependencies", []))
    return [f"{name}=={version}" for name, version in sorted(wanted.items())]


def install_command(target: Path, requirements: list[str]) -> list[str]:
    platforms = [word for name in PLATFORMS for word in ("--platform", name)]
    return [
        sys.executable, "-m", "pip", "install", "--target", str(target), *platforms,
        "--python-version", PYTHON, "--implementation", "cp", "--only-binary=:all:",
        "--no-deps", "--no-compile", *requirements,
    ]  # fmt: skip


def zip_stage(stage: Path, out: Path) -> None:
    files = sorted(p for p in stage.rglob("*") if p.is_file())
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as built:
        for path in files:
            entry = zipfile.ZipInfo(path.relative_to(stage).as_posix(), (1980, 1, 1, 0, 0, 0))
            entry.create_system = 3  # Unix, whatever machine builds it, so the bytes match
            entry.external_attr = 0o644 << 16
            entry.compress_type = zipfile.ZIP_DEFLATED
            built.writestr(entry, path.read_bytes())


def build(root: Path = ROOT, skip_dependencies: bool = False) -> Path:
    stage, out = root / "build" / "stage", root / "build" / "lambda.zip"
    if stage.exists() or out.exists():
        raise SystemExit(f"{stage.parent} already exists. Remove it yourself to build again.")
    if not skip_dependencies and importlib.util.find_spec("pip") is None:
        raise SystemExit("This Python has no pip. Run the script with one that has it.")
    shipped = files_to_ship(root)
    wanted = [] if skip_dependencies else locked_requirements(root / "uv.lock")
    stage.mkdir(parents=True)
    for name in shipped:
        target = stage / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / name, target)
    (stage / "handler.py").write_text(ENTRY_POINT, encoding="utf-8", newline="\n")
    if wanted:
        done = subprocess.run(install_command(stage, wanted), check=False)  # noqa: S603
        if done.returncode != 0:
            raise SystemExit(
                "pip could not fetch the Linux wheels, so nothing was zipped. "
                f"Remove {stage.parent} before you try again."
            )
    zip_stage(stage, out)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--no-deps", action="store_true", help="skip the dependencies")
    args = parser.parse_args()
    out = build(ROOT, skip_dependencies=args.no_deps)
    megabytes = out.stat().st_size / 1_000_000
    print(f"Wrote {out.relative_to(ROOT)}: {megabytes:.1f} MB zipped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Release lists: how each registry's answer is read, and what is written. Nothing is fetched."""

import hashlib
import io
import json
from datetime import date

import pytest

from advisor.ingest import http, releases
from advisor.packages import PACKAGES, Package

PYPI_ANSWER = {"releases": {"1.0": [{"filename": "a.whl"}], "1.1": [], "2.0": [{"filename": "b"}]}}
NPM_ANSWER = {"name": "axios", "versions": {"1.4.0": {}, "0.9.1": {}}}
MAVEN_ANSWER = (
    "<metadata><versioning><latest>2.1</latest><versions>"
    "<version>2.0</version><version>2.1</version></versions></versioning></metadata>"
)


def test_a_pypi_version_with_no_files_left_is_not_counted_as_released():
    package = Package("PyPI", "django")
    assert releases.versions_from(package, PYPI_ANSWER) == ["1.0", "2.0"]


def test_the_npm_and_maven_answers_are_read_into_sorted_lists():
    assert releases.versions_from(Package("npm", "axios"), NPM_ANSWER) == ["0.9.1", "1.4.0"]
    maven = Package("Maven", "org.example:thing")
    assert releases.versions_from(maven, MAVEN_ANSWER) == ["2.0", "2.1"]


def maven_answer(*versions):
    listed = "".join(f"<version>{v}</version>" for v in versions)
    return f"<metadata><versioning><versions>{listed}</versions></versioning></metadata>"


def test_a_list_is_stored_in_plain_text_order_whatever_order_the_registry_answered_in():
    # Text order, not version order: "1.10" comes before "1.9". It is what makes the stored file
    # the same whenever the registry reorders its answer. The reader picks versions by comparing.
    maven = Package("Maven", "org.example:thing")
    forward = maven_answer("1.9", "2.0", "1.10")
    reverse = maven_answer("1.10", "2.0", "1.9")

    assert releases.versions_from(maven, forward) == ["1.10", "1.9", "2.0"]
    assert releases.versions_from(maven, reverse) == ["1.10", "1.9", "2.0"]
    npm = {"versions": {"1.9.0": {}, "1.10.0": {}}}
    assert releases.versions_from(Package("npm", "axios"), npm) == ["1.10.0", "1.9.0"]


def test_only_versions_inside_the_versions_block_of_a_maven_answer_are_read():
    answer = (
        "<metadata><version>9.9-metadata</version><versioning><latest>3.0</latest>"
        "<versions><version>2.0</version></versions>"
        "<snapshot><version>9.9-snapshot</version></snapshot></versioning></metadata>"
    )

    assert releases.versions_from(Package("Maven", "org.example:thing"), answer) == ["2.0"]


def test_each_registry_is_asked_in_the_form_it_answers_in():
    asked = {}

    def get(url, **kwargs):
        asked[url] = kwargs
        if "pypi.org" in url:
            return PYPI_ANSWER
        return NPM_ANSWER if "registry.npmjs.org" in url else MAVEN_ANSWER

    releases.fetch_one(Package("PyPI", "django"), get)
    releases.fetch_one(Package("npm", "axios"), get)
    releases.fetch_one(Package("Maven", "org.example:thing"), get)

    assert asked["https://pypi.org/pypi/django/json"] == {}
    assert asked["https://registry.npmjs.org/axios"] == {"headers": releases.NPM_HEADERS}
    maven = asked["https://repo1.maven.org/maven2/org/example/thing/maven-metadata.xml"]
    assert maven["headers"] == {"Accept": "application/xml"}
    assert maven["parse"] is releases._read_text


def test_a_registry_that_lists_no_versions_stops_the_fetch_and_writes_nothing_more(tmp_path):
    def get(url, **kwargs):
        if "pypi.org/pypi/django" in url:
            return {"releases": {"1.0": []}}  # every file deleted
        return fake_get(url, **kwargs)

    with pytest.raises(RuntimeError, match="django"):
        releases.fetch_all(tmp_path, get, today=date(2026, 11, 5))

    assert not (tmp_path / "manifest.json").exists()


def test_a_maven_package_is_looked_up_by_its_group_path_and_artifact():
    url = releases.url_for(Package("Maven", "org.apache.logging.log4j:log4j-core"))
    assert url.endswith("/org/apache/logging/log4j/log4j-core/maven-metadata.xml")


def fake_get(url, **kwargs):
    if "pypi.org" in url:
        return PYPI_ANSWER
    if "registry.npmjs.org" in url:
        assert kwargs["headers"] == releases.NPM_HEADERS  # the short form, versions only
        return NPM_ANSWER
    assert kwargs["parse"] is releases._read_text
    return MAVEN_ANSWER


def test_every_corpus_package_is_written_with_the_date_and_a_hash_and_read_back(tmp_path):
    manifest = releases.fetch_all(tmp_path, fake_get, today=date(2026, 11, 5))
    assert manifest["fetched"] == "2026-11-05"
    assert len(manifest["files"]) == len(PACKAGES) == 18
    stored = releases.load(tmp_path)
    assert stored[("PyPI", "django")] == ["1.0", "2.0"]
    assert stored[("Maven", "org.apache.struts:struts2-core")] == ["2.0", "2.1"]
    assert all(entry["versions"] == 2 for entry in manifest["files"].values())


def test_each_manifest_hash_is_the_hash_of_the_bytes_on_disk_and_changes_with_them(tmp_path):
    manifest = releases.fetch_all(tmp_path, fake_get, today=date(2026, 11, 5))

    for name, entry in manifest["files"].items():
        assert hashlib.sha256((tmp_path / name).read_bytes()).hexdigest() == entry["sha256"], name
    assert len({entry["sha256"] for entry in manifest["files"].values()}) == len(PACKAGES)
    on_disk = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
    assert on_disk == manifest


def test_get_json_can_return_the_text_of_an_answer_that_is_not_json(monkeypatch):
    def urlopen(request, timeout):
        return io.BytesIO(MAVEN_ANSWER.encode())

    monkeypatch.setattr(http.urllib.request, "urlopen", urlopen)
    assert http.get_json("https://example.invalid", parse=releases._read_text) == MAVEN_ANSWER

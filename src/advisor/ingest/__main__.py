"""Command line for the snapshot: python -m advisor.ingest <step>.

Steps run in this order: osv, kev, nvd (slow, resumable), manifest, build, report, sample.
The step `releases` is separate: it fetches each registry's release list into data/releases/,
for the ingest check, and is not part of the snapshot.
"""

import argparse
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from advisor import report, store
from advisor.ingest import kev, nvd, osv, raw, releases, sample

DATA = Path("data")
RAW = DATA / "raw"
DOCS = Path("docs")


def snapshot_id() -> str:
    """Named from the records on disk now, not from a manifest that may be out of date."""
    return raw.build_manifest(RAW)["snapshot_id"]


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m advisor.ingest")
    parser.add_argument(
        "step", choices=["osv", "kev", "nvd", "manifest", "build", "report", "sample", "releases"]
    )
    parser.add_argument(
        "--refetch-missing",
        action="store_true",
        help="with nvd: ask NVD again for CVEs it did not hold when they were first fetched",
    )
    args = parser.parse_args()
    step = args.step
    if args.refetch_missing and step != "nvd":
        parser.error("--refetch-missing goes with the nvd step")
    if step == "releases":
        result: object = releases.fetch_all(DATA / "releases")
    elif step == "osv":
        result = osv.fetch_all(RAW / "osv")
    elif step == "kev":
        result = kev.fetch(RAW / "kev")
    elif step == "nvd":
        result = nvd.fetch_cves(
            osv.cve_ids(RAW / "osv"), RAW / "nvd", refetch_missing=args.refetch_missing
        )
    elif step == "manifest":
        manifest = raw.build_manifest(RAW)
        text = json.dumps(manifest, indent=1) + raw.LF
        (DATA / "manifest.json").write_text(text, encoding="utf-8", newline=raw.LF)
        result = {name: s["records"] for name, s in manifest["sources"].items()}
    elif step == "build":
        result = store.build(RAW, DATA / "advisor.db")
    elif step == "sample":
        result = sample.write_sample(RAW, DATA / "advisor.db", DATA / "sample", snapshot_id())
    else:
        snapshot = snapshot_id()  # hashes every raw file, so it is worked out once
        with closing(sqlite3.connect(DATA / "advisor.db")) as db:
            text = report.render(db, snapshot)
        (DOCS / "data-report.md").write_text(text, encoding="utf-8", newline=raw.LF)
        result = {"written": "docs/data-report.md", "snapshot_id": snapshot}
    print(json.dumps(result, indent=1))  # noqa: T201


if __name__ == "__main__":
    main()

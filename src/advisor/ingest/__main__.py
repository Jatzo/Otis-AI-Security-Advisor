"""Command line for the snapshot: python -m advisor.ingest <step>.

Steps run in this order: osv, kev, nvd (slow, resumable), manifest, build, report, sample.
The step `releases` is separate: it fetches each registry's release list into data/releases/,
for the ingest check, and is not part of the snapshot.

With no --snapshot every step reads and writes the pinned snapshot, the one the frozen evals use.
`--snapshot DATE` (or an ID from data/snapshots.json) sends every step to that snapshot's own
folders instead, so a new snapshot can never overwrite the pinned one.
"""

import argparse
import json
from contextlib import closing
from pathlib import Path
from typing import NamedTuple

from advisor import report, snapshots, store
from advisor.ingest import kev, nvd, osv, raw, releases, sample

DATA = Path("data")
RAW = DATA / "raw"
DOCS = Path("docs")
SNAPSHOT_ROOT = snapshots.ROOT


class Where(NamedTuple):
    """The folders and files one snapshot's steps read and write."""

    raw: Path
    manifest: Path
    store: Path
    releases: Path
    sample: Path
    report: Path


def where(name: str | None) -> Where:
    if name is None:
        return Where(
            RAW,
            DATA / "manifest.json",
            DATA / "advisor.db",
            DATA / "releases",
            DATA / "sample",
            DOCS / "data-report.md",
        )
    s = snapshots.find(name, SNAPSHOT_ROOT)
    return Where(s.raw, s.manifest, s.store, s.releases, s.sample, s.report)


def snapshot_id(raw_root: Path) -> str:
    """Named from the records on disk now, not from a manifest that may be out of date."""
    return raw.build_manifest(raw_root)["snapshot_id"]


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
    parser.add_argument(
        "--snapshot",
        help="a date or ID from data/snapshots.json; without it the pinned snapshot is used",
    )
    parser.add_argument(
        "--allow-unmatched",
        action="store_true",
        help="with sample: let a case the snapshot no longer has drop out, and say so",
    )
    args = parser.parse_args()
    step = args.step
    if args.refetch_missing and step != "nvd":
        parser.error("--refetch-missing goes with the nvd step")
    if args.allow_unmatched and step != "sample":
        parser.error("--allow-unmatched goes with the sample step")
    try:
        at = where(args.snapshot)
        pinned = args.snapshot is None or snapshots.find(args.snapshot, SNAPSHOT_ROOT).date == (
            snapshots.PINNED
        )
    except snapshots.SnapshotError as error:
        parser.error(str(error))
    if args.allow_unmatched and pinned:
        parser.error(
            "the pinned snapshot's sample has to meet every rule, so --allow-unmatched is refused"
        )
    if step == "releases":
        result: object = releases.fetch_all(at.releases)
    elif step == "osv":
        result = osv.fetch_all(at.raw / "osv")
    elif step == "kev":
        result = kev.fetch(at.raw / "kev")
    elif step == "nvd":
        result = nvd.fetch_cves(
            osv.cve_ids(at.raw / "osv"), at.raw / "nvd", refetch_missing=args.refetch_missing
        )
    elif step == "manifest":
        manifest = raw.build_manifest(at.raw)
        text = json.dumps(manifest, indent=1) + raw.LF
        at.manifest.parent.mkdir(parents=True, exist_ok=True)
        at.manifest.write_text(text, encoding="utf-8", newline=raw.LF)
        result = {name: s["records"] for name, s in manifest["sources"].items()}
    elif step == "build":
        result = store.build(at.raw, at.store)
    elif step == "sample":
        result = sample.write_sample(
            at.raw, at.store, at.sample, snapshot_id(at.raw), args.allow_unmatched
        )
    else:
        snapshot = snapshot_id(at.raw)  # hashes every raw file, so it is worked out once
        with closing(store.open_readonly(at.store)) as db:
            text = report.render(db, snapshot)
        at.report.write_text(text, encoding="utf-8", newline=raw.LF)
        written = at.report.relative_to(SNAPSHOT_ROOT) if at.report.is_absolute() else at.report
        result = {"written": written.as_posix(), "snapshot_id": snapshot}
    print(json.dumps(result, indent=1))  # noqa: T201


if __name__ == "__main__":
    main()

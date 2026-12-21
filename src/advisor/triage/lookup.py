"""What one snapshot knows about one CVE, from one store, read-only.

Two questions are answered separately because they have different scopes. Coverage is about the
advisories the corpus holds for its 18 packages: are there version ranges for this CVE.
Exploitation is about the whole CISA KEV catalogue, which the store keeps in full: is the CVE on
it. The answer to one never stands in for the other.

Nothing here says whether a given version is affected: that is `run`. Nothing reads a clock, so the
same snapshot gives the same text. Fetch dates are printed and the reader judges how old they are.
"""

import re
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cmp_to_key
from typing import Any

from advisor import snapshots, store
from advisor.triage.changes import span_text
from advisor.triage.data import TriageData
from advisor.triage.report import plain
from advisor.triage.run import snapshot_info
from advisor.versions import UnparseableVersion, comparator

SCHEMA_VERSION = 1
CVE_FORM = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.ASCII | re.IGNORECASE)
SHOWN = 40  # how much of a bad argument is echoed back


class CveLookupError(ValueError):
    """An argument that is not a CVE id, with the form that is."""


def parse_cve(text: str) -> str:
    """The upper-cased id. Spaces and tabs at either end are ignored, and nothing else is."""
    given = text.strip(" \t")
    if not CVE_FORM.fullmatch(given):
        shown = plain(text[:SHOWN]).encode("ascii", "backslashreplace").decode("ascii")
        cut = "..." if len(text) > SHOWN else ""
        raise CveLookupError(
            f"'{shown}{cut}' is not a CVE id. Give one in the form CVE-2021-44228."
        )
    return given.upper()


@dataclass(frozen=True)
class AdvisoryView:
    advisory_id: str
    published: str | None
    label: str | None
    github_score: float | None
    github_v4: bool
    cves: tuple[str, ...]
    nvd_scores: tuple[tuple[str, float | None], ...]
    ranges: tuple[str, ...]

    def to_json(self) -> dict[str, Any]:
        return {
            "advisory_id": self.advisory_id,
            "published": self.published,
            "label": self.label,
            "github_score": self.github_score,
            "github_has_v4": self.github_v4,
            "cves": list(self.cves),
            "nvd_scores": {cve: score for cve, score in self.nvd_scores},
            "ranges": list(self.ranges),
        }


@dataclass(frozen=True)
class NvdView:
    status: str | None
    score: float | None
    reason: str | None
    has_v4: bool
    published: str | None

    def to_json(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "score": self.score,
            "no_v3_reason": self.reason,
            "has_v4": self.has_v4,
            "published": self.published,
        }


@dataclass(frozen=True)
class KevView:
    date_added: str | None
    ransomware: str | None
    vendor: str | None
    product: str | None
    name: str | None

    def to_json(self) -> dict[str, Any]:
        return {
            "date_added": self.date_added,
            "ransomware_field": self.ransomware,
            "vendor": self.vendor,
            "product": self.product,
            "name": self.name,
        }


@dataclass(frozen=True)
class Lookup:
    cve: str
    snapshot_id: str
    snapshot_date: str
    newest: bool
    fetched: dict[str, str]
    corpus_packages: int
    advisories: tuple[AdvisoryView, ...]
    nvd: NvdView | None
    kev: KevView | None
    kev_catalogue: str | None
    coverage: str  # ranges, named_no_ranges or none
    exploitation: str  # listed, not_listed or unknown

    def to_json(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "cve": self.cve,
            "snapshot": {
                "id": self.snapshot_id,
                "date": self.snapshot_date,
                "newest": self.newest,
                "fetched": dict(sorted(self.fetched.items())),
            },
            "coverage": self.coverage,
            "exploitation": self.exploitation,
            "corpus_packages": self.corpus_packages,
            "advisories": [a.to_json() for a in self.advisories],
            "nvd": None if self.nvd is None else self.nvd.to_json(),
            "kev": None if self.kev is None else self.kev.to_json(),
            "kev_catalogue": self.kev_catalogue,
        }


def lookup(data: TriageData, cve: str) -> Lookup:
    ids = [
        rid
        for (rid,) in data.db.execute(
            "SELECT DISTINCT r.record_id FROM record_cves rc JOIN records r"
            " ON r.record_id = rc.record_id AND r.source = 'ghsa'"
            " WHERE rc.cve_id = ? ORDER BY r.record_id",
            (cve,),
        )
    ]
    advisories = tuple(view(data, rid) for rid in ids)
    nvd = nvd_view(data, cve)
    if any(a.ranges for a in advisories):
        coverage = "ranges"
    elif advisories or nvd is not None:
        coverage = "named_no_ranges"
    else:
        coverage = "none"
    loaded = data.db.execute("SELECT COUNT(*) FROM kev").fetchone()[0] > 0
    kev = kev_view(data, cve)
    exploitation = "unknown" if not loaded else "listed" if kev is not None else "not_listed"
    count = data.db.execute("SELECT COUNT(*) FROM corpus_packages").fetchone()[0]
    return Lookup(
        cve,
        data.snapshot.id,
        data.snapshot.date,
        data.snapshot.newest,
        dict(data.snapshot.fetched),
        count,
        advisories,
        nvd,
        kev,
        data.kev_catalogue(),
        coverage,
        exploitation,
    )


def view(data: TriageData, rid: str) -> AdvisoryView:
    label = data.db.execute(
        "SELECT severity FROM records WHERE record_id = ? AND source = 'ghsa'", (rid,)
    ).fetchone()
    github_score, github_v4 = data.scores("ghsa", rid)
    cves = tuple(dict.fromkeys(data.cves(rid)))
    return AdvisoryView(
        rid,
        data.published(rid),
        label[0] if label else None,
        github_score,
        github_v4 is not None,
        cves,
        tuple((c, data.scores("nvd", c)[0]) for c in cves),
        ranges_of(data, rid),
    )


def ranges_of(data: TriageData, rid: str) -> tuple[str, ...]:
    rows = [
        (eco, pkg, kind, "" if intro in (None, "0") else intro, fixed or "", last or "")
        for eco, pkg, kind, intro, fixed, last in data.db.execute(
            "SELECT ecosystem, package, range_type, introduced, fixed, last_affected"
            " FROM corpus_affected WHERE record_id = ?",
            (rid,),
        )
    ]
    try:
        rows.sort(key=range_key)
    except (UnparseableVersion, ValueError, KeyError):
        rows.sort()  # a version that cannot be ordered falls back to text order
    return tuple(f"{row[0]} {span_text(row)}" for row in rows)


def range_key(row: tuple[str, ...]) -> tuple:
    eco, pkg, kind, *versions = row
    order = version_order(eco, kind)
    return (eco, pkg, kind, *(order(v) for v in versions))


def version_order(ecosystem: str, kind: str):
    """A sort key that orders versions as the ecosystem does. An empty value (an open start, or a
    range with no end) sorts first, because the comparator cannot read it."""
    compare = comparator(ecosystem, kind)

    def order(left: str, right: str) -> int:
        if left == right:
            return 0
        if not left or not right:
            return -1 if not left else 1
        return compare(left, right)

    return cmp_to_key(order)


def nvd_view(data: TriageData, cve: str) -> NvdView | None:
    row = data.db.execute(
        "SELECT status, cvss3_score, no_v3_reason, cvss4_vector, published FROM records"
        " WHERE record_id = ? AND source = 'nvd'",
        (cve,),
    ).fetchone()
    return None if row is None else NvdView(row[0], row[1], row[2], row[3] is not None, row[4])


def kev_view(data: TriageData, cve: str) -> KevView | None:
    row = data.db.execute(
        "SELECT date_added, ransomware, vendor, product, name FROM kev WHERE cve_id = ?", (cve,)
    ).fetchone()
    return None if row is None else KevView(*row)


def unknown(value: object) -> str:
    return "unknown" if value in (None, "") else str(value)


def render_text(result: Lookup) -> str:
    lines = [f"Lookup of {result.cve} on snapshot {result.snapshot_date} ({result.snapshot_id})."]
    if not result.newest:
        lines.append("This is not the newest snapshot in the registry.")
    if result.fetched:
        lines.append(
            "Fetched: " + ", ".join(f"{k} {v}" for k, v in sorted(result.fetched.items())) + "."
        )
    lines += [
        "",
        f"Coverage: {coverage_text(result)}",
        f"Exploitation: {exploitation_text(result)}",
    ]
    if result.advisories:
        lines += ["", f"Advisories that name it ({len(result.advisories)})"]
        for advisory in result.advisories:
            lines += advisory_lines(advisory, result.cve, result.corpus_packages)
    if result.nvd is not None:
        lines += ["", nvd_line(result.nvd)]
    if result.kev is not None:
        lines += ["", *kev_lines(result, result.kev)]
    lines += ["", *limits(result)]
    return "\n".join(plain(line) for line in lines) + "\n"


def coverage_text(result: Lookup) -> str:
    if result.coverage == "ranges":
        total = len(result.advisories)
        with_ranges = sum(1 for a in result.advisories if a.ranges)
        if with_ranges < total:
            return f"version ranges for {with_ranges} of {total} advisories, below."
        return f"version ranges for {total} advisor{'y' if total == 1 else 'ies'}, below."
    if result.coverage == "named_no_ranges":
        return "named, but with no version ranges here, so it cannot tell which versions."
    return f"no advisory for the {result.corpus_packages} corpus packages names it."


def exploitation_text(result: Lookup) -> str:
    if result.exploitation == "unknown":
        return "unknown: this snapshot has no KEV list loaded, so it cannot say either way."
    if result.exploitation == "listed" and result.kev is not None:
        return f"on the KEV list, added {unknown(result.kev.date_added)}."
    return f"not on the KEV list ({unknown(result.kev_catalogue)}) in this snapshot."


def advisory_lines(advisory: AdvisoryView, asked: str, packages: int) -> list[str]:
    head = [advisory.advisory_id]
    if advisory.published:
        head.append(f"published {advisory.published}")
    if advisory.label:
        head.append(advisory.label)
    lines = ["  " + "  ".join(head)]
    if advisory.github_score is not None:
        scores = [f"GitHub {advisory.github_score}"]
    else:
        scores = ["GitHub none (v4 only)" if advisory.github_v4 else "GitHub none"]
    scores += [
        f"{cve} {score}" if score is not None else f"{cve} none"
        for cve, score in advisory.nvd_scores
    ]
    lines.append("      v3 scores, computed from the vectors: " + "; ".join(scores))
    others = [c for c in advisory.cves if c != asked]
    if others:
        lines.append(f"      also names: {', '.join(others)}")
    if advisory.ranges:
        lines += [f"      {r}" for r in advisory.ranges]
    else:
        lines.append(f"      no readable ranges for the {packages} packages")
    return lines


def nvd_line(nvd: NvdView) -> str:
    status = unknown(nvd.status)
    if nvd.score is not None:
        score = f"v3 score {nvd.score}, computed from the vector"
    elif nvd.has_v4:
        score = "no v3 score (only a v4 score exists, and its vector is not printed)"
    else:
        score = f"no v3 score ({unknown(nvd.reason)})"
    text = f"NVD: status {status}, {score}, published {unknown(nvd.published)}."
    if nvd.status in ("Rejected", "Deferred"):
        text += f" This CVE is {nvd.status.lower()}: do not read the rest as a live finding."
    return text


def kev_lines(result: Lookup, kev: KevView) -> list[str]:
    return [
        f"KEV ({unknown(result.kev_catalogue)}): added {unknown(kev.date_added)}",
        f"  vendor {unknown(kev.vendor)}, product {unknown(kev.product)}",
        f"  name {unknown(kev.name)}",
        f"  CISA ransomware field: {unknown(kev.ransomware)}",
    ]


def limits(result: Lookup) -> list[str]:
    lines = ["Limits"]
    if result.coverage == "none":
        lines.append(
            f"  There is no advisory for the {result.corpus_packages} corpus packages for this "
            "CVE. That does not mean the CVE does not exist, or that nobody exploits it."
        )
    if result.nvd is None and result.advisories:
        lines.append(
            "  No NVD record is held for this CVE, though an advisory names it: NVD was asked and "
            "returned nothing, or the fetch missed it."
        )
    elif result.nvd is None:
        lines.append(
            "  NVD was only asked for CVEs that corpus advisories name, so no NVD record here "
            "does not mean NVD lacks it."
        )
    lines.append(
        "  Ranges are as the advisories give them. The data-quality check that `run` makes on them "
        "is not made here."
    )
    lines.append("  This does not say whether a given version is affected: use `run` for that.")
    return lines


def run_lookup(cve_text: str, snapshot_name: str | None) -> Lookup:
    cve = parse_cve(cve_text)
    snap = snapshots.resolve(snapshot_name)

    with closing(store.open_readonly(snap.store)) as db:
        # TriageData needs a clock; a lookup never reads it
        data = TriageData(db, snapshot_info(snap), datetime.now(UTC))
        return lookup(data, cve)

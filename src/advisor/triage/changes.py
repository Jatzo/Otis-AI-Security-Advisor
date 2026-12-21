"""What changed in the advisory data between two snapshots, for the 18 corpus packages.

Two stores are read, both read-only, and nothing is written. The unit is a GitHub advisory, so a
count is of advisories and not of CVEs. An advisory is "in scope" in a store when it has at least
one range row for a package the two stores both list. Whether an advisory is present at all is
decided from `records`, not from those rows, so an advisory whose ranges stopped being readable or
whose package moved out of the 18 is reported as leaving scope, and never as gone.

The comparison is between two snapshot dates. It says nothing about when an advisory was
published, and it does not say whether a project's pinned versions are hit: run `run` on each
snapshot for that.
"""

from collections import Counter
from contextlib import closing
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from advisor import snapshots, store
from advisor.generation.facts import ECOSYSTEM_OF, canonical_package
from advisor.triage import requirements
from advisor.triage.data import TriageData
from advisor.triage.report import plain
from advisor.triage.run import snapshot_info
from advisor.triage.severity import severity_for

UNIT = (
    "Counts are advisories, not CVEs: one CVE can sit under two advisories and one advisory can "
    "name two CVEs. This compares two snapshots, so a date here is the snapshot's and not the "
    "advisory's."
)


class ChangesError(ValueError):
    """Two snapshots that cannot be compared, with what to do about it."""


RangeRow = tuple[
    str, str, str, str, str, str
]  # ecosystem, package, range type, introduced, fixed, last


@dataclass(frozen=True)
class Side:
    id: str
    date: str
    fetched: dict[str, str]

    def to_json(self) -> dict[str, Any]:
        return {"id": self.id, "date": self.date, "fetched": dict(sorted(self.fetched.items()))}


@dataclass(frozen=True)
class Item:
    advisory_id: str
    packages: tuple[str, ...]
    published: str | None
    label: str | None
    score: float | None
    fixed: tuple[str, ...]
    what: tuple[str, ...] = ()

    def to_json(self) -> dict[str, Any]:
        return {
            "advisory_id": self.advisory_id,
            "packages": list(self.packages),
            "published": self.published,
            "label": self.label,
            "score": self.score,
            "fixed": list(self.fixed),
            "what": list(self.what),
        }


@dataclass(frozen=True)
class KevItem:
    advisory_id: str
    cve: str
    date_added: str | None
    ransomware: str | None
    packages: tuple[str, ...]

    def to_json(self) -> dict[str, Any]:
        return {
            "advisory_id": self.advisory_id,
            "cve": self.cve,
            "date_added": self.date_added,
            "ransomware": self.ransomware,
            "packages": list(self.packages),
        }


CATEGORIES = ("added", "entered_scope", "gone", "left_scope", "changed", "kev", "text_edited_only")


@dataclass(frozen=True)
class Changes:
    old: Side
    new: Side
    added: tuple[Item, ...] = ()
    entered_scope: tuple[Item, ...] = ()
    gone: tuple[Item, ...] = ()
    left_scope: tuple[Item, ...] = ()
    changed: tuple[Item, ...] = ()
    kev: tuple[KevItem, ...] = ()
    text_edited_only: int = 0
    kev_note: str | None = None
    packages_differ: tuple[str, ...] = ()
    covered: tuple[str, ...] | None = None  # the packages a requirements file limited this to
    skipped: tuple[str, ...] = ()  # names in that file that are not among the 18, or not PyPI
    by_package: dict[str, int] = field(default_factory=dict)

    @property
    def counts(self) -> dict[str, int | None]:
        counts: dict[str, int | None] = {
            name: len(getattr(self, name)) for name in CATEGORIES if name != "text_edited_only"
        }
        # Not counted at all, as opposed to counted as none, when a requirements file limits it.
        counts["text_edited_only"] = None if self.covered is not None else self.text_edited_only
        return counts

    @property
    def total(self) -> int:
        """Advisories that moved, each once even when in two lists, plus the ones only edited."""
        moved = {
            entry.advisory_id
            for name in ("added", "entered_scope", "gone", "left_scope", "changed", "kev")
            for entry in getattr(self, name)
        }
        return len(moved) + self.text_edited_only

    def to_json(self) -> dict[str, Any]:
        figures: dict[str, Any] = {
            "from": self.old.to_json(),
            "to": self.new.to_json(),
            "unit": UNIT,
            "counts": self.counts,
            "total": self.total,
            "by_package": dict(sorted(self.by_package.items())),
            "kev_note": self.kev_note,
            "packages_not_compared": list(self.packages_differ),
            "limited_to": None if self.covered is None else list(self.covered),
            "skipped_names": list(self.skipped),
        }
        for name in CATEGORIES:
            if name != "text_edited_only":
                figures[name] = [item.to_json() for item in getattr(self, name)]
        return figures


def compare(old: TriageData, new: TriageData, only: frozenset[str] | None = None) -> Changes:
    """What moved from `old` to `new`. `only` limits it to these corpus package names. A record's
    raw file covers all its packages, so an edit with nothing else different cannot be tied to the
    packages kept: with `only` set, that count is left out and not guessed."""
    shared = packages_of(old) & packages_of(new)
    apart = packages_of(old) ^ packages_of(new)
    if only is not None:
        wanted = {(ECOSYSTEM_OF[name], name) for name in only}
        shared &= wanted
        apart &= wanted
    differ = tuple(sorted(f"{eco} {pkg}" for eco, pkg in apart))
    if not shared:
        named = ", ".join(sorted(only)) if only is not None else "any"
        raise ChangesError(
            f"There is nothing to compare: neither snapshot lists {named} together with the other. "
            f"Packages only one lists: {', '.join(differ) or 'none'}."
        )
    rows_old, rows_new = span_rows(old, shared), span_rows(new, shared)
    held_old, held_new = held(old), held(new)
    scope_old, scope_new = set(rows_old), set(rows_new)

    added, entered, gone, left, changed, edited = [], [], [], [], [], 0
    for rid in sorted(scope_new - scope_old):
        (entered if rid in held_old else added).append(item(new, rid, rows_new[rid]))
    for rid in sorted(scope_old - scope_new):
        (left if rid in held_new else gone).append(item(old, rid, rows_old[rid]))
    for rid in sorted(scope_old & scope_new):
        what = differences(old, new, rid, rows_old[rid], rows_new[rid])
        if what:
            changed.append(item(new, rid, rows_new[rid], what))
        elif only is None and text_edited(old, new, rid):
            edited += 1
    kev, note = kev_changes(old, new, rows_new)
    tally = Counter(
        pkg
        for group in (added, entered, gone, left, changed)
        for entry in group
        for pkg in entry.packages
    )
    return Changes(
        old=side(old),
        new=side(new),
        added=tuple(added),
        entered_scope=tuple(entered),
        gone=tuple(gone),
        left_scope=tuple(left),
        changed=tuple(changed),
        kev=kev,
        text_edited_only=edited,
        kev_note=note,
        packages_differ=differ,
        covered=None if only is None else tuple(sorted(pkg for _, pkg in shared)),
        by_package=dict(tally),
    )


def side(data: TriageData) -> Side:
    return Side(data.snapshot.id, data.snapshot.date, dict(data.snapshot.fetched))


def packages_of(data: TriageData) -> set[tuple[str, str]]:
    return set(data.db.execute("SELECT ecosystem, package FROM corpus_packages"))


def held(data: TriageData) -> set[str]:
    return {r for (r,) in data.db.execute("SELECT record_id FROM records WHERE source = 'ghsa'")}


def span_rows(data: TriageData, shared: set[tuple[str, str]]) -> dict[str, Counter[RangeRow]]:
    """Each in-scope advisory's range rows over the packages kept, as a multiset. A missing value
    is the empty text, so a row with an open end sorts with the rest."""
    found: dict[str, Counter[RangeRow]] = {}
    rows = data.db.execute(
        "SELECT record_id, ecosystem, package, range_type, introduced, fixed, last_affected"
        " FROM corpus_affected"
    )
    for rid, eco, pkg, kind, introduced, fixed, last in rows:
        if (eco, pkg) in shared:
            span = (
                eco,
                pkg,
                kind,
                "" if introduced in (None, "0") else introduced,
                fixed or "",
                last or "",
            )
            found.setdefault(rid, Counter())[span] += 1
    return found


def span_text(span: RangeRow) -> str:
    _, package, kind, introduced, fixed, last = span
    end = f"<{fixed}" if fixed else f"<={last}" if last else "unfixed"
    return f"{package} {kind} {introduced or '0'}..{end}"


def spans_text(spans: Counter[RangeRow]) -> str:
    return ", ".join(sorted(span_text(s) for s in spans.elements())) or "none"


def record_facts(data: TriageData, rid: str) -> tuple[str | None, float | None, list[str]]:
    row = data.db.execute(
        "SELECT severity FROM records WHERE record_id = ? AND source = 'ghsa'", (rid,)
    ).fetchone()
    return (row[0] if row else None), severity_for(data, rid).score, data.cves(rid)


def item(data: TriageData, rid: str, spans: Counter[RangeRow], what: tuple[str, ...] = ()) -> Item:
    label, score, _ = record_facts(data, rid)
    return Item(
        rid,
        tuple(sorted({s[1] for s in spans})),
        data.published(rid),
        label,
        score,
        tuple(sorted({s[4] for s in spans if s[4]})),
        what,
    )


def differences(
    old: TriageData,
    new: TriageData,
    rid: str,
    spans_old: Counter[RangeRow],
    spans_new: Counter[RangeRow],
) -> tuple[str, ...]:
    what: list[str] = []
    if spans_old != spans_new:
        what.append(f"ranges: was {spans_text(spans_old)}; now {spans_text(spans_new)}")
    label_old, score_old, cves_old = record_facts(old, rid)
    label_new, score_new, cves_new = record_facts(new, rid)
    if label_old != label_new:
        what.append(f"label {label_old or 'none'} -> {label_new or 'none'}")
    if score_old != score_new:
        what.append(f"score {shown(score_old)} -> {shown(score_new)}")
    if cves_old != cves_new:
        what.append(f"CVEs {', '.join(cves_old) or 'none'} -> {', '.join(cves_new) or 'none'}")
    return tuple(what)


def shown(score: float | None) -> str:
    return "none" if score is None else str(score)


def text_edited(old: TriageData, new: TriageData, rid: str) -> bool:
    """The record's raw file or modified date differs and nothing above does."""
    query = "SELECT raw_sha256, modified FROM records WHERE record_id = ? AND source = 'ghsa'"
    return old.db.execute(query, (rid,)).fetchone() != new.db.execute(query, (rid,)).fetchone()


def kev_pairs(data: TriageData) -> dict[tuple[str, str], tuple[str | None, str | None]]:
    """Each (advisory, CVE) pair where the advisory names a CVE that is on the KEV list."""
    rows = data.db.execute(
        "SELECT a.record_id, a.alias, k.date_added, k.ransomware FROM aliases a"
        " JOIN kev k ON k.cve_id = a.alias WHERE a.alias LIKE 'CVE-%'"
    )
    return {(rid, cve): (added, ransomware) for rid, cve, added, ransomware in rows}


def kev_changes(
    old: TriageData, new: TriageData, rows_new: dict[str, Counter[RangeRow]]
) -> tuple[tuple[KevItem, ...], str | None]:
    """Pairs on the list in the new snapshot and not in the old one. A pair that left the list is
    not reported. With no list in either snapshot nothing is compared, because every CVE would
    look new."""
    for data in (old, new):
        if not data.db.execute("SELECT COUNT(*) FROM kev").fetchone()[0]:
            return (), f"KEV was not compared: snapshot {data.snapshot.date} has no KEV list."
    before, after = kev_pairs(old), kev_pairs(new)
    wanted = sorted(pair for pair in after if pair not in before and pair[0] in rows_new)
    return (
        tuple(
            KevItem(rid, cve, *after[(rid, cve)], tuple(sorted({r[1] for r in rows_new[rid]})))
            for rid, cve in wanted
        ),
        None,
    )


def plural(count: int, noun: str) -> str:
    return f"{count} {noun}{'' if count == 1 else 's'}"


def line(entry: Item, older_date: str | None = None) -> str:
    parts = [entry.advisory_id, ", ".join(entry.packages)]
    if entry.published:
        parts.append(f"published {entry.published}")
        if older_date and entry.published[:10] < older_date:
            parts.append("(published before the older snapshot's date)")
    if entry.label:
        parts.append(entry.label)
    if entry.score is not None:
        parts.append(f"score {entry.score}")
    if entry.fixed:
        parts.append(f"fixed in {', '.join(entry.fixed)}")
    return "  " + "  ".join(parts)


SECTIONS = (
    ("added", "Added: new to the data"),
    ("entered_scope", "Entered scope: already in the data, now covering one of the packages"),
    (
        "gone",
        "Advisories no longer in the data (usually withdrawn upstream; the store does not say why)",
    ),
    ("left_scope", "Left scope: still in the data, no longer covering a compared package"),
    ("changed", "Changed"),
)


def render_text(result: Changes) -> str:
    lines = [
        f"Changes from {result.old.date} ({result.old.id}) to {result.new.date} ({result.new.id}).",
        UNIT,
    ]
    for label, side_ in (("from", result.old), ("to", result.new)):
        if side_.fetched:
            fetched = ", ".join(f"{k} {v}" for k, v in sorted(side_.fetched.items()))
            lines.append(f"Fetched ({label}): {fetched}.")
    if result.covered is not None:
        lines.append(
            f"Limited to {plural(len(result.covered), 'package')} from the requirements file: "
            f"{', '.join(result.covered)}."
        )
        if result.skipped:
            lines.append(f"Not among the packages compared: {', '.join(result.skipped)}.")
    if result.packages_differ:
        differing = ", ".join(result.packages_differ)
        lines.append(f"Packages only one snapshot lists, so not compared: {differing}.")
    if result.kev_note:
        lines.append(result.kev_note)
    lines.append("")
    if result.total == 0:
        if result.covered is not None:
            lines.append(
                "No change found. Edits with no other change are not counted when limited to a "
                "requirements file."
            )
        elif result.kev_note or result.packages_differ:
            lines.append("No change found in what was compared.")
        else:
            lines.append("Nothing changed.")
        return finish(lines)
    counts = result.counts
    lines.append(
        f"{counts['added']} added, {counts['entered_scope']} entered scope, "
        f"{counts['gone']} no longer in the data, {counts['left_scope']} left scope, "
        f"{counts['changed']} changed, {counts['kev']} newly known-exploited, "
        + (
            "edits with no other change are not counted when limited to a requirements file."
            if counts["text_edited_only"] is None
            else f"{counts['text_edited_only']} edited with no other change (not listed)."
        )
    )
    if result.by_package:
        lines.append(
            "By package: "
            + ", ".join(f"{pkg} {n}" for pkg, n in sorted(result.by_package.items()))
            + "."
        )
    for name, title in SECTIONS:
        group = getattr(result, name)
        if group:
            lines += ["", f"{title} ({len(group)})"]
            for entry in group:
                lines.append(line(entry, result.old.date if name == "added" else None))
                lines += [f"      {detail}" for detail in entry.what]
    if result.kev:
        lines += [
            "",
            f"Newly known-exploited ({len(result.kev)}): an advisory and a CVE on the KEV list",
        ]
        for k in result.kev:
            lines.append(
                f"  {k.advisory_id}  {k.cve}  added to KEV {k.date_added or 'unknown'}  "
                f"ransomware use: {k.ransomware or 'unknown'}  {', '.join(k.packages)}"
            )
    return finish(lines)


def finish(lines: list[str]) -> str:
    return "\n".join(plain(entry) for entry in lines) + "\n"


def choose(
    from_name: str | None, to_name: str | None
) -> tuple[snapshots.Snapshot, snapshots.Snapshot]:
    """The older and the newer snapshot. Both are resolved to registry entries and compared by ID,
    so a date and an ID for one snapshot are the same snapshot. ADVISOR_SNAPSHOT is not read."""
    found = snapshots.load()
    if to_name:
        newer = snapshots.find(to_name)
    else:
        newer = next((s for s in reversed(found) if s.store.is_file()), None)
        if newer is None:
            raise ChangesError(
                "No snapshot has a store on disk. Build one with python -m advisor.ingest build "
                "--snapshot DATE."
            )
    if from_name:
        older = snapshots.find(from_name)
    else:
        before = [s for s in found if s.date < newer.date]
        if not before:
            raise ChangesError(f"There is no snapshot before {newer.label()} to compare it with.")
        older = next((s for s in reversed(before) if s.store.is_file()), before[-1])
    if older.id == newer.id:
        raise ChangesError("--from and --to name the same snapshot.")
    if older.date > newer.date:
        raise ChangesError(
            f"--from is {older.date} and --to is {newer.date}. Name the older one with --from."
        )
    for snap in (older, newer):
        if not snap.store.is_file():
            raise ChangesError(
                f"Snapshot {snap.label()} has no store at {snap.store}. "
                f"Build it with python -m advisor.ingest build --snapshot {snap.date}."
            )
    return older, newer


def packages_in(path: Path) -> tuple[frozenset[str], tuple[str, ...]]:
    """The corpus packages a requirements file lists, and the names it lists that are not covered.
    Only PyPI names count: a PyPI file never names an npm or Maven package."""
    covered: set[str] = set()
    skipped: set[str] = set()
    found = requirements.read(path)
    followed = sorted(
        {plain(note.raw) for note in found.notes if note.kind in ("include", "constraint")}
    )
    if followed:
        raise ChangesError(
            f"{path} has a line this command does not follow ({', '.join(followed)}), so it "
            "cannot say it covered the whole project. Put the pins in one file."
        )
    for dependency in found.dependencies:
        if dependency.name is None:
            skipped.add(f"line {dependency.line}")
            continue
        package = canonical_package(dependency.name)
        if package is not None and ECOSYSTEM_OF[package] == "PyPI":
            covered.add(package)
        else:
            skipped.add(dependency.name)
    if not covered:
        raise ChangesError(
            f"There is nothing to compare: none of the packages in {path} is a PyPI package among "
            "the 18 the data covers."
        )
    return frozenset(covered), tuple(sorted(skipped))


def run_changes(
    from_name: str | None, to_name: str | None, requirements_path: Path | None
) -> Changes:
    only, skipped = (None, ()) if requirements_path is None else packages_in(requirements_path)
    older, newer = choose(from_name, to_name)
    now = datetime.now(UTC)  # TriageData needs a clock; a comparison never reads it
    with (
        closing(store.open_readonly(older.store)) as old_db,
        closing(store.open_readonly(newer.store)) as new_db,
    ):
        old = TriageData(old_db, snapshot_info(older), now)
        new = TriageData(new_db, snapshot_info(newer), now)
        result = compare(old, new, only)
    return result if only is None else replace(result, skipped=skipped)

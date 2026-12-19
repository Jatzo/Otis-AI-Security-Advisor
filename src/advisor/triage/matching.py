"""Is this pinned version affected? One answer per advisory, and never a guess.

`versions.py` gives exact answers to a corpus question, but it is not safe to ask it a safety
question directly: on an open range it returns true for any string, and with no ranges it returns
false without reading the version. This wrapper reads the pin and every bound first, and gives one
of three answers for each advisory: affected, not affected, or cannot tell.

A package gets "not affected" only when every advisory for it was read cleanly and the data-quality
check found none whose ranges the store could not keep. That answer means "no GitHub-reviewed
advisory in this snapshot covers this version". It does not mean the version is safe.
"""

from dataclasses import dataclass
from typing import Literal

from packaging.version import Version

from advisor import versions
from advisor.generation.facts import ECOSYSTEM_OF, canonical_package
from advisor.packages import PACKAGES
from advisor.triage.data import AdvisoryRanges, Span, TriageData

Status = Literal["affected", "not_affected", "cannot_tell", "not_covered"]
ECOSYSTEM = "PyPI"  # a requirements file is a PyPI file
# UnparseableVersion and InvalidVersion are both ValueErrors, and so is the error Python raises for
# a number with thousands of digits. Anything that is not a readable version is one of these.
BAD_VERSION = ValueError


@dataclass(frozen=True)
class Policy:
    """Switches, so a test can turn a guard off and show that the guard is what stops the error."""

    release_only_check: bool = True


@dataclass(frozen=True)
class AdvisoryResult:
    advisory_id: str
    status: Literal["affected", "not_affected", "cannot_tell"]
    reason: str
    span: Span | None = None  # the range that covers the pin, when affected


@dataclass(frozen=True)
class PackageResult:
    package: str  # as asked
    corpus_package: str | None  # the corpus name it stands for, if any
    status: Status
    reason: str
    advisories: tuple[AdvisoryResult, ...] = ()


def match(name: str, pin: str, data: TriageData, policy: Policy | None = None) -> PackageResult:
    policy = policy or Policy()
    corpus = canonical_package(name)
    if corpus is None:
        return PackageResult(
            name, None, "not_covered", f"not in the corpus, which holds {len(PACKAGES)} packages"
        )
    held_as = ECOSYSTEM_OF[corpus]
    if held_as != ECOSYSTEM:
        reason = f"the corpus holds {name} as a {held_as} package, not a PyPI one"
        return PackageResult(name, corpus, "not_covered", reason)
    try:
        parsed = Version(pin)
    except BAD_VERSION:
        return PackageResult(name, corpus, "cannot_tell", "the pin is not a version")
    advisories = data.advisories_for(ECOSYSTEM, corpus)
    if not advisories:
        reason = "no advisories for a corpus package, so the data may be short"
        return PackageResult(name, corpus, "cannot_tell", reason)
    results = tuple(judge(a, pin, parsed, policy) for a in advisories)
    return roll_up(name, corpus, results, data)


def roll_up(
    name: str, corpus: str, results: tuple[AdvisoryResult, ...], data: TriageData
) -> PackageResult:
    """Every affected advisory is a finding, any cannot-tell is always kept, and not affected needs
    every advisory read cleanly."""
    affected = [r for r in results if r.status == "affected"]
    if affected:
        return PackageResult(
            name,
            corpus,
            "affected",
            (
                "1 advisory covers it"
                if len(affected) == 1
                else f"{len(affected)} advisories cover it"
            ),
            results,
        )
    unread = [r for r in results if r.status == "cannot_tell"]
    if unread:
        reason = f"{len(unread)} of {len(results)} advisories could not be read for this pin"
        return PackageResult(name, corpus, "cannot_tell", reason, results)
    if data.unreadable is None:
        reason = "the check for advisories with no readable ranges was not run"
        return PackageResult(name, corpus, "cannot_tell", reason, results)
    missing = data.unreadable.counts.get((ECOSYSTEM, corpus), 0)
    if missing:
        reason = f"{missing} advisories for this package have no readable ranges in the store"
        return PackageResult(name, corpus, "cannot_tell", reason, results)
    reason = f"no GitHub-reviewed advisory in snapshot {data.snapshot.date} covers this version"
    return PackageResult(name, corpus, "not_affected", reason, results)


def judge(advisory: AdvisoryRanges, pin: str, parsed: Version, policy: Policy) -> AdvisoryResult:
    def unsure(reason: str) -> AdvisoryResult:
        return AdvisoryResult(advisory.advisory_id, "cannot_tell", reason)

    if len(advisory.range_types) != 1:
        return unsure("mixed range kinds")
    (kind,) = advisory.range_types
    try:
        compare = versions.comparator(ECOSYSTEM, kind)
    except ValueError:
        return unsure(f"no version order for {kind} ranges")
    if not all(parses(compare, bound) for bound in bounds(advisory.spans)):
        return unsure("a bound does not parse")
    if not parses(compare, pin):
        return unsure(f"the pin does not parse as a {kind} version")
    verdict = versions.is_affected(ECOSYSTEM, kind, pin, advisory.spans)
    if policy.release_only_check and not plain_release(parsed):
        if parsed.epoch != 0:
            return unsure("the pin has an epoch, which the ranges do not")
        release = parsed.base_version
        try:
            as_release = versions.is_affected(ECOSYSTEM, kind, release, advisory.spans)
        except BAD_VERSION:
            return unsure("the release part of the pin does not parse")
        if as_release != verdict:
            return unsure(
                "a pre-release, dev, post or local pin: the answer changes with the release"
            )
    if not verdict:
        return AdvisoryResult(advisory.advisory_id, "not_affected", "outside every range")
    covering = next(s for s in advisory.spans if versions.is_affected(ECOSYSTEM, kind, pin, [s]))
    return AdvisoryResult(advisory.advisory_id, "affected", "inside a range", covering)


def parses(compare, text: str) -> bool:
    """Whether the comparator can read this version. Comparing it with itself is the cheapest way
    to make the comparator parse it, and an unreadable version raises."""
    try:
        compare(text, text)
    except BAD_VERSION:
        return False
    return True


def plain_release(version: Version) -> bool:
    return not (version.is_prerelease or version.is_postrelease or version.local or version.epoch)


def bounds(spans: tuple[Span, ...]) -> list[str]:
    """Every bound that has to be read: introduced (unless it is the start of time), fixed and
    last_affected."""
    found: list[str] = []
    for introduced, fixed, last_affected in spans:
        if introduced not in (None, "0"):
            found.append(introduced)
        found.extend(b for b in (fixed, last_affected) if b is not None)
    return found

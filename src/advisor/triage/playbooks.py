"""Keyword search over a small set of public incident response playbooks.

The text lives in `data/playbooks/text/` and is checked against `data/playbooks/manifest.json` on
every load: each file's hash, its page count and its path. An answer is a passage in a source's own
words with its place in the file, and the credit and licence that source asks for. Nothing is
generated, and the text is third party, so it is printed with control characters shown by their
codes and never followed. No model, no network, no new dependency.

Scoring is BM25 over whole words, worked out here so that the counting of matched words and the
scoring use one tokeniser. There is no stemming, and the output says so when nothing matches.
"""

import hashlib
import json
import math
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from advisor import snapshots
from advisor.triage.report import plain

ROOT = snapshots.ROOT
SCHEMA_VERSION = 1
QUERY_LIMIT = 200  # characters kept of a query
QUERY_SHOWN = 80  # characters of a query echoed back
SHOWN = 40  # characters of a bad argument echoed back
EXCERPT = 600
PART = 1500  # a markdown section longer than this is split at line boundaries
MAX_RESULTS = 10
STOP_WORDS = frozenset(
    "a an the and or of to in on for with what how do does did i my we our is are was were be "
    "should can when if from that this about by at as".split()
)
K1, B = 1.5, 0.75

TOP_KEYS = {"schema_version", "fetched", "sources"}
SOURCE_KEYS = {
    "id",
    "name",
    "url",
    "version",
    "licence",
    "licence_url",
    "credit",
    "change_notice",
    "extraction",
    "tool",
    "marking",
    "files",
}
FILE_KEYS = {
    "name",
    "kind",
    "title",
    "sha256",
    "bytes",
    "text",
    "text_sha256",
    "pages",
    "skip_pages",
    "unmarked_pages",
}
TEXT_WORDS = re.compile(r"[a-z0-9]+")
HEADING = re.compile(r"^(#{1,6})\s+(.+?)(?:\s+#+)?\s*$")
SOURCE_ID = re.compile(r"[a-z0-9_-]+")


class PlaybookError(ValueError):
    """The library cannot be used, or the question cannot be asked, with what to do about it."""


@dataclass(frozen=True)
class Source:
    id: str
    name: str
    url: str
    version: str
    licence: str
    licence_url: str
    credit: str
    change_notice: str


@dataclass(frozen=True)
class Chunk:
    source_id: str
    file: str
    place: str
    order: tuple[int, int]
    text: str  # what is printed
    tokens: tuple[str, ...]  # what is searched: the title and the text


@dataclass(frozen=True)
class Library:
    manifest_sha256: str
    sources: tuple[Source, ...]
    chunks: tuple[Chunk, ...]


@dataclass(frozen=True)
class Hit:
    rank: int
    source_id: str
    file: str
    place: str
    excerpt: str
    score: float
    missing: tuple[str, ...]  # query words not in the excerpt shown
    title_only: bool

    def to_json(self) -> dict[str, Any]:
        return {
            "rank": self.rank,
            "source_id": self.source_id,
            "file": self.file,
            "place": self.place,
            "excerpt": self.excerpt,
            "score": round(self.score, 6),
            "title_only": self.title_only,
            "missing_words": list(self.missing),
        }


@dataclass(frozen=True)
class Result:
    query: str
    words: tuple[str, ...]
    searched: tuple[Source, ...]
    results: tuple[Hit, ...]
    credits: tuple[Source, ...]
    manifest_sha256: str
    query_cut: bool = False

    def to_json(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "query": self.query,
            "query_cut": self.query_cut,
            "words": list(self.words),
            "sources_searched": [{"id": s.id, "name": s.name} for s in self.searched],
            "results": [h.to_json() for h in self.results],
            "credits": [credit_json(s) for s in self.credits],
            "manifest_sha256": self.manifest_sha256,
            "stop_words": sorted(STOP_WORDS),
        }


def credit_json(source: Source) -> dict[str, str]:
    return {
        "source_id": source.id,
        "name": source.name,
        "credit": source.credit,
        "licence": source.licence,
        "licence_url": source.licence_url,
        "change_notice": source.change_notice,
        "url": source.url,
        "version": source.version,
    }


def base_of(root: Path) -> Path:
    return root / "data" / "playbooks"


def shown(text: str, limit: int = SHOWN) -> str:
    """A value from the command line or a file, escaped, cut short and plain ASCII."""
    cut = "..." if len(text) > limit else ""
    return plain(text[:limit]).encode("ascii", "backslashreplace").decode("ascii") + cut


def read_manifest(root: Path) -> tuple[dict[str, Any], str]:
    path = base_of(root) / "manifest.json"
    if not path.is_file():
        raise PlaybookError(f"There is no playbook manifest at {shown(str(path), 200)}.")
    data = path.read_bytes()
    try:
        manifest = json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError) as error:
        raise PlaybookError(f"The playbook manifest is not valid JSON: {error}") from error
    check_shape(manifest)
    return manifest, hashlib.sha256(data).hexdigest()


def check_shape(manifest: Any) -> None:
    """Every key present, none unknown, and the values of the right kind, down to each file."""
    require_keys(manifest, TOP_KEYS, "the playbook manifest")
    if not isinstance(manifest["sources"], list) or not manifest["sources"]:
        raise PlaybookError("The playbook manifest lists no sources.")
    seen: set[str] = set()
    paths: set[str] = set()
    for source in manifest["sources"]:
        require_keys(source, SOURCE_KEYS, "a source in the playbook manifest")
        if not SOURCE_ID.fullmatch(str(source["id"])):
            raise PlaybookError(
                f"The source id {shown(str(source['id']))} must use a-z, 0-9, - and _."
            )
        for key in SOURCE_KEYS - {"marking", "files"}:
            if not isinstance(source[key], str) or not source[key].strip():
                raise PlaybookError(f"The source {shown(source['id'])} has no value for {key}.")
        if source["marking"] is not None and not isinstance(source["marking"], str):
            raise PlaybookError(f"The marking of source {shown(source['id'])} is not text.")
        if source["id"] in seen:
            raise PlaybookError(f"The source id {shown(source['id'])} is listed twice.")
        seen.add(source["id"])
        if not isinstance(source["files"], list) or not source["files"]:
            raise PlaybookError(f"The source {shown(source['id'])} lists no files.")
        for file in source["files"]:
            check_file(file, source["id"], paths)


def check_file(file: Any, source_id: str, paths: set[str]) -> None:
    require_keys(file, FILE_KEYS, f"a file of source {shown(source_id)}")
    for key in ("name", "title", "text", "sha256", "text_sha256"):
        if not isinstance(file[key], str) or not file[key].strip():
            raise PlaybookError(f"A file in source {shown(source_id)} has no value for {key}.")
    label = shown(file["name"])
    if file["kind"] not in ("pdf", "md"):
        raise PlaybookError(f"The file {label} has an unknown kind.")
    if isinstance(file["pages"], bool) or not isinstance(file["pages"], int) or file["pages"] < 0:
        raise PlaybookError(f"The page count of {label} is not a number.")
    for key in ("skip_pages", "unmarked_pages"):
        if not isinstance(file[key], list):
            raise PlaybookError(f"The {key} of {label} is not a list.")
        for group in file[key]:
            require_keys(group, {"pages", "reason"}, f"a {key} entry of {label}")
            numbers = group["pages"]
            if not isinstance(numbers, list) or not all(
                isinstance(n, int) and not isinstance(n, bool) for n in numbers
            ):
                raise PlaybookError(f"The pages in the {key} of {label} are not whole numbers.")
            if not isinstance(group["reason"], str) or not group["reason"].strip():
                raise PlaybookError(f"The {key} of {label} gives no reason.")
    if file["text"] in paths:
        raise PlaybookError(f"The text file {shown(file['text'])} is listed twice.")
    paths.add(file["text"])


def require_keys(item: Any, wanted: set[str], what: str) -> None:
    if not isinstance(item, dict):
        raise PlaybookError(f"{what[0].upper()}{what[1:]} is not an object.")
    for key in sorted(wanted - item.keys()):
        raise PlaybookError(f"{what[0].upper()}{what[1:]} is missing the key '{key}'.")
    for key in sorted(item.keys() - wanted):
        raise PlaybookError(f"{what[0].upper()}{what[1:]} has an unknown key '{shown(key)}'.")


def source_of(raw: dict[str, Any]) -> Source:
    return Source(
        raw["id"],
        raw["name"],
        raw["url"],
        raw["version"],
        raw["licence"],
        raw["licence_url"],
        raw["credit"],
        raw["change_notice"],
    )


def text_of(root: Path, file: dict[str, Any]) -> str:
    """The file's text, once its path, hash, encoding and page count have been checked."""
    folder = (base_of(root) / "text").resolve()
    name = file["text"]
    if not isinstance(name, str) or not name or ":" in name or "\\" in name or name.startswith("/"):
        raise PlaybookError(f"The path {shown(str(name))} is outside data/playbooks/text.")
    path = (folder / name).resolve()
    if ".." in Path(name).parts or not path.is_relative_to(folder):
        raise PlaybookError(f"The path {shown(name)} is outside data/playbooks/text.")
    label = shown(f"{file['name']} ({name})", 120)
    if not path.is_file():
        raise PlaybookError(f"The text file {label} is missing.")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != file["text_sha256"]:
        raise PlaybookError(
            f"The text file {label} does not match its hash in the manifest: it was changed after "
            "it was hashed."
        )
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise PlaybookError(f"The text file {label} is not valid UTF-8.") from error
    if file["kind"] == "pdf" and text.count("\f") != file["pages"]:
        raise PlaybookError(
            f"The text file {label} has {text.count(chr(12))} pages and the manifest says "
            f"{file['pages']}."
        )
    return text


def load(root: Path | None = None, only: str | None = None) -> Library:
    """The library. With `only`, just that source's files are checked and read."""
    root = ROOT if root is None else root
    manifest, digest = read_manifest(root)
    ids = [s["id"] for s in manifest["sources"]]
    if only is not None and only not in ids:
        raise unknown_source(only, ids)
    chunks: list[Chunk] = []
    for raw in manifest["sources"]:
        if only is not None and raw["id"] != only:
            continue
        found = [
            c for file in raw["files"] for c in chunks_of(raw["id"], file, text_of(root, file))
        ]
        if not found:
            raise PlaybookError(f"The source '{shown(raw['id'])}' has no passages to search.")
        chunks += found
    return Library(digest, tuple(source_of(s) for s in manifest["sources"]), tuple(chunks))


def unknown_source(name: str, ids: list[str]) -> PlaybookError:
    listed = ", ".join(shown(i, 20) for i in ids)
    return PlaybookError(f"No source is named '{shown(name)}'. The sources are: {listed}.")


def fold(text: str) -> str:
    """Lower case, accents removed."""
    decomposed = unicodedata.normalize("NFKD", text)
    return "".join(c for c in decomposed if unicodedata.category(c) != "Mn").lower()


def tokens_of(text: str) -> list[str]:
    return TEXT_WORDS.findall(fold(text))


def query_words(text: str) -> list[str]:
    """The distinct words a query is matched on. A word needs three letters, or two characters
    with a digit in them (s3, c2, 2fa), and a short list of common words is dropped."""
    words: list[str] = []
    for word in tokens_of(text):
        usable = len(word) >= 3 or (len(word) == 2 and any(c.isdigit() for c in word))
        if usable and word not in STOP_WORDS and word not in words:
            words.append(word)
    return words


def has_text(text: str) -> bool:
    return any(c.isalnum() for c in text)


def chunks_of(source_id: str, file: dict[str, Any], text: str) -> list[Chunk]:
    if file["kind"] == "pdf":
        return pdf_chunks(source_id, file, text)
    return markdown_chunks(source_id, file, text)


def pdf_chunks(source_id: str, file: dict[str, Any], text: str) -> list[Chunk]:
    pages = text.split("\f")
    if pages and not pages[-1].strip():
        pages.pop()
    left_out = {n for group in file["skip_pages"] for n in group["pages"]}
    lines = [[line.strip() for line in page.splitlines() if line.strip()] for page in pages]
    counts = Counter(key for page in lines for key in {repeat_key(line) for line in page})
    repeated = {key for key, seen in counts.items() if len(pages) >= 3 and seen > len(pages) / 2}
    found: list[Chunk] = []
    for number, page in enumerate(lines, start=1):
        kept = [line for line in page if repeat_key(line) not in repeated]
        body = "\n".join(kept)
        if number in left_out or not has_text(body):
            continue
        tokens = tuple(tokens_of(file["title"] + " " + body))
        found.append(
            Chunk(source_id, file["name"], f"PDF page {number}", (number, 0), body, tokens)
        )
    return found


def repeat_key(line: str) -> str:
    """A line with its numbers blanked, so a running footer with a page number still repeats."""
    return re.sub(r"\d+", "#", line)


def fence_marker(line: str) -> str | None:
    """The run of backticks or tildes that opens or closes a fence, or None. An opening backtick
    fence cannot hold another backtick on its line, so ```foo``` is a code span and not a fence."""
    stripped = line.strip()
    if not stripped.startswith(("```", "~~~")):
        return None
    char = stripped[0]
    run = len(stripped) - len(stripped.lstrip(char))
    return char * run


def markdown_chunks(source_id: str, file: dict[str, Any], text: str) -> list[Chunk]:
    sections: list[tuple[str, list[str]]] = [(file["title"], [])]
    open_marker: str | None = None
    for line in text.splitlines():
        marker = fence_marker(line)
        if (
            open_marker is None
            and marker
            and not (marker[0] == "`" and "`" in line.strip()[len(marker) :])
        ):
            open_marker = marker
        elif (
            open_marker
            and marker
            and marker[0] == open_marker[0]
            and len(marker) >= len(open_marker)
            and not line.strip()[len(marker) :].strip()
        ):
            open_marker = None
        heading = None if open_marker else HEADING.match(line)
        if heading:
            sections.append((heading.group(2), []))
        else:
            sections[-1][1].append(line)
    found: list[Chunk] = []
    for index, (heading, body) in enumerate(sections):
        parts = split_parts(body)
        for part, lines in enumerate(parts, start=1):
            joined = "\n".join(lines)
            if not has_text(joined):
                continue
            place = f"section: {heading}" + (f", part {part}" if len(parts) > 1 else "")
            tokens = tuple(tokens_of(heading + " " + joined))
            found.append(Chunk(source_id, file["name"], place, (index, part), joined, tokens))
    return found


def split_parts(lines: list[str]) -> list[list[str]]:
    """Whole lines, grouped so that a part stays under the cap. A single long line is never cut."""
    parts: list[list[str]] = [[]]
    size = 0
    for line in lines:
        if parts[-1] and size + len(line) > PART:
            parts.append([])
            size = 0
        parts[-1].append(line)
        size += len(line) + 1
    return parts


def search(library: Library, query: str, limit: int = 5, source: str | None = None) -> Result:
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_RESULTS:
        raise PlaybookError(f"--limit must be a whole number from 1 to {MAX_RESULTS}.")
    ids = [s.id for s in library.sources]
    if source is not None and source not in ids:
        raise unknown_source(source, ids)
    cut = cut_query(query)
    words = query_words(cut)
    if not words:
        raise PlaybookError(
            "The query has no usable word. Use words of three letters or more, or a short "
            "technical word with a digit such as s3."
        )
    pool = [c for c in library.chunks if source is None or c.source_id == source]
    present = {c.source_id for c in pool}
    searched = tuple(s for s in library.sources if s.id in present)
    need = len(words) if len(words) <= 3 else math.ceil(len(words) * 3 / 5)
    scores = score(pool, words)
    wanted = set(words)
    ranked = sorted(
        (c for c in pool if len(wanted & set(c.tokens)) >= need),
        key=lambda c: (-round(scores[id(c)], 9), c.source_id, c.file, c.order),
    )[:limit]
    hits = []
    for rank, chunk in enumerate(ranked, start=1):
        shown_text = excerpt(chunk.text, wanted)
        present = set(tokens_of(shown_text))
        missing = tuple(w for w in words if w not in present)
        title_only = len(missing) == len(words)
        hits.append(
            Hit(
                rank,
                chunk.source_id,
                chunk.file,
                chunk.place,
                shown_text,
                scores[id(chunk)],
                missing,
                title_only,
            )
        )
    seen: list[str] = []
    for hit in hits:
        if hit.source_id not in seen:
            seen.append(hit.source_id)
    credits = tuple(s for i in seen for s in library.sources if s.id == i)
    return Result(
        cut, tuple(words), searched, tuple(hits), credits, library.manifest_sha256, cut != query
    )


def cut_query(query: str) -> str:
    if len(query) <= QUERY_LIMIT:
        return query
    cut = query[:QUERY_LIMIT]
    if not query[QUERY_LIMIT].isspace() and " " in cut:
        cut = cut.rsplit(" ", 1)[0]
    return cut


def score(pool: list[Chunk], words: list[str]) -> dict[int, float]:
    """BM25 of each chunk for the query words, by the chunk's identity."""
    total = len(pool)
    average = sum(len(c.tokens) for c in pool) / total if total else 0.0
    frequency = {w: sum(1 for c in pool if w in set(c.tokens)) for w in words}
    scores: dict[int, float] = {}
    for chunk in pool:
        counts = Counter(chunk.tokens)
        value = 0.0
        for word in words:
            tf = counts.get(word, 0)
            if not tf:
                continue
            idf = math.log(1 + (total - frequency[word] + 0.5) / (frequency[word] + 0.5))
            length = 1 - B + B * len(chunk.tokens) / average
            value += idf * tf * (K1 + 1) / (tf + K1 * length)
        scores[id(chunk)] = value
    return scores


def excerpt(text: str, words: set[str]) -> str:
    """A whole-word window of at most 600 characters, centred on the first query word found, with
    a mark at each cut edge."""
    flat = " ".join(text.split())
    if len(flat) <= EXCERPT:
        return flat
    centre = 0
    for found in re.finditer(r"[^\W_]+", flat):
        if fold(found.group(0)) in words:
            centre = found.start()
            break
    begin = max(0, centre - EXCERPT // 2)
    end = min(len(flat), begin + EXCERPT)
    begin = max(0, end - EXCERPT)
    if begin > 0:
        space = flat.find(" ", begin, end)
        begin = space + 1 if space != -1 else begin
    if end < len(flat):
        space = flat.rfind(" ", begin, end)
        end = space if space > begin else end
    return ("..." if begin > 0 else "") + flat[begin:end] + ("..." if end < len(flat) else "")


def render_text(result: Result) -> str:
    names = "; ".join(s.name for s in result.searched)
    query = result.query[:QUERY_SHOWN] + ("..." if len(result.query) > QUERY_SHOWN else "")
    lines = [
        f"Playbook search for: '{query}'",
        f"Sources searched: {names}",
        f"Words used: {', '.join(result.words)}",
    ]
    if result.query_cut:
        lines.append(f"The query was cut at {QUERY_LIMIT} characters.")
    lines.append("")
    if not result.results:
        lines.append(
            "No passage matches. This matches whole words only, with no stemming, so a different "
            "wording may find one. A query of up to three words needs every word on one page or "
            "section, and a longer one needs three fifths of its words. No match does not mean no "
            "playbook exists."
        )
        return finish(lines)
    for hit in result.results:
        source = next(s for s in result.credits if s.id == hit.source_id)
        if hit.title_only:
            note = "(matched on the sheet title) "
        elif hit.missing:
            note = f"(words not in this excerpt: {', '.join(hit.missing)}) "
        else:
            note = ""
        lines += [
            f"{hit.rank}. {source.name}  {hit.file}  {hit.place}",
            f"   {note}{hit.excerpt}",
            "",
        ]
    lines.append("Credits")
    for source in result.credits:
        lines.append(
            f"  {source.name}: {source.credit} Licence: {source.licence} ({source.licence_url}). "
            f"{source.change_notice} Source: {source.url} ({source.version})."
        )
    return finish(lines)


def finish(lines: list[str]) -> str:
    return "\n".join(plain(line) for line in lines) + "\n"


def check(root: Path | None = None) -> list[str]:
    """Every problem in the committed library: nothing is raised, so one run reports them all. A
    file passes only if `load` would accept it too."""
    root = ROOT if root is None else root
    try:
        manifest, _ = read_manifest(root)
    except PlaybookError as error:
        return [str(error)]
    problems: list[str] = []
    listed: set[str] = set()
    for raw in manifest["sources"]:
        name = shown(raw["id"])
        licence = base_of(root) / "licences" / f"{raw['id']}.txt"
        if not readable_licence(licence):
            problems.append(
                f"The source {name} has no readable licence file at data/playbooks/licences/."
            )
        found = 0
        for file in raw["files"]:
            listed.add(file["text"])
            try:
                text = text_of(root, file)
                found += len(chunks_of(raw["id"], file, text))
            except PlaybookError as error:
                problems.append(str(error))
                continue
            problems += marking_problems(raw["marking"], file, text)
        if not found:
            problems.append(f"The source {name} has no passages to search.")
    folder = base_of(root) / "text"
    for path in sorted(folder.rglob("*")) if folder.is_dir() else []:
        relative = path.relative_to(folder).as_posix()
        if path.is_file() and relative not in listed:
            problems.append(f"The text file {shown(relative)} is not in the manifest.")
    return problems


def readable_licence(path: Path) -> bool:
    try:
        return bool(path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return False


def marking_problems(marking: str | None, file: dict[str, Any], text: str) -> list[str]:
    """Every page of a marked source says so, except the pages the manifest lists with a reason."""
    if not marking or file["kind"] != "pdf":
        return []
    unmarked = {n for group in file["unmarked_pages"] for n in group["pages"]}
    pages = text.split("\f")[: file["pages"]]
    return [
        f"{shown(file['name'])} page {number} does not say {shown(marking, 60)}."
        for number, page in enumerate(pages, start=1)
        if marking not in page and number not in unmarked
    ]


def run_playbook(query: str, source: str | None, limit: int) -> Result:
    return search(load(ROOT, only=source), query, limit, source)

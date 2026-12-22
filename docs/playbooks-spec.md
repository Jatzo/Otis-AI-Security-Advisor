# Playbook search: spec

Decision and stop date: [ADR 0024](adr/0024-add-a-cited-playbook-search-and-never-answer-from-memory.md). This is the design I build from, and I amend it in place when review finds a fault in it. A fresh reviewer's critique of the first draft changed most of it, and the list of what changed is at the end.

## What it is
`python -m advisor.triage playbook [--source ID] [--limit N] [--json] -- QUERY`

Keyword search over a small set of public incident response playbooks. It prints the best passages in the source's own words, each with its source, its place in the file, and the licence and credit that source requires. It calls no model and no network, writes nothing, and adds no dependency.

## Data
- `data/playbooks/manifest.json`, committed. For each source: an id, a name, the address it came from, its version (a commit or a publication), its licence name and address, the credit line to print, the date fetched, the extraction mode and the `pdftotext` version, and for each file its name, size and SHA-256, the path, SHA-256 and page count of its extracted text, any pages left out of the index with the reason, and any pages the marking check should not expect it on, with the reason (CISA's Appendix A page carries no marking in its extracted text).
- `data/playbooks/text/<source>/`, committed. A PDF becomes text with `pdftotext -enc UTF-8`, in reading order and not `-layout`, one page per form feed. Markdown is kept as it is. Only files listed in the manifest are used. The AWS list names the ten main playbooks, the four GuardDuty ones and the five AgentCore ones, and leaves out its SQL files, its templates, its guides and its AI-agent playbooks.
- `data/playbooks/licences/<source>.txt`, committed: the grant as the source states it. For IRM that is the sentence in its README, for CISA its disclaimer word for word, for NIST its copyright notice word for word, and for AWS its README and CONTRIBUTING statements and a link to the CC BY-SA 4.0 text. These add to [`data/ATTRIBUTION.md`](../data/ATTRIBUTION.md), which already carries the "changes made" convention, and do not replace it.
- `data/playbooks/raw/`, git-ignored, with a test that `git check-ignore` says so.
- `.gitattributes` marks `data/playbooks/**` as `-text`, so a hash taken on Windows matches the checkout on CI. Files are read and hashed as bytes and decoded as strict UTF-8.
- `scripts/make_playbooks.py` reads `raw/` and writes the text and the manifest hashes. `--check` reads only committed files, and it is what CI runs: it verifies every text file against its hash and page count, flags a text file the manifest does not list, confines every path to `data/playbooks/text`, checks that every IRM page says TLP:CLEAR and every CISA page says TLP:WHITE, and checks each source has a licence file and a credit line.
- The MIT licence of the repository does not cover `data/playbooks/text/`, and `ATTRIBUTION.md` says so. The AWS text is under CC BY-SA 4.0 and sits in its own folder. ShareAlike reaches that text and anything adapted from it, which includes the chunks, the excerpts and any question file that quotes it. It does not reach the code or the other three sources.

## What is indexed
- A page is a chunk for a PDF, cited as "PDF page N" (a NIST page 1 of the PDF is not printed page 1). A markdown file is split at its headings, ignoring any line inside a code fence, so a shell comment is never taken for a heading. A section over 1,500 characters is split at line boundaries into numbered parts, cited as "section: Heading, part 2". Excerpts cite only what the file holds.
- Pages the manifest lists as left out are not indexed: for each IRM sheet its cover, abstract and steps pages (1 to 3), and for CISA and NIST their front matter and contents. They stay in the committed text.
- A line that repeats on more than half the pages of a file (a running header or footer) is removed from the indexed and printed text. The IRM sheet title is kept as a header on each of its pages, so "ransomware" finds the sheet.
- A chunk with no letters or digits is dropped. A source that yields no chunks is an error.

## Search
- Words are lower-cased, accents folded, and split on anything but letters and digits. A word of three or more letters, or of two or more characters with a digit in it (`s3`, `c2`, `2fa`), is a query word, so a two-letter word without a digit (`it`, `us`, `no`) is ignored, and I say so as a limit. The stop words are `a an the and or of to in on for with what how do does did i my we our is are was were be should can when if from that this about by at as`, and `not` and `all` are deliberately not on the list. The list is part of this spec and of the frozen result. The query is cut on a word boundary at 200 characters.
- Matching is exact on words, with no stemming, and I say so in the output when nothing matches. A chunk is a candidate only if it holds every query word when there are three or fewer, and at least three fifths of them, rounded up, when there are more.
- Ranking is BM25 computed in Python over the indexed chunks with the usual constants, so the counting of "words matched" and the scoring use one tokeniser. Ties break by source, file, then the number of the page or part, numerically.
- `--limit` is an integer from 1 to 10, default 5, and anything else is a usage error. `--source` limits the search to one id, and only the files of the sources searched are checked and loaded.
- If nothing matches, the answer says so, names the sources searched, and says that no match does not mean no playbook exists, and that it matches whole words only. It exits 0.

## Output
A header with the escaped query (cut at 80 characters) and the sources searched. Then each result: rank, source name, file, place, and an excerpt of at most 600 characters, a whole-word window cut at line boundaries and centred on the first query word found, with `...` at each cut edge (the window is cut on word boundaries, and a long line is cut inside the line because the extracted PDF text is mostly long lines). Then one line per source that appeared: its credit, its licence with address, and the notice "Text extracted from the PDF, layout and images removed, excerpts shortened" (for markdown, "excerpts shortened"). No source's logo, seal or name is used to suggest it endorses this. Every printed value goes through `plain()`. The JSON is built from one result object with `schema_version`, the query, the sources searched, the results, the credits, the manifest's SHA-256 and the stop-word list.

The text is third party and may tell the reader to do things. It is printed as text and never followed.

## Refusals
Exit 2, one plain line, nothing on stdout: a missing or unreadable manifest, a manifest missing a key or holding an unknown one, a path outside `data/playbooks/text`, a text file that is missing or whose hash or page count differs (naming it), a source with no chunks, a query with no usable word, an unknown `--source` (listing the ids, escaped and cut), a bad `--limit`. A closed pipe exits 1. Its own error class is in the CLI's known list, so a damaged manifest is a message and not a traceback.

## Tests first
- A fixture set built in `tmp_path`: PDF-style text with form feeds and a repeated footer, and a markdown file with a code fence holding a `#` line and a table with no blank lines. Page and section citations, numeric order, the long-section split, the three-fifths rule, the all-words rule for short queries, `s3` and `c2` accepted, accents folded, ties, `--source`, `--limit` bounds, no match, one credit line per source, and the JSON equal to the result object.
- Boilerplate: left-out pages never appear, a repeated footer is removed, the title header lets a query find a page that lacks the word, and over canned queries no top-five result is a left-out page.
- Hostile text in an excerpt, a source name, a file name and the query (control characters, a line that says to ignore previous instructions), shown escaped and never acted on. A query that starts with a dash, and one holding `OR`, `NEAR` and quotes.
- Integrity: missing manifest, a missing key, an unknown key, a path such as `../../.env` or an absolute one, a text file edited after hashing, a missing text file, a page count that drifted, a stray text file, a source with no chunks, a bad file in an unsearched source not blocking `--source`, CRLF in a text file, invalid UTF-8.
- `make_playbooks.py --check` on the committed data and on a fixture with one byte changed, and the TLP page check on a fixture page that lacks its marking.
- `git check-ignore data/playbooks/raw/x` succeeds, and every source in the manifest has a licence file, a credit line and a "changes made" notice.

## Not in this step
A model summarising passages, dense or hybrid search, stemming, other sources, fetching or refreshing sources from the command, and writing "what to do" steps of my own. Nothing here claims the right playbook comes back: that is what the frozen question set measures.

## Done when
The command runs on the committed data and its real output is saved; the tests pass in CI; and a set of questions is written down and frozen before I score it. Each in-scope question lists the passages that would be a right answer, as a set because the sources overlap, and passes if one is in the top three. At least five questions are deliberately out of scope and must return no match. The frozen file records the manifest hash and the stop-word list. It is scored once and the result is written up with its misses.

## What the first critique changed
Boilerplate pages would have won the ranking, so left-out pages, repeated lines and a title header were added. `-layout` interleaved two-column pages, so extraction is in reading order and its mode is recorded. The "half the words" rule let a one-word overlap through, so short queries need every word. Excerpts now centre on the match. The licence section grew: the IRM grant, CISA's wording kept as it is, NIST's notice kept as it is, the AWS statements, a change notice, and no endorsement. `.gitignore` and `.gitattributes` were added because the raw folder was not ignored and Windows line endings would have broken the hashes. The markdown splitter ignores code fences and the AWS files are listed. The query rules, tie order, limit bounds and path checks were pinned down, and BM25 moved into Python so one tokeniser serves both counting and scoring.

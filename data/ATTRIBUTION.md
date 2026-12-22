# Where the data comes from

The data was fetched on 1 November 2026 (snapshot `2d04b933ea7b`, KEV catalogue `2026.10.30`). This file covers the sample in `data/sample/` and anything built from the full snapshot: the store, the passages Otis retrieves and the answers it shows.

## GitHub Advisory Database (`osv/`)

Licence: Creative Commons Attribution 4.0 (CC BY 4.0), https://creativecommons.org/licenses/by/4.0/.
Source: https://github.com/github/advisory-database, fetched through the OSV.dev API.

Changes made: each record is saved as its own file with sorted keys and indentation. No value is edited. Advisories GitHub has withdrawn are not in the snapshot, because OSV.dev leaves them out.

## National Vulnerability Database (`nvd/`)

Source: NIST National Vulnerability Database, NVD API 2.0.
NIST publications are in the public domain. NVD asks services that use its data to show this notice:

This product uses data from the NVD API but is not endorsed or certified by the NVD.

Changes made: each CVE is saved as its own file with sorted keys and indentation. A CVE that NVD does not hold is saved as an empty record marked `notInNvd`, so the gap shows.

## CISA Known Exploited Vulnerabilities catalogue (`kev/`)

Source: https://www.cisa.gov/known-exploited-vulnerabilities-catalog.
Licence: CC0 1.0 Universal, from CISA's licence file for the catalogue. No attribution is required. This project does not use the CISA logo or the DHS Seal, and CISA does not endorse it.

Changes made: in the sample, the catalogue is cut down to the entries for the sampled CVEs, and its `count` is set to match. The full catalogue is not committed.

## The demo page (`docs/demo/`)

The replay page publishes two files built from the snapshot. `data.json` holds each record the model was shown as a header and a short excerpt. `corpus.json` is the text the live search runs on: each record's ID, source, header and full body, with a link. The GitHub advisory text in both is CC BY 4.0 with the changes above, and NVD and CISA text carries the notices above.

Changes made to the text: in both files, email addresses are replaced by `[email removed]`. In `corpus.json` only, example passwords, keys and tokens in advisory code are replaced by `[example value removed]` (the rules are in `scripts/build_search_index.py`). The page footer describes the search file in the same terms.

## Why these advisories are in the sample

`chosen.json` lists the rule that picked each advisory. Each rule names a case the system has to handle.

## Release lists (`releases/`)

Fetched on 5 November 2026 from the PyPI JSON API, the npm registry and Maven Central's `maven-metadata.xml`, for the 18 corpus packages. Only the version numbers are kept, with the source address and the fetch date. They are used by the ingest check ([docs/ingest-check.md](../docs/ingest-check.md)) and are not part of the snapshot.

## Incident response playbooks (`playbooks/`)

Four public playbook sets, kept as plain text so the `playbook` command can search them and cite a page or section. The raw PDFs and repositories are not committed. `manifest.json` records each source's address, version, licence, credit, the SHA-256 of each file and of the text taken from it, and `licences/` keeps each source's own grant.

- **CERT Societe Generale, Incident Response Methodologies (IRM-2022)**, with the collaboration of CERT aDvens. Creative Commons Attribution 3.0 Unported, https://creativecommons.org/licenses/by/3.0/. Source: https://github.com/certsocietegenerale/IRM.
- **CISA, Federal Government Cybersecurity Incident and Vulnerability Response Playbooks** (November 2021). The document is marked TLP:WHITE and says it may be distributed without restriction, subject to standard copyright rules. It states no licence. My reading is that it is a US federal government work, and that is my reading. This project does not use the CISA logo or the DHS Seal, and CISA does not endorse it.
- **NIST SP 800-61 Rev. 3**, Incident Response Recommendations and Considerations for Cybersecurity Risk Management (April 2025). Its own notice says it is not subject to copyright in the United States and that NIST would appreciate attribution. NIST does not endorse this project.
- **AWS incident response playbooks** (aws-samples, not official AWS documentation). The README and CONTRIBUTING say the documentation is Creative Commons Attribution-ShareAlike 4.0 International and the sample code is MIT-0, while the repository's one licence file is MIT-0 and the file the README names for the code is missing. I read the documentation under the stricter licence, https://creativecommons.org/licenses/by-sa/4.0/. ShareAlike reaches this text and anything adapted from it, which includes the chunks and excerpts, and it does not reach the code or the other sources.

Changes made: text extracted from each PDF in reading order with the layout and images removed, and a markdown file kept as published. What the command shows drops repeated running headers and footers, joins line breaks and shortens excerpts. The cover, abstract and contents pages are kept in the text and left out of the search index.

**The repository's MIT licence does not cover `data/playbooks/text/`.** Each source's own terms apply to its text.

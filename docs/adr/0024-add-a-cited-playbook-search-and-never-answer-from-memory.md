# 0024: Add a cited playbook search and never answer from memory

- Status: accepted
- Date: 2026-12-22

## Context
Triage tells me which known vulnerabilities to deal with first. It does not tell me what to do when something is already going wrong: a ransomware infection, a phishing mail, a leaked key. Public playbooks cover that well, and I would rather point at them than write my own. The risk is a tool that sounds sure and is wrong, so I want every answer to be a passage from a named source, with its page or section, or an honest "nothing here covers that".

[ADR 0021](0021-reopen-the-project-for-depth-and-add-patch-triage.md) set the triage round to end on 31 January 2027. This is a separate piece of work with its own end date.

## Decision
Add a `playbook` command to the triage tool. It searches a small set of public incident response playbooks with plain keyword search and prints the best passages with their source, page or section, licence and credit.
- **A stop date.** The work ends on 28 February 2027, or when the spec's done-when is met, whichever comes first. Whatever is not done is named in a closing ADR, as 0019 did.
- **No model and no network at run time.** It is keyword search over text kept in the repository. A model summarising the passages is a later decision and costs money.
- **Four sources to start.** CERT Societe Generale's Incident Response Methodologies (CC BY 3.0, stated in the repository README, with the sheets themselves marked TLP:CLEAR), the CISA incident and vulnerability response playbooks (marked TLP:WHITE, and I read it as a US government work, which is my reading and not something the PDF says), NIST SP 800-61 Rev. 3 (its own notice says not subject to copyright in the United States and asks for attribution), and the AWS incident response playbooks. The AWS repository contradicts itself on its licence: its README and CONTRIBUTING say CC BY-SA 4.0 for the documentation and MIT-0 for code, the licence file it points to for the code does not exist, and the one licence file it carries is MIT-0. I read it the stricter way, as CC BY-SA 4.0 for the documentation, and keep it in its own folder with its own licence notice. Each source's grant is kept in the repository as the source states it, and the CISA disclaimer and NIST notice are kept word for word.
- **Raw files stay out of git.** The PDFs and the cloned repositories go in a git-ignored folder. What is committed is a manifest (source, address, commit or version, SHA-256, licence, date fetched) and the extracted text, with the hash of the file each text came from. Text is extracted with `pdftotext` in reading order (the layout mode interleaves two-column pages), so there is no new dependency, and CI reads only the committed text. The check CI runs proves the manifest and the text agree. It does not prove the text came from the PDF, because both change in one commit.
- **Nothing is invented.** Output is the source's own words, cut to a short excerpt, with the place it came from. If no passage scores, the answer says so and names the sources searched. Third-party text is shown with control characters escaped, never executed or followed.
- **A done-when.** A small set of questions with the passages that should come back, written down and frozen before I score it, scored once.
- **Nothing frozen changes.** The evals, saved answers, red team and retrieval code stay as they are. New code lives under `src/advisor/triage/`, and it scores with its own small BM25, so one tokeniser serves both the counting of matched words and the ranking.

## Alternatives not taken
- **Let a model answer from the playbooks.** It would read better and could drift from the source, and I could not replay an answer. Deferred.
- **Collect many more repositories.** Breadth is cheap to claim and costs a licence check each. Four sources I read and checked are worth more than twenty I did not.
- **Treat the AWS documentation as MIT-0.** That is the looser reading and the repository supports it, but its own README says otherwise. I took the stricter one and will revisit if the upstream issue is resolved.
- **Commit the PDFs.** About eight megabytes of binary for no gain over a hash and the text.
- **Add a PDF library.** `pdftotext` already does the job, and extraction runs only when I refresh the sources.

## Consequences
- **The text is a copy of other people's work,** so each source's credit, licence and a notice of what I changed (text extracted from the PDF, layout and images removed, excerpts shortened) appear in every answer that uses it, and the licence files sit beside the text. The repository's MIT licence does not cover `data/playbooks/text/`, and `data/ATTRIBUTION.md` says so.
- **ShareAlike reaches the AWS text and anything adapted from it,** the chunks, the excerpts and any question file that quotes it. It does not reach my code or the other three sources, and printed output that mixes sources credits each one.
- **A hash mismatch is an error.** If the committed text no longer matches its manifest, the command refuses and says which file.
- **Keyword search will miss paraphrases.** "My files are encrypted" must share words with a passage to find it. I would rather show that gap in the questions I score than hide it behind a model.
- **The AWS sheets are cloud specific,** and the command says which source each passage comes from, so a reader can tell.

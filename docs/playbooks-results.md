# Playbook search: the frozen question set and its result

## In short
I wrote 22 questions, froze them, and scored them once on 23 December 2026. Of the 15 questions the playbooks should answer, 9 found a right passage in the top three and 6 did not. Of the 7 questions they should not answer, all 7 returned nothing. Every miss has the same cause. The right passage shared too few whole words with my question, so the search either returned nothing or returned the wrong page.

I would not quote 9 of 15 as a rate. I wrote the questions and the answers, there are only 15, and 5 of the 9 passes rest on a lenient test (below).

## How it was set up
- The questions are in [`eval-playbooks/questions.json`](../eval-playbooks/questions.json). They were committed in 1bbdacc and tagged `eval-freeze-playbooks-v1` before anything was scored. The file records the manifest hash (`c029bc6f1c26...`) and the stop-word list, and the scorer refuses to run if either differs.
- I picked the right passages by reading the source text with grep, not by running the search. A fresh reviewer read the draft before the freeze. On its advice I widened three gold lists (q06, q09, q14), reworded q13 because it used a file's own title words, and swapped one trivial out-of-scope question for two harder ones. q04 and q11 still use words from their sheets' titles, so they are the easiest of the 15.
- An in-scope question passes if a right passage is in the top three. A right answer is either a whole file (any indexed page of it counts) or named pages. An out-of-scope question passes only if the search returns nothing.
- [`scripts/score_playbooks.py`](../scripts/score_playbooks.py) refuses to run unless the question file, the search code and the scorer are the ones in the tag. It refuses a second run and writes nothing if it fails part way. The result is [`eval-playbooks/results/run.json`](../eval-playbooks/results/run.json). It also holds the first right rank up to ten, so a miss that would have passed at rank 4 shows as such.
- The search was the one I had already built and left alone: whole words, no stemming, BM25, and a passage must hold every query word when there are three or fewer, or three fifths of them when there are more.

## The result
| # | Question (shortened) | Result | Rank | What came first when it was not the answer |
|---|---|---|---|---|
| q01 | ransomware encrypts our file servers | pass | 2 | IRM 3, Unix and Linux intrusion, page 4 |
| q02 | phishing email staff already clicked | miss | none | nothing returned |
| q03 | contain a denial of service attack | pass | 1 | |
| q04 | AWS access key committed to a public repository | pass | 2 | AWS AgentCore identity compromise |
| q05 | phases of the incident response life cycle | pass | 1 | |
| q06 | which vulnerabilities to patch first | pass | 1 | |
| q07 | someone impersonated our finance director | miss | none | nothing returned |
| q08 | employee copying customer data before leaving | miss | none | AWS personal data breach, escalation section |
| q09 | how quickly to tell CISA about a major incident | pass | 1 | |
| q10 | our public website has been defaced | pass | 2 | IRM 14, scam, page 8 |
| q11 | privileged container in our Kubernetes cluster | miss | none | nothing returned |
| q12 | a supplier we depend on has been breached | miss | none | IRM 2, Windows intrusion, page 9 |
| q13 | temporary role credentials used from an unknown IP address | pass | 1 | |
| q14 | what a lessons learned meeting should cover | pass | 3 | IRM 20 red team page 9, then AWS personal data breach |
| q15 | blackmailed, threatened with publishing stolen data | miss | none | nothing returned |
| q16 to q22 | bread, Log4j CVE, BGP, pod autoscaling, Splunk tuning, Azure AD password spraying, a YARA rule | all pass | | nothing returned |

In scope: 5 passes at rank 1, 3 at rank 2, 1 at rank 3, and 6 misses (4 returned nothing, 2 returned one wrong passage). Out of scope: 7 of 7 returned nothing.

## The six misses
In every one the best right passage held some of my words but fewer than the rule needs. "Needed" is the number of words the rule asks a passage to hold. The words that are not stop words all count, so filler such as "have", "already", "before" and "someone" raises the bar.

| # | Query words | Needed | Best right passage held | Words it lacked |
|---|---|---|---|---|
| q02 | 7 | 5 | 3 (IRM 16, page 6) | already, clicked, deal, staff |
| q07 | 7 | 5 | 3 (IRM 22, page 5) | asked, director, impersonated, someone |
| q08 | 8 | 5 | 4 (AWS insider threat, overview) | account, copying, customer, leaving |
| q11 | 7 | 5 | 4 (AWS privileged container, overview) | create, not, running |
| q12 | 5 | 3 | 2 (IRM 19, page 9) | breached, depend, supplier |
| q15 | 6 | 4 | 3 (IRM 8, page 6) | publish, someone, stolen |

q11 and q08 missed by one word. I did not read the misses as vocabulary the sheets lack. I only know the best page for each right answer, not that no page holds the word.

## What passed, and how well
- The right passage was first in 5 of the 9 passes. In the other 4 something else came first: a Unix intrusion page ahead of the ransomware sheet, an AWS agent identity playbook ahead of the credential one, the scam sheet ahead of the defacement sheet, and two unrelated pages ahead of NIST on lessons learned.
- 5 of the 9 passes rest on a whole-file answer (q01, q03, q04, q10, q13). The other 4 (q05, q06, q09, q14) matched a named page, which is the stricter test.
- No gold gaps. q08 and q12 each returned one passage that was not on my list. I read both: one is the escalation section of the AWS personal data breach playbook (regulatory deadlines), the other is the recovery objective of the Windows intrusion sheet. Neither answers the question, so they count as misses.

## What the out-of-scope result does and does not show
All 7 returned nothing, including the Kubernetes autoscaling and Splunk questions, which share words with the corpus. But the rule that kept them empty is the one that made 4 of my misses empty. It is one setting. Seven questions cannot tell me the false-match rate is low, and none of them was close to an on-topic question.

## What I would not trust
- **9 of 15 as a rate.** With 15 questions a 95% Wilson interval for 9 passes runs from about 36% to 80%.
- **The answers.** I wrote both the questions and the right passages, and I wrote the questions the way a person would ask, not the way the sheets are titled. I did not test whether a question in a sheet's own words does better.
- **The whole-file passes.** A whole-file answer accepts any page of a sheet, which is easier than finding the useful page.
- **Rank 2 and 3 as good.** In 4 passes a wrong passage came first.

## What I did not do
I changed nothing in the search. Widening the stop list, lowering the share of words needed, or adding stemming would rescue some of these misses, and each would be tuning on the questions I have just scored. If I try one, it goes in a separate step, is marked as after the fact, and is scored on a new question set, not on this one. Nothing here cost money: the search runs on committed text with no model and no network. The work ended with this score ([ADR 0025](adr/0025-close-the-triage-and-playbook-rounds-and-name-what-they-did-not-do.md)).

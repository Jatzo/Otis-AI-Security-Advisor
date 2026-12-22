"""Build the committed playbook text and manifest from the downloaded files, or check them.

    python scripts/make_playbooks.py          # needs data/playbooks/raw/ and pdftotext
    python scripts/make_playbooks.py --check  # reads only committed files, and is what CI runs

The raw folder is git-ignored. It holds the PDFs and markdown as each source published them:
    raw/irm/EN/IRM-*.pdf   raw/cisa/*.pdf   raw/nist/*.pdf   raw/aws/playbooks/**.md

Building writes `text/<source>/<file>.txt` and `manifest.json`. A PDF is read with
`pdftotext -enc UTF-8` in reading order, because its layout mode puts the two columns of a page on
one line. The licence files in `licences/` are written by hand from each source's own wording and
are not touched here. The check proves the manifest and the text agree. It does not prove the text
came from the PDF, because both change in one commit.
"""

import argparse
import hashlib
import json
import re
import shutil
import subprocess  # noqa: S404
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from advisor.triage import playbooks  # noqa: E402

BASE = ROOT / "data" / "playbooks"
RAW = BASE / "raw"
TEXT = BASE / "text"
FETCHED = "2026-12-22"
PDF_NOTICE = (
    "Text extracted from the PDF with layout and images removed. Repeated running headers and "
    "footers are dropped from what is shown, line breaks are joined, and excerpts are shortened."
)
MD_NOTICE = "Line breaks are joined and excerpts are shortened."
AWS_MAIN = [
    "IRP-CredCompromise",
    "IRP-DataAccess",
    "IRP-DoS",
    "IRP-FederatedAccessAbuse",
    "IRP-IdentityCenterCompromise",
    "IRP-InsiderThreat",
    "IRP-PersonalDataBreach",
    "IRP-Ransomware",
    "IRP-STSTokenAbuse",
    "IRP-SatelliteOperations",
]
AWS_GUARDDUTY = [
    "EKS Findings/IRP-GD-PrivilegeEscalation-Kubernetes_PrivilegedContainer",
    "EKS Findings/IRP-GD-SuccessfulAnonymousAccess-Kubernetes",
    "IAM Findings/IAMAnomolousBehavior-Impact",
    "Malware Findings/EC2MalwareFindings",
]
AWS_AGENTCORE = [
    "IRP-AgentCoreAgentIntegrity",
    "IRP-AgentCoreAuthorizationBypass",
    "IRP-AgentCoreIdentityCompromise",
    "IRP-AgentCoreObservabilityTampering",
    "IRP-AgentCoreToolAbuse",
]


WRITTEN: set[Path] = set()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tool_version() -> str:
    found = shutil.which("pdftotext")
    if not found:
        return "pdftotext not found"
    done = subprocess.run([found, "-v"], capture_output=True, text=True, check=False)  # noqa: S603
    return (done.stderr or done.stdout).splitlines()[0].strip()


def extract(pdf: Path) -> bytes:
    found = shutil.which("pdftotext")
    if not found:
        raise SystemExit("pdftotext is needed to build the text. Install poppler or xpdf.")
    done = subprocess.run(  # noqa: S603
        [found, "-enc", "UTF-8", str(pdf), "-"], capture_output=True, check=True
    )
    return done.stdout.replace(b"\r\n", b"\n")


def irm_title(name: str) -> str:
    match = re.match(r"IRM-(\d+)-(.*)\.pdf$", name)
    if not match:
        raise SystemExit(f"Unexpected IRM file name {name}")
    return f"IRM #{match.group(1)} {match.group(2).replace('_', ' ').replace('-', ' ').upper()}"


def file_entry(
    source: str,
    raw: Path,
    kind: str,
    title: str,
    skip: list[int],
    reason: str,
    unmarked: tuple[list[int], str] | None = None,
) -> dict[str, object]:
    data = raw.read_bytes()
    if kind == "pdf":
        text = extract(raw)
        out = TEXT / source / (raw.stem + ".txt")
        pages = text.count(b"\f")
    else:
        text = data.replace(b"\r\n", b"\n")
        out = TEXT / source / raw.name
        pages = 0
    if out in WRITTEN:
        raise SystemExit(f"Two source files would write the same text file: {out}")
    WRITTEN.add(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(text)
    return {
        "name": raw.name,
        "kind": kind,
        "title": title,
        "sha256": sha256(data),
        "bytes": len(data),
        "text": out.relative_to(TEXT).as_posix(),
        "text_sha256": sha256(text),
        "pages": pages,
        "skip_pages": [{"pages": skip, "reason": reason}] if skip else [],
        "unmarked_pages": [{"pages": unmarked[0], "reason": unmarked[1]}] if unmarked else [],
    }


def build() -> None:
    if not RAW.is_dir():
        raise SystemExit(f"There is no {RAW}. Download the sources there first (see the ADR).")
    version = tool_version()
    irm_files = [
        file_entry(
            "irm",
            p,
            "pdf",
            irm_title(p.name),
            [1, 2, 3],
            "cover, abstract and the incident handling steps, the same on every sheet",
        )
        for p in sorted(
            (RAW / "irm" / "EN").glob("IRM-*.pdf"), key=lambda p: int(p.name.split("-")[1])
        )
    ]
    cisa = (
        RAW
        / "cisa"
        / "Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf"
    )
    nist = RAW / "nist" / "NIST.SP.800-61r3.pdf"
    aws_root = RAW / "aws" / "playbooks"
    aws_names = [
        *AWS_MAIN,
        *[f"Amazon GuardDuty Playbooks/{n}" for n in AWS_GUARDDUTY],
        *[f"Amazon Bedrock AgentCore Playbooks/{n}" for n in AWS_AGENTCORE],
    ]
    aws_files = []
    for name in aws_names:
        path = aws_root / f"{name}.md"
        aws_files.append(file_entry("aws", path, "md", path.stem.replace("-", " "), [], ""))
    sources = [
        {
            "id": "irm",
            "name": "CERT Societe Generale, Incident Response Methodologies (IRM-2022)",
            "url": "https://github.com/certsocietegenerale/IRM",
            "version": "commit 21a9f05d75dc0a65227224fd8b21a2e15718a442",
            "licence": "Creative Commons Attribution 3.0 Unported",
            "licence_url": "https://creativecommons.org/licenses/by/3.0/",
            "credit": "IRM author CERT Societe Generale, with the collaboration of CERT aDvens.",
            "change_notice": PDF_NOTICE,
            "extraction": "pdftotext, reading order",
            "tool": version,
            "marking": "TLP:CLEAR",
            "files": irm_files,
        },
        {
            "id": "cisa",
            "name": "CISA, Federal Government Cybersecurity Incident and Vulnerability Response Playbooks",  # noqa: E501
            "url": "https://www.cisa.gov/resources-tools/resources/federal-government-cybersecurity-incident-and-vulnerability-response-playbooks",  # noqa: E501
            "version": "publication November 2021, file as served by cisa.gov on 22 December 2026",
            "licence": "Marked TLP:WHITE: 'Subject to standard copyright rules, TLP:WHITE information may be distributed without restriction.'",  # noqa: E501
            "licence_url": "https://www.cisa.gov/tlp",
            "credit": "Cybersecurity and Infrastructure Security Agency. This project is not endorsed by CISA.",  # noqa: E501
            "change_notice": PDF_NOTICE,
            "extraction": "pdftotext, reading order",
            "tool": version,
            "marking": "TLP:WHITE",
            "files": [
                file_entry(
                    "cisa",
                    cisa,
                    "pdf",
                    "CISA Incident and Vulnerability Response Playbooks",
                    [1, 2],
                    "cover and contents",
                    (
                        [25],
                        "the page's extracted text carries no marking in any extraction "
                        "mode; the document's disclaimer marks the whole document TLP:WHITE",
                    ),
                )
            ],
        },
        {
            "id": "nist",
            "name": "NIST SP 800-61 Rev. 3, Incident Response Recommendations and Considerations",
            "url": "https://doi.org/10.6028/NIST.SP.800-61r3",
            "version": "April 2025",
            "licence": "Not subject to copyright in the United States (the publication's own notice)",  # noqa: E501
            "licence_url": "https://csrc.nist.gov/publications/detail/sp/800-61/rev-3/final",
            "credit": "Nelson A, Rekhi S, Souppaya M, Scarfone K (2025), National Institute of Standards and Technology. Attribution is appreciated by NIST. This project is not endorsed by NIST.",  # noqa: E501
            "change_notice": PDF_NOTICE,
            "extraction": "pdftotext, reading order",
            "tool": version,
            "marking": None,
            "files": [
                file_entry(
                    "nist",
                    nist,
                    "pdf",
                    "NIST SP 800-61 Rev. 3",
                    list(range(1, 9)),
                    "cover, notices, abstract and contents",
                )
            ],
        },
        {
            "id": "aws",
            "name": "AWS incident response playbooks (aws-samples, not official AWS documentation)",
            "url": "https://github.com/aws-samples/aws-incident-response-playbooks",
            "version": "commit 6e2341d988cf696cf203b34cc1711e06ed127b51",
            "licence": "Creative Commons Attribution-ShareAlike 4.0 International (as the README and CONTRIBUTING state for the documentation)",  # noqa: E501
            "licence_url": "https://creativecommons.org/licenses/by-sa/4.0/",
            "credit": "Amazon.com, Inc. or its affiliates. These guides are not official AWS documentation.",  # noqa: E501
            "change_notice": MD_NOTICE,
            "extraction": "markdown as published",
            "tool": "none",
            "marking": None,
            "files": aws_files,
        },
    ]
    manifest = {"schema_version": playbooks.SCHEMA_VERSION, "fetched": FETCHED, "sources": sources}
    (BASE / "manifest.json").write_bytes(
        (json.dumps(manifest, indent=1, sort_keys=True) + "\n").encode("utf-8")
    )
    print(f"Wrote {len(WRITTEN)} text files and the manifest.")  # noqa: T201


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="verify the committed files only")
    args = parser.parse_args()
    if not args.check:
        build()
    problems = playbooks.check(ROOT)
    for problem in problems:
        print(problem, file=sys.stderr)  # noqa: T201
    if problems:
        return 1
    print("The playbook library is consistent.")  # noqa: T201
    return 0


if __name__ == "__main__":
    sys.exit(main())

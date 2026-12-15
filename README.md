# ad-attack-path-audit

Offline check of an Active Directory export for [attack paths](docs/explained/attack-path.md) and identity misconfigurations.

Authorized use only. Analyze exports from Active Directory environments you own or are explicitly authorized to assess. This tool does not collect data, authenticate, or contact a domain.

## The problem

In September 2024 the Australian Signals Directorate's ACSC, CISA, and partners published [Detecting and Mitigating Active Directory Compromises](https://www.cisa.gov/news-events/alerts/2024/09/26/asds-acsc-cisa-and-us-and-international-partners-release-guidance-detecting-and-mitigating-active). The guide describes two problems that show up again and again after a break-in: a service account whose password can be guessed offline because it has a service name attached ([Kerberoasting](docs/explained/kerberoasting.md)), and a certificate template that lets an ordinary user ask for a certificate in someone else's name ([ESC1](docs/explained/adcs.md)). This tool reads an export you already collected and lists those problems, plus the other paths into the accounts that run the domain.

## Why it matters now

The September 2024 guide asks defenders to find these conditions and fix them. A repeatable check in CI is the practical form of that request.

On 21 May 2025 Akamai disclosed [BadSuccessor](https://www.akamai.com/blog/security-research/abusing-dmsa-for-privilege-escalation-in-active-directory), a Windows Server 2025 flaw in delegated managed service accounts that let a low-privileged user take over any account in the domain. This tool does not check delegated managed service accounts. The disclosure is a demand signal: directory design keeps adding paths, and an offline review of an export you already hold still has a job.

## The gap

Live collection and a broad health catalogue answer a different question from a file you already hold. The open question is: from this export, which relationships are the [choke points](docs/explained/choke-point.md), and which Kerberos, [delegation](docs/explained/delegation.md), [ACE](docs/explained/dangerous-ace.md), [DCSync](docs/explained/dcsync.md), and certificate conditions does the file actually support, with an exit code a CI job can use.

## Where this fits

ad-attack-path-audit complements collection and broad scoring. It starts from [BloodHound JSON](docs/explained/bloodhound-json.md) or [LDIF](docs/explained/ldif.md) you already have, ranks choke points that cut paths to [Tier 0](docs/explained/tier-0.md), and writes Markdown, JSON, a [SARIF file](docs/explained/sarif.md), Mermaid, and Graphviz DOT. It does not collect data or authenticate. How the scoring works is in [How it works](docs/explained/how-it-works.md).

## Findings

Numbers below are from [VALIDATION.md](VALIDATION.md), as of 2026-12-15. On the hand-labelled generated domain `viveka.lab` the detection rate is 1.000 (35 of 35) and the false-positive rate is 0.000 (0 false positives, 24 true negatives). On the trimmed live Samba LDIF the detection rate is 1.000 (12 of 12) and the false-positive rate is 0.000 (0 false positives, 16 true negatives). Sixty-one stock ACEs are informational under [baseline stock-ad-1](docs/explained/default-ace-baseline.md) and are outside that rate.

The live report starts with `12 findings: 5 critical, 4 high, 3 medium.` The generated report starts with `35 findings: 16 critical, 13 high, 6 medium.` Copies are in [docs/live-output/](docs/live-output/) and [docs/sample-output/](docs/sample-output/).

![Measurement of the live Samba export](docs/demo/audit.gif)

## Quick start

Use Python 3.11 or newer. From this directory:

```bash
python -m pip install -e ".[dev]"
```

Expected output ends with a line like `Successfully installed ad-attack-path-audit-0.1.2` (plus the pinned libraries).

1. Score the BloodHound JSON sample against the hand-written answer key:

```bash
ad-audit measure --input samples/lab/bloodhound --labels samples/lab/expected.json --as-of 2026-12-15
```

Expected standard output:

```text
detection_rate: 1.000
false_positive_rate: 0.000
true_positives: 35
false_negatives: 0
false_positives: 0
true_negatives: 24
unexpected: 0
```

The process exits 0. A one-line authorized-use reminder is printed on standard error, not in that block.

2. Score the same directory as LDIF. The numbers must match:

```bash
ad-audit measure --input samples/lab/directory.ldif --labels samples/lab/expected.json --as-of 2026-12-15
```

Expected standard output is the same block as step 1.

3. Write a report you can read:

```bash
ad-audit audit --input samples/lab/bloodhound --output out --as-of 2026-12-15
```

Expected result: the process exits 1, because the sample contains high and critical findings, and `out/report.md` starts with `35 findings: 16 critical, 13 high, 6 medium.`

4. Score the trimmed LDIF from the live Samba domain controller. The answer key covers the planted rows. Stock default ACEs are not part of this score. The process exits 0:

```bash
ad-audit measure --input samples/live/directory.ldif --labels samples/live/expected.json --as-of 2026-12-15
```

Expected standard output:

```text
detection_rate: 1.000
false_positive_rate: 0.000
true_positives: 12
false_negatives: 0
false_positives: 0
true_negatives: 16
unexpected: 0
```

`--include-defaults` scores those 61 stock rows and the process then exits 1.

Open `report.md`. The table is sorted by how many accounts lose every path to Tier 0 if you remove that one relationship, then by severity. On the sample, row 1 is `ADCS_ESC1` on `vulnuser@viveka.lab` with 4 paths cut. Questions are in the [FAQ](docs/faq.md). When a command fails, start with [Troubleshooting](docs/troubleshooting.md). Rebuilding either export is in [Lab setup](docs/lab-setup.md).

`make verify` reruns the linters, the tests, both generated-directory measurements, and the public-sample benchmark. It fails if the 35/24 block above changes. The live numbers are locked by a test.

## Problem background

- ASD's ACSC, CISA and partners, "Detecting and Mitigating Active Directory Compromises", Sep 2024. https://www.cisa.gov/news-events/alerts/2024/09/26/asds-acsc-cisa-and-us-and-international-partners-release-guidance-detecting-and-mitigating-active
- SpecterOps, "Certified Pre-Owned: Abusing Active Directory Certificate Services". https://specterops.io/assets/resources/Certified_Pre-Owned.pdf
- MITRE ATT&CK, Steal or Forge Kerberos Tickets: Kerberoasting (T1558.003). https://attack.mitre.org/techniques/T1558/003/
- Microsoft Open Specifications, MS-ADTS. https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/5ba06266-a8ef-4d34-9c29-411676249bcd

## Our approach

Reads BloodHound or SharpHound JSON, or an LDAP LDIF export you already collected from a domain you are authorized to assess, builds an attack graph, and reports Kerberoast, [AS-REP](docs/explained/asrep-roasting.md), dangerous ACE, AD CS, and DCSync paths. Stock default ACEs are listed separately as informational so they do not hide real findings.

## Third-party components and data

Details and licences are in [NOTICE](NOTICE) and [THIRD_PARTY.md](THIRD_PARTY.md).

- networkx, BSD-3-Clause (runtime dependency).
- MITRE ATT&CK ids and names in reports and docs, used under the ATT&CK Terms of Use (NOTICE).
- `samples/live/directory.ldif`: trimmed export from a lab domain controller provisioned with Samba 4.19.5. All other samples are synthetic and generated by `samples/lab/generate_lab.py`.

## Related open-source tools

BloodHound Community Edition (Apache-2.0) collects and graphs the same kind of data. This project reads its collector format and is not affiliated with or endorsed by SpecterOps.

Product and project names are trademarks of their owners. They are used only to say what this tool reads, writes or relates to. This project is not affiliated with or endorsed by them.

## Rules

Each rule id below is also the `rule` field in JSON and SARIF.

| Rule | What it looks for |
| --- | --- |
| `KERBEROAST_PRIVILEGED` | Enabled privileged account with a service principal name. |
| `KERBEROAST_SERVICE` | Enabled non-privileged account with a service principal name. |
| `ASREP_ROASTABLE` | Account that does not require Kerberos pre-authentication. |
| `UNCONSTRAINED_DELEGATION` | Unconstrained delegation on an account that is not a domain controller. |
| `CONSTRAINED_DELEGATION` | Constrained delegation, including protocol transition. |
| `RBCD_DELEGATION` | Resource-based constrained delegation. |
| `DANGEROUS_ACE` | Write or full-control right that can take over an account. |
| `DCSYNC` | Both directory-replication rights on the domain. |
| `ADCS_ESC1` | Enrollee supplies the subject, and the template can authenticate. |
| `ADCS_ESC2` | Any-purpose certificate template a non-Tier-0 principal can enroll. |
| `ADCS_ESC3` | Enrollment-agent template. Critical only when a second template accepts it. |
| `ADCS_ESC4` | Non-Tier-0 write access to a published template. |
| `ADCS_ESC5` | Non-Tier-0 write access to a PKI container. |
| `ADCS_ESC6` | CA registry says the requester can supply a subject alternative name. |
| `ADCS_ESC7` | Manage CA, or manage certificates, on an enterprise CA. |
| `ADCS_ESC8` | Web enrollment over HTTP, or HTTPS without channel binding, when the export says so. |
| `ADCS_ESC9` | Published template with the no-security-extension flag. |
| `ADCS_ESC13` | Issuance policy linked to a group. |
| `ADCS_ESC14` | Weak certificate mapping that names an account with no strong binding. |
| `ADCS_ESC15` | Schema version 1 template that supplies a subject but is not already ESC1. |
| `STALE_PRIVILEGED` | Privileged account with no logon inside the stale window (default 90 days). |
| `CHOKEPOINT` | One relationship whose removal disconnects at least two principals from Tier 0. |

## Known limits

On the hand-labelled generated export the false-positive rate is 0.000 (0 false positives, 24 true negatives) and the detection rate is 1.000 (35 of 35 labelled positives). On the trimmed live Samba export the same command reports detection 1.000 (12 of 12 labelled positives) and a false-positive rate of 0.000 (0 false positives, 16 true negatives). Sixty-one stock ACEs are listed as informational and are outside that rate. That is this lab, not a promise about every forest.

- Deny and audit ACEs are ignored. A deny entry that would block a right is not applied.
- A session is not a path. The export's session list is not turned into edges.
- ESC6 and ESC8 need CA registry or web-enrollment fields. A plain LDIF file does not carry them, so those two rules do not fire on `directory.ldif`.
- ESC10, ESC11, ESC12, and ESC16 are not inferred. The export does not contain the registry or hardware facts they need.
- If an enterprise CA exists but does not list published templates, a template is treated as unpublished.
- Edge costs are a fixed order, not a probability.
- `highvalue: true` in the export pulls an object into Tier 0. A broad flag makes the Tier 0 set larger.
- Membership of a Tier 0 group makes the member Tier 0, so that account is not listed as an outsider with a path.
- Every check treats `S-1-5-18` (LOCAL SYSTEM), `S-1-5-9` (Enterprise Domain Controllers), and the domain's own domain controllers as Tier 0. A stock descriptor whose only writer is one of those principals is not an ESC4 or ESC5 finding.
- Baseline [stock-ad-1](docs/explained/default-ace-baseline.md) reports Account Operators `GenericAll` on users, groups, and computers, DnsAdmins on `CN=MicrosoftDNS`, and Key Admins, Enterprise Key Admins, and Enterprise Domain Controllers on `CN=Keys` as severity `info`. Those rows are excluded from the score and the exit code unless `--include-defaults` is set.

## More

- [FAQ](docs/faq.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Changelog](CHANGELOG.md)
- [Citation](CITATION.cff)
- [Contributing](CONTRIBUTING.md)
- [Roadmap](ROADMAP.md)
- [Security](SECURITY.md)

Built with AI assistance; designed, reviewed and validated by Vivek Asokan, security researcher and red teamer.

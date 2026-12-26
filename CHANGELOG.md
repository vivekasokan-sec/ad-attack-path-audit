# Changelog

## Unreleased

## 0.1.3 - 2026-12-26

- Updated the development dependencies `ruff` to 0.17.8 and `mypy` to 2.5.0.

Docs and licence notices. The README states the problem, the gap, and the measured results. `NOTICE` and `THIRD_PARTY.md` record networkx, the MITRE ATT&CK terms, and the Samba 4.19.5 provenance of the trimmed live LDIF.

## 0.1.2 - 2026-12-15

SYSTEM (`S-1-5-18`), Enterprise Domain Controllers (`S-1-5-9`), and the domain's own domain controllers are Tier 0 in every check, including AD CS writers. Baseline `stock-ad-1` reports the stock Account Operators, DnsAdmins, and Keys-container ACEs as severity `info`. Those rows are excluded from `measure` and from the exit code unless `--include-defaults` is set. On the live Samba LDIF the scored result is detection 1.000, false-positive rate 0.000, 12 true positives, 16 true negatives. The tag-only release workflow builds in a read-only job and signs the uploaded artifacts in a separate job.

## 0.1.1 - 2026-12-15

Directory-controlled names are escaped in Markdown, Mermaid, and Graphviz output. The synthetic domain is `viveka.lab`, scored as of 2026-12-15. A Samba 4.19.5 domain controller with NetBIOS name `VIVEKA-DC` was provisioned in a network namespace and exported with `ldapsearch`; that measurement is in `VALIDATION.md`. `make verify` reruns lint, types, tests, the labelled measurement, and the public-sample benchmark.

## 0.1.0 - 2026-12-15

First release. Offline audit of SharpHound / BloodHound JSON (meta version 4 and version 6) and LDAP LDIF content exports. Reports Tier 0 paths, choke points, Kerberos and delegation exposures, dangerous access control entries, stale privileged accounts, and the AD CS conditions ESC1–ESC9 and ESC13–ESC15 when the export contains the evidence. Writes Markdown, JSON, SARIF 2.1.0, Mermaid, and Graphviz DOT.

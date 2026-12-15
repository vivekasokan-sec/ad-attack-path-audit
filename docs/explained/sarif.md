# What is a SARIF file?

## Beginner explanation

SARIF (Static Analysis Results Interchange Format) is a JSON shape for tools that report problems. Version 2.1.0 is the one GitHub code scanning knows how to upload. This project writes `report.sarif` next to the Markdown report. The findings are the same list. The file is not a scan of source code, and the tool does not upload it for you.

## A simple example

A critical or high finding is SARIF level `error`. Medium is `warning`. Low is `note`. Each result has a `security-severity` of 9.0, 7.5, 5.0, or 3.0 in that same order, and a fingerprint that is the SHA-256 of the rule, the object, and the severity. Every rule is declared on the driver, even rules that did not fire, so a consumer can see the full set.

The schema URL inside the file points at the OASIS SARIF 2.1.0 schema. The tool does not download that schema when it runs.

## Why it matters

A CI job can upload `report.sarif` with GitHub's upload action and keep the findings beside the commit. The sample file is [report.sarif](../sample-output/report.sarif).

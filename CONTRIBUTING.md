# Contributing

Issues and patches are welcome. A few constraints keep the tool something a defender can run in CI.

- Python 3.11 or newer. Type the public functions. Keep modules small.
- Do not add collection, authentication, or any network call against a directory. The import check in the tests fails the build if a network or directory-client library shows up under `src/`.
- Do not add exploit procedures, ticket requests, or enrollment steps. Remediation text stays at the level of a configuration change.
- Fixtures use fictional names and the `viveka.lab` domain. Do not commit a real export.
- Framework identifiers (ATT&CK, CWE, CVE) have to be checked against the current public source before they are added. Do not invent one.
- New rules need a positive fixture and a negative fixture. If the rule can be expressed in both JSON and LDIF, add it to `samples/lab` and to the hand-written `expected.json`. Do not generate `expected.json` from the auditor.
- Run `ruff check`, `ruff format --check`, `mypy src`, and `pytest` before sending a change.

`samples/lab/generate_lab.py` rewrites the synthetic export only.

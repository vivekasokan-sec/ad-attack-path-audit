# Security

ad-attack-path-audit reads directory exports you already have. It does not collect data, authenticate, or contact a domain. Run it only on exports from environments you own or are authorized to assess.

## Reporting a vulnerability

Report a vulnerability privately to the maintainer. Do not open a public issue that contains a live directory export, a credential, or a working attack procedure. A synthetic fixture is enough to describe a parser or scoring bug.

## What is in scope

Parsing of the supported export formats, path scoring, finding accuracy, resource exhaustion in the parser (zip archives, very large LDIF), output that exposes more than the input already contained, and report text that lets a directory name break Markdown, Mermaid, or Graphviz.

GitHub Actions are pinned to full commit SHAs. The default token can read repository contents. A job widens that only when it uploads a SARIF result or signs a tagged release. The release workflow runs only on a version tag: the build job keeps `contents: read`, and the attest job is the one that can sign. That job downloads the built files and does not install or build. Dev installs pin pytest 9.2.0, which is above the 9.0.3 floor.

## What is out of scope

Detection gaps that require data the export does not contain, and requests for exploit instructions. The tool's own limits, including ignored deny ACEs and certificate conditions it cannot see, are documented in the README.

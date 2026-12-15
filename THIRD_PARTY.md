# Third-party components and data

Items below are present in this repository or installed when you run it. Each one keeps its own licence.

## networkx

networkx 3.7 is the runtime graph library (3.6.1 on Python 3.11, because 3.7 needs Python 3.12 or newer). It is installed from PyPI and is not copied into this tree. Licence: BSD-3-Clause. https://github.com/networkx/networkx

## MITRE ATT&CK

Technique ids and names are in `src/ad_attack_path_audit/attack.py` and in generated reports, including `docs/live-output/` and `docs/sample-output/`.

MITRE ATT&CK® is used under the ATT&CK Terms of Use, https://attack.mitre.org/resources/legal-and-branding/terms-of-use/. The MITRE Corporation grants a non-exclusive, royalty-free license to use ATT&CK for research, development, and commercial purposes. Any copy made for such purposes is authorized provided that MITRE's copyright designation and this license are reproduced in the copy. "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."

## samples/live/directory.ldif

Trimmed content export from a lab domain controller provisioned with Samba 4.19.5 (GPL-3.0-or-later). Provisioning writes Samba and Microsoft default objects and security descriptors into the directory. This file keeps the planted objects and the stock default ACE rows the tests score. It is not a copy of Samba source. https://github.com/samba-team/samba/tree/samba-4.19.5

## samples/lab

Synthetic `viveka.lab` data produced by `samples/lab/generate_lab.py`. No third-party directory export is committed in that directory.

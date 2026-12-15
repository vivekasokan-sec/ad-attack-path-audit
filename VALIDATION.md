# Validation

Date: 2026-12-15. Python 3.12.3. Package `ad-attack-path-audit` 0.1.2. networkx 3.7. The audit clock for both labs below is `--as-of 2026-12-15`. Baseline `stock-ad-1` version 1.

## Live Samba domain

Two things ran. Nothing else in this section was a separate computer.

| What ran | Role | Version and address |
| --- | --- | --- |
| Samba AD DC inside network namespace `viveka` | Domain controller. NetBIOS name `VIVEKA-DC`. DNS name `VIVEKA-DC.viveka.lab`. Realm `VIVEKA.LAB`. | Samba `2:4.19.5+dfsg-4ubuntu9.10` (`samba -V` reports `Version 4.19.5-Ubuntu`). Listening on `192.0.2.10:389` and `192.0.2.10:636`. |
| Network namespace `viveka-cl1` | LDAP client. Its own network namespace and, for the client commands, its own UTS namespace with hostname `VIVEKA-CL1`. Not a domain member. The capture prompt is `viveka@VIVEKA-CL1:~$`. The analyst prompt for `ad-audit` is `viveka@viveka-lab:~$`. The VM's own hostname is not used as the client name. | Address `192.0.2.1/24` on `veth-host` inside this namespace. `krb5-user` `1.20.1-6ubuntu2.12`. `ldap-utils` `2.6.10+dfsg-0ubuntu0.24.04.1`. `ldb-tools` `2:2.8.0+samba4.19.5+dfsg-4ubuntu9.10`. `winbind` matches the Samba package. |

`samba-tool domain provision` wrote the domain at 2026-12-15 10:49:00 UTC (`whenCreated: 20261215104900.0Z`). Domain SID `S-1-5-21-3521553651-1994502970-772877846`. Docker was not installed, and an earlier Docker Hub request had returned HTTP 429, so no container was used. `policy-rc.d` denied a systemd start; the process is `samba -D` inside the namespace.

No file server, web server, database server, or certificate-authority process was started. `MSSQLSvc/db.viveka.lab`, `HTTP/app.viveka.lab`, and `HTTP/retired.viveka.lab` are service principal name strings on user objects. `CN=VIVEKA-CA` is a `pKIEnrollmentService` directory object under Configuration. It is not a host.

```mermaid
flowchart LR
  client["namespace viveka-cl1, hostname VIVEKA-CL1, 192.0.2.1"]
  dc["Samba AD DC, NetBIOS VIVEKA-DC, 192.0.2.10"]
  client -->|LDAPS ldapsearch| dc
```

### What was planted

The answer key in `samples/live/expected.json` was written from these settings and from `samba-tool dsacl get`, not by copying the auditor's finding list.

| Account or object | Planted fact | Label |
| --- | --- | --- |
| `svc-sql` | Enabled, `MSSQLSvc/db.viveka.lab`, member of Domain Admins. | `KERBEROAST_PRIVILEGED` critical, true. |
| `svc-web` | Enabled, `HTTP/app.viveka.lab`, not privileged. | `KERBEROAST_SERVICE` medium, true. |
| `bob` | Disabled (`userAccountControl` 514) and `HTTP/retired.viveka.lab`. | `KERBEROAST_SERVICE` medium, false. |
| `carol` | `userAccountControl` 4194816 (`DONT_REQUIRE_PREAUTH`). | `ASREP_ROASTABLE` medium, true. |
| `sam` | Same pre-authentication flag, member of Account Operators. | `ASREP_ROASTABLE` high, true. |
| `asrep-disabled` | Disabled and the pre-authentication flag. | `ASREP_ROASTABLE` medium, false. |
| `heidi` | `userAccountControl` 524800 (unconstrained), not a computer. | `UNCONSTRAINED_DELEGATION` high, true. |
| `VIVEKA-DC` | The real DC, which also has unconstrained delegation. | `UNCONSTRAINED_DELEGATION` high, false. |
| `ivan` | Protocol transition and `msDS-AllowedToDelegateTo: cifs/VIVEKA-DC.viveka.lab`. | `CONSTRAINED_DELEGATION` critical, true. |
| `legacy-deleg` | Same target, no protocol transition. | `CONSTRAINED_DELEGATION` high, true. |
| `fiona` | `GenericAll` on `CN=Administrator`. Her SID is `S-1-5-21-3521553651-1994502970-772877846-1115`, and that SID is the first allow ACE on the Administrator descriptor. | `DANGEROUS_ACE` critical, true. |
| `victor` | Get-Changes and Get-Changes-All on the domain. | `DCSYNC` critical, true. |
| `wendy` | Get-Changes only. | `DCSYNC` critical, false. |
| `viveka.admin` | Domain Admins. `lastLogonTimestamp` `134234496000000000` (2026-05-17). | `STALE_PRIVILEGED` high, true. |
| `svc-viveka-backup` | Backup Operators, same timestamp. | `STALE_PRIVILEGED` medium, true. |
| `newadmin` | Backup Operators, created the same day, no `lastLogonTimestamp`. | `STALE_PRIVILEGED` medium, false. |
| `VivekaUser` | Template, name flag 1, schema 2, client-auth EKU, `msPKI-RA-Signature` 0, enrollment flag 0, Enroll for `carol`, published by the CA object. | `ADCS_ESC1` critical, true. |
| `VivekaUserSafe` | Same enroll right, name flag 0, not listed on the CA object. | `ADCS_ESC1` critical, false. |

Resource-based constrained delegation was not written. There was no second computer to store `msDS-AllowedToActOnBehalfOfOtherIdentity` on.

The committed `samples/live/directory.ldif` is a trimmed content export, not the full `ldapsearch` output. It keeps the planted objects and the stock default ACE rows. Samba 4.19.5 wrote the default objects and security descriptors when the domain was provisioned. The scores below are for that trimmed file. See [THIRD_PARTY.md](THIRD_PARTY.md).

### Scenario: LDIF from the live DC

```bash
ad-audit measure --input samples/live/directory.ldif --labels samples/live/expected.json --as-of 2026-12-15
```

The process exits 0. Standard output:

```text
detection_rate: 1.000
false_positive_rate: 0.000
true_positives: 12
false_negatives: 0
false_positives: 0
true_negatives: 16
unexpected: 0
```

Twelve labelled positives all matched, at the severities in the answer key. Zero labelled positives were missed. Sixteen labelled negatives stayed quiet. Seven of those were planted that way (`bob`, `asrep-disabled`, `wendy`, `newadmin`, unconstrained on `VIVEKA-DC`, ESC1 on `VivekaUserSafe`, ESC4 on `VivekaUserSafe`). The other nine are the ESC4 and ESC5 rows whose only writer is `S-1-5-18`. SYSTEM, Enterprise Domain Controllers (`S-1-5-9`), and the domain controller computer are Tier 0 in every check, including the AD CS writer check, so those rows do not fire. The descriptors were read with `samba-tool dsacl get` before scoring.

Sixty-one further ACEs are stock. They are reported at severity `info` under baseline `stock-ad-1` and are excluded from the score and the exit code. They were not copied into the answer key as expected findings. The rows are:

- Account Operators `GenericAll` on users, groups, and the domain controller (56). That is the class default `(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;AO)`.
- DnsAdmins `WriteDacl` on `CN=MicrosoftDNS,CN=System,DC=viveka,DC=lab` (1).
- Key Admins (RID 526) and Enterprise Key Admins (RID 527) `GenericAll` on `CN=Keys` (2).
- `S-1-5-9` `GenericAll` on `CN=Keys` and `WriteDacl` on `CN=MicrosoftDNS` (2).

The citations and the versioned list are in [docs/explained/default-ace-baseline.md](docs/explained/default-ace-baseline.md). `--include-defaults` scores the same 61 rows: false positives 61, true positives still 12, exit 1. The report copy is [docs/live-output/report.md](docs/live-output/report.md): `12 findings: 5 critical, 4 high, 3 medium.`

BloodHound.py did not produce a file. The legacy 1.9.0 package and the `bloodhound-ce` branch both failed to bind. That is a known Samba interop issue. The errors are in [docs/troubleshooting.md](docs/troubleshooting.md).

## Generated directory

This export is a file produced by `samples/lab/generate_lab.py`. The names below are directory objects. They were not booted, and they are not the Samba host above. The domain SID in the file is the fictional `S-1-5-21-1000000001-1000000002-1000000003`.

| Name | Role in the file | What was planted |
| --- | --- | --- |
| `viveka.lab` | DNS name. NetBIOS `VIVEKA`. | The fictional domain. |
| `VIVEKA-DC` | Domain controller object. | Resource-based constrained delegation from `VIVEKA-CL1`, plus an `AddAllowedToAct` ACE for `rbcd-writer`. Unconstrained delegation on a DC object is not a finding. |
| `VIVEKA-FTS` | File-server object. | Unconstrained delegation on an enabled computer object that is not a DC. |
| `VIVEKA-SQL` | Database-server object. | Protocol-transition constrained delegation to `cifs/` and `ldap/` on `VIVEKA-DC`. |
| `VIVEKA-WEB` | Web-server object. | Constrained delegation to its own `http` SPN, which is not Tier 0. Labelled as a negative. |
| `VIVEKA-CL1` | Client object. | Allowed to act on `VIVEKA-DC`. |
| `VIVEKA-CL2` | Client object. | `VIVEKA-CL1` is allowed to act on it. The target is not Tier 0, so the finding is medium. |
| `VIVEKA-CA` | Enterprise CA object. | `ca-operator` has Manage CA. Registry-style ESC6 and ESC8 flags are absent, so those rules are negatives on this CA. |
| `VIVEKA-OLD` | Disabled computer object. | Unconstrained delegation while disabled. Labelled negative. |
| `VIVEKA-DLG` | Extra computer object. | Protocol transition to the non-Tier-0 web SPN. Medium constrained-delegation positive. |
| `viveka.admin` | User in Domain Admins. | Last logon 2026-05-17, which is outside the 90-day window at 2026-12-15. |
| `svc-viveka-backup` | User in Backup Operators. | Last logon 2026-06-16. Stale, not Tier 0, so medium. |

Logon dates in the generator were shifted by 197 days so the stale and not-stale relationships at 2026-12-15 match the relationships that previously used 2026-06-01. No real credential is in the files.

```mermaid
flowchart LR
  cl1["object VIVEKA-CL1"]
  cl2["object VIVEKA-CL2"]
  fts["object VIVEKA-FTS"]
  sql["object VIVEKA-SQL"]
  web["object VIVEKA-WEB"]
  dc["object VIVEKA-DC"]
  ca["object VIVEKA-CA"]
  cl1 -->|allowed to act| dc
  cl1 -->|allowed to act| cl2
  sql -->|constrained to cifs and ldap| dc
  web -->|constrained to its own http SPN| web
  fts -->|unconstrained delegation| fts
  ca -->|enrollment| dc
```

### Scenario: labelled JSON and LDIF

```bash
ad-audit measure --input samples/lab/bloodhound --labels samples/lab/expected.json --as-of 2026-12-15
ad-audit measure --input samples/lab/directory.ldif --labels samples/lab/expected.json --as-of 2026-12-15
```

| Input | Detection | False-positive rate | TP | FN | FP | TN | Unexpected |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `samples/lab/bloodhound` | 1.000 | 0.000 | 35 | 0 | 0 | 24 | 0 |
| `samples/lab/directory.ldif` | 1.000 | 0.000 | 35 | 0 | 0 | 24 | 0 |

`expected.json` was maintained by hand. It was not generated by the auditor. ESC6 and ESC8 stay negatives on this export because the CA object does not carry those registry fields. They are covered by a unit test that supplies the fields in JSON.

Nothing in this scenario was missed relative to the answer key. The false-positive rate on this key is 0.000.

## Public training exports

Three SharpHound 2.3.3 zips published under The Unlicense by `m4lwhere/Bloodhound-CE-Sample-Data` were downloaded at verify time into `.cache/public-samples/` and checked with SHA-256. They are training-directory collections from 10 April 2024. They are not vendored. The totals below are aggregate. They are not a claim that a product is vulnerable.

| File | SHA-256 | Objects | Findings | Default but review |
| --- | --- | --- | --- |
| `ESSOS_20240410083816_BloodHound-2.3.3.zip` | `9d3efe4d60fd6392abb8ec8c85b9b09b518983ab4e769a468c6d9b82f058286c` | 331 | 16 | 51 |
| `NORTH_20240410083414_BloodHound-2.3.3.zip` | `9f4482553b3d6b20df16e2fd615d543ac267f0e9a062ec4578d517548b4c666c` | 320 | 11 | 49 |
| `SEVENKINGDOMS_20240410083609_BloodHound-2.3.3.zip` | `71c78ef79b4617a3a9938ded41010f6479d282319644bed335976fa2303f4d78` | 328 | 42 | 51 |

Rule totals:

| Export | Rules |
| --- | --- |
| ESSOS | `DANGEROUS_ACE` 7, `ADCS_ESC5` 4, `ADCS_ESC6` 1, `ADCS_ESC7` 1, `ASREP_ROASTABLE` 1, `CHOKEPOINT` 1, `KERBEROAST_PRIVILEGED` 1 |
| NORTH | `DANGEROUS_ACE` 3, `ADCS_ESC5` 4, `ADCS_ESC7` 1, `KERBEROAST_SERVICE` 3 |
| SEVENKINGDOMS | `DANGEROUS_ACE` 32, `CHOKEPOINT` 7, `ADCS_ESC5` 3 |

`make verify` reruns this check. A count change fails the command.

### Hand checks, read from the JSON

These rows were confirmed by reading the export, not by trusting the tool first.

| Check | What the file shows | Tool result |
| --- | --- | --- |
| `MISSANDEI@ESSOS.LOCAL` | `Properties.dontreqpreauth` is true, the account is enabled, and it has no service principal name. | `ASREP_ROASTABLE`, medium. |
| `SQL_SVC@ESSOS.LOCAL` | Enabled, with `MSSQLSvc` names. `admincount` is false. The privileged severity is because the graph has a path to Tier 0, which is the rule, not because of `adminCount`. | `KERBEROAST_PRIVILEGED`, critical. |
| `KRBTGT@ESSOS.LOCAL` | Has `kadmin/changepw` and is disabled. | No Kerberoast finding. |
| `gmsaDragon$@ESSOS.LOCAL` | Has HTTP names and is a group managed service account. | No Kerberoast finding. |
| `MEEREEN.ESSOS.LOCAL` | Unconstrained delegation and `IsDC` true. | No unconstrained-delegation finding. |
| `ESSOS-CA@ESSOS.LOCAL` | `CARegistryData.IsUserSpecifiesSanEnabled.Value` is true. | `ADCS_ESC6`, critical. |
| NORTH service accounts | `JON.SNOW`, `SANSA.STARK`, and `SQL_SVC` are enabled and have service principal names. | Three `KERBEROAST_SERVICE` findings, those three accounts. |
| Get-Changes-All GUID | The GUID `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` does not occur in any of the three zips. | No `DCSYNC` finding. Not a miss. |

### What did not become ESC1

`OFFLINEROUTER@ESSOS.LOCAL` has `enrolleesuppliessubject` true and a client-authentication EKU. It did not become `ADCS_ESC1`. The Enroll ACEs on that template are held by the Domain Admins and Enterprise Admins SIDs, which are Tier 0, and the enterprise CA object does not list published templates. Both conditions withhold the finding. `WEBSERVER` supplies a subject but its EKU is server authentication, not client authentication.

Account Operators `GenericAll` on a user, group, or computer is baseline `stock-ad-1` and is the "default but review" column, not the finding total. NORTH `ADCS_ESC5` dropped because writers whose SID is Tier 0, including Domain Admins, are no longer listed. The remaining dangerous-ACE rows are other principals or other rights, including Account Operators `WriteDacl`, which is not the class default. This run did not label those remaining rows by hand. The measured false-positive rate remains the labelled `viveka.lab` exports only.

GPO JSON in the zips is not modeled. A path that exists only as a GPO change is a known gap.

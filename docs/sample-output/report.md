# Active Directory attack-path audit

Authorized use only. Analyze exports from Active Directory environments you own or are explicitly authorized to assess. This tool does not collect data, authenticate, or contact a domain.

## Dataset

- As of: 2026-12-15T00:00:00+00:00
- Stale window: 90 days
- Objects: 86
- Tier 0 objects: 16
- Relationships: 99
- Principals with a path to Tier 0: 24
- Inputs: samples/lab/bloodhound/certtemplates.json, samples/lab/bloodhound/computers.json, samples/lab/bloodhound/containers.json, samples/lab/bloodhound/domains.json, samples/lab/bloodhound/enterprisecas.json, samples/lab/bloodhound/groups.json, samples/lab/bloodhound/issuancepolicies.json, samples/lab/bloodhound/users.json

## Summary

35 findings: 16 critical, 13 high, 6 medium.

Work the table from the top. `paths cut` is how many principals lose every path to Tier 0 if that relationship is removed.

| Priority | Severity | Rule | Object | Paths cut |
| --- | --- | --- | --- | --- |
| 1 | critical | ADCS_ESC1 | vulnuser@viveka.lab | 4 |
| 2 | high | CHOKEPOINT | contractors@viveka.lab\|adcsescalation\|domain admins@viveka.lab\|esc1 | 4 |
| 3 | critical | DANGEROUS_ACE | helpdesk-admins@viveka.lab\|genericall\|domain admins@viveka.lab | 3 |
| 4 | high | CHOKEPOINT | helpdesk-admins@viveka.lab\|genericall\|domain admins@viveka.lab\| | 3 |
| 5 | critical | ADCS_ESC13 | amatemplate@viveka.lab | 1 |
| 6 | critical | ADCS_ESC2 | anypurpose@viveka.lab | 1 |
| 7 | critical | ADCS_ESC3 | agenttmpl@viveka.lab | 1 |
| 8 | critical | ADCS_ESC7 | viveka-ca@viveka.lab | 1 |
| 9 | critical | CONSTRAINED_DELEGATION | ivan@viveka.lab | 1 |
| 10 | critical | CONSTRAINED_DELEGATION | viveka-sql.viveka.lab | 1 |
| 11 | critical | DANGEROUS_ACE | fiona@viveka.lab\|forcechangepassword\|administrator@viveka.lab | 1 |
| 12 | critical | DANGEROUS_ACE | frank@viveka.lab\|genericall\|domain admins@viveka.lab | 1 |
| 13 | critical | DANGEROUS_ACE | grace@viveka.lab\|writedacl\|svc-sql@viveka.lab | 1 |
| 14 | critical | DANGEROUS_ACE | rbcd-writer@viveka.lab\|addallowedtoact\|viveka-dc.viveka.lab | 1 |
| 15 | critical | DANGEROUS_ACE | yara@viveka.lab\|writeowner\|enterprise admins@viveka.lab | 1 |
| 16 | critical | DCSYNC | victor@viveka.lab | 1 |
| 17 | critical | RBCD_DELEGATION | viveka-dc.viveka.lab | 1 |
| 18 | high | ADCS_ESC15 | schema1@viveka.lab | 1 |
| 19 | high | ADCS_ESC4 | writabletmpl@viveka.lab | 1 |
| 20 | high | ADCS_ESC5 | cn=certificate templates,cn=public key services,cn=services,cn=configuration,dc=viveka,dc=lab | 1 |
| 21 | high | CONSTRAINED_DELEGATION | legacy-deleg@viveka.lab | 1 |
| 22 | critical | KERBEROAST_PRIVILEGED | svc-sql@viveka.lab | 0 |
| 23 | high | ADCS_ESC14 | mapped-admin@viveka.lab | 0 |
| 24 | high | ADCS_ESC9 | nosecext@viveka.lab | 0 |
| 25 | high | ASREP_ROASTABLE | sam@viveka.lab | 0 |
| 26 | high | STALE_PRIVILEGED | oldadmin@viveka.lab | 0 |
| 27 | high | STALE_PRIVILEGED | viveka.admin@viveka.lab | 0 |
| 28 | high | UNCONSTRAINED_DELEGATION | heidi@viveka.lab | 0 |
| 29 | high | UNCONSTRAINED_DELEGATION | viveka-fts.viveka.lab | 0 |
| 30 | medium | ASREP_ROASTABLE | carol@viveka.lab | 0 |
| 31 | medium | CONSTRAINED_DELEGATION | viveka-dlg.viveka.lab | 0 |
| 32 | medium | DANGEROUS_ACE | uma@viveka.lab\|allextendedrights\|carol@viveka.lab | 0 |
| 33 | medium | KERBEROAST_SERVICE | svc-web@viveka.lab | 0 |
| 34 | medium | RBCD_DELEGATION | viveka-cl2.viveka.lab | 0 |
| 35 | medium | STALE_PRIVILEGED | svc-viveka-backup@viveka.lab | 0 |

## Choke points

| Relationship | Principals disconnected | On shortest paths |
| --- | --- | --- |
| contractors@viveka.lab -AdcsEscalation (ESC1)-> domain admins@viveka.lab | 4 | 4 |
| helpdesk-admins@viveka.lab -GenericAll-> domain admins@viveka.lab | 3 | 3 |

## Paths to Tier 0

The first path is the lowest-cost path. A second path is shown when fewer hops exist at a higher cost.

### ama-user@viveka.lab

- lowest cost: cost 2, 1 hop(s). ama-user@viveka.lab -AdcsEscalation (ESC13)-> domain admins@viveka.lab

### ca-operator@viveka.lab

- lowest cost: cost 2, 1 hop(s). ca-operator@viveka.lab -ManageCA-> viveka-ca@viveka.lab

### fiona@viveka.lab

- lowest cost: cost 2, 1 hop(s). fiona@viveka.lab -ForceChangePassword-> administrator@viveka.lab

### frank@viveka.lab

- lowest cost: cost 2, 1 hop(s). frank@viveka.lab -GenericAll-> domain admins@viveka.lab

### pete@viveka.lab

- lowest cost: cost 2, 1 hop(s). pete@viveka.lab -AdcsEscalation (ESC2)-> domain admins@viveka.lab

### victor@viveka.lab

- lowest cost: cost 2, 1 hop(s). victor@viveka.lab -DCSync-> viveka.lab

### agent-enroll@viveka.lab

- lowest cost: cost 3, 1 hop(s). agent-enroll@viveka.lab -AdcsEscalation (ESC3)-> domain admins@viveka.lab

### grace@viveka.lab

- lowest cost: cost 3, 1 hop(s). grace@viveka.lab -WriteDacl-> svc-sql@viveka.lab

### ivan@viveka.lab

- lowest cost: cost 3, 1 hop(s). ivan@viveka.lab -AllowedToDelegate (protocol-transition)-> viveka-dc.viveka.lab

### peggy@viveka.lab

- lowest cost: cost 3, 1 hop(s). peggy@viveka.lab -AdcsEscalation (ESC4)-> domain admins@viveka.lab

### pki-writer@viveka.lab

- lowest cost: cost 3, 1 hop(s). pki-writer@viveka.lab -AdcsEscalation (ESC5)-> domain admins@viveka.lab

### rbcd-writer@viveka.lab

- lowest cost: cost 3, 1 hop(s). rbcd-writer@viveka.lab -AddAllowedToAct-> viveka-dc.viveka.lab

### viveka-cl1.viveka.lab

- lowest cost: cost 3, 1 hop(s). viveka-cl1.viveka.lab -AllowedToAct-> viveka-dc.viveka.lab

### viveka-sql.viveka.lab

- lowest cost: cost 3, 1 hop(s). viveka-sql.viveka.lab -AllowedToDelegate (protocol-transition)-> viveka-dc.viveka.lab

### yara@viveka.lab

- lowest cost: cost 3, 1 hop(s). yara@viveka.lab -WriteOwner-> enterprise admins@viveka.lab

### c1@viveka.lab

- lowest cost: cost 3, 2 hop(s). c1@viveka.lab -MemberOf-> contractors@viveka.lab; contractors@viveka.lab -AdcsEscalation (ESC1)-> domain admins@viveka.lab

### c2@viveka.lab

- lowest cost: cost 3, 2 hop(s). c2@viveka.lab -MemberOf-> contractors@viveka.lab; contractors@viveka.lab -AdcsEscalation (ESC1)-> domain admins@viveka.lab

### c3@viveka.lab

- lowest cost: cost 3, 2 hop(s). c3@viveka.lab -MemberOf-> contractors@viveka.lab; contractors@viveka.lab -AdcsEscalation (ESC1)-> domain admins@viveka.lab

### c4@viveka.lab

- lowest cost: cost 3, 2 hop(s). c4@viveka.lab -MemberOf-> contractors@viveka.lab; contractors@viveka.lab -AdcsEscalation (ESC1)-> domain admins@viveka.lab

### nora@viveka.lab

- lowest cost: cost 3, 2 hop(s). nora@viveka.lab -MemberOf-> helpdesk-admins@viveka.lab; helpdesk-admins@viveka.lab -GenericAll-> domain admins@viveka.lab

### owen@viveka.lab

- lowest cost: cost 3, 2 hop(s). owen@viveka.lab -MemberOf-> helpdesk-admins@viveka.lab; helpdesk-admins@viveka.lab -GenericAll-> domain admins@viveka.lab

### paula@viveka.lab

- lowest cost: cost 3, 2 hop(s). paula@viveka.lab -MemberOf-> helpdesk-admins@viveka.lab; helpdesk-admins@viveka.lab -GenericAll-> domain admins@viveka.lab

### legacy-enroll@viveka.lab

- lowest cost: cost 4, 1 hop(s). legacy-enroll@viveka.lab -AdcsEscalation (ESC15)-> domain admins@viveka.lab

### legacy-deleg@viveka.lab

- lowest cost: cost 5, 1 hop(s). legacy-deleg@viveka.lab -AllowedToDelegate (existing-authentication)-> viveka-dc.viveka.lab


## Findings

### KERBEROAST_PRIVILEGED

An enabled user account has a service principal name and is Tier 0 or otherwise privileged.

ATT&CK: [T1558.003](https://attack.mitre.org/techniques/T1558/003/) Steal or Forge Kerberos Tickets: Kerberoasting.

Remediation: Remove the SPN if a computer account or group managed service account can host the service. If the SPN has to stay, remove the account from privileged groups and use a long random password held in a vault, or move the service to a group managed service account.

- **critical** `svc-sql@viveka.lab` — svc-sql@viveka.lab is enabled and has service principal names. An enabled user account has a service principal name and is Tier 0 or otherwise privileged.
  Evidence: account=svc-sql@viveka.lab, spns=[MSSQLSvc/viveka-sql.viveka.lab], privileged=True

### KERBEROAST_SERVICE

An enabled user account has a service principal name. Any domain user can obtain a service ticket for it.

ATT&CK: [T1558.003](https://attack.mitre.org/techniques/T1558/003/) Steal or Forge Kerberos Tickets: Kerberoasting.

Remediation: Prefer a group managed service account or a computer account. If a user account must keep the SPN, use a long random password and keep the account out of privileged groups.

- **medium** `svc-web@viveka.lab` — svc-web@viveka.lab is enabled and has service principal names. An enabled user account has a service principal name. Any domain user can obtain a service ticket for it.
  Evidence: account=svc-web@viveka.lab, spns=[HTTP/viveka-web.viveka.lab], privileged=False

### ASREP_ROASTABLE

An enabled user does not require Kerberos pre-authentication.

ATT&CK: [T1558.004](https://attack.mitre.org/techniques/T1558/004/) Steal or Forge Kerberos Tickets: AS-REP Roasting.

Remediation: Clear 'Do not require Kerberos preauthentication' on the account. Keep pre-authentication enabled unless a specific legacy client has been confirmed to require the exception.

- **high** `sam@viveka.lab` — sam@viveka.lab does not require Kerberos pre-authentication. An enabled user does not require Kerberos pre-authentication.
  Evidence: account=sam@viveka.lab, privileged=True
- **medium** `carol@viveka.lab` — carol@viveka.lab does not require Kerberos pre-authentication. An enabled user does not require Kerberos pre-authentication.
  Evidence: account=carol@viveka.lab, privileged=False

### UNCONSTRAINED_DELEGATION

A non-domain-controller account is trusted for delegation to any service.

ATT&CK: [T1558](https://attack.mitre.org/techniques/T1558/) Steal or Forge Kerberos Tickets.

Remediation: Disable unconstrained delegation. Use constrained delegation without protocol transition only where a named service must receive delegated credentials. Domain controllers are excluded because they require this flag.

- **high** `heidi@viveka.lab` — heidi@viveka.lab is trusted for unconstrained Kerberos delegation. A non-domain-controller account is trusted for delegation to any service.
  Evidence: account=heidi@viveka.lab, kind=user
- **high** `viveka-fts.viveka.lab` — viveka-fts.viveka.lab is trusted for unconstrained Kerberos delegation. A non-domain-controller account is trusted for delegation to any service.
  Evidence: account=viveka-fts.viveka.lab, kind=computer

### CONSTRAINED_DELEGATION

An account may delegate to a Tier 0 service, or may use protocol transition.

ATT&CK: [T1558](https://attack.mitre.org/techniques/T1558/) Steal or Forge Kerberos Tickets.

Remediation: Remove Tier 0 service names from msDS-AllowedToDelegateTo and clear 'Use any authentication protocol' (trustedToAuthForDelegation) unless a reviewed design requires it.

- **critical** `ivan@viveka.lab` — ivan@viveka.lab may delegate to cifs/VIVEKA-DC.viveka.lab. An account may delegate to a Tier 0 service, or may use protocol transition.
  Evidence: account=ivan@viveka.lab, protocol_transition=True, tier0_targets=[cifs/VIVEKA-DC.viveka.lab], other_targets=[], unresolved=[]
- **critical** `viveka-sql.viveka.lab` — viveka-sql.viveka.lab may delegate to cifs/VIVEKA-DC.viveka.lab, ldap/VIVEKA-DC.viveka.lab. An account may delegate to a Tier 0 service, or may use protocol transition.
  Evidence: account=viveka-sql.viveka.lab, protocol_transition=True, tier0_targets=[cifs/VIVEKA-DC.viveka.lab, ldap/VIVEKA-DC.viveka.lab], other_targets=[], unresolved=[]
- **high** `legacy-deleg@viveka.lab` — legacy-deleg@viveka.lab may delegate to cifs/VIVEKA-DC.viveka.lab. An account may delegate to a Tier 0 service, or may use protocol transition.
  Evidence: account=legacy-deleg@viveka.lab, protocol_transition=False, tier0_targets=[cifs/VIVEKA-DC.viveka.lab], other_targets=[], unresolved=[]
- **medium** `viveka-dlg.viveka.lab` — viveka-dlg.viveka.lab may delegate to http/viveka-web.viveka.lab. An account may delegate to a Tier 0 service, or may use protocol transition.
  Evidence: account=viveka-dlg.viveka.lab, protocol_transition=True, tier0_targets=[], other_targets=[http/viveka-web.viveka.lab], unresolved=[]

### RBCD_DELEGATION

msDS-AllowedToActOnBehalfOfOtherIdentity lists a principal that is not Tier 0.

ATT&CK: [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation.

Remediation: Clear that attribute on the target computer, or replace the entry with an approved principal. Treat an entry on a domain controller as a Tier 0 incident.

- **critical** `viveka-dc.viveka.lab` — viveka-cl1.viveka.lab can act on behalf of viveka-dc.viveka.lab. msDS-AllowedToActOnBehalfOfOtherIdentity lists a principal that is not Tier 0.
  Evidence: target=viveka-dc.viveka.lab, principals=[viveka-cl1.viveka.lab]
- **medium** `viveka-cl2.viveka.lab` — viveka-cl1.viveka.lab can act on behalf of viveka-cl2.viveka.lab. msDS-AllowedToActOnBehalfOfOtherIdentity lists a principal that is not Tier 0.
  Evidence: target=viveka-cl2.viveka.lab, principals=[viveka-cl1.viveka.lab]

### DANGEROUS_ACE

A non-Tier-0 principal holds a write-equivalent right on another directory object.

ATT&CK: [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation.

Remediation: Remove the access control entry. If an operational task needs access, grant a narrower right to a role group that is not broadly held.

- **critical** `helpdesk-admins@viveka.lab|genericall|domain admins@viveka.lab` — helpdesk-admins@viveka.lab holds GenericAll on domain admins@viveka.lab. That right is enough to take control of the target or to rewrite its access.
  Evidence: principal=helpdesk-admins@viveka.lab, right=GenericAll, target=domain admins@viveka.lab, inherited=False
- **critical** `fiona@viveka.lab|forcechangepassword|administrator@viveka.lab` — fiona@viveka.lab holds ForceChangePassword on administrator@viveka.lab. That right is enough to take control of the target or to rewrite its access.
  Evidence: principal=fiona@viveka.lab, right=ForceChangePassword, target=administrator@viveka.lab, inherited=False
- **critical** `frank@viveka.lab|genericall|domain admins@viveka.lab` — frank@viveka.lab holds GenericAll on domain admins@viveka.lab. That right is enough to take control of the target or to rewrite its access.
  Evidence: principal=frank@viveka.lab, right=GenericAll, target=domain admins@viveka.lab, inherited=False
- **critical** `grace@viveka.lab|writedacl|svc-sql@viveka.lab` — grace@viveka.lab holds WriteDacl on svc-sql@viveka.lab. That right is enough to take control of the target or to rewrite its access.
  Evidence: principal=grace@viveka.lab, right=WriteDacl, target=svc-sql@viveka.lab, inherited=False
- **critical** `rbcd-writer@viveka.lab|addallowedtoact|viveka-dc.viveka.lab` — rbcd-writer@viveka.lab holds AddAllowedToAct on viveka-dc.viveka.lab. That right is enough to take control of the target or to rewrite its access.
  Evidence: principal=rbcd-writer@viveka.lab, right=AddAllowedToAct, target=viveka-dc.viveka.lab, inherited=False
- **critical** `yara@viveka.lab|writeowner|enterprise admins@viveka.lab` — yara@viveka.lab holds WriteOwner on enterprise admins@viveka.lab. That right is enough to take control of the target or to rewrite its access.
  Evidence: principal=yara@viveka.lab, right=WriteOwner, target=enterprise admins@viveka.lab, inherited=False
- **medium** `uma@viveka.lab|allextendedrights|carol@viveka.lab` — uma@viveka.lab holds AllExtendedRights on carol@viveka.lab. That right is enough to take control of the target or to rewrite its access.
  Evidence: principal=uma@viveka.lab, right=AllExtendedRights, target=carol@viveka.lab, inherited=False

### DCSYNC

A non-Tier-0 principal holds both replicating-directory-changes rights on the domain.

ATT&CK: [T1003.006](https://attack.mitre.org/techniques/T1003/006/) OS Credential Dumping: DCSync.

Remediation: Remove Replicating Directory Changes All from the principal. Leave replication rights with domain controller accounts and reviewed directory-synchronization identities only.

- **critical** `victor@viveka.lab` — victor@viveka.lab holds Replicating Directory Changes and Replicating Directory Changes All on viveka.lab.
  Evidence: principal=victor@viveka.lab, domain=viveka.lab

### ADCS_ESC1

A published template lets a non-Tier-0 principal enroll, supply the subject, and obtain a client-authentication certificate without approval.

ATT&CK: [T1649](https://attack.mitre.org/techniques/T1649/) Steal or Forge Authentication Certificates.

Remediation: Stop building the subject from the request, or remove client-authentication EKUs, or turn on manager approval. Restrict Enroll to a small group.

- **critical** `vulnuser@viveka.lab` — contractors@viveka.lab can enroll vulnuser@viveka.lab. A published template lets a non-Tier-0 principal enroll, supply the subject, and obtain a client-authentication certificate without approval.
  Evidence: object=vulnuser@viveka.lab, principals=[contractors@viveka.lab], schema_version=2, ekus=[1.3.6.1.5.5.7.3.2]

### ADCS_ESC2

A published template has the Any Purpose EKU or no EKU restriction and is open to a non-Tier-0 principal.

ATT&CK: [T1649](https://attack.mitre.org/techniques/T1649/) Steal or Forge Authentication Certificates.

Remediation: Set only the EKUs the service needs. Restrict Enroll or require manager approval.

- **critical** `anypurpose@viveka.lab` — pete@viveka.lab can enroll anypurpose@viveka.lab. A published template has the Any Purpose EKU or no EKU restriction and is open to a non-Tier-0 principal.
  Evidence: object=anypurpose@viveka.lab, principals=[pete@viveka.lab], schema_version=2, ekus=[2.5.29.37.0]

### ADCS_ESC3

A non-Tier-0 principal can enroll a Certificate Request Agent certificate.

ATT&CK: [T1649](https://attack.mitre.org/techniques/T1649/) Steal or Forge Authentication Certificates.

Remediation: Restrict enrollment of the agent template and require manager approval. On the CA, limit enrollment agents to named accounts and templates.

- **critical** `agenttmpl@viveka.lab` — agent-enroll@viveka.lab can enroll agenttmpl@viveka.lab. A non-Tier-0 principal can enroll a Certificate Request Agent certificate.
  Evidence: object=agenttmpl@viveka.lab, principals=[agent-enroll@viveka.lab], schema_version=2, ekus=[1.3.6.1.4.1.311.20.2.1], on_behalf_template=onbehalf@viveka.lab

### ADCS_ESC4

A non-Tier-0 principal can modify a certificate template.

ATT&CK: [T1649](https://attack.mitre.org/techniques/T1649/) Steal or Forge Authentication Certificates.

Remediation: Remove GenericAll, GenericWrite, WriteDacl, WriteOwner, and ownership from non-PKI administrators on the template.

- **high** `writabletmpl@viveka.lab` — peggy@viveka.lab can control writabletmpl@viveka.lab. A non-Tier-0 principal can modify a certificate template.
  Evidence: object=writabletmpl@viveka.lab, principals=[peggy@viveka.lab], schema_version=2, ekus=[1.3.6.1.5.5.7.3.1]

### ADCS_ESC5

A non-Tier-0 principal can modify a PKI container or CA object outside the CA manager roles.

ATT&CK: [T1649](https://attack.mitre.org/techniques/T1649/) Steal or Forge Authentication Certificates.

Remediation: Restore ownership and write access on Public Key Services objects to Tier 0 PKI administrators.

- **high** `cn=certificate templates,cn=public key services,cn=services,cn=configuration,dc=viveka,dc=lab` — pki-writer@viveka.lab can control cn=certificate templates,cn=public key services,cn=services,cn=configuration,dc=viveka,dc=lab. A non-Tier-0 principal can modify a PKI container or CA object outside the CA manager roles.
  Evidence: object=cn=certificate templates,cn=public key services,cn=services,cn=configuration,dc=viveka,dc=lab, principals=[pki-writer@viveka.lab], schema_version=, ekus=

### ADCS_ESC7

A non-Tier-0 principal has Manage CA or Manage certificates on an enterprise CA.

ATT&CK: [T1649](https://attack.mitre.org/techniques/T1649/) Steal or Forge Authentication Certificates.

Remediation: Remove Manage CA and Manage certificates from everyone except a small Tier 0 PKI group.

- **critical** `viveka-ca@viveka.lab` — ca-operator@viveka.lab has ManageCA on viveka-ca@viveka.lab.
  Evidence: object=viveka-ca@viveka.lab, principals=[ca-operator@viveka.lab], right=ManageCA

### ADCS_ESC9

A published authentication template sets CT_FLAG_NO_SECURITY_EXTENSION, so issued certificates omit the SID security extension.

ATT&CK: [T1649](https://attack.mitre.org/techniques/T1649/) Steal or Forge Authentication Certificates.

Remediation: Clear CT_FLAG_NO_SECURITY_EXTENSION. Keep strong certificate binding enforced on domain controllers.

- **high** `nosecext@viveka.lab` — sidext-user@viveka.lab can enroll nosecext@viveka.lab. A published authentication template sets CT_FLAG_NO_SECURITY_EXTENSION, so issued certificates omit the SID security extension.
  Evidence: object=nosecext@viveka.lab, principals=[sidext-user@viveka.lab], schema_version=2, ekus=[1.3.6.1.5.5.7.3.2]

### ADCS_ESC13

A template includes an issuance policy that is linked to a directory group, and a non-Tier-0 principal can enroll.

ATT&CK: [T1649](https://attack.mitre.org/techniques/T1649/) Steal or Forge Authentication Certificates.

Remediation: Remove the msDS-OIDToGroupLink from the issuance policy, or restrict enrollment and require approval on that template.

- **critical** `amatemplate@viveka.lab` — ama-user@viveka.lab can enroll amatemplate@viveka.lab, whose issuance policy links authentication to domain admins@viveka.lab.
  Evidence: object=amatemplate@viveka.lab, principals=[ama-user@viveka.lab], group=domain admins@viveka.lab, oid=2.999.1.1

### ADCS_ESC14

altSecurityIdentities contains a subject-only or RFC822 mapping.

ATT&CK: [T1649](https://attack.mitre.org/techniques/T1649/) Steal or Forge Authentication Certificates.

Remediation: Replace weak explicit mappings with issuer-and-serial, SKI, or SHA1 public-key mappings. Remove mappings that are no longer required.

- **high** `mapped-admin@viveka.lab` — mapped-admin@viveka.lab has a subject-only or RFC822 altSecurityIdentities mapping.
  Evidence: object=mapped-admin@viveka.lab, mappings=[X509:&lt;S&gt;CN=Administrator]

### ADCS_ESC15

A schema version 1 template lets the enrollee supply the subject. On a CA without the November 2024 update this is CVE-2024-49019 (EKUwu).

ATT&CK: [T1649](https://attack.mitre.org/techniques/T1649/) Steal or Forge Authentication Certificates.

Remediation: Install the November 2024 CA update or later, clear 'Supply in the request', and restrict Enroll. This audit cannot see the CA patch level.

- **high** `schema1@viveka.lab` — legacy-enroll@viveka.lab can enroll schema1@viveka.lab. A schema version 1 template lets the enrollee supply the subject. On a CA without the November 2024 update this is CVE-2024-49019 (EKUwu).
  Evidence: object=schema1@viveka.lab, principals=[legacy-enroll@viveka.lab], schema_version=1, ekus=[1.3.6.1.5.5.7.3.1]

### STALE_PRIVILEGED

An enabled privileged account has not authenticated within the staleness window.

ATT&CK: [T1078.002](https://attack.mitre.org/techniques/T1078/002/) Valid Accounts: Domain Accounts.

Remediation: Disable the account and remove it from privileged groups. Confirm with the owner before deleting it.

- **high** `oldadmin@viveka.lab` — oldadmin@viveka.lab is enabled and privileged, with no authentication in 426 days.
  Evidence: account=oldadmin@viveka.lab, age_days=426, threshold_days=90
- **high** `viveka.admin@viveka.lab` — viveka.admin@viveka.lab is enabled and privileged, with no authentication in 212 days.
  Evidence: account=viveka.admin@viveka.lab, age_days=212, threshold_days=90
- **medium** `svc-viveka-backup@viveka.lab` — svc-viveka-backup@viveka.lab is enabled and privileged, with no authentication in 182 days.
  Evidence: account=svc-viveka-backup@viveka.lab, age_days=182, threshold_days=90

### CHOKEPOINT

Removing this relationship disconnects more than one principal from Tier 0.

ATT&CK: [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation.

Remediation: Remove the relationship, then re-run the audit and confirm the disconnected principals no longer have a path.

- **high** `contractors@viveka.lab|adcsescalation|domain admins@viveka.lab|esc1` — Removing AdcsEscalation (ESC1) from contractors@viveka.lab to domain admins@viveka.lab disconnects 4 principals from Tier 0.
  Evidence: source=contractors@viveka.lab, target=domain admins@viveka.lab, kind=AdcsEscalation, detail=ESC1, disconnects=4, on_shortest_paths=4
- **high** `helpdesk-admins@viveka.lab|genericall|domain admins@viveka.lab|` — Removing GenericAll from helpdesk-admins@viveka.lab to domain admins@viveka.lab disconnects 3 principals from Tier 0.
  Evidence: source=helpdesk-admins@viveka.lab, target=domain admins@viveka.lab, kind=GenericAll, detail=, disconnects=3, on_shortest_paths=3

## Limits

Deny and audit ACEs are not evaluated, so an allow that a deny would block is still reported. Tier 0 is computed from objects in the export plus well-known SIDs; a group that was not exported is invisible. Edge costs are a fixed ranking, not a probability. Interactive logon sessions are not treated as paths. Last-logon timestamps can lag by the domain's replication interval. ESC6 and ESC8 are reported only when the export contains CA registry or web-enrollment fields. ESC10, ESC11, ESC12, and ESC16 are out of scope for a directory export. ESC15 cannot see whether the November 2024 CA update is installed. Stock default ACEs from baseline stock-ad-1 are listed under Default but review and are not counted in the finding total or the exit code unless --include-defaults is set.

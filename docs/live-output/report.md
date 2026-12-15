# Active Directory attack-path audit

Authorized use only. Analyze exports from Active Directory environments you own or are explicitly authorized to assess. This tool does not collect data, authenticate, or contact a domain.

## Dataset

- As of: 2026-12-15T00:00:00+00:00
- Stale window: 90 days
- Objects: 65
- Tier 0 objects: 12
- Relationships: 47
- Principals with a path to Tier 0: 5
- Inputs: samples/live/directory.ldif

## Summary

12 findings: 5 critical, 4 high, 3 medium.

Work the table from the top. `paths cut` is how many principals lose every path to Tier 0 if that relationship is removed.

| Priority | Severity | Rule | Object | Paths cut |
| --- | --- | --- | --- | --- |
| 1 | critical | ADCS_ESC1 | vivekauser@viveka.lab | 1 |
| 2 | critical | CONSTRAINED_DELEGATION | ivan@viveka.lab | 1 |
| 3 | critical | DANGEROUS_ACE | fiona@viveka.lab\|genericall\|administrator@viveka.lab | 1 |
| 4 | critical | DCSYNC | victor@viveka.lab | 1 |
| 5 | high | CONSTRAINED_DELEGATION | legacy-deleg@viveka.lab | 1 |
| 6 | critical | KERBEROAST_PRIVILEGED | svc-sql@viveka.lab | 0 |
| 7 | high | ASREP_ROASTABLE | sam@viveka.lab | 0 |
| 8 | high | STALE_PRIVILEGED | viveka.admin@viveka.lab | 0 |
| 9 | high | UNCONSTRAINED_DELEGATION | heidi@viveka.lab | 0 |
| 10 | medium | ASREP_ROASTABLE | carol@viveka.lab | 0 |
| 11 | medium | KERBEROAST_SERVICE | svc-web@viveka.lab | 0 |
| 12 | medium | STALE_PRIVILEGED | svc-viveka-backup@viveka.lab | 0 |

## Choke points

No relationship disconnects more than one principal.

## Paths to Tier 0

The first path is the lowest-cost path. A second path is shown when fewer hops exist at a higher cost.

### carol@viveka.lab

- lowest cost: cost 2, 1 hop(s). carol@viveka.lab -AdcsEscalation (ESC1)-> domain admins@viveka.lab

### fiona@viveka.lab

- lowest cost: cost 2, 1 hop(s). fiona@viveka.lab -GenericAll-> administrator@viveka.lab

### victor@viveka.lab

- lowest cost: cost 2, 1 hop(s). victor@viveka.lab -DCSync-> viveka.lab

### ivan@viveka.lab

- lowest cost: cost 3, 1 hop(s). ivan@viveka.lab -AllowedToDelegate (protocol-transition)-> viveka-dc.viveka.lab

### legacy-deleg@viveka.lab

- lowest cost: cost 5, 1 hop(s). legacy-deleg@viveka.lab -AllowedToDelegate (existing-authentication)-> viveka-dc.viveka.lab


## Findings

### KERBEROAST_PRIVILEGED

An enabled user account has a service principal name and is Tier 0 or otherwise privileged.

ATT&CK: [T1558.003](https://attack.mitre.org/techniques/T1558/003/) Steal or Forge Kerberos Tickets: Kerberoasting.

Remediation: Remove the SPN if a computer account or group managed service account can host the service. If the SPN has to stay, remove the account from privileged groups and use a long random password held in a vault, or move the service to a group managed service account.

- **critical** `svc-sql@viveka.lab` — svc-sql@viveka.lab is enabled and has service principal names. An enabled user account has a service principal name and is Tier 0 or otherwise privileged.
  Evidence: account=svc-sql@viveka.lab, spns=[MSSQLSvc/db.viveka.lab], privileged=True

### KERBEROAST_SERVICE

An enabled user account has a service principal name. Any domain user can obtain a service ticket for it.

ATT&CK: [T1558.003](https://attack.mitre.org/techniques/T1558/003/) Steal or Forge Kerberos Tickets: Kerberoasting.

Remediation: Prefer a group managed service account or a computer account. If a user account must keep the SPN, use a long random password and keep the account out of privileged groups.

- **medium** `svc-web@viveka.lab` — svc-web@viveka.lab is enabled and has service principal names. An enabled user account has a service principal name. Any domain user can obtain a service ticket for it.
  Evidence: account=svc-web@viveka.lab, spns=[HTTP/app.viveka.lab], privileged=False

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

### CONSTRAINED_DELEGATION

An account may delegate to a Tier 0 service, or may use protocol transition.

ATT&CK: [T1558](https://attack.mitre.org/techniques/T1558/) Steal or Forge Kerberos Tickets.

Remediation: Remove Tier 0 service names from msDS-AllowedToDelegateTo and clear 'Use any authentication protocol' (trustedToAuthForDelegation) unless a reviewed design requires it.

- **critical** `ivan@viveka.lab` — ivan@viveka.lab may delegate to cifs/VIVEKA-DC.viveka.lab. An account may delegate to a Tier 0 service, or may use protocol transition.
  Evidence: account=ivan@viveka.lab, protocol_transition=True, tier0_targets=[cifs/VIVEKA-DC.viveka.lab], other_targets=[], unresolved=[]
- **high** `legacy-deleg@viveka.lab` — legacy-deleg@viveka.lab may delegate to cifs/VIVEKA-DC.viveka.lab. An account may delegate to a Tier 0 service, or may use protocol transition.
  Evidence: account=legacy-deleg@viveka.lab, protocol_transition=False, tier0_targets=[cifs/VIVEKA-DC.viveka.lab], other_targets=[], unresolved=[]

### DANGEROUS_ACE

A non-Tier-0 principal holds a write-equivalent right on another directory object.

ATT&CK: [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation.

Remediation: Remove the access control entry. If an operational task needs access, grant a narrower right to a role group that is not broadly held.

- **critical** `fiona@viveka.lab|genericall|administrator@viveka.lab` — fiona@viveka.lab holds GenericAll on administrator@viveka.lab. That right is enough to take control of the target or to rewrite its access.
  Evidence: principal=fiona@viveka.lab, right=GenericAll, target=administrator@viveka.lab, inherited=False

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

- **critical** `vivekauser@viveka.lab` — carol@viveka.lab can enroll vivekauser@viveka.lab. A published template lets a non-Tier-0 principal enroll, supply the subject, and obtain a client-authentication certificate without approval.
  Evidence: object=vivekauser@viveka.lab, principals=[carol@viveka.lab], schema_version=2, ekus=[1.3.6.1.5.5.7.3.2]

### STALE_PRIVILEGED

An enabled privileged account has not authenticated within the staleness window.

ATT&CK: [T1078.002](https://attack.mitre.org/techniques/T1078/002/) Valid Accounts: Domain Accounts.

Remediation: Disable the account and remove it from privileged groups. Confirm with the owner before deleting it.

- **high** `viveka.admin@viveka.lab` — viveka.admin@viveka.lab is enabled and privileged, with no authentication in 212 days.
  Evidence: account=viveka.admin@viveka.lab, age_days=212, threshold_days=90
- **medium** `svc-viveka-backup@viveka.lab` — svc-viveka-backup@viveka.lab is enabled and privileged, with no authentication in 212 days.
  Evidence: account=svc-viveka-backup@viveka.lab, age_days=212, threshold_days=90

## Default but review

These match stock baseline stock-ad-1. They are severity info, they do not change the exit code, and `ad-audit measure` does not count them. Pass `--include-defaults` to score them as findings. See docs/explained/default-ace-baseline.md.

- **info** `account operators@viveka.lab|genericall|administrator@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|administrators@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|allowed rodc password replication group@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|asrep-disabled@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|backup operators@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|bob@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|carol@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|cert publishers@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|certificate service dcom access@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|cryptographic operators@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|denied rodc password replication group@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|distributed com users@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|dnsadmins@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|dnsupdateproxy@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|domain admins@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|domain computers@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|domain controllers@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|domain guests@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|domain users@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|enterprise admins@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|enterprise read-only domain controllers@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|event log readers@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|fiona@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|group policy creator owners@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|guest@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|guests@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|heidi@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|iis_iusrs@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|incoming forest trust builders@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|ivan@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|krbtgt@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|legacy-deleg@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|network configuration operators@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|newadmin@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|performance log users@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|performance monitor users@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|pre-windows 2000 compatible access@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|print operators@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|protected users@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|ras and ias servers@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|read-only domain controllers@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|remote desktop users@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|replicator@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|sam@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|schema admins@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|server operators@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|svc-sql@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|svc-viveka-backup@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|svc-web@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|terminal server license servers@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|users@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|victor@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|viveka-dc.viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|viveka.admin@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|wendy@viveka.lab` — ao-genericall-default
- **info** `account operators@viveka.lab|genericall|windows authorization access group@viveka.lab` — ao-genericall-default
- **info** `dnsadmins@viveka.lab|writedacl|cn=microsoftdns,cn=system,dc=viveka,dc=lab` — dnsadmins-microsoftdns
- **info** `s-1-5-21-3521553651-1994502970-772877846-526|genericall|cn=keys,dc=viveka,dc=lab` — key-admins-keys
- **info** `s-1-5-21-3521553651-1994502970-772877846-527|genericall|cn=keys,dc=viveka,dc=lab` — key-admins-keys
- **info** `s-1-5-9|genericall|cn=keys,dc=viveka,dc=lab` — enterprise-dc-keys-or-dns
- **info** `s-1-5-9|writedacl|cn=microsoftdns,cn=system,dc=viveka,dc=lab` — enterprise-dc-keys-or-dns

## Limits

Deny and audit ACEs are not evaluated, so an allow that a deny would block is still reported. Tier 0 is computed from objects in the export plus well-known SIDs; a group that was not exported is invisible. Edge costs are a fixed ranking, not a probability. Interactive logon sessions are not treated as paths. Last-logon timestamps can lag by the domain's replication interval. ESC6 and ESC8 are reported only when the export contains CA registry or web-enrollment fields. ESC10, ESC11, ESC12, and ESC16 are out of scope for a directory export. ESC15 cannot see whether the November 2024 CA update is installed. Stock default ACEs from baseline stock-ad-1 are listed under Default but review and are not counted in the finding total or the exit code unless --include-defaults is set.

## Collection warnings

- samples/live/directory.ldif: unresolved member CN=S-1-5-11,CN=ForeignSecurityPrincipals,DC=viveka,DC=lab
- samples/live/directory.ldif: unresolved member CN=S-1-5-9,CN=ForeignSecurityPrincipals,DC=viveka,DC=lab
- samples/live/directory.ldif: unresolved member CN=S-1-5-11,CN=ForeignSecurityPrincipals,DC=viveka,DC=lab
- samples/live/directory.ldif: unresolved member CN=S-1-5-4,CN=ForeignSecurityPrincipals,DC=viveka,DC=lab
- samples/live/directory.ldif: unresolved member CN=S-1-5-17,CN=ForeignSecurityPrincipals,DC=viveka,DC=lab

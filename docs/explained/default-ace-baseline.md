# Stock AD/Samba default ACE baseline

## Beginner explanation

A new domain already contains access that the schema and the domain-prep steps wrote. Account Operators can fully control an ordinary user. DnsAdmins can control the Microsoft DNS container. Key Admins can control `CN=Keys`. Those lines are not a mistake an administrator typed. The tool still lists them, under **Default but review**, at severity `info`. They do not change the exit code, and `ad-audit measure` does not count them as true or false positives.

`--include-defaults` turns the same rows into ordinary findings and adds the attack-graph edges.

The baseline id is `stock-ad-1`, version `1` (2026-12-15). The constants live in `src/ad_attack_path_audit/rules/baseline.py`. A later change to the list uses a new id.

## What version 1 matches

| Entry | Principal | Right | Object |
| --- | --- | --- | --- |
| `ao-genericall-default` | Account Operators, `S-1-5-32-548` (SDDL `AO`), including a BloodHound id such as `ESSOS.LOCAL-S-1-5-32-548` | `GenericAll` | A user, group, or computer. |
| `dnsadmins-microsoftdns` | The domain group whose name is DnsAdmins | `GenericAll`, `WriteDacl`, `WriteOwner`, or `GenericWrite` | An object whose DN contains `CN=MicrosoftDNS`. |
| `key-admins-keys` | Key Admins (RID 526) or Enterprise Key Admins (RID 527) | Those same four rights | An object whose DN contains `CN=Keys`. |
| `enterprise-dc-keys-or-dns` | Enterprise Domain Controllers, `S-1-5-9` (SDDL `ED`) | Those same four rights | `CN=Keys` or `CN=MicrosoftDNS`. |

Anything else stays a scored finding. Account Operators `WriteDacl` is not the class default, so it is still reported. Full control for Enterprise Key Admins on the domain head, which Windows Server 2016 domain prep added by mistake, is not this baseline either.

## Where the entries come from

The user, group, and computer classes each ship this ACE in `defaultSecurityDescriptor`:

```text
(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;AO)
```

That mask is full control. Active Directory applies the class default when the object is created, in `CN=Users` and in any other container. AdminSDHolder later replaces the descriptor on protected objects. The citations:

- [MS-ADSC class user](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/719c0035-2aa4-4ca6-b763-41a758bd2410)
- [MS-ADSC class group](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/2d27d2b1-8820-475b-85fd-c528b6e12a5d)
- [MS-ADSC class computer](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/142185a8-2e23-4628-b002-cf31d57bb37a)
- [Default security descriptor](https://learn.microsoft.com/en-us/windows/win32/ad/default-security-descriptor)
- [MS-ADTS security descriptor defaulting](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/5ba06266-a8ef-4d34-9c29-411676249bcd)
- [SDDL alias `AO`](https://learn.microsoft.com/en-us/windows/win32/secauthz/sid-strings)

Windows Server 2016 domain prep creates `CN=Keys` and grants full control to Enterprise Admins, Domain Admins, SYSTEM, Domain Controllers (`DD`), Enterprise Domain Controllers (`ED`), Key Admins, and Enterprise Key Admins. Samba 4.19.5 implements those steps as operations 82 and 83. The DNS container descriptor in the same release grants the same broad mask to DnsAdmins and to `ED`.

- [Active Directory domain-wide updates](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/deploy/domain-wide-updates) (operations 82 and 83)
- [Samba 4.19.5 `domain_update.py`](https://github.com/samba-team/samba/blob/samba-4.19.5/python/samba/domain_update.py) (`operation_82`, `operation_83`)
- [Samba 4.19.5 `descriptor.py`](https://github.com/samba-team/samba/blob/samba-4.19.5/python/samba/descriptor.py) (`get_dns_domain_microsoft_dns_descriptor`)

SYSTEM (`S-1-5-18`), Enterprise Domain Controllers (`S-1-5-9`), and the domain's own domain controllers are Tier 0 in every check, including the AD CS writer check. They are not baseline rows. A stock descriptor whose only extra writer is SYSTEM produces no ESC4 or ESC5 finding. [Well-known SIDs](https://learn.microsoft.com/en-us/windows/win32/secauthz/well-known-sids).

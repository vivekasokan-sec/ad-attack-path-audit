"""MITRE ATT&CK references checked against attack.mitre.org on 2026-12-15.

Tactic TA0005 is published as "Stealth" (the page last modified 2026-05-12).
Older prose on some technique pages still says "Defense Evasion"; the tactic
label used here is the current one.
"""

from __future__ import annotations

from ad_attack_path_audit.models import AttackRef

KERBEROASTING = AttackRef(
    technique="T1558.003",
    name="Steal or Forge Kerberos Tickets: Kerberoasting",
    tactic="Credential Access",
    url="https://attack.mitre.org/techniques/T1558/003/",
)
ASREP_ROASTING = AttackRef(
    technique="T1558.004",
    name="Steal or Forge Kerberos Tickets: AS-REP Roasting",
    tactic="Credential Access",
    url="https://attack.mitre.org/techniques/T1558/004/",
)
KERBEROS_TICKETS = AttackRef(
    technique="T1558",
    name="Steal or Forge Kerberos Tickets",
    tactic="Credential Access",
    url="https://attack.mitre.org/techniques/T1558/",
)
AUTH_CERTIFICATES = AttackRef(
    technique="T1649",
    name="Steal or Forge Authentication Certificates",
    tactic="Credential Access",
    url="https://attack.mitre.org/techniques/T1649/",
)
DCSYNC = AttackRef(
    technique="T1003.006",
    name="OS Credential Dumping: DCSync",
    tactic="Credential Access",
    url="https://attack.mitre.org/techniques/T1003/006/",
)
ACCOUNT_MANIPULATION = AttackRef(
    technique="T1098",
    name="Account Manipulation",
    tactic="Persistence, Privilege Escalation",
    url="https://attack.mitre.org/techniques/T1098/",
)
ADDITIONAL_GROUPS = AttackRef(
    technique="T1098.007",
    name="Account Manipulation: Additional Local or Domain Groups",
    tactic="Persistence, Privilege Escalation",
    url="https://attack.mitre.org/techniques/T1098/007/",
)
DOMAIN_ACCOUNTS = AttackRef(
    technique="T1078.002",
    name="Valid Accounts: Domain Accounts",
    tactic="Stealth, Persistence, Privilege Escalation, Initial Access",
    url="https://attack.mitre.org/techniques/T1078/002/",
)

CATALOG: dict[str, AttackRef] = {
    ref.technique: ref
    for ref in (
        KERBEROASTING,
        ASREP_ROASTING,
        KERBEROS_TICKETS,
        AUTH_CERTIFICATES,
        DCSYNC,
        ACCOUNT_MANIPULATION,
        ADDITIONAL_GROUPS,
        DOMAIN_ACCOUNTS,
    )
}

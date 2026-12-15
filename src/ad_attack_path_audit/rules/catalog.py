"""Rule identifiers shared by the report, SARIF output, and tests."""

from __future__ import annotations

from dataclasses import dataclass

from ad_attack_path_audit.attack import (
    ACCOUNT_MANIPULATION,
    ADDITIONAL_GROUPS,
    ASREP_ROASTING,
    AUTH_CERTIFICATES,
    DCSYNC,
    DOMAIN_ACCOUNTS,
    KERBEROASTING,
    KERBEROS_TICKETS,
)
from ad_attack_path_audit.models import AttackRef


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    summary: str
    remediation: str
    attack: AttackRef


RULES: tuple[Rule, ...] = (
    Rule(
        "KERBEROAST_PRIVILEGED",
        "Kerberoastable privileged account",
        "An enabled user account has a service principal name and is Tier 0 or otherwise privileged.",
        "Remove the SPN if a computer account or group managed service account can host the service. "
        "If the SPN has to stay, remove the account from privileged groups and use a long random password "
        "held in a vault, or move the service to a group managed service account.",
        KERBEROASTING,
    ),
    Rule(
        "KERBEROAST_SERVICE",
        "Kerberoastable service account",
        "An enabled user account has a service principal name. Any domain user can obtain a service ticket for it.",
        "Prefer a group managed service account or a computer account. If a user account must keep the SPN, "
        "use a long random password and keep the account out of privileged groups.",
        KERBEROASTING,
    ),
    Rule(
        "ASREP_ROASTABLE",
        "AS-REP roastable account",
        "An enabled user does not require Kerberos pre-authentication.",
        "Clear 'Do not require Kerberos preauthentication' on the account. Keep pre-authentication enabled "
        "unless a specific legacy client has been confirmed to require the exception.",
        ASREP_ROASTING,
    ),
    Rule(
        "UNCONSTRAINED_DELEGATION",
        "Unconstrained delegation",
        "A non-domain-controller account is trusted for delegation to any service.",
        "Disable unconstrained delegation. Use constrained delegation without protocol transition only where "
        "a named service must receive delegated credentials. Domain controllers are excluded because they "
        "require this flag.",
        KERBEROS_TICKETS,
    ),
    Rule(
        "CONSTRAINED_DELEGATION",
        "Constrained delegation",
        "An account may delegate to a Tier 0 service, or may use protocol transition.",
        "Remove Tier 0 service names from msDS-AllowedToDelegateTo and clear 'Use any authentication protocol' "
        "(trustedToAuthForDelegation) unless a reviewed design requires it.",
        KERBEROS_TICKETS,
    ),
    Rule(
        "RBCD_DELEGATION",
        "Resource-based constrained delegation",
        "msDS-AllowedToActOnBehalfOfOtherIdentity lists a principal that is not Tier 0.",
        "Clear that attribute on the target computer, or replace the entry with an approved principal. "
        "Treat an entry on a domain controller as a Tier 0 incident.",
        ACCOUNT_MANIPULATION,
    ),
    Rule(
        "DANGEROUS_ACE",
        "Dangerous object control",
        "A non-Tier-0 principal holds a write-equivalent right on another directory object.",
        "Remove the access control entry. If an operational task needs access, grant a narrower right to a "
        "role group that is not broadly held.",
        ACCOUNT_MANIPULATION,
    ),
    Rule(
        "DCSYNC",
        "Directory replication rights",
        "A non-Tier-0 principal holds both replicating-directory-changes rights on the domain.",
        "Remove Replicating Directory Changes All from the principal. Leave replication rights with domain "
        "controller accounts and reviewed directory-synchronization identities only.",
        DCSYNC,
    ),
    Rule(
        "ADCS_ESC1",
        "ESC1 certificate template",
        "A published template lets a non-Tier-0 principal enroll, supply the subject, and obtain a client-authentication certificate without approval.",
        "Stop building the subject from the request, or remove client-authentication EKUs, or turn on manager approval. Restrict Enroll to a small group.",
        AUTH_CERTIFICATES,
    ),
    Rule(
        "ADCS_ESC2",
        "ESC2 certificate template",
        "A published template has the Any Purpose EKU or no EKU restriction and is open to a non-Tier-0 principal.",
        "Set only the EKUs the service needs. Restrict Enroll or require manager approval.",
        AUTH_CERTIFICATES,
    ),
    Rule(
        "ADCS_ESC3",
        "ESC3 enrollment agent template",
        "A non-Tier-0 principal can enroll a Certificate Request Agent certificate.",
        "Restrict enrollment of the agent template and require manager approval. On the CA, limit enrollment agents to named accounts and templates.",
        AUTH_CERTIFICATES,
    ),
    Rule(
        "ADCS_ESC4",
        "ESC4 template control",
        "A non-Tier-0 principal can modify a certificate template.",
        "Remove GenericAll, GenericWrite, WriteDacl, WriteOwner, and ownership from non-PKI administrators on the template.",
        AUTH_CERTIFICATES,
    ),
    Rule(
        "ADCS_ESC5",
        "ESC5 PKI object control",
        "A non-Tier-0 principal can modify a PKI container or CA object outside the CA manager roles.",
        "Restore ownership and write access on Public Key Services objects to Tier 0 PKI administrators.",
        AUTH_CERTIFICATES,
    ),
    Rule(
        "ADCS_ESC6",
        "ESC6 CA subject-name flag",
        "A CA has EDITF_ATTRIBUTESUBJECTALTNAME2, so requests can carry a subject alternative name the template did not intend.",
        "Clear EDITF_ATTRIBUTESUBJECTALTNAME2 in the CA policy EditFlags and restart the certificate service. Prefer subject information taken from the directory.",
        AUTH_CERTIFICATES,
    ),
    Rule(
        "ADCS_ESC7",
        "ESC7 CA control",
        "A non-Tier-0 principal has Manage CA or Manage certificates on an enterprise CA.",
        "Remove Manage CA and Manage certificates from everyone except a small Tier 0 PKI group.",
        AUTH_CERTIFICATES,
    ),
    Rule(
        "ADCS_ESC8",
        "ESC8 web enrollment endpoint",
        "The CA collection reports an HTTP enrollment endpoint, or HTTPS without extended protection.",
        "Disable HTTP enrollment. Where web enrollment stays, require HTTPS and extended protection for authentication.",
        AUTH_CERTIFICATES,
    ),
    Rule(
        "ADCS_ESC9",
        "ESC9 security extension disabled",
        "A published authentication template sets CT_FLAG_NO_SECURITY_EXTENSION, so issued certificates omit the SID security extension.",
        "Clear CT_FLAG_NO_SECURITY_EXTENSION. Keep strong certificate binding enforced on domain controllers.",
        AUTH_CERTIFICATES,
    ),
    Rule(
        "ADCS_ESC13",
        "ESC13 issuance-policy group link",
        "A template includes an issuance policy that is linked to a directory group, and a non-Tier-0 principal can enroll.",
        "Remove the msDS-OIDToGroupLink from the issuance policy, or restrict enrollment and require approval on that template.",
        AUTH_CERTIFICATES,
    ),
    Rule(
        "ADCS_ESC14",
        "ESC14 weak explicit certificate mapping",
        "altSecurityIdentities contains a subject-only or RFC822 mapping.",
        "Replace weak explicit mappings with issuer-and-serial, SKI, or SHA1 public-key mappings. Remove mappings that are no longer required.",
        AUTH_CERTIFICATES,
    ),
    Rule(
        "ADCS_ESC15",
        "ESC15 schema-version-1 subject supply",
        "A schema version 1 template lets the enrollee supply the subject. On a CA without the November 2024 update this is CVE-2024-49019 (EKUwu).",
        "Install the November 2024 CA update or later, clear 'Supply in the request', and restrict Enroll. This audit cannot see the CA patch level.",
        AUTH_CERTIFICATES,
    ),
    Rule(
        "STALE_PRIVILEGED",
        "Stale privileged account",
        "An enabled privileged account has not authenticated within the staleness window.",
        "Disable the account and remove it from privileged groups. Confirm with the owner before deleting it.",
        DOMAIN_ACCOUNTS,
    ),
    Rule(
        "CHOKEPOINT",
        "Path choke point",
        "Removing this relationship disconnects more than one principal from Tier 0.",
        "Remove the relationship, then re-run the audit and confirm the disconnected principals no longer have a path.",
        ACCOUNT_MANIPULATION,
    ),
)

RULE_BY_ID = {rule.id: rule for rule in RULES}

# AddMember is the one dangerous ACE that maps to the more specific sub-technique.
ADD_MEMBER_ATTACK = ADDITIONAL_GROUPS

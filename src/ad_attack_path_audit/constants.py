"""Directory constants taken from published Microsoft schema and protocol docs.

Rights GUIDs:
- User-Force-Change-Password: 00299570-246d-11d0-a768-00aa006e0529
  ([MS-ADTS] control-access concordance; also the Reset Password extended right).
- Member attribute schemaIDGUID: bf9679c0-0de6-11d0-a285-00aa003049e2
  (Microsoft Learn, attribute ``member``).
- msDS-AllowedToActOnBehalfOfOtherIdentity schemaIDGUID:
  3f78c3e5-f79a-46bd-a0b8-9d18116ddc79 (Microsoft Learn / [MS-ADA2]).
- Certificate-Enrollment: 0e10c968-78fb-11d2-90d4-00c04f79dc55 ([MS-ADTS]).
- DS-Replication-Get-Changes-All: 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2
  (Microsoft Learn, extended right).
- DS-Replication-Get-Changes: 1131f6aa-9c07-11d1-f79f-00c04fc2dcd2
  (Microsoft Learn, extended right DS-Replication-Get-Changes).
- DS-Replication-Get-Changes-In-Filtered-Set: 89e95b76-444d-4c62-991a-0facbeda640c
  ([MS-ADTS] control-access concordance).

userAccountControl bits: Microsoft Learn "UserAccountControl property flags".
Certificate template flags: [MS-CRTD] msPKI-Enrollment-Flag and the name-flag
values published with the structure example (CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT
= 0x1, CT_FLAG_PEND_ALL_REQUESTS = 0x2, CT_FLAG_NO_SECURITY_EXTENSION = 0x80000).

CA access masks CA_ACCESS_ADMIN (0x1) and CA_ACCESS_OFFICER (0x2) are the
Certificate Services security-descriptor rights (Manage CA / Manage certificates)
from the Windows certsrv.h definitions. They are applied only to enrollment-service
objects. Template enrollment uses the Certificate-Enrollment extended right, not these masks.
"""

from __future__ import annotations

# userAccountControl
UAC_ACCOUNTDISABLE = 0x00000002
UAC_NORMAL_ACCOUNT = 0x00000200
UAC_WORKSTATION_TRUST = 0x00001000
UAC_SERVER_TRUST = 0x00002000
UAC_DONT_EXPIRE_PASSWORD = 0x00010000
UAC_TRUSTED_FOR_DELEGATION = 0x00080000
UAC_DONT_REQ_PREAUTH = 0x00400000
UAC_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x01000000

# msPKI-Certificate-Name-Flag
CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT = 0x00000001
# msPKI-Enrollment-Flag
CT_FLAG_PEND_ALL_REQUESTS = 0x00000002
CT_FLAG_NO_SECURITY_EXTENSION = 0x00080000

# Access masks ([MS-ADTS] / [MS-DTYP])
GENERIC_ALL = 0x10000000
GENERIC_WRITE = 0x40000000
GENERIC_READ = 0x80000000
WRITE_DACL = 0x00040000
WRITE_OWNER = 0x00080000
CONTROL_ACCESS = 0x00000100
WRITE_PROP = 0x00000020
# Full control as stored by the directory UI when the generic bit is expanded.
FULL_CONTROL = 0x000F01FF

# Certificate Services CA security descriptor (enrollment-service objects only).
CA_ACCESS_ADMIN = 0x00000001
CA_ACCESS_OFFICER = 0x00000002

GUID_FORCE_CHANGE_PASSWORD = "00299570-246d-11d0-a768-00aa006e0529"
GUID_MEMBER = "bf9679c0-0de6-11d0-a285-00aa003049e2"
GUID_ALLOWED_TO_ACT = "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79"
GUID_ENROLL = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
GUID_GET_CHANGES = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
GUID_GET_CHANGES_ALL = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
GUID_GET_CHANGES_FILTERED = "89e95b76-444d-4c62-991a-0facbeda640c"

EXTENDED_RIGHTS: dict[str, str] = {
    GUID_FORCE_CHANGE_PASSWORD: "ForceChangePassword",
    GUID_ENROLL: "Enroll",
    GUID_GET_CHANGES: "GetChanges",
    GUID_GET_CHANGES_ALL: "GetChangesAll",
    GUID_GET_CHANGES_FILTERED: "GetChangesInFilteredSet",
}

WRITE_PROP_RIGHTS: dict[str, str] = {
    GUID_MEMBER: "AddMember",
    GUID_ALLOWED_TO_ACT: "AddAllowedToAct",
}

# EKUs. Any Purpose and the client-authentication family make a certificate
# usable for Kerberos PKINIT / Schannel logon. Empty EKU is handled separately.
EKU_CLIENT_AUTH = "1.3.6.1.5.5.7.3.2"
EKU_SMARTCARD_LOGON = "1.3.6.1.4.1.311.20.2.2"
EKU_PKINIT = "1.3.6.1.5.2.3.4"
EKU_ANY_PURPOSE = "2.5.29.37.0"
EKU_ENROLLMENT_AGENT = "1.3.6.1.4.1.311.20.2.1"
EKU_SERVER_AUTH = "1.3.6.1.5.5.7.3.1"
EKU_CODE_SIGNING = "1.3.6.1.5.5.7.3.3"

AUTH_EKUS = frozenset({EKU_CLIENT_AUTH, EKU_SMARTCARD_LOGON, EKU_PKINIT, EKU_ANY_PURPOSE})

# Well-known SIDs and RIDs (Microsoft Learn, "Well-known SIDs").
BUILTIN_ADMINISTRATORS = "S-1-5-32-544"
BUILTIN_ACCOUNT_OPERATORS = "S-1-5-32-548"
BUILTIN_SERVER_OPERATORS = "S-1-5-32-549"
BUILTIN_PRINT_OPERATORS = "S-1-5-32-550"
BUILTIN_BACKUP_OPERATORS = "S-1-5-32-551"
EVERYONE = "S-1-1-0"
AUTHENTICATED_USERS = "S-1-5-11"
CREATOR_OWNER = "S-1-3-0"
PRINCIPAL_SELF = "S-1-5-10"
LOCAL_SYSTEM = "S-1-5-18"
ENTERPRISE_DOMAIN_CONTROLLERS = "S-1-5-9"

TIER0_RIDS = frozenset({500, 502, 512, 516, 518, 519})
PRIVILEGED_RIDS = TIER0_RIDS | frozenset({520, 526, 527})

# SYSTEM, Enterprise Domain Controllers, and Builtin Administrators are Tier 0
# even when the export has no object for that SID. Domain controller computers
# are added from the directory (is_dc) when the graph is built.
TIER0_SIDS = frozenset({BUILTIN_ADMINISTRATORS, LOCAL_SYSTEM, ENTERPRISE_DOMAIN_CONTROLLERS})
PRIVILEGED_SIDS = TIER0_SIDS | frozenset(
    {
        BUILTIN_ACCOUNT_OPERATORS,
        BUILTIN_SERVER_OPERATORS,
        BUILTIN_PRINT_OPERATORS,
        BUILTIN_BACKUP_OPERATORS,
    }
)

# Compared to the group's sAMAccountName, or the label before "@" in the BloodHound name.
TIER0_GROUP_NAMES = frozenset(
    {
        "administrators",
        "domain admins",
        "enterprise admins",
        "schema admins",
        "domain controllers",
    }
)
PRIVILEGED_GROUP_NAMES = TIER0_GROUP_NAMES | frozenset(
    {
        "account operators",
        "server operators",
        "backup operators",
        "print operators",
        "dnsadmins",
        "key admins",
        "enterprise key admins",
        "group policy creator owners",
    }
)

IGNORED_PRINCIPALS = frozenset({CREATOR_OWNER, PRINCIPAL_SELF, LOCAL_SYSTEM})

# Lower cost means a more direct relationship. These are heuristics for ranking,
# not probabilities.
EDGE_COSTS: dict[str, int] = {
    "MemberOf": 1,
    "AddMember": 2,
    "AddSelf": 2,
    "ForceChangePassword": 2,
    "GenericAll": 2,
    "DCSync": 2,
    "ManageCA": 2,
    "AdcsEscalation": 2,
    "WriteDacl": 3,
    "WriteOwner": 3,
    "Owns": 3,
    "GenericWrite": 3,
    "AllExtendedRights": 3,
    "AddAllowedToAct": 3,
    "AllowedToAct": 3,
    "AllowedToDelegate": 3,
    "ManageCertificates": 3,
    "ReadGMSAPassword": 3,
    "WriteSPN": 3,
    "WriteAccountRestrictions": 3,
    "AdminTo": 4,
    "ReadLAPSPassword": 4,
    "SidHistory": 2,
}

DANGEROUS_RIGHTS = frozenset(
    {
        "GenericAll",
        "GenericWrite",
        "WriteDacl",
        "WriteOwner",
        "Owns",
        "AllExtendedRights",
        "ForceChangePassword",
        "AddMember",
        "AddSelf",
        "WriteSPN",
        "AddAllowedToAct",
        "ReadGMSAPassword",
        "ReadLAPSPassword",
        "WriteAccountRestrictions",
    }
)

# Rights that are modelled as their own findings, not DANGEROUS_ACE.
SPECIAL_ACE_RIGHTS = frozenset(
    {
        "GetChanges",
        "GetChangesAll",
        "GetChangesInFilteredSet",
        "Enroll",
        "AutoEnroll",
        "ManageCA",
        "ManageCertificates",
    }
)

ACE_RIGHT_ALIASES = {
    "genericall": "GenericAll",
    "genericwrite": "GenericWrite",
    "writedacl": "WriteDacl",
    "writeowner": "WriteOwner",
    "owns": "Owns",
    "allextendedrights": "AllExtendedRights",
    "forcechangepassword": "ForceChangePassword",
    "addmember": "AddMember",
    "addself": "AddSelf",
    "writespn": "WriteSPN",
    "addallowedtoact": "AddAllowedToAct",
    "readgmspassword": "ReadGMSAPassword",
    "readlapspassword": "ReadLAPSPassword",
    "writeaccountrestrictions": "WriteAccountRestrictions",
    "getchanges": "GetChanges",
    "getchangesall": "GetChangesAll",
    "getchangesinfilteredset": "GetChangesInFilteredSet",
    "enroll": "Enroll",
    "autoenroll": "AutoEnroll",
    "manageca": "ManageCA",
    "managecertificates": "ManageCertificates",
    "readproperties": "GenericRead",
    "genericread": "GenericRead",
}

AUTHORIZED_USE = (
    "Authorized use only. Analyze exports from Active Directory environments you own "
    "or are explicitly authorized to assess. This tool does not collect data, authenticate, "
    "or contact a domain."
)

DEFAULT_STALE_DAYS = 90
MAX_ZIP_FILES = 200
MAX_UNCOMPRESSED_BYTES = 200 * 1024 * 1024
MAX_OBJECTS = 200_000
MAX_LDIF_LINE = 1_000_000
CHOKE_EXACT_EDGE_LIMIT = 5_000

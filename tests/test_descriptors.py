"""Security-descriptor and timestamp codecs."""

from datetime import UTC, datetime

from ad_attack_path_audit.constants import (
    CA_ACCESS_ADMIN,
    CONTROL_ACCESS,
    FULL_CONTROL,
    GENERIC_ALL,
    GENERIC_READ,
    GENERIC_WRITE,
    GUID_ALLOWED_TO_ACT,
    GUID_ENROLL,
    GUID_FORCE_CHANGE_PASSWORD,
    GUID_GET_CHANGES,
    GUID_GET_CHANGES_ALL,
    GUID_MEMBER,
    WRITE_DACL,
    WRITE_OWNER,
    WRITE_PROP,
)
from ad_attack_path_audit.descriptors import (
    build_sd,
    decode_sid,
    encode_sid,
    parse_security_descriptor,
)
from ad_attack_path_audit.util import datetime_to_filetime, parse_time

OWNER = "S-1-5-21-1000000001-1000000002-1000000003-512"
HOLDER = "S-1-5-21-1000000001-1000000002-1000000003-1100"
CASES = [
    ("GenericAll", GENERIC_ALL, None, "user"),
    ("GenericWrite", GENERIC_WRITE, None, "user"),
    ("WriteDacl", WRITE_DACL, None, "user"),
    ("WriteOwner", WRITE_OWNER, None, "user"),
    ("AllExtendedRights", CONTROL_ACCESS, None, "user"),
    ("ForceChangePassword", CONTROL_ACCESS, GUID_FORCE_CHANGE_PASSWORD, "user"),
    ("AddMember", WRITE_PROP, GUID_MEMBER, "group"),
    ("AddAllowedToAct", WRITE_PROP, GUID_ALLOWED_TO_ACT, "computer"),
    ("Enroll", CONTROL_ACCESS, GUID_ENROLL, "certtemplate"),
    ("GetChanges", CONTROL_ACCESS, GUID_GET_CHANGES, "domain"),
    ("GetChangesAll", CONTROL_ACCESS, GUID_GET_CHANGES_ALL, "domain"),
    ("ManageCA", CA_ACCESS_ADMIN, None, "enterpriseca"),
]


def test_each_modeled_mask_roundtrips_to_its_right_name() -> None:
    for right, mask, guid, kind in CASES:
        blob = build_sd(OWNER, [(HOLDER, mask, guid)])
        _owner, aces = parse_security_descriptor(blob, target_kind=kind)
        assert [ace.right for ace in aces] == [right]
        assert aces[0].principal == HOLDER


def test_generic_read_and_ca_mask_are_not_confused() -> None:
    read_sd = build_sd(OWNER, [(HOLDER, GENERIC_READ, None)])
    assert parse_security_descriptor(read_sd, target_kind="user")[1] == []
    ca_mask_on_user = build_sd(OWNER, [(HOLDER, CA_ACCESS_ADMIN, None)])
    assert parse_security_descriptor(ca_mask_on_user, target_kind="user")[1] == []
    full = build_sd(OWNER, [(HOLDER, FULL_CONTROL, None)])
    assert parse_security_descriptor(full, target_kind="user")[1][0].right == "GenericAll"


def test_sddl_aliases_and_well_known_sids() -> None:
    text = f"O:{OWNER}G:{OWNER}D:(A;;GA;;;{HOLDER})(A;;WD;;;BA)"
    owner, aces = parse_security_descriptor(text, target_kind="user")
    assert owner == OWNER
    assert {(ace.principal, ace.right) for ace in aces} == {
        (HOLDER, "GenericAll"),
        ("S-1-5-32-544", "WriteDacl"),
    }
    for value in (OWNER, "S-1-5-32-544", "S-1-5-21-1000000001-1000000002-1000000003"):
        decoded, consumed = decode_sid(encode_sid(value))
        assert decoded == value
        assert consumed == len(encode_sid(value))


def test_time_formats() -> None:
    moment = datetime(2026, 6, 1, tzinfo=UTC)
    assert parse_time(datetime_to_filetime(moment)) == moment
    assert parse_time("20260601000000.0Z") == moment
    assert parse_time("2026-06-01T00:00:00Z") == moment
    assert parse_time(0) is None

"""Security-descriptor and SID codecs for offline LDIF exports.

Deny and audit ACEs are ignored. A deny ACE can hide an allow; that limit is
called out in the report. Only the allow rights this auditor understands are
returned.
"""

from __future__ import annotations

import struct
import uuid

from ad_attack_path_audit.constants import (
    CA_ACCESS_ADMIN,
    CA_ACCESS_OFFICER,
    CONTROL_ACCESS,
    EXTENDED_RIGHTS,
    FULL_CONTROL,
    GENERIC_ALL,
    GENERIC_READ,
    GENERIC_WRITE,
    WRITE_DACL,
    WRITE_OWNER,
    WRITE_PROP,
    WRITE_PROP_RIGHTS,
)
from ad_attack_path_audit.models import Ace

_SE_DACL_PRESENT = 0x0004
_SE_SELF_RELATIVE = 0x8000
_ACCESS_ALLOWED = 0x00
_ACCESS_ALLOWED_OBJECT = 0x05
_ACE_OBJECT_TYPE_PRESENT = 0x1
_INHERITED_ACE = 0x10

_SDDL_ALIASES = {
    "SY": "S-1-5-18",
    "BA": "S-1-5-32-544",
    "AU": "S-1-5-11",
    "WD": "S-1-1-0",
    "CO": "S-1-3-0",
}


def encode_sid(sid: str) -> bytes:
    parts = sid.strip().split("-")
    if len(parts) < 3 or parts[0] != "S":
        raise ValueError(f"not a SID: {sid}")
    revision = int(parts[1])
    authority = int(parts[2])
    subauthorities = [int(part) for part in parts[3:]]
    if not 0 <= len(subauthorities) <= 15:
        raise ValueError(f"SID has too many subauthorities: {sid}")
    body = bytes([revision, len(subauthorities)]) + authority.to_bytes(6, "big")
    for sub in subauthorities:
        body += sub.to_bytes(4, "little")
    return body


def decode_sid(data: bytes, offset: int = 0) -> tuple[str, int]:
    if offset + 8 > len(data):
        raise ValueError("truncated SID")
    revision = data[offset]
    count = data[offset + 1]
    if count > 15 or offset + 8 + (4 * count) > len(data):
        raise ValueError("truncated SID")
    authority = int.from_bytes(data[offset + 2 : offset + 8], "big")
    subs = [
        str(struct.unpack_from("<I", data, offset + 8 + (4 * index))[0]) for index in range(count)
    ]
    sid = f"S-{revision}-{authority}"
    if subs:
        sid += "-" + "-".join(subs)
    return sid, 8 + (4 * count)


def _guid_bytes(text: str) -> bytes:
    return uuid.UUID(text).bytes_le


def _guid_text(data: bytes) -> str:
    return str(uuid.UUID(bytes_le=data))


def build_sd(
    owner: str,
    aces: list[tuple[str, int, str | None]],
    *,
    group: str | None = None,
) -> bytes:
    """Build a self-relative security descriptor.

    Each ACE is ``(sid, mask, object_type_guid_or_none)``.
    """
    encoded: list[bytes] = []
    for sid, mask, object_guid in aces:
        sid_bytes = encode_sid(sid)
        if object_guid:
            header_rest = struct.pack("<II", mask, _ACE_OBJECT_TYPE_PRESENT) + _guid_bytes(
                object_guid
            )
            body = header_rest + sid_bytes
            size = 4 + len(body)
            encoded.append(struct.pack("<BBH", _ACCESS_ALLOWED_OBJECT, 0, size) + body)
        else:
            body = struct.pack("<I", mask) + sid_bytes
            size = 4 + len(body)
            encoded.append(struct.pack("<BBH", _ACCESS_ALLOWED, 0, size) + body)
    ace_bytes = b"".join(encoded)
    revision = 4 if any(item[2] for item in aces) else 2
    acl_size = 8 + len(ace_bytes)
    acl = struct.pack("<BBHHH", revision, 0, acl_size, len(aces), 0) + ace_bytes
    owner_bytes = encode_sid(owner)
    group_bytes = encode_sid(group or owner)
    offset_owner = 20
    offset_group = offset_owner + len(owner_bytes)
    offset_dacl = offset_group + len(group_bytes)
    control = _SE_SELF_RELATIVE | _SE_DACL_PRESENT
    header = struct.pack("<BBHIIII", 1, 0, control, offset_owner, offset_group, 0, offset_dacl)
    return header + owner_bytes + group_bytes + acl


def principals_in_allow_aces(blob: bytes) -> list[str]:
    """Return every allow-ACE principal. RBCD descriptors are not limited to dangerous masks."""
    try:
        return _allow_principals(blob)
    except ValueError:
        return []


def parse_security_descriptor(
    blob: bytes | str, *, target_kind: str
) -> tuple[str | None, list[Ace]]:
    if isinstance(blob, str):
        text = blob.strip()
        if text.startswith(("O:", "D:")):
            return _parse_sddl(text, target_kind=target_kind)
        raise ValueError("descriptor string is not SDDL")
    if blob.startswith((b"O:", b"D:")):
        return _parse_sddl(blob.decode("utf-8", errors="replace"), target_kind=target_kind)
    return _parse_binary(blob, target_kind=target_kind)


def _allow_principals(blob: bytes) -> list[str]:
    if len(blob) < 20:
        raise ValueError("security descriptor is shorter than its header")
    _revision, _sbz, control, _offset_owner, _offset_group, _offset_sacl, offset_dacl = (
        struct.unpack_from("<BBHIIII", blob, 0)
    )
    if not (control & _SE_SELF_RELATIVE and control & _SE_DACL_PRESENT):
        raise ValueError("expected a self-relative descriptor with a DACL")
    if offset_dacl == 0 or offset_dacl + 8 > len(blob):
        return []
    _acl_rev, _acl_sbz, acl_size, ace_count, _acl_sbz2 = struct.unpack_from(
        "<BBHHH", blob, offset_dacl
    )
    position = offset_dacl + 8
    end = min(len(blob), offset_dacl + acl_size)
    found: list[str] = []
    for _ in range(min(ace_count, 10_000)):
        if position + 4 > end:
            break
        ace_type, _flags, ace_size = struct.unpack_from("<BBH", blob, position)
        if ace_size < 4 or position + ace_size > end:
            break
        sid: str | None = None
        if ace_type == _ACCESS_ALLOWED and ace_size >= 8:
            sid, _ = decode_sid(blob, position + 8)
        elif ace_type == _ACCESS_ALLOWED_OBJECT and ace_size >= 12:
            _mask, object_flags = struct.unpack_from("<II", blob, position + 4)
            sid_offset = position + 12
            if object_flags & _ACE_OBJECT_TYPE_PRESENT:
                sid_offset += 16
            if object_flags & 0x2:
                sid_offset += 16
            sid, _ = decode_sid(blob, sid_offset)
        if sid and sid not in found:
            found.append(sid.upper())
        position += ace_size
    return found


def _parse_binary(blob: bytes, *, target_kind: str) -> tuple[str | None, list[Ace]]:
    if len(blob) < 20:
        raise ValueError("security descriptor is shorter than its header")
    revision, _sbz, control, offset_owner, _offset_group, _offset_sacl, offset_dacl = (
        struct.unpack_from("<BBHIIII", blob, 0)
    )
    if revision != 1:
        raise ValueError(f"unsupported security descriptor revision {revision}")
    if not (control & _SE_SELF_RELATIVE and control & _SE_DACL_PRESENT):
        raise ValueError("expected a self-relative descriptor with a DACL")
    owner: str | None = None
    if 0 < offset_owner < len(blob):
        owner, _ = decode_sid(blob, offset_owner)
    if offset_dacl == 0 or offset_dacl + 8 > len(blob):
        return owner, []
    _acl_rev, _acl_sbz, acl_size, ace_count, _acl_sbz2 = struct.unpack_from(
        "<BBHHH", blob, offset_dacl
    )
    if acl_size < 8 or offset_dacl + acl_size > len(blob):
        raise ValueError("DACL extends past the descriptor")
    if ace_count > 10_000:
        raise ValueError("DACL has too many ACEs")
    position = offset_dacl + 8
    end = offset_dacl + acl_size
    aces: list[Ace] = []
    for _ in range(ace_count):
        if position + 4 > end:
            raise ValueError("truncated ACE")
        ace_type, ace_flags, ace_size = struct.unpack_from("<BBH", blob, position)
        if ace_size < 4 or position + ace_size > end:
            raise ValueError("ACE size is out of range")
        inherited = bool(ace_flags & _INHERITED_ACE)
        if ace_type == _ACCESS_ALLOWED:
            if ace_size < 8:
                raise ValueError("truncated access-allowed ACE")
            mask = struct.unpack_from("<I", blob, position + 4)[0]
            sid, _ = decode_sid(blob, position + 8)
            aces.extend(_rights_for_mask(sid, mask, None, inherited, target_kind))
        elif ace_type == _ACCESS_ALLOWED_OBJECT:
            if ace_size < 12:
                raise ValueError("truncated object ACE")
            mask, object_flags = struct.unpack_from("<II", blob, position + 4)
            guid_offset = position + 12
            object_guid: str | None = None
            if object_flags & _ACE_OBJECT_TYPE_PRESENT:
                if guid_offset + 16 > position + ace_size:
                    raise ValueError("truncated object-type GUID")
                object_guid = _guid_text(blob[guid_offset : guid_offset + 16])
                sid_offset = guid_offset + 16
                if object_flags & 0x2:
                    sid_offset += 16
            else:
                sid_offset = guid_offset
                if object_flags & 0x2:
                    sid_offset += 16
            sid, _ = decode_sid(blob, sid_offset)
            aces.extend(_rights_for_mask(sid, mask, object_guid, inherited, target_kind))
        position += ace_size
    return owner, aces


def _rights_for_mask(
    sid: str,
    mask: int,
    object_guid: str | None,
    inherited: bool,
    target_kind: str,
) -> list[Ace]:
    rights: list[str] = []
    guid = object_guid.casefold() if object_guid else None
    if guid and (mask & CONTROL_ACCESS) and guid in EXTENDED_RIGHTS:
        rights.append(EXTENDED_RIGHTS[guid])
    elif guid and (mask & WRITE_PROP) and guid in WRITE_PROP_RIGHTS:
        rights.append(WRITE_PROP_RIGHTS[guid])
    elif mask & GENERIC_ALL or (mask & FULL_CONTROL) == FULL_CONTROL:
        rights.append("GenericAll")
    elif target_kind == "enterpriseca" and mask & CA_ACCESS_ADMIN and not (mask & GENERIC_ALL):
        rights.append("ManageCA")
        if mask & CA_ACCESS_OFFICER:
            rights.append("ManageCertificates")
    elif target_kind == "enterpriseca" and mask & CA_ACCESS_OFFICER and not (mask & GENERIC_ALL):
        rights.append("ManageCertificates")
    elif mask & WRITE_DACL:
        rights.append("WriteDacl")
    elif mask & WRITE_OWNER:
        rights.append("WriteOwner")
    elif mask & GENERIC_WRITE or (mask & WRITE_PROP and guid is None):
        rights.append("GenericWrite")
    elif mask & CONTROL_ACCESS and guid is None:
        rights.append("AllExtendedRights")
    elif mask & GENERIC_READ:
        return []
    return [Ace(sid.upper(), right, inherited) for right in rights]


def _parse_sddl(text: str, *, target_kind: str) -> tuple[str | None, list[Ace]]:
    owner: str | None = None
    if text.startswith("O:"):
        owner_token, _, rest = text[2:].partition("G:")
        if not rest:
            owner_token, _, rest = text[2:].partition("D:")
            rest = "D:" + rest if rest or text.find("D:") != -1 else ""
        else:
            rest = "G:" + rest
        owner = _sddl_sid(owner_token) if owner_token else None
        text = rest
    dacl_at = text.find("D:")
    if dacl_at < 0:
        return owner, []
    body = text[dacl_at + 2 :]
    aces: list[Ace] = []
    index = 0
    while index < len(body):
        if body[index] != "(":
            index += 1
            continue
        end = body.find(")", index)
        if end < 0:
            break
        fields = body[index + 1 : end].split(";")
        index = end + 1
        if len(fields) < 6:
            continue
        ace_type, _flags, rights, object_guid, _inherit_guid, sid_token = fields[:6]
        if ace_type not in {"A", "OA"}:
            continue
        sid = _sddl_sid(sid_token)
        if sid is None:
            continue
        guid = object_guid.casefold() if object_guid else None
        mask = _sddl_mask(rights)
        if "GA" in _tokens(rights) or mask & GENERIC_ALL:
            aces.append(Ace(sid, "GenericAll", False))
            continue
        produced = _rights_for_mask(sid, mask, guid, False, target_kind)
        if produced:
            aces.extend(produced)
            continue
        token_rights = _rights_from_tokens(rights, guid, target_kind)
        aces.extend(Ace(sid, right, False) for right in token_rights)
    return owner, aces


def _tokens(rights: str) -> list[str]:
    known = (
        "GA",
        "GW",
        "GR",
        "WD",
        "WO",
        "CR",
        "WP",
        "SD",
        "RC",
        "RP",
        "LC",
        "SW",
        "LO",
        "DT",
        "CC",
        "DC",
    )
    found: list[str] = []
    upper = rights.upper()
    position = 0
    while position < len(upper):
        if upper.startswith("0X", position):
            break
        matched = False
        for token in known:
            if upper.startswith(token, position):
                found.append(token)
                position += len(token)
                matched = True
                break
        if not matched:
            position += 1
    return found


def _sddl_mask(rights: str) -> int:
    text = rights.strip()
    if text.lower().startswith("0x"):
        try:
            return int(text, 16)
        except ValueError:
            return 0
    mapping = {
        "GA": GENERIC_ALL,
        "GW": GENERIC_WRITE,
        "GR": GENERIC_READ,
        "WD": WRITE_DACL,
        "WO": WRITE_OWNER,
        "CR": CONTROL_ACCESS,
        "WP": WRITE_PROP,
    }
    mask = 0
    for token in _tokens(text):
        mask |= mapping.get(token, 0)
    return mask


def _rights_from_tokens(rights: str, guid: str | None, target_kind: str) -> list[str]:
    tokens = set(_tokens(rights))
    if guid and "CR" in tokens and guid in EXTENDED_RIGHTS:
        return [EXTENDED_RIGHTS[guid]]
    if guid and "WP" in tokens and guid in WRITE_PROP_RIGHTS:
        return [WRITE_PROP_RIGHTS[guid]]
    found: list[str] = []
    if "GA" in tokens:
        found.append("GenericAll")
    if "WD" in tokens:
        found.append("WriteDacl")
    if "WO" in tokens:
        found.append("WriteOwner")
    if "GW" in tokens or ("WP" in tokens and guid is None):
        found.append("GenericWrite")
    if "CR" in tokens and guid is None:
        if target_kind == "enterpriseca":
            return found
        found.append("AllExtendedRights")
    return found


def _sddl_sid(token: str) -> str | None:
    text = token.strip()
    if not text:
        return None
    upper = text.upper()
    if upper in _SDDL_ALIASES:
        return _SDDL_ALIASES[upper]
    if upper.startswith("S-"):
        return upper
    return None

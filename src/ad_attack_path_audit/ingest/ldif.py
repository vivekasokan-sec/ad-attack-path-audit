"""RFC 2849 LDIF content export. Change records are rejected.

``nTSecurityDescriptor`` may be a self-relative binary descriptor (what ldifde
writes) or SDDL text. ``msDS-AllowedToActOnBehalfOfOtherIdentity`` is the
binary descriptor whose allow ACEs name the RBCD principals.
"""

from __future__ import annotations

import base64
import uuid
from datetime import datetime

from ad_attack_path_audit.constants import (
    MAX_LDIF_LINE,
    MAX_OBJECTS,
    UAC_ACCOUNTDISABLE,
    UAC_DONT_REQ_PREAUTH,
    UAC_SERVER_TRUST,
    UAC_TRUSTED_FOR_DELEGATION,
    UAC_TRUSTED_TO_AUTH_FOR_DELEGATION,
)
from ad_attack_path_audit.descriptors import (
    decode_sid,
    parse_security_descriptor,
    principals_in_allow_aces,
)
from ad_attack_path_audit.errors import InputError
from ad_attack_path_audit.models import Ace, Directory, Node
from ad_attack_path_audit.util import as_int, domain_sid, norm_id, parse_time, rid_of

_BINARY = {
    "objectsid",
    "ntsecuritydescriptor",
    "msds-allowedtoactonbehalfofotheridentity",
    "objectguid",
}

_KIND_PRIORITY = (
    ("computer", "computer"),
    ("group", "group"),
    ("pkicertificatetemplate", "certtemplate"),
    ("pkienrollmentservice", "enterpriseca"),
    ("mspki-enterprise-oid", "issuancepolicy"),
    ("domaindns", "domain"),
    ("organizationalunit", "ou"),
    ("container", "container"),
    ("msds-groupmanagedserviceaccount", "user"),
    ("msds-managedserviceaccount", "user"),
    ("user", "user"),
    ("person", "user"),
)


def load_ldif(text: str, *, source: str, directory: Directory) -> None:
    entries = _entries(text, source=source)
    if len(directory.nodes) + len(entries) > MAX_OBJECTS:
        raise InputError(f"{source} exceeds the object limit of {MAX_OBJECTS}")
    pending_members: dict[str, list[str]] = {}
    for entry in entries:
        if "changetype" in entry:
            raise InputError(
                f"{source} contains LDIF change records. Export the directory as content LDIF."
            )
        node, member_dns = _node_from_entry(entry, source=source)
        if node is None:
            continue
        pending_members[node.id] = member_dns
        directory.add(node)
    _resolve_members(directory, pending_members, source=source)


def _entries(text: str, *, source: str) -> list[dict[str, list[str | bytes]]]:
    logical: list[str] = []
    buffer: str | None = None
    for line_number, line in enumerate(text.splitlines(), start=1):
        if len(line) > MAX_LDIF_LINE:
            raise InputError(f"{source}:{line_number} exceeds the LDIF line limit")
        if line.startswith((" ", "\t")):
            buffer = (buffer or "") + line[1:]
            continue
        if buffer is not None:
            logical.append(buffer)
        buffer = line
    if buffer is not None:
        logical.append(buffer)

    entries: list[dict[str, list[str | bytes]]] = []
    current: dict[str, list[str | bytes]] = {}
    for line in logical:
        if not line.strip():
            if current:
                entries.append(current)
                current = {}
            continue
        if line.startswith("#") or line.lower().startswith("version:"):
            continue
        separator = "::" if "::" in line else ":"
        attr, _, raw_value = line.partition(separator)
        name = attr.strip().casefold()
        if not name:
            continue
        if separator == "::":
            try:
                decoded = base64.b64decode(raw_value.strip(), validate=False)
            except ValueError as exc:
                raise InputError(f"{source} has invalid base64 for {name}") from exc
            if name in _BINARY:
                current.setdefault(name, []).append(decoded)
            else:
                current.setdefault(name, []).append(decoded.decode("utf-8", errors="replace"))
        else:
            current.setdefault(name, []).append(raw_value.strip())
    if current:
        entries.append(current)
    return entries


def _node_from_entry(
    entry: dict[str, list[str | bytes]],
    *,
    source: str,
) -> tuple[Node | None, list[str]]:
    classes = [str(value) for value in entry.get("objectclass", []) if isinstance(value, str)]
    kind = _kind(classes)
    if kind is None:
        return None, []
    dn = _text(entry, "dn")
    sid = _sid(entry.get("objectsid", []))
    guid = _guid(entry.get("objectguid", []))
    identifier = sid or (norm_id(guid) if guid else "")
    if not identifier and dn:
        identifier = dn.casefold()
    if not identifier:
        return None, []
    uac = as_int(_text(entry, "useraccountcontrol"))
    enabled = True if uac is None else (uac & UAC_ACCOUNTDISABLE) == 0
    sam = _text(entry, "samaccountname")
    cn = _text(entry, "cn")
    domain = _domain_from_dn(dn)
    name = _display_name(kind, sam, cn, domain, dn, identifier)
    raw = _raw_from_ldap(entry)
    primary = _primary_group(sid, _text(entry, "primarygroupid"))
    is_dc = bool(uac is not None and (uac & UAC_SERVER_TRUST)) or rid_of(primary or "") == 516
    spns = [str(value) for value in entry.get("serviceprincipalname", []) if isinstance(value, str)]
    owner, aces = _descriptor(entry.get("ntsecuritydescriptor", []), kind)
    act_on = _rbcd(entry.get("msds-allowedtoactonbehalfofotheridentity", []))
    member_dns = [str(value) for value in entry.get("member", []) if isinstance(value, str)]
    node = Node(
        id=identifier,
        kind=kind,
        name=name,
        sam=sam,
        domain=domain,
        dn=dn,
        enabled=enabled,
        source=source,
        aces=aces,
        primary_group=primary,
        allowed_to_delegate=[
            str(value)
            for value in entry.get("msds-allowedtodelegateto", [])
            if isinstance(value, str)
        ],
        allowed_to_act=act_on,
        unconstrained=bool(uac is not None and (uac & UAC_TRUSTED_FOR_DELEGATION)),
        trusted_to_auth=bool(uac is not None and (uac & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION)),
        is_dc=is_dc and kind == "computer",
        no_preauth=bool(uac is not None and (uac & UAC_DONT_REQ_PREAUTH)),
        spns=spns,
        owner=owner,
        created=parse_time(_text(entry, "whencreated")),
        last_logon=_latest_logon(entry),
        password_last_set=parse_time(_text(entry, "pwdlastset")),
        gmsa="msds-groupmanagedserviceaccount" in {item.casefold() for item in classes},
        admin_count=_text(entry, "admincount") in {"1", "true"},
        raw=raw,
    )
    return node, member_dns


def _kind(classes: list[str]) -> str | None:
    folded = {item.casefold() for item in classes}
    for token, kind in _KIND_PRIORITY:
        if token in folded:
            return kind
    return None


def _text(entry: dict[str, list[str | bytes]], name: str) -> str:
    values = entry.get(name, [])
    for value in values:
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _sid(values: list[str | bytes]) -> str:
    for value in values:
        if isinstance(value, bytes):
            try:
                sid, _ = decode_sid(value, 0)
            except ValueError:
                continue
            return sid.upper()
        if isinstance(value, str) and value.upper().startswith("S-"):
            return value.upper()
    return ""


def _display_name(kind: str, sam: str, cn: str, domain: str, dn: str, identifier: str) -> str:
    if kind in {"user", "group"} and sam and domain:
        return f"{sam}@{domain}".lower() if kind == "user" else f"{sam.lower()}@{domain.lower()}"
    if kind == "computer":
        host = cn or sam.rstrip("$")
        if domain and host:
            return f"{host}.{domain}".lower()
    if kind == "domain" and domain:
        return domain.lower()
    if cn and domain and kind in {"certtemplate", "enterpriseca", "issuancepolicy"}:
        return f"{cn.lower()}@{domain.lower()}"
    if dn and kind in {"container", "ou"}:
        return dn.lower()
    return (sam or cn or dn or identifier).lower()


def _domain_from_dn(dn: str) -> str:
    labels: list[str] = []
    for part in dn.split(","):
        name, _, value = part.strip().partition("=")
        if name.casefold() == "dc" and value:
            labels.append(value)
    return ".".join(labels).lower()


def _primary_group(sid: str, primary: str) -> str | None:
    if not sid or not primary:
        return None
    prefix = domain_sid(sid)
    if prefix is None:
        return None
    try:
        rid = int(primary)
    except ValueError:
        return None
    return f"{prefix}-{rid}"


def _raw_from_ldap(entry: dict[str, list[str | bytes]]) -> dict[str, object]:
    raw: dict[str, object] = {}

    def texts(name: str) -> list[str]:
        return [
            str(value)
            for value in entry.get(name, [])
            if isinstance(value, str) and str(value).strip()
        ]

    flag = as_int(_text(entry, "mspki-certificate-name-flag"))
    if flag is not None:
        raw["certificatenameflag"] = flag
    enroll = as_int(_text(entry, "mspki-enrollment-flag"))
    if enroll is not None:
        raw["enrollmentflag"] = enroll
    signatures = as_int(_text(entry, "mspki-ra-signature"))
    if signatures is not None:
        raw["authorizedsignatures"] = signatures
    schema = as_int(_text(entry, "mspki-template-schema-version"))
    if schema is not None:
        raw["schemaversion"] = schema
    for source_name, key in (
        ("pkiextendedkeyusage", "ekus"),
        ("mspki-certificate-application-policy", "certificateapplicationpolicy"),
        ("mspki-certificate-policy", "certificatepolicy"),
        ("mspki-ra-application-policies", "applicationpolicies"),
        ("certificatetemplates", "certificatetemplates"),
        ("altsecurityidentities", "altsecurityidentities"),
    ):
        values = texts(source_name)
        if values:
            raw[key] = values
    oid = _text(entry, "mspki-cert-template-oid")
    if oid:
        raw["oid"] = oid
    link = _text(entry, "msds-oidtogrouplink")
    if link:
        raw["grouplink"] = link
    cn = _text(entry, "cn")
    if cn:
        raw["templatename"] = cn
        raw["caname"] = cn
    high = _text(entry, "highvalue")
    if high:
        raw["highvalue"] = high
    identities = raw.get("altsecurityidentities")
    if isinstance(identities, list):
        raw["altsecurityidentities"] = identities
    return raw


def _guid(values: list[str | bytes]) -> str:
    for value in values:
        if isinstance(value, str) and value.strip():
            return value.strip()
        if isinstance(value, bytes) and len(value) == 16:
            return str(uuid.UUID(bytes_le=value))
    return ""


def _descriptor(values: list[str | bytes], kind: str) -> tuple[str | None, list[Ace]]:
    for value in values:
        try:
            owner, aces = parse_security_descriptor(value, target_kind=kind)
        except ValueError:
            continue
        return (owner.upper() if owner else None), aces
    return None, []


def _rbcd(values: list[str | bytes]) -> list[str]:
    found: list[str] = []
    for value in values:
        if isinstance(value, str) and value.upper().startswith("S-"):
            found.append(value.upper())
            continue
        blob = value if isinstance(value, bytes) else value.encode("utf-8")
        for sid in principals_in_allow_aces(blob):
            if sid not in found:
                found.append(sid)
    return found


def _latest_logon(entry: dict[str, list[str | bytes]]) -> datetime | None:
    moments = [parse_time(_text(entry, name)) for name in ("lastlogontimestamp", "lastlogon")]
    present = [moment for moment in moments if moment is not None]
    if not present:
        return None
    return max(present)


def _resolve_members(directory: Directory, pending: dict[str, list[str]], *, source: str) -> None:
    by_dn: dict[str, str] = {}
    for node in directory.nodes.values():
        if node.dn:
            by_dn[node.dn.casefold()] = node.id
    for node_id, dns in pending.items():
        group = directory.nodes.get(node_id)
        if group is None:
            continue
        for dn in dns:
            member = by_dn.get(dn.casefold())
            if member is None:
                directory.warnings.append(f"{source}: unresolved member {dn}")
                continue
            if member not in group.members:
                group.members.append(member)
    # grouplink DNs → SIDs when we know them
    for node in directory.nodes.values():
        link = node.raw.get("grouplink")
        if isinstance(link, str) and not link.upper().startswith("S-") and link.casefold() in by_dn:
            node.raw["grouplink"] = by_dn[link.casefold()]

"""SharpHound / BloodHound JSON (meta version 4 and the current version 6)."""

from __future__ import annotations

import json
from datetime import datetime
from typing import cast

from ad_attack_path_audit.constants import (
    ACE_RIGHT_ALIASES,
    UAC_ACCOUNTDISABLE,
    UAC_DONT_REQ_PREAUTH,
    UAC_SERVER_TRUST,
    UAC_TRUSTED_FOR_DELEGATION,
    UAC_TRUSTED_TO_AUTH_FOR_DELEGATION,
)
from ad_attack_path_audit.errors import InputError
from ad_attack_path_audit.models import Ace, Directory, Node
from ad_attack_path_audit.util import (
    as_bool,
    as_int,
    as_str,
    as_str_list,
    norm_id,
    parse_time,
    rid_of,
)

_KINDS = {
    "users": "user",
    "user": "user",
    "computers": "computer",
    "computer": "computer",
    "groups": "group",
    "group": "group",
    "domains": "domain",
    "domain": "domain",
    "certtemplates": "certtemplate",
    "certtemplate": "certtemplate",
    "enterprisecas": "enterpriseca",
    "enterpriseca": "enterpriseca",
    "containers": "container",
    "container": "container",
    "ous": "ou",
    "ou": "ou",
    "gpos": "gpo",
    "gpo": "gpo",
    "issuancepolicies": "issuancepolicy",
    "issuancepolicy": "issuancepolicy",
    "ntauthstores": "ntauthstore",
    "rootcas": "rootca",
    "aiacas": "aiaca",
}


def load_bloodhound_document(payload: object, *, source: str, directory: Directory) -> None:
    if not isinstance(payload, dict):
        raise InputError(f"{source} is not a JSON object")
    meta = payload.get("meta")
    kind = _kind_from_meta(meta if isinstance(meta, dict) else {})
    data = payload.get("data")
    if not isinstance(data, list):
        raise InputError(f"{source} has no data array; expected a SharpHound JSON collection")
    if kind is None:
        raise InputError(f"{source} meta datatype is missing or unsupported")
    for item in data:
        if not isinstance(item, dict):
            directory.warnings.append(f"{source}: skipped a non-object record")
            continue
        node = _node_from_record(item, kind=kind, source=source)
        if node is None:
            directory.warnings.append(f"{source}: skipped a record with no ObjectIdentifier")
            continue
        directory.add(node)


def _kind_from_meta(meta: dict[str, object]) -> str | None:
    raw = meta.get("dataType", meta.get("datatype", meta.get("type", "")))
    return _KINDS.get(str(raw).casefold().replace("_", ""))


def _node_from_record(item: dict[str, object], *, kind: str, source: str) -> Node | None:
    identifier = item.get("ObjectIdentifier") or item.get("ObjectId")
    if not isinstance(identifier, str) or not identifier.strip():
        return None
    properties = item.get("Properties")
    raw: dict[str, object] = {}
    if isinstance(properties, dict):
        for key, value in properties.items():
            raw[str(key).casefold()] = value
    _absorb_ca_registry(item, raw)
    local_admins = _local_admins(item)
    if local_admins:
        raw["local_admins"] = local_admins

    uac = as_int(raw.get("useraccountcontrol"))
    enabled = as_bool(raw.get("enabled"))
    if enabled is None and uac is not None:
        enabled = (uac & UAC_ACCOUNTDISABLE) == 0
    if enabled is None:
        enabled = True

    no_preauth = as_bool(raw.get("dontreqpreauth"))
    if no_preauth is None and uac is not None:
        no_preauth = (uac & UAC_DONT_REQ_PREAUTH) != 0
    unconstrained = as_bool(item.get("UnconstrainedDelegation"))
    if unconstrained is None:
        unconstrained = as_bool(raw.get("unconstraineddelegation"))
    if unconstrained is None and uac is not None:
        unconstrained = (uac & UAC_TRUSTED_FOR_DELEGATION) != 0
    trusted = as_bool(raw.get("trustedtoauth"))
    if trusted is None and uac is not None:
        trusted = (uac & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION) != 0

    primary = as_str(item.get("PrimaryGroupSID") or raw.get("primarygroupsid"))
    primary_id = norm_id(primary) if primary else None
    is_dc = as_bool(item.get("IsDC"))
    if is_dc is None:
        is_dc = as_bool(raw.get("isdc"))
    if is_dc is None and uac is not None:
        is_dc = (uac & UAC_SERVER_TRUST) != 0
    if is_dc is None and primary_id is not None:
        is_dc = rid_of(primary_id) == 516
    if is_dc is None:
        is_dc = False

    spns = as_str_list(raw.get("serviceprincipalnames"))
    if not spns and as_bool(raw.get("hasspn")) is True:
        spns = ["(collected hasspn with no SPN list)"]

    sid_history = _principal_list(item.get("HasSIDHistory"))
    if not sid_history:
        sid_history = [norm_id(value) for value in as_str_list(raw.get("sidhistory"))]

    name = as_str(raw.get("name")) or as_str(raw.get("samaccountname")) or identifier.strip()
    return Node(
        id=norm_id(identifier),
        kind=kind,
        name=name,
        sam=as_str(raw.get("samaccountname")),
        domain=as_str(raw.get("domain")),
        dn=as_str(raw.get("distinguishedname")),
        enabled=enabled,
        source=source,
        aces=_aces(item.get("Aces")),
        members=_principal_list(item.get("Members")),
        primary_group=primary_id,
        allowed_to_delegate=_delegate_targets(item.get("AllowedToDelegate")),
        allowed_to_act=_principal_list(item.get("AllowedToAct")),
        unconstrained=bool(unconstrained),
        trusted_to_auth=bool(trusted),
        is_dc=bool(is_dc),
        no_preauth=bool(no_preauth),
        spns=spns,
        sid_history=sid_history,
        owner=_owner(item, raw),
        created=parse_time(raw.get("whencreated")),
        last_logon=_latest(raw.get("lastlogon"), raw.get("lastlogontimestamp")),
        password_last_set=parse_time(raw.get("pwdlastset")),
        gmsa=as_bool(raw.get("gmsa")) is True or as_bool(raw.get("msa")) is True,
        admin_count=as_bool(raw.get("admincount")) is True,
        highvalue=as_bool(raw.get("highvalue")) is True,
        raw=raw,
    )


def _aces(value: object) -> list[Ace]:
    if not isinstance(value, list):
        return []
    aces: list[Ace] = []
    for item in value:
        if not isinstance(item, dict):
            continue
        principal = item.get("PrincipalSID") or item.get("PrincipalId") or item.get("Principal")
        right = item.get("RightName") or item.get("Right")
        if not isinstance(principal, str) or not isinstance(right, str):
            continue
        token = right.replace(" ", "").replace("_", "").casefold()
        canonical = ACE_RIGHT_ALIASES.get(token, right.strip())
        aces.append(Ace(norm_id(principal), canonical, as_bool(item.get("IsInherited")) is True))
    return aces


def _principal_list(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    found: list[str] = []
    for item in value:
        if isinstance(item, str) and item.strip():
            found.append(norm_id(item) if item.upper().startswith("S-") else item.strip())
            continue
        if isinstance(item, dict):
            raw = item.get("ObjectIdentifier") or item.get("MemberId") or item.get("ObjectId")
            if isinstance(raw, str) and raw.strip():
                found.append(norm_id(raw) if raw.upper().startswith("S-") else raw.strip())
    return found


def _delegate_targets(value: object) -> list[str]:
    """SPN strings are preserved; resolved principals are normalized SIDs."""
    if not isinstance(value, list):
        return []
    targets: list[str] = []
    for item in value:
        if isinstance(item, str) and item.strip():
            text = item.strip()
            targets.append(norm_id(text) if text.upper().startswith("S-") else text)
        elif isinstance(item, dict):
            raw = item.get("ObjectIdentifier") or item.get("MemberId")
            if isinstance(raw, str) and raw.strip():
                targets.append(norm_id(raw))
    return targets


def _owner(item: dict[str, object], raw: dict[str, object]) -> str | None:
    explicit = as_str(raw.get("ownersid"))
    if explicit:
        return norm_id(explicit)
    aces = item.get("Aces")
    if isinstance(aces, list):
        for ace in aces:
            if isinstance(ace, dict) and str(ace.get("RightName", "")).casefold() == "owns":
                principal = ace.get("PrincipalSID")
                if isinstance(principal, str) and principal.strip():
                    return norm_id(principal)
    return None


def _latest(left: object, right: object) -> datetime | None:
    first = parse_time(left)
    second = parse_time(right)
    if first and second:
        return first if first >= second else second
    return first or second


def _local_admins(item: dict[str, object]) -> list[str]:
    raw = item.get("LocalAdmins")
    if isinstance(raw, dict):
        results = raw.get("Results")
        if raw.get("Collected") is False:
            return []
        return _principal_list(results)
    return _principal_list(raw)


def _absorb_ca_registry(item: dict[str, object], raw: dict[str, object]) -> None:
    registry = item.get("CARegistryData")
    if not isinstance(registry, dict):
        registry = {}
    san = registry.get("IsUserSpecifiesSanEnabled")
    if isinstance(san, dict) and as_bool(san.get("Collected")) is True:
        value = as_bool(san.get("Value"))
        if value is not None:
            raw["isuserspecifiessanenabled"] = value
    endpoints = item.get("HttpEnrollmentEndpoints")
    if not isinstance(endpoints, list):
        maybe = registry.get("HttpEnrollmentEndpoints")
        endpoints = maybe if isinstance(maybe, list) else []
    urls: list[str] = []
    vulnerable = False
    collected = False
    for endpoint in endpoints:
        if not isinstance(endpoint, dict) or as_bool(endpoint.get("Collected")) is False:
            continue
        result = endpoint.get("Result")
        record = result if isinstance(result, dict) else endpoint
        if not isinstance(record, dict):
            continue
        collected = True
        http = as_bool(record.get("ADCSWebEnrollmentHTTP")) is True
        https = as_bool(record.get("ADCSWebEnrollmentHTTPS")) is True
        epa = as_bool(record.get("ADCSWebEnrollmentEPA")) is True
        if http or (https and not epa):
            vulnerable = True
            url = as_str(record.get("Url") or record.get("url"))
            if url:
                urls.append(url)
    if collected:
        raw["hasvulnerableendpoint"] = vulnerable
        if urls:
            raw["httpenrollmentendpoints"] = urls


def read_json(text: str, *, source: str) -> object:
    try:
        return cast(object, json.loads(text))
    except json.JSONDecodeError as exc:
        raise InputError(f"{source} is not valid JSON: {exc}") from exc

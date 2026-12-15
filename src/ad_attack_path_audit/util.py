"""Small parsers shared by the BloodHound and LDIF ingesters."""

from __future__ import annotations

from datetime import UTC, datetime

_FILETIME_EPOCH = 116444736000000000


def as_bool(value: object) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return bool(value)
    if isinstance(value, str):
        text = value.strip().casefold()
        if text in {"true", "1", "yes"}:
            return True
        if text in {"false", "0", "no", ""}:
            return False
    return None


def as_int(value: object) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return int(text, 10)
        except ValueError:
            return None
    return None


def as_str(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    return ""


def as_str_list(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        text = value.strip()
        return [text] if text else []
    if isinstance(value, (list, tuple)):
        out: list[str] = []
        for item in value:
            if isinstance(item, str) and item.strip():
                out.append(item.strip())
            elif isinstance(item, dict):
                for key in ("ObjectIdentifier", "MemberId", "Name", "spn", "SPN"):
                    if key in item and isinstance(item[key], str) and item[key].strip():
                        out.append(item[key].strip())
                        break
        return out
    return []


def norm_id(value: str) -> str:
    text = value.strip()
    if text.upper().startswith("S-"):
        return text.upper()
    return text.lower()


def embedded_sid(value: str) -> str:
    """Return a SID, including the well-known form DOMAIN-S-1-5-32-548 used by BloodHound."""
    upper = value.strip().upper()
    marker = "-S-1-"
    at = upper.find(marker)
    if at >= 0:
        return upper[at + 1 :]
    return upper


def domain_sid(sid: str) -> str | None:
    parts = sid.split("-")
    # S-1-5-21-<id>-<id>-<id>-<rid>
    if (
        len(parts) >= 8
        and parts[0] == "S"
        and parts[1] == "1"
        and parts[2] == "5"
        and parts[3] == "21"
    ):
        return "-".join(parts[:7])
    return None


def rid_of(sid: str) -> int | None:
    if domain_sid(sid) is None:
        return None
    try:
        return int(sid.rsplit("-", 1)[-1])
    except ValueError:
        return None


def group_label(name: str, sam: str) -> str:
    label = sam.strip() or name.split("@", 1)[0]
    return label.casefold()


def parse_time(value: object) -> datetime | None:
    """Accept FILETIME, Unix seconds, or an ISO-8601 / generalized-time string."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = int(value)
        if number <= 0:
            return None
        if number > 10**14:
            unix = (number - _FILETIME_EPOCH) / 10_000_000
        elif number > 10**12:
            unix = number / 1000
        else:
            unix = number
        try:
            return datetime.fromtimestamp(unix, tz=UTC)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str):
        text = value.strip()
        if not text or text in {"0", "-1"}:
            return None
        if text.isdigit():
            return parse_time(int(text))
        if text.endswith("Z") and "T" not in text and text[:4].isdigit():
            # 20260520000000.0Z
            core = text[:-1]
            if "." in core:
                core = core.split(".", 1)[0]
            try:
                parsed = datetime.strptime(core, "%Y%m%d%H%M%S")
            except ValueError:
                return None
            return parsed.replace(tzinfo=UTC)
        iso = text.replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(iso)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC)
    return None


def datetime_to_filetime(moment: datetime) -> int:
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return int(moment.timestamp() * 10_000_000) + _FILETIME_EPOCH


def to_generalized(moment: datetime) -> str:
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).strftime("%Y%m%d%H%M%S.0Z")

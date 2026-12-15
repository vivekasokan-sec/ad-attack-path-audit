"""Read one or more offline exports into a single directory."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from ad_attack_path_audit.constants import MAX_OBJECTS, MAX_UNCOMPRESSED_BYTES, MAX_ZIP_FILES
from ad_attack_path_audit.errors import InputError
from ad_attack_path_audit.ingest.bloodhound import load_bloodhound_document, read_json
from ad_attack_path_audit.ingest.ldif import load_ldif
from ad_attack_path_audit.models import Directory

_LDIF_SUFFIXES = {".ldif", ".ldf"}
_JSON_SUFFIXES = {".json"}
_ZIP_SUFFIXES = {".zip"}


def load_paths(paths: list[Path]) -> Directory:
    if not paths:
        raise InputError("no input paths were provided")
    directory = Directory()
    for path in paths:
        _load_one(path, directory)
    if not directory.nodes:
        raise InputError("no directory objects were found in the input")
    if len(directory.nodes) > MAX_OBJECTS:
        raise InputError(f"input exceeds the object limit of {MAX_OBJECTS}")
    return directory


def _load_one(path: Path, directory: Directory) -> None:
    if not path.exists():
        raise InputError(f"input does not exist: {path}")
    if path.is_dir():
        files = sorted(
            item for item in path.rglob("*") if item.is_file() and not item.name.startswith(".")
        )
        if not files:
            raise InputError(f"input directory is empty: {path}")
        for item in files:
            _load_file(item, directory)
        return
    _load_file(path, directory)


def _load_file(path: Path, directory: Directory) -> None:
    suffix = path.suffix.casefold()
    directory.sources.append(str(path))
    if suffix in _ZIP_SUFFIXES:
        _load_zip(path, directory)
        return
    text = path.read_text(encoding="utf-8")
    if suffix in _LDIF_SUFFIXES:
        load_ldif(text, source=str(path), directory=directory)
        return
    if suffix in _JSON_SUFFIXES:
        load_bloodhound_document(
            read_json(text, source=str(path)), source=str(path), directory=directory
        )
        return
    directory.warnings.append(f"skipped unsupported file {path}")
    directory.sources.pop()


def _load_zip(path: Path, directory: Directory) -> None:
    try:
        archive = zipfile.ZipFile(path)
    except zipfile.BadZipFile as exc:
        raise InputError(f"{path} is not a zip archive") from exc
    with archive:
        infos = [info for info in archive.infolist() if not info.is_dir()]
        if len(infos) > MAX_ZIP_FILES:
            raise InputError(f"{path} has too many entries")
        total = 0
        for info in infos:
            _reject_zip_name(path, info.filename)
            total += info.file_size
            if total > MAX_UNCOMPRESSED_BYTES:
                raise InputError(f"{path} expands past the size limit")
            if not info.filename.casefold().endswith(".json"):
                continue
            payload = archive.read(info)
            text = io.TextIOWrapper(io.BytesIO(payload), encoding="utf-8").read()
            load_bloodhound_document(
                read_json(text, source=f"{path}:{info.filename}"),
                source=f"{path}:{info.filename}",
                directory=directory,
            )


def _reject_zip_name(archive: Path, name: str) -> None:
    pure = Path(name)
    if name.startswith(("/", "\\")) or ".." in pure.parts or pure.is_absolute():
        raise InputError(f"{archive} contains an unsafe entry name")

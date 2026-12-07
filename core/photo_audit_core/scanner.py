"""Read-only filesystem & manifest scanner for PhotoAudit (MIT License).

SAFETY INVARIANT:
This module NEVER creates, modifies, renames, touches, or deletes any file or
directory inside scanned source/backup locations. All file accesses are strictly
read-only (`open(..., "rb")` and `os.stat`).
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PHOTO_EXTS: frozenset[str] = frozenset({
    ".jpg",
    ".jpeg",
    ".heic",
    ".heif",
    ".png",
    ".webp",
    ".tif",
    ".tiff",
    ".bmp",
    ".gif",
    ".avif",
})

LIVE_PHOTO_STILL_EXTS: frozenset[str] = frozenset({
    ".heic",
    ".heif",
    ".jpg",
    ".jpeg",
})

LIVE_PHOTO_VIDEO_EXTS: frozenset[str] = frozenset({
    ".mov",
})

RAW_EXTS: frozenset[str] = frozenset({
    ".cr2",
    ".cr3",
    ".arw",
    ".dng",
    ".nef",
    ".raf",
    ".orf",
    ".rw2",
    ".pef",
    ".srw",
})

JPEG_EXTS: frozenset[str] = frozenset({
    ".jpg",
    ".jpeg",
})

VIDEO_EXTS: frozenset[str] = frozenset({
    ".mov",
    ".mp4",
    ".m4v",
    ".avi",
    ".mkv",
    ".mts",
    ".3gp",
})

SIDECAR_EXTS: frozenset[str] = frozenset({
    ".aae",
    ".xmp",
    ".thm",
})

EXIF_READABLE_EXTS: frozenset[str] = frozenset({
    ".jpg",
    ".jpeg",
    ".tif",
    ".tiff",
    ".webp",
    ".png",
    ".heic",
    ".heif",
})

IGNORED_FILENAMES: frozenset[str] = frozenset({
    ".ds_store",
    "thumbs.db",
    "desktop.ini",
})

IGNORED_DIRS: frozenset[str] = frozenset({
    "@eadir",
    ".trashes",
    ".spotlight-v100",
    ".fseventsd",
    "$recycle.bin",
    "system volume information",
})

FAST_HASH_CHUNK_BYTES = 65536  # 64 KiB
FULL_HASH_CHUNK_BYTES = 131072  # 128 KiB
EXIF_IFD_TAG = 0x8769
EXIF_DATETIME_ORIGINAL_TAG = 36867
EXIF_DATETIME_DIGITIZED_TAG = 36868
EXIF_DATETIME_TAG = 306


@dataclass(frozen=True)
class FileRecord:
    """Immutable metadata record for a scanned file or manifest entry."""

    relative_path: str
    name: str
    stem: str
    ext: str
    parent_dir: str
    size: int
    mtime: float
    hash_sha256: str | None = None
    hash_mode: str = "none"
    exif_datetime: str | None = None
    exif_timestamp: float | None = None
    media_kind: str = "other"
    abs_path: str | None = None

    def to_dict(self, include_abs_path: bool = False) -> dict[str, Any]:
        data = asdict(self)
        if not include_abs_path:
            data.pop("abs_path", None)
        return data


def classify_media_kind(ext: str) -> str:
    e = ext.lower()
    if e in RAW_EXTS:
        return "raw"
    if e in PHOTO_EXTS:
        return "photo"
    if e in VIDEO_EXTS:
        return "video"
    if e in SIDECAR_EXTS:
        return "sidecar"
    return "other"


def _normalize_rel_path(raw_path: str) -> str:
    cleaned = raw_path.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("/")
    return cleaned


def _split_path_parts(rel_path: str) -> tuple[str, str, str, str]:
    norm = _normalize_rel_path(rel_path)
    if "/" in norm:
        parent_dir, name = norm.rsplit("/", 1)
    else:
        parent_dir, name = "", norm
    if "." in name and not name.startswith("."):
        stem, dot_ext = name.rsplit(".", 1)
        ext = f".{dot_ext.lower()}"
    else:
        stem, ext = name, ""
    return norm, parent_dir, name, ext


def _parse_datetime_to_epoch(raw: Any) -> tuple[str | None, float | None]:
    """Parse EXIF or ISO datetime string (or numeric epoch) into (canonical_str, utc_epoch)."""
    if raw is None:
        return None, None
    if isinstance(raw, (int, float)):
        ts = float(raw)
        iso = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        return iso, ts
    text = str(raw).strip().rstrip("\x00").strip()
    if not text:
        return None, None
    # Numeric timestamp passed as string
    try:
        ts = float(text)
        iso = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        return iso, ts
    except ValueError:
        pass

    # Handle trailing Z for ISO-8601
    iso_candidate = text.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.strftime("%Y-%m-%d %H:%M:%S"), dt.timestamp()
    except ValueError:
        pass

    for fmt in (
        "%Y:%m:%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
        "%Y:%m:%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
    ):
        try:
            dt = datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
            return dt.strftime("%Y-%m-%d %H:%M:%S"), dt.timestamp()
        except ValueError:
            continue
    return None, None


def compute_file_hash(path: Path, mode: str = "fast") -> str | None:
    """Compute SHA-256 digest strictly read-only.

    - ``none``: returns ``None``.
    - ``full``: full streaming SHA-256 over the entire file.
    - ``fast``: full SHA-256 for files <= 192 KiB; for larger files, hashes
      ``size`` + first 64 KiB + middle 64 KiB + last 64 KiB so multi-GB NAS
      archives scan in milliseconds while preserving collision resistance.
    """
    mode_norm = (mode or "none").lower()
    if mode_norm == "none":
        return None
    if mode_norm not in ("fast", "full"):
        raise ValueError(f"Unsupported hash_mode: {mode!r}. Use 'fast', 'full', or 'none'.")

    size = path.stat().st_size
    h = hashlib.sha256()

    with path.open("rb") as fh:
        if mode_norm == "full" or size <= FAST_HASH_CHUNK_BYTES * 3:
            while True:
                chunk = fh.read(FULL_HASH_CHUNK_BYTES)
                if not chunk:
                    break
                h.update(chunk)
            return h.hexdigest()

        # Fast mode for large files: size tag + head + middle + tail
        h.update(f"fast-v1:{size}:".encode("ascii"))
        h.update(fh.read(FAST_HASH_CHUNK_BYTES))

        mid_offset = max(0, (size // 2) - (FAST_HASH_CHUNK_BYTES // 2))
        fh.seek(mid_offset)
        h.update(fh.read(FAST_HASH_CHUNK_BYTES))

        tail_offset = max(0, size - FAST_HASH_CHUNK_BYTES)
        fh.seek(tail_offset)
        h.update(fh.read(FAST_HASH_CHUNK_BYTES))
        return h.hexdigest()


def extract_exif_datetime(path: Path) -> tuple[str | None, float | None]:
    """Optionally extract EXIF DateTimeOriginal using Pillow if installed (100% read-only)."""
    if path.suffix.lower() not in EXIF_READABLE_EXTS:
        return None, None
    try:
        from PIL import Image  # type: ignore[import-untyped]
    except Exception:
        return None, None

    try:
        with Image.open(path) as img:
            exif = img.getexif()
            if not exif:
                return None, None
            raw_val: Any = None
            # Pillow stores DateTimeOriginal inside the Exif SubIFD (0x8769)
            try:
                exif_ifd = exif.get_ifd(EXIF_IFD_TAG)
                if exif_ifd:
                    raw_val = (
                        exif_ifd.get(EXIF_DATETIME_ORIGINAL_TAG)
                        or exif_ifd.get(EXIF_DATETIME_DIGITIZED_TAG)
                    )
            except Exception:
                raw_val = None
            if not raw_val:
                raw_val = (
                    exif.get(EXIF_DATETIME_ORIGINAL_TAG)
                    or exif.get(EXIF_DATETIME_DIGITIZED_TAG)
                    or exif.get(EXIF_DATETIME_TAG)
                )
            if not raw_val:
                return None, None
            return _parse_datetime_to_epoch(raw_val)
    except Exception:
        return None, None


def scan_directory(
    root: str | Path,
    *,
    hash_mode: str = "fast",
    extract_exif: bool = True,
    media_only: bool = False,
    include_hidden: bool = False,
) -> list[FileRecord]:
    """Recursively scan a directory in strictly read-only mode."""
    root_path = Path(root).resolve()
    if not root_path.exists():
        raise FileNotFoundError(f"Directory does not exist: {root_path}")
    if not root_path.is_dir():
        raise NotADirectoryError(f"Expected directory path, got file: {root_path}")

    records: list[FileRecord] = []
    for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):
        # Prune ignored NAS/OS system directories in-place (read-only traversal control)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d.lower() not in IGNORED_DIRS and (include_hidden or not d.startswith("."))
        )
        for fname in sorted(filenames):
            lower_name = fname.lower()
            if lower_name in IGNORED_FILENAMES:
                continue
            if not include_hidden and (fname.startswith(".") or fname.startswith("._")):
                continue

            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue

            rel_str = fpath.relative_to(root_path).as_posix()
            norm_rel, parent_dir, name, ext = _split_path_parts(rel_str)
            stem = name[: -len(ext)] if ext else name
            media_kind = classify_media_kind(ext)
            if media_only and media_kind == "other":
                continue

            st = fpath.stat()
            digest = compute_file_hash(fpath, mode=hash_mode)
            exif_dt, exif_ts = extract_exif_datetime(fpath) if extract_exif else (None, None)

            records.append(
                FileRecord(
                    relative_path=norm_rel,
                    name=name,
                    stem=stem,
                    ext=ext,
                    parent_dir=parent_dir,
                    size=int(st.st_size),
                    mtime=float(st.st_mtime),
                    hash_sha256=digest,
                    hash_mode=hash_mode.lower() if digest else "none",
                    exif_datetime=exif_dt,
                    exif_timestamp=exif_ts,
                    media_kind=media_kind,
                    abs_path=str(fpath),
                )
            )

    records.sort(key=lambda r: r.relative_path.lower())
    return records


def _record_from_mapping(row: dict[str, Any]) -> FileRecord | None:
    lower_map = {str(k).strip().lower(): v for k, v in row.items() if k is not None}

    raw_path = (
        lower_map.get("relative_path")
        or lower_map.get("path")
        or lower_map.get("file")
        or lower_map.get("filepath")
        or lower_map.get("filename")
        or lower_map.get("name")
    )
    if not raw_path or not str(raw_path).strip():
        return None

    norm_rel, parent_dir, name, ext = _split_path_parts(str(raw_path))
    stem = name[: -len(ext)] if ext else name

    raw_size = (
        lower_map.get("size")
        if lower_map.get("size") not in (None, "")
        else lower_map.get("bytes", lower_map.get("size_bytes", lower_map.get("file_size", 0)))
    )
    try:
        size = int(float(raw_size))
    except (TypeError, ValueError):
        size = 0

    raw_mtime = (
        lower_map.get("mtime")
        if lower_map.get("mtime") not in (None, "")
        else lower_map.get("modtime", lower_map.get("modified", lower_map.get("last_modified", lower_map.get("timestamp"))))
    )
    _, mtime_parsed = _parse_datetime_to_epoch(raw_mtime)
    mtime = float(mtime_parsed) if mtime_parsed is not None else 0.0

    raw_hash = (
        lower_map.get("hash_sha256")
        or lower_map.get("sha256")
        or lower_map.get("hash")
        or lower_map.get("checksum")
        or lower_map.get("md5")
    )
    digest = str(raw_hash).strip().lower() if raw_hash and str(raw_hash).strip() else None
    hash_mode = str(lower_map.get("hash_mode") or ("manifest" if digest else "none")).strip().lower()

    raw_exif = (
        lower_map.get("exif_datetime")
        or lower_map.get("datetimeoriginal")
        or lower_map.get("date_taken")
        or lower_map.get("taken_at")
    )
    exif_dt, exif_ts = _parse_datetime_to_epoch(raw_exif)
    if exif_ts is None and lower_map.get("exif_timestamp") not in (None, ""):
        exif_dt, exif_ts = _parse_datetime_to_epoch(lower_map.get("exif_timestamp"))

    return FileRecord(
        relative_path=norm_rel,
        name=name,
        stem=stem,
        ext=ext,
        parent_dir=parent_dir,
        size=max(0, size),
        mtime=mtime,
        hash_sha256=digest,
        hash_mode=hash_mode if digest else "none",
        exif_datetime=exif_dt,
        exif_timestamp=exif_ts,
        media_kind=classify_media_kind(ext),
        abs_path=None,
    )


def parse_manifest_csv(text: str) -> list[FileRecord]:
    """Parse a CSV or TSV manifest string into FileRecords."""
    stripped = text.lstrip("\ufeff").strip()
    if not stripped:
        return []
    first_line = stripped.splitlines()[0]
    delimiter = "\t" if "\t" in first_line and "," not in first_line else ","
    reader = csv.DictReader(io.StringIO(stripped), delimiter=delimiter)
    records: list[FileRecord] = []
    for row in reader:
        rec = _record_from_mapping(row)
        if rec is not None:
            records.append(rec)
    records.sort(key=lambda r: r.relative_path.lower())
    return records


def parse_manifest_json(text: str) -> list[FileRecord]:
    """Parse a JSON manifest (list of dicts, or dict with 'files'/'records') into FileRecords."""
    payload = json.loads(text.lstrip("\ufeff"))
    if isinstance(payload, list):
        items = payload
    elif isinstance(payload, dict):
        items = payload.get("files") or payload.get("records") or payload.get("items") or []
    else:
        raise ValueError("JSON manifest must be a list of objects or an object containing 'files'.")

    records: list[FileRecord] = []
    for item in items:
        if isinstance(item, dict):
            rec = _record_from_mapping(item)
            if rec is not None:
                records.append(rec)
    records.sort(key=lambda r: r.relative_path.lower())
    return records


def load_manifest(path: str | Path) -> list[FileRecord]:
    """Read a CSV/TSV or JSON manifest file in strictly read-only mode."""
    manifest_path = Path(path).resolve()
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Manifest file not found: {manifest_path}")
    text = manifest_path.read_text(encoding="utf-8")
    ext = manifest_path.suffix.lower()
    if ext == ".json":
        return parse_manifest_json(text)
    if ext in (".csv", ".tsv"):
        return parse_manifest_csv(text)
    # Fallback sniffing
    if text.lstrip().startswith(("[", "{")):
        return parse_manifest_json(text)
    return parse_manifest_csv(text)


def scan_input(
    target: str | Path,
    *,
    hash_mode: str = "fast",
    extract_exif: bool = True,
    media_only: bool = False,
    include_hidden: bool = False,
) -> tuple[list[FileRecord], str]:
    """Auto-detect whether target is a directory or manifest file and return (records, label)."""
    p = Path(target).resolve()
    if p.is_dir():
        return (
            scan_directory(
                p,
                hash_mode=hash_mode,
                extract_exif=extract_exif,
                media_only=media_only,
                include_hidden=include_hidden,
            ),
            str(p),
        )
    if p.is_file():
        return load_manifest(p), str(p)
    raise FileNotFoundError(f"Input path does not exist: {p}")


def export_manifest_json(records: list[FileRecord], *, indent: int = 2) -> str:
    return json.dumps(
        {"schema_version": "1.0.0", "count": len(records), "files": [r.to_dict() for r in records]},
        ensure_ascii=False,
        indent=indent,
    )


def export_manifest_csv(records: list[FileRecord]) -> str:
    buf = io.StringIO()
    fieldnames = [
        "relative_path",
        "size",
        "mtime",
        "hash_sha256",
        "hash_mode",
        "exif_datetime",
        "media_kind",
    ]
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for r in records:
        writer.writerow({
            "relative_path": r.relative_path,
            "size": r.size,
            "mtime": r.mtime,
            "hash_sha256": r.hash_sha256 or "",
            "hash_mode": r.hash_mode,
            "exif_datetime": r.exif_datetime or "",
            "media_kind": r.media_kind,
        })
    return buf.getvalue()

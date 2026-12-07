"""Six-rule photo & NAS backup verification engine for PhotoAudit (MIT License).

Rules implemented:
1. missing_in_backup        — Files in source not found in backup.
2. broken_live_photo_pairs  — HEIC/JPG missing paired MOV or MOV missing HEIC/JPG
                              (compared to source or within backup).
3. orphan_raw_jpeg_pairs    — RAW (CR2/CR3/ARW/DNG/NEF/RAF/...) vs JPG/JPEG mismatch.
4. preview_size_anomaly     — Backup file smaller than threshold (< 15%) of source original.
5. timestamp_drift          — Timestamp delta > 60s, explicitly tagging +-8h / +-12h timezone drift.
6. exact_duplicates         — Identical duplicate file groups with reclaimable_bytes.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .scanner import (
    FAST_HASH_CHUNK_BYTES,
    FileRecord,
    JPEG_EXTS,
    LIVE_PHOTO_STILL_EXTS,
    LIVE_PHOTO_VIDEO_EXTS,
    RAW_EXTS,
    compute_file_hash,
    scan_input,
)


@dataclass
class AuditConfig:
    preview_size_ratio: float = 0.15
    min_source_bytes_for_preview: int = 100
    timestamp_tolerance_sec: float = 60.0
    timezone_match_tolerance_sec: float = 120.0
    live_photo_max_mov_bytes: int = 25 * 1024 * 1024
    allow_reorganized: bool = True
    flag_standalone_raw: bool = False
    verify_large_duplicates_full_hash: bool = True
    hash_mode: str = "fast"


@dataclass
class AuditReport:
    schema_version: str
    tool: str
    read_only: bool
    generated_at: str
    source_label: str
    backup_label: str
    config: dict[str, Any]
    summary: dict[str, Any]
    issues: dict[str, list[dict[str, Any]]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _format_utc(ts: float | None) -> str:
    if ts is None or ts <= 0:
        return ""
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _format_duration_signed(diff_seconds: float) -> str:
    sign = "+" if diff_seconds >= 0 else "-"
    rem = int(round(abs(diff_seconds)))
    days, rem = divmod(rem, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    parts: list[str] = []
    if days:
        parts.append(f"{days}d")
    if hours or days:
        parts.append(f"{hours}h")
    if minutes or hours or days:
        parts.append(f"{minutes}m")
    parts.append(f"{secs}s")
    return f"{sign}{' '.join(parts)}"


def _classify_timezone_drift(diff_seconds: float, tol_sec: float = 120.0) -> tuple[str, bool, int | None]:
    """Classify timestamp drift, explicitly tagging +-8h, +-12h, and other whole-hour TZ offsets."""
    sign = "+" if diff_seconds >= 0 else "-"
    sign_int = 1 if diff_seconds >= 0 else -1
    abs_sec = abs(diff_seconds)

    # Explicitly prioritize +-8h (China/Asia UTC+8) and +-12h (AM/PM or UTC+-12)
    for special_h in (8, 12):
        if abs(abs_sec - special_h * 3600) <= tol_sec:
            return f"{sign}{special_h}h_timezone_drift", True, sign_int * special_h

    for hours in range(1, 15):
        if hours in (8, 12):
            continue
        if abs(abs_sec - hours * 3600) <= tol_sec:
            return f"{sign}{hours}h_timezone_drift", True, sign_int * hours

    return "general_timestamp_drift", False, None


def _match_source_to_backup(
    source_records: list[FileRecord],
    backup_records: list[FileRecord],
    *,
    allow_reorganized: bool = True,
) -> tuple[list[tuple[FileRecord, FileRecord, str]], list[FileRecord], set[int]]:
    """Match source files to backup files without double-claiming a single backup file."""
    backup_by_rel: dict[str, list[int]] = defaultdict(list)
    backup_by_name: dict[str, list[int]] = defaultdict(list)
    backup_by_hash: dict[tuple[int, str], list[int]] = defaultdict(list)

    for idx, rec in enumerate(backup_records):
        backup_by_rel[rec.relative_path.lower()].append(idx)
        backup_by_name[rec.name.lower()].append(idx)
        if rec.hash_sha256:
            backup_by_hash[(rec.size, rec.hash_sha256)].append(idx)

    claimed_backup: set[int] = set()
    matched: list[tuple[FileRecord, FileRecord, str]] = []
    unmatched_pass1: list[FileRecord] = []

    # Pass 1: exact normalized relative_path match (case-insensitive)
    for src in source_records:
        candidates = [i for i in backup_by_rel.get(src.relative_path.lower(), []) if i not in claimed_backup]
        if candidates:
            b_idx = candidates[0]
            claimed_backup.add(b_idx)
            matched.append((src, backup_records[b_idx], "relative_path"))
        else:
            unmatched_pass1.append(src)

    if not allow_reorganized:
        return matched, unmatched_pass1, claimed_backup

    # Pass 2: filename match among unclaimed backup files (handles NAS year/month folder reorganization)
    unmatched_pass2: list[FileRecord] = []
    for src in unmatched_pass1:
        candidates = [i for i in backup_by_name.get(src.name.lower(), []) if i not in claimed_backup]
        if candidates:
            # Prefer exact hash match, otherwise closest file size
            def _score(i: int) -> tuple[int, int]:
                b = backup_records[i]
                same_hash = 0 if (src.hash_sha256 and b.hash_sha256 == src.hash_sha256 and b.size == src.size) else 1
                return (same_hash, abs(b.size - src.size))

            candidates.sort(key=_score)
            b_idx = candidates[0]
            claimed_backup.add(b_idx)
            matched.append((src, backup_records[b_idx], "filename"))
        else:
            unmatched_pass2.append(src)

    # Pass 3: content hash match among unclaimed backup files (handles renamed files)
    missing: list[FileRecord] = []
    for src in unmatched_pass2:
        if src.hash_sha256:
            candidates = [
                i for i in backup_by_hash.get((src.size, src.hash_sha256), []) if i not in claimed_backup
            ]
            if candidates:
                b_idx = candidates[0]
                claimed_backup.add(b_idx)
                matched.append((src, backup_records[b_idx], "content_hash"))
                continue
        missing.append(src)

    return matched, missing, claimed_backup


def _group_by_dir_and_stem(
    records: list[FileRecord],
) -> tuple[dict[tuple[str, str], list[FileRecord]], dict[str, list[FileRecord]]]:
    by_dir_stem: dict[tuple[str, str], list[FileRecord]] = defaultdict(list)
    by_stem: dict[str, list[FileRecord]] = defaultdict(list)
    for rec in records:
        by_dir_stem[(rec.parent_dir.lower(), rec.stem.lower())].append(rec)
        by_stem[rec.stem.lower()].append(rec)
    return by_dir_stem, by_stem


def _detect_broken_live_photo_pairs(
    source_records: list[FileRecord],
    backup_records: list[FileRecord],
    config: AuditConfig,
) -> list[dict[str, Any]]:
    src_by_dir_stem, src_by_stem = _group_by_dir_and_stem(source_records)
    bak_by_dir_stem, bak_by_stem = _group_by_dir_and_stem(backup_records)

    issues: list[dict[str, Any]] = []
    reported_keys: set[tuple[str, str]] = set()

    # 1. Compare source Live Photo pairs (still + mov) against backup
    for (dir_key, stem_key), s_files in sorted(src_by_dir_stem.items()):
        s_stills = [f for f in s_files if f.ext in LIVE_PHOTO_STILL_EXTS]
        s_movs = [f for f in s_files if f.ext in LIVE_PHOTO_VIDEO_EXTS]
        if not (s_stills and s_movs):
            continue

        b_files = bak_by_dir_stem.get((dir_key, stem_key))
        if not b_files and config.allow_reorganized:
            b_files = bak_by_stem.get(stem_key, [])
        b_files = b_files or []

        b_stills = [f for f in b_files if f.ext in LIVE_PHOTO_STILL_EXTS]
        b_movs = [f for f in b_files if f.ext in LIVE_PHOTO_VIDEO_EXTS]

        if b_movs and not b_stills:
            reported_keys.add((dir_key, stem_key))
            for bf in b_movs:
                reported_keys.add((bf.parent_dir.lower(), bf.stem.lower()))
            issues.append({
                "stem": s_stills[0].stem,
                "parent_dir": s_stills[0].parent_dir,
                "reason": "missing_still_in_backup",
                "severity": "high",
                "source_files": [f.relative_path for f in s_stills + s_movs],
                "backup_files": [f.relative_path for f in b_movs],
                "missing_files": [f.relative_path for f in s_stills],
                "detail": "Live Photo has MOV in backup but static HEIC/JPG still is missing.",
            })
        elif b_stills and not b_movs:
            reported_keys.add((dir_key, stem_key))
            for bf in b_stills:
                reported_keys.add((bf.parent_dir.lower(), bf.stem.lower()))
            issues.append({
                "stem": s_stills[0].stem,
                "parent_dir": s_stills[0].parent_dir,
                "reason": "missing_mov_in_backup",
                "severity": "high",
                "source_files": [f.relative_path for f in s_stills + s_movs],
                "backup_files": [f.relative_path for f in b_stills],
                "missing_files": [f.relative_path for f in s_movs],
                "detail": "Live Photo has HEIC/JPG still in backup but companion MOV video is missing.",
            })

    # 2. Check within backup for orphan MOVs missing a paired still
    for (dir_key, stem_key), b_files in sorted(bak_by_dir_stem.items()):
        if (dir_key, stem_key) in reported_keys:
            continue
        b_stills = [f for f in b_files if f.ext in LIVE_PHOTO_STILL_EXTS]
        b_movs = [f for f in b_files if f.ext in LIVE_PHOTO_VIDEO_EXTS]

        if b_movs and not b_stills:
            # Check if backup has a matching still elsewhere when reorganized
            if config.allow_reorganized and any(
                f.ext in LIVE_PHOTO_STILL_EXTS for f in bak_by_stem.get(stem_key, [])
            ):
                continue

            s_same = src_by_dir_stem.get((dir_key, stem_key), [])
            s_any = src_by_stem.get(stem_key, [])
            s_stills = [f for f in (s_same or s_any) if f.ext in LIVE_PHOTO_STILL_EXTS]
            s_movs = [f for f in (s_same or s_any) if f.ext in LIVE_PHOTO_VIDEO_EXTS]

            if s_stills:
                reported_keys.add((dir_key, stem_key))
                issues.append({
                    "stem": b_movs[0].stem,
                    "parent_dir": b_movs[0].parent_dir,
                    "reason": "missing_still_in_backup",
                    "severity": "high",
                    "source_files": [f.relative_path for f in s_stills + s_movs],
                    "backup_files": [f.relative_path for f in b_movs],
                    "missing_files": [f.relative_path for f in s_stills],
                    "detail": "Backup has MOV video while source contains matching HEIC/JPG still missing in backup.",
                })
            elif not s_movs:
                # MOV exists in backup without a paired still AND wasn't a standalone video in source
                if not source_records and all(f.size > config.live_photo_max_mov_bytes for f in b_movs):
                    continue
                reported_keys.add((dir_key, stem_key))
                issues.append({
                    "stem": b_movs[0].stem,
                    "parent_dir": b_movs[0].parent_dir,
                    "reason": "orphan_mov_in_backup",
                    "severity": "medium",
                    "source_files": [],
                    "backup_files": [f.relative_path for f in b_movs],
                    "missing_files": [],
                    "detail": "Orphan MOV in backup has no paired HEIC/JPG still (possible leftover Live Photo).",
                })
        elif b_stills and not b_movs:
            # Cross-case: source had only MOV for this stem, backup only has still
            s_same = src_by_dir_stem.get((dir_key, stem_key), [])
            s_any = src_by_stem.get(stem_key, [])
            s_movs = [f for f in (s_same or s_any) if f.ext in LIVE_PHOTO_VIDEO_EXTS]
            s_stills = [f for f in (s_same or s_any) if f.ext in LIVE_PHOTO_STILL_EXTS]
            if s_movs and not s_stills:
                reported_keys.add((dir_key, stem_key))
                issues.append({
                    "stem": b_stills[0].stem,
                    "parent_dir": b_stills[0].parent_dir,
                    "reason": "missing_mov_in_backup",
                    "severity": "medium",
                    "source_files": [f.relative_path for f in s_movs],
                    "backup_files": [f.relative_path for f in b_stills],
                    "missing_files": [f.relative_path for f in s_movs],
                    "detail": "Backup has still image while source companion MOV is missing in backup.",
                })

    return issues


def _detect_orphan_raw_jpeg_pairs(
    source_records: list[FileRecord],
    backup_records: list[FileRecord],
    config: AuditConfig,
) -> list[dict[str, Any]]:
    src_by_dir_stem, src_by_stem = _group_by_dir_and_stem(source_records)
    bak_by_dir_stem, bak_by_stem = _group_by_dir_and_stem(backup_records)

    issues: list[dict[str, Any]] = []
    reported_keys: set[tuple[str, str]] = set()

    # Determine which backup directories contain at least one intact RAW+JPEG pair
    paired_backup_dirs: set[str] = set()
    for (dir_key, _), b_files in bak_by_dir_stem.items():
        has_raw = any(f.ext in RAW_EXTS for f in b_files)
        has_jpg = any(f.ext in JPEG_EXTS for f in b_files)
        if has_raw and has_jpg:
            paired_backup_dirs.add(dir_key)

    # 1. Compare source RAW+JPEG pairs against backup
    for (dir_key, stem_key), s_files in sorted(src_by_dir_stem.items()):
        s_raws = [f for f in s_files if f.ext in RAW_EXTS]
        s_jpgs = [f for f in s_files if f.ext in JPEG_EXTS]
        if not (s_raws and s_jpgs):
            continue

        b_files = bak_by_dir_stem.get((dir_key, stem_key))
        if not b_files and config.allow_reorganized:
            b_files = bak_by_stem.get(stem_key, [])
        b_files = b_files or []

        b_raws = [f for f in b_files if f.ext in RAW_EXTS]
        b_jpgs = [f for f in b_files if f.ext in JPEG_EXTS]

        if b_jpgs and not b_raws:
            reported_keys.add((dir_key, stem_key))
            for bf in b_jpgs:
                reported_keys.add((bf.parent_dir.lower(), bf.stem.lower()))
            issues.append({
                "stem": s_raws[0].stem,
                "parent_dir": s_raws[0].parent_dir,
                "reason": "missing_raw_in_backup",
                "severity": "high",
                "source_files": [f.relative_path for f in s_raws + s_jpgs],
                "backup_files": [f.relative_path for f in b_jpgs],
                "missing_files": [f.relative_path for f in s_raws],
                "detail": "RAW+JPEG pair lost its RAW master in backup (only JPEG preview present).",
            })
        elif b_raws and not b_jpgs:
            reported_keys.add((dir_key, stem_key))
            for bf in b_raws:
                reported_keys.add((bf.parent_dir.lower(), bf.stem.lower()))
            issues.append({
                "stem": s_raws[0].stem,
                "parent_dir": s_raws[0].parent_dir,
                "reason": "missing_jpeg_in_backup",
                "severity": "medium",
                "source_files": [f.relative_path for f in s_raws + s_jpgs],
                "backup_files": [f.relative_path for f in b_raws],
                "missing_files": [f.relative_path for f in s_jpgs],
                "detail": "RAW+JPEG pair has RAW in backup but paired JPEG is missing.",
            })

    # 2. Cross-format mismatches and backup-side orphan RAWs
    for (dir_key, stem_key), b_files in sorted(bak_by_dir_stem.items()):
        if (dir_key, stem_key) in reported_keys:
            continue
        b_raws = [f for f in b_files if f.ext in RAW_EXTS]
        b_jpgs = [f for f in b_files if f.ext in JPEG_EXTS]

        s_same = src_by_dir_stem.get((dir_key, stem_key), [])
        s_any = src_by_stem.get(stem_key, [])
        s_ref = s_same or (s_any if config.allow_reorganized else [])
        s_raws = [f for f in s_ref if f.ext in RAW_EXTS]
        s_jpgs = [f for f in s_ref if f.ext in JPEG_EXTS]

        if b_jpgs and not b_raws and s_raws:
            reported_keys.add((dir_key, stem_key))
            issues.append({
                "stem": b_jpgs[0].stem,
                "parent_dir": b_jpgs[0].parent_dir,
                "reason": "missing_raw_in_backup",
                "severity": "high",
                "source_files": [f.relative_path for f in s_raws + s_jpgs],
                "backup_files": [f.relative_path for f in b_jpgs],
                "missing_files": [f.relative_path for f in s_raws],
                "detail": "Source contains RAW master, but backup only holds a JPEG with the same stem.",
            })
        elif b_raws and not b_jpgs:
            if config.allow_reorganized and any(f.ext in JPEG_EXTS for f in bak_by_stem.get(stem_key, [])):
                continue
            if s_jpgs:
                reported_keys.add((dir_key, stem_key))
                issues.append({
                    "stem": b_raws[0].stem,
                    "parent_dir": b_raws[0].parent_dir,
                    "reason": "missing_jpeg_in_backup",
                    "severity": "medium",
                    "source_files": [f.relative_path for f in s_raws + s_jpgs],
                    "backup_files": [f.relative_path for f in b_raws],
                    "missing_files": [f.relative_path for f in s_jpgs],
                    "detail": "Source contains paired JPEG, but backup only holds RAW.",
                })
            elif not s_raws or config.flag_standalone_raw or dir_key in paired_backup_dirs:
                reported_keys.add((dir_key, stem_key))
                issues.append({
                    "stem": b_raws[0].stem,
                    "parent_dir": b_raws[0].parent_dir,
                    "reason": "orphan_raw_without_jpeg",
                    "severity": "low",
                    "source_files": [f.relative_path for f in s_raws],
                    "backup_files": [f.relative_path for f in b_raws],
                    "missing_files": [],
                    "detail": "RAW file in backup has no paired JPEG companion.",
                })

    return issues


def _detect_preview_size_anomalies(
    matched: list[tuple[FileRecord, FileRecord, str]],
    missing: list[FileRecord],
    backup_records: list[FileRecord],
    claimed_backup: set[int],
    config: AuditConfig,
) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    seen_sources: set[str] = set()

    # 1. Direct matched files whose backup size is < preview_size_ratio of source size
    for src, bak, match_type in matched:
        if src.size < config.min_source_bytes_for_preview:
            continue
        ratio = bak.size / src.size
        if ratio < config.preview_size_ratio:
            seen_sources.add(src.relative_path)
            issues.append({
                "source_path": src.relative_path,
                "backup_path": bak.relative_path,
                "source_size": src.size,
                "backup_size": bak.size,
                "ratio": round(ratio, 4),
                "ratio_pct": round(ratio * 100.0, 2),
                "threshold_pct": round(config.preview_size_ratio * 100.0, 2),
                "match_type": match_type,
                "reason": "backup_smaller_than_threshold",
                "severity": "high",
                "detail": (
                    f"Backup size ({bak.size} B) is {ratio * 100:.1f}% of source ({src.size} B), "
                    f"below {config.preview_size_ratio * 100:.0f}% threshold (possible thumbnail/preview replacement)."
                ),
            })

    # 2. Unmatched source originals replaced by an unclaimed tiny converted still (e.g. HEIC -> tiny JPG)
    unclaimed_backup = [rec for idx, rec in enumerate(backup_records) if idx not in claimed_backup]
    bak_by_dir_stem, bak_by_stem = _group_by_dir_and_stem(unclaimed_backup)
    for src in missing:
        if src.relative_path in seen_sources:
            continue
        if src.media_kind not in ("photo", "raw") or src.size < config.min_source_bytes_for_preview:
            continue
        b_candidates = [
            f for f in bak_by_dir_stem.get((src.parent_dir.lower(), src.stem.lower()), [])
            if f.media_kind == "photo"
        ]
        if not b_candidates and config.allow_reorganized:
            b_candidates = [
                f for f in bak_by_stem.get(src.stem.lower(), [])
                if f.media_kind == "photo"
            ]
        if not b_candidates:
            continue
        bak = max(b_candidates, key=lambda f: f.size)
        ratio = bak.size / src.size
        if ratio < config.preview_size_ratio:
            seen_sources.add(src.relative_path)
            issues.append({
                "source_path": src.relative_path,
                "backup_path": bak.relative_path,
                "source_size": src.size,
                "backup_size": bak.size,
                "ratio": round(ratio, 4),
                "ratio_pct": round(ratio * 100.0, 2),
                "threshold_pct": round(config.preview_size_ratio * 100.0, 2),
                "match_type": "stem_converted",
                "reason": "converted_preview_smaller_than_threshold",
                "severity": "high",
                "detail": (
                    f"Converted backup photo ({bak.size} B) is {ratio * 100:.1f}% of source master "
                    f"({src.size} B), indicating a thumbnail preview replaced the original."
                ),
            })

    return issues


def _detect_timestamp_drift(
    matched: list[tuple[FileRecord, FileRecord, str]],
    config: AuditConfig,
) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []

    for src, bak, match_type in matched:
        exif_missing_in_backup = bool(src.exif_timestamp is not None and bak.exif_timestamp is None)
        if src.exif_timestamp is not None and bak.exif_timestamp is not None:
            src_ts = src.exif_timestamp
            bak_ts = bak.exif_timestamp
            ts_source = "exif"
            src_time_str = src.exif_datetime or _format_utc(src_ts)
            bak_time_str = bak.exif_datetime or _format_utc(bak_ts)
        else:
            if src.mtime <= 0 or bak.mtime <= 0:
                continue
            src_ts = src.mtime
            bak_ts = bak.mtime
            ts_source = "mtime"
            src_time_str = _format_utc(src_ts)
            bak_time_str = _format_utc(bak_ts)

        diff_seconds = bak_ts - src_ts
        if abs(diff_seconds) <= config.timestamp_tolerance_sec:
            continue

        drift_tag, is_tz, tz_hours = _classify_timezone_drift(
            diff_seconds,
            tol_sec=config.timezone_match_tolerance_sec,
        )
        diff_human = _format_duration_signed(diff_seconds)
        severity = "high" if (is_tz or abs(diff_seconds) >= 3600) else "medium"
        detail = (
            f"Detected {drift_tag} ({diff_human}) via {ts_source}."
            if is_tz
            else f"Timestamp shifted by {diff_human} ({round(diff_seconds, 1)}s) via {ts_source}."
        )
        if exif_missing_in_backup:
            detail += " Note: EXIF DateTimeOriginal was present in source but missing in backup."

        issues.append({
            "source_path": src.relative_path,
            "backup_path": bak.relative_path,
            "match_type": match_type,
            "timestamp_source": ts_source,
            "source_time": src_time_str,
            "backup_time": bak_time_str,
            "diff_seconds": round(diff_seconds, 2),
            "abs_diff_seconds": round(abs(diff_seconds), 2),
            "diff_hours": round(diff_seconds / 3600.0, 2),
            "diff_human": diff_human,
            "drift_tag": drift_tag,
            "is_timezone_drift": is_tz,
            "timezone_offset_hours": tz_hours,
            "exif_missing_in_backup": exif_missing_in_backup,
            "severity": severity,
            "detail": detail,
        })

    return issues


def _detect_exact_duplicates(
    backup_records: list[FileRecord],
    source_records: list[FileRecord],
    config: AuditConfig,
) -> list[dict[str, Any]]:
    target_records = backup_records if backup_records else source_records
    scope = "backup" if backup_records else "source"

    hashed_buckets: dict[tuple[int, str], list[FileRecord]] = defaultdict(list)
    unhashed_buckets: dict[tuple[str, int], list[FileRecord]] = defaultdict(list)

    for rec in target_records:
        if rec.size <= 0:
            continue
        if rec.hash_sha256:
            hashed_buckets[(rec.size, rec.hash_sha256)].append(rec)
        else:
            unhashed_buckets[(rec.name.lower(), rec.size)].append(rec)

    groups: list[dict[str, Any]] = []

    for (file_size, digest), bucket in hashed_buckets.items():
        if len(bucket) < 2:
            continue

        # Optional read-only full SHA-256 verification for large fast-hashed candidates
        if (
            config.verify_large_duplicates_full_hash
            and file_size > FAST_HASH_CHUNK_BYTES * 3
            and all(r.hash_mode == "fast" and r.abs_path for r in bucket)
        ):
            verified: dict[str, list[FileRecord]] = defaultdict(list)
            for r in bucket:
                full_h = compute_file_hash(Path(r.abs_path), mode="full")  # type: ignore[arg-type]
                if full_h:
                    verified[full_h].append(r)
            sub_groups = [(fh, recs) for fh, recs in verified.items() if len(recs) >= 2]
        else:
            sub_groups = [(digest, bucket)]

        for final_hash, recs in sub_groups:
            ordered = sorted(recs, key=lambda r: (r.mtime, r.relative_path.lower()))
            reclaimable = (len(ordered) - 1) * file_size
            groups.append({
                "scope": scope,
                "match_basis": "sha256",
                "hash_sha256": final_hash,
                "file_size": file_size,
                "count": len(ordered),
                "reclaimable_bytes": reclaimable,
                "keep": ordered[0].relative_path,
                "duplicates": [r.relative_path for r in ordered[1:]],
                "files": [r.relative_path for r in ordered],
            })

    for (name_lower, file_size), bucket in unhashed_buckets.items():
        if len(bucket) < 2:
            continue
        ordered = sorted(bucket, key=lambda r: (r.mtime, r.relative_path.lower()))
        reclaimable = (len(ordered) - 1) * file_size
        groups.append({
            "scope": scope,
            "match_basis": "name_and_size",
            "hash_sha256": None,
            "file_size": file_size,
            "count": len(ordered),
            "reclaimable_bytes": reclaimable,
            "keep": ordered[0].relative_path,
            "duplicates": [r.relative_path for r in ordered[1:]],
            "files": [r.relative_path for r in ordered],
        })

    groups.sort(key=lambda g: (-g["reclaimable_bytes"], g["keep"].lower()))
    return groups


def audit_backup(
    source_records: list[FileRecord],
    backup_records: list[FileRecord],
    *,
    source_label: str = "source",
    backup_label: str = "backup",
    config: AuditConfig | None = None,
) -> AuditReport:
    """Run all 6 read-only audit rules against source and backup FileRecord lists."""
    cfg = config or AuditConfig()

    matched, missing_records, _claimed = _match_source_to_backup(
        source_records,
        backup_records,
        allow_reorganized=cfg.allow_reorganized,
    )

    missing_issues = [
        {
            "relative_path": r.relative_path,
            "name": r.name,
            "ext": r.ext,
            "media_kind": r.media_kind,
            "size": r.size,
            "mtime": r.mtime,
            "mtime_utc": _format_utc(r.mtime),
            "exif_datetime": r.exif_datetime,
            "hash_sha256": r.hash_sha256,
            "severity": "high",
        }
        for r in missing_records
    ]

    broken_live = _detect_broken_live_photo_pairs(source_records, backup_records, cfg)
    orphan_raw_jpeg = _detect_orphan_raw_jpeg_pairs(source_records, backup_records, cfg)
    preview_anomalies = _detect_preview_size_anomalies(matched, missing_records, backup_records, _claimed, cfg)
    timestamp_drifts = _detect_timestamp_drift(matched, cfg)
    exact_duplicates = _detect_exact_duplicates(backup_records, source_records, cfg)

    missing_total_bytes = sum(r.size for r in missing_records)
    reclaimable_bytes = sum(g["reclaimable_bytes"] for g in exact_duplicates)
    extra_dup_files = sum(g["count"] - 1 for g in exact_duplicates)
    timezone_drift_count = sum(1 for item in timestamp_drifts if item["is_timezone_drift"])

    total_issues = (
        len(missing_issues)
        + len(broken_live)
        + len(orphan_raw_jpeg)
        + len(preview_anomalies)
        + len(timestamp_drifts)
        + len(exact_duplicates)
    )

    # Compute transparent 0-100 integrity health score
    critical_penalties = (
        len(missing_issues) * 15
        + len(broken_live) * 10
        + len(orphan_raw_jpeg) * 8
        + len(preview_anomalies) * 12
    )
    minor_penalties = len(timestamp_drifts) * 4 + len(exact_duplicates) * 3
    health_score = max(0, 100 - min(100, critical_penalties + minor_penalties))

    if missing_issues or broken_live or preview_anomalies or any(
        i["reason"] == "missing_raw_in_backup" for i in orphan_raw_jpeg
    ):
        status = "FAIL"
    elif total_issues > 0:
        status = "WARN"
    else:
        status = "PASS"

    summary = {
        "source_file_count": len(source_records),
        "backup_file_count": len(backup_records),
        "source_total_bytes": sum(r.size for r in source_records),
        "backup_total_bytes": sum(r.size for r in backup_records),
        "matched_count": len(matched),
        "missing_in_backup_count": len(missing_issues),
        "missing_total_bytes": missing_total_bytes,
        "broken_live_photo_pairs_count": len(broken_live),
        "orphan_raw_jpeg_pairs_count": len(orphan_raw_jpeg),
        "preview_size_anomaly_count": len(preview_anomalies),
        "timestamp_drift_count": len(timestamp_drifts),
        "timezone_drift_count": timezone_drift_count,
        "exact_duplicate_groups_count": len(exact_duplicates),
        "exact_duplicate_extra_files_count": extra_dup_files,
        "reclaimable_bytes": reclaimable_bytes,
        "total_issues": total_issues,
        "health_score": health_score,
        "status": status,
    }

    return AuditReport(
        schema_version="1.0.0",
        tool="PhotoAudit",
        read_only=True,
        generated_at=datetime.now(tz=timezone.utc).isoformat(timespec="seconds"),
        source_label=source_label,
        backup_label=backup_label,
        config=asdict(cfg),
        summary=summary,
        issues={
            "missing_in_backup": missing_issues,
            "broken_live_photo_pairs": broken_live,
            "orphan_raw_jpeg_pairs": orphan_raw_jpeg,
            "preview_size_anomaly": preview_anomalies,
            "timestamp_drift": timestamp_drifts,
            "exact_duplicates": exact_duplicates,
        },
    )


def audit_directories(
    source: str | Path,
    backup: str | Path,
    *,
    hash_mode: str = "fast",
    extract_exif: bool = True,
    media_only: bool = False,
    include_hidden: bool = False,
    config: AuditConfig | None = None,
) -> AuditReport:
    """High-level read-only entry point accepting directories OR CSV/JSON manifests."""
    cfg = config or AuditConfig(hash_mode=hash_mode)
    cfg.hash_mode = hash_mode
    src_records, src_label = scan_input(
        source,
        hash_mode=hash_mode,
        extract_exif=extract_exif,
        media_only=media_only,
        include_hidden=include_hidden,
    )
    bak_records, bak_label = scan_input(
        backup,
        hash_mode=hash_mode,
        extract_exif=extract_exif,
        media_only=media_only,
        include_hidden=include_hidden,
    )
    return audit_backup(
        src_records,
        bak_records,
        source_label=src_label,
        backup_label=bak_label,
        config=cfg,
    )

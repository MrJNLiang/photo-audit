#!/usr/bin/env python3
"""PhotoAudit Offline CLI Bundle — ready for Gumroad ($0+ / $2 Early Bird) & Afdian (¥3).

100% Read-Only local & NAS photo backup verification generating:
- Structured JSON report
- Markdown audit summary
- Self-contained offline dark-mode HTML report (XSS-safe)
- Missing/re-upload CSV list
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

_HERE = Path(__file__).resolve().parent
for p in (_HERE, _HERE.parent.parent / "core"):
    if (p / "photo_audit_core").is_dir() and str(p) not in sys.path:
        sys.path.insert(0, str(p))

from photo_audit_core import (  # noqa: E402
    AuditConfig,
    audit_backup,
    export_manifest_json,
    scan_input,
    write_all_reports,
)


def _is_inside(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def _ensure_safe_out_dir(out_dir: Path, source: Path, backup: Path) -> None:
    for scanned in (source, backup):
        if scanned.exists() and scanned.is_dir() and _is_inside(out_dir, scanned):
            raise ValueError(
                f"Read-only safety guardrail: --out ({out_dir}) must NOT be inside scanned directory ({scanned})."
            )


def run_cli_audit(
    source: str | Path,
    backup: str | Path,
    out_dir: str | Path,
    *,
    hash_mode: str = "fast",
    extract_exif: bool = True,
    media_only: bool = False,
    preview_ratio: float = 0.15,
    time_tolerance: float = 60.0,
    allow_reorganized: bool = True,
    formats: tuple[str, ...] = ("json", "md", "html", "csv"),
    prefix: str = "photo_audit",
    export_manifests: bool = False,
) -> dict[str, Any]:
    src_path = Path(source)
    bak_path = Path(backup)
    out_path = Path(out_dir)

    _ensure_safe_out_dir(out_path, src_path, bak_path)

    src_records, src_label = scan_input(
        src_path,
        hash_mode=hash_mode,
        extract_exif=extract_exif,
        media_only=media_only,
    )
    bak_records, bak_label = scan_input(
        bak_path,
        hash_mode=hash_mode,
        extract_exif=extract_exif,
        media_only=media_only,
    )

    cfg = AuditConfig(
        preview_size_ratio=preview_ratio,
        timestamp_tolerance_sec=time_tolerance,
        allow_reorganized=allow_reorganized,
        hash_mode=hash_mode,
    )
    report = audit_backup(
        src_records,
        bak_records,
        source_label=src_label,
        backup_label=bak_label,
        config=cfg,
    )

    written_paths = write_all_reports(report, out_path, prefix=prefix, formats=formats)
    written: dict[str, str] = {k: str(v) for k, v in written_paths.items()}

    if export_manifests:
        src_mf = out_path.resolve() / f"{prefix}_source_manifest.json"
        bak_mf = out_path.resolve() / f"{prefix}_backup_manifest.json"
        src_mf.write_text(export_manifest_json(src_records), encoding="utf-8")
        bak_mf.write_text(export_manifest_json(bak_records), encoding="utf-8")
        written["source_manifest"] = str(src_mf)
        written["backup_manifest"] = str(bak_mf)

    return {
        "tool": "PhotoAudit-CLI",
        "read_only": True,
        "status": report.summary["status"],
        "health_score": report.summary["health_score"],
        "summary": report.summary,
        "written": written,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="photo-audit",
        description=(
            "PhotoAudit Offline CLI (Gumroad $0+/$2 · Afdian ¥3) — "
            "100% read-only photo & NAS backup verification generating JSON + Markdown + HTML + CSV."
        ),
    )
    parser.add_argument("source", help="Source photo folder OR CSV/JSON manifest (read-only)")
    parser.add_argument("backup", help="Backup/NAS folder OR CSV/JSON manifest (read-only)")
    parser.add_argument("--out", default="photo_audit_output", help="Output directory for audit reports")
    parser.add_argument("--prefix", default="photo_audit", help="Report filename prefix (default: photo_audit)")
    parser.add_argument("--hash-mode", choices=("fast", "full", "none"), default="fast", help="SHA-256 mode")
    parser.add_argument("--no-exif", action="store_true", help="Disable optional Pillow EXIF DateTimeOriginal reading")
    parser.add_argument("--media-only", action="store_true", help="Only scan photo/RAW/video/sidecar extensions")
    parser.add_argument("--no-reorganized", action="store_true", help="Require exact relative paths (disable folder-reorg matching)")
    parser.add_argument("--preview-ratio", type=float, default=0.15, help="Preview size anomaly threshold (default: 0.15)")
    parser.add_argument("--time-tolerance", type=float, default=60.0, help="Timestamp drift tolerance in seconds (default: 60)")
    parser.add_argument("--formats", default="json,md,html,csv", help="Comma-separated formats: json,md,html,csv")
    parser.add_argument("--export-manifests", action="store_true", help="Also export source/backup JSON manifests for future fast re-audits")
    parser.add_argument("--strict", action="store_true", help="Exit with code 2 when any issues are detected")
    args = parser.parse_args(argv)

    fmts = tuple(f.strip().lower() for f in args.formats.split(",") if f.strip())
    result = run_cli_audit(
        args.source,
        args.backup,
        args.out,
        hash_mode=args.hash_mode,
        extract_exif=not args.no_exif,
        media_only=args.media_only,
        preview_ratio=args.preview_ratio,
        time_tolerance=args.time_tolerance,
        allow_reorganized=not args.no_reorganized,
        formats=fmts,
        prefix=args.prefix,
        export_manifests=args.export_manifests,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if args.strict and result["summary"]["total_issues"] > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

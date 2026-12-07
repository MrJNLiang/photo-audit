#!/usr/bin/env python3
"""WorkBuddy Skill entrypoint for PhotoAudit — 100% read-only local folder & NAS verifier."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
for p in (_HERE, _HERE.parent.parent / "core"):
    if (p / "photo_audit_core").is_dir() and str(p) not in sys.path:
        sys.path.insert(0, str(p))

from photo_audit_core import (  # noqa: E402
    AuditConfig,
    audit_directories,
    render_html,
    render_json,
    render_markdown,
    render_missing_csv,
    write_all_reports,
)


def _is_inside(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def _assert_output_not_in_scanned_dirs(out_target: Path, scanned_inputs: list[Path]) -> None:
    for inp in scanned_inputs:
        if inp.exists() and inp.is_dir() and _is_inside(out_target, inp):
            raise ValueError(
                f"Read-only safety violation: output path {out_target} must NOT be inside scanned directory {inp}."
            )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="photo-audit-skill",
        description="PhotoAudit WorkBuddy Skill (100% Read-Only Local Folder & NAS Backup Verifier)",
    )
    ap.add_argument("--source", required=True, help="Source photo directory or CSV/JSON manifest (read-only)")
    ap.add_argument("--backup", required=True, help="Backup/NAS photo directory or CSV/JSON manifest (read-only)")
    ap.add_argument("--hash-mode", choices=("fast", "full", "none"), default="fast")
    ap.add_argument("--no-exif", action="store_true", help="Skip optional Pillow EXIF DateTimeOriginal reading")
    ap.add_argument("--media-only", action="store_true", help="Only audit recognized photo/RAW/video/sidecar files")
    ap.add_argument("--preview-ratio", type=float, default=0.15, help="Preview size anomaly threshold (default: 0.15)")
    ap.add_argument("--time-tolerance", type=float, default=60.0, help="Timestamp drift threshold in seconds (default: 60)")
    ap.add_argument("--out-dir", help="Write full JSON + Markdown + HTML + Missing CSV reports to this directory")
    ap.add_argument("--out-json", help="Write structured JSON report to path")
    ap.add_argument("--out-md", help="Write Markdown audit summary to path")
    ap.add_argument("--out-html", help="Write offline dark-mode HTML report to path")
    ap.add_argument("--out-csv", help="Write missing-files CSV to path")
    ap.add_argument("--format", choices=("markdown", "json"), default="markdown", help="Stdout format when no --out-* flags are given")
    args = ap.parse_args(argv)

    src_path = Path(args.source)
    bak_path = Path(args.backup)
    scanned = [src_path, bak_path]

    # Validate all output targets BEFORE touching anything on disk
    for raw_out in (args.out_dir, args.out_json, args.out_md, args.out_html, args.out_csv):
        if raw_out:
            _assert_output_not_in_scanned_dirs(Path(raw_out), scanned)

    cfg = AuditConfig(
        preview_size_ratio=args.preview_ratio,
        timestamp_tolerance_sec=args.time_tolerance,
        hash_mode=args.hash_mode,
    )
    report = audit_directories(
        src_path,
        bak_path,
        hash_mode=args.hash_mode,
        extract_exif=not args.no_exif,
        media_only=args.media_only,
        config=cfg,
    )

    written: dict[str, str] = {}
    if args.out_dir:
        paths = write_all_reports(report, args.out_dir)
        written.update({k: str(v) for k, v in paths.items()})
    if args.out_json:
        p = Path(args.out_json)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(render_json(report), encoding="utf-8")
        written["json"] = str(p)
    if args.out_md:
        p = Path(args.out_md)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(render_markdown(report), encoding="utf-8")
        written["md"] = str(p)
    if args.out_html:
        p = Path(args.out_html)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(render_html(report), encoding="utf-8")
        written["html"] = str(p)
    if args.out_csv:
        p = Path(args.out_csv)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(render_missing_csv(report), encoding="utf-8")
        written["csv"] = str(p)

    if written:
        print(
            json.dumps(
                {
                    "status": "ok",
                    "read_only": True,
                    "audit_status": report.summary["status"],
                    "health_score": report.summary["health_score"],
                    "summary": report.summary,
                    "written": written,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    elif args.format == "json":
        print(render_json(report))
    else:
        print(render_markdown(report))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

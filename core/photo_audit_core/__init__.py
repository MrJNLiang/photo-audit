"""PhotoAudit Core — 100% Read-Only Photo & NAS Backup Verification Engine (MIT License)."""

from __future__ import annotations

from .auditor import (
    AuditConfig,
    AuditReport,
    audit_backup,
    audit_directories,
)
from .reporter import (
    format_bytes,
    render_html,
    render_json,
    render_markdown,
    render_missing_csv,
    write_all_reports,
)
from .scanner import (
    FileRecord,
    JPEG_EXTS,
    LIVE_PHOTO_STILL_EXTS,
    LIVE_PHOTO_VIDEO_EXTS,
    PHOTO_EXTS,
    RAW_EXTS,
    VIDEO_EXTS,
    compute_file_hash,
    export_manifest_csv,
    export_manifest_json,
    extract_exif_datetime,
    load_manifest,
    parse_manifest_csv,
    parse_manifest_json,
    scan_directory,
    scan_input,
)

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "AuditConfig",
    "AuditReport",
    "FileRecord",
    "JPEG_EXTS",
    "LIVE_PHOTO_STILL_EXTS",
    "LIVE_PHOTO_VIDEO_EXTS",
    "PHOTO_EXTS",
    "RAW_EXTS",
    "VIDEO_EXTS",
    "audit_backup",
    "audit_directories",
    "compute_file_hash",
    "export_manifest_csv",
    "export_manifest_json",
    "extract_exif_datetime",
    "format_bytes",
    "load_manifest",
    "parse_manifest_csv",
    "parse_manifest_json",
    "render_html",
    "render_json",
    "render_markdown",
    "render_missing_csv",
    "scan_directory",
    "scan_input",
    "write_all_reports",
]

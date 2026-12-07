"""Report renderers for PhotoAudit: JSON, Markdown, Missing CSV, and XSS-safe Dark HTML."""

from __future__ import annotations

import csv
import html
import io
import json
from pathlib import Path
from typing import Any

from .auditor import AuditReport


def _as_dict(report: AuditReport | dict[str, Any]) -> dict[str, Any]:
    return report.to_dict() if isinstance(report, AuditReport) else report


def format_bytes(num_bytes: int | float) -> str:
    val = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{int(val)} B" if unit == "B" else f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{val:.2f} TB"


def _md_cell(val: Any) -> str:
    return str(val if val is not None else "").replace("\r", " ").replace("\n", " ").replace("|", "\\|")


def _esc(val: Any) -> str:
    """Strict HTML escaping (including quotes) to guarantee zero XSS."""
    return html.escape(str(val if val is not None else ""), quote=True)


def render_json(report: AuditReport | dict[str, Any], *, indent: int = 2) -> str:
    return json.dumps(_as_dict(report), ensure_ascii=False, indent=indent)


def render_missing_csv(
    report: AuditReport | dict[str, Any],
    *,
    include_reupload_anomalies: bool = True,
) -> str:
    """Render RFC-4180 CSV of missing files (and optionally broken/preview re-upload targets)."""
    data = _as_dict(report)
    issues = data.get("issues", {})
    buf = io.StringIO()
    fieldnames = [
        "category",
        "severity",
        "relative_path",
        "size_bytes",
        "size_human",
        "mtime_utc",
        "backup_path",
        "detail",
    ]
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()

    for item in issues.get("missing_in_backup", []):
        sz = int(item.get("size", 0))
        writer.writerow({
            "category": "missing_in_backup",
            "severity": item.get("severity", "high"),
            "relative_path": item.get("relative_path", ""),
            "size_bytes": sz,
            "size_human": format_bytes(sz),
            "mtime_utc": item.get("mtime_utc", ""),
            "backup_path": "",
            "detail": "File exists in source but is missing in backup.",
        })

    if include_reupload_anomalies:
        for item in issues.get("broken_live_photo_pairs", []):
            missing_list = item.get("missing_files") or []
            paths = missing_list if missing_list else item.get("backup_files", [])
            for p in paths:
                writer.writerow({
                    "category": "broken_live_photo_pairs",
                    "severity": item.get("severity", "high"),
                    "relative_path": p,
                    "size_bytes": "",
                    "size_human": "",
                    "mtime_utc": "",
                    "backup_path": "; ".join(item.get("backup_files", [])),
                    "detail": f"{item.get('reason', '')}: {item.get('detail', '')}",
                })

        for item in issues.get("orphan_raw_jpeg_pairs", []):
            missing_list = item.get("missing_files") or []
            paths = missing_list if missing_list else item.get("backup_files", [])
            for p in paths:
                writer.writerow({
                    "category": "orphan_raw_jpeg_pairs",
                    "severity": item.get("severity", "high"),
                    "relative_path": p,
                    "size_bytes": "",
                    "size_human": "",
                    "mtime_utc": "",
                    "backup_path": "; ".join(item.get("backup_files", [])),
                    "detail": f"{item.get('reason', '')}: {item.get('detail', '')}",
                })

        for item in issues.get("preview_size_anomaly", []):
            sz = int(item.get("source_size", 0))
            writer.writerow({
                "category": "preview_size_anomaly",
                "severity": item.get("severity", "high"),
                "relative_path": item.get("source_path", ""),
                "size_bytes": sz,
                "size_human": format_bytes(sz),
                "mtime_utc": "",
                "backup_path": item.get("backup_path", ""),
                "detail": item.get("detail", ""),
            })

    return buf.getvalue()


def render_markdown(report: AuditReport | dict[str, Any], *, max_rows: int = 200) -> str:
    data = _as_dict(report)
    summary = data["summary"]
    issues = data["issues"]

    lines: list[str] = [
        "# PhotoAudit · 相册 / NAS 备份防漏校验报告",
        "",
        f"- **校验状态 (Status)**: `{summary['status']}` · **健康分 (Health Score)**: `{summary['health_score']}/100`",
        f"- **安全模式 (Safety)**: `100% Read-Only`（源/备目录零写入、零修改、零删除）",
        f"- **生成时间 (Generated)**: `{data['generated_at']}`",
        f"- **源目录 / 清单 (Source)**: `{_md_cell(data['source_label'])}` ({summary['source_file_count']} files · {format_bytes(summary['source_total_bytes'])})",
        f"- **备份 / NAS (Backup)**: `{_md_cell(data['backup_label'])}` ({summary['backup_file_count']} files · {format_bytes(summary['backup_total_bytes'])})",
        "",
        "## 一、6 项专项校验总览 (Executive Summary)",
        "",
        "| 检查项 (Rule) | 检出数量 | 关键指标 / 说明 |",
        "| :--- | ---: | :--- |",
        f"| 1. 缺失原片 (`missing_in_backup`) | **{summary['missing_in_backup_count']}** | 缺失总大小 {format_bytes(summary['missing_total_bytes'])} |",
        f"| 2. 孤立 Live Photo (`broken_live_photo_pairs`) | **{summary['broken_live_photo_pairs_count']}** | HEIC/JPG 与 MOV 配对残缺 |",
        f"| 3. 孤立 RAW/JPEG (`orphan_raw_jpeg_pairs`) | **{summary['orphan_raw_jpeg_pairs_count']}** | RAW 底片或预览 JPG 遗漏 |",
        f"| 4. 缩略图顶替原片 (`preview_size_anomaly`) | **{summary['preview_size_anomaly_count']}** | 备份体积 `< {round(data['config'].get('preview_size_ratio', 0.15) * 100):.0f}%` 源图 |",
        f"| 5. 时间戳异常偏移 (`timestamp_drift`) | **{summary['timestamp_drift_count']}** | 其中时区漂移 (±8h/±12h 等): **{summary['timezone_drift_count']}** |",
        f"| 6. 精确重复文件组 (`exact_duplicates`) | **{summary['exact_duplicate_groups_count']}** | 冗余副本 {summary['exact_duplicate_extra_files_count']} 个 · 可释放 **{format_bytes(summary['reclaimable_bytes'])}** |",
        "",
    ]

    # Section 1: Missing
    missing = issues.get("missing_in_backup", [])
    lines.append(f"## 二、缺失文件 (`missing_in_backup`: {len(missing)})")
    lines.append("")
    if missing:
        lines.extend(["| 源相对路径 | 类型 | 大小 | 修改时间 (UTC) |", "| :--- | :--- | ---: | :--- |"])
        for item in missing[:max_rows]:
            lines.append(
                f"| `{_md_cell(item['relative_path'])}` | {_md_cell(item['media_kind'])} "
                f"| {format_bytes(item['size'])} | {_md_cell(item.get('mtime_utc', ''))} |"
            )
        if len(missing) > max_rows:
            lines.append(f"\n> 仅展示前 {max_rows} 条，共 {len(missing)} 条，完整列表见 CSV/JSON 报告。")
    else:
        lines.append("> 未发现缺失文件。")
    lines.append("")

    # Section 2: Broken Live Photo pairs
    live = issues.get("broken_live_photo_pairs", [])
    lines.append(f"## 三、孤立 Live Photo 配对 (`broken_live_photo_pairs`: {len(live)})")
    lines.append("")
    if live:
        lines.extend(["| Stem | 原因 | 源端文件 | 备份端文件 | 缺失文件 |", "| :--- | :--- | :--- | :--- | :--- |"])
        for item in live[:max_rows]:
            lines.append(
                f"| `{_md_cell(item['stem'])}` | `{_md_cell(item['reason'])}` "
                f"| {_md_cell(', '.join(item.get('source_files', [])))} "
                f"| {_md_cell(', '.join(item.get('backup_files', [])))} "
                f"| {_md_cell(', '.join(item.get('missing_files', [])))} |"
            )
    else:
        lines.append("> 未发现孤立 Live Photo。")
    lines.append("")

    # Section 3: Orphan RAW/JPEG
    raws = issues.get("orphan_raw_jpeg_pairs", [])
    lines.append(f"## 四、孤立 RAW/JPEG 配对 (`orphan_raw_jpeg_pairs`: {len(raws)})")
    lines.append("")
    if raws:
        lines.extend(["| Stem | 原因 | 源端文件 | 备份端文件 | 缺失文件 |", "| :--- | :--- | :--- | :--- | :--- |"])
        for item in raws[:max_rows]:
            lines.append(
                f"| `{_md_cell(item['stem'])}` | `{_md_cell(item['reason'])}` "
                f"| {_md_cell(', '.join(item.get('source_files', [])))} "
                f"| {_md_cell(', '.join(item.get('backup_files', [])))} "
                f"| {_md_cell(', '.join(item.get('missing_files', [])))} |"
            )
    else:
        lines.append("> 未发现孤立 RAW/JPEG。")
    lines.append("")

    # Section 4: Preview Size Anomaly
    previews = issues.get("preview_size_anomaly", [])
    lines.append(f"## 五、缩略图顶替原片告警 (`preview_size_anomaly`: {len(previews)})")
    lines.append("")
    if previews:
        lines.extend(["| 源原片 | 备份文件 | 源大小 | 备份大小 | 占比 |", "| :--- | :--- | ---: | ---: | ---: |"])
        for item in previews[:max_rows]:
            lines.append(
                f"| `{_md_cell(item['source_path'])}` | `{_md_cell(item['backup_path'])}` "
                f"| {format_bytes(item['source_size'])} | {format_bytes(item['backup_size'])} "
                f"| **{item['ratio_pct']}%** |"
            )
    else:
        lines.append("> 未发现缩略图顶替原片异常。")
    lines.append("")

    # Section 5: Timestamp Drift
    drifts = issues.get("timestamp_drift", [])
    lines.append(f"## 六、时间戳偏移与时区漂移 (`timestamp_drift`: {len(drifts)})")
    lines.append("")
    if drifts:
        lines.extend(["| 文件 | 依据 | 源时间 | 备份时间 | 差值 | 标签 |", "| :--- | :--- | :--- | :--- | :--- | :--- |"])
        for item in drifts[:max_rows]:
            lines.append(
                f"| `{_md_cell(item['source_path'])}` | `{_md_cell(item['timestamp_source'])}` "
                f"| {_md_cell(item['source_time'])} | {_md_cell(item['backup_time'])} "
                f"| `{_md_cell(item['diff_human'])}` | `{_md_cell(item['drift_tag'])}` |"
            )
    else:
        lines.append("> 未发现时间戳偏移异常。")
    lines.append("")

    # Section 6: Exact Duplicates
    dups = issues.get("exact_duplicates", [])
    lines.append(
        f"## 七、精确重复文件组 (`exact_duplicates`: {len(dups)} 组 · 可释放 {format_bytes(summary['reclaimable_bytes'])})"
    )
    lines.append("")
    if dups:
        lines.extend(["| 保留建议 (Keep) | 副本数 | 单文件大小 | 可释放空间 | 冗余副本列表 |", "| :--- | ---: | ---: | ---: | :--- |"])
        for item in dups[:max_rows]:
            lines.append(
                f"| `{_md_cell(item['keep'])}` | {item['count']} | {format_bytes(item['file_size'])} "
                f"| **{format_bytes(item['reclaimable_bytes'])}** "
                f"| {_md_cell(', '.join(item.get('duplicates', [])))} |"
            )
    else:
        lines.append("> 未发现精确重复文件组。")
    lines.append("")

    lines.extend([
        "---",
        "> **重要提示**：PhotoAudit 为 100% 只读校验工具，不会自动删改任何照片。请在补传全部缺失原片、残缺 Live Photo、RAW 底片与缩略图覆盖文件并复检为 `PASS` 之前，切勿清空手机或旧硬盘！",
    ])
    return "\n".join(lines) + "\n"


def _html_table(headers: list[str], rows: list[list[str]], empty_msg: str) -> str:
    if not rows:
        return f'<p class="empty">{_esc(empty_msg)}</p>'
    th = "".join(f"<th>{_esc(h)}</th>" for h in headers)
    tr_list = []
    for row in rows:
        tds = "".join(f"<td>{cell}</td>" for cell in row)
        tr_list.append(f"<tr>{tds}</tr>")
    return f'<div class="tbl-wrap"><table><thead><tr>{th}</tr></thead><tbody>{"".join(tr_list)}</tbody></table></div>'


def render_html(report: AuditReport | dict[str, Any], *, max_rows: int = 500) -> str:
    """Render a self-contained offline dark-mode HTML audit report with strict XSS escaping."""
    data = _as_dict(report)
    summary = data["summary"]
    issues = data["issues"]

    status = str(summary.get("status", "PASS"))
    status_cls = {"PASS": "badge-pass", "WARN": "badge-warn", "FAIL": "badge-fail"}.get(status, "badge-warn")

    missing_rows = [
        [
            f"<code>{_esc(i['relative_path'])}</code>",
            f'<span class="pill">{_esc(i["media_kind"])}</span>',
            _esc(format_bytes(i["size"])),
            _esc(i.get("mtime_utc", "")),
        ]
        for i in issues.get("missing_in_backup", [])[:max_rows]
    ]

    live_rows = [
        [
            f"<code>{_esc(i['stem'])}</code>",
            f'<span class="pill pill-red">{_esc(i["reason"])}</span>',
            f"<code>{_esc(', '.join(i.get('source_files', [])))}</code>",
            f"<code>{_esc(', '.join(i.get('backup_files', [])))}</code>",
            f"<code>{_esc(', '.join(i.get('missing_files', [])))}</code>",
        ]
        for i in issues.get("broken_live_photo_pairs", [])[:max_rows]
    ]

    raw_rows = [
        [
            f"<code>{_esc(i['stem'])}</code>",
            f'<span class="pill pill-amber">{_esc(i["reason"])}</span>',
            f"<code>{_esc(', '.join(i.get('source_files', [])))}</code>",
            f"<code>{_esc(', '.join(i.get('backup_files', [])))}</code>",
            f"<code>{_esc(', '.join(i.get('missing_files', [])))}</code>",
        ]
        for i in issues.get("orphan_raw_jpeg_pairs", [])[:max_rows]
    ]

    preview_rows = [
        [
            f"<code>{_esc(i['source_path'])}</code>",
            f"<code>{_esc(i['backup_path'])}</code>",
            _esc(format_bytes(i["source_size"])),
            _esc(format_bytes(i["backup_size"])),
            f'<strong class="txt-red">{_esc(i["ratio_pct"])}%</strong>',
        ]
        for i in issues.get("preview_size_anomaly", [])[:max_rows]
    ]

    drift_rows = [
        [
            f"<code>{_esc(i['source_path'])}</code>",
            f'<span class="pill">{_esc(i["timestamp_source"])}</span>',
            _esc(i["source_time"]),
            _esc(i["backup_time"]),
            f"<code>{_esc(i['diff_human'])}</code>",
            f'<span class="pill {"pill-red" if i.get("is_timezone_drift") else "pill-amber"}">{_esc(i["drift_tag"])}</span>',
        ]
        for i in issues.get("timestamp_drift", [])[:max_rows]
    ]

    dup_rows = [
        [
            f"<code>{_esc(i['keep'])}</code>",
            _esc(i["count"]),
            _esc(format_bytes(i["file_size"])),
            f'<strong class="txt-cyan">{_esc(format_bytes(i["reclaimable_bytes"]))}</strong>',
            f"<code>{_esc(', '.join(i.get('duplicates', [])))}</code>",
        ]
        for i in issues.get("exact_duplicates", [])[:max_rows]
    ]

    return f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>PhotoAudit 备份校验报告 · {_esc(status)}</title>
  <style>
    :root {{
      color-scheme: dark;
      --bg: #0b1119; --panel: #101a28; --panel2: #0d1623; --border: #243447;
      --text: #edf3fb; --muted: #93a7be; --cyan: #43e0ca; --green: #34d399;
      --amber: #ffc273; --red: #f87171;
    }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; font-family: system-ui, -apple-system, "PingFang SC", sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }}
    header {{ padding: 18px 24px; border-bottom: 1px solid var(--border); background: var(--panel); display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }}
    header h1 {{ margin: 0; font-size: 20px; }}
    .meta {{ font-size: 12px; color: var(--muted); margin-top: 4px; }}
    .badge {{ display: inline-block; padding: 4px 12px; border-radius: 99px; font-weight: 700; font-size: 12px; letter-spacing: .04em; }}
    .badge-pass {{ background: #10382c; color: var(--green); border: 1px solid var(--green); }}
    .badge-warn {{ background: #3b2c13; color: var(--amber); border: 1px solid var(--amber); }}
    .badge-fail {{ background: #3c161b; color: var(--red); border: 1px solid var(--red); }}
    .badge-ro {{ background: #122c38; color: var(--cyan); border: 1px solid var(--cyan); margin-right: 8px; }}
    main {{ max-width: 1240px; margin: 0 auto; padding: 20px; display: flex; flex-direction: column; gap: 16px; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px; }}
    .kpi {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }}
    .kpi span {{ display: block; font-size: 12px; color: var(--muted); }}
    .kpi strong {{ display: block; font-size: 22px; margin-top: 4px; color: var(--cyan); }}
    .kpi.danger strong {{ color: var(--red); }}
    .kpi.warn strong {{ color: var(--amber); }}
    .kpi.ok strong {{ color: var(--green); }}
    .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }}
    .card h2 {{ margin: 0 0 10px; font-size: 16px; display: flex; justify-content: space-between; align-items: center; }}
    .filter-bar {{ display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }}
    .filter-bar input {{ flex: 1; min-width: 240px; padding: 8px 12px; border-radius: 8px; border: 1px solid var(--border); background: var(--panel2); color: var(--text); font-size: 13px; }}
    .tbl-wrap {{ overflow-x: auto; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    th, td {{ padding: 8px 10px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
    th {{ color: var(--muted); font-weight: 600; background: var(--panel2); }}
    code {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; word-break: break-all; color: #d8e8f8; }}
    .pill {{ display: inline-block; padding: 2px 8px; border-radius: 99px; font-size: 11px; background: #19293c; color: var(--cyan); }}
    .pill-red {{ background: #3b1920; color: var(--red); }}
    .pill-amber {{ background: #3b2d16; color: var(--amber); }}
    .txt-red {{ color: var(--red); }}
    .txt-cyan {{ color: var(--cyan); }}
    .empty {{ color: var(--green); font-size: 13px; margin: 4px 0; }}
    footer {{ max-width: 1240px; margin: 0 auto 28px; padding: 0 20px; font-size: 12px; color: var(--muted); }}
  </style>
</head>
<body>
  <header>
    <div>
      <h1>PhotoAudit · 相册 / NAS 备份防漏校验报告</h1>
      <div class="meta">
        Source: <code>{_esc(data['source_label'])}</code> ({_esc(summary['source_file_count'])} files, {_esc(format_bytes(summary['source_total_bytes']))})
        &nbsp;|&nbsp;
        Backup: <code>{_esc(data['backup_label'])}</code> ({_esc(summary['backup_file_count'])} files, {_esc(format_bytes(summary['backup_total_bytes']))})
        &nbsp;|&nbsp;
        Generated: {_esc(data['generated_at'])}
      </div>
    </div>
    <div>
      <span class="badge badge-ro">100% READ-ONLY</span>
      <span class="badge {status_cls}">{_esc(status)} · {_esc(summary['health_score'])}/100</span>
    </div>
  </header>

  <main>
    <section class="kpis">
      <div class="kpi {'danger' if summary['missing_in_backup_count'] else 'ok'}">
        <span>缺失原片 (Missing)</span>
        <strong>{_esc(summary['missing_in_backup_count'])}</strong>
        <span>{_esc(format_bytes(summary['missing_total_bytes']))}</span>
      </div>
      <div class="kpi {'danger' if summary['broken_live_photo_pairs_count'] else 'ok'}">
        <span>孤立 Live Photo</span>
        <strong>{_esc(summary['broken_live_photo_pairs_count'])}</strong>
        <span>HEIC/JPG + MOV 配对残缺</span>
      </div>
      <div class="kpi {'warn' if summary['orphan_raw_jpeg_pairs_count'] else 'ok'}">
        <span>孤立 RAW / JPEG</span>
        <strong>{_esc(summary['orphan_raw_jpeg_pairs_count'])}</strong>
        <span>底片 / 预览配对残缺</span>
      </div>
      <div class="kpi {'danger' if summary['preview_size_anomaly_count'] else 'ok'}">
        <span>缩略图顶替原片</span>
        <strong>{_esc(summary['preview_size_anomaly_count'])}</strong>
        <span>备份体积 &lt; 15% 源图</span>
      </div>
      <div class="kpi {'warn' if summary['timestamp_drift_count'] else 'ok'}">
        <span>时间/时区偏移</span>
        <strong>{_esc(summary['timestamp_drift_count'])}</strong>
        <span>时区漂移: {_esc(summary['timezone_drift_count'])}</span>
      </div>
      <div class="kpi">
        <span>重复可释放空间</span>
        <strong>{_esc(format_bytes(summary['reclaimable_bytes']))}</strong>
        <span>{_esc(summary['exact_duplicate_groups_count'])} 组 ({_esc(summary['exact_duplicate_extra_files_count'])} 冗余)</span>
      </div>
    </section>

    <section class="card filter-bar">
      <label for="search-input" style="font-size:13px;color:var(--muted)">快速过滤文件名 / 路径：</label>
      <input id="search-input" type="search" placeholder="输入文件名、扩展名（如 .heic / .arw / +8h）进行实时筛选…">
    </section>

    <section class="card">
      <h2>1. 缺失文件 (missing_in_backup) <span>{_esc(summary['missing_in_backup_count'])}</span></h2>
      {_html_table(['源相对路径', '类型', '大小', '修改时间 (UTC)'], missing_rows, '未发现缺失文件。')}
    </section>

    <section class="card">
      <h2>2. 孤立 Live Photo 配对 (broken_live_photo_pairs) <span>{_esc(summary['broken_live_photo_pairs_count'])}</span></h2>
      {_html_table(['Stem', '原因', '源端文件', '备份端文件', '缺失文件'], live_rows, '未发现孤立 Live Photo 配对。')}
    </section>

    <section class="card">
      <h2>3. 孤立 RAW/JPEG 配对 (orphan_raw_jpeg_pairs) <span>{_esc(summary['orphan_raw_jpeg_pairs_count'])}</span></h2>
      {_html_table(['Stem', '原因', '源端文件', '备份端文件', '缺失文件'], raw_rows, '未发现孤立 RAW/JPEG 配对。')}
    </section>

    <section class="card">
      <h2>4. 缩略图顶替原片告警 (preview_size_anomaly) <span>{_esc(summary['preview_size_anomaly_count'])}</span></h2>
      {_html_table(['源原片', '备份文件', '源大小', '备份大小', '占比'], preview_rows, '未发现缩略图顶替原片异常。')}
    </section>

    <section class="card">
      <h2>5. 时间戳偏移与时区漂移 (timestamp_drift) <span>{_esc(summary['timestamp_drift_count'])}</span></h2>
      {_html_table(['文件', '依据', '源时间', '备份时间', '差值', '标签'], drift_rows, '未发现时间戳偏移异常。')}
    </section>

    <section class="card">
      <h2>6. 精确重复文件组 (exact_duplicates) <span>{_esc(summary['exact_duplicate_groups_count'])} 组</span></h2>
      {_html_table(['保留建议 (Keep)', '副本数', '单文件大小', '可释放空间', '冗余副本'], dup_rows, '未发现精确重复文件组。')}
    </section>
  </main>

  <footer>
    PhotoAudit (MIT Open Source) · 100% 离线只读校验报告 · 在全部异常补传并复检通过前，请勿清空源相册或旧设备。
  </footer>

  <script>
    "use strict";
    const input = document.getElementById("search-input");
    if (input) {{
      input.addEventListener("input", () => {{
        const q = input.value.trim().toLowerCase();
        document.querySelectorAll("tbody tr").forEach((tr) => {{
          const txt = (tr.textContent || "").toLowerCase();
          tr.style.display = (!q || txt.includes(q)) ? "" : "none";
        }});
      }});
    }}
  </script>
</body>
</html>
"""


def write_all_reports(
    report: AuditReport | dict[str, Any],
    out_dir: str | Path,
    *,
    prefix: str = "photo_audit",
    formats: tuple[str, ...] = ("json", "md", "html", "csv"),
) -> dict[str, Path]:
    """Write selected report formats into out_dir and return a mapping of format -> Path."""
    out_path = Path(out_dir).resolve()
    out_path.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}

    if "json" in formats:
        p = out_path / f"{prefix}_report.json"
        p.write_text(render_json(report), encoding="utf-8")
        written["json"] = p
    if "md" in formats:
        p = out_path / f"{prefix}_report.md"
        p.write_text(render_markdown(report), encoding="utf-8")
        written["md"] = p
    if "html" in formats:
        p = out_path / f"{prefix}_report.html"
        p.write_text(render_html(report), encoding="utf-8")
        written["html"] = p
    if "csv" in formats:
        p = out_path / f"{prefix}_missing.csv"
        p.write_text(render_missing_csv(report), encoding="utf-8")
        written["csv"] = p

    return written

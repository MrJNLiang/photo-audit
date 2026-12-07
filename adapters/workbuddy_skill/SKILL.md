---
name: photo-audit-backup-verifier
description: >-
  100% 只读相册与 NAS 备份防漏校验技能（绝不修改或删除任何原片）。一键对比本地相册/外接硬盘/NAS 目录（或 CSV/JSON 清单），精准检出缺失原片、孤立 Live Photo（HEIC/JPG 缺 MOV 或 MOV 缺 HEIC）、孤立 RAW/JPEG、缩略图顶替原片（<15% 源图）、时间戳/±8h±12h 时区漂移及精确重复文件组与可释放空间。
version: 1.0.0
author: AlphaRadar
license: MIT
pricing: free_starter_3_9_cny_pro
tags:
  - photo-backup
  - nas
  - immich
  - live-photo
  - raw
  - exif
  - read-only
---

# PhotoAudit · 相册 / NAS 备份防漏只读校验技能（冷启动免费 / ¥3.9 早鸟 Pro）

面向换机、导出 iCloud / Immich / 群晖 / 飞牛 fnOS / 威联通 NAS 备份的摄影师与个人用户。**100% 只读访问源目录和备份目录，绝不创建、修改或删除任何照片与视频**。

## 6 项专项防漏规则
1. **缺失原片 (`missing_in_backup`)**：源目录有但备份目录遗漏的文件（自动兼容 NAS 按年月重组目录）。
2. **孤立 Live Photo (`broken_live_photo_pairs`)**：解决 Immich/NAS 常见“只传了 `.MOV` 漏了 `.HEIC`/`.JPG`”或“漏了动态 `.MOV`”问题。
3. **孤立 RAW/JPEG (`orphan_raw_jpeg_pairs`)**：检测 `CR2/CR3/ARW/DNG/NEF/RAF` 与 `JPG/JPEG` 配对残缺。
4. **缩略图顶替原片 (`preview_size_anomaly`)**：备份文件体积 `< 15%` 源原片时立即告警，防止“优化存储空间缩略图”冒充原片。
5. **时间与时区偏移 (`timestamp_drift`)**：比较 EXIF `DateTimeOriginal`（可选 Pillow）与 `mtime`，差值 `> 60s` 即标出，并明确标注 `±8h` / `±12h` 等时区漂移。
6. **精确重复文件与空间估算 (`exact_duplicates`)**：基于快速 SHA-256（大文件头中尾+大小，候选组二次全量核验）识别重复副本并统计 `reclaimable_bytes`。

## 安全规范（强制只读）
- **绝不**向 `--source` 或 `--backup` 目录写入任何报告或临时文件；程序内置路径防护，若输出目录落在源/备目录内部会自动拒绝执行。
- 在所有高危缺失/残缺项补传并复检为 `PASS` 前，提醒用户切勿清空旧手机或原硬盘。

## 使用方式

```bash
# 1. 校验本地目录与挂载的 NAS 备份目录，输出终端 Markdown 摘要
python run_photo_audit.py --source "/Volumes/PhoneDCIM" --backup "/Volumes/NAS/Photos"

# 2. 导出完整四件套审计报告（HTML + Markdown + JSON + 待补传 CSV）
python run_photo_audit.py \
  --source "/Volumes/PhoneDCIM" \
  --backup "/Volumes/NAS/Photos" \
  --out-dir "./audit_reports"

# 3. 也支持直接对比两份 CSV/JSON 导出清单（免挂载 NAS）
python run_photo_audit.py --source source_manifest.csv --backup nas_manifest.json --format json
```

## 冷启动定价说明
- **免费首发版 (¥0)**：完整 6 项核心只读体检与 Markdown/JSON 摘要。
- **早鸟 Pro (¥3.9)**：附带离线暗色交互式 HTML 审计单、待补传 CSV 与无限目录批量对比。

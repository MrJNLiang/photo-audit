# PhotoAudit — 100% Read-Only Photo, Live Photo & NAS Backup Verifier

> **100% Read-Only & Offline-First (MIT License · Never modifies or deletes a single original file)**
>
> - **Live Zero-Upload Local Browser WebApp**: https://mrjnliang.github.io/photo-audit/
> - **Full Bundle ZIP**: https://github.com/MrJNLiang/photo-audit/archive/refs/heads/main.zip

Compare camera rolls, exports, and NAS backups (iCloud / Immich / Synology / fnOS / QNAP) to detect: missing backups, broken Apple Live Photo (`HEIC`+`MOV`) pairs, orphan RAW/JPEG files, `<15%` compressed preview copies, `>60s` / `±8h` timezone drifts, and exact SHA-256 duplicates with reclaimable bytes. Outputs interactive dark-mode HTML, Markdown, CSV, and JSON reports.

---

# PhotoAudit — 100% 只读相册 / NAS 备份防漏校验器（「1 核多端」MIT 开源）

面向换机、导出 iCloud / Immich / 群晖 / 飞牛 fnOS / 威联通 NAS 备份的摄影师与个人用户。**100% 只读访问（绝不修改或删除任何照片）**，离线零上传，几秒内输出 **JSON + Markdown + 暗色交互式 HTML + 待补传 CSV** 完整审计报告。

完整商业论证与合规审计见 [specs/photo-audit.md](./specs/photo-audit.md)。

## 6 项专项防漏规则

| # | 规则标识 | 解决的真实痛点 |
| :-: | :--- | :--- |
| 1 | `missing_in_backup` | 源相册有但备份/NAS 缺失的原片（支持 NAS 按年月目录重组匹配） |
| 2 | `broken_live_photo_pairs` | 实况 Live Photo 只传了动态 `.MOV` 漏了静态 `.HEIC`/`.JPG`（或漏了 `.MOV`） |
| 3 | `orphan_raw_jpeg_pairs` | 相机双格式拍摄 `CR2/CR3/ARW/DNG/NEF/RAF` 与 `JPG/JPEG` 配对残缺 |
| 4 | `preview_size_anomaly` | 缩略图/优化预览图顶替原片告警（备份体积 `< 15%` 源图） |
| 5 | `timestamp_drift` | EXIF `DateTimeOriginal`（可选 Pillow）与 `mtime` 差值 `> 60s`，明确标注 `±8h` / `±12h` 时区漂移 |
| 6 | `exact_duplicates` | 快速 SHA-256 精确重复文件组与可释放空间（`reclaimable_bytes`）估算 |

## 架构与冷启动多平台定价矩阵（1 Core → 5 Adapters）

| 层级 | 目录 | 目标发布平台 | 冷启动定价 / 变现模式 |
| :--- | :--- | :--- | :--- |
| **Core 核心** | `core/photo_audit_core/` | 全平台唯一事实源（`MIT` 许可，纯 Python 标准库 + 可选 Pillow EXIF） | 免费开源 |
| **Adapter 1** | `adapters/workbuddy_skill/` | **WorkBuddy 开放平台 Skill**（本地目录 & 挂载 NAS 直接只读核对） | **免费首发 (¥0) / ¥3.9 早鸟 Pro** |
| **Adapter 2** | `adapters/vibex_webapp/index.html` | **RunningHub / VibeX 零上传网页工具**（`webkitdirectory` + 清单对比） | 免费引流 + Pro/CLI 导流 |
| **Adapter 3** | `adapters/cli_bundle/cli_photo_audit.py` | **Gumroad & 爱发电（Afdian）离线交付包** | **Gumroad `$0+` 随喜 / `$2` 早鸟 · 爱发电 `¥3`** |
| **Adapter 4** | `adapters/miniprogram_wechat/` | **微信小程序（工具类目）**（换机防坑自检 + 清单速查） | 免费 + 微信流量主广告 |
| **Adapter 5** | `adapters/miniprogram_douyin/` | **抖音小程序（工具类目）**（换机防坑自检 + 清单速查） | 免费 + 抖音流量主广告 |

## 快速开始与验收命令

```bash
# 1. 同步 core/photo_audit_core 到 WorkBuddy Skill 自包含目录并校验一致性
.venv/bin/python products/photo-audit/sync_core.py
.venv/bin/python products/photo-audit/sync_core.py --check

# 2. 运行离线 CLI 生成 JSON + Markdown + 暗色 HTML + 待补传 CSV 四件套报告
.venv/bin/python products/photo-audit/adapters/cli_bundle/cli_photo_audit.py \
  /path/to/source_photos /path/to/nas_backup --out ./audit_out

# 3. 运行 WorkBuddy Skill 入口（终端输出 Markdown 或写出报告目录）
.venv/bin/python products/photo-audit/adapters/workbuddy_skill/run_photo_audit.py \
  --source /path/to/source_photos --backup /path/to/nas_backup --out-dir ./audit_out

# 4. 运行单元测试套件
NO_PROXY=127.0.0.1,localhost PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 .venv/bin/pytest -v tests/test_photo_audit.py
```

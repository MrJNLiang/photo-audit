const LIVE_STILL = [".heic", ".heif", ".jpg", ".jpeg"];
const RAW_EXTS = [".cr2", ".cr3", ".arw", ".dng", ".nef", ".raf", ".orf", ".rw2"];

function parseLines(raw) {
  return (raw || "")
    .split(/\r?\n/)
    .map(l => l.trim())
    .filter(Boolean)
    .map(line => {
      const parts = line.split(/[,\t]/).map(s => s.trim());
      const path = parts[0];
      const name = path.split("/").pop();
      const dot = name.lastIndexOf(".");
      const stem = dot > 0 ? name.slice(0, dot) : name;
      const ext = dot > 0 ? name.slice(dot).toLowerCase() : "";
      return {
        path,
        name,
        stem: stem.toLowerCase(),
        ext,
        size: Number(parts[1] || 0),
        mtime: Number(parts[2] || 0)
      };
    });
}

Page({
  data: {
    checklist: [
      { id: "icloud", title: "iCloud 已切换为「下载并保留原片」", desc: "防止备份端只拿到 <15% 体积的缩略预览图", done: false },
      { id: "live", title: "确认实况 Live Photo 同时保留 HEIC 与 MOV", desc: "避免 Immich / NAS 只传动态 .MOV 漏掉静态 .HEIC", done: false },
      { id: "raw", title: "相机双格式拍摄已核对 RAW + JPEG 双份落盘", desc: "检查 CR2/CR3/ARW/DNG/NEF/RAF 底片是否完整", done: false },
      { id: "tz", title: "NAS/相册时区设置与拍摄地一致 (如 UTC+8)", desc: "防止导入后批量产生 ±8h / ±12h 时间线错乱", done: false },
      { id: "ro", title: "复检全部通过 (PASS) 前绝不清空旧手机/硬盘", desc: "坚持 100% 只读校验，补传缺失文件后再释放空间", done: false }
    ],
    checkedCount: 0,
    sourceText: "",
    backupText: "",
    missingCount: 0,
    liveCount: 0,
    rawCount: 0,
    anomCount: 0,
    reportText: ""
  },

  onToggleCheck(e) {
    const id = e.currentTarget.dataset.id;
    const checklist = this.data.checklist.map(item =>
      item.id === id ? Object.assign({}, item, { done: !item.done }) : item
    );
    const checkedCount = checklist.filter(i => i.done).length;
    this.setData({ checklist, checkedCount });
  },

  onSourceInput(e) { this.setData({ sourceText: e.detail.value }); },
  onBackupInput(e) { this.setData({ backupText: e.detail.value }); },

  onDemo() {
    this.setData({
      sourceText: [
        "IMG_1001.HEIC,3600000,1754035200",
        "IMG_1001.MOV,4100000,1754035200",
        "DSC0881.ARW,48500000,1754035200",
        "DSC0881.JPG,6400000,1754035200",
        "IMG_3001.JPG,5200000,1754035200",
        "IMG_4001.JPG,4100000,1754035200"
      ].join("\n"),
      backupText: [
        "IMG_1001.MOV,4100000,1754035200",
        "DSC0881.JPG,6400000,1754035200",
        "IMG_3001.JPG,145000,1754035200",
        "IMG_4001.JPG,4100000,1754064000"
      ].join("\n")
    });
    this.onCompare();
  },

  onCompare() {
    const src = parseLines(this.data.sourceText);
    const bak = parseLines(this.data.backupText);
    if (!src.length) return wx.showToast({ title: "请先输入源清单", icon: "none" });

    const bakByName = {};
    bak.forEach(b => { bakByName[b.name.toLowerCase()] = b; });

    const missing = [];
    const previewAnom = [];
    const driftAnom = [];

    src.forEach(s => {
      const b = bakByName[s.name.toLowerCase()];
      if (!b) {
        missing.push(s.path);
      } else {
        if (s.size >= 100 && b.size > 0 && b.size / s.size < 0.15) {
          previewAnom.push(`${s.path} (备份仅 ${(b.size / s.size * 100).toFixed(1)}%)`);
        }
        if (s.mtime > 0 && b.mtime > 0 && Math.abs(b.mtime - s.mtime) > 60) {
          const diffH = ((b.mtime - s.mtime) / 3600).toFixed(1);
          driftAnom.push(`${s.path} (${diffH}h)`);
        }
      }
    });

    const groupStem = list => {
      const m = {};
      list.forEach(x => { (m[x.stem] = m[x.stem] || []).push(x); });
      return m;
    };
    const sMap = groupStem(src);
    const bMap = groupStem(bak);
    const brokenLive = [];
    const orphanRaw = [];

    Object.keys(sMap).forEach(st => {
      const sf = sMap[st], bf = bMap[st] || [];
      const sStill = sf.some(x => LIVE_STILL.includes(x.ext));
      const sMov = sf.some(x => x.ext === ".mov");
      const bStill = bf.some(x => LIVE_STILL.includes(x.ext));
      const bMov = bf.some(x => x.ext === ".mov");
      if (sStill && sMov && ((bMov && !bStill) || (bStill && !bMov))) {
        brokenLive.push(`${st} (${bMov ? "缺静态HEIC/JPG" : "缺动态MOV"})`);
      }
      const sRaw = sf.some(x => RAW_EXTS.includes(x.ext));
      const sJpg = sf.some(x => x.ext === ".jpg" || x.ext === ".jpeg");
      const bRaw = bf.some(x => RAW_EXTS.includes(x.ext));
      const bJpg = bf.some(x => x.ext === ".jpg" || x.ext === ".jpeg");
      if (sRaw && sJpg && ((bJpg && !bRaw) || (bRaw && !bJpg))) {
        orphanRaw.push(`${st} (${bJpg ? "缺RAW底片" : "缺JPG预览"})`);
      }
    });

    const lines = [
      "# PhotoAudit 快速防漏报告",
      `缺失原片: ${missing.length} | 孤立Live: ${brokenLive.length} | 孤立RAW: ${orphanRaw.length} | 缩略图告警: ${previewAnom.length} | 时间偏移: ${driftAnom.length}`,
      missing.length ? "\n[缺失文件]\n- " + missing.join("\n- ") : "",
      brokenLive.length ? "\n[孤立 Live Photo]\n- " + brokenLive.join("\n- ") : "",
      orphanRaw.length ? "\n[孤立 RAW/JPG]\n- " + orphanRaw.join("\n- ") : "",
      previewAnom.length ? "\n[缩略图顶替告警]\n- " + previewAnom.join("\n- ") : "",
      driftAnom.length ? "\n[时间戳偏移]\n- " + driftAnom.join("\n- ") : ""
    ].filter(Boolean);

    this.setData({
      missingCount: missing.length,
      liveCount: brokenLive.length,
      rawCount: orphanRaw.length,
      anomCount: previewAnom.length + driftAnom.length,
      reportText: lines.join("\n")
    });
  },

  onCopy() {
    if (!this.data.reportText) return;
    wx.setClipboardData({ data: this.data.reportText });
  }
});

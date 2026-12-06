// 结构巡检：把页面按 12×18px 网格做命中测试，输出「哪个组件占哪一格」的字符地图，
// 再把截图解码成亮度地图 —— 在看不到图片的情况下核对构图。
// 用法：node scripts/inspect.mjs "#/overview" [theme] [宽] [高] [额外查询]
import { chromium } from 'playwright-core';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import zlib from 'node:zlib';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const dist = process.env.DIST || 'dist';
const base = pathToFileURL(join(root, dist, 'index.html')).href;
const hash = process.argv[2] || '#/overview';
const theme = process.argv[3] || 'dark';
const W = parseInt(process.argv[4] || '1440', 10), H = parseInt(process.argv[5] || '900', 10);
const extra = process.argv[6] || '';

const browser = await chromium.launch({
  executablePath: process.env.CHROME || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  headless: true, args: ['--force-color-profile=srgb', '--font-render-hinting=none'],
});
const ctx = await browser.newContext({ viewport: { width: W, height: H }, deviceScaleFactor: 1 });
const page = await ctx.newPage();
await page.goto(base + '?theme=' + theme + (extra ? '&' + extra : '') + hash);
await page.evaluate(() => document.fonts.ready);
await page.waitForTimeout(1000);

const map = await page.evaluate(({ W, H }) => {
  const RULES = [
    ['.sidebar', 'S'], ['.brand', 'B'], ['.nav-item.active', 'N'], ['.nav-item', 'n'], ['.nav-label', 'l'], ['.sys-card', 's'],
    ['.topbar', 'T'], ['.search', 'q'], ['.pill', 'p'], ['.page-head', 'P'], ['.page-title', 'T'], ['.page-meta', 'u'],
    ['.hero-flow', 'F'], ['.flow-shield', 'X'], ['.flow-label', 'L'], ['.hero-metrics', 'M'], ['.hm', 'm'], ['.hero-status', 'H'],
    ['.chart-wrap', 'G'], ['.hbar', '='], ['.todo-item', 'i'], ['.mod-row', 'o'], ['.tile', '#'], ['.minibars', '|'],
    ['.dt thead th', 't'], ['.dt tbody tr', 'r'], ['.panel-head', 'h'], ['.panel', 'C'], ['.toolbar', 'y'], ['.bulkbar', 'k'],
    ['.quick-add', 'a'], ['.proj-card', 'j'], ['.chip-btn', 'c'], ['.drawer', 'D'], ['.palette', 'K'], ['.login-brand', 'A'],
    ['.login-form', 'L'], ['.seg', 'g'], ['.segmented', 'g'], ['.btn', 'b'], ['.empty', 'e'], ['.toast', '!'], ['.module-card', 'w'],
    ['.setting-row', 'v'], ['.kpi', 'K'], ['.mu-row', 'w'], ['.tabs', 'y'], ['.tab', 'y'],
  ];
  const cols = Math.floor(W / 12), rows = Math.floor(H / 18);
  const lines = [];
  for (let r = 0; r < rows; r++) {
    let line = '';
    for (let c = 0; c < cols; c++) {
      const el = document.elementFromPoint(c * 12 + 6, r * 18 + 9);
      let ch = ' ';
      if (el) {
        ch = '.';
        for (const [sel, sym] of RULES) { if (el.closest(sel)) { ch = sym; break; } }
      }
      line += ch;
    }
    lines.push(line);
  }
  const rect = (sel) => { const e = document.querySelector(sel); if (!e) return null; const b = e.getBoundingClientRect(); return [Math.round(b.left), Math.round(b.top), Math.round(b.width), Math.round(b.height)]; };
  return { lines, rects: { hero: rect('.hero'), heroStatus: rect('.hero-status'), heroFlow: rect('.hero-flow'), todo: rect('.todo-sec'), firstGrid: rect('.page > .grid'), pageHead: rect('.page-head') }, scrollH: document.documentElement.scrollHeight };
}, { W, H });

console.log('== 组件命中地图（12×18px/格；S 侧栏 T 顶栏 P 页头 H 态势 F 流量示意 X 盾 M 指标 C 卡片 G 图表 h 卡头 r 表格行 t 表头 = 条形 i 待办 o 模块行） ==');
map.lines.forEach((l, i) => console.log(String(i * 18).padStart(4) + ' ' + l));
console.log('\n== 关键矩形 [left, top, width, height] ==');
for (const [k, v] of Object.entries(map.rects)) console.log(k.padEnd(12), JSON.stringify(v));
console.log('page scrollHeight:', map.scrollH);

const shot = join(root, 'design-preview', 'v4', (process.env.SHOT || '_inspect') + '.png');
await page.screenshot({ path: shot });
await browser.close();

function decodePng(buf) {
  let pos = 8, width = 0, height = 0, colorType = 0; const idat = [];
  while (pos < buf.length) {
    const len = buf.readUInt32BE(pos), type = buf.toString('ascii', pos + 4, pos + 8);
    const data = buf.subarray(pos + 8, pos + 8 + len);
    if (type === 'IHDR') { width = data.readUInt32BE(0); height = data.readUInt32BE(4); colorType = data[9]; }
    else if (type === 'IDAT') idat.push(data);
    pos += 12 + len;
  }
  const raw = zlib.inflateSync(Buffer.concat(idat));
  const bpp = colorType === 6 ? 4 : colorType === 2 ? 3 : 1, stride = width * bpp;
  const out = Buffer.alloc(stride * height);
  for (let y = 0; y < height; y++) {
    const f = raw[y * (stride + 1)], line = raw.subarray(y * (stride + 1) + 1, (y + 1) * (stride + 1));
    for (let x = 0; x < stride; x++) {
      const a = x >= bpp ? out[y * stride + x - bpp] : 0;
      const b = y > 0 ? out[(y - 1) * stride + x] : 0;
      const c = x >= bpp && y > 0 ? out[(y - 1) * stride + x - bpp] : 0;
      let v = line[x];
      if (f === 1) v += a; else if (f === 2) v += b; else if (f === 3) v += (a + b) >> 1;
      else if (f === 4) { const p = a + b - c, pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c); v += pa <= pb && pa <= pc ? a : pb <= pc ? b : c; }
      out[y * stride + x] = v & 255;
    }
  }
  return { width, height, bpp, data: out };
}
if (process.env.NOLUM) process.exit(0);
const img = decodePng(readFileSync(shot));
const cw = 12, ch = 18, cols = Math.floor(img.width / cw), rows = Math.floor(img.height / ch);
const cell = [];
let lo = 255, hi = 0;
for (let r = 0; r < rows; r++) for (let c = 0; c < cols; c++) {
  let sum = 0, n = 0;
  for (let y = r * ch; y < (r + 1) * ch; y++) for (let x = c * cw; x < (c + 1) * cw; x++) {
    const i = (y * img.width + x) * img.bpp;
    sum += 0.2126 * img.data[i] + 0.7152 * img.data[i + 1] + 0.0722 * img.data[i + 2]; n++;
  }
  const v = sum / n; cell.push(v); lo = Math.min(lo, v); hi = Math.max(hi, v);
}
const ramp = ' .:-=+*#%@';
console.log('\n== 截图亮度地图（12×18px/格 平均亮度；越亮字符越靠后） ==');
for (let r = 0; r < rows; r++) {
  let line = '';
  for (let c = 0; c < cols; c++) line += ramp[Math.min(ramp.length - 1, Math.floor((cell[r * cols + c] - lo) / (hi - lo + 1e-6) * ramp.length))];
  console.log(String(r * ch).padStart(4) + ' ' + line);
}
const hist = new Map();
for (let i = 0; i < img.width * img.height; i += 7) {
  const j = i * img.bpp;
  const key = img.data[j] + ',' + img.data[j + 1] + ',' + img.data[j + 2];
  hist.set(key, (hist.get(key) || 0) + 1);
}
const top = [...hist.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8);
const total = [...hist.values()].reduce((a, b) => a + b, 0);
console.log('\n== 颜色占比 Top 8 ==');
for (const [k, n] of top) console.log(('rgb(' + k + ')').padEnd(22), (n / total * 100).toFixed(1) + '%');

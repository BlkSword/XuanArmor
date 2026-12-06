// 视觉自检：无头 Chrome 打开 dist/index.html（file:// 自动走 mock 数据），逐页做
// 布局 / 对比度 / 字号 / 溢出检查并出截图。
// 用法：node scripts/visual-check.mjs [name-filter]
import { chromium } from 'playwright-core';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const out = join(root, 'design-preview', 'v4');
mkdirSync(out, { recursive: true });
// DIST=.v4-xxx 可指定构建产物目录（并行改多个页面时各用各的，避免互相覆盖）
const dist = process.env.DIST || 'dist';
const base = pathToFileURL(join(root, dist, 'index.html')).href;

/** name / hash / 主题 / 视口 / 进入页面后的额外操作（切页签、开抽屉…） */
const VIEWS = [
  { name: 'overview-dark', hash: '#/overview', theme: 'dark', w: 1440, h: 900 },
  { name: 'overview-light', hash: '#/overview', theme: 'light', w: 1440, h: 900 },
  { name: 'overview-dark-1920', hash: '#/overview', theme: 'dark', w: 1920, h: 1080 },
  { name: 'overview-dark-1280', hash: '#/overview', theme: 'dark', w: 1280, h: 800 },
  { name: 'overview-dark-compact', hash: '#/overview', theme: 'dark', w: 1440, h: 900, q: 'density=compact' },
  { name: 'analytics-dark', hash: '#/analytics', theme: 'dark', w: 1440, h: 900 },
  { name: 'analytics-light', hash: '#/analytics', theme: 'light', w: 1440, h: 900 },
  { name: 'attacks-dark', hash: '#/attacks', theme: 'dark', w: 1440, h: 900 },
  { name: 'attacks-light', hash: '#/attacks', theme: 'light', w: 1440, h: 900 },
  { name: 'attacks-drawer-dark', hash: '#/attacks', theme: 'dark', w: 1440, h: 900, click: '.cell-link' },
  { name: 'packets-dark', hash: '#/packets', theme: 'dark', w: 1440, h: 900 },
  { name: 'packets-drawer-dark', hash: '#/packets', theme: 'dark', w: 1440, h: 900, click: 'table.dt tbody tr' },
  { name: 'audit-dark', hash: '#/audit', theme: 'dark', w: 1440, h: 900 },
  { name: 'lists-dark', hash: '#/lists', theme: 'dark', w: 1440, h: 900 },
  { name: 'lists-light', hash: '#/lists', theme: 'light', w: 1440, h: 900 },
  { name: 'rules-dark', hash: '#/rules', theme: 'dark', w: 1440, h: 900 },
  { name: 'orchestrate-dark', hash: '#/orchestrate', theme: 'dark', w: 1440, h: 900 },
  { name: 'orchestrate-light', hash: '#/orchestrate', theme: 'light', w: 1440, h: 900 },
  { name: 'nodes-dark', hash: '#/nodes', theme: 'dark', w: 1440, h: 900 },
  { name: 'settings-dark', hash: '#/settings', theme: 'dark', w: 1440, h: 900 },
  { name: 'settings-light', hash: '#/settings', theme: 'light', w: 1440, h: 900 },
  { name: 'overview-dark-820', hash: '#/overview', theme: 'dark', w: 820, h: 900 },
  { name: 'overview-dark-390', hash: '#/overview', theme: 'dark', w: 390, h: 844 },
  { name: 'attacks-dark-390', hash: '#/attacks', theme: 'dark', w: 390, h: 844 },
  { name: 'login-dark', hash: '#/login', theme: 'dark', w: 1440, h: 900 },
  { name: 'login-light', hash: '#/login', theme: 'light', w: 1440, h: 900 },
];

function auditInPage() {
  const out = { overflowX: false, clipped: [], overlaps: [], lowContrast: [], tiny: [], offscreen: [] };
  const vw = window.innerWidth;
  out.overflowX = document.documentElement.scrollWidth > vw + 1;

  const parse = (s) => {
    const m = s && s.match(/rgba?\(([^)]+)\)/);
    if (!m) return null;
    const p = m[1].split(',').map((x) => parseFloat(x));
    return [p[0], p[1], p[2], p.length > 3 ? p[3] : 1];
  };
  const lum = (c) => {
    const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
    return 0.2126 * f(c[0]) + 0.7152 * f(c[1]) + 0.0722 * f(c[2]);
  };
  const ratio = (a, b) => { const l1 = lum(a), l2 = lum(b); return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05); };
  // 窄屏下侧栏收起在屏幕外，属于「故意不可见」；宽屏下它一直在
  const closed = '.drawer:not(.show), .modal:not(.show), .palette:not(.show), .overlay, .login[hidden]'
    + (window.innerWidth <= 900 ? ', .sidebar:not(.open)' : '');
  /** 横向可滚动容器里的内容超出视口是正常的（表格在 .table-wrap 里左右滚） */
  const inScroller = (el) => {
    let p = el.parentElement;
    while (p && p !== document.body) {
      const ox = getComputedStyle(p).overflowX;
      if (ox === 'auto' || ox === 'scroll') return true;
      p = p.parentElement;
    }
    return false;
  };
  const visible = (el) => {
    if (!el.getClientRects().length) return false;
    if (el.closest(closed)) return false;
    let p = el;
    while (p && p !== document.documentElement) {
      const s = getComputedStyle(p);
      if (s.display === 'none' || s.visibility === 'hidden' || parseFloat(s.opacity) === 0) return false;
      p = p.parentElement;
    }
    return true;
  };

  const els = new Set();
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  let n;
  while ((n = walker.nextNode())) {
    if (!n.nodeValue.trim()) continue;
    const el = n.parentElement;
    if (el && visible(el)) els.add(el);
  }

  for (const el of els) {
    const cs = getComputedStyle(el);
    const r = el.getBoundingClientRect();
    if (r.width < 1 || r.height < 1) continue;
    const text = el.textContent.trim().replace(/\s+/g, ' ').slice(0, 36);
    const fs = parseFloat(cs.fontSize);
    if (fs < 10.5) out.tiny.push({ text, fs });
    if ((r.right > vw + 1 || r.left < -1) && !inScroller(el)) out.offscreen.push({ text, left: Math.round(r.left), right: Math.round(r.right) });
    if (el.scrollWidth > el.clientWidth + 1 && cs.overflowX !== 'visible' && cs.textOverflow !== 'ellipsis') {
      out.clipped.push({ text, sw: el.scrollWidth, cw: el.clientWidth });
    }
    const fg = parse(cs.color);
    let bg = null, p = el;
    while (p) {
      const s = getComputedStyle(p);
      const c = parse(s.backgroundColor);
      if (c && c[3] > 0.9) { bg = c; break; }
      p = p.parentElement;
    }
    if (fg && bg) {
      const large = fs >= 18.66 || (parseInt(cs.fontWeight, 10) >= 700 && fs >= 14);
      const cr = ratio(fg, bg);
      const need = large ? 3 : 4.5;
      if (cr < need - 0.02) out.lowContrast.push({ text, cr: Math.round(cr * 100) / 100, need, fs, fg: cs.color, bg: 'rgb(' + bg[0] + ',' + bg[1] + ',' + bg[2] + ')' });
    }
  }

  const byParent = new Map();
  for (const el of els) {
    const p = el.parentElement;
    if (!p) continue;
    if (!byParent.has(p)) byParent.set(p, []);
    byParent.get(p).push(el);
  }
  for (const [, list] of byParent) {
    for (let i = 0; i < list.length; i++) for (let j = i + 1; j < list.length; j++) {
      const a = list[i].getBoundingClientRect(), b = list[j].getBoundingClientRect();
      const w = Math.min(a.right, b.right) - Math.max(a.left, b.left);
      const h = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
      if (w > 2 && h > 2) out.overlaps.push({
        a: list[i].textContent.trim().slice(0, 24), b: list[j].textContent.trim().slice(0, 24),
        w: Math.round(w), h: Math.round(h),
      });
    }
  }
  return out;
}

const filter = process.argv[2];
const browser = await chromium.launch({
  executablePath: process.env.CHROME || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  headless: true,
  args: ['--force-color-profile=srgb', '--font-render-hinting=none'],
});

const report = [];
let problems = 0;
for (const v of VIEWS) {
  if (filter && !v.name.includes(filter)) continue;
  const ctx = await browser.newContext({ viewport: { width: v.w, height: v.h }, deviceScaleFactor: 1 });
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', (e) => errors.push(String(e)));
  page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
  const q = ['theme=' + v.theme, v.q].filter(Boolean).join('&');
  await page.goto(base + '?' + q + v.hash);
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(900);
  if (v.click) {
    await page.locator(v.click).first().click().catch((e) => errors.push('click failed: ' + v.click + ' ' + e.message));
    await page.waitForTimeout(450);
  }
  const a = await page.evaluate(auditInPage);
  await page.screenshot({ path: join(out, v.name + '.png') });
  if (v.name === 'overview-dark') await page.screenshot({ path: join(out, 'overview-dark-full.png'), fullPage: true });
  const issues = [];
  if (a.overflowX) issues.push('横向溢出');
  if (a.clipped.length) issues.push('裁切 ' + a.clipped.length);
  if (a.overlaps.length) issues.push('重叠 ' + a.overlaps.length);
  if (a.lowContrast.length) issues.push('对比度 ' + a.lowContrast.length);
  if (a.tiny.length) issues.push('字号 ' + a.tiny.length);
  if (a.offscreen.length) issues.push('出屏 ' + a.offscreen.length);
  if (errors.length) issues.push('脚本错误 ' + errors.length);
  problems += issues.length;
  report.push({ view: v.name, issues, errors, ...a });
  console.log((issues.length ? '✗ ' : '✓ ') + v.name.padEnd(28) + issues.join(' | '));
  for (const k of ['clipped', 'overlaps', 'tiny', 'offscreen']) {
    for (const it of a[k].slice(0, 10)) console.log('    ' + k + ': ' + JSON.stringify(it));
  }
  if (a.lowContrast.length) {
    const groups = new Map();
    for (const it of a.lowContrast) {
      const key = it.fg + ' on ' + it.bg + ' (need ' + it.need + ')';
      if (!groups.has(key)) groups.set(key, { n: 0, min: 9, ex: [] });
      const g = groups.get(key); g.n++; g.min = Math.min(g.min, it.cr);
      if (g.ex.length < 3) g.ex.push(it.text + ' @' + it.fs + 'px');
    }
    for (const [k, g] of groups) console.log('    lowContrast: ' + k + ' ×' + g.n + ' min=' + g.min + '  e.g. ' + g.ex.join(' | '));
  }
  for (const e of errors.slice(0, 5)) console.log('    error: ' + e);
  await ctx.close();
}
await browser.close();
writeFileSync(join(out, 'visual-report' + (filter ? '-' + filter : '') + '.json'), JSON.stringify(report, null, 2));
console.log('\n' + (problems ? '共 ' + problems + ' 个视图有问题' : '全部视图通过') + '；截图在 design-preview/v4/，明细在 visual-report.json');

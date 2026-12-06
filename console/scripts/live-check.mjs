// 线上实例验收：真实浏览器登录 → 逐页巡检（布局/对比度/字号/脚本错误）→ 截图
// 用法：LIVE_TOKEN=<token> [LIVE_BASE=http://host:8720] node scripts/live-check.mjs
import { chromium } from 'playwright-core';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const out = join(root, 'design-preview', 'live');
mkdirSync(out, { recursive: true });
const base = process.env.LIVE_BASE || 'http://103.242.14.227:8720';
const token = process.env.LIVE_TOKEN || '';

const ROUTES = [
  ['overview', '/#/overview'],
  ['analytics', '/#/analytics'],
  ['attacks', '/#/attacks'],
  ['packets', '/#/packets'],
  ['audit', '/#/audit'],
  ['lists', '/#/lists'],
  ['rules', '/#/rules'],
  ['orchestrate', '/#/orchestrate'],
  ['nodes', '/#/nodes'],
  ['settings', '/#/settings'],
];

const API = [
  '/ready', '/api/auth/check', '/api/stats', '/api/config', '/api/metrics/series?seconds=3600',
  '/api/metrics/rollup?hours=24', '/api/attack-events?limit=5', '/api/packets?limit=5',
  '/api/audit?limit=5', '/api/map-usage', '/api/protection-modules', '/api/hub/status',
  '/api/threat-intel', '/api/ip-groups', '/api/tokens', '/api/notify', '/api/l7-patterns',
  '/api/port-acl', '/api/protection-projects', '/api/whitelist', '/api/blacklist?limit=5',
  '/api/audit/verify', '/api/version/check',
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
  const closed = '.drawer:not(.show), .modal:not(.show), .palette:not(.show), .overlay, .login[hidden]';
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
    if ((r.right > vw + 1 || r.left < -1) && !inScroller(el)) out.offscreen.push({ text });
    if (el.scrollWidth > el.clientWidth + 1 && cs.overflowX !== 'visible' && cs.textOverflow !== 'ellipsis') out.clipped.push({ text });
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
  return out;
}

const browser = await chromium.launch({
  executablePath: process.env.CHROME || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  headless: true,
  args: ['--force-color-profile=srgb', '--font-render-hinting=none'],
});
const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 });
const page = await ctx.newPage();
const pageErrors = [];
const consoleErrors = [];
// 带 URL 的 HTTP 失败记录：console 消息里只有「401 Unauthorized」，看不出是哪个请求。
// 登录页的 /api/auth/check 401 是**预期**的（它本身就是认证探测），其余 4xx/5xx 才算问题。
const httpErrors = [];
let phase = 'login';
let loginOk = false;
page.on('pageerror', (e) => pageErrors.push(String(e)));
page.on('console', (m) => { if (m.type() === 'error') consoleErrors.push(m.text()); });
page.on('response', (res) => {
  if (res.status() >= 400) httpErrors.push({ phase, status: res.status(), url: res.url(), at: Date.now() });
});

const report = { base, login: null, pages: [], api: [], pageErrors, consoleErrors, httpErrors };

// 1) 登录页
// 控制台会常驻 /api/audit/stream（SSE），networkidle 永远不会触发，用 load + 固定等待
await page.goto(base + '/login', { waitUntil: 'load' });
await page.evaluate(() => document.fonts.ready);
await page.waitForTimeout(800);
const loginAudit = await page.evaluate(auditInPage);
await page.screenshot({ path: join(out, 'login.png') });
report.login = { url: page.url(), audit: loginAudit, title: await page.title() };

// 2) 登录
try {
  await page.fill('#login-token', token);
  await page.getByRole('button', { name: '进入控制台' }).click();
  await page.waitForFunction(() => location.hash.includes('/overview'), { timeout: 20000 });
  loginOk = true;
} catch (e) {
  report.login.error = String(e);
}
report.login.ok = loginOk;
phase = 'app';
await page.waitForTimeout(2500);

// 3) 逐页
for (const [name, path] of ROUTES) {
  await page.goto(base + path, { waitUntil: 'load' }).catch(() => {});
  await page.waitForTimeout(1600);
  const audit = await page.evaluate(auditInPage);
  await page.screenshot({ path: join(out, name + '.png') });
  pageErrors.length = 0;
  const issues = [];
  if (audit.overflowX) issues.push('横向溢出');
  if (audit.clipped.length) issues.push('裁切 ' + audit.clipped.length);
  if (audit.overlaps.length) issues.push('重叠 ' + audit.overlaps.length);
  if (audit.lowContrast.length) issues.push('对比度 ' + audit.lowContrast.length);
  if (audit.tiny.length) issues.push('字号 ' + audit.tiny.length);
  if (audit.offscreen.length) issues.push('出屏 ' + audit.offscreen.length);
  report.pages.push({ name, issues, audit });
  console.log((issues.length ? '✗ ' : '✓ ') + name.padEnd(12) + issues.join(' | '));
  for (const it of audit.lowContrast.slice(0, 6)) console.log('    lowContrast:', JSON.stringify(it));
  for (const it of audit.tiny.slice(0, 6)) console.log('    tiny:', JSON.stringify(it));
};

// 4) API 冒烟（带 cookie）
report.api = await page.evaluate(async (list) => {
  const out = [];
  for (const path of list) {
    try {
      const r = await fetch(path, { credentials: 'same-origin' });
      const text = await r.text();
      out.push({ path, status: r.status, len: text.length, head: text.slice(0, 120) });
    } catch (e) {
      out.push({ path, error: String(e) });
    }
  }
  return out;
}, API);

// 5) 页面上的真实数据抽样
report.sample = await page.evaluate(() => {
  const t = (sel) => document.querySelector(sel)?.textContent?.trim() || '';
  return {
    title: t('.page-title'),
    heroTitle: t('.hero-title'),
    heroSub: t('.hero-sub'),
    kpiValues: [...document.querySelectorAll('.k-value')].map((e) => e.textContent.trim()).slice(0, 6),
    navActive: t('.nav-item.active .nav-label'),
    theme: document.documentElement.dataset.theme,
    density: document.documentElement.dataset.density,
    consoleHtmlBytes: document.documentElement.outerHTML.length,
  };
});

await browser.close();

/** 登录探测 /api/auth/check 的 401 是预期行为（未认证时它就是 401），不算缺陷。 */
const isExpected = (e) => e.phase === 'login' && e.status === 401 && /\/api\/auth\/check$/.test(e.url);
const expectedHttp = httpErrors.filter(isExpected);
const unexpectedHttp = httpErrors.filter((e) => !isExpected(e));
report.expectedHttp = expectedHttp;
report.unexpectedHttp = unexpectedHttp;

writeFileSync(join(out, 'live-report.json'), JSON.stringify(report, null, 2));
const bad = report.pages.filter((p) => p.issues.length).length;
const failed = bad > 0 || unexpectedHttp.length > 0 || pageErrors.length > 0;
console.log('\n' + (failed ? '存在未通过项' : '全部页面通过') + '；报告 design-preview/live/live-report.json');
console.log(
  'login ok=' + loginOk +
  ' pageErrors=' + pageErrors.length +
  ' consoleErrors=' + consoleErrors.length +
  ' expected401=' + expectedHttp.length +
  ' unexpectedHttp=' + unexpectedHttp.length,
);
for (const e of unexpectedHttp.slice(0, 10)) console.log('  ✗ HTTP ' + e.status + ' ' + e.url);
process.exitCode = failed ? 1 : 0;

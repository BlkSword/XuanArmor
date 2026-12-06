// 线上功能验收：登录 → 页签 / 抽屉 / 命令面板 / 时间范围 / 主题密度 / 名单写操作
// 用法：LIVE_TOKEN=<token> [LIVE_BASE=...] node scripts/live-func.mjs
import { chromium } from 'playwright-core';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const out = join(root, 'design-preview', 'live');
mkdirSync(out, { recursive: true });
const base = process.env.LIVE_BASE || 'http://103.242.14.227:8720';
const token = process.env.LIVE_TOKEN || '';
const TEST_IP = '192.0.2.250';

const browser = await chromium.launch({
  executablePath: process.env.CHROME || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  headless: true,
  args: ['--force-color-profile=srgb', '--font-render-hinting=none'],
});
const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 });
const page = await ctx.newPage();
const pageErrors = [];
page.on('pageerror', (e) => pageErrors.push(String(e)));

const results = [];
async function step(name, fn) {
  try {
    const detail = await fn();
    results.push({ name, ok: true, detail });
    console.log('✓ ' + name + (detail ? '  ' + detail : ''));
  } catch (e) {
    results.push({ name, ok: false, error: String(e).split('\n')[0] });
    console.log('✗ ' + name + '  ' + String(e).split('\n')[0]);
  }
}
const text = () => page.evaluate(() => document.body.innerText);
const wait = (ms) => page.waitForTimeout(ms);
const clickTab = async (re) => {
  const el = page.getByRole('tab', { name: re }).or(page.getByRole('button', { name: re })).first();
  await el.click();
  await wait(450);
};
const assertText = (needle) => async () => {
  const t = await text();
  if (!t.includes(needle)) throw new Error('页面缺少文字: ' + needle);
  return '包含「' + needle + '」';
};

// ---------- 登录 ----------
await page.goto(base + '/login', { waitUntil: 'load' });
await wait(800);
await step('登录', async () => {
  await page.fill('#login-token', token);
  await page.getByRole('button', { name: '进入控制台' }).click();
  await page.waitForFunction(() => location.hash.includes('/overview'), { timeout: 20000 });
  await wait(2200);
  return '进入总览';
});

await step('总览加载真实数据', async () => {
  const info = await page.evaluate(() => {
    const t = (s) => document.querySelector(s)?.textContent?.trim() || '';
    return {
      hero: t('.hero-title'),
      sub: t('.hero-sub'),
      metrics: [...document.querySelectorAll('.hm-value')].map((e) => e.textContent.trim()),
      modules: document.querySelectorAll('.mod-row').length,
      events: document.querySelectorAll('.dt tbody tr').length,
      chart: document.querySelectorAll('svg.chart').length,
    };
  });
  if (!info.hero) throw new Error('缺少盾甲态势标题');
  if (!info.chart) throw new Error('缺少趋势图');
  if (!info.events) throw new Error('缺少事件表');
  return JSON.stringify(info);
});

await step('顶栏无搜索框，Ctrl+K 仍可打开命令面板', async () => {
  await page.goto(base + '/#/overview', { waitUntil: 'load' });
  await wait(1400);
  const searchCount = await page.locator('.topbar .search').count();
  if (searchCount) throw new Error('顶栏仍有搜索框');
  await page.keyboard.press('Control+k');
  await page.waitForSelector('.palette.show', { timeout: 5000 });
  const n = await page.locator('.palette-item').count();
  await page.keyboard.press('Escape');
  if (!n) throw new Error('命令面板没有结果');
  return '无搜索框 · 命令面板 ' + n + ' 条';
});

// ---------- 名单页签 ----------
await page.goto(base + '/#/lists', { waitUntil: 'load' });
await wait(1600);
for (const [label, needle] of [
  ['待封禁', '待封禁'], ['IP 黑名单', 'IP 地址'], ['IP 白名单', 'CIDR'],
  ['IP 组', '组名'], ['地域与 ASN', '阻断国家'], ['情报源', 'spamhaus'],
]) {
  await step('名单›' + label, async () => { await clickTab(new RegExp(label.replace(/[()]/g, '\\$&'))); await assertText(needle)(); return 'ok'; });
}

// ---------- 规则页签 ----------
await page.goto(base + '/#/rules', { waitUntil: 'load' });
await wait(1400);
// 「在线探测」是 L7 页签里的列/面板，不是独立页签
for (const [label, needles] of [['端口 ACL', ['目的端口']], ['L7 指纹', ['特征串', '在线探测']]]) {
  await step('规则›' + label, async () => {
    await clickTab(new RegExp(label));
    for (const n of needles) await assertText(n)();
    return 'ok';
  });
}

// ---------- 设置页签 ----------
await page.goto(base + '/#/settings', { waitUntil: 'load' });
await wait(1500);
for (const [label, needle] of [
  ['防护默认值', '全局防御模块'], ['运行参数', '访问控制与分片'], ['访问与令牌', '访问令牌'],
  ['告警通知', '告警通知'], ['外观', '密度'], ['实例信息', '实例信息'],
]) {
  await step('设置›' + label, async () => { await clickTab(new RegExp(label)); await assertText(needle)(); return 'ok'; });
}

// ---------- 主题 / 密度 ----------
await step('主题切浅色再切回深色', async () => {
  await clickTab(/外观/);
  await page.getByRole('button', { name: '浅色' }).click();
  await wait(400);
  const light = await page.evaluate(() => document.documentElement.dataset.theme);
  if (light !== 'light') throw new Error('data-theme 未变 light: ' + light);
  await page.screenshot({ path: join(out, 'settings-light-live.png') });
  await page.getByRole('button', { name: '深色' }).click();
  await wait(400);
  const dark = await page.evaluate(() => document.documentElement.dataset.theme);
  if (dark !== 'dark') throw new Error('data-theme 未变 dark: ' + dark);
  return 'light → dark';
});

await step('密度切紧凑再切回标准', async () => {
  await page.getByRole('button', { name: '紧凑' }).click();
  await wait(400);
  const d = await page.evaluate(() => document.documentElement.dataset.density);
  if (d !== 'compact') throw new Error('data-density 未变 compact: ' + d);
  const rowH = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--row-h').trim());
  await page.getByRole('button', { name: '标准' }).click();
  await wait(300);
  return 'compact(row-h=' + rowH + ') → default';
});

// ---------- 攻击事件：抽屉 + 命令面板 ----------
await page.goto(base + '/#/attacks', { waitUntil: 'load' });
await wait(1800);
await step('攻击事件表格有数据', async () => {
  const n = await page.locator('table.dt tbody tr').count();
  if (!n) throw new Error('表格为空');
  return n + ' 行';
});
await step('打开 IP 详情抽屉', async () => {
  await page.locator('table.dt tbody tr .cell-link').first().click();
  await page.waitForSelector('.drawer.show', { timeout: 8000 });
  await wait(900);
  const info = await page.evaluate(() => ({
    ip: document.querySelector('.drawer .dh-title')?.textContent?.trim() || '',
    tiles: document.querySelectorAll('.drawer .tile').length,
  }));
  if (!info.ip) throw new Error('抽屉没有 IP');
  await page.screenshot({ path: join(out, 'drawer-live.png') });
  await page.locator('.drawer .btn-icon').first().click();
  await wait(400);
  return info.ip + ' tiles=' + info.tiles;
});
await step('命令面板：空查询列对象 + 输入 IP 给直达动作', async () => {
  await page.keyboard.press('Control+k');
  await page.waitForSelector('.palette.show', { timeout: 5000 });
  await wait(400);
  const emptyCount = await page.locator('.palette-item').count();
  await page.keyboard.type('203.0.113.9');
  await wait(500);
  const ipCount = await page.locator('.palette-item').count();
  const body = await page.locator('.palette').innerText();
  await page.keyboard.press('Escape');
  if (!emptyCount) throw new Error('空查询没有命令');
  if (!ipCount) throw new Error('输入完整 IP 没有结果');
  if (!body.includes('封禁')) throw new Error('IP 结果里没有封禁动作');
  return '空查询 ' + emptyCount + ' 条 · IP 查询 ' + ipCount + ' 条（含封禁）';
});
await step('时间范围 6 小时写进 URL', async () => {
  await page.goto(base + '/#/overview', { waitUntil: 'load' });
  await wait(1400);
  await page.getByRole('button', { name: '6 小时' }).click();
  await wait(900);
  const url = page.url();
  if (!url.includes('range=6h')) throw new Error('URL 未带 range=6h: ' + url);
  return url.split('?')[1] || url;
});
await step('分析页跟随 6 小时窗口', async () => {
  await page.goto(base + '/#/analytics', { waitUntil: 'load' });
  await wait(1800);
  const t = await text();
  if (!t.includes('6 小时')) throw new Error('分析页未显示 6 小时');
  return 'ok';
});

// ---------- 写操作：封禁 → 校验 → 解封（LIVE_WRITE=1 才跑，避免反复污染演示数据）----------
if (process.env.LIVE_WRITE === '1') {
await step('封禁测试 IP', async () => {
  const status = await page.evaluate(async (ip) => {
    const r = await fetch('/api/blacklist', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip, duration_s: 120 }),
    });
    return r.status;
  }, TEST_IP);
  if (status !== 200) throw new Error('封禁返回 ' + status);
  await wait(600);
  const found = await page.evaluate(async (ip) => {
    const r = await fetch('/api/blacklist?q=' + ip + '&limit=20', { credentials: 'same-origin' });
    const j = await r.json();
    return (j.items || j.entries || []).some((e) => e.ip === ip);
  }, TEST_IP);
  if (!found) throw new Error('封禁后未查到该 IP');
  return TEST_IP + ' 已入黑名单';
});
await step('解除封禁测试 IP', async () => {
  const status = await page.evaluate(async (ip) => {
    const r = await fetch('/api/blacklist', {
      method: 'DELETE', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip }),
    });
    return r.status;
  }, TEST_IP);
  if (status !== 200) throw new Error('解封返回 ' + status);
  await wait(600);
  const still = await page.evaluate(async (ip) => {
    const r = await fetch('/api/blacklist?q=' + ip + '&limit=20', { credentials: 'same-origin' });
    const j = await r.json();
    return (j.items || j.entries || []).some((e) => e.ip === ip);
  }, TEST_IP);
  if (still) throw new Error('解封后仍在黑名单');
  return '已解封并复核';
});
await step('审计记录写操作', async () => {
  const hit = await page.evaluate(async () => {
    const r = await fetch('/api/audit?limit=20', { credentials: 'same-origin' });
    const j = await r.json();
    const rows = j.items || j.entries || [];
    return rows.some((e) => String(e.target || '').includes('192.0.2.250') || JSON.stringify(e.detail || '').includes('192.0.2.250'));
  });
  if (!hit) throw new Error('审计里没有这次写操作');
  return 'ok';
});
}

// ---------- 全部 API GET 冒烟 ----------
await step('页面级 GET 接口全部 200', async () => {
  const list = [
    '/api/stats', '/api/config', '/api/protection-modules', '/api/blacklist', '/api/whitelist',
    '/api/port-acl', '/api/l7-patterns', '/api/ip-groups', '/api/protection-projects',
    '/api/threat-intel', '/api/hub/status', '/api/tokens', '/api/notify', '/api/map-usage',
    '/api/metrics/series?seconds=3600', '/api/metrics/rollup?hours=24',
    '/api/attack-events?limit=5', '/api/packets?limit=5', '/api/audit?limit=5',
    '/api/ip-detail?ip=203.0.113.9', '/api/audit/verify', '/api/openapi.json',
  ];
  const bad = await page.evaluate(async (paths) => {
    const out = [];
    for (const p of paths) {
      const r = await fetch(p, { credentials: 'same-origin' });
      if (r.status !== 200) out.push(p + ' → ' + r.status);
    }
    return out;
  }, list);
  if (bad.length) throw new Error(bad.join('; '));
  return list.length + ' 个接口 200';
});

// ---------- 导出 CSV ----------
await step('分析页导出 CSV', async () => {
  await page.goto(base + '/#/analytics', { waitUntil: 'load' });
  await wait(1800);
  const [download] = await Promise.all([
    page.waitForEvent('download', { timeout: 20000 }),
    page.getByRole('button', { name: /导出/ }).first().click(),
  ]);
  return '下载 ' + download.suggestedFilename();
});

// ---------- 退出登录 ----------
await step('退出登录后凭据失效', async () => {
  await page.goto(base + '/#/overview', { waitUntil: 'load' });
  await wait(1400);
  await page.locator('.topbar .icon-btn[title="退出登录"]').click();
  await page.waitForFunction(() => location.hash.includes('/login'), { timeout: 12000 });
  await wait(800);
  const t = await text();
  if (!t.includes('访问令牌')) throw new Error('未回到登录页');
  const status = await page.evaluate(async () => {
    const r = await fetch('/api/auth/check', { credentials: 'same-origin' });
    return r.status;
  });
  if (status !== 401) throw new Error('退出后 auth/check 仍为 ' + status);
  return '回到登录页且凭据已失效';
});

// ---------- 错误令牌 ----------
await step('错误令牌给出明确提示', async () => {
  await page.fill('#login-token', 'definitely-wrong-token-000');
  await page.getByRole('button', { name: '进入控制台' }).click();
  await page.waitForFunction(() => document.body.innerText.includes('令牌无效'), { timeout: 10000 });
  return '显示「令牌无效」';
});

await browser.close();
writeFileSync(join(out, 'live-func-report.json'), JSON.stringify({ base, results, pageErrors }, null, 2));
const failed = results.filter((r) => !r.ok);
console.log('\n' + results.length + ' 步：' + (results.length - failed.length) + ' 通过, ' + failed.length + ' 失败；pageErrors=' + pageErrors.length);
process.exit(failed.length || pageErrors.length ? 1 : 0);

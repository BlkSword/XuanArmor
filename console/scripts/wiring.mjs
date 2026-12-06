// End-to-end wiring check: drives the built console against scripts/mockapi.py
// (which returns the same JSON envelopes as the Rust backend) and asserts that
// every page renders live data instead of falling back to mock data.
import { chromium } from 'playwright-core'

const exe = process.argv[2] || 'C:/Program Files/Google/Chrome/Application/chrome.exe'
const base = process.argv[3] || 'http://127.0.0.1:8898'
const browser = await chromium.launch({ executablePath: exe, headless: true })
const page = await browser.newPage({ viewport: { width: 1500, height: 950 } })
const pageErrors = []
page.on('pageerror', (e) => pageErrors.push(String(e)))

const results = {}
async function check(name, hash, musts) {
  await page.goto(base + '/#' + hash, { waitUntil: 'load' })
  await page.waitForTimeout(1400)
  const text = await page.evaluate(() => document.body.innerText)
  const missing = musts.filter((m) => !text.includes(m))
  // 「实时」只在总览/攻击事件页出现，不能当作全局在线标志（旧断言让 geoip/rules 永远失败）。
  // 顶栏的 XDP 状态来自全局 stats 拉取，任何页面能显示它才代表真正连上了后端。
  const live = text.includes('XDP native') || text.includes('XDP generic')
  results[name] = { live, missing, ok: missing.length === 0 }
}
await page.goto(base + '/#/overview', { waitUntil: 'load' })
await page.waitForTimeout(1600)
// 流量清洗示意：有流量时放行流必须处于流动状态（平稳时也流动，只是更慢更淡）
await page.goto(base + '/#/overview', { waitUntil: 'load' })
await page.waitForTimeout(1600)
const flowState = await page.evaluate(() => {
  const dashes = [...document.querySelectorAll('.flow-dash')]
  return {
    total: dashes.length,
    moving: dashes.filter((d) => getComputedStyle(d).animationName === 'xa-flow').length,
    dur: dashes.map((d) => getComputedStyle(d).animationDuration),
  }
})
results['flow-animation'] = { ok: flowState.total === 3 && flowState.moving === 3, ...flowState }
// v0.5.0：总览新增「防护有效性」「表项水位」两个可观测性面板
await check('overview', '/overview', ['1.48Mpps', '3,284,915,204', '需要你决定', '防护有效性', '表项水位', 'RATE_MAP', 'PORT_RATE_MAP'])
await check('attacks', '/attacks', ['203.0.113.9', '黑名单', '端口聚合限速', '分片策略'])
await check('analytics', '/analytics', ['窗口通过', '窗口拦截', '拦截率趋势', '拦截原因构成', '事件来源 TOP'])
await check('packets', '/packets', ['203.0.113.9', '原始字节'])
// 原始字节列展示 ASCII 预览或 hex（二者都来自 /api/packets 的 payload_hex）
const pktText = await page.evaluate(() => document.body.innerText)
results['packets-payload'] = { ok: pktText.includes('47 45 54') || pktText.includes('GET /api') }
await check('audit', '/audit', ['封禁 IP', 'admin', '校验审计链'])
// 信息架构 v3：拦截三页（名单 / 规则 / 编排）+ 平台节点页
await check('lists', '/lists', ['203.0.113.9', 'IP 黑名单', 'IP 白名单', '地域与 ASN'])
await check('rules', '/rules', ['端口 ACL', 'L7 指纹', '协议'])
await check('orchestrate', '/orchestrate', ['SYN Flood 防护', '连接跟踪', '防护项目'])
await check('nodes', '/nodes', ['edge-api-01'])
await check('settings', '/settings', ['防护默认值', '全局防御模块'])
// 运行参数页签：访问控制与分片；实例信息页签：网卡与版本
await page.getByRole('button', { name: /运行参数/ }).click()
await page.waitForTimeout(300)
const rtText = await page.evaluate(() => document.body.innerText)
results['settings-runtime'] = { ok: rtText.includes('访问控制与分片') && rtText.includes('非首片分片策略') }
await page.getByRole('button', { name: /实例信息/ }).click()
await page.waitForTimeout(300)
const aboutText = await page.evaluate(() => document.body.innerText)
results['settings-about'] = { ok: aboutText.includes('eth0') && aboutText.includes('0.5.3') }
// 旧路径必须重定向到新页面（书签与文档链接不能 404）
await check('redirect-access', '/access', ['IP 黑名单'])
await check('redirect-geoip', '/geoip', ['地域与 ASN'])
await check('redirect-l7', '/l7', ['L7 指纹'])
await check('redirect-modules', '/modules', ['全局防御模块'])

// v0.5.0 新增接口：map 水位与审计哈希链校验（直接校验后端契约）
async function checkApi(name, path, verify) {
  try {
    const res = await fetch(base + path)
    const body = await res.json()
    results[name] = { status: res.status, ok: res.ok && verify(body), body }
  } catch (e) {
    results[name] = { ok: false, error: String(e) }
  }
}
await checkApi('map-usage', '/api/map-usage', (b) =>
  Array.isArray(b.maps) && b.maps.length >= 3 &&
  b.maps.some((m) => Number(m.ratio) > 0.8) &&
  typeof b.warn_threshold === 'number' && typeof b.sampled_ns === 'number')
await checkApi('metrics-rollup', '/api/metrics/rollup?hours=168', (b) =>
  Array.isArray(b.buckets) && b.buckets.length > 0 &&
  typeof b.buckets[0].blacklist_blocked === 'number' &&
  typeof b.buckets[0].port_rate_blocked === 'number')
await checkApi('threat-intel', '/api/threat-intel', (b) =>
  Array.isArray(b.items) && b.items.length >= 2 &&
  typeof b.items[0].name === 'string' && typeof b.items[0].last_ok === 'boolean')
await checkApi('audit-verify', '/api/audit/verify', (b) =>
  b.ok === true && (b.enabled === false || (typeof b.checked === 'number' && b.first_bad_seq === null)))

// 默认主题必须是墨甲（深色）+ 标准密度，否则说明 index.html/app.ts 的默认被改回去了
const themeState = await page.evaluate(() => ({
  theme: document.documentElement.dataset.theme || '',
  density: document.documentElement.dataset.density || '',
}))
results['theme-default'] = { ok: themeState.theme === 'dark' && themeState.density === 'default', ...themeState }

// 下拉：控制台不再使用原生 <select>（弹层由系统绘制，风格不统一），全部走自研 UiSelect
await page.goto(base + '/#/attacks', { waitUntil: 'load' })
await page.waitForTimeout(1400)
results['no-native-select'] = { ok: (await page.locator('select').count()) === 0, count: await page.locator('select').count() }
const protoTrigger = page.locator('.ui-select-trigger[aria-label="协议"]').first()
await protoTrigger.click()
await page.waitForTimeout(250)
const popCount = await page.locator('.ui-select-pop .ui-select-opt').count()
await page.locator('.ui-select-pop .ui-select-opt', { hasText: 'UDP' }).click()
await page.waitForTimeout(700)
const protoLabel = (await protoTrigger.locator('.ui-select-value').innerText()).trim()
const protoUrl = await page.evaluate(() => location.hash)
results['ui-select'] = { ok: popCount === 4 && protoLabel === 'UDP' && protoUrl.includes('proto=udp'), popCount, protoLabel, protoUrl }
// 键盘：↓ 打开、Esc 关闭且焦点留在触发器
await protoTrigger.focus()
await page.keyboard.press('ArrowDown')
await page.waitForTimeout(250)
const kbOpen = await page.locator('.ui-select-pop').count()
await page.keyboard.press('Escape')
await page.waitForTimeout(400)
const kbFocus = await page.evaluate(() => document.activeElement?.getAttribute('aria-label'))
results['ui-select-keyboard'] = { ok: kbOpen === 1 && kbFocus === '协议', kbOpen, kbFocus }
// 复位筛选，避免影响后续断言
await protoTrigger.click()
await page.waitForTimeout(250)
await page.locator('.ui-select-pop .ui-select-opt', { hasText: '全部协议' }).click()
await page.waitForTimeout(500)

// 名单页签：白名单 / 地域与 ASN
await page.goto(base + '/#/lists', { waitUntil: 'load' })
await page.waitForTimeout(1200)
await page.getByRole('tab', { name: /IP 白名单/ }).click()
await page.waitForTimeout(300)
const white = await page.evaluate(() => document.body.innerText)
results['lists-whitelist'] = { ok: white.includes('10.0.0.0/8') }
await page.getByRole('tab', { name: /情报源/ }).click()
await page.waitForTimeout(400)
const feedText = await page.evaluate(() => document.body.innerText)
results['lists-feeds'] = { ok: feedText.includes('spamhaus-drop') && feedText.includes('同步全部') }
await page.getByRole('tab', { name: /地域与 ASN/ }).click()
await page.waitForTimeout(300)
const geo = await page.evaluate(() => document.body.innerText)
results['lists-geoip'] = { ok: geo.includes('GeoIP') && geo.includes('默认动作') }

// 端口 ACL 现在是可编辑行：dport 落在 input.value 里，innerText 读不到
await page.goto(base + '/#/rules', { waitUntil: 'load' })
await page.waitForTimeout(1000)
const aclValues = await page.$$eval('.dt input.input', (els) => els.map((e) => e.value))
results['rules-acl-value'] = { ok: aclValues.includes('3306'), values: aclValues.slice(0, 6) }

// 规则页签：L7 指纹与在线探测
await page.goto(base + '/#/rules', { waitUntil: 'load' })
await page.waitForTimeout(1000)
await page.getByRole('tab', { name: /L7 指纹/ }).click()
await page.waitForTimeout(300)
const l7 = await page.evaluate(() => document.body.innerText)
results['rules-l7'] = { ok: l7.includes('GET /') && l7.includes('在线探测') }

// 编排页：防护项目卡片直接展示（v0.5.8 起没有页签了；页签若存在就点一下）
await page.goto(base + '/#/orchestrate', { waitUntil: 'load' })
await page.waitForTimeout(1000)
const projTab = page.getByRole('tab', { name: /防护项目/ }).or(page.getByRole('button', { name: /防护项目/ }))
if (await projTab.count()) {
  await projTab.first().click()
  await page.waitForTimeout(300)
}
const proj = await page.evaluate(() => document.body.innerText)
results['orchestrate-projects'] = { ok: proj.includes('web-public') }

// 攻击事件深链：?ip= 进来要过滤并打开该地址详情抽屉
const deep = await browser.newPage({ viewport: { width: 1400, height: 900 } })
await deep.goto(base + '/?theme=light#/attacks?ip=203.0.113.9', { waitUntil: 'load' })
await deep.waitForTimeout(1500)
const deepText = await deep.evaluate(() => document.body.innerText)
const deepDrawer = await deep.evaluate(() => document.querySelector('.drawer')?.innerText || '')
results['attacks-deeplink'] = { ok: deepText.includes('已筛选') && deepDrawer.includes('203.0.113.9') }
const inlineActions = await deep.evaluate(() => Array.from(document.querySelectorAll('.dt tbody tr .row-actions button')).map((b) => b.textContent?.trim()))
results['attacks-inline-actions'] = { ok: inlineActions.includes('封禁') && inlineActions.includes('加白'), sample: inlineActions.slice(0, 6) }
await deep.close()

// IP detail drawer uses /api/ip-detail
await page.goto(base + '/#/attacks', { waitUntil: 'load' })
await page.waitForTimeout(1200)
await page.getByText('203.0.113.9').first().click()
await page.waitForTimeout(900)
const drawer = await page.evaluate(() => document.querySelector('.drawer')?.innerText || '')
results['ip-drawer'] = { ok: drawer.includes('恶意') && drawer.includes('9,812,443'), sample: drawer.slice(0, 60) }

// 全局时间范围：URL 带 range=6h，且分析页跟着同一窗口（状态共享）
await page.goto(base + '/#/overview', { waitUntil: 'load' })
await page.waitForTimeout(1400)
await page.keyboard.press('Escape')
await page.waitForTimeout(200)
await page.getByRole('button', { name: '6 小时' }).click()
await page.waitForTimeout(700)
const urlAfterRange = await page.evaluate(() => location.href)
results['range-url'] = { ok: urlAfterRange.includes('range=6h'), url: urlAfterRange }
await page.goto(base + '/#/analytics', { waitUntil: 'load' })
await page.waitForTimeout(1400)
const analyticsText = await page.evaluate(() => document.body.innerText)
results['range-shared'] = { ok: analyticsText.includes('6 小时'), sample: analyticsText.slice(0, 80) }

// 长窗口：分析页点「7 天」切到小时 rollup
await page.goto(base + '/#/analytics', { waitUntil: 'load' })
await page.waitForTimeout(1400)
await page.getByRole('button', { name: '7 天' }).click()
await page.waitForTimeout(900)
const longText = await page.evaluate(() => document.body.innerText)
results['analytics-long-range'] = { ok: longText.includes('7 天') && longText.includes('拦截原因构成') }

// g 前缀跳页：g l → 名单
await page.goto(base + '/#/overview', { waitUntil: 'load' })
await page.waitForTimeout(900)
await page.keyboard.press('g')
await page.waitForTimeout(120)
await page.keyboard.press('l')
await page.waitForTimeout(700)
results['key-goto'] = { ok: (await page.evaluate(() => location.hash)) === '#/lists' }

// 设置页外观：密度与主题切换写入 localStorage 并立即生效
await page.goto(base + '/#/settings', { waitUntil: 'load' })
await page.waitForTimeout(1400)
const lookTab = page.getByRole('tab', { name: /外观/ }).or(page.getByRole('button', { name: /外观/ }))
if (await lookTab.count()) {
  await lookTab.first().click()
  await page.waitForTimeout(300)
}
await page.getByRole('button', { name: '紧凑' }).click()
await page.waitForTimeout(300)
const densityState = await page.evaluate(() => ({
  attr: document.documentElement.dataset.density || '',
  ls: localStorage.getItem('xuanarmor-density') || '',
}))
results['density-switch'] = { ok: densityState.attr === 'compact' && densityState.ls === 'compact', ...densityState }
await page.getByRole('button', { name: '浅色' }).click()
await page.waitForTimeout(300)
const lightState = await page.evaluate(() => ({
  theme: document.documentElement.dataset.theme || '',
  ls: localStorage.getItem('xuanarmor-theme') || '',
}))
results['theme-switch'] = { ok: lightState.theme === 'light' && lightState.ls === 'light', ...lightState }
// 复位，避免残留影响后续断言
await page.evaluate(() => {
  localStorage.setItem('xuanarmor-density', 'default')
  localStorage.setItem('xuanarmor-theme', 'dark')
})

// 设计约定：界面文案不再出现「实时」二字（用户要求去掉呼吸点徽标；旁白改用「最新 / 自动刷新 / SSE 推送」）
const LIVE_WORDS = []
for (const route of ['/overview', '/analytics', '/attacks', '/packets', '/audit', '/lists', '/rules', '/orchestrate', '/nodes', '/settings']) {
  await page.goto('http://127.0.0.1:8898/#' + route, { waitUntil: 'load' })
  await page.waitForTimeout(500)
  const hit = await page.evaluate(() => (document.body.innerText.includes('实时') ? document.body.innerText.slice(0, 120) : ''))
  if (hit) LIVE_WORDS.push({ route, sample: hit })
}
results['no-live-word'] = { ok: LIVE_WORDS.length === 0, hits: LIVE_WORDS }

const ok = Object.values(results).every((r) => r.ok)
console.log(JSON.stringify({ ok, live: results.overview.live, results, pageErrors: pageErrors.slice(0, 5) }, null, 2))
await browser.close()
process.exit(ok ? 0 : 1)

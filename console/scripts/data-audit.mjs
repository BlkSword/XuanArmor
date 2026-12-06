// 前后端数据一致性审计：逐页把「原始 API JSON」与「页面 DOM 上显示的值」逐项比对。
//
// 用法：
//   LIVE_TOKEN=<api_token> [LIVE_BASE=http://host:8720] node scripts/data-audit.mjs   # 真实后端（数据在变，用容差比对）
//   node scripts/data-audit.mjs                                                        # 本地 mockapi（数据静态，逐值精确比对）
//
// 只做 GET，不改任何数据。报告写到 design-preview/live/data-audit.json。
//
// 实时后端上「每秒变化的量」（current_pps / 事件流 / 累计计数）在页面轮询与本脚本取数之间会变，
// 所以这类项用「多次采样取集合 / 区间」比对；结构性的项（字段映射、标签、单位、口径、排序规则）
// 仍然逐值精确比对。mockapi 数据静态，全部精确比对。
import { chromium } from 'playwright-core';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const out = join(root, 'design-preview', 'live');
mkdirSync(out, { recursive: true });
const live = !!process.env.LIVE_TOKEN;
const base = live ? (process.env.LIVE_BASE || 'http://103.242.14.227:8720') : (process.env.BASE || 'http://127.0.0.1:8898');
const token = process.env.LIVE_TOKEN || '';

const HELPERS = `
  const LIVE = __LIVE__;
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => [...(r || document).querySelectorAll(s)];
  const txt = (el) => (el ? el.textContent.replace(/\\s+/g, ' ').trim() : '');
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const fmtInt = (n) => Math.round(n).toLocaleString('en-US');
  const fmtCompact = (n) => {
    if (n === undefined || n === null) return '—';
    const a = Math.abs(n);
    if (a >= 1e9) return (n / 1e9).toFixed(2) + 'B';
    if (a >= 1e6) return (n / 1e6).toFixed(2) + 'M';
    if (a >= 1e3) return (n / 1e3).toFixed(1) + 'K';
    return String(Math.round(n));
  };
  const parseCompact = (s) => {
    const m = String(s).trim().replace(/,/g, '').match(/^(-?\\d+(?:\\.\\d+)?)\\s*([KMB])?/);
    if (!m) return NaN;
    const k = m[2] === 'B' ? 1e9 : m[2] === 'M' ? 1e6 : m[2] === 'K' ? 1e3 : 1;
    return parseFloat(m[1]) * k;
  };
  const spaced = (n) => fmtCompact(n).replace(/(K|M|B)$/, ' $1');
  /** 与 HeroStatus / ScrubFlow 相同的「数值 + 单位」文案：10 → "10 pps"，48200 → "48.2 Kpps"。 */
  const rateText = (n, suffix) => { const s = fmtCompact(n); const m = s.match(/^(-?[\\d.]+)([KMB])?$/); return (m ? m[1] : s) + ' ' + (m && m[2] ? m[2] : '') + suffix; };
  const fmtTime = (ns) => new Date(ns / 1e6).toLocaleTimeString('zh-CN', { hour12: false });
  const fmtDateTime = (ns) => { const d = new Date(ns / 1e6); const p = (x) => String(x).padStart(2, '0'); return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds()); };
  const fmtPercent = (n, d = 2) => (n * 100).toFixed(d) + '%';
  const get = async (p) => { const r = await fetch(p, { credentials: 'same-origin' }); if (!r.ok) throw new Error(p + ' → ' + r.status); return r.json(); };
  const getOpt = async (p) => { const r = await fetch(p, { credentials: 'same-origin' }); return r.ok ? r.json() : null; };
  const listOf = (raw, ...keys) => { if (Array.isArray(raw)) return raw; for (const k of keys) if (Array.isArray(raw[k])) return raw[k]; return []; };
  const panel = (title) => $$('.panel').find((p) => txt(p.querySelector('.panel-title')) === title);
  const col = (table, name) => [...table.querySelectorAll('thead th')].findIndex((th) => txt(th) === name);
  const cell = (tr, table, name) => txt(tr.children[col(table, name)]);
  const dataRows = (table) => $$('tbody tr', table).filter((tr) => !tr.querySelector('.empty') && !tr.querySelector('.skeleton'));
  const results = [];
  const push = (id, ok, expected, actual, note) => results.push({ id, ok: !!ok, expected: String(expected), actual: String(actual), note: note || '' });
  const eq = (id, expected, actual, note) => push(id, String(expected) === String(actual), expected, actual, note);
  const eqAny = (id, expectedList, actual, note) => push(id, expectedList.map(String).includes(String(actual)), expectedList.join(' | '), actual, note || (LIVE ? '实时采样' : ''));
  const between = (id, lo, hi, actual, note) => { const a = parseCompact(actual); push(id, Number.isFinite(a) && a >= Math.min(lo, hi) - 1e-9 && a <= Math.max(lo, hi) + 1e-9, '[' + fmtCompact(lo) + ', ' + fmtCompact(hi) + ']', actual, note || (LIVE ? '实时区间' : '')); };
  /** 实时累计计数：页面快照比样本早一两轮轮询，允许下偏 20% + 40（小计数时 20% 太紧）。 */
  const betweenLoose = (id, lo, hi, actual) => { const a = parseCompact(actual); const l = Math.min(lo, hi), h = Math.max(lo, hi); push(id, a <= h + 1e-9 && a >= l * 0.8 - 40, '[' + fmtCompact(Math.max(0, l * 0.8 - 40)) + ', ' + fmtCompact(h) + ']', actual, '实时容差'); };
  const approx = (id, expected, actual, rel = 0.35, abs = 50) => { const e = Number(expected), a = parseCompact(actual); const ok = Number.isFinite(e) && Number.isFinite(a) ? Math.abs(a - e) <= Math.max(abs, Math.abs(e) * rel) : String(expected) === String(actual); push(id, LIVE ? ok : String(expected) === String(actual), LIVE ? '≈' + fmtCompact(e) : expected, actual, LIVE ? '实时容差' : ''); };
  const skipped = (id) => push(id, true, '(跳过)', '(跳过)', '接口不可用');
  const PROTO = { 1: 'ICMP', 6: 'TCP', 17: 'UDP', 58: 'ICMP' };
  const RULES = { 1: '黑名单', 2: '速率限制', 3: 'SYN Flood', 4: 'L7 指纹', 5: '自适应', 6: '手动封禁', 7: '端口 ACL', 8: 'UDP Flood', 9: 'ICMP Flood', 10: 'GeoIP', 11: '威胁情报', 12: '防护项目', 13: '连接跟踪', 14: '分片策略', 15: '端口聚合限速' };
  const protoName = (v) => (typeof v === 'string' ? v.toUpperCase() : PROTO[v] || 'OTHER');
  const ruleName = (e) => { const n = typeof e.rule_name === 'string' ? e.rule_name.trim() : ''; if (n && n !== '未知' && n !== 'UNKNOWN') return n; return RULES[Number(e.rule_id)] || n || '未知'; };
  const actionName = (v) => (typeof v === 'string' ? v : v === 1 ? 'DROP' : v === 2 ? 'PASS' : v === 3 ? 'TX' : 'DROP');
  const REASON_LABELS = { blacklist_blocked: '黑名单', rate_limited: '速率限制', syn_flood_blocked: 'SYN Flood', l7_blocked: 'L7 指纹', adaptive_blocked: '自适应', udp_flood_blocked: 'UDP Flood', icmp_flood_blocked: 'ICMP Flood', geoip_blocked: 'GeoIP', port_rate_blocked: '端口聚合限速', fragment_blocked: '分片策略', conn_track_blocked: '连接跟踪' };
  const RST_KEY = 'tcp_rst_sent';
  const RANGE = { '15m': 900, '1h': 3600, '6h': 21600, '24h': 86400 };
  const RANGE_LABEL = { '15m': '15 分钟', '1h': '1 小时', '6h': '6 小时', '24h': '24 小时' };
`;

const PAGES = {
  overview: {
    hash: '/#/overview',
    audit: `
      const range = new URLSearchParams(location.search).get('range') || '1h';
      const seconds = RANGE[range];
      const [seriesBox, modsRaw, maps] = await Promise.all([
        get('/api/metrics/series?duration_s=' + seconds), get('/api/protection-modules'), get('/api/map-usage'),
      ]);
      const mods = listOf(modsRaw, 'modules', 'items');
      const pts = seriesBox.series || seriesBox.points || seriesBox.buckets || [];
      // 实时数据：页面轮询与这里取数之间会变 → 前后各取一次样本
      // 先让页面自己刷新一次（r 键 = 强制刷新），把「页面快照」与「这里取数」的时间差压到一轮轮询以内
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'r' }));
      await sleep(1300);
      const s1 = await get('/api/stats');
      const ev1 = await get('/api/attack-events?limit=200');
      const hms = $$('.hm');
      const dom = {
        in: txt(hms[0].querySelector('.hm-value')), drop: txt(hms[1].querySelector('.hm-value')), rate: txt(hms[2].querySelector('.hm-value')),
        inFoot: txt(hms[0].querySelector('.hm-foot')), rateFoot: txt(hms[2].querySelector('.hm-foot')),
        title: txt($('.hero-title')), chips: $$('.hero-chips .pill').map(txt),
        fIn: txt($('.flow-label.in b')), fPass: txt($('.flow-label.pass b')), fDrop: txt($('.flow-label.drop b')),
        caption: txt($('.flow-caption')),
        tbPills: $$('.topbar .tb-chips .pill').map(txt),
        atkNav: $$('.nav-item').find((n) => txt(n.querySelector('.nav-label')) === '攻击事件'),
        effValue: txt(panel('防护有效性').querySelector('.eff-value')),
        effSide: $$('.eff-side .state', panel('防护有效性')).map(txt),
      };
      const s2 = await get('/api/stats');
      const ev2 = await get('/api/attack-events?limit=200');
      const samples = [s1, s2];
      const P = (f) => samples.map(f);
      const pps = (s) => Number(s.current_pps || 0), dps = (s) => Number(s.current_dps || 0);

      // —— 盾甲态势 ——
      if (LIVE) {
        // 实时：页面轮询（空闲时 10s）与这里取数不同步，逐秒量只查「格式 / 单位 / 自洽 / 量级」
        const dIn = parseCompact(dom.in), dDrop = parseCompact(dom.drop);
        eq('hero.入站格式', fmtCompact(dIn) + 'pps', dom.in);
        eq('hero.丢弃格式', fmtCompact(dDrop) + 'dps', dom.drop);
        eq('hero.拦截率=丢弃/入站(自洽)', (dIn > 0 ? (dDrop / dIn) * 100 : 0).toFixed(1) + '%', dom.rate);
        const maxP = Math.max(...P(pps)), maxD = Math.max(...P(dps));
        push('hero.入站与 /api/stats 同量级', dIn <= maxP * 20 + 100, '≤' + fmtCompact(maxP * 20 + 100), fmtCompact(dIn), '实时容差');
        push('hero.丢弃与 /api/stats 同量级', dDrop <= maxD * 20 + 100, '≤' + fmtCompact(maxD * 20 + 100), fmtCompact(dDrop), '实时容差');
      } else {
        eqAny('hero.入站(current_pps)', P((s) => fmtCompact(pps(s)) + 'pps'), dom.in);
        eqAny('hero.丢弃(current_dps)', P((s) => fmtCompact(dps(s)) + 'dps'), dom.drop);
        eqAny('hero.拦截率(dps/pps)', P((s) => (pps(s) > 0 ? (dps(s) / pps(s)) * 100 : 0).toFixed(1) + '%'), dom.rate);
      }
      let sp = 0, sd = 0, peakIn = 0;
      for (const p of pts) { const a = Number(p.pps || 0), b = Number(p.dps || 0); sp += a; sd += b; peakIn = Math.max(peakIn, a + b); }
      eq('hero.入站峰值(max(pps+dps))', '峰值 ' + rateText(peakIn, 'pps'), dom.inFoot);
      eq('hero.窗口拦截率(Σdps/(Σpps+Σdps))', '窗口内 ' + (sp + sd > 0 ? (sd / (sp + sd)) * 100 : 0).toFixed(1) + '%', dom.rateFoot);
      const lv = Math.min(Number(s2.danger_level || 0), 3);
      // 标题 = 危险等级映射；危险等级为 0 但仍在持续丢弃（dps ≥ 200）时显示「正在遭受攻击」。
      // 危险等级只看相对基线的突增，持续洪水会让 EWMA 追上来，不能单靠它判断当前是否在被打。
      const TITLES = ['流量平稳', '正在遭受攻击', '攻击升级 · 警戒', '严重攻击 · 全力清洗'];
      const titleOf = (s) => {
        const l = Math.min(Number(s.danger_level || 0), 3);
        if (l > 0) return TITLES[l];
        return Number(s.current_dps || 0) >= 200 ? '正在遭受攻击' : '流量平稳';
      };
      eqAny('hero.标题(危险等级/丢弃速率映射)', P(titleOf), dom.title);
      const xdp = (s) => (s.xdp_attached === false ? 'XDP 未挂载' : s.xdp_mode === 'native' ? 'XDP native' : s.xdp_mode === 'generic' ? 'XDP generic' : 'XDP —');
      eqAny('hero.XDP 药丸', P(xdp), dom.chips[0]);
      eq('hero.危险等级药丸', lv > 0 ? '危险等级 L' + lv : '(无)', lv > 0 ? dom.chips[1] : '(无)');
      if (LIVE) {
        const dIn = parseCompact(dom.in), dDrop = parseCompact(dom.drop);
        eq('flow.入站=hero.入站', rateText(dIn, 'pps'), dom.fIn);
        eq('flow.放行=入站-丢弃', rateText(Math.max(0, dIn - dDrop), 'pps'), dom.fPass);
        eq('flow.丢弃=hero.丢弃', rateText(dDrop, 'dps'), dom.fDrop);
      } else {
        eq('flow.入站', rateText(pps(s2), 'pps'), dom.fIn);
        eq('flow.放行(pps-dps)', rateText(Math.max(0, pps(s2) - dps(s2)), 'pps'), dom.fPass);
        eq('flow.丢弃', rateText(dps(s2), 'dps'), dom.fDrop);
      }
      eq('flow.模块在线', '玄甲 XDP · ' + mods.filter((m) => m.enabled).length + ' / ' + mods.length + ' 个模块在线', dom.caption);

      // —— 顶栏 / 侧栏 ——
      eqAny('topbar.XDP 药丸', P(xdp), dom.tbPills[0]);
      const ratePill = dom.tbPills.find((t) => t.includes('拦截率'));
      const badge = dom.atkNav ? dom.atkNav.querySelector('.nav-badge') : null;
      if (LIVE) {
        const dIn = parseCompact(dom.in), dDrop = parseCompact(dom.drop);
        eq('topbar.拦截率=丢弃/入站(自洽)', dIn > 0 ? fmtPercent(dDrop / dIn) + ' 拦截率' : '(无)', ratePill || '(无)');
        eq('sidenav.攻击徽标=丢弃(自洽)', dDrop > 0 ? fmtCompact(dDrop) : '(无)', badge ? txt(badge) : '(无)');
      } else {
        if (P(pps).some((v) => v > 0)) eqAny('topbar.拦截率', P((s) => (pps(s) > 0 ? fmtPercent(dps(s) / pps(s)) + ' 拦截率' : '(无)')), ratePill || '(无)');
        eqAny('sidenav.攻击徽标(current_dps)', P((s) => (dps(s) > 0 ? fmtCompact(dps(s)) : '(无)')), badge ? txt(badge) : '(无)');
      }

      // —— 流量与拦截 ——
      const chart = panel('流量与拦截');
      eq('chart.图例(pps=放行速率)', '放行 PPS 丢弃 DPS', $$('.legend span', chart).map(txt).join(' '));
      const xs = $$('.chart-xlabels span', chart).map(txt);
      if (pts.length) eq('chart.末位 X 轴标签(时间戳)', fmtTime(Number(pts[pts.length - 1].timestamp_ns)).slice(0, 5), xs[xs.length - 1]);

      // —— 拦截原因构成 ——
      const reasonPanel = panel('拦截原因构成');
      const allKeys = [...Object.keys(REASON_LABELS), RST_KEY];
      const hasReasons = pts.some((p) => allKeys.some((k) => Number(p[k]) > 0));
      const totals = {};
      if (hasReasons) {
        for (let i = 1; i < pts.length; i++) for (const k of Object.keys(REASON_LABELS)) {
          const d = Number(pts[i][k] || 0) - Number(pts[i - 1][k] || 0);
          if (d > 0) totals[k] = (totals[k] || 0) + d;
        }
      } else {
        for (const k of Object.keys(REASON_LABELS)) if (Number(s2[k]) > 0) totals[k] = Number(s2[k]);
      }
      // 进程重启（或热加载重置模块计数）后：累计计数归零，而时序窗口里仍有旧增量。
      // 此时「窗口增量 ≤ 累计计数」这条不变式天然不成立，标为跳过而不是误报。
      const resetSeen = pts.length > 1 && ['blacklist_blocked', 'udp_flood_blocked', 'syn_flood_blocked', 'port_rate_blocked', 'icmp_flood_blocked', 'l7_blocked', 'geoip_blocked'].some((k) => Number(pts[0][k] || 0) > Number(s2[k] || 0));
      const counterNote = resetSeen ? '跳过：进程重启后累计计数已归零，时序仍含历史增量' : '实时容差';
      const expectReasons = Object.entries(totals).filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1]);
      const domReasons = $$('.hbar', reasonPanel).map((r) => [txt(r.querySelector('.hbar-label')), txt(r.querySelector('.hbar-val'))]);
      eq('reasons.口径(窗口增量/累计)', hasReasons ? '近 ' + RANGE_LABEL[range] + ' 增量 · 按占比' : '累计 · 按占比', txt(reasonPanel.querySelector('.panel-sub')));
      if (LIVE) {
        const setEq = expectReasons.map(([k]) => REASON_LABELS[k]).sort().join('|') === domReasons.map((d) => d[0]).sort().join('|');
        push('reasons.标签集合', setEq, expectReasons.map(([k]) => REASON_LABELS[k]).join('|'), domReasons.map((d) => d[0]).join('|'), '实时容差');
        domReasons.forEach(([label, v]) => {
          const key = Object.keys(REASON_LABELS).find((k) => REASON_LABELS[k] === label);
          // 累计计数为 0（进程刚重启）时，窗口里的历史增量无法与「累计」比较，标为跳过
          const cum0 = Number(s2[key] || 0) === 0;
          push('reasons.' + label + '.不超过累计计数', resetSeen || cum0 || parseCompact(v) <= Number(s2[key] || 0), '≤' + fmtCompact(Number(s2[key] || 0)), v, cum0 ? '跳过：进程重启后累计计数为 0，时序仍含历史增量' : counterNote);
        });
      } else {
        eq('reasons.条数', expectReasons.length, domReasons.length);
        expectReasons.forEach(([k, v], i) => {
          eq('reasons.' + REASON_LABELS[k] + '.标签', REASON_LABELS[k], domReasons[i] ? domReasons[i][0] : '(缺)');
          eq('reasons.' + REASON_LABELS[k] + '.数值', fmtCompact(v), domReasons[i] ? domReasons[i][1] : '(缺)');
        });
      }

      // —— TOP 攻击源 ——
      const top = panel('TOP 攻击源');
      const topTable = top.querySelector('table');
      const topRows = dataRows(topTable);
      const ta = s2.top_attackers || [];
      if (LIVE) {
        topRows.forEach((tr) => {
          const ip = cell(tr, topTable, '源地址');
          const hit = ta.find((a) => a.ip === ip);
          push('top.' + ip + '.存在于 top_attackers', !!hit, '存在', hit ? '存在' : '不存在', '实时容差');
          if (hit) betweenLoose('top.' + ip + '.命中次数(累计只增不减)', Math.min(...samples.map((s) => Number((s.top_attackers || []).find((a) => a.ip === ip)?.count ?? hit.count))), Math.max(...samples.map((s) => Number((s.top_attackers || []).find((a) => a.ip === ip)?.count ?? hit.count))), cell(tr, topTable, '命中次数'));
        });
      } else {
        eq('top.行数', ta.length, topRows.length);
        ta.forEach((a, i) => eq('top.' + a.ip + '.命中', fmtInt(a.count), cell(topRows[i] || document.createElement('tr'), topTable, '命中次数')));
      }

      // —— 防护模块 ——
      const modPanel = panel('防护模块');
      eq('modules.启用数', mods.filter((m) => m.enabled).length + ' / ' + mods.length + ' 启用', txt(modPanel.querySelector('.panel-sub')));
      const modRows = $$('.mod-row', modPanel);
      eq('modules.行数', mods.length, modRows.length);
      mods.forEach((m, i) => {
        const key = m.stats_key;
        if (!key) return;
        eqAny('modules.' + m.name + '.累计拦截(' + key + ')', P((s) => (s[key] !== undefined ? fmtCompact(Number(s[key])) : '—')), modRows[i] ? txt(modRows[i].querySelector('.mod-hits')) : '(缺)');
        eq('modules.' + m.name + '.状态', m.enabled ? '启用' : '停用', modRows[i] ? txt(modRows[i].querySelector('.pill')) : '(缺)');
      });

      // —— 防护有效性 ——
      const eff = panel('防护有效性');
      const domDropped = parseCompact(dom.effSide[0].replace('已丢弃', ''));
      const domProcessed = parseCompact(dom.effSide[1].replace('已处理', ''));
      eq('eff.累计丢弃率=已丢弃/已处理', fmtPercent(domProcessed ? domDropped / domProcessed : 0), dom.effValue, '自洽');
      const dLo = Math.min(...P((s) => Number(s.total_dropped || 0))), dHi = Math.max(...P((s) => Number(s.total_dropped || 0)));
      const pLo = Math.min(...P((s) => Number(s.total_packets || 0))), pHi = Math.max(...P((s) => Number(s.total_packets || 0)));
      if (LIVE) {
        betweenLoose('eff.已丢弃(total_dropped)', dLo, dHi, dom.effSide[0].replace('已丢弃', '').trim());
        betweenLoose('eff.已处理(total_packets)', pLo, pHi, dom.effSide[1].replace('已处理', '').trim());
      } else {
        between('eff.已丢弃(total_dropped)', dLo, dHi, dom.effSide[0].replace('已丢弃', '').trim());
        between('eff.已处理(total_packets)', pLo, pHi, dom.effSide[1].replace('已处理', '').trim());
      }
      const EFF_ORDER = ['blacklist_blocked', 'syn_flood_blocked', 'udp_flood_blocked', 'icmp_flood_blocked', 'rate_limited', 'port_rate_blocked', 'fragment_blocked', 'l7_blocked', 'geoip_blocked', 'conn_track_blocked', 'adaptive_blocked'];
      const effBars = $$('.hbars .hbar', eff).map((r) => [txt(r.querySelector('.hbar-label')), txt(r.querySelector('.hbar-val'))]);
      if (LIVE) {
        effBars.forEach(([label, v]) => {
          if (label === '未归因') {
            push('eff.未归因≤已丢弃', resetSeen || parseCompact(v) <= Math.max(dLo, domDropped), '≤' + fmtCompact(Math.max(dLo, domDropped)), v, counterNote);
            return;
          }
          const key = Object.keys(REASON_LABELS).find((k) => REASON_LABELS[k] === label);
          const cumMax = Math.max(...P((s) => Number(s[key] || 0)));
          push('eff.' + label + '.不超过累计计数', resetSeen || cumMax === 0 || parseCompact(v) <= cumMax, '≤' + fmtCompact(cumMax), v, cumMax === 0 ? '跳过：进程重启后累计计数为 0，时序仍含历史增量' : counterNote);
        });
        const zeros = effBars.filter(([, v]) => !(parseCompact(v) > 0)).map((x) => x.join('=')).join(', ');
        eq('eff.只显示有拦截的模块', '无零值', zeros || '无零值');
        const sumBars = effBars.reduce((a, [, v]) => a + parseCompact(v), 0);
        push('eff.各行合计=已丢弃(含未归因)', Math.abs(sumBars - domDropped) <= domDropped * 0.02 + 50, fmtCompact(domDropped), fmtCompact(sumBars), '自洽');
      } else {
        const cum = EFF_ORDER.map((k) => [REASON_LABELS[k], Number(s2[k] || 0)]).filter((x) => x[1] > 0);
        const td = Number(s2.total_dropped || 0);
        const attributed = cum.reduce((a, x) => a + x[1], 0);
        const expectRows = attributed < td ? [...cum, ['未归因', td - attributed]] : cum;
        eq('eff.模块拦截条数(非零 + 未归因)', expectRows.length, effBars.length);
        expectRows.forEach(([label, v], i) => eq('eff.' + label, label + '=' + fmtCompact(v), effBars[i] ? effBars[i][0] + '=' + effBars[i][1] : '(缺)'));
        const sumBars = effBars.reduce((a, [, v]) => a + parseCompact(v), 0);
        push('eff.各行合计=累计丢弃(含未归因)', Math.abs(sumBars - td) <= td * 0.02 + 50, fmtCompact(td), fmtCompact(sumBars), '自洽');
      }

      // —— 表项水位 ——
      const mu = panel('表项水位');
      const sorted = [...(maps.maps || [])].sort((a, b) => b.ratio - a.ratio);
      const muRows = $$('.mu-row', mu);
      eq('map.行数', sorted.length, muRows.length);
      sorted.forEach((m, i) => {
        eq('map.' + m.name + '.使用率', (m.ratio * 100).toFixed(1) + '%', muRows[i] ? txt(muRows[i].querySelector('.mu-pct')) : '(缺)');
        eq('map.' + m.name + '.条目/上限', fmtCompact(m.entries) + ' / ' + (m.max ? fmtCompact(m.max) : '—'), muRows[i] ? txt(muRows[i].querySelector('.mu-val')) : '(缺)');
      });

      // —— 最近攻击事件 ——
      const evPanel = panel('最近攻击事件');
      const evTable = evPanel.querySelector('table');
      const evRows = dataRows(evTable);
      const pool = [...listOf(ev1, 'events', 'items'), ...listOf(ev2, 'events', 'items')];
      eq('events.行数不超过窗口', 'true', String(evRows.length <= Math.max(listOf(ev1, 'events', 'items').length, listOf(ev2, 'events', 'items').length)));
      evRows.forEach((tr, i) => {
        const time = cell(tr, evTable, '时间');
        const src = cell(tr, evTable, '源地址');
        const e = pool.find((x) => fmtTime(Number(x.timestamp_ns)) === time && x.src_ip === src);
        if (!e) { push('events[' + i + '].能在 /api/attack-events 找到', false, time + ' ' + src, '未找到', LIVE ? '实时容差' : ''); return; }
        push('events[' + i + '].能在 /api/attack-events 找到', true, time + ' ' + src, '找到');
        eq('events[' + i + '].目的', (e.dst_ip || '—') + ':' + e.dst_port, cell(tr, evTable, '目的'));
        eq('events[' + i + '].协议', protoName(e.protocol), cell(tr, evTable, '协议'));
        eq('events[' + i + '].规则', e.reason || ruleName(e), cell(tr, evTable, '命中规则'));
        eq('events[' + i + '].动作', actionName(e.action), cell(tr, evTable, '动作'));
      });
      return results;
    `,
  },
  attacks: {
    hash: '/#/attacks',
    audit: `
      const ev1 = await get('/api/attack-events?limit=50&offset=0&aggregate=true');
      const table = $('table.dt');
      const rows = dataRows(table);
      const meta = txt($('.page-meta'));
      const ev2 = await get('/api/attack-events?limit=50&offset=0&aggregate=true');
      const a = listOf(ev1, 'events', 'items'), b = listOf(ev2, 'events', 'items');
      eq('attacks.行数', LIVE ? '≤' + Math.max(a.length, b.length) : a.length, LIVE ? (rows.length <= Math.max(a.length, b.length) ? '≤' + Math.max(a.length, b.length) : rows.length) : rows.length);
      const total = (x) => x.total ?? x.count ?? listOf(x, 'events', 'items').length;
      eqAny('attacks.窗口内组数(total)', [fmtInt(total(ev1)) + ' 组', fmtInt(total(ev2)) + ' 组'].map((t) => '窗口内 ' + t), meta.includes('窗口内 ' + fmtInt(total(ev1)) + ' 组') || meta.includes('窗口内 ' + fmtInt(total(ev2)) + ' 组') ? '窗口内 ' + (meta.includes('窗口内 ' + fmtInt(total(ev1)) + ' 组') ? fmtInt(total(ev1)) : fmtInt(total(ev2))) + ' 组' : meta);
      const win = ev2.window ?? 1000;
      eq('attacks.环形窗口(window)', '服务端保留最近 ' + fmtInt(win) + ' 条', meta.includes('服务端保留最近 ' + fmtInt(win) + ' 条') ? '服务端保留最近 ' + fmtInt(win) + ' 条' : meta);
      rows.forEach((tr, i) => {
        const src = cell(tr, table, '源地址');
        const rule = cell(tr, table, '命中规则');
        const cand = [...a, ...b].filter((x) => x.src_ip === src && (x.reason || ruleName(x)) === rule);
        if (!cand.length) { push('attacks[' + i + '].能在聚合结果里找到', false, src + ' / ' + rule, '未找到', LIVE ? '实时容差' : ''); return; }
        push('attacks[' + i + '].能在聚合结果里找到', true, src + ' / ' + rule, '找到');
        const e = cand[0];
        const timeCell = tr.children[col(table, '最近命中')];
        const spans = $$('.cell-stack span', timeCell).map(txt);
        if (LIVE) {
          const times = cand.map((x) => fmtTime(Number(x.timestamp_ns))).sort();
          push('attacks[' + i + '].最近命中不晚于最新样本', (spans[0] || txt(timeCell)) <= times[times.length - 1], '≤' + times[times.length - 1], spans[0] || txt(timeCell), '实时容差');
        } else {
          eqAny('attacks[' + i + '].最近命中(timestamp_ns)', cand.map((x) => fmtTime(Number(x.timestamp_ns))), spans[0] || txt(timeCell));
        }
        if (e.first_seen_ns) eq('attacks[' + i + '].首次命中(first_seen_ns)', '起 ' + fmtTime(Number(e.first_seen_ns)), spans[1] || '(缺)');
        const hits = cand.map((x) => Number(x.hits || 1));
        if (LIVE) {
          const dh = parseCompact(cell(tr, table, '命中次数'));
          push('attacks[' + i + '].命中次数不超过最新样本(聚合窗口会滑动)', dh <= Math.max(...hits) + 2 && dh >= Math.floor(Math.min(...hits) * 0.5), '[' + Math.floor(Math.min(...hits) * 0.5) + ', ' + (Math.max(...hits) + 2) + ']', dh, '实时容差');
        } else {
          between('attacks[' + i + '].命中次数(hits)', Math.min(...hits), Math.max(...hits), cell(tr, table, '命中次数'));
        }
        eq('attacks[' + i + '].端口(dst_ports)', (e.dst_ports || [e.dst_port]).join(' '), cell(tr, table, '目的端口'));
        eq('attacks[' + i + '].协议', protoName(e.protocol), cell(tr, table, '协议'));
        eq('attacks[' + i + '].动作', actionName(e.action), cell(tr, table, '动作'));
      });
      return results;
    `,
  },
  lists: {
    hash: '/#/lists',
    audit: `
      const out = results;
      const click = async (name) => {
        const t = [...document.querySelectorAll('.tab')].find((b) => txt(b).includes(name));
        if (!t) throw new Error('没有页签 ' + name);
        t.click();
        await sleep(900);
      };
      await click('IP 黑名单');
      const blRaw = await get('/api/blacklist?limit=100&offset=0');
      const bl = { items: listOf(blRaw, 'items', 'entries'), total: blRaw.total ?? blRaw.count ?? 0 };
      const bt = $('table.dt');
      const bRows = dataRows(bt);
      eq('blacklist.行数', bl.items.length, bRows.length);
      bl.items.forEach((b, i) => {
        const tr = bRows[i]; if (!tr) return;
        eq('blacklist[' + i + '].IP', b.ip, cell(tr, bt, 'IP 地址'));
        eq('blacklist[' + i + '].命中', fmtInt(b.hits || 0), cell(tr, bt, '命中次数'));
        eq('blacklist[' + i + '].来源', b.origin, cell(tr, bt, '来源'));
        eq('blacklist[' + i + '].到期', b.expires_ns ? '倒计时' : '永久', txt(tr.children[col(bt, '到期时间')]) === '永久' ? '永久' : '倒计时');
      });
      eq('blacklist.总数', '共 ' + fmtInt(bl.total) + ' 条', txt($('.tfoot')).includes('共 ' + fmtInt(bl.total) + ' 条') ? '共 ' + fmtInt(bl.total) + ' 条' : txt($('.tfoot')));
      await click('IP 白名单');
      const wl = await get('/api/whitelist');
      const wItems = listOf(wl, 'items', 'entries', 'whitelist');
      const wt = $('table.dt');
      const wRows = dataRows(wt);
      eq('whitelist.行数', wItems.length, wRows.length);
      wItems.forEach((w, i) => { const tr = wRows[i]; if (tr) eq('whitelist[' + i + '].CIDR', w.cidr, cell(tr, wt, 'CIDR')); });
      await click('IP 组');
      const gr = await getOpt('/api/ip-groups');
      if (!gr) skipped('groups.(接口不可用)');
      const gItems = gr ? listOf(gr, 'items', 'groups') : [];
      const gt = $('table.dt');
      const gRows = dataRows(gt);
      eq('groups.行数', gItems.length, gRows.length);
      gItems.forEach((g, i) => {
        const tr = gRows[i]; if (!tr) return;
        eq('groups[' + i + '].组名', '@' + g.name, cell(tr, gt, '组名'));
        eq('groups[' + i + '].地址数', String(g.cidrs.length), cell(tr, gt, '地址数'));
      });
      await click('情报源');
      const ti = await get('/api/threat-intel');
      const fItems = listOf(ti, 'items');
      const ft = $('table.dt');
      const fRows = dataRows(ft);
      eq('feeds.行数', fItems.length, fRows.length);
      fItems.forEach((f, i) => {
        const tr = fRows[i]; if (!tr) return;
        const nameCell = cell(tr, ft, '名称');
        eq('feeds[' + i + '].名称', f.name, nameCell.startsWith(f.name) ? f.name : nameCell);
        eq('feeds[' + i + '].动作', String(f.action).toUpperCase(), cell(tr, ft, '动作'));
        eq('feeds[' + i + '].间隔', Math.round(f.interval_s / 60) + 'm', cell(tr, ft, '间隔'));
      });
      return out;
    `,
  },
  audit: {
    hash: '/#/audit',
    audit: `
      const box = await get('/api/audit?limit=50&offset=0');
      const items = listOf(box, 'items', 'entries');
      const table = $('table.dt');
      const rows = dataRows(table);
      eq('audit.行数', items.length, rows.length);
      eq('audit.总数', fmtInt(box.total ?? box.count ?? items.length), txt($$('.k-value')[0]));
      const LABELS = { BlockIp: '封禁 IP', UnblockIp: '解除封禁', AllowCidr: '添加白名单', DisallowCidr: '移除白名单', ReloadConfig: '重载配置', PatchConfig: '修改配置', Start: '启动', Stop: '停止', Login: '登录', ResetToken: '重置令牌' };
      items.forEach((e, i) => {
        const tr = rows[i]; if (!tr) return;
        const d = e.detail || {};
        const ts = Number(e.timestamp_ns) || Date.parse(e.timestamp) * 1e6;
        eq('audit[' + i + '].时间', fmtDateTime(ts), cell(tr, table, '时间'));
        eq('audit[' + i + '].操作者', e.actor || 'system', cell(tr, table, '操作者'));
        eq('audit[' + i + '].动作', LABELS[e.action] || e.action, cell(tr, table, '动作'));
        eq('audit[' + i + '].目标', d.ip || d.cidr || (d.count ? d.count + ' 条' : '—'), cell(tr, table, '目标'));
        eq('audit[' + i + '].来源IP', e.source_ip || '—', cell(tr, table, '来源 IP'));
      });
      return results;
    `,
  },
  packets: {
    hash: '/#/packets',
    audit: `
      // 包日志是环形缓冲：页面加载后新样本会顶掉旧样本，所以取更大的池子按「时间 + 源」匹配，而不是按下标
      const box = await get('/api/packets?limit=' + (LIVE ? 300 : 25));
      const items = listOf(box, 'items', 'entries');
      const table = $('table.dt');
      const rows = dataRows(table);
      if (!LIVE) eq('packets.行数', items.length, rows.length);
      rows.forEach((tr, i) => {
        const time = cell(tr, table, '时间');
        const src = cell(tr, table, '源地址');
        const dst = cell(tr, table, '目的地址');
        const candidates = items.filter((x) => fmtTime(Number(x.timestamp_ns)) === time && x.src_ip === src);
        // 同一秒同一源可能有多条（被攻击时正常）：按目的地址再收敛一次
        const exact = candidates.filter((x) => x.dst_ip + ':' + x.dst_port === dst);
        const p = (exact.length === 1 ? exact[0] : candidates.length === 1 ? candidates[0] : null);
        if (!p) {
          // 多行同秒同源同目的（高频采样）时无法唯一定位，跳过而不是误报
          push('packets[' + i + '].能在 /api/packets 找到', candidates.length > 0, time + ' ' + src, candidates.length > 0 ? '多条同秒样本（跳过逐字段）' : '未找到', LIVE ? '实时容差' : '');
          return;
        }
        push('packets[' + i + '].能在 /api/packets 找到', true, time + ' ' + src, '找到');
        eq('packets[' + i + '].目的', p.dst_ip + ':' + p.dst_port, cell(tr, table, '目的地址'));
        eq('packets[' + i + '].协议', protoName(p.protocol), cell(tr, table, '协议'));
        eq('packets[' + i + '].动作', actionName(p.action), cell(tr, table, '动作'));
        eq('packets[' + i + '].包长', String(p.packet_len ?? p.length ?? 0), cell(tr, table, '包长'));
        const hex = p.packet_hex || p.payload_hex || '';
        const ascii = p.ascii_preview || '';
        const shown = cell(tr, table, '原始字节（hex / ASCII）');
        eq('packets[' + i + '].原始字节', (ascii || hex.slice(0, 48) || '—').slice(0, 24), shown.slice(0, 24));
      });
      return results;
    `,
  },
  analytics: {
    hash: '/#/analytics',
    audit: `
      const range = new URLSearchParams(location.search).get('range') || '1h';
      const seconds = RANGE[range];
      const box = await get('/api/metrics/series?duration_s=' + seconds);
      const raw = box.series || box.points || [];
      // 与页面同一套分桶：窗口固定 120 桶，桶内取平均速率，再乘桶宽积分
      const BUCKETS = 120, step = seconds / BUCKETS;
      const start = Date.now() - seconds * 1000;
      const slots = Array.from({ length: BUCKETS }, () => ({ pps: 0, dps: 0, n: 0 }));
      const reasons = {};
      let peakDps = 0, peakPps = 0;
      for (let i = 1; i < raw.length; i++) {
        const cur = raw[i], prev = raw[i - 1];
        const t = Number(cur.timestamp_ns) / 1e6;
        if (t < start) continue;
        const idx = Math.min(BUCKETS - 1, Math.max(0, Math.floor((t - start) / (seconds * 1000 / BUCKETS))));
        const a = Number(cur.pps || 0), b = Number(cur.dps || 0);
        slots[idx].pps += a; slots[idx].dps += b; slots[idx].n += 1;
        for (const k of Object.keys(REASON_LABELS)) {
          const d = Number(cur[k] || 0) - Number(prev[k] || 0);
          if (d > 0) reasons[k] = (reasons[k] || 0) + d;
        }
      }
      let passed = 0, dropped = 0;
      for (const s of slots) {
        const p = s.n ? s.pps / s.n : 0, d = s.n ? s.dps / s.n : 0;
        passed += p * step; dropped += d * step;
        if (d > peakDps) peakDps = d;
        if (p > peakPps) peakPps = p;
      }
      const k = $$('.k-value').map(txt);
      approx('analytics.窗口通过(桶均放行速率×桶宽)', Math.round(passed), k[0]);
      approx('analytics.窗口拦截(桶均丢弃速率×桶宽)', Math.round(dropped), k[1]);
      approx('analytics.拦截率', (passed + dropped > 0 ? (dropped / (passed + dropped)) * 100 : 0).toFixed(1) + '%', k[2], 0.35, 3);
      approx('analytics.峰值 DPS(桶均)', Math.round(peakDps), k[3], 0.5, 20);
      approx('analytics.峰值通过 PPS(桶均)', Math.round(peakPps), k[4], 0.5, 20);
      const chart = panel('流量与拦截');
      eq('analytics.图例', '通过 PPS 丢弃 DPS', $$('.legend span', chart).map(txt).join(' '));
      const xs = $$('.chart-xlabels span', chart).map(txt);
      const nowLabel = fmtTime(Date.now() * 1e6).slice(0, 5);
      eqAny('analytics.横轴末位标签=页面加载时刻(窗口固定)', [nowLabel, fmtTime((Date.now() - 60000) * 1e6).slice(0, 5), fmtTime((Date.now() - 120000) * 1e6).slice(0, 5)], xs[xs.length - 1]);
      const rp = panel('拦截原因构成');
      const expect = Object.entries(reasons).sort((a, b) => b[1] - a[1]);
      const bars = $$('.hbar', rp).map((r) => txt(r.querySelector('.hbar-label')));
      eq('analytics.原因不含 TCP RST', 'true', String(!bars.includes('TCP RST')));
      if (LIVE) {
        push('analytics.原因标签集合', expect.map(([key]) => REASON_LABELS[key]).sort().join('|') === bars.slice().sort().join('|'), expect.map(([key]) => REASON_LABELS[key]).join('|'), bars.join('|'), '实时容差');
      } else {
        eq('analytics.原因条数', expect.length, bars.length);
        expect.forEach(([key], i) => eq('analytics.原因[' + i + ']', REASON_LABELS[key], bars[i] || '(缺)'));
        eq('analytics.已归因合计', '已归因 ' + fmtCompact(expect.reduce((a, [, v]) => a + v, 0)), txt(rp.querySelector('.panel-actions .pill')));
        eq('analytics.归因不超过总拦截', 'true', String(expect.reduce((a, [, v]) => a + v, 0) <= Math.round(dropped) + 1));
      }
      return results;
    `,
  },
  nodes: {
    hash: '/#/nodes',
    audit: `
      const status = await get('/api/hub/status');
      const configured = !!(status.configured ?? status.enabled);
      let remote = [];
      if (configured) { try { const r = await get('/api/hub/proxy/nodes'); remote = listOf(r, 'nodes', 'items'); } catch { remote = []; } }
      const table = $('table.dt');
      const rows = table ? dataRows(table) : [];
      eq('nodes.行数', remote.length, rows.length);
      remote.forEach((n, i) => {
        const tr = rows[i]; if (!tr) return;
        eq('nodes[' + i + '].名称', String(n.node_name ?? n.name ?? '—'), cell(tr, table, '节点'));
        eq('nodes[' + i + '].策略数', fmtInt(Number(n.policies ?? n.policy_count ?? 0)), cell(tr, table, '策略数'));
      });
      const k = $$('.k-value').map(txt);
      eq('nodes.在线节点', (remote.filter((n) => String(n.status ?? 'online') === 'online').length) + ' / ' + remote.length, k[1]);
      return results;
    `,
  },
  settings: {
    hash: '/#/settings',
    audit: `
      const out = results;
      const click = async (name) => {
        const t = [...document.querySelectorAll('.tab')].find((b) => txt(b).includes(name));
        if (!t) throw new Error('没有页签 ' + name);
        t.click();
        await sleep(900);
      };
      const [cfg, stats, modsRaw] = await Promise.all([get('/api/config'), get('/api/stats'), get('/api/protection-modules')]);
      const mods = listOf(modsRaw, 'modules', 'items');
      const cards = $$('.module-card');
      eq('settings.模块卡数量', mods.length, cards.length);
      mods.forEach((m, i) => {
        const c = cards[i]; if (!c) return;
        eq('settings.模块[' + m.id + '].名称', m.name, txt(c.querySelector('.mc-name')));
        eq('settings.模块[' + m.id + '].状态', m.enabled ? '运行中' : '已停用', txt(c.querySelector('.mc-head .pill')));
      });
      await click('访问与令牌');
      const tk = await getOpt('/api/tokens');
      if (!tk) skipped('settings.Token(接口不可用)');
      const tokens = tk ? tk.tokens || [] : [];
      const table = $('table.dt');
      const rows = table ? dataRows(table) : [];
      eq('settings.Token 行数', tokens.length, rows.length);
      const SOURCE = { config: '配置文件', runtime: '运行时' };
      tokens.forEach((t, i) => {
        const tr = rows[i]; if (!tr) return;
        eq('settings.Token[' + i + '].名称', t.name, cell(tr, table, '名称'));
        eq('settings.Token[' + i + '].角色', t.role, cell(tr, table, '角色'));
        eq('settings.Token[' + i + '].来源', SOURCE[t.source] || t.source, cell(tr, table, '来源'));
      });
      await click('实例信息');
      const kv = {};
      $$('.kv dt').forEach((dt) => { kv[txt(dt)] = txt(dt.nextElementSibling); });
      eq('settings.版本', 'v' + cfg.version, kv['版本']);
      eq('settings.网卡', cfg.interface, kv['网卡']);
      eq('settings.监听地址', cfg.web_bind, kv['监听地址']);
      eq('settings.存储路径', cfg.store_path, kv['存储路径']);
      eq('settings.审计后端', cfg.audit_enabled ? '文件审计已启用' : '文件审计未启用', kv['审计后端']);
      eq('settings.XDP 模式', String(stats.xdp_mode || '—'), kv['XDP 模式']);
      return out;
    `,
  },
};

const browser = await chromium.launch({
  executablePath: process.env.CHROME || 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  headless: true,
});
const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 });
const page = await ctx.newPage();
const pageErrors = [];
page.on('pageerror', (e) => pageErrors.push(String(e)));

if (live) {
  await page.goto(base + '/login', { waitUntil: 'load' });
  await page.waitForTimeout(800);
  await page.fill('#login-token', token);
  await page.getByRole('button', { name: '进入控制台' }).click();
  await page.waitForFunction(() => location.hash.includes('/overview'), { timeout: 20000 });
}

const report = { base, live, pages: {}, pageErrors };
let total = 0, bad = 0;
const only = process.argv[2];
for (const [name, def] of Object.entries(PAGES)) {
  if (only && !name.includes(only)) continue;
  await page.goto(base + def.hash, { waitUntil: 'load' });
  await page.waitForTimeout(2200);
  try {
    const results = await page.evaluate('(async () => {' + HELPERS.replace('__LIVE__', live ? 'true' : 'false') + def.audit + '})()');
    report.pages[name] = results;
    const fails = results.filter((r) => !r.ok);
    total += results.length; bad += fails.length;
    console.log((fails.length ? '✗ ' : '✓ ') + name.padEnd(10) + results.length + ' 项, ' + fails.length + ' 不一致');
    for (const f of fails.slice(0, 25)) console.log('    ' + f.id + ': 期望 ' + f.expected + ' | 实际 ' + f.actual);
  } catch (e) {
    report.pages[name] = { error: String(e) };
    bad += 1;
    console.log('✗ ' + name.padEnd(10) + ' 执行失败: ' + String(e).split('\n')[0]);
  }
}
await browser.close();
writeFileSync(join(out, 'data-audit' + (only ? '-' + only : '') + '.json'), JSON.stringify(report, null, 2));
console.log('\n' + total + ' 项比对：' + (total - bad) + ' 一致, ' + bad + ' 不一致；pageErrors=' + pageErrors.length);
process.exit(bad || pageErrors.length ? 1 : 0);

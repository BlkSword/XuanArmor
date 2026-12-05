import { createRouter, createWebHashHistory, type RouteRecordRaw } from 'vue-router'
import OverviewView from '../views/OverviewView.vue'

// Hash history keeps the whole console inside a single embedded HTML file.
//
// 信息架构 v3（2026-11-28）：导航按"要完成的任务"分组，而不是按产品名。
//   指挥（看态势）→ 调查（查证据）→ 拦截（改判定）→ 平台（运维）
// 每页内部用标签页承载同类对象，页面骨架统一：
//   标题行 + 标签页 + 工具条 + 批量条 + 表格 + 详情面板
export const navGroups: { label: string; items: { path: string; label: string; glyph: string }[] }[] = [
  {
    label: '指挥',
    items: [{ path: '/overview', label: '总览', glyph: '◧' }],
  },
  {
    label: '调查',
    items: [
      { path: '/analytics', label: '分析', glyph: '◔' },
      { path: '/attacks', label: '攻击事件', glyph: '⚑' },
      { path: '/packets', label: '包日志', glyph: '≡' },
      { path: '/audit', label: '审计日志', glyph: '▤' },
    ],
  },
  {
    label: '拦截',
    items: [
      { path: '/lists', label: '名单', glyph: '⇄' },
      { path: '/rules', label: '规则', glyph: '⌁' },
      { path: '/orchestrate', label: '防护项目', glyph: '◈' },
    ],
  },
  {
    label: '平台',
    items: [
      { path: '/nodes', label: '节点', glyph: '⛓' },
      { path: '/settings', label: '设置', glyph: '⚙' },
    ],
  },
]

const routes: RouteRecordRaw[] = [
  { path: '/', redirect: '/overview' },
  { path: '/overview', component: OverviewView, meta: { title: '总览', sub: '实时态势与待办' } },
  { path: '/analytics', component: () => import('../views/AnalyticsView.vue'), meta: { title: '分析', sub: '趋势回看与构成分析' } },
  { path: '/attacks', component: () => import('../views/AttacksView.vue'), meta: { title: '攻击事件', sub: 'DROP / PASS 事件明细' } },
  { path: '/packets', component: () => import('../views/PacketsView.vue'), meta: { title: '包日志', sub: 'RingBuf 采样数据包' } },
  { path: '/audit', component: () => import('../views/AuditView.vue'), meta: { title: '审计日志', sub: '控制面操作记录' } },
  { path: '/lists', component: () => import('../views/ListsView.vue'), meta: { title: '名单', sub: '谁不能进：黑名单 / 白名单 / 地域与 ASN' } },
  { path: '/rules', component: () => import('../views/RulesView.vue'), meta: { title: '规则', sub: '什么条件下不能进：端口 ACL / L7 指纹' } },
  { path: '/orchestrate', component: () => import('../views/OrchestrateView.vue'), meta: { title: '防护项目', sub: '在哪个目标上启用哪些模块' } },
  { path: '/nodes', component: () => import('../views/NodesView.vue'), meta: { title: '节点', sub: 'Hub 节点与规则包同步' } },
  { path: '/settings', component: () => import('../views/SettingsView.vue'), meta: { title: '设置', sub: '运行参数与告警' } },
  { path: '/login', component: () => import('../views/LoginView.vue'), meta: { title: '登录', public: true } },
  // 旧 IA 路径重定向（v0.5.x 时代的书签与文档链接继续可用）
  { path: '/access', redirect: '/lists' },
  { path: '/geoip', redirect: '/lists' },
  { path: '/l7', redirect: '/rules' },
  { path: '/modules', redirect: '/settings?tab=guard' },
  { path: '/projects', redirect: '/orchestrate' },
  { path: '/hub', redirect: '/nodes' },
]

export const router = createRouter({ history: createWebHashHistory(), routes })

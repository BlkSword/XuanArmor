<script setup lang="ts">
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import { cycleTheme, danger, isReadonly, lastOkAt, linkDown, logout, refresh, resolvedTheme, store, updateInfo } from '../stores/app'
import { navGroups } from '../router'
import { fmtPercent } from '../utils/format'

const props = defineProps<{ scrolled?: boolean }>()
const emit = defineEmits<{ (e: 'toggle-sidebar'): void }>()
const route = useRoute()

const groupLabel = computed(() => navGroups.find((g) => g.items.some((i) => i.path === route.path))?.label || '控制台')
const title = computed(() => (route.meta.title as string) || 'XuanArmor')
const themeLabel = computed(() => (store.theme === 'system' ? '跟随系统' : store.theme === 'light' ? '浅色' : '深色'))
const online = computed(() => !!store.stats)

/** XDP 挂载状态：未挂载是事故（红），generic 是性能警告（琥珀），native 才算健康。 */
const xdp = computed(() => {
  const s = store.stats
  if (!s) return { label: '连接中', tone: '' }
  if (s.xdp_attached === false) return { label: 'XDP 未挂载', tone: 'danger' }
  const mode = String(s.xdp_mode || '')
  if (mode === 'native') return { label: 'XDP native', tone: 'ok' }
  if (mode === 'generic') return { label: 'XDP generic', tone: 'warn' }
  return { label: 'XDP —', tone: '' }
})
/** 当前拦截率：没有流量时不显示（0% 没有信息量）。 */
const dropRate = computed(() => {
  const s = store.stats
  if (!s || !s.current_pps) return ''
  return fmtPercent(s.current_dps / s.current_pps)
})

/** 断链时展示"数据停留在多久之前"，避免把旧数据当成当前状态。 */
const staleFor = computed(() => {
  if (!lastOkAt.value) return ''
  const sec = Math.max(1, Math.round((Date.now() - lastOkAt.value) / 1000))
  return sec < 60 ? sec + 's 前' : Math.round(sec / 60) + 'm 前'
})

async function onLogout() {
  await logout()
}
function openRelease() {
  const url = updateInfo.value?.url
  if (url) window.open(url, '_blank')
}
</script>

<template>
  <header class="topbar" :class="{ scrolled: props.scrolled }">
    <span class="threat-line"></span>
    <button class="icon-btn menu-btn" type="button" aria-label="打开导航" @click="emit('toggle-sidebar')">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M4 6h16M4 12h16M4 18h16" /></svg>
    </button>
    <div class="crumb">
      <span class="crumb-group">{{ groupLabel }}</span>
      <span class="crumb-sep">/</span>
      <span class="crumb-title">{{ title }}</span>
    </div>

    <div class="tb-chips">
      <span class="pill" :class="xdp.tone" title="XDP 挂载模式">{{ xdp.label }}</span>
      <span v-if="danger > 0" class="pill" :class="danger >= 3 ? 'danger' : 'warn'" title="系统危险信号等级">危险等级 L{{ danger }}</span>
      <span v-if="dropRate" class="pill no-dot hide-md" title="当前窗口拦截率"><span class="mono">{{ dropRate }}</span>&nbsp;拦截率</span>
      <span
        v-if="linkDown"
        class="pill danger"
        :title="'无法连接后端：数据停留在 ' + staleFor + '，页面上的数字不是当前值'"
      >连接中断 · 数据 {{ staleFor }}</span>
      <span v-if="isReadonly" class="pill warn" title="只读令牌：可查看全部数据，写操作会被服务端拒绝（403）">只读</span>
      <button
        v-if="updateInfo.available"
        type="button"
        class="pill danger"
        :title="'发现新版本 v' + updateInfo.latest + '，查看发布说明'"
        @click="openRelease"
      >可升级 v{{ updateInfo.latest }}</button>
      <span class="tb-sep"></span>
      <button class="icon-btn" type="button" title="刷新（R）" aria-label="刷新" @click="refresh(true)">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 11-2.64-6.36M21 3v6h-6" /></svg>
      </button>
      <button class="icon-btn" type="button" :title="'切换主题（当前：' + themeLabel + '）'" aria-label="切换主题" @click="cycleTheme()">
        <svg v-if="resolvedTheme === 'dark'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M12 4v2M12 18v2M4 12h2M18 12h2M6.3 6.3l1.4 1.4M16.3 16.3l1.4 1.4M6.3 17.7l1.4-1.4M16.3 7.7l1.4-1.4M12 8a4 4 0 100 8 4 4 0 000-8z" /></svg>
        <svg v-else viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3a9 9 0 109 9 7 7 0 01-9-9z" /></svg>
      </button>
      <button v-if="online" class="icon-btn" type="button" title="退出登录" aria-label="退出登录" @click="onLogout()">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4M16 17l5-5-5-5M21 12H9" /></svg>
      </button>
    </div>
  </header>
</template>

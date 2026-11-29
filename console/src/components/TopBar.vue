<script setup lang="ts">
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import { cycleTheme, isReadonly, refresh, store, openSearch, logout, updateInfo, linkDown, lastOkAt } from '../stores/app'
import { navGroups } from '../router'

const emit = defineEmits<{ (e: 'toggle-sidebar'): void }>()
const route = useRoute()

const groupLabel = computed(() => navGroups.find((g) => g.items.some((i) => i.path === route.path))?.label || '控制台')
const title = computed(() => (route.meta.title as string) || 'XuanArmor')

const themeLabel = computed(() => (store.theme === 'system' ? '跟随系统' : store.theme === 'light' ? '浅色' : '深色'))
const online = computed(() => !!store.stats)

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
  <header class="topbar">
    <button class="icon-btn" style="display: none" @click="emit('toggle-sidebar')">菜单</button>
    <div class="crumb">
      <span class="crumb-group">{{ groupLabel }}</span>
      <span class="crumb-sep">/</span>
      <span class="crumb-title">{{ title }}</span>
    </div>
    <div class="spacer"></div>
    <button type="button" class="search" title="搜索 IP、规则、事件（Ctrl K）" @click="openSearch()">
      <span aria-hidden="true">⌕</span>
      <span>搜索 IP、规则、事件…</span>
      <kbd>Ctrl K</kbd>
    </button>
    <span
      v-if="linkDown"
      class="state danger"
      :title="'无法连接后端：数据停留在 ' + staleFor + '，页面上的数字不是实时值'"
    >
      <span class="dot danger pulse"></span>连接中断 · 数据 {{ staleFor }}
    </span>
    <span v-if="isReadonly" class="state warn" title="只读令牌：可查看全部数据，写操作会被服务端拒绝（403）">
      <span class="dot warn"></span>只读
    </span>
    <button
      v-if="updateInfo.available"
      type="button"
      class="state danger"
      :title="`发现新版本 v${updateInfo.latest}，查看发布说明`"
      @click="openRelease"
    >
      <span class="dot danger"></span>可升级
    </button>
    <span class="topbar-divider"></span>
    <button class="icon-btn" toggles="refresh" title="刷新（R）" @click="refresh(true)">刷新</button>
    <button class="icon-btn" title="切换主题" @click="cycleTheme()">{{ themeLabel }}</button>
    <button v-if="online" class="icon-btn" title="退出登录" @click="onLogout()">退出</button>
  </header>
</template>

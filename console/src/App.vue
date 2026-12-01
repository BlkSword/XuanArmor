<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import SideNav from './components/SideNav.vue'
import TopBar from './components/TopBar.vue'
import SlideDrawer from './components/SlideDrawer.vue'
import ModalDialog from './components/ModalDialog.vue'
import CommandPalette from './components/CommandPalette.vue'
import ToastHost from './components/ToastHost.vue'
import { checkUpdate, commandOpen, initTheme, pushLiveAudit, refresh, setRole, store } from './stores/app'
import { api, normalizeAudit } from './api/client'
import { closeDrawer, drawer } from './stores/ui'
import { useRoute, useRouter } from 'vue-router'

const sidebarOpen = ref(false)
const ready = ref(!location.protocol.startsWith('http'))
const router = useRouter()
const route = useRoute()
const isLogin = computed(() => route.path === '/login')

// 切页时关掉对象详情抽屉：否则抽屉会盖住新页面的工具条与按钮（wiring 里真实踩到过）。
watch(() => route.path, () => {
  if (drawer.open) closeDrawer()
})

let es: EventSource | undefined

/** g 前缀跳页：g o 总览 / g a 分析 / g e 事件 / g p 包日志 / g u 审计 / g l 名单 / g r 规则 / g n 编排 / g s 设置 */
const GOTO: Record<string, string> = {
  o: '/overview', a: '/analytics', e: '/attacks', p: '/packets', u: '/audit',
  l: '/lists', r: '/rules', n: '/orchestrate', s: '/settings',
}
let gPressedAt = 0

function onKey(e: KeyboardEvent) {
  const target = e.target as HTMLElement
  const typing = target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.isContentEditable)
  if (!typing && !e.ctrlKey && !e.metaKey && !e.altKey) {
    const now = Date.now()
    if (e.key.toLowerCase() === 'g') {
      gPressedAt = now
      return
    }
    if (now - gPressedAt < 900) {
      const dest = GOTO[e.key.toLowerCase()]
      gPressedAt = 0
      if (dest) {
        e.preventDefault()
        router.push(dest)
        return
      }
    }
  }
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault()
    commandOpen.value = true
  } else if (e.key === 'Escape') {
    commandOpen.value = false
  } else if (!typing && e.key === '/') {
    e.preventDefault()
    commandOpen.value = true
  } else if (!typing && e.key.toLowerCase() === 'r' && !e.ctrlKey && !e.metaKey) {
    refresh(true)
  }
}

async function bootstrapAuth() {
  if (!location.protocol.startsWith('http')) { ready.value = true; return }
  try {
    // v0.5.0：/api/auth/check 返回 JSON 角色（admin / readonly），未认证返回 null。
    const role = await api.authCheck()
    const hash = location.hash || '#/'
    if (role) {
      setRole(role)
      if (hash === '#/' || hash.startsWith('#/login')) router.replace('/overview')
    } else if (!hash.startsWith('#/login')) {
      router.replace('/login')
    }
  } catch { /* static preview / demo mode */ }
  ready.value = true
  refresh()
}

// 审计 SSE：断线后按 3s→30s 退避重连（此前 onerror 直接关闭，网络抖动后实时流永久失效）。
let sseRetryTimer: number | undefined
let sseRetryDelay = 3000
function connectAuditStream() {
  try {
    es = new EventSource('/api/audit/stream')
    es.onopen = () => { sseRetryDelay = 3000 }
    es.addEventListener('audit', (event) => {
      try {
        const raw = JSON.parse((event as MessageEvent).data)
        const [entry] = normalizeAudit([raw])
        if (entry) pushLiveAudit(entry)
      } catch { /* 忽略单条坏消息，保持连接 */ }
    })
    es.onerror = () => {
      es?.close()
      es = undefined
      if (sseRetryTimer) window.clearTimeout(sseRetryTimer)
      sseRetryTimer = window.setTimeout(() => {
        sseRetryTimer = undefined
        connectAuditStream()
      }, sseRetryDelay)
      sseRetryDelay = Math.min(sseRetryDelay * 2, 30000)
    }
  } catch { /* demo mode */ }
}

const onSaved = () => refresh(true)
let updateTimer: number | undefined

/**
 * 自适应刷新间隔（v0.5.7）。
 *
 * 固定 3s 轮询在空闲机器上纯属空转（数据几乎不变），而在被攻击时 3s 又偏慢。
 * 按当前 DROP 速率与危险等级分三档；页面隐藏时直接停轮询（visibilitychange 恢复并立即刷新）。
 */
function pollInterval(): number {
  if (document.hidden) return 0
  const s = store.stats as Record<string, number> | null
  const dps = Number(s?.current_dps || 0)
  const danger = Number(s?.danger_level || 0)
  if (danger > 0 || dps >= 200) return 1500   // 正在被打：接近实时
  if (dps > 0 || Number(s?.current_pps || 0) > 50) return 3000 // 有流量：常规
  return 10_000                               // 空闲：降到 10s
}

/** 递归 setTimeout 而非 setInterval：每轮按最新数据重新决定下一次间隔。 */
let pollTimer: number | undefined
function schedulePoll(delay = pollInterval()) {
  if (pollTimer) window.clearTimeout(pollTimer)
  if (!delay) { pollTimer = undefined; return }
  pollTimer = window.setTimeout(async () => {
    await refresh()
    schedulePoll()
  }, delay)
}
function onVisibilityChange() {
  if (document.hidden) {
    if (pollTimer) window.clearTimeout(pollTimer)
    pollTimer = undefined
    return
  }
  // 回到前台：立刻拉一次，再恢复自适应节奏
  refresh().finally(() => schedulePoll())
}

onMounted(() => {
  checkUpdate()
  updateTimer = window.setInterval(checkUpdate, 30 * 60 * 1000)
  initTheme()
  bootstrapAuth()
  schedulePoll()
  document.addEventListener('visibilitychange', onVisibilityChange)
  window.addEventListener('keydown', onKey)
  window.addEventListener('xuanarmor:saved', onSaved)
  // Live audit stream is only useful when the console is served by XuanArmor.
  if (location.protocol.startsWith('http')) connectAuditStream()
})
onBeforeUnmount(() => {
  if (pollTimer) window.clearTimeout(pollTimer)
  document.removeEventListener('visibilitychange', onVisibilityChange)
  if (updateTimer) clearInterval(updateTimer)
  if (sseRetryTimer) window.clearTimeout(sseRetryTimer)
  es?.close()
  window.removeEventListener('keydown', onKey)
  window.removeEventListener('xuanarmor:saved', onSaved)
})
</script>

<template>
  <div v-if="!ready" class="login-page">
    <div class="muted">正在验证访问令牌…</div>
  </div>
  <router-view v-else-if="isLogin" />
  <div v-else class="app-shell">
    <SideNav :open="sidebarOpen" @navigate="sidebarOpen = false" />
    <div class="main">
      <TopBar @toggle-sidebar="sidebarOpen = !sidebarOpen" />
      <main class="content">
        <router-view v-slot="{ Component }">
          <transition name="fade" mode="out-in">
            <component :is="Component" />
          </transition>
        </router-view>
      </main>
    </div>
  </div>
  <SlideDrawer />
  <ModalDialog />
  <CommandPalette />
  <ToastHost />
</template>

<style>
.fade-enter-active, .fade-leave-active { transition: opacity 0.12s ease; }
.fade-enter-from, .fade-leave-to { opacity: 0; }
</style>

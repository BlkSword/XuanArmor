<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import SideNav from './components/SideNav.vue'
import TopBar from './components/TopBar.vue'
import SlideDrawer from './components/SlideDrawer.vue'
import ModalDialog from './components/ModalDialog.vue'
import CommandPalette from './components/CommandPalette.vue'
import ToastHost from './components/ToastHost.vue'
import { checkUpdate, commandOpen, danger, initTheme, pushLiveAudit, refresh, setRole, store } from './stores/app'
import BrandLogo from './components/BrandLogo.vue'
import { api, normalizeAudit } from './api/client'
import { closeDrawer, drawer } from './stores/ui'
import { useRoute, useRouter } from 'vue-router'

const sidebarOpen = ref(false)
const ready = ref(!location.protocol.startsWith('http'))
/** 内容区滚动后给顶栏加一层阴影（深度提示，不抢注意力） */
const scrolled = ref(false)
function onScroll(e: Event) {
  scrolled.value = (e.target as HTMLElement).scrollTop > 6
}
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
    if (authed) refresh(true)
  }
}

/** 已确认认证（静态预览视为已认证）。未认证时不拉业务数据、不开轮询，登录页零业务请求。 */
let authed = false

async function bootstrapAuth() {
  // 静态预览（file://，走 mock 数据）：没有认证可查，但仍然要立刻拉一次数据，
  // 否则首屏会空到第一次轮询（空闲时 10s）才出数字。
  if (!location.protocol.startsWith('http')) {
    authed = true
    ready.value = true
    refresh()
    schedulePoll()
    return
  }
  let role: Awaited<ReturnType<typeof api.authCheck>> = null
  try {
    // v0.5.0：/api/auth/check 返回 JSON 角色（admin / readonly），未认证返回 null。
    role = await api.authCheck()
  } catch { /* static preview / demo mode */ }
  authed = !!role
  if (role) setRole(role)

  const hash = location.hash || '#/'
  const onLoginHash = hash.startsWith('#/login')
  if (authed) {
    if (hash === '#/' || onLoginHash) await router.replace('/overview')
  } else if (!onLoginHash) {
    // 未认证：**先**等路由落回登录页，再解除 boot 占位。否则 ready 先变 true 会让
    // 总览闪挂一帧，并发出 7 个必然 401 的请求（控制台满屏错误、服务端白挨一轮限流）。
    await router.replace('/login')
  }
  ready.value = true
  if (!authed) return
  refresh()
  // 已认证且直接落在控制台页面时（hash 没变化、不会触发路由 watch），这里补一次连接
  ensureAuditStream()
  schedulePoll()
  checkUpdate()
  updateTimer = window.setInterval(checkUpdate, 30 * 60 * 1000)
}

// 审计 SSE：断线后按 3s→30s 退避重连（此前 onerror 直接关闭，网络抖动后实时流永久失效）。
// 只在已登录（非 /login）时连接：未登录时 /api/audit/stream 必然 401，
// 既刷控制台错误，也会让登录页误显示「实时」状态。
let sseRetryTimer: number | undefined
let sseRetryDelay = 3000
let sseOpen = false
function closeAuditStream() {
  if (sseRetryTimer) { window.clearTimeout(sseRetryTimer); sseRetryTimer = undefined }
  es?.close()
  es = undefined
  sseOpen = false
}
function ensureAuditStream() {
  if (!location.protocol.startsWith('http')) return
  if (route.path === '/login' || !ready.value) return
  if (sseOpen) return
  sseOpen = true
  connectAuditStream()
}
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
        if (!sseOpen) return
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
/** 停止轮询（退出登录 / 停在登录页时调用；否则会以未认证身份每 10s 发一轮 401）。 */
function stopPoll() {
  if (pollTimer) window.clearTimeout(pollTimer)
  pollTimer = undefined
}
function schedulePoll(delay = pollInterval()) {
  if (pollTimer) window.clearTimeout(pollTimer)
  if (!authed || !delay) { pollTimer = undefined; return }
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
  if (!authed) return
  refresh().finally(() => schedulePoll())
}

onMounted(() => {
  initTheme()
  // 认证结果出来之前不发任何业务请求：登录页只做 authCheck，轮询/SSE/版本检测都在
  // 认证通过后由 bootstrapAuth 启动（登录页刷 401 的错误此前会塞满控制台）。
  bootstrapAuth()
  document.addEventListener('visibilitychange', onVisibilityChange)
  window.addEventListener('keydown', onKey)
  window.addEventListener('xuanarmor:saved', onSaved)
})
// 路由变化：登录页停轮询 + 断开实时流，进入控制台再建立（退出登录后不再 401 重试）
watch(() => route.path, (path) => {
  if (path === '/login') {
    authed = false
    stopPoll()
    closeAuditStream()
    return
  }
  if (authed) {
    ensureAuditStream()
    schedulePoll()
  }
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
  <!-- logo 渐变：全文档共享一组 id，BrandLogo / 登录页 / 态势卡都引用它们 -->
  <svg width="0" height="0" style="position: absolute" aria-hidden="true" focusable="false">
    <defs>
      <linearGradient id="xaHex" x1="58" y1="20" x2="198" y2="238" gradientUnits="userSpaceOnUse">
        <stop offset="0" stop-color="#0B1C33" /><stop offset="0.55" stop-color="#0C2B4A" /><stop offset="1" stop-color="#081426" />
      </linearGradient>
      <linearGradient id="xaEdge" x1="58" y1="22" x2="200" y2="234" gradientUnits="userSpaceOnUse">
        <stop offset="0" stop-color="#67E8F9" /><stop offset="0.5" stop-color="#38BDF8" /><stop offset="1" stop-color="#2563EB" />
      </linearGradient>
      <linearGradient id="xaBladeA" x1="64" y1="64" x2="192" y2="192" gradientUnits="userSpaceOnUse">
        <stop offset="0" stop-color="#E0F7FF" /><stop offset="0.5" stop-color="#7DD3FC" /><stop offset="1" stop-color="#38BDF8" />
      </linearGradient>
      <linearGradient id="xaBladeB" x1="192" y1="64" x2="64" y2="192" gradientUnits="userSpaceOnUse">
        <stop offset="0" stop-color="#38BDF8" /><stop offset="0.55" stop-color="#2563EB" /><stop offset="1" stop-color="#1D4ED8" />
      </linearGradient>
      <radialGradient id="xaGlow" cx="0.5" cy="0.42" r="0.55">
        <stop offset="0" stop-color="#67E8F9" stop-opacity="0.30" /><stop offset="1" stop-color="#67E8F9" stop-opacity="0" />
      </radialGradient>
    </defs>
  </svg>

  <div v-if="!ready" class="login-page">
    <div class="boot">
      <BrandLogo :size="56" />
      <div class="muted">正在验证访问令牌…</div>
    </div>
  </div>
  <router-view v-else-if="isLogin" />
  <div v-else class="app-shell" :class="{ threat: danger > 0 }">
    <div v-if="sidebarOpen" class="side-scrim" @click="sidebarOpen = false"></div>
    <SideNav :open="sidebarOpen" @navigate="sidebarOpen = false" />
    <div class="main">
      <TopBar :scrolled="scrolled" @toggle-sidebar="sidebarOpen = !sidebarOpen" />
      <main class="content" @scroll.passive="onScroll">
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
.fade-enter-active, .fade-leave-active { transition: opacity var(--dur-1) var(--ease-out); }
.fade-enter-from, .fade-leave-to { opacity: 0; }
.boot { display: flex; flex-direction: column; align-items: center; gap: 16px; font-size: 12.5px; animation: xa-fade var(--dur-3) var(--ease-out) both; }
.side-scrim { position: fixed; inset: 0; z-index: 25; background: var(--scrim); }
</style>

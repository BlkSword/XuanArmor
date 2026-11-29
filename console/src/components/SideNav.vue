<script setup lang="ts">
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import { navGroups } from '../router'
import { store } from '../stores/app'
import { fmtCompact } from '../utils/format'

const appVersion = __APP_VERSION__

const props = defineProps<{ open: boolean }>()
const emit = defineEmits<{ (e: 'navigate'): void }>()
const route = useRoute()
const active = computed(() => route.path)

/** 每个导航项的线性图标（lucide 风格单路径，stroke 绘制）。 */
const ICONS: Record<string, string> = {
  '/overview': 'M3 3h7v7H3zM14 3h7v7h-7zM14 14h7v7h-7zM3 14h7v7H3z',
  '/analytics': 'M3 3v18h18M7 14l3.5-4 3 3L20 6',
  '/attacks': 'M13 2 4 14h6l-1 8 9-12h-6z',
  '/packets': 'M12 2 2 7l10 5 10-5zM2 17l10 5 10-5M2 12l10 5 10-5',
  '/audit': 'M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01',
  '/lists': 'M12 2l8 3v6c0 5-3.5 8.5-8 11-4.5-2.5-8-6-8-11V5z',
  '/rules': 'M4 6h16M4 12h10M4 18h6M16 12l3 3-3 3',
  '/orchestrate': 'M4 4h6v6H4zM14 4h6v6h-6zM9 14h6v6H9zM10 7h4M12 10v4',
  '/nodes': 'M5 12h14M12 5v14M9 3h6M9 21h6M3 9v6M21 9v6',
  '/settings': 'M12 15a3 3 0 100-6 3 3 0 000 6zM19.4 15a1.7 1.7 0 00.3 1.9l.1.1a2 2 0 11-2.8 2.8l-.1-.1a1.7 1.7 0 00-2.9 1.2 2 2 0 11-4 0 1.7 1.7 0 00-2.9-1.2l-.1.1a2 2 0 11-2.8-2.8l.1-.1A1.7 1.7 0 004 15a2 2 0 110-4 1.7 1.7 0 001.2-2.9l-.1-.1a2 2 0 112.8-2.8l.1.1A1.7 1.7 0 0011 4a2 2 0 114 0 1.7 1.7 0 002.9 1.2l.1-.1a2 2 0 112.8 2.8l-.1.1A1.7 1.7 0 0020 11a2 2 0 110 4z',
}
const iconFor = (path: string) => ICONS[path] || 'M12 12h.01'

const xdpLabel = computed(() => {
  const mode = String(store.stats?.xdp_mode || '')
  if (store.stats?.xdp_attached === false) return 'XDP 未挂载'
  return mode === 'native' ? 'XDP native' : mode === 'generic' ? 'XDP generic' : '连接中'
})

const attackBadge = computed(() => {
  const dps = store.stats?.current_dps || 0
  if (!dps) return ''
  const c = fmtCompact(dps)
  return c.value + c.unit
})
</script>

<template>
  <aside class="sidebar" :class="{ open: props.open }">
    <div class="brand">
      <div class="brand-mark" aria-hidden="true">
        <svg viewBox="0 0 24 24" aria-hidden="true">
          <path d="M12 1.6 21.6 7.2v9.6L12 22.4 2.4 16.8V7.2Z" fill="currentColor" />
          <path d="M12 1.6 21.6 7.2v9.6L12 22.4 2.4 16.8V7.2Z" fill="none"
                stroke="rgba(255,255,255,0.35)" stroke-width="0.7" />
          <path d="M5.2 7.6 8.4 6.1l10.4 10.3-3.2 1.5Z" fill="rgba(255,255,255,0.95)" />
          <path d="M18.8 7.6 15.6 6.1 5.2 16.4l3.2 1.5Z" fill="rgba(255,255,255,0.55)" />
          <circle cx="12" cy="12" r="1.5" fill="#0A1E36" stroke="rgba(255,255,255,0.9)" stroke-width="0.6" />
        </svg>
      </div>
      <div class="brand-name">XuanArmor</div>
    </div>
    <div class="side-scroll">
      <div v-for="g in navGroups" :key="g.label" class="nav-group">
        <div class="nav-group-label">{{ g.label }}</div>
        <router-link
          v-for="item in g.items"
          :key="item.path"
          :to="item.path"
          class="nav-item"
          :class="{ active: active === item.path }"
          @click="emit('navigate')"
        >
          <svg class="nav-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"
               stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path :d="iconFor(item.path)" />
          </svg>
          <span class="nav-label">{{ item.label }}</span>
          <span v-if="item.path === '/attacks' && attackBadge" class="nav-badge">{{ attackBadge }}</span>
        </router-link>
      </div>
    </div>
    <div class="side-foot">
      <div class="side-status">
        <span class="dot" :class="store.stats?.xdp_attached === false ? 'danger' : 'ok'"></span>
        <span class="mono">{{ xdpLabel }}</span>
        <span class="side-ver mono">v{{ appVersion }}</span>
      </div>
    </div>
  </aside>
</template>

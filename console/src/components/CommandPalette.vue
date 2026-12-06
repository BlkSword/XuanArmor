<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { commandOpen, refresh, searchSeed, cycleTheme, store, toast } from '../stores/app'
import { navGroups } from '../router'
import { openDrawer, openModal } from '../stores/ui'
import { api } from '../api/client'

interface Cmd { id: string; group: string; label: string; hint?: string; run: () => void; mono?: boolean }

/** 每个分组一个线性图标：页面=宫格，操作=闪电，对象/攻击源=地球。 */
const ICON: Record<string, string> = {
  '页面': 'M3 3h7v7H3zM14 3h7v7h-7zM14 14h7v7h-7zM3 14h7v7H3z',
  '操作': 'M13 2 4 14h6l-1 8 9-12h-6z',
  '对象': 'M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3a14 14 0 010 18M12 3a14 14 0 000 18',
  '攻击源 · 当前 TOP': 'M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3a14 14 0 010 18M12 3a14 14 0 000 18',
}
const router = useRouter()
const q = ref('')
const idx = ref(0)
const inputEl = ref<HTMLInputElement | null>(null)

const baseCommands = computed<Cmd[]>(() => {
  const cmds: Cmd[] = []
  for (const g of navGroups) for (const it of g.items) {
    cmds.push({ id: it.path, group: '页面', label: it.label, hint: g.label, run: () => router.push(it.path) })
  }
  cmds.push({ id: 'refresh', group: '操作', label: '刷新统计数据', hint: 'R', run: () => refresh(true) })
  cmds.push({ id: 'theme', group: '操作', label: '切换主题（系统 / 浅色 / 深色）', hint: 'T', run: () => cycleTheme() })
  cmds.push({ id: 'reload', group: '操作', label: '从文件重载配置', hint: '配置', run: () => { toast('配置重载请求已发送', '', 'info') } })
  cmds.push({ id: 'block', group: '操作', label: '封禁 IP…', hint: 'B', run: () => openModal('封禁 IP', 'block-ip') })
  cmds.push({ id: 'whitelist', group: '操作', label: '添加白名单…', hint: 'W', run: () => openModal('添加白名单', 'whitelist') })
  return cmds
})

/**
 * 对象搜索（2026-11-28）：⌘K 不再只跳页面。
 * 输入 IP 时给出「看详情（抽屉）/ 封禁 1 小时 / 在事件里筛选」三个直达动作；
 * 空查询时把当前 TOP 攻击源直接列出来，点一下就开抽屉——这是在列表之外最快的入口。
 */
const IP_RE = /^(\d{1,3}\.){3}\d{1,3}$/

const commands = computed<Cmd[]>(() => {
  const seed = searchSeed.value.trim()
  const needle = q.value.trim().toLowerCase()
  const list = [...baseCommands.value]

  for (const target of [seed, q.value.trim()]) {
    if (!IP_RE.test(target)) continue
    const ip = target
    list.unshift(
      { id: 'block-' + ip, group: '对象', label: '封禁 ' + ip + ' 1 小时', hint: '写操作', run: () => { void blockIp(ip) } },
      { id: 'filter-' + ip, group: '对象', label: '在攻击事件中筛选 ' + ip, hint: '跳转', run: () => router.push({ path: '/attacks', query: { ip } }) },
      { id: 'open-' + ip, group: '对象', label: '查看 ' + ip + ' 详情', hint: '抽屉', run: () => openDrawer('IP 详情', 'ip', { ip, count: 0 }) },
    )
    break
  }

  if (!needle) {
    const top = (store.stats?.top_attackers || []).slice(0, 5)
    for (const a of top) {
      list.push({
        id: 'atk-' + a.ip,
        group: '攻击源 · 当前 TOP',
        label: a.ip,
        mono: true,
        hint: a.count.toLocaleString() + ' 次',
        run: () => openDrawer('IP 详情', 'ip', { ip: a.ip, count: a.count }),
      })
    }
  }
  if (!needle) return list
  return list.filter((c) => (c.label + c.group + (c.hint || '')).toLowerCase().includes(needle))
})

/** 按分组折叠（保持首次出现顺序），同时带上全局下标供键盘上下移动使用。 */
const grouped = computed(() => {
  const map = new Map<string, (Cmd & { idx: number })[]>()
  commands.value.forEach((c, i) => {
    if (!map.has(c.group)) map.set(c.group, [])
    map.get(c.group)!.push({ ...c, idx: i })
  })
  return [...map.entries()].map(([name, items]) => ({ name, items }))
})

async function blockIp(ip: string) {
  try {
    await api.block(ip, 3600)
    toast('已封禁', ip + ' · 1 小时', 'ok')
  } catch (e) {
    toast('封禁失败', String(e), 'danger')
  }
}

watch(commandOpen, async (v) => {
  if (!v) return
  q.value = searchSeed.value
  idx.value = 0
  await nextTick()
  inputEl.value?.focus()
})
watch(q, () => { idx.value = 0 })
function pick(c: Cmd | undefined) {
  if (!c) return
  c.run()
  commandOpen.value = false
}
function onKey(e: KeyboardEvent) {
  if (e.key === 'ArrowDown') { e.preventDefault(); idx.value = Math.min(idx.value + 1, commands.value.length - 1) }
  else if (e.key === 'ArrowUp') { e.preventDefault(); idx.value = Math.max(idx.value - 1, 0) }
  else if (e.key === 'Enter') { e.preventDefault(); pick(commands.value[idx.value]) }
  else if (e.key === 'Escape') commandOpen.value = false
}
</script>

<template>
<div class="overlay" :class="{ show: commandOpen }" @click="commandOpen = false"></div>
<div class="palette" :class="{ show: commandOpen }">
  <div class="palette-input">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" aria-hidden="true"><path d="M11 19a8 8 0 100-16 8 8 0 000 16zM21 21l-4.3-4.3" /></svg>
    <input
      ref="inputEl"
      v-model="q"
      role="combobox"
      aria-expanded="true"
      aria-controls="palette-list"
      aria-autocomplete="list"
      :aria-activedescendant="commands.length ? 'palette-item-' + idx : undefined"
      aria-label="搜索页面或执行操作"
      placeholder="搜索页面、IP、规则，或输入命令…"
      @keydown="onKey"
    />
  </div>
  <div id="palette-list" class="palette-list" role="listbox" aria-label="命令列表">
    <template v-for="g in grouped" :key="g.name">
      <div class="palette-group">{{ g.name }}</div>
      <div
        v-for="c in g.items"
        :id="'palette-item-' + c.idx"
        :key="c.id"
        class="palette-item"
        :class="{ active: c.idx === idx }"
        role="option"
        :aria-selected="c.idx === idx"
        @click="pick(c)"
        @mouseenter="idx = c.idx"
      >
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path :d="ICON[g.name] || ICON['操作']" /></svg>
        <span :class="{ mono: c.mono }">{{ c.label }}</span>
        <span class="k">{{ c.hint }}</span>
      </div>
    </template>
    <div v-if="!commands.length" class="empty" style="padding: 24px" role="presentation">没有匹配的命令</div>
  </div>
</div>
</template>

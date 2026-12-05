<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import PanelCard from '../components/PanelCard.vue'
import ToggleSwitch from '../components/ToggleSwitch.vue'
import { api } from '../api/client'
import { store, toast } from '../stores/app'
import { openModal } from '../stores/ui'
import type { ModuleState, ProtectionProject } from '../api/types'

/* ── 防护项目（v0.5.8 卡片工作台） ───────────────────────────
 * 全局模块开关已移到「设置 › 防护默认值」，本页只负责"哪个入口用哪套策略"。
 */
const ALL_MODULE_KEYS = ['syn_flood', 'udp_flood', 'icmp_flood', 'rate_limit', 'l7_scan', 'geoip', 'conn_track']
/** 卡片 chip 与「编辑」弹窗共用的模块清单（只列数据面真正生效的 7 个）。 */
const MODULES = [
  { key: 'syn_flood', label: 'SYN Flood', hint: 'SYN Cookie / 阈值检测' },
  { key: 'udp_flood', label: 'UDP Flood', hint: 'UDP 洪水检测' },
  { key: 'icmp_flood', label: 'ICMP Flood', hint: 'ICMP 洪水检测' },
  { key: 'rate_limit', label: '速率限制', hint: 'per-IP 令牌桶' },
  { key: 'l7_scan', label: 'L7 指纹', hint: 'TCP 首包特征' },
  { key: 'geoip', label: 'GeoIP', hint: '国家/ASN 封禁' },
  { key: 'conn_track', label: '连接跟踪', hint: '半开连接检测' },
] as const
const MODULE_LABELS: Record<string, string> = {
  syn_flood: 'SYN Flood',
  syn_proxy: 'SYN Flood',
  udp_flood: 'UDP Flood',
  icmp_flood: 'ICMP Flood',
  rate_limit: '速率限制',
  l7_scan: 'L7 指纹',
  geoip: 'GeoIP',
  conn_track: '连接跟踪',
}
const projects = ref<ProtectionProject[]>([])
/** 全局模块开关（用于继承态显示）。 */
const modules = ref<ModuleState[]>([])
const defendCount = computed(() => projects.value.filter((p) => p.action === 'defend').length)
const dropCount = computed(() => projects.value.filter((p) => p.action === 'drop').length)
const passCount = computed(() => projects.value.filter((p) => p.action === 'pass').length)

async function loadProjects() {
  projects.value = await api.projects()
}
async function loadModules() {
  modules.value = await api.modules(store.stats as never)
}
async function saveProjects() {
  await api.saveProjects(projects.value)
  await loadProjects()
  toast('防护项目已保存', projects.value.length + ' 个项目', 'ok')
}
async function toggleProject(p: ProtectionProject, v: boolean) {
  p.enabled = v
  await saveProjects()
}
async function removeProject(name: string) {
  projects.value = projects.value.filter((x) => x.name !== name)
  await saveProjects()
}
function tone(action: string) {
  return action === 'drop' ? 'danger' : action === 'pass' ? 'ok' : 'accent'
}
function moduleLabel(id: string) {
  return MODULE_LABELS[id] || id
}

/* ── 三态继承：继承全局 / 自定义开 / 自定义关 ───────────────── */
function globalOn(key: string): boolean {
  const m = modules.value.find((x) => x.id === key)
  return m ? m.enabled : true
}
function inherits(p: ProtectionProject): boolean {
  return p.enabled_modules.length === 0
}
function moduleState(p: ProtectionProject, key: string): 'inherit-on' | 'inherit-off' | 'on' | 'off' {
  if (p.action !== 'defend') return 'off'
  if (inherits(p)) return globalOn(key) ? 'inherit-on' : 'inherit-off'
  return p.enabled_modules.includes(key) ? 'on' : 'off'
}
function moduleLit(p: ProtectionProject, key: string): boolean {
  const s = moduleState(p, key)
  return s === 'on' || s === 'inherit-on'
}
async function toggleModuleOf(p: ProtectionProject, key: string) {
  // 继承态下第一次点击 = 把当前全局状态固化成自定义（所见即所得），再翻转被点的那个
  const base = inherits(p) ? ALL_MODULE_KEYS.filter((k) => globalOn(k)) : [...p.enabled_modules]
  const next = base.includes(key) ? base.filter((k) => k !== key) : [...base, key]
  p.enabled_modules = next
  await saveProjects()
}
async function resetToGlobal(p: ProtectionProject) {
  p.enabled_modules = []
  await saveProjects()
  toast('已恢复跟随全局', p.name, 'ok')
}

/** 目标摘要：精确 IP/CIDR 列表，或「任意目标」。 */
function targetSummary(p: ProtectionProject): string {
  const list = (p.target_ips || []).filter((t) => !['*', 'any', '0.0.0.0/0'].includes(t))
  if (!list.length) return '任意目标'
  return list.length <= 2 ? list.join(', ') : list.slice(0, 2).join(', ') + ' +' + (list.length - 2)
}

/* ── 行内快速新建 ─────────────────────────────────────────── */
const quick = ref({ name: '', port: '', action: 'defend' as ProtectionProject['action'] })
const quickBusy = ref(false)
const quickPortError = computed(() => {
  const v = quick.value.port.trim()
  if (!v) return ''
  return /^(\*|\d{1,5})$/.test(v) && (v === '*' || Number(v) <= 65535) ? '' : '端口需为数字（0-65535）或 *'
})
async function quickAdd() {
  const name = quick.value.name.trim()
  if (!name) return toast('请输入项目名称', '', 'warn')
  if (quickPortError.value) return toast('端口格式错误', quickPortError.value, 'warn')
  if (projects.value.some((p) => p.name === name)) return toast('项目名已存在', name, 'warn')
  quickBusy.value = true
  try {
    projects.value = [
      ...projects.value,
      {
        name,
        description: '',
        protocol: 'tcp',
        dport: quick.value.port.trim() || '*',
        target_ips: [],
        action: quick.value.action,
        enabled_modules: [],
        enabled: true,
      } as ProtectionProject,
    ]
    await saveProjects()
    quick.value = { name: '', port: '', action: 'defend' }
  } finally {
    quickBusy.value = false
  }
}

onMounted(() => {
  loadProjects()
  loadModules()
  window.addEventListener('xuanarmor:saved', loadProjects)
})
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div class="page-title">防护项目</div>
      <div class="page-meta">
        {{ projects.length }} 个项目 · DEFEND {{ defendCount }} / DROP {{ dropCount }} / PASS {{ passCount }}
      </div>
      <div class="page-actions">
        <button class="btn btn-sm" @click="openModal('新增防护项目', 'project')">新增项目</button>
        <button class="btn btn-primary btn-sm" @click="saveProjects">保存</button>
      </div>
    </div>

    <PanelCard flush>
      <div class="quick-add">
        <input
          v-model="quick.name"
          class="input"
          placeholder="项目名称（如 web-public）"
          style="flex: 1.4"
          @keyup.enter="quickAdd"
        />
        <input
          v-model="quick.port"
          class="input mono"
          placeholder="端口，如 443 或 *"
          style="width: 150px"
          @keyup.enter="quickAdd"
        />
        <select v-model="quick.action" class="select" style="width: 168px">
          <option value="defend">DEFEND · 按模块防护</option>
          <option value="drop">DROP · 直接丢弃</option>
          <option value="pass">PASS · 直接放行</option>
        </select>
        <button class="btn btn-primary btn-sm" :disabled="quickBusy" @click="quickAdd">
          {{ quickBusy ? '添加中…' : '添加' }}
        </button>
        <button class="btn btn-sm" @click="openModal('新增防护项目', 'project')">高级…</button>
      </div>
      <div v-if="quickPortError" class="panel-note" style="border-top: 0; padding: 0 18px 8px; color: var(--danger)">
        {{ quickPortError }}
      </div>

      <div v-if="projects.length" class="proj-grid">
        <div v-for="p in projects" :key="p.name" class="proj-card" :class="{ off: !p.enabled }">
          <div class="pc-head">
            <div class="pc-name" :title="p.name">{{ p.name }}</div>
            <span class="state" :class="tone(p.action)">
              <span class="dot" :class="tone(p.action)"></span>{{ p.action.toUpperCase() }}
            </span>
            <ToggleSwitch :model-value="p.enabled" @update:model-value="(v: boolean) => toggleProject(p, v)" />
          </div>
          <div class="pc-match">
            <span class="mono">{{ p.protocol.toUpperCase() }} · {{ p.dport }}</span>
            <span class="muted">→</span>
            <span class="mono muted">{{ targetSummary(p) }}</span>
          </div>
          <div v-if="p.description" class="pc-desc">{{ p.description }}</div>

          <div v-if="p.action === 'defend'" class="pc-mods">
            <button
              v-for="m in MODULES"
              :key="m.key"
              class="chip-btn"
              :class="{ on: moduleLit(p, m.key), inherit: moduleState(p, m.key).startsWith('inherit') }"
              :title="m.hint + (moduleState(p, m.key).startsWith('inherit') ? '（跟随全局）' : '（自定义）')"
              @click="toggleModuleOf(p, m.key)"
            >{{ m.label }}</button>
          </div>
          <div v-else class="pc-mods muted" style="font-size: 11.5px">
            {{ p.action === 'drop' ? '命中即丢弃，不经过任何模块' : '命中即放行，跳过后续所有检测' }}
          </div>

          <div class="pc-foot">
            <span class="muted" style="font-size: 11px">
              <template v-if="p.action !== 'defend'">
                {{ p.action === 'drop' ? '命中即丢弃' : '命中即放行' }}
              </template>
              <template v-else-if="inherits(p)">
                跟随全局（{{ ALL_MODULE_KEYS.filter(globalOn).length }}/{{ ALL_MODULE_KEYS.length }} 开）
              </template>
              <template v-else>
                自定义 {{ p.enabled_modules.length }}/{{ ALL_MODULE_KEYS.length }} 开
                <button class="link-btn" @click="resetToGlobal(p)">恢复继承</button>
              </template>
            </span>
            <div class="row-actions">
              <button class="btn btn-sm" @click="openModal('编辑防护项目', 'project', p)">编辑</button>
              <button class="btn btn-sm" @click="removeProject(p.name)">删除</button>
            </div>
          </div>
        </div>
      </div>
      <div v-else class="empty" style="padding: 40px 0">
        <div class="title">暂无防护项目</div>
        未配置时所有流量走全局模块；用上方输入框快速添加
      </div>

      <div class="panel-note">
        模块标签三态：<b>继承态</b>（虚线圈，显示全局开关的实际状态）→ 点一下变成<b>自定义</b>并立即下发；
        「恢复继承」清空项目位图。全局默认值在「设置 › 防护默认值」。项目按 目标 IPv4 + 协议 + 端口 匹配，优先于全局配置。
      </div>
    </PanelCard>
  </div>
</template>

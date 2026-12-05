<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import PanelCard from '../components/PanelCard.vue'
import KpiCard from '../components/KpiCard.vue'
import ToggleSwitch from '../components/ToggleSwitch.vue'
import { api } from '../api/client'
import { store, toast } from '../stores/app'
import { openModal } from '../stores/ui'
import type { ModuleState, ProtectionProject } from '../api/types'
import { fmtCompact } from '../utils/format'

type Tab = 'modules' | 'projects'
const tab = ref<Tab>('modules')

/** 防护项目的模块 id → 中文名（与新增/编辑弹窗的模块列表一致）。 */
const MODULE_LABELS: Record<string, string> = {
  syn_flood: 'SYN Flood',
  syn_proxy: 'SYN Flood',
  udp_flood: 'UDP Flood',
  icmp_flood: 'ICMP Flood',
  rate_limit: '速率限制',
  l7_scan: 'L7 指纹',
  geoip: 'GeoIP',
  conn_track: '连接跟踪',
  adaptive: '自适应(未生效)',
  tcp_reset: 'TCP RST(未生效)',
  port_acl: '端口 ACL(未生效)',
}
const moduleLabel = (id: string) => MODULE_LABELS[id] || id

/* ── 防护模块 ───────────────────────────────────────────── */
const modules = ref<ModuleState[]>([])
const loading = ref(true)
const activeGroup = ref('全部')
const groups = computed(() => ['全部', ...new Set(modules.value.map((m) => m.group))])
const shown = computed(() => (activeGroup.value === '全部' ? modules.value : modules.value.filter((m) => m.group === activeGroup.value)))
const enabledCount = computed(() => modules.value.filter((m) => m.enabled).length)
const s = computed(() => store.stats)

async function loadModules() {
  modules.value = await api.modules(s.value as never)
  loading.value = false
}
async function toggle(m: ModuleState, v: boolean) {
  const previous = m.enabled
  m.enabled = v
  try {
    await api.patchModule(m.id, v)
    toast(v ? '模块已启用' : '模块已停用', m.name, 'ok')
  } catch (e) {
    m.enabled = previous
    const desc = store.role === 'readonly' ? '只读令牌不允许写操作（403）' : String(e)
    toast('切换模块失败', desc, 'danger')
  }
}
function statOf(m: ModuleState) {
  if (!m.statsKey || !s.value) return null
  return s.value[m.statsKey] as number
}
function compact(n: number | null) {
  if (n === null) return '—'
  const c = fmtCompact(n)
  return c.value + c.unit
}

/* ── 防护项目 ───────────────────────────────────────────── */
/**
 * 所有「按项目生效」的防御模块（与后端位图一致）。
 * 项目里 enabled_modules 为空表示「跟随全局配置」（= 全部模块按全局开关执行）。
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
const projects = ref<ProtectionProject[]>([])
const defendCount = computed(() => projects.value.filter((p) => p.action === 'defend').length)
const dropCount = computed(() => projects.value.filter((p) => p.action === 'drop').length)
const passCount = computed(() => projects.value.filter((p) => p.action === 'pass').length)

async function loadProjects() {
  projects.value = await api.projects()
}
async function saveProjects() {
  await api.saveProjects(projects.value)
  // 保存后立刻以服务端为准重新拉一次：此前依赖 5s 读缓存过期，
  // 表现为"新增项目后必须手动刷新页面才看得到"。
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

/* ── 卡片上的模块 chip：就地切换（v0.5.8） ─────────────────
 * 借鉴雷池「列表即工作台」：不必打开弹窗，点 chip 直接改这个项目的模块位图并立即下发。
 * 语义：modules 为空 = 跟随全局（全开）。点某一项相当于"关掉它"。
 */
function moduleOn(p: ProtectionProject, key: string): boolean {
  if (p.action !== 'defend') return false
  if (!p.enabled_modules.length) return true // 跟随全局 = 全部按全局执行
  return p.enabled_modules.includes(key)
}
async function toggleModuleOf(p: ProtectionProject, key: string) {
  const base = p.enabled_modules.length ? [...p.enabled_modules] : [...ALL_MODULE_KEYS]
  const next = base.includes(key) ? base.filter((k) => k !== key) : [...base, key]
  // 勾满 = 等同于"跟随全局"，归一化成空数组，避免展示成"自定义全部"
  p.enabled_modules = next.length === ALL_MODULE_KEYS.length ? [] : next
  await saveProjects()
}
/** 目标摘要：精确 IP/CIDR 列表，或「任意目标」。 */
function targetSummary(p: ProtectionProject): string {
  const list = (p.target_ips || []).filter((t) => !['*', 'any', '0.0.0.0/0'].includes(t))
  if (!list.length) return '任意目标'
  return list.length <= 2 ? list.join(', ') : list.slice(0, 2).join(', ') + ' +' + (list.length - 2)
}

/* ── 行内快速新建（v0.5.8） ─────────────────────────────────
 * 高频操作不再打开弹窗：只要名称 + 端口 + 动作，目标默认「任意目标」、模块跟随全局。
 * 需要精确目标/自定义模块时再用「编辑」。
 */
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
  loadModules()
  loadProjects()
  window.addEventListener('xuanarmor:saved', loadProjects)
})
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div class="page-title">编排</div>
      <div class="page-meta">
        模块 {{ enabledCount }} / {{ modules.length }} 启用 · 项目
        <span class="mono">{{ projects.length }}</span>
      </div>
      <div class="page-actions">
        <template v-if="tab === 'projects'">
          <button class="btn btn-sm" @click="openModal('新增防护项目', 'project')">新增项目</button>
          <button class="btn btn-primary btn-sm" @click="saveProjects">保存</button>
        </template>
        <span v-else class="state" :class="loading ? 'warn' : 'ok'">
          <span class="dot" :class="loading ? 'warn' : 'ok'"></span>{{ loading ? '加载中' : enabledCount + ' / ' + modules.length + ' 启用' }}
        </span>
      </div>
    </div>

    <PanelCard flush>
      <div class="tabs">
        <button class="tab" :class="{ active: tab === 'modules' }" @click="tab = 'modules'">
          防护模块 <span class="nav-badge">{{ modules.length }}</span>
        </button>
        <button class="tab" :class="{ active: tab === 'projects' }" @click="tab = 'projects'">
          防护项目 <span class="nav-badge">{{ projects.length }}</span>
        </button>
      </div>

      <template v-if="tab === 'modules'">
        <div class="kpis">
          <KpiCard label="已启用模块" :value="enabledCount" format="int" :foot="'共 ' + modules.length + ' 个模块'" />
          <KpiCard label="速率限制拦截" :value="s?.rate_limited || 0" :foot="'累计'" />
          <KpiCard label="SYN Flood 拦截" :value="s?.syn_flood_blocked || 0" :foot="'累计'" />
          <KpiCard label="L7 拦截" :value="s?.l7_blocked || 0" :foot="'累计'" />
        </div>
        <div class="segmented" style="align-self: flex-start; margin: 12px 18px">
          <button v-for="g in groups" :key="g" :class="{ active: activeGroup === g }" @click="activeGroup = g">{{ g }}</button>
        </div>
        <div class="module-grid" style="padding: 0 18px 18px">
          <div v-for="m in shown" :key="m.id" class="module-card">
            <div class="mc-head">
              <div class="col" style="gap: 1px; min-width: 0">
                <div class="mc-name">{{ m.name }}</div>
                <div class="muted" style="font-size: 11px">{{ m.group }}</div>
              </div>
              <div class="spacer"></div>
              <span class="state" :class="m.enabled ? 'ok' : ''">
                <span class="dot" :class="m.enabled ? 'ok' : ''"></span>{{ m.enabled ? '运行中' : '已停用' }}
              </span>
              <ToggleSwitch :model-value="m.enabled" @update:model-value="(v: boolean) => toggle(m, v)" />
            </div>
            <div class="mc-desc">{{ m.description }}</div>
            <div v-if="m.fields && m.fields.filter((f) => f.key !== 'enabled').length" class="module-fields">
              <div v-for="f in m.fields.filter((f) => f.key !== 'enabled')" :key="f.key" class="field">
                <label class="field-label">{{ f.label }}</label>
                <input v-if="f.type === 'number'" class="input mono" :value="f.value as number" />
                <ToggleSwitch v-else :model-value="f.value as boolean" @update:model-value="(v: boolean) => (f.value = v)" />
              </div>
            </div>
            <div class="mc-foot">
              <div v-if="statOf(m) !== null" class="mc-stats"><b>{{ compact(statOf(m)) }}</b><span class="muted">累计拦截</span></div>
              <div v-else class="muted" style="font-size: 11.5px">无独立计数器</div>
              <span class="muted mono" style="font-size: 10.5px">{{ m.id }}</span>
            </div>
          </div>
        </div>
      </template>

      <template v-else>
        <!-- 行内快速新建：高频操作不弹窗 -->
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
                :class="{ on: moduleOn(p, m.key) }"
                :title="m.hint"
                @click="toggleModuleOf(p, m.key)"
              >{{ m.label }}</button>
            </div>
            <div v-else class="pc-mods muted" style="font-size: 11.5px">
              {{ p.action === 'drop' ? '命中即丢弃，不经过任何模块' : '命中即放行，跳过后续所有检测' }}
            </div>

            <div class="pc-foot">
              <span class="muted" style="font-size: 11px">
                {{ p.enabled_modules.length ? p.enabled_modules.length + ' 个模块' : '模块跟随全局' }}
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
          点击模块标签即可就地开关（保存后立即下发）；模块全部开启等同于「跟随全局」。
          项目按 目标 IPv4 + 协议 + 端口 匹配，优先于全局配置。
        </div>
      </template>
    </PanelCard>
  </div>
</template>

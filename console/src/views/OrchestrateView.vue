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
        <div class="kpis">
          <KpiCard label="项目总数" :value="projects.length" format="int" :foot="projects.filter((p) => p.enabled).length + ' 个启用'" />
          <KpiCard label="DEFEND 项目" :value="defendCount" format="int" foot="按模块位图执行" />
          <KpiCard label="DROP 项目" :value="dropCount" format="int" foot="命中即丢弃" />
          <KpiCard label="PASS 项目" :value="passCount" format="int" foot="跳过后续模块" />
        </div>
        <div class="table-wrap">
          <table class="dt">
            <thead><tr><th>项目</th><th>匹配条件</th><th>动作</th><th>启用模块</th><th>状态</th><th class="col-actions">操作</th></tr></thead>
            <tbody>
              <tr v-for="p in projects" :key="p.name">
                <td>
                  <div class="cell-main">{{ p.name }}</div>
                  <div class="cell-sub">{{ p.description }}</div>
                </td>
                <td>
                  <div class="mono">{{ p.protocol.toUpperCase() }} · {{ p.dport }}</div>
                  <div class="cell-sub mono">{{ (p.target_ips || []).join(', ') || '任意目标' }}</div>
                </td>
                <td>
                  <span class="state" :class="tone(p.action)">
                    <span class="dot" :class="tone(p.action)"></span>{{ p.action.toUpperCase() }}
                  </span>
                </td>
                <td class="muted">{{ p.enabled_modules.length ? p.enabled_modules.map(moduleLabel).join(' · ') : '按全局配置' }}</td>
                <td><ToggleSwitch :model-value="p.enabled" @update:model-value="(v: boolean) => toggleProject(p, v)" /></td>
                <td class="col-actions">
                  <div class="row-actions">
                    <button class="btn btn-sm" @click="openModal('编辑防护项目', 'project', p)">编辑</button>
                    <button class="btn btn-sm" @click="removeProject(p.name)">删除</button>
                  </div>
                </td>
              </tr>
              <tr v-if="!projects.length"><td colspan="6" class="empty"><div class="title">暂无防护项目</div>未配置时所有流量走全局模块</td></tr>
            </tbody>
          </table>
        </div>
        <div class="panel-note">DEFEND 复用全局模块，未配置视为全开；项目按目标 IPv4 + 协议 + 端口精确匹配。</div>
      </template>
    </PanelCard>
  </div>
</template>

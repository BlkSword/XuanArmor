<script setup lang="ts">
import '../styles/pages/audit.css'
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import PanelCard from '../components/PanelCard.vue'
import KpiCard from '../components/KpiCard.vue'
import { api } from '../api/client'
import { clearLiveAudit, liveAudit, toast } from '../stores/app'
import type { AuditEntry } from '../api/types'
import { fmtDateTime, fmtInt } from '../utils/format'
import UiSelect from '../components/UiSelect.vue'

const actionSelectOptions = computed(() => [
  { value: 'all', label: '全部动作' },
  ...actionOptions.value.map((a) => ({ value: a, label: actionLabel(a) })),
])
const actorSelectOptions = computed(() => [
  { value: 'all', label: '全部来源' },
  ...actorOptions.value.map((a) => ({ value: a, label: a })),
])

const rows = ref<AuditEntry[]>([])
/** 服务端过滤后的审计总条数（v0.5.4 服务端分页） */
const total = ref(0)
const q = ref('')
const actor = ref('all')
/** 动作筛选：/api/audit 只支持文本 filter + actor，这里对当前页做页内筛选。 */
const actionFilter = ref('all')
const page = ref(1)
const pageSize = 50
const verifying = ref(false)
const loading = ref(false)
const actorOptions = ref<string[]>([])
const actionOptions = ref<string[]>([])
/** 校验结果：除了 toast，还在工具条下方留一条可关闭的结果条，便于留档截图。 */
const verifyResult = ref<{ tone: 'ok' | 'danger' | 'warn'; label: string; detail: string } | null>(null)

const pages = computed(() => Math.max(1, Math.ceil(total.value / pageSize)))
const apiCalls = computed(() => rows.value.filter((r) => r.actor === 'api').length)
const lastEntry = computed(() => rows.value[0])
const visibleRows = computed(() =>
  actionFilter.value === 'all' ? rows.value : rows.value.filter((r) => r.action === actionFilter.value),
)
const pageScoped = computed(() => actionFilter.value !== 'all')
const hasFilters = computed(() => !!q.value.trim() || actor.value !== 'all' || actionFilter.value !== 'all')
const latestLive = computed(() => liveAudit.items[0])

/** 演示数据里的英文动作 → 中文（真实后端已由 client 归一化，这里是幂等兜底）。 */
const ACTION_LABELS: Record<string, string> = {
  'Block IP': '封禁 IP',
  'Unblock IP': '解除封禁',
  'Patch Config': '修改配置',
  'Reload Config': '重载配置',
  'Reset Token': '重置令牌',
  'Sync ThreatIntel': '同步威胁情报',
  'Update L7': '更新 L7 指纹',
  'Update Project': '更新防护项目',
  Login: '登录',
}
function actionLabel(a: string): string {
  return ACTION_LABELS[a] || a
}
/** 颜色只表达状态：封禁=危险、解除=健康、重置令牌=需注意，其余保持中性。 */
const ACTION_TONES: Record<string, string> = {
  '封禁 IP': 'danger',
  '解除封禁': 'ok',
  '添加白名单': 'ok',
  '移除白名单': 'warn',
  重置令牌: 'warn',
}
function actionTone(a: string): string {
  return ACTION_TONES[actionLabel(a)] || ''
}

function resetFilters() {
  q.value = ''
  actor.value = 'all'
  actionFilter.value = 'all'
}

/** v0.5.4：服务端分页 + 服务端过滤，可翻到更早的审计记录（后端最多 1 万条）。 */
async function load() {
  loading.value = true
  try {
    const r = await api.audit({
      limit: pageSize,
      offset: (page.value - 1) * pageSize,
      filter: q.value.trim() || undefined,
      actor: actor.value,
    })
    rows.value = r.items
    total.value = r.total
    // 翻页/刷新后 total 变小：收敛到最后一页，避免空白页
    const maxPage = Math.max(1, Math.ceil(r.total / pageSize))
    if (page.value > maxPage) {
      page.value = maxPage
      return load()
    }
    actorOptions.value = [...new Set([
      ...actorOptions.value,
      ...r.items.map((x) => x.actor).filter(Boolean),
    ])]
    actionOptions.value = [...new Set([
      ...actionOptions.value,
      ...r.items.map((x) => x.action).filter(Boolean),
    ])]
  } finally {
    loading.value = false
  }
}

let filterTimer: number | undefined
watch([q, actor], () => {
  if (filterTimer) window.clearTimeout(filterTimer)
  filterTimer = window.setTimeout(() => {
    page.value = 1
    load()
  }, 250)
})
onBeforeUnmount(() => {
  if (filterTimer) window.clearTimeout(filterTimer)
})
onMounted(() => {
  load()
  probeAuditBackend()
})

function prevPage() {
  if (page.value <= 1) return
  page.value--
  load()
}
function nextPage() {
  if (page.value >= pages.value) return
  page.value++
  load()
}

/** 收到 SSE 实时记录后由用户确认刷新，避免自动插入导致分页错位。 */
function applyLive() {
  clearLiveAudit()
  page.value = 1
  load()
}

/** 文件审计后端是否启用（进入页面静默探测，用于显示状态条与启用指引）。 */
const auditEnabled = ref<boolean | null>(null)
const auditPath = ref('')
async function probeAuditBackend() {
  try {
    const r = await api.auditVerify()
    auditEnabled.value = r.enabled !== false
    auditPath.value = r.path || ''
  } catch {
    auditEnabled.value = null
  }
}

/** v0.5.0：校验审计哈希链，任何改写/删除/插入都会在断点处被发现。 */
async function verifyChain() {
  verifying.value = true
  try {
    const r = await api.auditVerify()
    if (r.enabled === false) {
      auditEnabled.value = false
      verifyResult.value = {
        tone: 'warn',
        label: '文件审计未启用',
        detail:
          '当前只有内存审计（重启即丢），无法校验哈希链。' +
          '开启方法：在 /etc/xuanarmor/config.toml 加入 [audit] 段并设置 enabled = true、' +
          'path = "/var/log/xuanarmor/audit.log"，然后 systemctl restart xuanarmor。' +
          'v0.5.9 起该配置默认开启。',
      }
      toast('文件审计未启用', '需要在 config.toml 开启 [audit].enabled 后重启', 'warn')
    } else if (!r.ok) {
      verifyResult.value = {
        tone: 'danger',
        label: '审计链校验失败',
        detail: '首个断点序号 ' + (r.first_bad_seq ?? '—') + '，该序号之后的记录可能被改写或删除',
      }
      toast('审计链校验失败', `首个断点序号 ${r.first_bad_seq ?? '—'}`, 'danger')
    } else {
      verifyResult.value = {
        tone: 'ok',
        label: '审计链完整',
        detail: '已校验 ' + (r.checked ?? 0) + ' 条记录' + (r.path ? ' · ' + r.path : ''),
      }
      toast('审计链完整', `已校验 ${r.checked ?? 0} 条记录${r.path ? ' · ' + r.path : ''}`, 'ok')
    }
  } catch (e) {
    verifyResult.value = { tone: 'danger', label: '校验失败', detail: String(e) }
    toast('校验失败', String(e), 'danger')
  } finally {
    verifying.value = false
  }
}
</script>

<template>
  <div class="page page-audit">
    <div class="page-head">
      <div>
        <h1 class="page-title">审计日志</h1>
        <div class="page-meta">
          <span>写操作审计</span>
          <span>·</span>
          <span>哈希链可校验</span>
          <span v-if="lastEntry">· 最近 <span class="mono">{{ fmtDateTime(lastEntry.timestamp_ns) }}</span></span>
        </div>
      </div>
      <div class="page-actions">
        <span
          v-if="auditEnabled !== null"
          class="tag"
          :class="auditEnabled ? 'tag-ok' : 'tag-warn'"
          :title="auditEnabled ? '操作审计写入文件并维护哈希链' : '当前仅内存审计，重启即丢'";
        >
          {{ auditEnabled ? '文件审计已启用' : '文件审计未启用' }}
        </span>
        <span class="live">SSE 推送</span>
        <button class="btn btn-sm" type="button" :disabled="verifying" @click="verifyChain">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l7 3v6c0 4.4-3 7.8-7 9-4-1.2-7-4.6-7-9V6l7-3Z" /><path d="m9 12 2 2 4-4" /></svg>
          {{ verifying ? '校验中…' : '校验审计链' }}
        </button>
      </div>
    </div>

    <div v-if="auditEnabled === false" class="panel-note warn-note">
      <b>文件审计未启用</b>
      当前审计只存在内存里（重启即丢），哈希链校验不可用。
      启用方式：在 <span class="mono">/etc/xuanarmor/config.toml</span> 写入
      <span class="mono">[audit]</span> 段并设 <span class="mono">enabled = true</span>、
      <span class="mono">path = "/var/log/xuanarmor/audit.log"</span>，然后
      <span class="mono">systemctl restart xuanarmor</span>（v0.5.9 起该配置默认开启）。
    </div>

    <div class="kpis">
      <KpiCard label="审计记录" :value="total" format="int" foot="服务端过滤后总数" />
      <KpiCard label="API 调用" :value="apiCalls" format="int" foot="本页来自受信管理网段" />
      <KpiCard label="操作者" :value="actorOptions.length" format="int" :foot="actorOptions.join(' / ') || '—'" />
      <KpiCard label="最近操作" :value="lastEntry ? fmtDateTime(lastEntry.timestamp_ns) : '—'" format="raw" :foot="lastEntry ? actionLabel(lastEntry.action) : '—'" />
    </div>

    <div v-if="liveAudit.items.length" class="bulkbar">
      <strong>收到 {{ liveAudit.items.length }} 条新审计记录</strong>
      <span v-if="latestLive" class="muted mono">最新 {{ actionLabel(latestLive.action) }} · {{ latestLive.actor }}</span>
      <span class="spacer"></span>
      <button class="btn btn-sm btn-primary" type="button" @click="applyLive">刷新到最新</button>
      <button class="btn btn-sm btn-ghost" type="button" @click="clearLiveAudit()">忽略</button>
    </div>

    <PanelCard flush>
      <div class="toolbar">
        <div class="search-inline">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="m20 20-3.5-3.5" /></svg>
          <input v-model="q" placeholder="搜索动作 / 目标 / 来源 IP / 详情" aria-label="搜索动作、目标、来源 IP 或详情" />
        </div>
        <UiSelect v-model="actionFilter" :options="actionSelectOptions" label="动作筛选" />
        <UiSelect v-model="actor" :options="actorSelectOptions" label="操作者筛选" />
        <div class="spacer"></div>
        <span class="muted">第 {{ page }} / {{ pages }} 页 · 共 {{ fmtInt(total) }} 条</span>
      </div>

      <div v-if="hasFilters" class="filter-bar">
        <span v-if="q.trim()" class="chip">关键词 {{ q.trim() }}<button class="chip-x" type="button" aria-label="清除关键词" @click="q = ''">×</button></span>
        <span v-if="actionFilter !== 'all'" class="chip">动作 {{ actionLabel(actionFilter) }}<button class="chip-x" type="button" aria-label="清除动作筛选" @click="actionFilter = 'all'">×</button></span>
        <span v-if="actor !== 'all'" class="chip">操作者 {{ actor }}<button class="chip-x" type="button" aria-label="清除操作者筛选" @click="actor = 'all'">×</button></span>
        <span v-if="pageScoped" class="muted">动作筛选作用于本页 {{ rows.length }} 条</span>
        <button class="btn btn-ghost btn-sm" type="button" @click="resetFilters">重置筛选</button>
      </div>

      <Transition name="fade">
        <div v-if="verifyResult" class="verify-bar">
          <span class="pill" :class="verifyResult.tone">{{ verifyResult.label }}</span>
          <span>{{ verifyResult.detail }}</span>
          <button class="btn btn-ghost btn-sm" type="button" @click="verifyResult = null">关闭</button>
        </div>
      </Transition>

      <div class="table-wrap">
        <table class="dt">
          <thead><tr><th>时间</th><th>操作者</th><th>动作</th><th>目标</th><th>来源 IP</th><th>详情</th></tr></thead>
          <TransitionGroup name="rise" tag="tbody">
            <tr v-for="r in visibleRows" :key="r.id">
              <td class="mono muted">{{ fmtDateTime(r.timestamp_ns) }}</td>
              <td class="mono">{{ r.actor }}</td>
              <td><span class="pill" :class="actionTone(r.action)">{{ actionLabel(r.action) }}</span></td>
              <td class="mono">{{ r.target }}</td>
              <td class="mono muted">{{ r.source_ip }}</td>
              <td><span class="muted audit-detail" :title="r.detail">{{ r.detail }}</span></td>
            </tr>
            <tr v-if="!visibleRows.length" key="empty">
              <td colspan="6">
                <div class="empty audit-empty">
                  <div class="glyph">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 3h9l4 4v14H6z" /><path d="M14 3v5h5" /><path d="M9 13h6" /><path d="M9 17h4" /></svg>
                  </div>
                  <div class="title">暂无审计记录</div>
                  <div>控制面写操作会自动记录</div>
                </div>
              </td>
            </tr>
          </TransitionGroup>
        </table>
      </div>

      <div class="tfoot">
        <span>每页 {{ pageSize }} 条 · 审计记录可在服务端配置为 JSON Lines 文件持久化（后端最多回读 1 万条）</span>
        <span v-if="pageScoped" class="foot-note">· 动作筛选仅作用于本页</span>
        <div class="pager">
          <button class="btn btn-sm" type="button" :disabled="page <= 1 || loading" @click="prevPage">上一页</button>
          <button class="btn btn-sm" type="button" :disabled="page >= pages || loading" @click="nextPage">下一页</button>
        </div>
      </div>
    </PanelCard>
  </div>
</template>

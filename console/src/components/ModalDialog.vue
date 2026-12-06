<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { closeModal, modal } from '../stores/ui'
import { api } from '../api/client'
import { toast } from '../stores/app'
import ToggleSwitch from './ToggleSwitch.vue'
import UiSelect from '../components/UiSelect.vue'

const DURATION_OPTIONS = [
  { value: 300, label: '5 分钟' },
  { value: 3600, label: '1 小时' },
  { value: 86400, label: '24 小时' },
  { value: 0, label: '永久' },
]
const PROTOCOL_OPTIONS = [
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
  { value: 'icmp', label: 'ICMP' },
]
const ACTION_MODE_OPTIONS = [
  { value: 'defend', label: 'DEFEND（按模块编排）' },
  { value: 'pass', label: 'PASS' },
  { value: 'drop', label: 'DROP' },
]

const busy = ref(false)
/** 弹窗表单字段（全部显式声明，避免 Record<string, any> 逃逸类型检查）。 */
interface ModalForm {
  ip: string
  duration: number
  cidr: string
  protocol: string
  dport: string
  action: string
  pattern: string
  mask: string
  name: string
  description: string
  actionMode: string
  target: string
  /** v0.5.8：勾选后不填目标，表示「所有目标」（后端存空 target_ips） */
  allTargets: boolean
  port: string
  modules: string[]
}

const form = reactive<ModalForm>({
  ip: '', duration: 300, cidr: '', protocol: 'tcp', dport: '', action: 'accept',
  pattern: '', mask: '', name: '', description: '', actionMode: 'defend', target: '', allTargets: false, port: '',
  modules: [],
})

/** 后端字段既可能是数组也可能是字符串，统一收窄后再填表。 */
function stringList(v: unknown): string[] {
  return Array.isArray(v) ? v.map(String) : []
}

watch(() => modal.open, (v) => {
  if (!v) return
  const p = modal.payload || {}
  const text = (key: string, fallback = '') =>
    typeof p[key] === 'string' ? (p[key] as string) : p[key] == null ? fallback : String(p[key])
  Object.assign(form, {
    ip: text('ip'),
    duration: 300,
    cidr: text('cidr'),
    protocol: text('protocol', 'tcp'),
    dport: text('dport'),
    action: text('action', 'accept'),
    pattern: text('pattern'),
    mask: text('mask'),
    name: text('name'),
    description: text('description'),
    actionMode: text('actionMode', 'defend'),
    target: stringList(p.target_ips).filter((t) => !['*', 'any', '0.0.0.0/0'].includes(t)).join(', '),
    allTargets: stringList(p.target_ips).length === 0
      || stringList(p.target_ips).some((t) => ['*', 'any', '0.0.0.0/0'].includes(t)),
    port: text('dport'),
    modules: stringList(p.enabled_modules),
  })
})

/**
 * 防护项目可选的「防御模块」。
 *
 * v0.5.8：只列数据面**真正按项目位图过滤**的模块（eBPF 里读取 project_flags 的 7 个）。
 * 此前的 syn_proxy 其实是 syn_flood；adaptive / tcp_reset / port_acl 三个位在数据面
 * 属于保留位、不生效，列出来会让人以为勾了就起作用（后台现在也会对未知模块告警）。
 */
const MODULES: { key: string; label: string; hint: string }[] = [
  { key: 'syn_flood', label: 'SYN Flood', hint: 'SYN Cookie / 阈值检测' },
  { key: 'udp_flood', label: 'UDP Flood', hint: 'UDP 洪水检测' },
  { key: 'icmp_flood', label: 'ICMP Flood', hint: 'ICMP 洪水检测' },
  { key: 'rate_limit', label: '速率限制', hint: 'per-IP 令牌桶' },
  { key: 'l7_scan', label: 'L7 指纹', hint: 'TCP 首包特征' },
  { key: 'geoip', label: 'GeoIP', hint: '国家/ASN 封禁' },
  { key: 'conn_track', label: '连接跟踪', hint: '半开连接检测' },
]
const MODULE_LABEL: Record<string, string> = Object.fromEntries(MODULES.map((m) => [m.key, m.label]))

/** 确认框：解析 Promise 后再关闭，避免调用方拿不到结果。 */
function settleConfirm(value: boolean) {
  const resolve = modal.payload?.resolve as ((v: boolean) => void) | undefined
  closeModal()
  resolve?.(value)
}

/** 所有「取消」入口（遮罩、关闭、取消按钮、Esc）统一走这里。 */
function cancelModal() {
  if (modal.kind === 'confirm') {
    settleConfirm(false)
    return
  }
  closeModal()
}

const dialogEl = ref<HTMLElement | null>(null)
let lastFocused: HTMLElement | null = null

/** 弹窗内可聚焦元素（用于焦点陷阱）。 */
function focusables(): HTMLElement[] {
  const root = dialogEl.value
  if (!root) return []
  const selector =
    'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
  return Array.from(root.querySelectorAll<HTMLElement>(selector)).filter(
    (el) => el.offsetParent !== null || el === document.activeElement,
  )
}

/**
 * Esc 关闭 + Tab 焦点陷阱（审阅问题 P2-18 / FE-3）：
 * 弹窗打开时 Tab 只能在弹窗内循环，关闭后焦点回到打开它的元素，
 * 避免键盘用户"Tab 到被遮住的页面上"。
 */
function onKeydown(e: KeyboardEvent) {
  if (!modal.open) return
  if (e.key === 'Escape') {
    e.preventDefault()
    cancelModal()
    return
  }
  if (e.key !== 'Tab') return
  const items = focusables()
  if (!items.length) {
    e.preventDefault()
    dialogEl.value?.focus()
    return
  }
  const first = items[0]
  const last = items[items.length - 1]
  const active = document.activeElement as HTMLElement | null
  const inside = !!active && !!dialogEl.value?.contains(active)
  if (e.shiftKey && (!inside || active === first)) {
    e.preventDefault()
    last.focus()
  } else if (!e.shiftKey && (!inside || active === last)) {
    e.preventDefault()
    first.focus()
  }
}

watch(
  () => modal.open,
  async (open) => {
    if (open) {
      lastFocused = document.activeElement as HTMLElement | null
      await nextTick()
      const items = focusables()
      ;(items[0] ?? dialogEl.value)?.focus()
    } else {
      lastFocused?.focus?.()
      lastFocused = null
    }
  },
)

onMounted(() => window.addEventListener('keydown', onKeydown))
onBeforeUnmount(() => window.removeEventListener('keydown', onKeydown))

async function save() {
  if (modal.kind === 'confirm') {
    settleConfirm(true)
    return
  }
  busy.value = true
  try {
    if (modal.kind === 'block-ip') {
      if (!form.ip) throw new Error('请输入 IP')
      await api.block(form.ip, Number(form.duration))
      toast('已加入黑名单', form.ip, 'ok')
    } else if (modal.kind === 'whitelist') {
      if (!form.cidr) throw new Error('请输入 CIDR')
      await api.addWhitelist(form.cidr)
      toast('已添加白名单', form.cidr, 'ok')
    } else if (modal.kind === 'l7') {
      if (!form.pattern) throw new Error('请输入特征串')
      const items = await api.l7Patterns()
      await api.saveL7([...items, { pattern: form.pattern, mask: form.mask || undefined }])
      toast('已新增 L7 指纹', form.pattern, 'ok')
    } else if (modal.kind === 'project') {
      // v0.5.5：这里以前只弹 toast，实际没有落库（新增/编辑项目都是假的）。
      const name = form.name.trim()
      if (!name) throw new Error('请输入项目名称')
      // 支持逗号 / 空格 / 换行混排，粘贴多行 IP 列表也能直接识别
      const targets = form.allTargets
        ? []
        : form.target.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean)
      if (!form.allTargets && !targets.length) throw new Error('至少填写一个目标 IP / CIDR，或勾选「所有目标」')
      const port = Number(String(form.port || form.dport || '').trim() || 0)
      const next = {
        name,
        description: form.description.trim(),
        protocol: form.protocol || 'tcp',
        dport: String(port),
        target_ips: targets,
        action: (form.actionMode || 'defend') as 'defend' | 'pass' | 'drop',
        enabled_modules: [...form.modules],
        enabled: true,
      }
      // 名称是主键：编辑时必须按**原名称**定位，否则改名会变成“新增一条 + 留下旧条目”。
      const original = String(modal.payload?.name || '').trim()
      const list = await api.projects()
      if (list.some((p) => p.name === name && p.name !== original)) {
        throw new Error('已存在同名项目：' + name)
      }
      const at = list.findIndex((p) => p.name === (original || name))
      if (at >= 0) list[at] = { ...list[at], ...next }
      else list.push(next)
      await api.saveProjects(list)
      if (at >= 0 && original && original !== name) {
        toast('防护项目已重命名', original + ' → ' + name, 'ok')
      } else {
        toast(at >= 0 ? '防护项目已更新' : '防护项目已新增', name, 'ok')
      }
    }
    window.dispatchEvent(new CustomEvent('xuanarmor:saved', { detail: modal.kind }))
    closeModal()
  } catch (e) {
    toast('操作失败', String(e), 'danger')
  } finally { busy.value = false }
}
function toggleModule(m: string) {
  const i = form.modules.indexOf(m)
  if (i >= 0) form.modules.splice(i, 1)
  else form.modules.push(m)
}
</script>

<template>
<div class="overlay" :class="{ show: modal.open }" aria-hidden="true" @click="cancelModal()"></div>
<div
  ref="dialogEl"
  class="modal"
  :class="{ show: modal.open, wide: modal.kind === 'project' }"
  role="dialog"
  aria-modal="true"
  :aria-label="modal.title"
  :aria-hidden="!modal.open"
  :inert="!modal.open"
  tabindex="-1"
>
  <div class="modal-head">
    <span>{{ modal.title }}</span>
    <div class="spacer"></div>
    <button class="btn btn-icon btn-ghost" type="button" aria-label="关闭" @click="cancelModal()">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M18 6 6 18M6 6l12 12" /></svg>
    </button>
  </div>
  <div class="modal-body">
    <template v-if="modal.kind === 'block-ip'">
      <div class="field"><label class="field-label">IP 地址</label><input v-model="form.ip" class="input mono" placeholder="203.0.113.10" /></div>
      <div class="field">
        <label class="field-label">封禁时长</label>
        <UiSelect v-model="form.duration" :options="DURATION_OPTIONS" label="封禁时长" />
      </div>
    </template>
    <template v-else-if="modal.kind === 'whitelist'">
      <div class="field"><label class="field-label">CIDR</label><input v-model="form.cidr" class="input mono" placeholder="192.0.2.0/24" /></div>
      <div class="field-hint">白名单优先级最高，命中的源地址直接放行。</div>
    </template>
    <template v-else-if="modal.kind === 'l7'">
      <div class="field"><label class="field-label">特征串（最多 8 字节）</label><input v-model="form.pattern" class="input mono" placeholder="GET /" /></div>
      <div class="field"><label class="field-label">掩码（可选，逐字节）</label><input v-model="form.mask" class="input mono" placeholder="留空表示全匹配" /></div>
      <div class="field-hint">仅匹配 TCP 载荷前 8 字节；同一时刻最多 8 条。</div>
    </template>
    <template v-else-if="modal.kind === 'project'">
      <div class="row-2">
        <div class="field"><label class="field-label">名称</label><input v-model="form.name" class="input" placeholder="web-public" /></div>
        <div class="field"><label class="field-label">协议</label>
          <UiSelect v-model="form.protocol" :options="PROTOCOL_OPTIONS" label="协议" />
        </div>
      </div>
      <div class="field">
        <label class="field-label">目标端口</label>
        <input v-model="form.port" class="input mono" placeholder="443，或 * 表示所有端口" />
      </div>
      <div class="field">
        <label class="field-label" style="display: flex; align-items: center; gap: 8px">
          <span>目标 IP / CIDR</span>
          <span style="margin-left: auto; display: inline-flex; align-items: center; gap: 6px; color: var(--text-2)">
            <input v-model="form.allTargets" type="checkbox" class="check" />
            所有目标（不填即对全部入站地址生效）
          </span>
        </label>
        <input
          v-model="form.target"
          class="input mono"
          :disabled="form.allTargets"
          :placeholder="form.allTargets ? '已选择所有目标' : '10.0.0.2、172.16.0.0/24（可逗号/空格/换行分隔）'"
        />
        <div class="field-hint">
          IPv4，最小 /24；一个 /24 会展开成 256 条数据面规则（总容量 8192）。
          留空或勾选「所有目标」时只按端口匹配，优先级低于精确 IP 的项目。
        </div>
      </div>
      <div class="field"><label class="field-label">动作</label>
        <UiSelect v-model="form.actionMode" :options="ACTION_MODE_OPTIONS" label="动作" />
      </div>
      <div class="field">
        <label class="field-label">启用模块</label>
        <div class="row" style="flex-wrap: wrap; gap: 6px">
          <button
            v-for="m in MODULES"
            :key="m.key"
            class="chip-btn"
            :class="{ on: form.modules.includes(m.key) }"
            :title="m.hint"
            @click="toggleModule(m.key)"
          >{{ m.label }}</button>
        </div>
      </div>
      <div class="field"><label class="field-label">说明</label><input v-model="form.description" class="input" /></div>
    </template>
    <template v-else-if="modal.kind === 'confirm'">
      <div>{{ (modal.payload && modal.payload.message) || '确认执行该操作？' }}</div>
    </template>
  </div>
  <div class="modal-foot">
    <button class="btn" type="button" @click="cancelModal()">取消</button>
    <button class="btn btn-primary" type="button" :disabled="busy" @click="save()">{{ modal.kind === 'confirm' ? '确认' : '保存' }}</button>
  </div>
</div>
</template>

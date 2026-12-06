<script setup lang="ts">
import '../styles/pages/settings.css'
import { computed, onMounted, ref } from 'vue'
import PanelCard from '../components/PanelCard.vue'
import ToggleSwitch from '../components/ToggleSwitch.vue'
import { api } from '../api/client'
import { openConfirm } from '../stores/ui'
import { density, setDensity, setTheme, store, toast } from '../stores/app'
import type { ConfigSnapshot, FragmentPolicy, ModuleState, PortRateLimitConfig, RateLimitBlockMode } from '../api/types'
import UiSelect from '../components/UiSelect.vue'

const FRAGMENT_OPTIONS = [
  { value: 'pass', label: 'pass · 放行' },
  { value: 'rate_limit', label: 'rate_limit · 计入聚合限速' },
  { value: 'drop', label: 'drop · 直接丢弃' },
]
const BLOCK_MODE_OPTIONS = [
  { value: 'hard', label: 'hard · 拉黑源 IP' },
  { value: 'soft', label: 'soft · 只丢弃不拉黑' },
]
const TOKEN_ROLE_OPTIONS = [
  { value: 'operator', label: 'operator（读写策略）' },
  { value: 'readonly', label: 'readonly（只读）' },
  { value: 'admin', label: 'admin（全部权限）' },
]
const EMAIL_SECURITY_OPTIONS = [
  { value: 'starttls', label: 'STARTTLS（587）' },
  { value: 'tls', label: 'SSL/TLS（465）' },
  { value: 'none', label: '明文（仅内网测试）' },
]

const cfg = ref<ConfigSnapshot | null>(null)
const webhook = ref('')
const threshold = ref(1000)
const cooldown = ref(60)
const retention = ref(30)
const saving = ref(false)
const resetting = ref(false)
const packetLogEnabled = ref(true)
const packetLogRate = ref(16)

// ── API Token 管理 ──
interface TokenInfo { name: string; role: string; scopes: string[]; source: string }
const tokens = ref<TokenInfo[]>([])
const tokenName = ref('')
const tokenRole = ref('operator')
const tokenScopes = ref('read,write,policy,events')
const createdToken = ref('')
const tokenBusy = ref(false)

// ── 告警通知（SMTP 邮件） ──
interface NotifyEmail {
  enabled: boolean
  host: string
  port: number
  username: string
  password: string
  has_password: boolean
  from: string
  to: string
  security: string
}
const notify = ref<{ enabled: boolean; threshold_dps: number; cooldown_s: number; email: NotifyEmail }>({
  enabled: false, threshold_dps: 1000, cooldown_s: 60,
  email: { enabled: false, host: '', port: 587, username: '', password: '', has_password: false, from: '', to: '', security: 'starttls' },
})
const deliveries = ref<Array<Record<string, unknown>>>([])
const notifyBusy = ref(false)
const testing = ref(false)

// 「访问控制与分片」独立编辑态：避免直接 v-model 可选嵌套字段导致类型收窄问题。
const portRate = ref<PortRateLimitConfig>({ enabled: true, threshold: 2000, tick_ms: 100 })
const fragmentPolicy = ref<FragmentPolicy>('rate_limit')
const blockMode = ref<RateLimitBlockMode>('hard')

/**
 * 设置页分段（v0.5.6）：此前把 9 个面板堆在一页，滚动很长且互不相关。
 * 现在按"改什么"分 5 段，当前段写进 URL（?tab=），刷新/分享保持。
 */
export type SettingsTab = 'guard' | 'runtime' | 'access' | 'notify' | 'appearance' | 'about'
const SETTINGS_TABS: { key: SettingsTab; label: string; hint: string }[] = [
  { key: 'guard', label: '防护默认值', hint: '全局防御模块 · 新项目默认策略' },
  { key: 'runtime', label: '运行参数', hint: '限速处置 · 分片策略 · 包日志' },
  { key: 'access', label: '访问与令牌', hint: '会话凭据 · API Token' },
  { key: 'notify', label: '告警通知', hint: '阈值 · SMTP · 危险信号' },
  { key: 'appearance', label: '外观', hint: '主题 · 配色' },
  { key: 'about', label: '实例信息', hint: '只读信息' },
]
function initialTab(): SettingsTab {
  const q = new URLSearchParams(location.search).get('tab')
  return SETTINGS_TABS.some((t) => t.key === q) ? (q as SettingsTab) : 'guard'
}
const tab = ref<SettingsTab>(initialTab())
const tabHint = computed(() => SETTINGS_TABS.find((t) => t.key === tab.value)?.hint || '')
function setTab(next: SettingsTab) {
  tab.value = next
  const url = new URL(location.href)
  url.searchParams.set('tab', next)
  history.replaceState(null, '', url.toString())
}

/* ── 全局防护模块（v0.5.8 从「编排」迁入，全局默认值集中一处） ── */
const modules = ref<ModuleState[]>([])
const modulesLoading = ref(true)
const activeGroup = ref('全部')
const groups = computed(() => ['全部', ...new Set(modules.value.map((m) => m.group))])
const shownModules = computed(() =>
  activeGroup.value === '全部' ? modules.value : modules.value.filter((m) => m.group === activeGroup.value),
)
const enabledModules = computed(() => modules.value.filter((m) => m.enabled).length)
const stats = computed(() => store.stats)
async function loadModules() {
  modules.value = await api.modules(stats.value as never)
  modulesLoading.value = false
}
async function toggleModule(m: ModuleState, v: boolean) {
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
function moduleBadgeClass(m: ModuleState): string {
  return m.enabled ? 'state ok' : 'state'
}
function moduleStat(m: ModuleState): string | null {
  if (!m.statsKey) return null
  const v = (store.stats as unknown as Record<string, number> | null)?.[m.statsKey]
  return typeof v === 'number' ? v.toLocaleString() : null
}

const fragmentHint = computed(() => {
  switch (fragmentPolicy.value) {
    case 'pass': return '放行非首片分片，仅保留源地址级判断（v0.4.x 兼容行为）'
    case 'rate_limit': return '计入 协议 + 目的端口 聚合限速（默认，推荐）'
    case 'drop': return '直接丢弃非首片分片，最严格，可能影响合法分片流量'
    default: return 'pass / rate_limit / drop'
  }
})
const blockModeHint = computed(() =>
  blockMode.value === 'soft'
    ? '只丢弃超限包、不拉黑源 IP，适合 NAT 出口'
    : '超限后把源 IP 加入动态黑名单（默认）',
)

const dangerLevel = computed(() => store.stats?.danger_level || 0)
const dangerLabel = computed(() => ['平稳', '关注', '警戒', '严重'][Math.min(dangerLevel.value, 3)])
const dangerTone = computed(() => (['ok', 'warn', 'warn', 'danger'] as const)[Math.min(dangerLevel.value, 3)])

/** 兼容旧节点：缺失 v0.5.0 字段时补默认值，保证面板可用。 */
function ensureDefaults() {
  if (!cfg.value) return
  if (!cfg.value.port_rate_limit) cfg.value.port_rate_limit = { enabled: true, threshold: 2000, tick_ms: 100 }
  if (!cfg.value.fragment_policy) cfg.value.fragment_policy = 'rate_limit'
  if (!cfg.value.rate_limit_block_mode) cfg.value.rate_limit_block_mode = 'hard'
  portRate.value = { ...cfg.value.port_rate_limit }
  fragmentPolicy.value = cfg.value.fragment_policy
  blockMode.value = cfg.value.rate_limit_block_mode
  packetLogEnabled.value = cfg.value.packet_log_enabled ?? true
  packetLogRate.value = Number(cfg.value.packet_log_sample_rate ?? 16) || 16
}
/** 保存后重新拉取运行时快照，让界面显示服务端实际生效值。 */
async function reloadConfig() {
  cfg.value = await api.config()
  ensureDefaults()
}
onMounted(async () => {
  cfg.value = await api.config()
  ensureDefaults()
  await loadTokens()
  await loadNotify()
  await loadModules().catch(() => {})
})

// ───────────── API Token 管理 ─────────────
async function loadTokens() {
  try {
    const r = await api.tokens()
    tokens.value = Array.isArray(r.tokens) ? r.tokens : []
  } catch { /* 只读或旧版本忽略 */ }
}
async function createToken() {
  if (!tokenName.value.trim()) {
    toast('请填写 Token 名称', '', 'warn')
    return
  }
  tokenBusy.value = true
  createdToken.value = ''
  try {
    const scopes = tokenScopes.value.split(',').map((s) => s.trim()).filter(Boolean)
    const r = await api.createToken(tokenName.value.trim(), tokenRole.value, scopes)
    createdToken.value = String(r.token || '')
    toast('Token 已创建', '密钥仅显示一次，请立即保存', 'ok')
    await loadTokens()
  } catch (e) {
    toast('创建 Token 失败', String(e), 'danger')
  } finally {
    tokenBusy.value = false
  }
}
async function revokeToken(name: string) {
  tokenBusy.value = true
  try {
    await api.revokeToken(name)
    toast('Token 已吊销', name, 'warn')
    await loadTokens()
  } catch (e) {
    toast('吊销 Token 失败', String(e), 'danger')
  } finally {
    tokenBusy.value = false
  }
}
/** 新 Token 密钥只显示一次：给一个复制动作，避免手抄出错。 */
function copyToken() {
  const text = createdToken.value
  if (!text) return
  navigator.clipboard?.writeText(text).then(
    () => toast('已复制', '密钥已复制到剪贴板，请立即保存', 'ok'),
    () => toast('复制失败', '浏览器拒绝了剪贴板访问', 'warn'),
  )
}

// ───────────── 告警通知 ─────────────
async function loadNotify() {
  try {
    const r = await api.notifyConfig()
    const email = r.email || {}
    notify.value = {
      enabled: !!r.enabled,
      threshold_dps: Number(r.threshold_dps ?? 1000),
      cooldown_s: Number(r.cooldown_s ?? 60),
      email: {
        enabled: !!email.enabled,
        host: String(email.host ?? ''),
        port: Number(email.port ?? 587),
        username: String(email.username ?? ''),
        password: '',
        has_password: !!email.has_password,
        from: String(email.from ?? ''),
        to: Array.isArray(email.to) ? email.to.join(', ') : String(email.to ?? ''),
        security: String(email.security ?? 'starttls'),
      },
    }
    deliveries.value = await api.notifyDeliveries(10)
  } catch { /* ignore */ }
}
async function saveNotify() {
  notifyBusy.value = true
  try {
    await api.saveNotify({
      enabled: notify.value.enabled,
      threshold_dps: Number(notify.value.threshold_dps) || 0,
      cooldown_s: Number(notify.value.cooldown_s) || 0,
      email: {
        enabled: notify.value.email.enabled,
        host: notify.value.email.host,
        port: Number(notify.value.email.port) || 587,
        username: notify.value.email.username,
        password: notify.value.email.password,
        from: notify.value.email.from,
        to: notify.value.email.to.split(',').map((x) => x.trim()).filter(Boolean),
        security: notify.value.email.security,
      },
    })
    toast('通知配置已保存', '', 'ok')
    await loadNotify()
  } catch (e) {
    toast('保存通知配置失败', String(e), 'danger')
  } finally {
    notifyBusy.value = false
  }
}
async function testNotify() {
  testing.value = true
  try {
    const r = await api.testNotify()
    const sent = Number(r.sent ?? 0)
    toast('测试通知已发送', `${sent} 个通道`, sent > 0 ? 'ok' : 'warn')
    deliveries.value = await api.notifyDeliveries(10)
  } catch (e) {
    toast('测试通知失败', String(e), 'danger')
  } finally {
    testing.value = false
  }
}
async function save() {
  if (!cfg.value) return
  saving.value = true
  try {
    await api.patchConfig({
      // v0.5.0：分片策略 / 限速处置模式 / 协议+目的端口聚合限速
      fragment_policy: fragmentPolicy.value,
      rate_limit_block_mode: blockMode.value,
      // 端口聚合限速不使用指数衰减，decay/block 字段按数据面语义取 0/1/0。
      packet_log_enabled: packetLogEnabled.value,
      packet_log_sample_rate: Math.max(1, Math.round(Number(packetLogRate.value) || 16)),
      port_rate_limit: {
        enabled: portRate.value.enabled,
        // 输入框被清空时 v-model.number 会得到空串，这里兜底成合法值，避免 PATCH 被拒。
        threshold: Math.max(1, Math.round(Number(portRate.value.threshold) || 2000)),
        tick_ms: Math.max(1, Math.round(Number(portRate.value.tick_ms) || 100)),
        decay_num: 0,
        decay_den: 1,
        block_duration_s: 0,
      },
    })
    toast('系统设置已保存', '运行时参数已下发数据面，部分参数需重载配置后生效', 'ok')
    await reloadConfig()
  } catch (e) {
    const desc = store.role === 'readonly' ? '只读令牌不允许写操作（403）' : String(e)
    toast('保存失败', desc, 'danger')
  } finally {
    saving.value = false
  }
}
/**
 * 重置服务端访问令牌（P0-2）。
 *
 * 旧实现只在浏览器本地生成随机串，既没调用 API 也没改服务端令牌，
 * 却提示「已重置」，随后还把本地 token 换成了无效值 → 后续请求全部 401。
 * 现在调用真实的 POST /api/auth/reset-token：服务端轮换令牌、写回 config.toml，
 * 并同步刷新 HttpOnly Cookie；明文令牌不下发到浏览器（需 sudo 从配置文件读取）。
 */
async function resetToken() {
  const ok = await openConfirm(
    '重置访问令牌',
    '服务端将立即生成新令牌并写回 config.toml，旧令牌立即失效，所有使用旧令牌的调用方（CLI/编排/Hub）都需要更新。当前浏览器的会话 Cookie 会自动刷新。',
  )
  if (!ok) return
  resetting.value = true
  try {
    await api.resetToken()
    toast('服务端令牌已重置', '新令牌已写回 config.toml（sudo 查看），旧令牌已失效', 'ok')
  } catch (e) {
    toast('重置失败', store.role === 'readonly' ? '只读令牌不允许写操作（403）' : String(e), 'danger')
  } finally {
    resetting.value = false
  }
}
</script>
<template>
  <div class="page page-settings">
    <div class="page-head">
      <div>
        <h1 class="page-title">系统设置</h1>
        <div class="page-meta">{{ tabHint }}</div>
      </div>
      <div class="page-actions">
        <button v-if="tab === 'runtime'" class="btn btn-sm btn-primary" type="button" :disabled="saving" @click="save">
          {{ saving ? '保存中…' : '保存运行参数' }}
        </button>
        <button v-else-if="tab === 'notify'" class="btn btn-sm btn-primary" type="button" :disabled="notifyBusy" @click="saveNotify">
          {{ notifyBusy ? '保存中…' : '保存通知配置' }}
        </button>
      </div>
    </div>

    <div class="tabs">
      <button
        v-for="t in SETTINGS_TABS"
        :key="t.key"
        class="tab"
        type="button"
        :class="{ active: tab === t.key }"
        @click="setTab(t.key)"
      >
        {{ t.label }}
        <span v-if="t.key === 'guard' && modules.length" class="count">{{ enabledModules }}/{{ modules.length }}</span>
        <span v-else-if="t.key === 'access' && tokens.length" class="count">{{ tokens.length }}</span>
      </button>
    </div>

    <Transition name="fade" mode="out-in">
      <div :key="tab" class="tab-pane">
        <!-- 防护默认值：全局模块开关（所有"跟随全局"的项目都按这里执行） -->
        <template v-if="tab === 'guard'">
          <PanelCard
            title="全局防御模块"
            :sub="modulesLoading ? '加载中…' : enabledModules + ' / ' + modules.length + ' 启用 · 项目选择「跟随全局」时按这里执行'"
            flush
          >
            <div class="toolbar">
              <div class="segmented">
                <button v-for="g in groups" :key="g" type="button" :class="{ active: activeGroup === g }" @click="activeGroup = g">{{ g }}</button>
              </div>
              <span class="spacer"></span>
              <span class="muted">当前分组 {{ shownModules.length }} 个模块</span>
            </div>
            <div class="module-grid">
              <div v-for="m in shownModules" :key="m.id" class="module-card">
                <div class="mc-head">
                  <div class="mc-title">
                    <div class="mc-name">{{ m.name }}</div>
                    <div class="mc-group">{{ m.group }}</div>
                  </div>
                  <span class="pill" :class="m.enabled ? 'ok' : 'no-dot'">{{ m.enabled ? '运行中' : '已停用' }}</span>
                  <ToggleSwitch :model-value="m.enabled" :label="m.name" @update:model-value="(v: boolean) => toggleModule(m, v)" />
                </div>
                <div class="mc-desc">{{ m.description }}</div>
                <div v-if="m.fields && m.fields.filter((f) => f.key !== 'enabled').length" class="module-fields">
                  <div v-for="f in m.fields.filter((f) => f.key !== 'enabled')" :key="f.key" class="field">
                    <label class="field-label">{{ f.label }}</label>
                    <input v-if="f.type === 'number'" class="input mono" :value="f.value as number" />
                    <ToggleSwitch v-else :model-value="f.value as boolean" :label="f.label" @update:model-value="(v: boolean) => (f.value = v)" />
                  </div>
                </div>
                <div class="mc-foot">
                  <div v-if="moduleStat(m)" class="mc-stats"><b>{{ moduleStat(m) }}</b><span>累计拦截</span></div>
                  <div v-else class="mc-nostat">无独立计数器</div>
                  <span class="mod-id">{{ m.id }}</span>
                </div>
              </div>
            </div>
            <div class="panel-note">
              这里是<span class="strong">全局</span>开关：项目里显示「继承态」（虚线圈）的模块按这里的开/关执行；
              项目被改成「自定义」后以项目自己的位图为准。
            </div>
          </PanelCard>
        </template>

        <!-- 运行参数 -->
        <template v-else-if="tab === 'runtime'">
          <PanelCard title="访问控制与分片" sub="运行时热生效">
            <div class="setting-row">
              <div class="sr-main">
                <div class="sr-title">端口聚合限速</div>
                <div class="sr-desc">按 协议 + 目的端口 聚合统计，防伪造源 IP 绕过单源限速（默认启用）</div>
              </div>
              <ToggleSwitch v-model="portRate.enabled" label="端口聚合限速" />
            </div>
            <div class="grid grid-3 fields-row">
              <div class="field">
                <label class="field-label">聚合限速阈值（包/窗口）</label>
                <input v-model.number="portRate.threshold" class="input mono" type="number" min="1" />
                <div class="field-hint">窗口 {{ portRate.tick_ms || 100 }}ms，默认 2000 包/窗口</div>
              </div>
              <div class="field">
                <label class="field-label">非首片分片策略</label>
                <UiSelect v-model="fragmentPolicy" :options="FRAGMENT_OPTIONS" label="非首片分片策略" />
                <div class="field-hint">{{ fragmentHint }}</div>
              </div>
              <div class="field">
                <label class="field-label">限速超限处置模式</label>
                <UiSelect v-model="blockMode" :options="BLOCK_MODE_OPTIONS" label="限速超限处置模式" />
                <div class="field-hint">{{ blockModeHint }}</div>
              </div>
            </div>
            <div class="card-note">
              soft 适合 NAT 出口：超限只丢弃超量包，不把出口 IP 拉黑；pass 为 v0.4.x 兼容行为（跳过 L4 模块，不推荐）。
            </div>
          </PanelCard>

          <PanelCard title="包日志" sub="采样包日志用于排障；采样率 1/N 表示平均每 N 个包记录 1 个">
            <div class="setting-row">
              <div class="sr-main">
                <div class="sr-title">启用采样</div>
                <div class="sr-desc">对 DROP 包做 RingBuf 采样，写入包日志供排障</div>
              </div>
              <ToggleSwitch :model-value="packetLogEnabled" label="启用采样" @update:model-value="(v: boolean) => (packetLogEnabled = v)" />
            </div>
            <div class="grid grid-2 fields-row">
              <div class="field">
                <label class="field-label">采样率 1/N</label>
                <input v-model.number="packetLogRate" class="input mono" type="number" min="1" max="65535" />
              </div>
              <div class="field">
                <label class="field-label">当前值</label>
                <input class="input mono" :value="packetLogEnabled ? '1/' + packetLogRate : '已关闭'" readonly />
              </div>
            </div>
            <div class="card-note">修改后点右上角「保存运行参数」生效；内存上限（条目数/字节数）在配置文件中调整。</div>
          </PanelCard>
        </template>

        <!-- 访问与令牌 -->
        <template v-else-if="tab === 'access'">
          <div class="grid grid-2">
            <PanelCard title="访问令牌" sub="控制台与 API 共用">
              <div class="field">
                <label class="field-label">会话凭据</label>
                <input class="input mono" value="由 HttpOnly Cookie 管理（服务端令牌不下发浏览器）" readonly />
              </div>
              <div class="row token-reset">
                <button class="btn" type="button" :disabled="resetting" @click="resetToken">
                  {{ resetting ? '重置中…' : '重置服务端令牌' }}
                </button>
                <span class="field-hint">新令牌写回 config.toml，旧令牌立即失效</span>
              </div>
            </PanelCard>

            <PanelCard title="只读令牌" sub="适合监控抓取与只读大屏">
              <div class="card-note">
                在配置文件中设置 <span class="mono">readonly_token</span> 后，该令牌只能发 GET/HEAD/OPTIONS，
                写操作返回 403，且不能用于控制台登录。修改需重启服务生效。
              </div>
            </PanelCard>
          </div>

          <PanelCard title="API Token" sub="供上游应用远程调用；运行时 Token 显示一次密钥，可随时吊销" flush>
            <div class="table-wrap">
              <table class="dt">
                <thead><tr><th>名称</th><th>角色</th><th>作用域</th><th>来源</th><th class="col-actions">操作</th></tr></thead>
                <tbody>
                  <tr v-for="t in tokens" :key="t.name">
                    <td class="cell-main mono">{{ t.name }}</td>
                    <td><span class="pill" :class="t.role === 'admin' ? 'accent' : 'no-dot'">{{ t.role }}</span></td>
                    <td>
                      <span v-if="(t.scopes || []).length" class="port-chips"><span v-for="s in t.scopes" :key="s">{{ s }}</span></span>
                      <span v-else class="muted">—</span>
                    </td>
                    <td><span class="pill no-dot">{{ t.source === 'runtime' ? '运行时' : '配置文件' }}</span></td>
                    <td class="col-actions">
                      <div class="row-actions">
                        <button v-if="t.source === 'runtime'" class="btn btn-sm" type="button" :disabled="tokenBusy" @click="revokeToken(t.name)">吊销</button>
                        <span v-else class="muted">配置项</span>
                      </div>
                    </td>
                  </tr>
                  <tr v-if="!tokens.length">
                    <td colspan="5" class="empty-cell">
                      <div class="empty">
                        <div class="title">暂无 Token</div>
                        下方创建运行时 Token，或在配置文件中添加 [[api_tokens]]
                      </div>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
            <div class="token-create">
              <div class="grid grid-3">
                <div class="field">
                  <label class="field-label">名称</label>
                  <input v-model="tokenName" class="input mono" placeholder="orchestrator-prod" />
                </div>
                <div class="field">
                  <label class="field-label">角色</label>
                  <UiSelect v-model="tokenRole" :options="TOKEN_ROLE_OPTIONS" label="角色" />
                </div>
                <div class="field">
                  <label class="field-label">作用域（逗号分隔）</label>
                  <input v-model="tokenScopes" class="input mono" />
                </div>
              </div>
              <div class="spread">
                <button class="btn btn-sm btn-primary" type="button" :disabled="tokenBusy" @click="createToken">{{ tokenBusy ? '创建中…' : '创建 Token' }}</button>
                <span class="field-hint">密钥仅在创建时返回一次；运行时 Token 保存在数据目录，重启后仍有效。</span>
              </div>
              <div v-if="createdToken" class="token-secret">
                <span class="pill warn">仅显示一次</span>
                <code>{{ createdToken }}</code>
                <button class="btn btn-sm" type="button" @click="copyToken">复制</button>
              </div>
            </div>
          </PanelCard>
        </template>

        <!-- 告警通知 -->
        <template v-else-if="tab === 'notify'">
          <div class="grid grid-2">
            <PanelCard title="告警通知" sub="DROP 速率超过阈值时发送邮件">
              <div class="setting-row">
                <div class="sr-main">
                  <div class="sr-title">启用阈值告警</div>
                  <div class="sr-desc">DROP 速率超过阈值时按冷却时间限频发送到收件人</div>
                </div>
                <ToggleSwitch :model-value="notify.enabled" label="启用阈值告警" @update:model-value="(v: boolean) => (notify.enabled = v)" />
              </div>
              <div class="grid grid-2 fields-row">
                <div class="field">
                  <label class="field-label">阈值（DROP/s）</label>
                  <input v-model.number="notify.threshold_dps" class="input mono" type="number" />
                </div>
                <div class="field">
                  <label class="field-label">冷却（s）</label>
                  <input v-model.number="notify.cooldown_s" class="input mono" type="number" />
                </div>
              </div>
              <div class="setting-row">
                <div class="sr-main">
                  <div class="sr-title">启用邮件通知</div>
                  <div class="sr-desc">通过 SMTP 通道投递；密码留空表示沿用已保存的凭据</div>
                </div>
                <ToggleSwitch :model-value="notify.email.enabled" label="启用邮件通知" @update:model-value="(v: boolean) => (notify.email.enabled = v)" />
              </div>
              <div class="grid grid-3 fields-row">
                <div class="field"><label class="field-label">SMTP 服务器</label><input v-model="notify.email.host" class="input mono" placeholder="smtp.example.com" /></div>
                <div class="field"><label class="field-label">端口</label><input v-model.number="notify.email.port" class="input mono" type="number" /></div>
                <div class="field">
                  <label class="field-label">传输安全</label>
                  <UiSelect v-model="notify.email.security" :options="EMAIL_SECURITY_OPTIONS" label="传输安全" />
                </div>
                <div class="field"><label class="field-label">用户名</label><input v-model="notify.email.username" class="input mono" /></div>
                <div class="field"><label class="field-label">密码/授权码</label><input v-model="notify.email.password" class="input mono" type="password" :placeholder="notify.email.has_password ? '已保存（留空表示不修改）' : ''" /></div>
                <div class="field"><label class="field-label">发件人</label><input v-model="notify.email.from" class="input mono" placeholder="XuanArmor &lt;alert@example.com&gt;" /></div>
              </div>
              <div class="field fields-row">
                <label class="field-label">收件人（逗号分隔）</label>
                <input v-model="notify.email.to" class="input mono" placeholder="ops@example.com, oncall@example.com" />
              </div>
              <div class="spread fields-row">
                <span class="field-hint">阈值告警按冷却时间限频发送到上述收件人。</span>
                <button class="btn btn-sm" type="button" :disabled="testing" @click="testNotify">{{ testing ? '发送中…' : '发送测试邮件' }}</button>
              </div>
            </PanelCard>

            <PanelCard title="危险信号" sub="综合 PPS、DROP 率与信任分布">
              <div class="spread" style="align-items: baseline">
                <div>
                  <div class="danger-label">当前危险等级</div>
                  <div class="danger-value">L{{ dangerLevel }}</div>
                </div>
                <span class="pill" :class="dangerTone === 'ok' ? 'ok' : dangerTone === 'danger' ? 'danger' : 'warn'">{{ dangerLabel }}</span>
              </div>
              <div class="progress" :class="dangerTone === 'danger' ? 'danger' : dangerTone === 'warn' ? 'warn' : 'ok'" style="margin-top: 10px">
                <i :style="{ width: ((dangerLevel / 3) * 100) + '%' }"></i>
              </div>
              <div class="dl" style="margin-top: 10px">
                <div class="dl-row"><span class="dl-key">可信来源</span><span class="dl-val">{{ store.stats?.trust_trusted || 0 }}</span></div>
                <div class="dl-row"><span class="dl-key">中性来源</span><span class="dl-val">{{ store.stats?.trust_neutral || 0 }}</span></div>
                <div class="dl-row"><span class="dl-key">可疑来源</span><span class="dl-val">{{ store.stats?.trust_suspicious || 0 }}</span></div>
                <div class="dl-row"><span class="dl-key">恶意来源</span><span class="dl-val">{{ store.stats?.trust_malicious || 0 }}</span></div>
              </div>
            </PanelCard>
          </div>

          <PanelCard v-if="deliveries.length" title="最近投递" sub="阈值告警与测试邮件的投递结果">
            <div class="table-wrap">
              <table class="dt">
                <thead><tr><th>时间</th><th>事件</th><th>结果</th><th class="col-num">耗时</th></tr></thead>
                <tbody>
                  <tr v-for="(d, i) in deliveries" :key="i">
                    <td class="mono muted">{{ d.timestamp }}</td>
                    <td>{{ d.event }}</td>
                    <td><span class="pill" :class="d.ok ? 'ok' : 'danger'">{{ d.ok ? '成功' : (d.error || '失败') }}</span></td>
                    <td class="col-num">{{ d.latency_ms }}ms</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </PanelCard>
        </template>

        <!-- 外观 -->
        <template v-else-if="tab === 'appearance'">
          <PanelCard title="外观" sub="主题与密度只保存在本机浏览器，不写服务端配置">
            <div class="setting-row">
              <div class="sr-main">
                <div class="sr-title">主题</div>
                <div class="sr-desc">跟随系统时按操作系统的深浅色自动切换</div>
              </div>
              <div class="segmented">
                <button type="button" :class="{ active: store.theme === 'system' }" @click="setTheme('system')">跟随系统</button>
                <button type="button" :class="{ active: store.theme === 'light' }" @click="setTheme('light')">浅色</button>
                <button type="button" :class="{ active: store.theme === 'dark' }" @click="setTheme('dark')">深色</button>
              </div>
            </div>
            <div class="setting-row">
              <div class="sr-main">
                <div class="sr-title">密度</div>
                <div class="sr-desc">
                  标准适合日常值班；紧凑把表格行高从 40px 收到 34px，一屏能多看几行。
                  地址后加 <span class="mono">?density=compact</span> 可临时预览，只对当前页面生效。
                </div>
              </div>
              <div class="segmented">
                <button type="button" :class="{ active: density === 'default' }" @click="setDensity('default')">标准</button>
                <button type="button" :class="{ active: density === 'compact' }" @click="setDensity('compact')">紧凑</button>
              </div>
            </div>
          </PanelCard>
        </template>

        <!-- 实例信息 -->
        <template v-else>
          <div class="grid grid-2">
            <PanelCard title="实例信息" sub="只读">
              <dl class="kv">
                <dt>版本</dt><dd class="mono">v{{ cfg?.version || '—' }}</dd>
                <dt>网卡</dt><dd class="mono">{{ cfg?.interface || '—' }}</dd>
                <dt>监听地址</dt><dd class="mono">{{ cfg?.web_bind || '—' }}</dd>
                <dt>存储路径</dt><dd class="mono" :title="cfg?.store_path">{{ cfg?.store_path || '—' }}</dd>
                <dt>审计后端</dt>
                <dd class="mono" :title="cfg?.audit_path">
                  {{ cfg?.audit_enabled ? '文件审计已启用' : '文件审计未启用' }}
                </dd>
                <dt>XDP 模式</dt><dd class="mono">{{ (store.stats as never as Record<string, unknown>)?.xdp_mode || '—' }}</dd>
              </dl>
            </PanelCard>
            <PanelCard title="说明" sub="这些信息来自配置文件与运行时状态">
              <div class="card-note">
                实例信息在启动时读取配置，修改网卡/监听地址/存储路径需要编辑
                <span class="mono">config.toml</span> 后重启服务。
                <br />
                防护模块的全局开关在「防护默认值」页签；名单与规则分别在「拦截」分组下。
              </div>
            </PanelCard>
          </div>
        </template>
      </div>
    </Transition>
  </div>
</template>

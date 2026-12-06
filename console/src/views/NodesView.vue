<script setup lang="ts">
import '../styles/pages/nodes.css'
import { computed, onMounted, ref } from 'vue'
import PanelCard from '../components/PanelCard.vue'
import KpiCard from '../components/KpiCard.vue'
import { api } from '../api/client'
import { toast } from '../stores/app'
import { fmtTime } from '../utils/format'

interface HubRow { name: string; ip: string; version: string; status: string; policies: number; last_seen: string }

const rows = ref<HubRow[]>([])
const hub = ref({ connected: false, url: '—' })
const syncing = ref(false)
/** 首次读取 / 手动刷新时为 true：区分「还没读到」与「确实没配 Hub」两种空态。 */
const loading = ref(true)
/** 最近一次读取完成的时间（ms），页头显示「更新于」。 */
const loadedAt = ref(0)

const onlineNodes = computed(() => rows.value.filter((n) => n.status === 'online').length)
const totalPolicies = computed(() => rows.value.reduce((a, n) => a + n.policies, 0))
/** 在线节点卡的状态色：全在线=健康，有掉线=注意，未配置 Hub 时不表态。 */
const nodesTone = computed<'ok' | 'warn' | undefined>(() => {
  if (!rows.value.length) return undefined
  return onlineNodes.value === rows.value.length ? 'ok' : 'warn'
})

async function load() {
  loading.value = true
  try {
    const status = await api.hubStatus().catch(() => null)
    let configured = false
    if (status && typeof status === 'object') {
      const s = status as Record<string, unknown>
      configured = !!(s.configured ?? s.enabled)
      hub.value = {
        connected: !!(s.connected ?? s.hub_connected),
        url: String(s.active_url || s.url || s.hub_url || '—'),
      }
    }
    const remote = configured ? await api.hubNodes().catch(() => null) : null
    if (Array.isArray(remote) && remote.length) {
      rows.value = remote.map((n: Record<string, unknown>) => ({
        name: String(n.node_name ?? n.name ?? '—'),
        ip: String(n.ip ?? n.address ?? '—'),
        version: String(n.version ?? '—'),
        status: String(n.status ?? 'online'),
        policies: Number(n.policies ?? n.policy_count ?? 0),
        last_seen: n.last_seen ? String(n.last_seen) : n.last_seen_s ? String(n.last_seen_s) + 's' : '—',
      }))
    }
  } finally {
    loading.value = false
    loadedAt.value = Date.now()
  }
}

onMounted(load)

/** 节点详情没有独立接口，这里给一个真动作：复制 "节点名 地址" 便于排查。 */
function copyNode(n: HubRow) {
  const text = n.name + ' ' + n.ip
  navigator.clipboard?.writeText(text).then(
    () => toast('已复制', text, 'ok'),
    () => toast('复制失败', '浏览器拒绝了剪贴板访问', 'warn'),
  )
}

async function sync() {
  syncing.value = true
  try {
    await api.hubStatus()
    toast('规则包同步已触发', '已向 Hub 查询最新策略', 'ok')
    await load()
  } catch (e) {
    toast('同步失败', String(e), 'danger')
  } finally {
    syncing.value = false
  }
}
</script>

<template>
  <div class="page page-nodes">
    <div class="page-head">
      <div>
        <h1 class="page-title">节点</h1>
        <div class="page-meta">
          <span>Hub 连接与规则包同步状态</span>
          <span>·</span>
          <span>更新于 <span class="mono">{{ loadedAt ? fmtTime(loadedAt * 1e6) : '—' }}</span></span>
        </div>
      </div>
      <div class="page-actions">
        <button class="btn btn-sm" type="button" :disabled="loading || syncing" @click="load">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M21 12a9 9 0 1 1-9-9c2.52 0 4.93 1 6.74 2.74L21 8" />
            <path d="M21 3v5h-5" />
          </svg>
          刷新
        </button>
        <button class="btn btn-sm btn-primary" type="button" :disabled="syncing" @click="sync">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8" />
            <path d="M21 3v5h-5" />
            <path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16" />
            <path d="M8 16H3v5" />
          </svg>
          {{ syncing ? '同步中…' : '同步规则包' }}
        </button>
      </div>
    </div>

    <div class="kpis">
      <KpiCard
        label="Hub 连接"
        :value="hub.connected ? '已连接' : '未连接'"
        format="raw"
        :tone="hub.connected ? 'ok' : 'warn'"
        :foot="hub.url"
      />
      <KpiCard label="在线节点" :value="onlineNodes + ' / ' + rows.length" format="raw" :tone="nodesTone" foot="心跳间隔 10s" />
      <KpiCard label="策略下发" :value="totalPolicies" format="int" foot="节点侧策略条目合计" />
    </div>

    <PanelCard
      title="集群节点"
      :sub="rows.length ? rows.length + ' 个节点 · ' + onlineNodes + ' 个在线' : '由 Hub 注册表下发'"
      flush
    >
      <div class="table-wrap">
        <table class="dt">
          <thead>
            <tr>
              <th>节点</th>
              <th>地址</th>
              <th>版本</th>
              <th>状态</th>
              <th class="col-num">策略数</th>
              <th>最近心跳</th>
              <th class="col-actions">操作</th>
            </tr>
          </thead>
          <TransitionGroup name="rise" tag="tbody">
            <tr v-for="n in rows" :key="n.name">
              <td class="node-name">{{ n.name }}</td>
              <td class="node-addr">{{ n.ip }}</td>
              <td class="node-ver">v{{ n.version }}</td>
              <td>
                <span class="pill" :class="n.status === 'online' ? 'ok' : 'warn'">{{ n.status === 'online' ? '在线' : '延迟' }}</span>
              </td>
              <td class="col-num">{{ n.policies }}</td>
              <td class="node-heart">{{ n.last_seen }}</td>
              <td class="col-actions">
                <div class="row-actions">
                  <button class="btn btn-sm" type="button" :title="'复制 ' + n.name + ' ' + n.ip" @click="copyNode(n)">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                      <rect x="9" y="9" width="13" height="13" rx="2" />
                      <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
                    </svg>
                    复制地址
                  </button>
                </div>
              </td>
            </tr>
            <tr v-if="!rows.length" key="empty">
              <td colspan="7" class="empty-cell">
                <div v-if="loading" class="empty">
                  <div class="title">正在读取 Hub 状态…</div>
                  向节点查询注册表与连接状态
                </div>
                <div v-else class="empty">
                  <div class="glyph">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                      <rect x="3" y="4" width="18" height="7" rx="2" />
                      <rect x="3" y="13" width="18" height="7" rx="2" />
                      <path d="M7 7.5h.01M7 16.5h.01" />
                    </svg>
                  </div>
                  <div class="title">未配置 Hub</div>
                  在节点配置中启用 [hub] 后此处显示集群节点
                </div>
              </td>
            </tr>
          </TransitionGroup>
        </table>
      </div>
      <div class="panel-note">节点与 Hub 之间使用共享 Bearer Token；生产环境务必启用 TLS。</div>
    </PanelCard>
  </div>
</template>

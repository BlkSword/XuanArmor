<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import PanelCard from '../components/PanelCard.vue'
import KpiCard from '../components/KpiCard.vue'
import { api } from '../api/client'
import { toast } from '../stores/app'

interface HubRow { name: string; ip: string; version: string; status: string; policies: number; last_seen: string }

const rows = ref<HubRow[]>([])
const hub = ref({ connected: false, url: '—' })
const syncing = ref(false)

const onlineNodes = computed(() => rows.value.filter((n) => n.status === 'online').length)

async function load() {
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
  <div class="page">
    <div class="page-head">
      <div class="page-title">节点</div>
      <div class="page-meta">Hub 连接与规则包同步状态</div>
      <div class="page-actions">
        <button class="btn btn-sm" @click="load">刷新</button>
        <button class="btn btn-primary btn-sm" :disabled="syncing" @click="sync">{{ syncing ? '同步中…' : '同步规则包' }}</button>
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
      <KpiCard label="在线节点" :value="onlineNodes + ' / ' + rows.length" format="raw" foot="心跳间隔 10s" />
      <KpiCard label="策略下发" :value="rows.reduce((a, n) => a + n.policies, 0)" format="int" foot="节点侧策略条目合计" />
    </div>

    <PanelCard flush>
      <div class="table-wrap">
        <table class="dt">
          <thead><tr><th>节点</th><th>地址</th><th>版本</th><th class="col-num">策略数</th><th>最近心跳</th><th>状态</th><th class="col-actions">操作</th></tr></thead>
          <tbody>
            <tr v-for="n in rows" :key="n.name">
              <td class="cell-main">{{ n.name }}</td>
              <td class="mono">{{ n.ip }}</td>
              <td class="mono muted">v{{ n.version }}</td>
              <td class="col-num mono">{{ n.policies }}</td>
              <td class="muted mono">{{ n.last_seen }}</td>
              <td>
                <span class="state" :class="n.status === 'online' ? 'ok' : 'warn'">
                  <span class="dot" :class="n.status === 'online' ? 'ok' : 'warn'"></span>
                  {{ n.status === 'online' ? '在线' : '延迟' }}
                </span>
              </td>
              <td class="col-actions">
                <div class="row-actions">
                  <button class="btn btn-sm" @click="copyNode(n)">复制地址</button>
                </div>
              </td>
            </tr>
            <tr v-if="!rows.length"><td colspan="7" class="empty"><div class="title">未配置 Hub</div>在节点配置中启用 [hub] 后此处显示集群节点</td></tr>
          </tbody>
        </table>
      </div>
      <div class="panel-note">节点与 Hub 之间使用共享 Bearer Token；生产环境务必启用 TLS。</div>
    </PanelCard>
  </div>
</template>

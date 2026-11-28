<script setup lang="ts">
import { ref, onMounted, watch } from 'vue'
import PanelCard from '../components/PanelCard.vue'
import { api } from '../api/client'
import { toast } from '../stores/app'
import { openModal } from '../stores/ui'
import type { L7Pattern, PortAclEntry } from '../api/types'

type Tab = 'acl' | 'l7'
const tab = ref<Tab>('acl')

/* ── 端口 ACL ───────────────────────────────────────────── */
const acls = ref<PortAclEntry[]>([])
const aclBusy = ref(false)
const aclDirty = ref(false)

async function loadAcl() {
  acls.value = await api.portAcl()
  aclDirty.value = false
}
function addAcl() {
  if (acls.value.length >= 32) {
    toast('已达上限', '端口 ACL 最多 32 条', 'warn')
    return
  }
  acls.value.push({ protocol: 'tcp', dport: '443', action: 'accept' })
  aclDirty.value = true
}
function removeAcl(i: number) {
  acls.value.splice(i, 1)
  aclDirty.value = true
}
async function saveAcl() {
  aclBusy.value = true
  try {
    await api.savePortAcl(acls.value)
    aclDirty.value = false
    toast('端口 ACL 已保存', acls.value.length + ' 条规则', 'ok')
  } finally {
    aclBusy.value = false
  }
}

/* ── L7 指纹 ────────────────────────────────────────────── */
const patterns = ref<L7Pattern[]>([])
const probe = ref('GET /api/stats HTTP/1.1')
const saved = ref(false)
const byteLen = (s: string) => new TextEncoder().encode(s).length
const first8 = (s: string) => s.slice(0, 8)

async function loadL7() {
  patterns.value = await api.l7Patterns()
}
function match(p: L7Pattern) {
  if (!p.pattern) return false
  const a = new TextEncoder().encode(probe.value.padEnd(8, '\0')).slice(0, 8)
  const b = new TextEncoder().encode(p.pattern.padEnd(8, '\0')).slice(0, 8)
  const mask = p.mask ? new TextEncoder().encode(p.mask.padEnd(8, '\0')).slice(0, 8) : new Uint8Array(8).fill(0xff)
  for (let i = 0; i < 8; i++) if ((a[i] & mask[i]) !== (b[i] & mask[i])) return false
  return true
}
async function saveL7() {
  try {
    await api.saveL7(patterns.value.filter((p) => p.pattern))
    saved.value = true
    toast('L7 指纹已保存', patterns.value.length + ' 条规则', 'ok')
    setTimeout(() => (saved.value = false), 1500)
  } catch (e) {
    toast('保存失败', String(e), 'danger')
  }
}
function removePattern(i: number) {
  patterns.value.splice(i, 1)
}

onMounted(() => {
  loadAcl()
  loadL7()
})
// 任一页签的操作可能改动另一侧计数，切回时刷新
watch(tab, (t) => {
  if (t === 'acl') loadAcl()
  else loadL7()
})
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div class="page-title">规则</div>
      <div class="page-meta">
        端口 ACL <span class="mono">{{ acls.length }} / 32</span> · L7 指纹
        <span class="mono">{{ patterns.length }} / 8</span>
      </div>
      <div class="page-actions">
        <template v-if="tab === 'acl'">
          <span v-if="aclDirty" class="state warn"><span class="dot warn"></span>未保存</span>
          <button class="btn btn-sm" @click="addAcl">新增规则</button>
          <button class="btn btn-primary btn-sm" :disabled="aclBusy" @click="saveAcl">保存</button>
        </template>
        <template v-else>
          <span class="state" :class="patterns.length >= 8 ? 'warn' : 'ok'">
            <span class="dot" :class="patterns.length >= 8 ? 'warn' : 'ok'"></span>{{ patterns.length }} / 8
          </span>
          <button class="btn btn-sm" @click="openModal('新增 L7 指纹', 'l7')">新增</button>
          <button class="btn btn-primary btn-sm" @click="saveL7">保存</button>
        </template>
      </div>
    </div>

    <PanelCard flush>
      <div class="tabs">
        <button class="tab" :class="{ active: tab === 'acl' }" @click="tab = 'acl'">
          端口 ACL <span class="nav-badge">{{ acls.length }}</span>
        </button>
        <button class="tab" :class="{ active: tab === 'l7' }" @click="tab = 'l7'">
          L7 指纹 <span class="nav-badge">{{ patterns.length }}</span>
        </button>
      </div>

      <template v-if="tab === 'acl'">
        <div class="table-wrap">
          <table class="dt">
            <thead><tr><th style="width: 160px">协议</th><th style="width: 180px">目的端口</th><th style="width: 180px">动作</th><th class="col-actions">操作</th></tr></thead>
            <tbody>
              <tr v-for="(a, i) in acls" :key="i">
                <td>
                  <select v-model="a.protocol" class="select" style="width: 120px" @change="aclDirty = true">
                    <option value="tcp">TCP</option>
                    <option value="udp">UDP</option>
                    <option value="icmp">ICMP</option>
                  </select>
                </td>
                <td><input v-model="a.dport" class="input mono" inputmode="numeric" placeholder="443" @input="aclDirty = true" /></td>
                <td>
                  <select v-model="a.action" class="select" style="width: 140px" @change="aclDirty = true">
                    <option value="accept">ACCEPT（放行）</option>
                    <option value="deny">DENY（丢弃）</option>
                  </select>
                </td>
                <td class="col-actions">
                  <div class="row-actions"><button class="btn btn-sm" @click="removeAcl(i)">删除</button></div>
                </td>
              </tr>
              <tr v-if="!acls.length"><td colspan="4" class="empty"><div class="title">暂无端口 ACL</div>最多 32 条；空表时数据面跳过匹配</td></tr>
            </tbody>
          </table>
        </div>
        <div class="panel-note">按协议 + 目的端口匹配，先于黑名单之外的其余模块；最多 32 条，超出不生效。</div>
      </template>

      <template v-else>
        <div class="l7-body">
          <div class="table-wrap">
            <table class="dt">
              <thead><tr><th style="width: 46px">#</th><th>特征串</th><th>掩码</th><th class="col-num">字节长度</th><th>在线探测</th><th class="col-actions">操作</th></tr></thead>
              <tbody>
                <tr v-for="(p, i) in patterns" :key="i">
                  <td class="muted mono">{{ i + 1 }}</td>
                  <td><input v-model="p.pattern" class="input mono" placeholder="GET /" /></td>
                  <td><input v-model="p.mask" class="input mono" placeholder="全匹配" /></td>
                  <td class="col-num mono muted">{{ byteLen(p.pattern) }} B</td>
                  <td>
                    <span class="state" :class="match(p) ? 'danger' : ''">
                      <span class="dot" :class="match(p) ? 'danger' : ''"></span>{{ match(p) ? '命中' : '不命中' }}
                    </span>
                  </td>
                  <td class="col-actions">
                    <div class="row-actions"><button class="btn btn-sm" @click="removePattern(i)">删除</button></div>
                  </td>
                </tr>
                <tr v-if="!patterns.length"><td colspan="6" class="empty"><div class="title">暂无指纹</div>添加后 L7 模块才会扫描载荷</td></tr>
              </tbody>
            </table>
          </div>
          <div class="probe">
            <div class="field">
              <label class="field-label">在线探测 · 载荷样本（不会下发数据面）</label>
              <textarea v-model="probe" class="input mono" rows="3"></textarea>
            </div>
            <div class="detail-grid" style="margin-top: 10px">
              <div class="detail-cell"><div class="dc-label">字节数</div><div class="dc-value mono">{{ byteLen(probe) }}</div></div>
              <div class="detail-cell"><div class="dc-label">前 8 字节</div><div class="dc-value mono">{{ first8(probe) }}</div></div>
              <div class="detail-cell"><div class="dc-label">保存状态</div><div class="dc-value">{{ saved ? '已保存' : '未保存' }}</div></div>
            </div>
          </div>
        </div>
        <div class="panel-note">仅匹配 TCP 载荷前 8 字节，不支持分段重组；同一时刻最多 8 条。</div>
      </template>
    </PanelCard>
  </div>
</template>

<style scoped>
.l7-body { display: grid; grid-template-columns: minmax(0, 1fr) 320px; gap: 0; }
.l7-body > .table-wrap { border-right: 1px solid var(--line, #e6e6e6); }
.probe { padding: 14px 16px; }
</style>

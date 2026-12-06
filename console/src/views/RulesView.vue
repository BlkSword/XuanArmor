<script setup lang="ts">
import '../styles/pages/rules.css'
import { ref, onMounted, watch } from 'vue'
import PanelCard from '../components/PanelCard.vue'
import { api } from '../api/client'
import { toast } from '../stores/app'
import { openModal } from '../stores/ui'
import type { L7Pattern, PortAclEntry } from '../api/types'
import UiSelect from '../components/UiSelect.vue'

const ACL_PROTOCOL_OPTIONS = [
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
  { value: 'icmp', label: 'ICMP' },
]
const ACL_ACTION_OPTIONS = [
  { value: 'accept', label: 'ACCEPT（放行）' },
  { value: 'deny', label: 'DENY（丢弃）' },
]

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
  <div class="page page-rules">
    <div class="page-head">
      <div>
        <h1 class="page-title">规则</h1>
        <div class="page-meta">
          <span>端口 ACL <span class="mono">{{ acls.length }} / 32</span></span>
          <span>·</span>
          <span>L7 指纹 <span class="mono">{{ patterns.length }} / 8</span></span>
        </div>
      </div>
      <div class="page-actions">
        <template v-if="tab === 'acl'">
          <span v-if="aclDirty" class="pill warn">未保存</span>
          <button class="btn btn-sm" @click="addAcl">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 5v14M5 12h14" /></svg>
            新增规则
          </button>
          <button class="btn btn-primary btn-sm" :disabled="aclBusy" @click="saveAcl">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12.5l4.5 4.5L19 7" /></svg>
            保存
          </button>
        </template>
        <template v-else>
          <span class="pill no-dot" :class="patterns.length >= 8 ? 'warn' : ''">{{ patterns.length }} / 8</span>
          <button class="btn btn-sm" @click="openModal('新增 L7 指纹', 'l7')">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 5v14M5 12h14" /></svg>
            新增
          </button>
          <button class="btn btn-primary btn-sm" @click="saveL7">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12.5l4.5 4.5L19 7" /></svg>
            保存
          </button>
        </template>
      </div>
    </div>

    <PanelCard flush>
      <div class="tabs" role="tablist">
        <button class="tab" role="tab" :aria-selected="tab === 'acl'" :class="{ active: tab === 'acl' }" @click="tab = 'acl'">
          端口 ACL <span class="count">{{ acls.length }}</span>
        </button>
        <button class="tab" role="tab" :aria-selected="tab === 'l7'" :class="{ active: tab === 'l7' }" @click="tab = 'l7'">
          L7 指纹 <span class="count">{{ patterns.length }}</span>
        </button>
      </div>

      <Transition name="fade" mode="out-in">
        <!-- ── 端口 ACL：可编辑行 ─────────────────────────────── -->
        <div v-if="tab === 'acl'" key="acl" class="tab-panel">
          <div class="toolbar">
            <span class="muted">每条规则按 协议 + 目的端口 精确匹配；空表时数据面跳过匹配</span>
            <div class="spacer"></div>
            <span class="muted">容量</span>
            <span class="mono">{{ acls.length }} / 32</span>
            <span class="progress cap" :class="acls.length >= 32 ? 'warn' : ''">
              <i :style="{ width: Math.min(100, (acls.length / 32) * 100) + '%' }"></i>
            </span>
          </div>
          <div class="table-wrap">
            <table class="dt">
              <thead>
                <tr>
                  <th class="col-idx">#</th>
                  <th>协议</th>
                  <th>目的端口</th>
                  <th>动作</th>
                  <th class="col-actions">操作</th>
                </tr>
              </thead>
              <TransitionGroup tag="tbody" name="rise">
                <tr v-for="(a, i) in acls" :key="i">
                  <td class="muted mono">{{ i + 1 }}</td>
                  <td>
                    <UiSelect v-model="a.protocol" :options="ACL_PROTOCOL_OPTIONS" label="协议" :min-width="84" @change="aclDirty = true" />
                  </td>
                  <td>
                    <input v-model="a.dport" class="input mono" inputmode="numeric" placeholder="443" aria-label="目的端口" @input="aclDirty = true" />
                  </td>
                  <td>
                    <UiSelect v-model="a.action" :options="ACL_ACTION_OPTIONS" label="动作" :min-width="132" @change="aclDirty = true" />
                  </td>
                  <td class="col-actions">
                    <div class="row-actions"><button class="btn btn-sm" @click="removeAcl(i)">删除</button></div>
                  </td>
                </tr>
                <tr v-if="!acls.length" key="empty">
                  <td colspan="5">
                    <div class="empty">
                      <div class="glyph">
                        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 6h16M4 12h10M4 18h6M16 12l3 3-3 3" /></svg>
                      </div>
                      <div class="title">暂无端口 ACL</div>
                      最多 32 条；空表时数据面跳过匹配
                      <button class="btn btn-sm empty-action" @click="addAcl">新增规则</button>
                    </div>
                  </td>
                </tr>
              </TransitionGroup>
            </table>
          </div>
          <div class="panel-note">按协议 + 目的端口匹配，先于黑名单之外的其余模块；最多 32 条，超出不生效。</div>
        </div>

        <!-- ── L7 指纹 + 在线探测 ─────────────────────────────── -->
        <div v-else key="l7" class="tab-panel">
          <div class="toolbar">
            <span class="muted">只匹配 TCP 载荷前 8 字节；命中即丢弃</span>
            <div class="spacer"></div>
            <span class="muted">容量</span>
            <span class="mono">{{ patterns.length }} / 8</span>
            <span class="progress cap" :class="patterns.length >= 8 ? 'warn' : ''">
              <i :style="{ width: Math.min(100, (patterns.length / 8) * 100) + '%' }"></i>
            </span>
          </div>
          <div class="l7-body">
            <div class="table-wrap">
              <table class="dt">
                <thead>
                  <tr>
                    <th class="col-idx">#</th>
                    <th>特征串</th>
                    <th>掩码</th>
                    <th class="col-num">字节长度</th>
                    <th>在线探测</th>
                    <th class="col-actions">操作</th>
                  </tr>
                </thead>
                <TransitionGroup tag="tbody" name="rise">
                  <tr v-for="(p, i) in patterns" :key="i">
                    <td class="muted mono">{{ i + 1 }}</td>
                    <td><input v-model="p.pattern" class="input mono" placeholder="GET /" aria-label="特征串" /></td>
                    <td><input v-model="p.mask" class="input mono" placeholder="全匹配" aria-label="掩码" /></td>
                    <td class="col-num">{{ byteLen(p.pattern) }} B</td>
                    <td>
                      <span class="pill" :class="match(p) ? 'danger' : 'no-dot'">{{ match(p) ? '命中' : '不命中' }}</span>
                    </td>
                    <td class="col-actions">
                      <div class="row-actions"><button class="btn btn-sm" @click="removePattern(i)">删除</button></div>
                    </td>
                  </tr>
                  <tr v-if="!patterns.length" key="empty">
                    <td colspan="6">
                      <div class="empty">
                        <div class="glyph">
                          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 6h16M4 12h10M4 18h6M16 12l3 3-3 3" /></svg>
                        </div>
                        <div class="title">暂无指纹</div>
                        添加后 L7 模块才会扫描载荷
                      </div>
                    </td>
                  </tr>
                </TransitionGroup>
              </table>
            </div>
            <div class="probe">
              <div class="field">
                <label class="field-label">在线探测 · 载荷样本（不会下发数据面）</label>
                <textarea v-model="probe" class="input mono" rows="3"></textarea>
              </div>
              <div class="detail-grid probe-grid">
                <div class="detail-cell">
                  <div class="dc-label">字节数</div>
                  <div class="dc-value mono">{{ byteLen(probe) }}</div>
                </div>
                <div class="detail-cell">
                  <div class="dc-label">前 8 字节</div>
                  <div class="dc-value mono">{{ first8(probe) }}</div>
                </div>
                <div class="detail-cell">
                  <div class="dc-label">保存状态</div>
                  <div class="dc-value">{{ saved ? '已保存' : '未保存' }}</div>
                </div>
              </div>
              <div class="probe-hint">左侧「在线探测」列按当前样本比对；改动样本不会下发数据面。</div>
            </div>
          </div>
          <div class="panel-note">仅匹配 TCP 载荷前 8 字节，不支持分段重组；同一时刻最多 8 条。</div>
        </div>
      </Transition>
    </PanelCard>
  </div>
</template>

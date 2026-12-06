<script setup lang="ts">
import { computed, toRef } from 'vue'
import ScrubFlow from './ScrubFlow.vue'
import { useTicker } from '../composables/useTicker'

/**
 * 盾甲态势：总览第一屏只回答三件事 —— 现在什么状态、进来多少、挡掉多少。
 * 平稳时几乎不动；被打时标题、配色、丢弃带一起变，其余界面不变。
 */
const props = defineProps<{
  pps: number
  dps: number
  peakPps: number
  peakDps: number
  /** 窗口内累计丢弃 / 累计入站（0~1）。 */
  windowRate: number
  danger: number
  xdpMode: string
  xdpAttached?: boolean
  /** 当前占比最高的拦截原因（没有则空）。 */
  topReason: string
  attackStart: string
  modulesOnline: number
  modulesTotal: number
  /** 链路是否正常；断链时不能显示「实时」，否则会把旧数据当成当前状态。 */
  live?: boolean
}>()

const TITLE = ['流量平稳', '正在遭受攻击', '攻击升级 · 警戒', '严重攻击 · 全力清洗']
const LEVEL = ['平稳', '关注', '警戒', '严重']
const lv = computed(() => Math.min(props.danger, 3))
/**
 * 危险等级只对「相对基线的突增」敏感（持续洪水时 EWMA 会追上来，danger 回落 0）。
 * 标题不能只看 danger：持续被清洗时 dps 仍有几十万，却显示「流量平稳 / 没有检测到攻击」
 * 会直接误导运维。这里以实际丢弃速率为准补充「正在遭受攻击」状态。
 */
const attacking = computed(() => lv.value > 0 || props.dps >= 200)
const title = computed(() => (lv.value > 0 ? TITLE[lv.value] : attacking.value ? '正在遭受攻击' : TITLE[0]))
const sub = computed(() => {
  if (lv.value > 0) {
    const parts: string[] = []
    if (props.topReason) parts.push(props.topReason + ' 为主')
    parts.push('危险等级 L' + lv.value + '（' + LEVEL[lv.value] + '）')
    if (props.attackStart) parts.push(props.attackStart + ' 开始')
    return parts.join(' · ')
  }
  if (attacking.value) {
    const parts: string[] = []
    if (props.topReason) parts.push(props.topReason + ' 为主')
    parts.push('丢弃 ' + rateText(props.dps, 'dps'))
    const rate = props.pps > 0 ? (props.dps / props.pps) * 100 : 0
    if (rate >= 1) parts.push('丢弃占比 ' + rate.toFixed(1) + '%')
    return parts.join(' · ')
  }
  return '没有检测到攻击 · ' + props.modulesOnline + ' / ' + props.modulesTotal + ' 个模块在线'
})

const xdp = computed(() => {
  if (props.xdpAttached === false) return { label: 'XDP 未挂载', tone: 'danger' }
  if (props.xdpMode === 'native') return { label: 'XDP native', tone: 'ok' }
  if (props.xdpMode === 'generic') return { label: 'XDP generic', tone: 'warn' }
  return { label: 'XDP —', tone: '' }
})

const ppsT = useTicker(toRef(props, 'pps'))
const dpsT = useTicker(toRef(props, 'dps'))
const rateT = useTicker(computed(() => (props.pps > 0 ? (props.dps / props.pps) * 100 : 0)))

/** 大数字拆成「数值 + 单位」：48.2 / Kpps。 */
function parts(n: number, suffix: string) {
  if (n >= 1e6) return { value: (n / 1e6).toFixed(2), unit: 'M' + suffix }
  if (n >= 1e3) return { value: (n / 1e3).toFixed(1), unit: 'K' + suffix }
  return { value: String(Math.round(n)), unit: suffix }
}
const ppsP = computed(() => parts(ppsT.value, 'pps'))
const dpsP = computed(() => parts(dpsT.value, 'dps'))
function rateText(n: number, suffix: string) {
  const p = parts(n, suffix)
  return p.value + ' ' + p.unit
}
</script>

<template>
  <section class="hero" :class="{ attack: props.danger > 0 || props.dps > 0 }" aria-label="盾甲态势">
    <div class="hero-status">
      <div class="hero-chips">
        <span v-if="props.live === false" class="pill danger">连接中断</span>
        <span class="pill" :class="xdp.tone">{{ xdp.label }}</span>
        <span v-if="props.danger > 0" class="pill" :class="props.danger >= 3 ? 'danger' : 'warn'">危险等级 L{{ props.danger }}</span>
      </div>
      <h2 class="hero-title">{{ title }}</h2>
      <p class="hero-sub">{{ sub }}</p>
      <div class="hero-metrics">
        <div class="hm">
          <div class="hm-label">入站</div>
          <div class="hm-value"><span>{{ ppsP.value }}</span><small>{{ ppsP.unit }}</small></div>
          <div class="hm-foot">峰值 {{ rateText(props.peakPps, 'pps') }}</div>
        </div>
        <div class="hm" :class="{ danger: props.dps > 0 }">
          <div class="hm-label">丢弃</div>
          <div class="hm-value"><span>{{ dpsP.value }}</span><small>{{ dpsP.unit }}</small></div>
          <div class="hm-foot">{{ props.peakDps > 0 ? '峰值 ' + rateText(props.peakDps, 'dps') : '窗口内无丢弃' }}</div>
        </div>
        <div class="hm">
          <div class="hm-label">拦截率</div>
          <div class="hm-value"><span>{{ rateT.toFixed(1) }}</span><small>%</small></div>
          <div class="hm-foot">窗口内 {{ (props.windowRate * 100).toFixed(1) }}%</div>
        </div>
      </div>
    </div>
    <ScrubFlow :pps="props.pps" :dps="props.dps" :modules-online="props.modulesOnline" :modules-total="props.modulesTotal" />
  </section>
</template>

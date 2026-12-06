<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import BrandLogo from './BrandLogo.vue'

/**
 * 流量清洗示意：入站 → 玄甲 → 放行 / 丢弃。
 *
 * 带厚与流量成比例：整体粗细随丢弃占比变化（丢弃占比 ≥ 25% 时最粗），
 * 丢弃带再按占比收窄；没有丢弃时只剩一条安静的细带，流动虚线停止。
 * 路径按容器宽度实时计算（ResizeObserver），所以任何宽度下盾与带都严丝合缝。
 */
const props = defineProps<{ pps: number; dps: number; modulesOnline: number; modulesTotal: number }>()

const H = 196
const el = ref<HTMLElement | null>(null)
const W = ref(620)
let ro: ResizeObserver | null = null
onMounted(() => {
  if (!el.value) return
  W.value = el.value.clientWidth || 620
  ro = new ResizeObserver(() => { if (el.value) W.value = el.value.clientWidth || 620 })
  ro.observe(el.value)
})
onBeforeUnmount(() => ro?.disconnect())

const pass = computed(() => Math.max(0, props.pps - props.dps))
const ratio = computed(() => (props.pps > 0 ? Math.min(1, props.dps / props.pps) : 0))
/**
 * 流动速度随流量变化（对数刻度）：1 pps ≈ 2.0s 走完一段虚线，1 Mpps ≈ 0.6s。
 * 放行流只要有流量就流动；丢弃流只在有丢弃时流动，并且略快于放行流。
 */
const flowDur = computed(() => {
  const t = Math.min(1, Math.log10(Math.max(1, props.pps)) / 6)
  return (2.0 - 1.4 * t).toFixed(2) + 's'
})
const flowDurDrop = computed(() => (parseFloat(flowDur.value) * 0.72).toFixed(2) + 's')
const idle = computed(() => props.pps <= 0)
/** 整体粗细：平稳 0.34，丢弃占比到 25% 时 1。 */
const k = computed(() => 0.34 + 0.66 * Math.min(1, ratio.value / 0.25))
const kd = computed(() => Math.max(0.1, k.value * Math.min(1, ratio.value / 0.25)))
const uid = 'flow' + Math.random().toString(36).slice(2, 8)

const f = (n: number) => Math.round(n * 10) / 10
const geo = computed(() => {
  const w = W.value
  const cx = w / 2, cy = H / 2, sw = 50
  const x1 = cx - sw, x2 = cx + sw, dx = w - x2
  const kk = k.value, kk2 = kd.value
  const pTop = 52, dTop = 132
  const inL = 5 * kk + 2, inR = 22 * kk + 2
  return {
    dIn: 'M0,' + f(cy - inL) + ' L' + f(x1) + ',' + f(cy - inR) + ' L' + f(x1) + ',' + f(cy + inR) + ' L0,' + f(cy + inL) + ' Z',
    dPass:
      'M' + f(x2) + ',' + f(cy - 22 * kk) +
      ' C' + f(x2 + dx * 0.35) + ',' + f(cy - 22 * kk) + ' ' + f(x2 + dx * 0.62) + ',' + f(pTop + 2) + ' ' + w + ',' + pTop +
      ' L' + w + ',' + f(pTop + 24 * kk) +
      ' C' + f(x2 + dx * 0.62) + ',' + f(pTop + 24 * kk) + ' ' + f(x2 + dx * 0.35) + ',' + f(cy + 8 * kk) + ' ' + f(x2) + ',' + f(cy + 8 * kk) + ' Z',
    dDrop:
      'M' + f(x2) + ',' + f(cy + 12 * kk2) +
      ' C' + f(x2 + dx * 0.35) + ',' + f(cy + 14 * kk2) + ' ' + f(x2 + dx * 0.62) + ',' + f(dTop - 2) + ' ' + w + ',' + dTop +
      ' L' + w + ',' + f(dTop + 12 * kk2) +
      ' C' + f(x2 + dx * 0.62) + ',' + f(dTop + 12 * kk2) + ' ' + f(x2 + dx * 0.35) + ',' + f(cy + 24 * kk2) + ' ' + f(x2) + ',' + f(cy + 24 * kk2) + ' Z',
    cIn: 'M0,' + f(cy) + ' L' + f(x1) + ',' + f(cy),
    cPass: 'M' + f(x2) + ',' + f(cy - 7 * kk) + ' C' + f(x2 + dx * 0.35) + ',' + f(cy - 7 * kk) + ' ' + f(x2 + dx * 0.62) + ',' + f(pTop + 12 * kk) + ' ' + w + ',' + f(pTop + 12 * kk),
    cDrop: 'M' + f(x2) + ',' + f(cy + 18 * kk2) + ' C' + f(x2 + dx * 0.35) + ',' + f(cy + 19 * kk2) + ' ' + f(x2 + dx * 0.62) + ',' + f(dTop + 6 * kk2) + ' ' + w + ',' + f(dTop + 6 * kk2),
  }
})

/** 速率文案：48.2 Kpps / 12.4 Kdps / 812 pps。 */
function rate(n: number, suffix: string) {
  if (n >= 1e6) return (n / 1e6).toFixed(2) + ' M' + suffix
  if (n >= 1e3) return (n / 1e3).toFixed(1) + ' K' + suffix
  return Math.round(n) + ' ' + suffix
}
</script>

<template>
  <div ref="el" class="hero-flow" :class="{ attack: props.dps > 0, calm: props.dps <= 0, idle }">
    <svg class="flow-svg" :viewBox="'0 0 ' + W + ' ' + H" aria-hidden="true" :style="{ '--flow-dur': flowDur, '--flow-dur-drop': flowDurDrop }">
      <defs>
        <linearGradient :id="uid + '-in'" x1="0" x2="1" y1="0" y2="0">
          <stop offset="0" style="stop-color: var(--viz-pass); stop-opacity: 0" />
          <stop offset="1" style="stop-color: var(--viz-pass); stop-opacity: 0.85" />
        </linearGradient>
        <linearGradient :id="uid + '-pass'" x1="0" x2="1" y1="0" y2="0">
          <stop offset="0" style="stop-color: var(--viz-pass); stop-opacity: 0.85" />
          <stop offset="1" style="stop-color: var(--viz-pass); stop-opacity: 0.22" />
        </linearGradient>
        <linearGradient :id="uid + '-drop'" x1="0" x2="1" y1="0" y2="0">
          <stop offset="0" style="stop-color: var(--viz-drop); stop-opacity: 0.95" />
          <stop offset="1" style="stop-color: var(--viz-drop); stop-opacity: 0.4" />
        </linearGradient>
      </defs>
      <path class="band in" :d="geo.dIn" :fill="'url(#' + uid + '-in)'" />
      <path class="band pass" :d="geo.dPass" :fill="'url(#' + uid + '-pass)'" />
      <path class="band drop" :d="geo.dDrop" :fill="'url(#' + uid + '-drop)'" />
      <path class="flow-dash" :d="geo.cIn" />
      <path class="flow-dash" :d="geo.cPass" />
      <path class="flow-dash drop" :d="geo.cDrop" />
    </svg>
    <div class="flow-shield"><span class="flow-ring"></span><BrandLogo :size="92" /></div>
    <div class="flow-label in"><b>{{ rate(props.pps, 'pps') }}</b><span>入站</span></div>
    <div class="flow-label pass"><b>{{ rate(pass, 'pps') }}</b><span>放行 → 协议栈</span></div>
    <div class="flow-label drop"><b>{{ rate(props.dps, 'dps') }}</b><span>丢弃 → XDP_DROP</span></div>
    <div class="flow-caption">玄甲 XDP · {{ props.modulesOnline }} / {{ props.modulesTotal }} 个模块在线</div>
  </div>
</template>

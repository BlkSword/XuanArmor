<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import Sparkline from './Sparkline.vue'
import { fmtCompact, fmtInt } from '../utils/format'

const props = defineProps<{
  label: string
  value: number | string
  /** 数值格式：compact（默认，1.2M）/ int（千分位）/ raw */
  format?: 'compact' | 'int' | 'raw'
  unit?: string
  foot?: string
  tone?: 'default' | 'ok' | 'warn' | 'danger' | 'accent'
  spark?: number[]
  sparkColor?: string
}>()

/**
 * 数字滚动（借鉴 Inspira UI 的 NumberTicker，但零依赖）：
 * 数值变化时用 requestAnimationFrame 在 380ms 内补间，初次挂载从 0 起算。
 * 系统开启「减弱动效」时直接显示目标值——无障碍优先于观感。
 */
const reduceMotion = typeof window !== 'undefined'
  && typeof window.matchMedia === 'function'
  && window.matchMedia('(prefers-reduced-motion: reduce)').matches
const animated = ref<number | null>(null)
let raf = 0

watch(
  () => props.value,
  (next, prev) => {
    if (reduceMotion || typeof next !== 'number') {
      animated.value = null
      return
    }
    const from = typeof prev === 'number' && Number.isFinite(prev) ? prev : 0
    if (!Number.isFinite(next)) {
      animated.value = null
      return
    }
    const t0 = performance.now()
    cancelAnimationFrame(raf)
    const tick = (now: number) => {
      const k = Math.min(1, (now - t0) / 380)
      const eased = 1 - Math.pow(1 - k, 3)
      animated.value = from + (next - from) * eased
      if (k < 1) raf = requestAnimationFrame(tick)
      else animated.value = null
    }
    raf = requestAnimationFrame(tick)
  },
  { immediate: true },
)
onBeforeUnmount(() => cancelAnimationFrame(raf))

const display = computed(() => {
  const v = animated.value !== null ? animated.value : props.value
  if (typeof v === 'string') return v
  const f = props.format || 'compact'
  if (f === 'raw') return String(Math.round(v))
  if (f === 'int') return fmtInt(Math.round(v))
  const { value, unit } = fmtCompact(Math.max(0, v))
  return value + (props.unit || unit)
})
const color = computed(() => {
  const map: Record<string, string> = {
    default: 'var(--text-3)', ok: 'var(--ok)', warn: 'var(--warn)',
    danger: 'var(--danger)', accent: 'var(--accent)',
  }
  return map[props.tone || 'default']
})
</script>
<template>
  <div class="kpi">
    <div class="k-label">
      <span>{{ props.label }}</span>
      <span v-if="props.tone && props.tone !== 'default'" class="dot" :class="props.tone"></span>
    </div>
    <div class="k-value">{{ display }}</div>
    <div class="k-foot">
      <Sparkline v-if="props.spark && props.spark.length > 1" :data="props.spark" :color="props.sparkColor || color" class="spark" />
      <span v-if="props.foot">{{ props.foot }}</span>
    </div>
  </div>
</template>

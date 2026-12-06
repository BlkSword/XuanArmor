<script setup lang="ts">
import { computed } from 'vue'

export interface BarItem { label: string; value: number; tone?: 'accent' | 'danger' | 'warn' | 'ok' | 'violet' | 'muted' }

const props = defineProps<{ items: BarItem[]; format?: (v: number) => string; pct?: boolean }>()
const max = computed(() => Math.max(1, ...props.items.map((i) => i.value)))
const total = computed(() => props.items.reduce((a, b) => a + b.value, 0))
const fmt = (v: number) => (props.format ? props.format(v) : v.toLocaleString())
</script>

<template>
  <div class="hbars" :class="{ 'has-pct': props.pct }">
    <!-- --i 驱动入场错峰（每条 28ms，最多 10 档） -->
    <div v-for="(b, i) in props.items" :key="b.label" class="hbar" :style="{ '--i': Math.min(i, 10) }">
      <span class="hbar-label" :title="b.label">{{ b.label }}</span>
      <span class="hbar-track">
        <span class="hbar-fill" :class="b.tone || ''" :style="{ width: Math.max(2, (b.value / max) * 100) + '%' }"></span>
      </span>
      <span class="hbar-val">{{ fmt(b.value) }}</span>
      <span v-if="props.pct && total" class="hbar-pct">{{ ((b.value / total) * 100).toFixed(1) }}%</span>
    </div>
    <div v-if="!props.items.length" class="muted" style="font-size: 11.5px">暂无数据</div>
  </div>
</template>

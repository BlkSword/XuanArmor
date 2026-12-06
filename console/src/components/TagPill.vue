<script setup lang="ts">
import { computed } from 'vue'

/**
 * 状态药丸。kind 兼容旧值（tag-ok / tag-warn / tag-danger / tag-info）与新值（ok / warn / danger）。
 * dot=false 时不画圆点（纯文本药丸，例如「限速处置 hard」）。
 */
const props = defineProps<{ text: string; kind?: string; dot?: boolean }>()
const tone = computed(() => (props.kind || '').replace(/^tag-/, ''))
</script>

<template>
  <span class="pill" :class="[tone, { 'no-dot': props.dot === false }]">{{ props.text }}</span>
</template>

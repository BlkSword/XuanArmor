<script setup lang="ts">
import { toasts } from '../stores/app'

/** 每种状态一个线性图标：成功=对勾，警告/危险=三角，提示=圆圈 i。 */
const ICON: Record<string, string> = {
  ok: 'M20 6 9 17l-5-5',
  warn: 'M12 9v4M12 17h.01M10.3 3.9 1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z',
  danger: 'M12 9v4M12 17h.01M10.3 3.9 1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z',
  info: 'M12 3a9 9 0 100 18 9 9 0 000-18zM12 16v-4M12 8h.01',
}
</script>

<template>
  <div class="toast-wrap" role="status" aria-live="polite" aria-atomic="false">
    <TransitionGroup name="toast">
      <div v-for="t in toasts" :key="t.id" class="toast" :class="t.kind">
        <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path :d="ICON[t.kind] || ICON.ok" />
        </svg>
        <div>
          <div class="t-title">{{ t.title }}</div>
          <div v-if="t.desc" class="t-desc">{{ t.desc }}</div>
        </div>
      </div>
    </TransitionGroup>
  </div>
</template>

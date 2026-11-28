<script setup lang="ts">
import { RANGE_KEYS, RANGE_LABEL, range, setRange } from '../stores/app'

/**
 * 全局时间范围选择器（v0.5.5）。
 *
 * 状态放在 stores/app，选择结果写进 URL 的 range 参数：总览、分析页共用同一个窗口，
 * 刷新或转发链接后仍是同一段数据。顶部不再各页各放一套按钮。
 */
</script>

<template>
  <div class="segmented range-switch">
    <button v-for="k in RANGE_KEYS" :key="k" :class="{ active: range === k }" @click="setRange(k)">
      {{ RANGE_LABEL[k] }}
    </button>
  </div>
</template>

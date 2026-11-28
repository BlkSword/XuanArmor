<script setup lang="ts">
import { toasts } from '../stores/app'
</script>
<template>
<div class="toast-wrap" role="status" aria-live="polite" aria-atomic="false">
  <div v-for="t in toasts" :key="t.id" class="toast" :class="t.kind">
    <div class="t-title">{{ t.title }}</div>
    <div v-if="t.desc" class="t-desc">{{ t.desc }}</div>
  </div>
</div>
</template>

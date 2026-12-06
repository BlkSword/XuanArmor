<script setup lang="ts">
/**
 * 玄甲 logo（design/xuanarmor-logo.svg 的内联版）。
 * 渐变定义在 App.vue 顶部的隐藏 <svg> 里（全文档共享一组 id），这里只画形状。
 */
const props = withDefaults(defineProps<{ size?: number }>(), { size: 30 })
</script>

<template>
  <svg
    :width="props.size" :height="props.size" viewBox="0 0 256 256"
    role="img" aria-label="XuanArmor"
  >
    <path d="M128 12 218 62v90l-30 30v14l-60 44-60-44v-14l-30-30V62Z" fill="url(#xaHex)" stroke="url(#xaEdge)" stroke-width="2.5" stroke-linejoin="round" />
    <path d="M128 12 218 62v90l-30 30v14l-60 44-60-44v-14l-30-30V62Z" fill="url(#xaGlow)" />
    <path d="M72 78l56-30 56 30v62l-56 40-56-40Z" fill="none" stroke="#BFE9FF" stroke-opacity="0.16" stroke-width="1.5" />
    <path d="M62 74 100 62l94 120-38 12Z" fill="url(#xaBladeA)" opacity="0.95" />
    <path d="M194 74 156 62 62 182l38 12Z" fill="url(#xaBladeB)" opacity="0.95" />
    <path d="M100 62 118 74l-38 12Z" fill="#F2FCFF" opacity="0.9" />
    <path d="M156 62 138 74l38 12Z" fill="#93E5FF" opacity="0.85" />
    <g stroke="#D6F6FF" stroke-opacity="0.55" stroke-width="1.5" stroke-linecap="round">
      <path d="M196 128h16" /><path d="M44 128h16" /><path d="M128 204v14" />
    </g>
    <g fill="#7DD3FC"><circle cx="214" cy="128" r="2.6" /><circle cx="42" cy="128" r="2.6" /><circle cx="128" cy="221" r="2.6" /></g>
    <circle cx="128" cy="128" r="11" fill="#0A1E36" stroke="#67E8F9" stroke-width="1.8" />
    <circle cx="128" cy="128" r="4.2" fill="#BAF3FF" />
  </svg>
</template>

<script setup lang="ts">
import { openDrawer } from '../stores/ui'

/**
 * 可点击的源 IP 单元格。
 *
 * 之前是 `<span @click>`：鼠标可点，但键盘用户（Tab）和读屏器完全无法触发
 * （审阅问题 P2-18 / FE-3）。改成原生 <button> 后天然支持 Tab/Enter/Space，
 * 样式由 `button.cell-link` 复位成链接外观。
 */
const props = withDefaults(defineProps<{ ip: string; count?: number }>(), { count: 0 })

function open() {
  openDrawer('IP 详情', 'ip', { ip: props.ip, count: props.count })
}

defineExpose({ open })
</script>

<template>
  <button type="button" class="mono cell-link" :title="`查看 ${props.ip} 的详情`" @click="open">
    {{ props.ip }}
  </button>
</template>

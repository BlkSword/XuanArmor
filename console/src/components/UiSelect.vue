<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import type { SelectOption } from './select'

/**
 * 自定义下拉（替代原生 <select>）。
 *
 * 原生下拉的弹层由操作系统绘制，背景 / 高亮色 / 圆角都跟随系统主题，
 * 和「墨甲」的深色界面放在一起会像另一个产品。这里用按钮 + 列表框自己画，
 * 弹层 Teleport 到 body 并按触发器位置定位，不受表格 / 面板的 overflow 裁剪。
 *
 * 键盘：↑ ↓ Home End 移动、Enter / Space 选中、Esc 关闭、Tab 关闭并继续走焦点、
 * 直接敲字母按首字母跳到对应项（600ms 内连续输入算一次）。
 * 焦点始终留在触发器上（aria-activedescendant 指向高亮项），关闭后焦点不丢。
 */
const props = withDefaults(defineProps<{
  modelValue: string | number
  options: SelectOption[]
  /** 无障碍名称（没有可见 label 的工具条下拉必填）。 */
  label?: string
  disabled?: boolean
  placeholder?: string
  /** 触发器最小宽度（px）。表格行里用 84，工具条默认 112。 */
  minWidth?: number
}>(), { minWidth: 112 })

const emit = defineEmits<{
  (e: 'update:modelValue', v: string | number): void
  (e: 'change', v: string | number): void
}>()

const uid = 'ui-select-' + Math.random().toString(36).slice(2, 8)
const rootRef = ref<HTMLElement | null>(null)
const triggerRef = ref<HTMLButtonElement | null>(null)
const popRef = ref<HTMLElement | null>(null)
const open = ref(false)
const active = ref(-1)
const popStyle = ref<Record<string, string>>({})

const current = computed(() => props.options.find((o) => o.value === props.modelValue))
const currentIndex = computed(() => props.options.findIndex((o) => o.value === props.modelValue))

function enabledIndex(from: number, step: 1 | -1): number {
  const n = props.options.length
  if (!n) return -1
  let i = from
  for (let k = 0; k < n; k++) {
    i = (i + step + n) % n
    if (!props.options[i].disabled) return i
  }
  return -1
}

function position() {
  const el = triggerRef.value
  if (!el) return
  const r = el.getBoundingClientRect()
  const optH = 30
  const need = Math.min(props.options.length * optH + 8, 288)
  const gap = 4
  const below = window.innerHeight - r.bottom - gap
  const above = r.top - gap
  const placeAbove = below < need && above > below
  const maxH = Math.max(120, Math.min(288, placeAbove ? above : below))
  const h = Math.min(need, maxH)
  const width = Math.max(r.width, props.minWidth)
  popStyle.value = {
    left: Math.max(8, Math.min(r.left, window.innerWidth - width - 8)) + 'px',
    top: (placeAbove ? r.top - gap - h : r.bottom + gap) + 'px',
    width: width + 'px',
    maxHeight: maxH + 'px',
  }
}

async function openList(index?: number) {
  if (props.disabled || !props.options.length) return
  open.value = true
  active.value = index ?? (currentIndex.value >= 0 ? currentIndex.value : enabledIndex(-1, 1))
  await nextTick()
  position()
  scrollActive()
}
function close(refocus = false) {
  if (!open.value) return
  open.value = false
  if (refocus) triggerRef.value?.focus()
}
function toggle() {
  if (open.value) close()
  else openList()
}
function pick(o: SelectOption | undefined) {
  if (!o || o.disabled) return
  if (o.value !== props.modelValue) {
    emit('update:modelValue', o.value)
    emit('change', o.value)
  }
  close(true)
}
function scrollActive() {
  nextTick(() => {
    popRef.value?.querySelector<HTMLElement>('[data-active="true"]')?.scrollIntoView({ block: 'nearest' })
  })
}
function move(step: 1 | -1) {
  const i = enabledIndex(active.value < 0 ? (step === 1 ? -1 : 0) : active.value, step)
  if (i >= 0) {
    active.value = i
    scrollActive()
  }
}

let typeBuf = ''
let typeTimer: number | undefined
function typeahead(key: string) {
  if (key.length !== 1 || key === ' ') return
  typeBuf += key.toLowerCase()
  window.clearTimeout(typeTimer)
  typeTimer = window.setTimeout(() => { typeBuf = '' }, 600)
  const i = props.options.findIndex((o) => !o.disabled && o.label.toLowerCase().startsWith(typeBuf))
  if (i >= 0) {
    active.value = i
    scrollActive()
  }
}

function onKeydown(e: KeyboardEvent) {
  if (props.disabled) return
  if (!open.value) {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Enter' || e.key === ' ') {
      e.preventDefault()
      if (e.key === 'ArrowUp') openList(enabledIndex(0, -1))
      else openList()
    }
    return
  }
  switch (e.key) {
    case 'ArrowDown': e.preventDefault(); move(1); break
    case 'ArrowUp': e.preventDefault(); move(-1); break
    case 'Home': e.preventDefault(); active.value = enabledIndex(-1, 1); scrollActive(); break
    case 'End': e.preventDefault(); active.value = enabledIndex(0, -1); scrollActive(); break
    case 'Enter':
    case ' ': e.preventDefault(); pick(props.options[active.value]); break
    case 'Escape': e.preventDefault(); e.stopPropagation(); close(true); break
    case 'Tab': close(); break
    default: typeahead(e.key)
  }
}

function onPointerDown(e: MouseEvent) {
  if (!open.value) return
  const t = e.target as Node
  if (rootRef.value?.contains(t) || popRef.value?.contains(t)) return
  close()
}
function onViewportChange() {
  if (open.value) position()
}

onMounted(() => {
  document.addEventListener('mousedown', onPointerDown, true)
  window.addEventListener('scroll', onViewportChange, true)
  window.addEventListener('resize', onViewportChange)
})
onBeforeUnmount(() => {
  document.removeEventListener('mousedown', onPointerDown, true)
  window.removeEventListener('scroll', onViewportChange, true)
  window.removeEventListener('resize', onViewportChange)
  window.clearTimeout(typeTimer)
})

// 选项集合变化（筛选联动）时，高亮项不能指向已不存在的下标
watch(() => props.options, () => {
  if (open.value) {
    if (active.value >= props.options.length) active.value = props.options.length - 1
    position()
  }
})
</script>

<template>
  <div ref="rootRef" class="ui-select" :class="{ open, disabled: props.disabled }" :style="{ '--ui-select-min': props.minWidth + 'px' }">
    <button
      ref="triggerRef"
      type="button"
      class="ui-select-trigger"
      role="combobox"
      :aria-label="props.label"
      :aria-expanded="open"
      aria-haspopup="listbox"
      :aria-controls="uid + '-list'"
      :aria-activedescendant="open && active >= 0 ? uid + '-opt-' + active : undefined"
      :disabled="props.disabled"
      @click="toggle"
      @keydown="onKeydown"
    >
      <span class="ui-select-value" :class="{ placeholder: !current }">{{ current ? current.label : (props.placeholder || '请选择') }}</span>
      <svg class="ui-select-chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <path d="M6 9l6 6 6-6" />
      </svg>
    </button>

    <Teleport to="body">
      <Transition name="ui-select-pop">
        <div
          v-if="open"
          ref="popRef"
          :id="uid + '-list'"
          class="ui-select-pop"
          role="listbox"
          :aria-label="props.label"
          :style="popStyle"
        >
          <button
            v-for="(o, i) in props.options"
            :id="uid + '-opt-' + i"
            :key="String(o.value)"
            type="button"
            role="option"
            class="ui-select-opt"
            :class="{ active: i === active, selected: o.value === props.modelValue }"
            :aria-selected="o.value === props.modelValue"
            :data-active="i === active ? 'true' : undefined"
            :disabled="o.disabled"
            tabindex="-1"
            @mouseenter="active = i"
            @click="pick(o)"
          >
            <span class="ui-select-opt-label">{{ o.label }}</span>
            <svg v-if="o.value === props.modelValue" class="ui-select-check" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M20 6 9 17l-5-5" />
            </svg>
          </button>
        </div>
      </Transition>
    </Teleport>
  </div>
</template>

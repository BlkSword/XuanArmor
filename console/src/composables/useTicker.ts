import { onBeforeUnmount, ref, watch, type Ref } from 'vue'

/**
 * 数字滚动：数值变化时在 duration 内从旧值补间到新值（ease-out cubic）。
 * 系统开启「减弱动效」时直接显示目标值 —— 无障碍优先于观感。
 */
export function useTicker(source: Ref<number> | (() => number), duration = 380) {
  const display = ref(0)
  let raf = 0
  const reduce =
    typeof window !== 'undefined' &&
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches

  watch(
    source,
    (next, prev) => {
      cancelAnimationFrame(raf)
      if (reduce || !Number.isFinite(next)) {
        display.value = next
        return
      }
      const from = typeof prev === 'number' && Number.isFinite(prev) ? prev : 0
      const t0 = performance.now()
      const tick = (now: number) => {
        const k = Math.min(1, (now - t0) / duration)
        const eased = 1 - Math.pow(1 - k, 3)
        display.value = from + (next - from) * eased
        if (k < 1) raf = requestAnimationFrame(tick)
        else display.value = next
      }
      raf = requestAnimationFrame(tick)
    },
    { immediate: true },
  )

  onBeforeUnmount(() => cancelAnimationFrame(raf))
  return display
}

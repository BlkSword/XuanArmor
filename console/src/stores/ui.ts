import { reactive } from 'vue'

export const drawer = reactive<{ open: boolean; title: string; kind: string; payload: Record<string, unknown> | null }>({
  open: false, title: '', kind: '', payload: null,
})
export function openDrawer(title: string, kind: string, payload: Record<string, unknown> = {}) {
  drawer.open = true; drawer.title = title; drawer.kind = kind; drawer.payload = payload
}
export function closeDrawer() { drawer.open = false }

export const modal = reactive<{ open: boolean; title: string; kind: string; payload: Record<string, unknown> | null }>({
  open: false, title: '', kind: '', payload: null,
})
export function openModal(title: string, kind: string, payload: Record<string, unknown> = {}) {
  modal.open = true; modal.title = title; modal.kind = kind; modal.payload = payload
}
export function closeModal() { modal.open = false }

/**
 * Promise 版确认框：复用全局 ModalDialog 的遮罩与样式。
 * 点「确认」解析为 true；点取消 / 关闭 / 点遮罩 / 按 Esc 一律解析为 false。
 */
export function openConfirm(title: string, message: string): Promise<boolean> {
  return new Promise((resolve) => {
    openModal(title, 'confirm', { message, resolve })
  })
}

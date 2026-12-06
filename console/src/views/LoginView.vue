<script setup lang="ts">
import '../styles/pages/login.css'
import { onMounted, ref } from 'vue'
import BrandLogo from '../components/BrandLogo.vue'
import { api } from '../api/client'
import { toast } from '../stores/app'

const token = ref('')
const show = ref(false)
const busy = ref(false)
const error = ref('')

/** 控制台自身版本（构建时注入），登录前也能显示。 */
const appVersion = __APP_VERSION__
/**
 * 节点版本与网卡：只在回环地址上预读（127.0.0.1 / localhost / ::1 按设计免令牌）。
 * 远程浏览器未认证时 /api/config 必然 401——以前这里会静默吞掉，但浏览器仍会把
 * 401 打进控制台；登录页不该出现任何业务请求失败的噪音，所以远程直接跳过。
 */
const nodeMeta = ref({ version: '', iface: '' })
const isLoopback = /^(127\.0\.0\.1|localhost|\[::1\]|::1)$/.test(location.hostname)

onMounted(async () => {
  if (!isLoopback) return
  try {
    const c = await api.config()
    if (c && (c.version || c.interface)) {
      nodeMeta.value = { version: c.version || '', iface: c.interface || '' }
    }
  } catch { /* 未认证或离线：保持空白 */ }
})

async function submit() {
  if (!token.value) {
    error.value = '请输入访问令牌'
    return
  }
  busy.value = true
  error.value = ''
  try {
    const res = await fetch('/api/auth/login', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: token.value }),
    })
    if (res.status === 401) {
      error.value = '令牌无效，请检查节点配置中的 api_token'
      return
    }
    if (res.status === 429) {
      error.value = '尝试过于频繁，请稍后再试'
      return
    }
    if (!res.ok) {
      error.value = `登录失败（HTTP ${res.status}）`
      return
    }
    // 认证凭据完全由后端以 HttpOnly Cookie 下发；明文令牌仅用于本次登录请求，
    // 不写入内存/存储，避免 XSS 读取或 Authorization 头覆盖 Cookie（P0-3）。
    token.value = ''
    toast('登录成功', '欢迎回到 XuanArmor 控制台', 'ok')
    window.location.assign('/#/overview')
  } catch {
    // 网络不可达：明确报错，绝不静默切到演示数据 —— 把样例数据当成真实防护状态
    // 会让运维误判节点仍在防护。需要演示数据时请显式使用 ?mock=1 或直接打开离线 HTML。
    error.value = '无法连接 XuanArmor 节点（网络错误），未登录'
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="login">
    <div class="login-brand">
      <div class="login-logo">
        <BrandLogo :size="36" />
        <span>XuanArmor · 玄甲</span>
      </div>

      <div>
        <h1 class="login-headline">在流量进入内核之前，<em>把它拦下来</em>。</h1>
        <div class="login-features">
          <div class="login-feature">
            <span class="ico">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <rect x="4" y="4" width="16" height="16" rx="2" />
                <rect x="9" y="9" width="6" height="6" />
                <path d="M9 2v2M15 2v2M9 20v2M15 20v2M2 9h2M2 15h2M20 9h2M20 15h2" />
              </svg>
            </span>
            <div><b>eBPF / XDP 线速清洗</b>包还没进内核协议栈就已经被判掉，不占应用线程。</div>
          </div>
          <div class="login-feature">
            <span class="ico">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              </svg>
            </span>
            <div><b>11 个防护模块协同</b>SYN / UDP / ICMP Flood、端口聚合限速、L7 指纹、GeoIP、信任评分。</div>
          </div>
          <div class="login-feature">
            <span class="ico">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <rect x="9" y="2" width="6" height="6" rx="1" />
                <rect x="16" y="16" width="6" height="6" rx="1" />
                <rect x="2" y="16" width="6" height="6" rx="1" />
                <path d="M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3M12 12V8" />
              </svg>
            </span>
            <div><b>分布式协同免疫</b>一个节点发现威胁，Hub 把策略同步给全部节点。</div>
          </div>
        </div>
      </div>

      <div class="login-meta">
        <span v-if="nodeMeta.version" class="mono">节点 v{{ nodeMeta.version }}</span>
        <span v-if="nodeMeta.iface" class="mono">网卡 {{ nodeMeta.iface }}</span>
        <span class="mono">控制台 v{{ appVersion }}</span>
      </div>
    </div>

    <div class="login-form">
      <h1>登录控制台</h1>
      <p class="lead">
        使用节点配置文件中的 <span class="mono">api_token</span> 完成认证；
        凭据由服务端以 HttpOnly Cookie 下发，浏览器不保存明文。
      </p>

      <div class="login-fields">
        <div class="field">
          <label class="field-label" for="login-token">访问令牌</label>
          <div class="token-row">
            <input
              id="login-token"
              v-model="token"
              class="input mono"
              :type="show ? 'text' : 'password'"
              placeholder="xuanarmor-••••••••"
              @keyup.enter="submit"
            />
            <button class="btn btn-sm" type="button" @click="show = !show">{{ show ? '隐藏' : '显示' }}</button>
          </div>
        </div>

        <div v-if="error" class="login-error" role="alert">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <circle cx="12" cy="12" r="9" />
            <path d="M12 8v4M12 16h.01" />
          </svg>
          <span>{{ error }}</span>
        </div>

        <button class="btn btn-primary" type="button" :disabled="busy" @click="submit">
          {{ busy ? '验证中…' : '进入控制台' }}
        </button>
      </div>

      <div class="login-foot">
        忘记令牌？在本机执行 <code>sudo xuanarmor reset-token</code> 生成新的。<br />
        凭据以 HttpOnly Cookie 保存，不写入浏览器本地存储；本机 CLI 通过 127.0.0.1 访问时免令牌。
      </div>
    </div>
  </div>
</template>

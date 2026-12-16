<script setup>
import { computed, onBeforeUnmount, ref } from 'vue';
import logoUrl from '../assets/yopu-logo.svg';

const steps = [
  { n: 1, short: '连接设备', sub: '发现设备，确认 UDID 与系统版本' },
  { n: 2, short: '准备签名', sub: '配置认证方式或导入本地材料' },
  { n: 3, short: '选择 HAP', sub: '解析包名、版本、模块与设备类型' },
  { n: 4, short: '签名安装', sub: '签名、安装，并记录 Profile 到期日' },
];

const devices = [
  {
    name: 'Mate 70 Pro',
    os: 'HarmonyOS 7.0',
    mode: '无线调试',
    addr: '192.168.1.24:8710',
    udid: '•••• •••• 7A3F',
  },
  {
    name: 'Pura 80',
    os: 'HarmonyOS 7.0',
    mode: 'USB',
    addr: 'USB',
    udid: '•••• •••• 2C19',
  },
];

const authModes = {
  service: {
    signMethod: 'Service Account · 本机签名',
    note: '使用 AGC 服务账号私有密钥 JSON 与项目 appId，在本机签发 PS256 JWT 调用官方 Connect API。',
  },
  oauth: {
    signMethod: 'OAuth 授权码 · 本机签名',
    note: '授权在系统浏览器里完成，工具不接触密码；authorization code 通过本机回环回调自动接收。',
  },
  imported: {
    signMethod: '导入的本地材料 · 离线签名',
    note: '导入 DevEco 生成的 p12 / p7b，无需登录华为账号即可离线签名；桌面端另需 cer 与 keyAlias。',
  },
};

const installStages = [
  '生成密钥与 CSR',
  '申请调试证书',
  '申请调试 Profile',
  '本机签名 HAP',
  '安装到目标设备',
];

const step = ref(1);
const connection = ref('wireless');
const deviceIndex = ref(0);
const authMode = ref('service');
const phase = ref('idle');
const progress = ref(0);
let timer = null;

const currentDevice = computed(() => devices[deviceIndex.value] ?? devices[0]);
const stageIndex = computed(() => {
  if (phase.value === 'done') return installStages.length;
  return Math.min(installStages.length - 1, Math.floor(progress.value / 20));
});
const primaryLabel = computed(() => {
  if (step.value < 4) return '下一步';
  if (phase.value === 'running') return '正在处理…';
  if (phase.value === 'done') return '重新演示';
  return '签名并安装';
});

function stopTimer() {
  if (timer) {
    window.clearInterval(timer);
    timer = null;
  }
}

function selectStep(n) {
  if (n === step.value) return;
  stopTimer();
  phase.value = 'idle';
  progress.value = 0;
  step.value = n;
}

function runInstall() {
  stopTimer();
  phase.value = 'running';
  progress.value = 0;
  timer = window.setInterval(() => {
    progress.value = Math.min(100, progress.value + 1.5);
    if (progress.value >= 100) {
      stopTimer();
      phase.value = 'done';
    }
  }, 75);
}

function nextAction() {
  if (step.value < 4) {
    selectStep(step.value + 1);
    return;
  }
  if (phase.value === 'running') return;
  runInstall();
}

function prevAction() {
  if (step.value > 1) selectStep(step.value - 1);
}

function stageState(index) {
  if (phase.value === 'done') return 'is-done';
  if (progress.value >= (index + 1) * 20) return 'is-done';
  if (index === stageIndex.value) return 'is-active';
  return '';
}

onBeforeUnmount(stopTimer);
</script>

<template>
  <div class="demo">
    <nav class="demo-nav" aria-label="向导步骤">
      <button
        v-for="item in steps"
        :key="item.n"
        type="button"
        class="demo-step"
        :class="{ 'is-active': step === item.n }"
        :aria-pressed="step === item.n"
        @click="selectStep(item.n)"
      >
        <span class="demo-step__num">0{{ item.n }}</span>
        <span class="demo-step__text">
          <strong>{{ item.short }}</strong>
          <small>{{ item.sub }}</small>
        </span>
      </button>
      <p class="demo-tip">
        这是可点击的界面示意。按顺序走完四步，或直接点任意一步查看对应界面。
      </p>
    </nav>

    <div class="window">
      <div class="window__bar">
        <div class="window__dots" aria-hidden="true"><i></i><i></i><i></i></div>
        <div class="window__title">
          <img :src="logoUrl" alt="" width="22" height="22" />
          <span>有谱助手 · 桌面端</span>
          <em>界面示意</em>
        </div>
        <span class="window__count" aria-hidden="true">{{ step }} / 4</span>
      </div>

      <ol class="window__steps" aria-label="当前演示进度">
        <li v-for="item in steps" :key="item.n">
          <button
            type="button"
            class="ws"
            :class="{ 'is-active': step === item.n, 'is-done': item.n < step || (item.n === 4 && phase === 'done') }"
            :aria-current="step === item.n ? 'step' : undefined"
            :aria-label="`第 ${item.n} 步：${item.short}`"
            @click="selectStep(item.n)"
          >
            <span class="ws__num">
              <svg
                v-if="item.n < step || (item.n === 4 && phase === 'done')"
                viewBox="0 0 16 16"
                width="11"
                height="11"
                aria-hidden="true"
              >
                <path
                  d="m3.2 8.4 3 3 6.6-6.8"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="2"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                />
              </svg>
              <template v-else>{{ item.n }}</template>
            </span>
            <span class="ws__label">{{ item.short }}</span>
          </button>
        </li>
      </ol>

      <div class="window__body">
        <Transition name="panel" mode="out-in">
          <section v-if="step === 1" key="s1" class="panel" aria-label="第一步：连接设备">
            <header class="panel__head">
              <div>
                <span class="panel__kicker">步骤 01</span>
                <h3>连接目标设备</h3>
              </div>
              <span class="tag">发现 2 台</span>
            </header>
            <p class="panel__desc">
              通过 USB 或目标设备“无线调试”页面显示的地址连接，读取 UDID、型号与系统版本。
            </p>

            <div class="seg" role="group" aria-label="连接方式">
              <button
                type="button"
                :class="{ 'is-active': connection === 'wireless' }"
                :aria-pressed="connection === 'wireless'"
                @click="connection = 'wireless'"
              >
                无线调试
              </button>
              <button
                type="button"
                :class="{ 'is-active': connection === 'usb' }"
                :aria-pressed="connection === 'usb'"
                @click="connection = 'usb'"
              >
                USB
              </button>
            </div>

            <div v-if="connection === 'wireless'" class="fake-input">
              <span>192.168.1.24:8710</span>
              <span class="ok">已连接</span>
            </div>
            <div v-else class="fake-input fake-input--static">
              <span>通过 USB 自动发现设备</span>
              <span class="ok">已授权</span>
            </div>

            <div class="device-list" role="group" aria-label="选择目标设备">
              <button
                v-for="(device, index) in devices"
                :key="device.name"
                type="button"
                class="device"
                :class="{ 'is-selected': deviceIndex === index }"
                :aria-pressed="deviceIndex === index"
                @click="deviceIndex = index"
              >
                <span class="device__icon" aria-hidden="true">
                  <svg viewBox="0 0 24 24" width="19" height="19">
                    <rect
                      x="6.5"
                      y="2.5"
                      width="11"
                      height="19"
                      rx="2.6"
                      fill="none"
                      stroke="currentColor"
                      stroke-width="1.7"
                    />
                    <path d="M10.5 18.2h3" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" />
                  </svg>
                </span>
                <span class="device__main">
                  <strong>{{ device.name }}</strong>
                  <small>{{ device.os }} · {{ device.mode }}</small>
                  <em>UDID {{ device.udid }}</em>
                </span>
                <span class="device__check" aria-hidden="true">
                  <svg v-if="deviceIndex === index" viewBox="0 0 16 16" width="12" height="12">
                    <path
                      d="m3.2 8.4 3 3 6.6-6.8"
                      fill="none"
                      stroke="currentColor"
                      stroke-width="2"
                      stroke-linecap="round"
                      stroke-linejoin="round"
                    />
                  </svg>
                </span>
              </button>
            </div>
          </section>

          <section v-else-if="step === 2" key="s2" class="panel" aria-label="第二步：准备调试签名">
            <header class="panel__head">
              <div>
                <span class="panel__kicker">步骤 02</span>
                <h3>准备调试签名</h3>
              </div>
              <span class="tag tag--green">签名材料已就绪</span>
            </header>
            <p class="panel__desc">
              用你自己的华为开发者账号申请调试证书与 Profile，或导入 DevEco 生成的本地材料离线签名。
            </p>

            <div class="auth-tabs" role="group" aria-label="选择认证方式">
              <button
                type="button"
                :class="{ 'is-active': authMode === 'service' }"
                :aria-pressed="authMode === 'service'"
                @click="authMode = 'service'"
              >
                Service Account
                <em>推荐</em>
              </button>
              <button
                type="button"
                :class="{ 'is-active': authMode === 'oauth' }"
                :aria-pressed="authMode === 'oauth'"
                @click="authMode = 'oauth'"
              >
                OAuth 授权
              </button>
              <button
                type="button"
                :class="{ 'is-active': authMode === 'imported' }"
                :aria-pressed="authMode === 'imported'"
                @click="authMode = 'imported'"
              >
                本地材料
              </button>
            </div>

            <div class="auth-card">
              <template v-if="authMode === 'service'">
                <div class="kv">
                  <span>appId</span>
                  <strong>1048 •••• ••••</strong>
                </div>
                <div class="kv">
                  <span>服务账号密钥</span>
                  <strong>service-account.json <em class="ok">已导入</em></strong>
                </div>
              </template>
              <template v-else-if="authMode === 'oauth'">
                <div class="kv">
                  <span>登录方式</span>
                  <strong>系统浏览器授权 <em class="ok">已登录</em></strong>
                </div>
                <div class="kv">
                  <span>本机回调地址</span>
                  <strong>127.0.0.1:17840/callback</strong>
                </div>
              </template>
              <template v-else>
                <div class="kv">
                  <span>密钥库 / Profile</span>
                  <strong>debug.p12 · debug.p7b <em class="ok">已导入</em></strong>
                </div>
                <div class="kv">
                  <span>桌面端另需</span>
                  <strong>debug.cer · keyAlias</strong>
                </div>
              </template>
              <p class="auth-note">{{ authModes[authMode].note }}</p>
            </div>

            <div class="ready-row">
              <span class="ready-row__icon" aria-hidden="true">
                <svg viewBox="0 0 16 16" width="12" height="12">
                  <path
                    d="m3.2 8.4 3 3 6.6-6.8"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="2"
                    stroke-linecap="round"
                    stroke-linejoin="round"
                  />
                </svg>
              </span>
              <div class="ready-row__text">
                <strong>调试证书 + Profile</strong>
                <small>Profile 有效期至 2027-12-16，以 AGC 返回或文件为准</small>
              </div>
              <span class="ready-row__chip">已申请</span>
            </div>
          </section>

          <section v-else-if="step === 3" key="s3" class="panel" aria-label="第三步：选择 HAP 安装包">
            <header class="panel__head">
              <div>
                <span class="panel__kicker">步骤 03</span>
                <h3>选择 HAP 安装包</h3>
              </div>
              <span class="tag">清单已解析</span>
            </header>
            <p class="panel__desc">选中 .hap 文件后会读取清单，确认包名、版本、模块与设备类型后再进入签名。</p>

            <div class="file-card">
              <span class="file-card__icon" aria-hidden="true">HAP</span>
              <span class="file-card__main">
                <strong>笔记_2.4.1.hap</strong>
                <span>18.6 MB · 本机文件</span>
              </span>
              <span class="mini-tag">重新选择</span>
            </div>

            <dl class="manifest">
              <div>
                <dt>包名</dt>
                <dd>com.example.notes</dd>
              </div>
              <div>
                <dt>版本</dt>
                <dd>2.4.1 (20401)</dd>
              </div>
              <div>
                <dt>模块</dt>
                <dd>entry</dd>
              </div>
              <div>
                <dt>设备类型</dt>
                <dd>phone · tablet</dd>
              </div>
            </dl>
            <p class="panel__fine">清单只在本机解析，HAP 文件不会上传。</p>
          </section>

          <section v-else key="s4" class="panel" aria-label="第四步：签名并安装">
            <header class="panel__head">
              <div>
                <span class="panel__kicker">步骤 04</span>
                <h3>签名并安装</h3>
              </div>
              <span class="tag" :class="{ 'tag--green': phase === 'done' }">
                {{ phase === 'done' ? '安装完成' : phase === 'running' ? '正在处理' : '准备就绪' }}
              </span>
            </header>
            <p class="panel__desc">
              签名后的 HAP 会通过 hdc 安装到目标设备，并记录 Profile 到期时间，方便到期前提醒续签。
            </p>

            <dl class="summary">
              <div>
                <dt>目标设备</dt>
                <dd>{{ currentDevice.name }}</dd>
              </div>
              <div>
                <dt>安装包</dt>
                <dd>笔记 2.4.1</dd>
              </div>
              <div>
                <dt>签名方式</dt>
                <dd>{{ authModes[authMode].signMethod }}</dd>
              </div>
            </dl>

            <div v-if="phase === 'idle'" class="ready-box">
              <span class="ready-box__icon" aria-hidden="true">
                <svg viewBox="0 0 24 24" width="20" height="20">
                  <path
                    d="M12 3v12m0 0 4.5-4.5M12 15l-4.5-4.5M5 19.5h14"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="1.8"
                    stroke-linecap="round"
                    stroke-linejoin="round"
                  />
                </svg>
              </span>
              <div>
                <strong>准备就绪</strong>
                <span>点击“签名并安装”，查看从申请材料到安装的完整过程。</span>
              </div>
            </div>

            <div v-else-if="phase === 'running'" class="progress-box" aria-live="polite">
              <div class="progress-box__top">
                <strong>{{ installStages[stageIndex] }}</strong>
                <span>{{ Math.round(progress) }}%</span>
              </div>
              <div
                class="progress-track"
                role="progressbar"
                aria-label="签名安装进度"
                aria-valuemin="0"
                aria-valuemax="100"
                :aria-valuenow="Math.round(progress)"
              >
                <span :style="{ width: `${progress}%` }"></span>
              </div>
              <ol class="stage-list">
                <li v-for="(stage, index) in installStages" :key="stage" :class="stageState(index)">
                  <span class="stage-dot" aria-hidden="true">
                    <svg v-if="stageState(index) === 'is-done'" viewBox="0 0 16 16" width="9" height="9">
                      <path
                        d="m3.2 8.4 3 3 6.6-6.8"
                        fill="none"
                        stroke="currentColor"
                        stroke-width="2.2"
                        stroke-linecap="round"
                        stroke-linejoin="round"
                      />
                    </svg>
                    <i v-else-if="stageState(index) === 'is-active'"></i>
                  </span>
                  {{ stage }}
                </li>
              </ol>
            </div>

            <div v-else class="success-box" role="status">
              <span class="success-box__icon" aria-hidden="true">
                <svg viewBox="0 0 20 20" width="20" height="20">
                  <path
                    d="m4 10.4 4 4 8-8.4"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="2.2"
                    stroke-linecap="round"
                    stroke-linejoin="round"
                  />
                </svg>
              </span>
              <div>
                <strong>已安装到 {{ currentDevice.name }}</strong>
                <p>在目标设备桌面找到「笔记」。Profile 有效期至 2027-12-16，到期前 7 天开始提醒。</p>
              </div>
            </div>
          </section>
        </Transition>
      </div>

      <div class="window__foot">
        <button
          type="button"
          class="win-btn win-btn--ghost"
          :disabled="step === 1 || phase === 'running'"
          @click="prevAction"
        >
          上一步
        </button>
        <span class="window__foot-note">
          {{ step === 4 ? '演示不会连接真实设备' : '点击“下一步”继续体验' }}
        </span>
        <button
          type="button"
          class="win-btn win-btn--primary"
          :disabled="phase === 'running'"
          @click="nextAction"
        >
          {{ primaryLabel }}
          <svg v-if="step < 4" viewBox="0 0 20 20" width="15" height="15" aria-hidden="true">
            <path
              d="M4 10h12m0 0-4.5-4.5M16 10l-4.5 4.5"
              fill="none"
              stroke="currentColor"
              stroke-width="1.8"
              stroke-linecap="round"
              stroke-linejoin="round"
            />
          </svg>
        </button>
      </div>
    </div>
  </div>
</template>

<style scoped>
.demo {
  display: grid;
  grid-template-columns: 286px minmax(0, 1fr);
  gap: clamp(20px, 3vw, 40px);
  align-items: start;
}

.demo-nav {
  position: sticky;
  top: 104px;
  display: flex;
  flex-direction: column;
  gap: 5px;
}

.demo-step {
  display: flex;
  gap: 14px;
  width: 100%;
  padding: 16px;
  border: 1px solid transparent;
  border-radius: 16px;
  text-align: left;
  transition:
    background-color 0.2s ease,
    border-color 0.2s ease;
}

.demo-step:hover {
  background: rgba(255, 255, 255, 0.04);
}

.demo-step.is-active {
  border-color: rgba(255, 255, 255, 0.13);
  background: rgba(255, 255, 255, 0.065);
}

.demo-step__num {
  padding-top: 4px;
  color: rgba(255, 255, 255, 0.34);
  font-family: "Archivo Variable", sans-serif;
  font-size: 0.74rem;
  font-stretch: 110%;
  font-weight: 700;
  letter-spacing: 0.05em;
  transition: color 0.2s ease;
}

.demo-step.is-active .demo-step__num {
  color: var(--green-bright);
}

.demo-step__text strong {
  display: block;
  color: rgba(255, 255, 255, 0.7);
  font-size: 1.08rem;
  font-weight: 720;
  letter-spacing: -0.025em;
  transition: color 0.2s ease;
}

.demo-step.is-active .demo-step__text strong,
.demo-step:hover .demo-step__text strong {
  color: #fff;
}

.demo-step__text small {
  display: block;
  margin-top: 4px;
  color: rgba(255, 255, 255, 0.4);
  font-size: 0.77rem;
  line-height: 1.55;
}

.demo-tip {
  margin-top: 16px;
  padding: 4px 0 4px 16px;
  border-left: 2px solid var(--green);
  color: rgba(255, 255, 255, 0.52);
  font-size: 0.78rem;
  line-height: 1.75;
}

.window {
  min-width: 0;
  overflow: hidden;
  border: 1px solid rgba(255, 255, 255, 0.1);
  border-radius: 22px;
  background: var(--paper-soft);
  box-shadow: 0 36px 70px -28px rgba(0, 0, 0, 0.55);
  color: var(--ink);
}

.window__bar {
  display: flex;
  align-items: center;
  gap: 14px;
  height: 48px;
  padding: 0 18px;
  border-bottom: 1px solid var(--line);
  background: var(--paper);
}

.window__dots {
  display: flex;
  gap: 6px;
}

.window__dots i {
  width: 9px;
  height: 9px;
  border-radius: 50%;
  background: rgba(9, 12, 10, 0.16);
}

.window__dots i:first-child {
  background: var(--green);
}

.window__title {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  font-size: 0.78rem;
  font-weight: 650;
  white-space: nowrap;
}

.window__title img {
  border-radius: 6px;
}

.window__title em {
  padding: 2px 7px;
  border-radius: 999px;
  background: rgba(9, 12, 10, 0.07);
  color: var(--muted);
  font-size: 0.62rem;
  font-style: normal;
  font-weight: 550;
}

.window__count {
  margin-left: auto;
  color: var(--muted);
  font-family: "Archivo Variable", sans-serif;
  font-size: 0.72rem;
  font-weight: 600;
  letter-spacing: 0.03em;
}

.window__steps {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 4px;
  padding: 10px 14px;
  border-bottom: 1px solid var(--line);
  background: var(--white);
}

.ws {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 7px;
  min-width: 0;
  padding: 7px 4px;
  border-radius: 10px;
  color: var(--muted);
  font-size: 0.76rem;
  font-weight: 600;
  white-space: nowrap;
  transition:
    background-color 0.2s ease,
    color 0.2s ease;
}

.ws:hover {
  background: var(--paper);
}

.ws__num {
  display: grid;
  flex: none;
  place-items: center;
  width: 21px;
  height: 21px;
  border: 1px solid var(--line-strong);
  border-radius: 50%;
  font-family: "Archivo Variable", sans-serif;
  font-size: 0.66rem;
  font-weight: 700;
  line-height: 1;
}

.ws.is-active {
  background: var(--ink);
  color: #fff;
}

.ws.is-active .ws__num {
  border-color: var(--green);
  background: var(--green);
  color: var(--ink);
}

.ws.is-done {
  color: var(--ink);
}

.ws.is-active.is-done {
  color: #fff;
}

.ws.is-done .ws__num {
  border-color: var(--green-ink);
  background: var(--green-ink);
  color: #fff;
}

.ws.is-active.is-done .ws__num {
  border-color: var(--green);
  background: var(--green);
  color: var(--ink);
}

.window__body {
  padding: 24px 28px 18px;
}

.panel {
  min-height: 404px;
}

.panel__head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 14px;
}

.panel__kicker {
  display: block;
  margin-bottom: 5px;
  color: var(--green-ink);
  font-family: "Archivo Variable", "Noto Sans SC Variable", sans-serif;
  font-size: 0.72rem;
  font-weight: 700;
  letter-spacing: 0.04em;
}

.panel h3 {
  font-size: clamp(1.35rem, 2.1vw, 1.65rem);
  font-weight: 800;
  letter-spacing: -0.035em;
  line-height: 1.25;
}

.panel__desc {
  max-width: 56ch;
  margin-top: 9px;
  color: var(--muted);
  font-size: 0.87rem;
  line-height: 1.75;
}

.seg {
  display: inline-flex;
  gap: 2px;
  margin-top: 16px;
  padding: 3px;
  border-radius: 999px;
  background: var(--paper-deep);
}

.seg button {
  height: 31px;
  padding: 0 15px;
  border-radius: 999px;
  color: var(--muted);
  font-size: 0.76rem;
  font-weight: 600;
  transition:
    background-color 0.2s ease,
    color 0.2s ease;
}

.seg button.is-active {
  background: var(--white);
  box-shadow: 0 1px 3px rgba(9, 12, 10, 0.12);
  color: var(--ink);
}

.fake-input {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  min-height: 40px;
  margin-top: 10px;
  padding: 0 13px;
  border: 1px solid var(--line);
  border-radius: 10px;
  background: var(--white);
  font-family: "Archivo Variable", "Noto Sans SC Variable", sans-serif;
  font-size: 0.79rem;
}

.fake-input > span:first-child {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.fake-input .ok,
.auth-card .ok {
  color: var(--green-ink);
  font-size: 0.7rem;
  font-weight: 650;
  white-space: nowrap;
}

.fake-input .ok::before,
.auth-card .ok::before {
  display: inline-block;
  width: 5px;
  height: 5px;
  margin-right: 5px;
  border-radius: 50%;
  background: var(--green);
  content: "";
  vertical-align: 1px;
}

.device-list {
  display: grid;
  gap: 8px;
  margin-top: 12px;
}

.device {
  display: flex;
  align-items: center;
  gap: 12px;
  width: 100%;
  padding: 10px 12px;
  border: 1px solid var(--line);
  border-radius: 13px;
  background: var(--white);
  text-align: left;
  transition:
    border-color 0.2s ease,
    background-color 0.2s ease,
    box-shadow 0.2s ease;
}

.device:hover {
  border-color: var(--line-strong);
}

.device.is-selected {
  border-color: var(--green-ink);
  background: #f2fbf5;
  box-shadow: inset 0 0 0 1px var(--green-ink);
}

.device__icon {
  display: grid;
  flex: none;
  place-items: center;
  width: 38px;
  height: 38px;
  border-radius: 11px;
  background: var(--ink);
  color: var(--green-bright);
}

.device__main {
  display: flex;
  flex: 1;
  flex-direction: column;
  min-width: 0;
  line-height: 1.4;
}

.device__main strong {
  font-size: 0.86rem;
  font-weight: 700;
  letter-spacing: -0.015em;
}

.device__main small {
  color: var(--muted);
  font-size: 0.72rem;
}

.device__main em {
  margin-top: 2px;
  color: var(--muted);
  font-family: "Archivo Variable", sans-serif;
  font-size: 0.66rem;
  font-style: normal;
  letter-spacing: 0.025em;
}

.device__check {
  display: grid;
  flex: none;
  place-items: center;
  width: 20px;
  height: 20px;
  border: 1.5px solid var(--line-strong);
  border-radius: 50%;
  color: transparent;
}

.device.is-selected .device__check {
  border-color: var(--green);
  background: var(--green);
  color: var(--ink);
}

.auth-tabs {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 3px;
  margin-top: 16px;
  padding: 4px;
  border-radius: 13px;
  background: var(--paper-deep);
}

.auth-tabs button {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  min-width: 0;
  height: 36px;
  padding: 0 4px;
  border-radius: 9px;
  color: var(--muted);
  font-size: 0.72rem;
  font-weight: 620;
  letter-spacing: -0.02em;
  white-space: nowrap;
  transition:
    background-color 0.2s ease,
    color 0.2s ease;
}

.auth-tabs button.is-active {
  background: var(--ink);
  color: #fff;
}

.auth-tabs em {
  padding: 2px 5px;
  border-radius: 999px;
  background: var(--green);
  color: var(--ink);
  font-size: 0.56rem;
  font-style: normal;
  font-weight: 750;
  line-height: 1.2;
}

.auth-card {
  min-height: 142px;
  margin-top: 10px;
  padding: 8px 14px 11px;
  border: 1px solid var(--line);
  border-radius: 14px;
  background: var(--white);
}

.kv {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 14px;
  padding: 7px 0;
  border-bottom: 1px dashed var(--line);
}

.kv > span {
  flex: none;
  color: var(--muted);
  font-size: 0.75rem;
}

.kv strong {
  min-width: 0;
  font-family: "Archivo Variable", "Noto Sans SC Variable", sans-serif;
  font-size: 0.77rem;
  font-weight: 620;
  text-align: right;
  overflow-wrap: anywhere;
}

.auth-note {
  margin-top: 9px;
  padding: 7px 9px;
  border-radius: 8px;
  background: var(--paper);
  color: var(--muted);
  font-size: 0.7rem;
  line-height: 1.65;
}

.ready-row {
  display: flex;
  align-items: center;
  gap: 10px;
  margin-top: 10px;
  padding: 9px 12px;
  border: 1px solid rgba(8, 117, 57, 0.18);
  border-radius: 13px;
  background: var(--green-wash);
}

.ready-row__icon {
  display: grid;
  flex: none;
  place-items: center;
  width: 25px;
  height: 25px;
  border-radius: 50%;
  background: var(--ink);
  color: var(--green-bright);
}

.ready-row__text {
  min-width: 0;
  line-height: 1.4;
}

.ready-row__text strong {
  display: block;
  font-size: 0.79rem;
  font-weight: 700;
}

.ready-row__text small {
  display: block;
  margin-top: 2px;
  color: var(--muted);
  font-size: 0.68rem;
}

.ready-row__chip {
  flex: none;
  margin-left: auto;
  padding: 3px 8px;
  border-radius: 999px;
  background: var(--white);
  color: var(--green-ink);
  font-size: 0.64rem;
  font-weight: 700;
}

.file-card {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-top: 16px;
  padding: 13px 14px;
  border: 1px solid var(--line);
  border-radius: 14px;
  background: var(--white);
}

.file-card__icon {
  display: grid;
  flex: none;
  place-items: center;
  width: 44px;
  height: 44px;
  border-radius: 12px;
  background: var(--ink);
  color: var(--green-bright);
  font-family: "Archivo Variable", sans-serif;
  font-size: 0.65rem;
  font-stretch: 108%;
  font-weight: 800;
  letter-spacing: 0.04em;
}

.file-card__main {
  display: flex;
  flex: 1;
  flex-direction: column;
  min-width: 0;
  line-height: 1.4;
}

.file-card__main strong {
  overflow: hidden;
  font-size: 0.86rem;
  font-weight: 700;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.file-card__main span {
  margin-top: 2px;
  color: var(--muted);
  font-size: 0.71rem;
}

.mini-tag {
  flex: none;
  padding: 4px 9px;
  border-radius: 999px;
  background: var(--paper-deep);
  color: var(--muted);
  font-size: 0.66rem;
  font-weight: 600;
}

.manifest {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  margin-top: 12px;
  overflow: hidden;
  border: 1px solid var(--line);
  border-radius: 14px;
  background: var(--white);
}

.manifest > div {
  padding: 10px 14px;
}

.manifest > div:nth-child(odd) {
  border-right: 1px solid var(--line);
}

.manifest > div:nth-child(-n + 2) {
  border-bottom: 1px solid var(--line);
}

.manifest dt {
  color: var(--muted);
  font-size: 0.68rem;
  line-height: 1.4;
}

.manifest dd {
  margin-top: 2px;
  font-family: "Archivo Variable", "Noto Sans SC Variable", sans-serif;
  font-size: 0.8rem;
  font-weight: 620;
  line-height: 1.5;
  overflow-wrap: anywhere;
}

.panel__fine {
  margin-top: 10px;
  color: var(--muted);
  font-size: 0.7rem;
}

.summary {
  margin-top: 16px;
  overflow: hidden;
  border: 1px solid var(--line);
  border-radius: 14px;
  background: var(--white);
}

.summary > div {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 16px;
  padding: 9px 14px;
  border-bottom: 1px solid var(--line);
}

.summary > div:last-child {
  border-bottom: 0;
}

.summary dt {
  flex: none;
  color: var(--muted);
  font-size: 0.75rem;
}

.summary dd {
  font-size: 0.79rem;
  font-weight: 650;
  text-align: right;
}

.ready-box,
.success-box {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-top: 12px;
  padding: 14px;
  border-radius: 14px;
}

.ready-box {
  border: 1px dashed var(--line-strong);
  background: rgba(255, 255, 255, 0.55);
}

.ready-box__icon {
  display: grid;
  flex: none;
  place-items: center;
  width: 36px;
  height: 36px;
  border-radius: 11px;
  background: var(--paper-deep);
  color: var(--ink);
}

.ready-box strong {
  display: block;
  font-size: 0.82rem;
  font-weight: 700;
}

.ready-box span {
  display: block;
  margin-top: 2px;
  color: var(--muted);
  font-size: 0.73rem;
  line-height: 1.55;
}

.progress-box {
  margin-top: 12px;
  padding: 14px;
  border: 1px solid var(--line);
  border-radius: 14px;
  background: var(--white);
}

.progress-box__top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.progress-box__top strong {
  font-size: 0.81rem;
  font-weight: 700;
}

.progress-box__top span {
  color: var(--green-ink);
  font-family: "Archivo Variable", sans-serif;
  font-size: 0.82rem;
  font-weight: 700;
}

.progress-track {
  height: 6px;
  margin-top: 10px;
  overflow: hidden;
  border-radius: 99px;
  background: var(--paper-deep);
}

.progress-track span {
  display: block;
  height: 100%;
  border-radius: inherit;
  background: linear-gradient(90deg, var(--green-ink), var(--green));
  transition: width 0.12s linear;
}

.stage-list {
  display: grid;
  gap: 6px;
  margin-top: 12px;
}

.stage-list li {
  display: flex;
  align-items: center;
  gap: 8px;
  color: var(--muted);
  font-size: 0.73rem;
  line-height: 1.4;
}

.stage-dot {
  display: grid;
  flex: none;
  place-items: center;
  width: 16px;
  height: 16px;
  border: 1.5px solid var(--line-strong);
  border-radius: 50%;
}

.stage-list li.is-active {
  color: var(--ink);
  font-weight: 650;
}

.stage-list li.is-active .stage-dot {
  border-color: var(--green-ink);
}

.stage-dot i {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--green);
  animation: stage-blink 0.9s ease-in-out infinite alternate;
}

.stage-list li.is-done {
  color: var(--ink);
}

.stage-list li.is-done .stage-dot {
  border-color: var(--green-ink);
  background: var(--green-ink);
  color: #fff;
}

.success-box {
  border: 1px solid rgba(8, 117, 57, 0.22);
  background: var(--green-wash);
}

.success-box__icon {
  display: grid;
  flex: none;
  place-items: center;
  width: 40px;
  height: 40px;
  border-radius: 50%;
  background: var(--ink);
  color: var(--green-bright);
}

.success-box strong {
  display: block;
  font-size: 0.94rem;
  font-weight: 800;
  letter-spacing: -0.02em;
}

.success-box p {
  margin-top: 3px;
  color: var(--muted);
  font-size: 0.74rem;
  line-height: 1.6;
}

.window__foot {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 12px 24px 16px;
  border-top: 1px solid var(--line);
  background: var(--white);
}

.win-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 7px;
  min-height: 40px;
  border-radius: 999px;
  font-size: 0.8rem;
  font-weight: 650;
  white-space: nowrap;
  transition:
    background-color 0.2s ease,
    border-color 0.2s ease,
    color 0.2s ease,
    opacity 0.2s ease;
}

.win-btn--ghost {
  padding: 0 18px;
  border: 1px solid var(--line-strong);
  color: var(--ink);
}

.win-btn--ghost:hover:not(:disabled) {
  background: var(--paper);
}

.win-btn--primary {
  padding: 0 20px;
  background: var(--ink);
  color: #fff;
}

.win-btn--primary:hover:not(:disabled) {
  background: var(--green);
  color: var(--ink);
}

.win-btn:disabled {
  cursor: not-allowed;
  opacity: 0.38;
}

.window__foot-note {
  flex: 1;
  color: var(--muted);
  font-size: 0.7rem;
  text-align: center;
}

.panel-enter-active,
.panel-leave-active {
  transition:
    opacity 0.16s ease,
    transform 0.16s ease;
}

.panel-enter-from {
  opacity: 0;
  transform: translateY(6px);
}

.panel-leave-to {
  opacity: 0;
  transform: translateY(-4px);
}

@keyframes stage-blink {
  from {
    opacity: 0.35;
    transform: scale(0.75);
  }
  to {
    opacity: 1;
    transform: scale(1);
  }
}

@media (max-width: 960px) {
  .demo {
    grid-template-columns: 1fr;
  }

  .demo-nav {
    position: static;
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 8px;
  }

  .demo-step {
    flex-direction: column;
    gap: 6px;
    padding: 13px 12px;
    border-color: rgba(255, 255, 255, 0.1);
  }

  .demo-step__num {
    padding-top: 0;
  }

  .demo-step__text strong {
    font-size: 0.95rem;
  }

  .demo-step__text small {
    display: none;
  }

  .demo-tip {
    grid-column: 1 / -1;
    margin-top: 4px;
  }
}

@media (max-width: 640px) {
  .demo-nav {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .window {
    border-radius: 18px;
  }

  .window__bar {
    height: 44px;
    padding: 0 14px;
  }

  .window__title em {
    display: none;
  }

  .window__steps {
    padding: 8px;
  }

  .ws {
    gap: 5px;
    padding: 6px 2px;
    font-size: 0.7rem;
  }

  .ws__label {
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .window__body {
    padding: 18px 16px 14px;
  }

  .panel {
    min-height: 0;
  }

  .panel__head {
    flex-wrap: wrap;
    gap: 8px;
  }

  .panel__desc {
    font-size: 0.82rem;
  }

  .window__foot {
    padding: 11px 14px 13px;
  }

  .window__foot-note {
    display: none;
  }

  .win-btn--ghost {
    padding: 0 16px;
  }

  .win-btn--primary {
    flex: 1;
    padding: 0 12px;
  }

  .auth-tabs button {
    font-size: 0.68rem;
    gap: 3px;
  }

  .auth-tabs em {
    display: none;
  }
}

@media (max-width: 380px) {
  .window__steps {
    gap: 1px;
  }

  .ws {
    font-size: 0.62rem;
    gap: 3px;
  }

  .ws__num {
    width: 18px;
    height: 18px;
    font-size: 0.6rem;
  }

  .kv {
    flex-direction: column;
    gap: 1px;
    align-items: flex-start;
  }

  .kv strong {
    text-align: left;
  }

  .ready-row__chip {
    display: none;
  }

  .manifest {
    grid-template-columns: 1fr;
  }

  .manifest > div:nth-child(odd) {
    border-right: 0;
  }

  .manifest > div:not(:last-child) {
    border-bottom: 1px solid var(--line);
  }

  .summary > div {
    flex-direction: column;
    gap: 1px;
  }

  .summary dd {
    text-align: left;
  }

  .success-box,
  .ready-box {
    align-items: flex-start;
  }
}

@media (prefers-reduced-motion: reduce) {
  .stage-dot i {
    animation: none;
  }
}
</style>

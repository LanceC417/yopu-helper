<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { listen } from "@tauri-apps/api/event";
import { open } from "@tauri-apps/plugin-dialog";
import {
  api,
  type DeviceInfo,
  type HapInfo,
  type ProgressEvent,
  type RenewalStatus,
  type SigningMaterial,
} from "./api";
import logoUrl from "./assets/logo.svg";

// 四步向导状态机：1 连接设备 → 2 登录华为账号 → 3 选择 HAP → 4 签名安装
const step = ref(1);
const busy = ref(false);
const error = ref("");

const devices = ref<DeviceInfo[]>([]);
const device = ref<DeviceInfo | null>(null);
const wirelessAddress = ref("");

const loggedIn = ref(false);
const oauthCode = ref("");
const signing = ref<SigningMaterial | null>(null);

const hap = ref<HapInfo | null>(null);
const progress = ref<ProgressEvent | null>(null);
const installMessage = ref("");
const renewal = ref<RenewalStatus | null>(null);

const stepTitles = ["连接设备", "登录华为账号", "选择 HAP 包", "签名安装"];

const profileExpiryText = computed(() => {
  if (!signing.value) return "";
  const date = new Date(signing.value.profileExpiresAt * 1000);
  return date.toLocaleDateString("zh-CN");
});

async function run<T>(fn: () => Promise<T>): Promise<T | null> {
  busy.value = true;
  error.value = "";
  try {
    return await fn();
  } catch (e) {
    error.value = typeof e === "string" ? e : String(e);
    return null;
  } finally {
    busy.value = false;
  }
}

async function refreshDevices() {
  const list = await run(() => api.discoverDevices());
  if (list) {
    devices.value = list;
    if (list.length === 1) device.value = list[0];
  }
}

async function connectWireless() {
  const found = await run(() => api.connectWireless(wirelessAddress.value.trim()));
  if (found) {
    device.value = found;
    await refreshDevices();
  }
}

async function openOauth() {
  const url = await run(() => api.getOauthUrl());
  if (url) window.open(url, "_blank");
}

async function submitOauthCode() {
  const ok = await run(async () => {
    await api.exchangeOauthCode(oauthCode.value.trim());
    return true;
  });
  if (ok) loggedIn.value = true;
}

async function prepareSigning() {
  if (!device.value) return;
  const material = await run(() => api.prepareSigning(device.value!));
  if (material) signing.value = material;
}

async function pickHap() {
  const selected = await open({
    multiple: false,
    filters: [{ name: "HAP 安装包", extensions: ["hap"] }],
  });
  if (typeof selected !== "string") return;
  const info = await run(() => api.parseHap(selected));
  if (info) hap.value = info;
}

async function signAndInstall() {
  if (!device.value || !hap.value) return;
  installMessage.value = "";
  const result = await run(() =>
    api.signAndInstall(device.value!, hap.value!.path),
  );
  if (result) installMessage.value = result.message;
}

onMounted(async () => {
  await listen<ProgressEvent>("install-progress", (event) => {
    progress.value = event.payload;
  });
  loggedIn.value = (await run(() => api.hasSession())) ?? false;
  renewal.value = await run(() => api.checkRenewal());
  await refreshDevices();
});
</script>

<template>
  <main class="app">
    <header>
      <img :src="logoUrl" alt="有谱助手" class="logo" />
      <div>
        <h1>有谱助手</h1>
        <p class="subtitle">鸿蒙 HAP 侧载安装 · 开源工具</p>
      </div>
    </header>

    <ol class="steps">
      <li
        v-for="(title, i) in stepTitles"
        :key="title"
        :class="{ active: step === i + 1, done: step > i + 1 }"
        @click="step = i + 1"
      >
        {{ i + 1 }}. {{ title }}
      </li>
    </ol>

    <p v-if="renewal?.needsRenewal" class="warn">
      调试 Profile 即将到期（剩余 {{ renewal.daysLeft }} 天），请重新走一遍第 2 步续期。
    </p>
    <p v-if="error" class="error">{{ error }}</p>

    <!-- 第 1 步：连接设备 -->
    <section v-if="step === 1">
      <p>用 USB 连接手机（开启开发者模式与 USB 调试），或填写无线调试地址。</p>
      <button :disabled="busy" @click="refreshDevices">刷新设备列表</button>
      <ul class="device-list">
        <li
          v-for="d in devices"
          :key="d.target"
          :class="{ selected: device?.target === d.target }"
          @click="device = d"
        >
          <strong>{{ d.model }}</strong>
          <span>{{ d.osVersion }} · {{ d.connection === "usb" ? "USB" : "无线" }}</span>
          <small>UDID：{{ d.udid }}</small>
        </li>
      </ul>
      <p v-if="devices.length === 0" class="muted">未发现设备。</p>
      <div class="row">
        <input v-model="wirelessAddress" placeholder="无线调试地址，如 192.168.1.10:12345" />
        <button class="secondary" :disabled="busy || !wirelessAddress" @click="connectWireless">
          无线连接
        </button>
      </div>
      <button :disabled="!device" @click="step = 2">下一步</button>
    </section>

    <!-- 第 2 步：登录华为账号 + 申请签名材料 -->
    <section v-if="step === 2">
      <p>
        登录在华为官方页面完成，本工具不经手你的密码。登录后把回调地址里的
        code 粘贴回来。
      </p>
      <div class="row">
        <button :disabled="busy" @click="openOauth">打开华为登录页</button>
        <span v-if="loggedIn" class="ok">已登录</span>
      </div>
      <div class="row">
        <input v-model="oauthCode" placeholder="粘贴授权 code" />
        <button class="secondary" :disabled="busy || !oauthCode" @click="submitOauthCode">
          确认登录
        </button>
      </div>
      <p>登录后为当前设备申请调试证书与 Profile：</p>
      <button :disabled="busy || !loggedIn || !device" @click="prepareSigning">
        注册设备并申请证书 / Profile
      </button>
      <p v-if="signing" class="ok">
        申请成功，Profile 有效期至 {{ profileExpiryText }}（{{ signing.verified ? "实名 180 天" : "未实名 14 天" }}）。
      </p>
      <button :disabled="!signing" @click="step = 3">下一步</button>
    </section>

    <!-- 第 3 步：选择 HAP -->
    <section v-if="step === 3">
      <button :disabled="busy" @click="pickHap">选择 .hap 文件</button>
      <dl v-if="hap" class="hap-info">
        <dt>包名</dt><dd>{{ hap.bundleName }}</dd>
        <dt>版本</dt><dd>{{ hap.versionName }}（{{ hap.versionCode }}）</dd>
        <dt>模块</dt><dd>{{ hap.moduleName }}</dd>
        <dt>设备类型</dt><dd>{{ hap.deviceTypes.join("、") }}</dd>
        <dt>大小</dt><dd>{{ (hap.fileSize / 1024 / 1024).toFixed(2) }} MB</dd>
      </dl>
      <button :disabled="!hap" @click="step = 4">下一步</button>
    </section>

    <!-- 第 4 步：签名安装 -->
    <section v-if="step === 4">
      <p v-if="device && hap">
        将 {{ hap.bundleName }} {{ hap.versionName }} 签名后安装到 {{ device.model }}。
      </p>
      <button :disabled="busy || !device || !hap" @click="signAndInstall">
        签名并安装
      </button>
      <div v-if="progress" class="progress">
        <div class="bar" :style="{ width: progress.percent + '%' }"></div>
        <span>{{ progress.message }}</span>
      </div>
      <p v-if="installMessage" class="ok">{{ installMessage }}</p>
    </section>

    <footer>
      非华为官方工具。签名证书与 Profile 由你的华为账号申请，仅用于你自己的设备调试。
    </footer>
  </main>
</template>

<style scoped>
.app {
  max-width: 640px;
  margin: 0 auto;
  padding: 24px;
}
header {
  display: flex;
  align-items: center;
  gap: 16px;
}
.logo {
  width: 56px;
  height: 56px;
  border-radius: 12px;
}
h1 {
  margin: 0;
  font-size: 22px;
}
.subtitle {
  margin: 2px 0 0;
  color: var(--muted);
  font-size: 13px;
}
.steps {
  display: flex;
  gap: 8px;
  list-style: none;
  padding: 0;
  margin: 24px 0;
}
.steps li {
  flex: 1;
  text-align: center;
  padding: 8px 4px;
  border: 1px solid var(--border);
  border-radius: 8px;
  font-size: 13px;
  cursor: pointer;
  color: var(--muted);
}
.steps li.active {
  border-color: var(--fg);
  color: var(--fg);
  font-weight: 600;
}
.steps li.done {
  color: var(--green);
  border-color: var(--green);
}
section {
  display: flex;
  flex-direction: column;
  gap: 14px;
  align-items: flex-start;
}
.row {
  display: flex;
  gap: 10px;
  align-items: center;
  width: 100%;
}
.row input {
  flex: 1;
}
.device-list {
  list-style: none;
  padding: 0;
  margin: 0;
  width: 100%;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.device-list li {
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px 14px;
  display: flex;
  flex-direction: column;
  gap: 2px;
  cursor: pointer;
}
.device-list li.selected {
  border-color: var(--green);
}
.device-list small,
.muted {
  color: var(--muted);
}
.hap-info {
  display: grid;
  grid-template-columns: 90px 1fr;
  gap: 6px 12px;
  margin: 0;
}
.hap-info dt {
  color: var(--muted);
}
.hap-info dd {
  margin: 0;
}
.progress {
  width: 100%;
  border: 1px solid var(--border);
  border-radius: 8px;
  overflow: hidden;
  position: relative;
  height: 28px;
}
.progress .bar {
  height: 100%;
  background: var(--green);
  transition: width 0.3s;
}
.progress span {
  position: absolute;
  inset: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 13px;
}
.ok {
  color: var(--green);
}
.error {
  color: var(--error);
}
.warn {
  color: #b26a00;
}
footer {
  margin-top: 40px;
  font-size: 12px;
  color: var(--muted);
}
</style>

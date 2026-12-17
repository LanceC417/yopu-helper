<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from "vue";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { open } from "@tauri-apps/plugin-dialog";
import {
  api,
  type DeviceInfo,
  type HapInfo,
  type HdcConfigView,
  type OAuthConfigView,
  type OAuthLoginEvent,
  type ProgressEvent,
  type RenewalStatus,
  type SavedImportedVersion,
  type ServiceAccountView,
  type SigningMaterial,
} from "./api";
import { translate, type Locale } from "./i18n";
import { version as appVersion } from "../package.json";
import logoUrl from "./assets/logo.svg";

type ThemeMode = "system" | "light" | "dark";
type LocaleMode = "system" | "zh" | "en";
type View = "main" | "settings";

function readStored(key: string): string | null {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function writeStored(key: string, value: string) {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // 本地存储不可用时仅本次运行生效
  }
}

const SPLASH_HOLD_MS = 1000;
const SPLASH_FADE_MS = 280;
const splashVisible = ref(true);
const splashLeaving = ref(false);
let splashHideTimer: number | undefined;

const view = ref<View>("main");
const stageRef = ref<HTMLElement | null>(null);

// 四步向导状态机：1 连接设备 → 2 登录华为账号 → 3 选择 HAP → 4 签名安装
const step = ref(1);
const busy = ref(false);
const error = ref("");

const devices = ref<DeviceInfo[]>([]);
const device = ref<DeviceInfo | null>(null);
const connectionMethod = ref<"usb" | "wireless">("usb");
const wirelessAddress = ref("");

const loggedIn = ref(false);
const oauthCode = ref("");
const signing = ref<SigningMaterial | null>(null);

const oauthClientId = ref("");
const oauthRedirectUri = ref("");
const oauthConfigured = ref(false);
const oauthSource = ref<OAuthConfigView["source"]>("unset");
const oauthWaiting = ref(false);
const oauthAutoCallback = ref<boolean | null>(null);
const oauthSaved = ref(false);
const copiedRedirect = ref(false);
const oauthHasSecret = ref(false);
const oauthClientSecret = ref("");

const authMode = ref<"oauth" | "service_account">("oauth");
const serviceAccountConfigured = ref(false);
const serviceAccountKeyId = ref("");
const serviceAccountSubAccount = ref("");
const serviceAccountAppId = ref("");
const serviceAccountJsonPath = ref("");
const serviceAccountMessage = ref("");

const hap = ref<HapInfo | null>(null);
const progress = ref<ProgressEvent | null>(null);
const installMessage = ref("");
const deviceNotice = ref("");
const renewal = ref<RenewalStatus | null>(null);

const hdcConfig = ref<HdcConfigView | null>(null);
const hdcPathInput = ref("");
const hdcSaved = ref(false);

const importKeystorePath = ref("");
const importCertPath = ref("");
const importProfilePath = ref("");
const importKeyAlias = ref("");
const importKeyPassword = ref("");
const importMessage = ref("");
// 后端只读发现的已保存离线版本；恢复时仍由后端重新核验，前端不复用缓存判定可用。
const savedImported = ref<SavedImportedVersion | null>(null);

const signingSource = computed<"oauth" | "imported">(
  () => signing.value?.source ?? renewal.value?.source ?? "oauth",
);

const serviceAccountActive = computed(
  () => authMode.value === "service_account" && serviceAccountConfigured.value,
);

const storedTheme = readStored("yopu.theme");
const themeMode = ref<ThemeMode>(
  storedTheme === "light" || storedTheme === "dark" || storedTheme === "system"
    ? storedTheme
    : "system",
);
const mediaDark = window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? false;
const systemDark = ref(mediaDark);
const effectiveTheme = computed<"light" | "dark">(() =>
  themeMode.value === "dark" || (themeMode.value === "system" && systemDark.value)
    ? "dark"
    : "light",
);

function detectSystemLocale(): Locale {
  return (navigator.language || "").toLowerCase().startsWith("zh") ? "zh" : "en";
}

const storedLocale =
  readStored("yopu.localeMode") ?? readStored("yopu.locale");
const localeMode = ref<LocaleMode>(
  storedLocale === "system" || storedLocale === "zh" || storedLocale === "en"
    ? storedLocale
    : "system",
);
const systemLocale = ref<Locale>(detectSystemLocale());
const locale = computed<Locale>(() =>
  localeMode.value === "system" ? systemLocale.value : localeMode.value,
);

function t(key: string, params?: Record<string, string | number>): string {
  return translate(locale.value, key, params);
}

const stepTitles = computed(() =>
  ["steps.connect", "steps.login", "steps.pick", "steps.install"].map((key) => t(key)),
);

const themeOptions = computed(() => [
  { value: "system" as const, label: t("settings.theme.system") },
  { value: "light" as const, label: t("settings.theme.light") },
  { value: "dark" as const, label: t("settings.theme.dark") },
]);

const languageOptions = computed(() => [
  { value: "system" as const, label: t("settings.language.system") },
  { value: "zh" as const, label: t("settings.language.zh") },
  { value: "en" as const, label: t("settings.language.en") },
]);

const oauthLoopback = computed(() => {
  const uri = oauthRedirectUri.value.trim();
  if (!/^http:\/\/(127\.0\.0\.1|localhost):\d+(\/[^?#]*)?$/.test(uri)) return false;
  return true;
});

const consoleUrl = computed(() =>
  locale.value === "zh"
    ? "https://developer.huawei.com/consumer/cn/console"
    : "https://developer.huawei.com/consumer/en/console",
);

function applyTheme(mode: "light" | "dark") {
  document.documentElement.dataset.theme = mode;
  document.documentElement.style.colorScheme = mode;
  try {
    void getCurrentWindow().setTheme(mode).catch(() => {});
  } catch {
    // 浏览器预览环境下没有 Tauri 窗口
  }
}

watch(effectiveTheme, applyTheme, { immediate: true });
watch(themeMode, (value) => {
  writeStored("yopu.theme", value);
});

watch(
  localeMode,
  (value) => {
    writeStored("yopu.localeMode", value);
  },
  { immediate: true },
);
watch(
  locale,
  (value) => {
    document.documentElement.lang = value === "zh" ? "zh-CN" : "en";
    document.title = t("app.title");
  },
  { immediate: true },
);

let mediaQuery: MediaQueryList | null = null;
function onSystemThemeChange(event: MediaQueryListEvent) {
  systemDark.value = event.matches;
}
function onSystemLanguageChange() {
  systemLocale.value = detectSystemLocale();
}

const dateLocale = computed(() => (locale.value === "zh" ? "zh-CN" : "en-US"));
const profileExpiryText = computed(() => {
  const ts = signing.value?.profileExpiresAt || renewal.value?.profileExpiresAt || 0;
  if (ts <= 0) return "";
  const date = new Date(ts * 1000);
  return date.toLocaleDateString(dateLocale.value);
});

const savedImportedDetail = computed(() => {
  const candidate = savedImported.value;
  if (!candidate) return "";
  const alias = candidate.alias?.trim() || t("savedImport.unknownAlias");
  const expiresAt = candidate.profileExpiresAt ?? 0;
  const date =
    expiresAt > 0 ? new Date(expiresAt * 1000).toLocaleDateString(dateLocale.value) : "";
  return date
    ? t("savedImport.detail", { alias, date })
    : t("savedImport.detailNoExpiry", { alias });
});

async function run<T>(fn: () => Promise<T>): Promise<T | null> {
  // 防重复点击：上一次操作未完成时直接忽略，避免并发签名/安装。
  if (busy.value) return null;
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

async function refreshSavedImported() {
  if (busy.value) return;
  busy.value = true;
  try {
    savedImported.value = await api.getSavedImportedVersion();
  } catch (e) {
    // 读取候选失败不清空已有候选或当前签名状态；真正恢复时仍由后端裁决。
    error.value = typeof e === "string" ? e : String(e);
  } finally {
    busy.value = false;
  }
}

async function restoreSavedImported() {
  const candidate = savedImported.value;
  if (!candidate || busy.value) return;
  importMessage.value = "";
  // 版本句柄由后端发现结果提供；legacy 材料没有版本目录，明确传 null。
  const restored = await run(() => api.switchToImportedSource(candidate.version));
  if (restored) {
    // 只采用后端实际核验并激活的材料/续期状态，不在前端预判或拼接路径。
    signing.value = restored.material;
    renewal.value = restored.renewal;
    installMessage.value = "";
    progress.value = null;
    importMessage.value = t("savedImport.restored");
  }
  // 失败时 run 已展示后端错误，当前在线 signing/renewal 与候选保持原样。
}

function openSettings(section?: "oauth" | "import") {
  error.value = "";
  view.value = "settings";
  void nextTick(() => {
    if (section) {
      document.getElementById(section === "oauth" ? "settings-oauth" : "settings-import")?.scrollIntoView({
        behavior: "smooth",
        block: "start",
      });
    } else {
      stageRef.value?.scrollTo({ top: 0 });
    }
  });
}

function applyHdcConfig(config: HdcConfigView) {
  hdcConfig.value = config;
  hdcPathInput.value = config.configuredPath ?? "";
}

async function loadHdcConfig() {
  try {
    applyHdcConfig(await api.getHdcConfig());
  } catch {
    // 浏览器预览或无 Tauri 环境时忽略
  }
}

async function chooseHdcPath() {
  const selected = await open({ multiple: false });
  if (typeof selected === "string") hdcPathInput.value = selected;
}

async function saveHdcPath(clear: boolean) {
  const path = clear ? null : hdcPathInput.value.trim() || null;
  const config = await run(() => api.saveHdcPath(path));
  if (config) {
    applyHdcConfig(config);
    hdcSaved.value = true;
    window.setTimeout(() => {
      hdcSaved.value = false;
    }, 1800);
    void refreshDevices({ silent: true });
  }
}

async function chooseImportFile(kind: "p12" | "cer" | "p7b") {
  const extensions = kind === "p12" ? ["p12", "pfx"] : kind === "cer" ? ["cer", "crt", "pem"] : ["p7b"];
  const selected = await open({
    multiple: false,
    filters: [{ name: kind.toUpperCase(), extensions }],
  });
  if (typeof selected !== "string") return;
  if (kind === "p12") importKeystorePath.value = selected;
  else if (kind === "cer") importCertPath.value = selected;
  else importProfilePath.value = selected;
}

async function importSigningMaterials() {
  importMessage.value = "";
  if (
    !importKeystorePath.value.trim() ||
    !importCertPath.value.trim() ||
    !importProfilePath.value.trim() ||
    !importKeyAlias.value.trim() ||
    !importKeyPassword.value
  ) {
    error.value = t("settings.signingImport.missing");
    return;
  }
  const material = await run(() =>
    api.importSigningMaterials({
      keystorePath: importKeystorePath.value.trim(),
      certPath: importCertPath.value.trim(),
      profilePath: importProfilePath.value.trim(),
      keyAlias: importKeyAlias.value.trim(),
      keyPassword: importKeyPassword.value,
    }),
  );
  if (material) {
    signing.value = material;
    importKeyPassword.value = "";
    importMessage.value = t("settings.signingImport.done");
    renewal.value = (await run(() => api.checkRenewal())) ?? renewal.value;
    await refreshSavedImported();
  }
}

/// 向导步骤准入：缺设备不让进第 2 步及以后；缺签名材料不让进第 3 步及以后；
/// 缺 HAP 不让进第 4 步。侧边栏与下一步按钮共用，保证前后端一致。
function canGoStep(target: number): boolean {
  if (target <= 1) return true;
  if (!device.value) return false;
  if (target === 2) return true;
  const hasMaterial = signing.value !== null || signingSource.value === "imported";
  if (target === 3) return hasMaterial;
  return hasMaterial && hap.value !== null;
}

function selectStep(target: number) {
  if (target !== step.value && !canGoStep(target)) return;
  error.value = "";
  step.value = target;
  view.value = "main";
  void nextTick(() => {
    stageRef.value?.scrollTo({ top: 0 });
    if (target === 1) void refreshDevices({ silent: true });
  });
}

/// 选择设备：切换到另一台设备时清掉旧签名状态（签名材料按设备申请，
/// 不得沿用到新设备），避免误装。
function selectDevice(d: DeviceInfo) {
  awaitingDeviceChoice = false;
  deviceNotice.value = "";
  if (device.value && device.value.target !== d.target) {
    signing.value = null;
    installMessage.value = "";
    progress.value = null;
  }
  device.value = d;
}

let discovering = false;
// 已确认的设备消失后，不能把轮询发现的另一台设备静默当成新目标。
// 必须由用户重新点击选择或经无线连接成功明确指定；等待期间始终无安装目标。
let awaitingDeviceChoice = false;
function invalidateDeviceTarget() {
  device.value = null;
  signing.value = null;
  installMessage.value = "";
  progress.value = null;
}
function applyDevices(list: DeviceInfo[]) {
  devices.value = list;
  if (awaitingDeviceChoice) {
    device.value = null;
    return;
  }
  const current = device.value;
  if (!list.length) {
    if (current !== null) {
      awaitingDeviceChoice = true;
      deviceNotice.value = t("step1.targetDisconnected");
      invalidateDeviceTarget();
    }
    return;
  }
  const matched = current
    ? list.find((item) => item.target === current.target)
    : undefined;
  if (current && !matched) {
    // 当前设备已断开：立即撤销安装资格，但不静默换成列表中的另一台设备。
    awaitingDeviceChoice = true;
    deviceNotice.value = t("step1.targetDisconnected");
    invalidateDeviceTarget();
  } else {
    device.value = matched ?? list[0];
  }
}

async function refreshDevices(options: { silent?: boolean } = {}) {
  if (discovering) return;
  discovering = true;
  try {
    if (options.silent) {
      applyDevices(await api.discoverDevices());
    } else {
      const list = await run(() => api.discoverDevices());
      if (list) applyDevices(list);
    }
  } catch (e) {
    if (!options.silent) {
      error.value = typeof e === "string" ? e : String(e);
    }
  } finally {
    discovering = false;
  }
}

let devicePollTimer: number | undefined;
function pollDevices() {
  if (document.hidden || busy.value || discovering) return;
  if (view.value !== "main") return;
  void refreshDevices({ silent: true });
}

function onWindowFocus() {
  pollDevices();
}

async function connectWireless() {
  const found = await run(() => api.connectWireless(wirelessAddress.value.trim()));
  if (found) {
    selectDevice(found);
    await refreshDevices();
  }
}

async function openOauth() {
  oauthWaiting.value = false;
  const result = await run(() => api.openOauthPage());
  if (!result) return;
  oauthAutoCallback.value = result.autoCallback;
  if (result.autoCallback) oauthWaiting.value = true;
}

function applyOauthConfig(config: OAuthConfigView) {
  oauthConfigured.value = config.configured;
  oauthSource.value = config.source;
  oauthClientId.value = config.clientId ?? "";
  oauthRedirectUri.value = config.redirectUri;
  oauthHasSecret.value = config.hasClientSecret;
}

function applyServiceAccount(view: ServiceAccountView) {
  authMode.value = view.authMode;
  serviceAccountConfigured.value = view.configured;
  serviceAccountKeyId.value = view.keyId ?? "";
  serviceAccountSubAccount.value = view.subAccount ?? "";
  serviceAccountAppId.value = view.appId ?? "";
}

async function loadServiceAccount() {
  try {
    applyServiceAccount(await api.getServiceAccount());
  } catch {
    // 浏览器预览或无 Tauri 环境时忽略
  }
}

async function chooseServiceAccountJson() {
  const selected = await open({
    multiple: false,
    filters: [{ name: "JSON", extensions: ["json"] }],
  });
  if (typeof selected === "string") serviceAccountJsonPath.value = selected;
}

async function importServiceAccount() {
  serviceAccountMessage.value = "";
  if (!serviceAccountJsonPath.value.trim()) {
    error.value = t("settings.serviceAccount.missing");
    return;
  }
  const view = await run(() =>
    api.importServiceAccount(
      serviceAccountJsonPath.value.trim(),
      null,
      serviceAccountAppId.value.trim(),
    ),
  );
  if (view) {
    applyServiceAccount(view);
    serviceAccountMessage.value = t("settings.serviceAccount.done");
    loggedIn.value = (await run(() => api.hasSession())) ?? loggedIn.value;
  }
}

async function clearServiceAccount() {
  const view = await run(() => api.clearServiceAccount());
  if (view) {
    applyServiceAccount(view);
    loggedIn.value = (await run(() => api.hasSession())) ?? false;
  }
}

async function switchAuthMode(mode: "oauth" | "service_account") {
  if (authMode.value === mode) return;
  const view = await run(() => api.setAuthMode(mode));
  if (view) {
    applyServiceAccount(view);
    loggedIn.value = (await run(() => api.hasSession())) ?? false;
  }
}

async function loadOauthConfig() {
  const config = await run(() => api.getOauthConfig());
  if (config) applyOauthConfig(config);
}

let savedTimer: number | undefined;
async function saveOauthConfig(clearSecret = false): Promise<OAuthConfigView | null> {
  const secret = clearSecret ? undefined : oauthClientSecret.value.trim() || undefined;
  const config = await run(() =>
    api.saveOauthConfig(
      oauthClientId.value.trim(),
      oauthRedirectUri.value.trim() || undefined,
      secret,
      clearSecret || undefined,
    ),
  );
  if (config) {
    applyOauthConfig(config);
    oauthClientSecret.value = "";
    oauthSaved.value = true;
    if (savedTimer) window.clearTimeout(savedTimer);
    savedTimer = window.setTimeout(() => {
      oauthSaved.value = false;
    }, 1800);
  }
  return config;
}

async function saveAndOpenOauth() {
  const config = await saveOauthConfig();
  if (config?.configured) {
    await openOauth();
  }
}

async function openConsole() {
  await run(() => api.openHuaweiConsole(consoleUrl.value));
}

async function openProjectLink(url: string) {
  await run(() => api.openProjectLink(url));
}

async function copyRedirect() {
  const text = oauthRedirectUri.value.trim() || "http://127.0.0.1:17840/callback";
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const area = document.createElement("textarea");
    area.value = text;
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand("copy");
    } finally {
      area.remove();
    }
  }
  copiedRedirect.value = true;
  window.setTimeout(() => {
    copiedRedirect.value = false;
  }, 1500);
}

async function submitOauthCode() {
  const ok = await run(async () => {
    await api.exchangeOauthCode(oauthCode.value.trim());
    return true;
  });
  if (ok) {
    loggedIn.value = true;
    oauthWaiting.value = false;
    oauthCode.value = "";
  }
}

async function prepareSigning(forceRefresh = false) {
  if (!device.value || busy.value) return;
  const material = await run(() => api.prepareSigning(device.value!, forceRefresh));
  if (material) {
    signing.value = material;
    renewal.value = (await run(() => api.checkRenewal())) ?? renewal.value;
  }
}

const appIdSaved = ref(false);
let appIdTimer: number | undefined;
async function saveAppId() {
  appIdSaved.value = false;
  const view = await run(() => api.saveAgcAppId(serviceAccountAppId.value.trim()));
  if (view) {
    applyServiceAccount(view);
    loggedIn.value = (await run(() => api.hasSession())) ?? loggedIn.value;
    appIdSaved.value = true;
    if (appIdTimer) window.clearTimeout(appIdTimer);
    appIdTimer = window.setTimeout(() => {
      appIdSaved.value = false;
    }, 1800);
  }
}

/// 切回在线申请：只切换来源，保留已导入的材料文件与钥匙串口令，
/// 回到 OAuth / Service Account 流程。删除材料走 clearImported（需二次确认）。
async function backToOnline() {
  const status = await run(() => api.switchToOnlineSource());
  if (status) {
    signing.value = null;
    renewal.value = status;
    installMessage.value = "";
    progress.value = null;
    await refreshSavedImported();
  }
}

/// 明确清除已导入的签名材料：删除文件与钥匙串口令，不可恢复，调用前二次确认。
async function clearImported() {
  if (!window.confirm(t("step2.clearImportedConfirm"))) return;
  const status = await run(() => api.clearImportedSigning());
  if (status) {
    signing.value = null;
    renewal.value = status;
    installMessage.value = "";
    progress.value = null;
    await refreshSavedImported();
  }
}

async function pickHap() {
  const selected = await open({
    multiple: false,
    filters: [{ name: "HAP", extensions: ["hap"] }],
  });
  if (typeof selected !== "string") return;
  const info = await run(() => api.parseHap(selected));
  if (info) hap.value = info;
}

async function signAndInstall() {
  if (!device.value || !hap.value) return;
  installMessage.value = "";
  const result = await run(() => api.signAndInstall(device.value!, hap.value!.path));
  if (result) installMessage.value = result.message;
}

const unlisteners: Array<() => void> = [];

onMounted(async () => {
  const splashStart = Date.now();
  try {
    unlisteners.push(
      await listen<ProgressEvent>("install-progress", (event) => {
        progress.value = event.payload;
      }),
    );
    unlisteners.push(
      await listen<OAuthLoginEvent>("oauth-login-result", (event) => {
        oauthWaiting.value = false;
        if (event.payload.ok) {
          loggedIn.value = true;
          error.value = "";
        } else {
          error.value = event.payload.error || t("errors.oauthFailed");
        }
      }),
    );

    mediaQuery = window.matchMedia?.("(prefers-color-scheme: dark)") ?? null;
    mediaQuery?.addEventListener("change", onSystemThemeChange);
    window.addEventListener("languagechange", onSystemLanguageChange);
    window.addEventListener("focus", onWindowFocus);
    devicePollTimer = window.setInterval(pollDevices, 4000);
    await loadOauthConfig();
    await loadServiceAccount();
    await loadHdcConfig();
    loggedIn.value = (await run(() => api.hasSession())) ?? false;
    renewal.value = await run(() => api.checkRenewal());
    // 无可靠实名来源则标未知：后端未返回 verified 时按未知处理，不回退为未实名。
    if (renewal.value && renewal.value.verified === undefined) {
      renewal.value.verified = null;
    }
    if (renewal.value?.source === "imported" && !signing.value) {
      signing.value = {
        certPath: "",
        profilePath: "",
        profileExpiresAt: renewal.value.profileExpiresAt ?? 0,
        verified: false,
        source: "imported",
      };
    }
    await refreshSavedImported();
    await refreshDevices({ silent: true });
  } finally {
    // 启动页至少停留 1 秒，且不可跳过；首屏数据加载完成后再淡出。
    const remaining = Math.max(0, SPLASH_HOLD_MS - (Date.now() - splashStart));
    if (remaining > 0) {
      await new Promise<void>((resolve) => window.setTimeout(resolve, remaining));
    }
    splashLeaving.value = true;
    splashHideTimer = window.setTimeout(() => {
      splashVisible.value = false;
    }, SPLASH_FADE_MS);
  }
});

onUnmounted(() => {
  mediaQuery?.removeEventListener("change", onSystemThemeChange);
  window.removeEventListener("languagechange", onSystemLanguageChange);
  window.removeEventListener("focus", onWindowFocus);
  if (devicePollTimer) window.clearInterval(devicePollTimer);
  if (savedTimer) window.clearTimeout(savedTimer);
  if (splashHideTimer) window.clearTimeout(splashHideTimer);
  for (const unlisten of unlisteners) unlisten();
});
</script>

<template>
  <div class="page">
    <div class="bg" aria-hidden="true"></div>
    <div class="staff" aria-hidden="true"></div>

    <main class="shell" :class="{ ready: !splashVisible || splashLeaving }">
      <header class="topbar">
        <img :src="logoUrl" :alt="t('app.title')" class="logo" />
        <div class="brand-text">
          <h1>{{ t("app.title") }}</h1>
          <p class="subtitle">{{ t("app.subtitle") }}</p>
        </div>
      </header>

      <p v-if="error" class="alert error page-error">{{ error }}</p>

      <div class="layout">
        <aside class="sidebar">
          <nav class="card flow-card" :aria-label="t('steps.title')">
            <div class="side-label">{{ t("steps.title") }}</div>
            <ol class="steps">
              <li
                v-for="(title, i) in stepTitles"
                :key="i"
                tabindex="0"
                :class="{
                  active: view === 'main' && step === i + 1,
                  done: view === 'main' && step > i + 1,
                  locked: !canGoStep(i + 1),
                }"
                @click="selectStep(i + 1)"
                @keyup.enter="selectStep(i + 1)"
              >
                <span class="step-num">{{ i + 1 }}</span>
                <span class="step-label">{{ title }}</span>
              </li>
            </ol>
          </nav>

          <div v-if="renewal?.needsRenewal" class="alert warn side-alert renewal-alert">
            <span>
              {{
                renewal.daysLeft == null
                  ? t("renewal.warningUnknown")
                  : t("renewal.warning", { days: renewal.daysLeft ?? 0 })
              }}
            </span>
            <button
              v-if="renewal.source !== 'imported'"
              type="button"
              class="small-action"
              :disabled="busy || !loggedIn || !device || !serviceAccountAppId.trim()"
              @click="prepareSigning(true)"
            >
              {{ t("renewal.renewNow") }}
            </button>
          </div>

          <button
            type="button"
            class="card settings-card"
            :class="{ active: view === 'settings' }"
            :aria-current="view === 'settings' ? 'page' : undefined"
            @click="openSettings()"
          >
            <span class="settings-icon" aria-hidden="true">
              <svg
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="1.7"
                stroke-linecap="round"
                stroke-linejoin="round"
              >
                <circle cx="12" cy="12" r="3"></circle>
                <path
                  d="M19.4 15a1.7 1.7 0 0 0 .34 1.87l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.7 1.7 0 0 0-1.87-.34 1.7 1.7 0 0 0-1.03 1.56V21a2 2 0 1 1-4 0v-.09a1.7 1.7 0 0 0-1.11-1.56 1.7 1.7 0 0 0-1.87.34l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.7 1.7 0 0 0 4.6 15a1.7 1.7 0 0 0-1.56-1.03H3a2 2 0 1 1 0-4h.09A1.7 1.7 0 0 0 4.65 8.86a1.7 1.7 0 0 0-.34-1.87l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.7 1.7 0 0 0 1.87.34H9a1.7 1.7 0 0 0 1.03-1.56V3a2 2 0 1 1 4 0v.09a1.7 1.7 0 0 0 1.03 1.56 1.7 1.7 0 0 0 1.87-.34l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.7 1.7 0 0 0-.34 1.87V9c0 .69.4 1.31 1.03 1.56H21a2 2 0 1 1 0 4h-.09a1.7 1.7 0 0 0-1.51 1.03Z"
                ></path>
              </svg>
            </span>
            <span class="settings-copy">
              <strong>{{ t("settings.cardTitle") }}</strong>
              <small class="muted">{{ t("settings.cardHint") }}</small>
            </span>
            <span class="settings-chevron" aria-hidden="true">›</span>
          </button>

          <div class="card tips-card">
            <div class="side-label">{{ t("steps.sideTitle") }}</div>
            <p class="small muted">{{ t("tips.multiDevice") }}</p>
            <p class="small muted">{{ t("footer.disclaimer") }}</p>
          </div>
        </aside>

        <section class="stage" ref="stageRef" :aria-label="view === 'main' ? stepTitles[step - 1] : t('settings.title')">
          <div class="card content-panel">
            <template v-if="view === 'main'">
            <!-- 第 1 步：连接设备 -->
            <section v-if="step === 1" class="step-content">
              <div class="section-head">
                <div>
                  <h2>{{ t("steps.connect") }}</h2>
                  <p class="section-desc">{{ t("step1.desc") }}</p>
                </div>
              </div>

              <p v-if="deviceNotice" class="alert warn device-notice" role="status">{{ deviceNotice }}</p>
              <ul v-if="devices.length" class="device-list">
                <li
                  v-for="d in devices"
                  :key="d.target"
                  :class="{ selected: device?.target === d.target }"
                  @click="selectDevice(d)"
                >
                  <div class="device-main">
                    <strong>{{ d.model }}</strong>
                    <span class="tag">
                      {{ d.connection === "usb" ? t("step1.usb") : t("step1.wireless") }}
                    </span>
                  </div>
                  <span class="small muted">{{ d.osVersion }} · {{ d.target }}</span>
                  <small class="muted">{{ t("step1.udid", { udid: d.udid }) }}</small>
                </li>
              </ul>
              <div v-else class="empty-state">
                <div class="phone" aria-hidden="true">
                  <span class="phone-notch"></span>
                  <span class="phone-screen">
                    <svg viewBox="0 0 32 32">
                      <path d="M16 3.2 27.6 9 16 14.8 4.4 9Z" fill="#34d97a" />
                      <path d="M4.4 9 16 14.8V29L4.4 23.2Z" fill="#22c55e" />
                      <path d="M27.6 9 16 14.8V29l11.6-5.8Z" fill="#159447" />
                      <path
                        d="M16 3.2 27.6 9 16 14.8 4.4 9ZM4.4 9 16 14.8V29L4.4 23.2ZM27.6 9 16 14.8V29l11.6-5.8Z"
                        fill="none"
                        stroke="#07140c"
                        stroke-width="1.6"
                        stroke-linejoin="round"
                      />
                    </svg>
                  </span>
                </div>
                <strong>{{ t("step1.emptyTitle") }}</strong>
                <p>{{ t("step1.emptyHint") }}</p>
              </div>

              <div class="connection">
                <div class="connection-head">
                  <span class="field-label">{{ t("step1.quickTitle") }}</span>
                  <span class="auto-hint">
                    <i></i>
                    {{ connectionMethod === "usb" ? t("step1.autoUsb") : t("step1.autoWireless") }}
                  </span>
                </div>
                <div
                  class="segmented method-switch"
                  role="tablist"
                  :aria-label="t('step1.quickTitle')"
                >
                  <button
                    type="button"
                    role="tab"
                    :aria-selected="connectionMethod === 'usb'"
                    :class="{ active: connectionMethod === 'usb' }"
                    @click="connectionMethod = 'usb'"
                  >
                    {{ t("step1.usbConnect") }}
                  </button>
                  <button
                    type="button"
                    role="tab"
                    :aria-selected="connectionMethod === 'wireless'"
                    :class="{ active: connectionMethod === 'wireless' }"
                    @click="connectionMethod = 'wireless'"
                  >
                    {{ t("step1.wirelessConnect") }}
                  </button>
                </div>

                <div v-if="connectionMethod === 'usb'" class="method-panel">
                  <div class="method-note">
                    <span class="method-icon" aria-hidden="true">
                      <svg
                        viewBox="0 0 24 24"
                        fill="none"
                        stroke="currentColor"
                        stroke-width="1.7"
                        stroke-linecap="round"
                        stroke-linejoin="round"
                      >
                        <path d="M12 3v13M12 3l-2.2 2.2M12 3l2.2 2.2M12 16c0 2.8-4 2.8-4 5.5M12 16c0 2.8 4 2.8 4 5.5"></path>
                        <rect x="9.6" y="15" width="4.8" height="4.8" rx="1"></rect>
                      </svg>
                    </span>
                    <p>{{ t("step1.usbGuide") }}</p>
                  </div>
                </div>

                <div v-else class="method-panel">
                  <div class="connect-row">
                    <input
                      id="wireless-address"
                      v-model="wirelessAddress"
                      :aria-label="t('step1.wirelessConnect')"
                      :placeholder="t('step1.addressPlaceholder')"
                    />
                    <button
                      class="secondary connect-btn"
                      :disabled="busy || !wirelessAddress.trim()"
                      @click="connectWireless"
                    >
                      {{ t("step1.connectWireless") }}
                    </button>
                  </div>
                  <p class="method-help">{{ t("step1.wirelessGuide") }}</p>
                </div>
              </div>

              <div class="section-footer">
                <button :disabled="!device" @click="step = 2">{{ t("common.next") }}</button>
              </div>
            </section>

            <!-- 第 2 步：登录华为账号 + 申请签名材料 -->
            <section v-if="step === 2" class="step-content">
              <div class="section-head">
                <div>
                  <h2>{{ t("steps.login") }}</h2>
                  <p class="section-desc">{{ t("step2.desc") }}</p>
                </div>
                <span v-if="signingSource === 'imported'" class="status-pill ok">
                  {{ t("step2.signingReady") }}
                </span>
                <span v-else-if="loggedIn" class="status-pill ok">{{ t("step2.loggedIn") }}</span>
              </div>

              <section
                v-if="signingSource !== 'imported' && serviceAccountActive"
                class="compact-card"
              >
                <div class="compact-head">
                  <div>
                    <strong>{{ t("settings.serviceAccount") }}</strong>
                    <p>
                      {{
                        serviceAccountAppId
                          ? t("settings.step2.serviceActive", { appId: serviceAccountAppId })
                          : t("settings.step2.serviceMissingApp")
                      }}
                    </p>
                  </div>
                  <button
                    type="button"
                    class="secondary small-action"
                    @click="openSettings('oauth')"
                  >
                    {{ t("nav.settings") }}
                  </button>
                </div>
              </section>

              <section
                v-if="signingSource !== 'imported' && savedImported"
                class="compact-card"
                data-testid="step2-saved-import"
              >
                <div class="compact-head">
                  <div>
                    <strong>
                      {{ t("savedImport.title") }}
                      <span v-if="savedImported.legacy" class="status-pill">
                        {{ t("savedImport.legacy") }}
                      </span>
                    </strong>
                    <p>{{ savedImportedDetail }}</p>
                  </div>
                  <button
                    type="button"
                    class="secondary small-action"
                    :disabled="busy"
                    data-testid="step2-restore-imported"
                    @click="restoreSavedImported"
                  >
                    {{ t("savedImport.restore") }}
                  </button>
                </div>
                <p class="small muted">{{ t("savedImport.note") }}</p>
              </section>

              <section v-if="signingSource === 'imported'" class="compact-card">
                <div class="compact-head">
                  <div>
                    <strong>{{ t("step2.signingReady") }}</strong>
                    <p>
                      {{
                        profileExpiryText
                          ? t("step2.importedActive", { date: profileExpiryText })
                          : t("step2.importedNoExpiry")
                      }}
                    </p>
                  </div>
                  <button
                    type="button"
                    class="secondary small-action"
                    @click="openSettings('import')"
                  >
                    {{ t("nav.settings") }}
                  </button>
                </div>
                <p class="small muted">{{ t("step2.importedNote") }}</p>
                <div class="module-actions">
                  <button
                    type="button"
                    class="ghost"
                    :disabled="busy"
                    @click="backToOnline"
                  >
                    {{ t("step2.backToOnline") }}
                  </button>
                  <button
                    type="button"
                    class="ghost danger"
                    :disabled="busy"
                    @click="clearImported"
                  >
                    {{ t("step2.clearImported") }}
                  </button>
                </div>
              </section>

              <section
                v-if="signingSource !== 'imported' && !serviceAccountActive && !oauthConfigured"
                class="compact-card"
              >
                <div class="compact-head">
                  <div>
                    <strong>{{ t("step2.notConfigured") }}</strong>
                    <p>{{ t("step2.quickDesc") }}</p>
                  </div>
                  <span class="status-pill warn">{{ t("settings.oauth.unset") }}</span>
                </div>
                <div class="form-stack">
                  <div class="form-field">
                    <label for="quick-client-id">{{ t("settings.oauth.clientId") }}</label>
                    <input
                      id="quick-client-id"
                      v-model="oauthClientId"
                      :placeholder="t('settings.oauth.clientIdPlaceholder')"
                    />
                  </div>
                  <div class="form-field">
                    <label for="quick-redirect-uri">{{ t("settings.oauth.redirect") }}</label>
                    <div class="input-with-btn">
                      <input
                        id="quick-redirect-uri"
                        v-model="oauthRedirectUri"
                        :placeholder="t('settings.oauth.redirectPlaceholder')"
                      />
                      <button type="button" class="secondary" @click="copyRedirect">
                        {{ copiedRedirect ? t("settings.oauth.copied") : t("settings.oauth.copy") }}
                      </button>
                    </div>
                  </div>
                </div>
                <div class="module-actions">
                  <button
                    type="button"
                    :disabled="busy || !oauthClientId.trim()"
                    @click="saveAndOpenOauth"
                  >
                    {{ t("step2.quickSaveAndSignIn") }}
                  </button>
                  <button type="button" class="secondary" @click="openSettings('oauth')">
                    {{ t("step2.goSettings") }}
                  </button>
                  <button type="button" class="ghost" @click="openConsole">
                    {{ t("step2.openConsole") }}
                  </button>
                </div>
                <details class="mini-details">
                  <summary>{{ t("step2.whySummary") }}</summary>
                  <p>{{ t("step2.oauthWhy") }}</p>
                </details>
              </section>

              <section
                v-else-if="signingSource !== 'imported' && !serviceAccountActive"
                class="compact-card"
              >
                <div class="compact-head">
                  <div>
                    <strong>{{ t("settings.oauth") }}</strong>
                    <p>{{ t("step2.quickDesc") }}</p>
                  </div>
                  <button
                    type="button"
                    class="secondary small-action"
                    @click="openSettings('oauth')"
                  >
                    {{ t("nav.settings") }}
                  </button>
                </div>
                <div class="signin-row">
                  <button :disabled="busy || oauthWaiting" @click="openOauth">
                    {{ t("step2.signIn") }}
                  </button>
                </div>
                <div class="uri-box">
                  <div class="uri-head">
                    <span class="small muted">{{ t("settings.oauth.redirect") }}</span>
                    <span class="status-pill" :class="oauthLoopback ? 'ok' : 'warn'">
                      {{
                        oauthLoopback
                          ? t("settings.oauth.autoCallbackBadge")
                          : t("settings.oauth.manualBadge")
                      }}
                    </span>
                  </div>
                  <div class="uri-value">
                    <code>{{ oauthRedirectUri }}</code>
                    <button type="button" class="ghost small-btn" @click="copyRedirect">
                      {{ copiedRedirect ? t("settings.oauth.copied") : t("settings.oauth.copy") }}
                    </button>
                  </div>
                </div>
                <p class="small muted">{{ t("step2.redirectHint", { uri: oauthRedirectUri }) }}</p>
                <div v-if="oauthWaiting" class="waiting">
                  <span class="spinner" aria-hidden="true"></span>
                  <div>
                    <strong>{{ t("step2.waitingTitle") }}</strong>
                    <p class="small muted">{{ t("step2.autoCallbackNote") }}</p>
                  </div>
                </div>
                <details class="mini-details manual" :open="oauthAutoCallback === false">
                  <summary>{{ t("step2.manualSummary") }}</summary>
                  <p v-if="oauthAutoCallback === false" class="muted small">
                    {{ t("step2.manualDesc") }}
                  </p>
                  <div class="row">
                    <input v-model="oauthCode" :placeholder="t('step2.codePlaceholder')" />
                    <button
                      class="secondary"
                      :disabled="busy || !oauthCode.trim()"
                      @click="submitOauthCode"
                    >
                      {{ t("step2.confirmCode") }}
                    </button>
                  </div>
                </details>
              </section>

              <section v-if="signingSource !== 'imported'" class="compact-card">
                <div class="form-field">
                  <label for="step2-app-id">{{ t("step2.appId") }}</label>
                  <div class="row">
                    <input
                      id="step2-app-id"
                      v-model="serviceAccountAppId"
                      :placeholder="t('step2.appIdPlaceholder')"
                    />
                    <button
                      type="button"
                      class="secondary"
                      :disabled="busy || !serviceAccountAppId.trim()"
                      @click="saveAppId"
                    >
                      {{ appIdSaved ? t("step2.appIdSaved") : t("step2.appIdSave") }}
                    </button>
                  </div>
                  <p class="small muted">{{ t("step2.appIdHint") }}</p>
                  <p
                    v-if="loggedIn && device && !serviceAccountAppId.trim()"
                    class="alert warn"
                  >
                    {{ t("step2.appIdMissing") }}
                  </p>
                </div>
                <div class="sub-row">
                  <div>
                    <strong>{{ t("step2.prepareTitle") }}</strong>
                    <p>{{ t("step2.prepareHint") }}</p>
                  </div>
                  <button
                    :disabled="busy || !loggedIn || !device || !serviceAccountAppId.trim()"
                    @click="prepareSigning(false)"
                  >
                    {{ t("step2.prepare") }}
                  </button>
                </div>
                <p v-if="signing" class="alert ok">
                  {{ t("step2.prepareOk", { date: profileExpiryText }) }}
                </p>
              </section>

              <div class="section-footer">
                <button :disabled="!signing && signingSource !== 'imported'" @click="step = 3">
                  {{ t("common.next") }}
                </button>
              </div>
            </section>

            <!-- 第 3 步：选择 HAP -->
            <section v-if="step === 3" class="step-content">
              <div class="section-head">
                <div>
                  <h2>{{ t("steps.pick") }}</h2>
                  <p class="section-desc">{{ t("step3.desc") }}</p>
                </div>
              </div>
              <div v-if="!hap" class="pick-box">
                <svg viewBox="0 0 32 32" aria-hidden="true">
                  <path d="M16 3.2 27.6 9 16 14.8 4.4 9Z" fill="#34d97a" />
                  <path d="M4.4 9 16 14.8V29L4.4 23.2Z" fill="#22c55e" />
                  <path d="M27.6 9 16 14.8V29l11.6-5.8Z" fill="#159447" />
                  <path
                    d="M16 3.2 27.6 9 16 14.8 4.4 9ZM4.4 9 16 14.8V29L4.4 23.2ZM27.6 9 16 14.8V29l11.6-5.8Z"
                    fill="none"
                    stroke="#07140c"
                    stroke-width="1.6"
                    stroke-linejoin="round"
                  />
                </svg>
                <strong>{{ t("step3.pickTitle") }}</strong>
                <p>{{ t("step3.pickHint") }}</p>
                <button class="secondary" :disabled="busy" @click="pickHap">
                  {{ t("step3.pick") }}
                </button>
              </div>
              <template v-else>
                <div class="summary-list">
                  <div class="summary-row">
                    <span>{{ t("step3.bundle") }}</span>
                    <span>{{ hap.bundleName }}</span>
                  </div>
                  <div class="summary-row">
                    <span>{{ t("step3.version") }}</span>
                    <span>{{ hap.versionName }}（{{ hap.versionCode }}）</span>
                  </div>
                  <div class="summary-row">
                    <span>{{ t("step3.module") }}</span>
                    <span>{{ hap.moduleName }}</span>
                  </div>
                  <div class="summary-row">
                    <span>{{ t("step3.deviceTypes") }}</span>
                    <span>{{ hap.deviceTypes.join(locale === "zh" ? "、" : ", ") }}</span>
                  </div>
                  <div class="summary-row">
                    <span>{{ t("step3.size") }}</span>
                    <span>{{ (hap.fileSize / 1024 / 1024).toFixed(2) }} MB</span>
                  </div>
                </div>
                <div class="module-actions">
                  <button type="button" class="secondary" :disabled="busy" @click="pickHap">
                    {{ t("step3.repick") }}
                  </button>
                </div>
              </template>
              <div class="section-footer">
                <button :disabled="!hap" @click="step = 4">{{ t("common.next") }}</button>
              </div>
            </section>

            <!-- 第 4 步：签名安装 -->
            <section v-if="step === 4" class="step-content">
              <div class="section-head">
                <div>
                  <h2>{{ t("steps.install") }}</h2>
                  <p v-if="device && hap" class="section-desc">
                    {{
                      t("step4.desc", {
                        bundle: hap.bundleName,
                        version: hap.versionName,
                        device: device.model,
                      })
                    }}
                  </p>
                </div>
              </div>
              <div class="summary-list">
                <div class="summary-row">
                  <span>{{ t("step4.target") }}</span>
                  <span>{{ device?.model ?? t("step4.noDevice") }}</span>
                </div>
                <div class="summary-row">
                  <span>{{ t("step4.package") }}</span>
                  <span>{{ hap ? `${hap.bundleName} · ${hap.versionName}` : t("step4.noHap") }}</span>
                </div>
                <div class="summary-row">
                  <span>{{ t("step4.signMethod") }}</span>
                  <span>
                    {{
                      signingSource === "imported"
                        ? t("step4.signMethodImported")
                        : t("step4.signMethodValue")
                    }}
                  </span>
                </div>
              </div>
              <div v-if="progress" class="progress">
                <div class="bar" :style="{ width: progress.percent + '%' }"></div>
                <span>{{ progress.message }}</span>
              </div>
              <p v-if="installMessage" class="alert ok">{{ installMessage }}</p>
              <div v-if="busy" class="waiting">
                <span class="spinner" aria-hidden="true"></span>
                <span class="muted">{{ t("step4.install") }}…</span>
              </div>
              <div class="section-footer">
                <button :disabled="busy || !device || !hap" @click="signAndInstall">
                  {{ t("step4.install") }}
                </button>
              </div>
            </section>
            </template>

            <template v-else>
              <div class="step-content settings-panel">
                <div class="section-head">
                  <div>
                    <h2>{{ t("settings.title") }}</h2>
                    <p class="section-desc">{{ t("settings.nav.hint") }}</p>
                  </div>
                </div>

                <div class="modules">
                  <section class="module">
                    <div class="module-head">
                      <h3>{{ t("settings.appearance") }}</h3>
                      <p>{{ t("settings.appearance.desc") }}</p>
                    </div>
                    <div class="module-row">
                      <span class="row-label">{{ t("settings.theme") }}</span>
                      <div class="segmented" role="radiogroup" :aria-label="t('settings.theme')">
                        <button
                          v-for="option in themeOptions"
                          :key="option.value"
                          type="button"
                          role="radio"
                          :aria-checked="themeMode === option.value"
                          :class="{ active: themeMode === option.value }"
                          @click="themeMode = option.value"
                        >
                          {{ option.label }}
                        </button>
                      </div>
                    </div>
                  </section>

                  <section class="module">
                    <div class="module-head">
                      <h3>{{ t("settings.language") }}</h3>
                      <p>{{ t("settings.language.desc") }}</p>
                    </div>
                    <div class="module-row">
                      <span class="row-label">{{ t("settings.language.label") }}</span>
                      <div class="segmented" role="radiogroup" :aria-label="t('settings.language')">
                        <button
                          v-for="option in languageOptions"
                          :key="option.value"
                          type="button"
                          role="radio"
                          :aria-checked="localeMode === option.value"
                          :class="{ active: localeMode === option.value }"
                          @click="localeMode = option.value"
                        >
                          {{ option.label }}
                        </button>
                      </div>
                    </div>
                  </section>

                  <section class="module" id="settings-oauth">
                    <div class="module-head module-head-inline">
                      <div>
                        <h3>{{ t("settings.nav.account") }}</h3>
                        <p>{{ t("settings.oauth.modeDesc") }}</p>
                      </div>
                      <span
                        class="status-pill"
                        :class="
                          serviceAccountActive
                            ? 'ok'
                            : oauthConfigured
                              ? 'ok'
                              : 'warn'
                        "
                      >
                        {{
                          serviceAccountActive
                            ? t("settings.serviceAccount.configured")
                            : oauthConfigured
                              ? t("settings.oauth.saved")
                              : t("settings.oauth.unset")
                        }}
                      </span>
                    </div>
                    <div class="account-form">
                      <div class="form-field">
                        <label>{{ t("settings.oauth.mode") }}</label>
                        <div class="segmented" role="radiogroup" :aria-label="t('settings.oauth.mode')">
                          <button
                            type="button"
                            role="radio"
                            :aria-checked="authMode === 'service_account'"
                            :class="{ active: authMode === 'service_account' }"
                            @click="switchAuthMode('service_account')"
                          >
                            {{ t("settings.oauth.modeService") }}
                          </button>
                          <button
                            type="button"
                            role="radio"
                            :aria-checked="authMode === 'oauth'"
                            :class="{ active: authMode === 'oauth' }"
                            @click="switchAuthMode('oauth')"
                          >
                            {{ t("settings.oauth.modeOauth") }}
                          </button>
                        </div>
                      </div>
                      <div class="auth-block">
                        <div class="compact-head">
                          <div>
                            <strong>{{ t("settings.serviceAccount") }}</strong>
                            <p class="small muted">{{ t("settings.serviceAccount.desc") }}</p>
                          </div>
                          <span
                            class="status-pill"
                            :class="serviceAccountConfigured ? 'ok' : 'warn'"
                          >
                            {{
                              serviceAccountConfigured
                                ? t("settings.serviceAccount.configured")
                                : t("settings.serviceAccount.unset")
                            }}
                          </span>
                        </div>
                        <p v-if="serviceAccountConfigured" class="small muted">
                          {{ t("settings.serviceAccount.keyId", { id: serviceAccountKeyId }) }}
                          ·
                          {{
                            t("settings.serviceAccount.subAccount", {
                              sub: serviceAccountSubAccount,
                            })
                          }}
                        </p>
                        <div class="form-field">
                          <label for="sa-json">{{ t("settings.serviceAccount.json") }}</label>
                          <div class="input-with-btn">
                            <input
                              id="sa-json"
                              v-model="serviceAccountJsonPath"
                              :placeholder="t('settings.serviceAccount.jsonPlaceholder')"
                              readonly
                            />
                            <button
                              type="button"
                              class="secondary"
                              @click="chooseServiceAccountJson"
                            >
                              {{ t("settings.serviceAccount.choose") }}
                            </button>
                          </div>
                        </div>
                        <div class="form-field">
                          <label for="sa-app-id">{{ t("settings.serviceAccount.appId") }}</label>
                          <input
                            id="sa-app-id"
                            v-model="serviceAccountAppId"
                            :placeholder="t('settings.serviceAccount.appIdPlaceholder')"
                          />
                        </div>
                        <div class="module-actions">
                          <button
                            type="button"
                            :disabled="busy || !serviceAccountJsonPath.trim() || !serviceAccountAppId.trim()"
                            @click="importServiceAccount"
                          >
                            {{ t("settings.serviceAccount.import") }}
                          </button>
                          <button
                            type="button"
                            class="secondary"
                            :disabled="busy || !serviceAccountConfigured"
                            @click="clearServiceAccount"
                          >
                            {{ t("settings.serviceAccount.clear") }}
                          </button>
                          <span v-if="serviceAccountMessage" class="ok small">
                            {{ serviceAccountMessage }}
                          </span>
                        </div>
                      </div>
                    </div>
                    <div class="account-form">
                      <div class="form-field">
                        <label for="oauth-client-id">{{ t("settings.oauth.clientId") }}</label>
                        <input
                          id="oauth-client-id"
                          v-model="oauthClientId"
                          :disabled="oauthSource === 'env'"
                          :placeholder="t('settings.oauth.clientIdPlaceholder')"
                        />
                      </div>
                      <div class="form-field">
                        <label for="oauth-redirect-uri">{{ t("settings.oauth.redirect") }}</label>
                        <div class="input-with-btn">
                          <input
                            id="oauth-redirect-uri"
                            v-model="oauthRedirectUri"
                            :disabled="oauthSource === 'env'"
                            :placeholder="t('settings.oauth.redirectPlaceholder')"
                          />
                          <button type="button" class="secondary" @click="copyRedirect">
                            {{
                              copiedRedirect
                                ? t("settings.oauth.copied")
                                : t("settings.oauth.copy")
                            }}
                          </button>
                        </div>
                      </div>
                      <div class="form-field">
                        <label for="oauth-client-secret">
                          {{ t("settings.oauth.secret") }}
                          <span v-if="oauthHasSecret" class="status-pill ok">
                            {{ t("settings.oauth.secretSaved") }}
                          </span>
                        </label>
                        <input
                          id="oauth-client-secret"
                          v-model="oauthClientSecret"
                          type="password"
                          autocomplete="off"
                          :disabled="oauthSource === 'env'"
                          :placeholder="t('settings.oauth.secretPlaceholder')"
                        />
                      </div>
                      <div class="module-actions">
                        <button
                          type="button"
                          :disabled="busy || oauthSource === 'env' || !oauthClientId.trim()"
                          @click="saveAndOpenOauth"
                        >
                          {{ t("settings.oauth.saveAndSignIn") }}
                        </button>
                        <button
                          type="button"
                          class="secondary"
                          :disabled="busy || oauthSource === 'env' || !oauthClientId.trim()"
                          @click="saveOauthConfig()"
                        >
                          {{ t("settings.oauth.save") }}
                        </button>
                        <button
                          v-if="oauthHasSecret"
                          type="button"
                          class="ghost"
                          :disabled="busy || oauthSource === 'env'"
                          @click="saveOauthConfig(true)"
                        >
                          {{ t("settings.oauth.secretClear") }}
                        </button>
                        <button type="button" class="ghost" @click="openConsole">
                          {{ t("settings.oauth.openConsole") }}
                        </button>
                        <span v-if="oauthSaved" class="ok small">
                          {{ t("settings.oauth.savedTip") }}
                        </span>
                      </div>
                      <p v-if="oauthSource === 'env'" class="small muted">
                        {{ t("settings.oauth.envNote") }}
                      </p>
                      <details class="mini-details">
                        <summary>{{ t("settings.oauth.details") }}</summary>
                        <p>{{ t("settings.oauth.detailsBody") }}</p>
                      </details>
                    </div>
                  </section>

                  <section class="module" id="settings-runtime">
                    <div class="module-head">
                      <h3>{{ t("settings.runtime") }}</h3>
                      <p>{{ t("settings.runtime.desc") }}</p>
                    </div>
                    <div class="account-form">
                      <div class="form-field">
                        <label for="hdc-path">{{ t("settings.hdc.path") }}</label>
                        <div class="input-with-btn">
                          <input
                            id="hdc-path"
                            v-model="hdcPathInput"
                            :placeholder="t('settings.hdc.placeholder')"
                          />
                          <button type="button" class="secondary" @click="chooseHdcPath">
                            {{ t("settings.hdc.choose") }}
                          </button>
                        </div>
                      </div>
                      <div class="module-actions">
                        <button type="button" :disabled="busy" @click="saveHdcPath(false)">
                          {{ t("settings.hdc.save") }}
                        </button>
                        <button
                          type="button"
                          class="secondary"
                          :disabled="busy"
                          @click="saveHdcPath(true)"
                        >
                          {{ t("settings.hdc.clear") }}
                        </button>
                        <span v-if="hdcSaved" class="ok small">{{ t("settings.hdc.saved") }}</span>
                      </div>
                      <p v-if="hdcConfig" class="small" :class="hdcConfig.available ? 'ok' : 'muted'">
                        {{
                          hdcConfig.available && hdcConfig.effectivePath
                            ? t("settings.hdc.available", { path: hdcConfig.effectivePath })
                            : t("settings.hdc.unavailable", { error: hdcConfig.error ?? "" })
                        }}
                      </p>
                    </div>
                  </section>

                  <section class="module" id="settings-import">
                    <div class="module-head module-head-inline">
                      <div>
                        <h3>{{ t("settings.signingImport") }}</h3>
                        <p>{{ t("settings.signingImport.desc") }}</p>
                      </div>
                      <span class="status-pill" :class="signingSource === 'imported' ? 'ok' : 'warn'">
                        {{
                          signingSource === "imported"
                            ? t("settings.nav.importedBadge")
                            : t("settings.nav.oauthBadge")
                        }}
                      </span>
                    </div>
                    <div class="account-form">
                      <p class="small muted">
                        {{
                          signingSource === "imported"
                            ? profileExpiryText
                              ? t("settings.signingImport.statusImportedExpiry", {
                                  date: profileExpiryText,
                                })
                              : t("settings.signingImport.statusImported")
                            : t("settings.signingImport.statusOauth")
                        }}
                      </p>
                      <div
                        v-if="signingSource !== 'imported' && savedImported"
                        class="saved-import"
                        data-testid="settings-saved-import"
                      >
                        <div class="compact-head">
                          <div>
                            <strong>
                              {{ t("savedImport.title") }}
                              <span v-if="savedImported.legacy" class="status-pill">
                                {{ t("savedImport.legacy") }}
                              </span>
                            </strong>
                            <p>{{ savedImportedDetail }}</p>
                          </div>
                          <button
                            type="button"
                            class="secondary small-action"
                            :disabled="busy"
                            data-testid="settings-restore-imported"
                            @click="restoreSavedImported"
                          >
                            {{ t("savedImport.restore") }}
                          </button>
                        </div>
                        <p class="small muted">{{ t("savedImport.note") }}</p>
                      </div>
                      <div class="form-field">
                        <label for="import-p12">{{ t("settings.signingImport.keystore") }}</label>
                        <div class="input-with-btn">
                          <input
                            id="import-p12"
                            v-model="importKeystorePath"
                            placeholder=".p12"
                            readonly
                          />
                          <button
                            type="button"
                            class="secondary"
                            @click="chooseImportFile('p12')"
                          >
                            {{ t("settings.signingImport.choose") }}
                          </button>
                        </div>
                      </div>
                      <div class="form-field">
                        <label for="import-cer">{{ t("settings.signingImport.cert") }}</label>
                        <div class="input-with-btn">
                          <input
                            id="import-cer"
                            v-model="importCertPath"
                            placeholder=".cer"
                            readonly
                          />
                          <button
                            type="button"
                            class="secondary"
                            @click="chooseImportFile('cer')"
                          >
                            {{ t("settings.signingImport.choose") }}
                          </button>
                        </div>
                      </div>
                      <div class="form-field">
                        <label for="import-p7b">{{ t("settings.signingImport.profile") }}</label>
                        <div class="input-with-btn">
                          <input
                            id="import-p7b"
                            v-model="importProfilePath"
                            placeholder=".p7b"
                            readonly
                          />
                          <button
                            type="button"
                            class="secondary"
                            @click="chooseImportFile('p7b')"
                          >
                            {{ t("settings.signingImport.choose") }}
                          </button>
                        </div>
                      </div>
                      <div class="form-field">
                        <label for="import-alias">{{ t("settings.signingImport.alias") }}</label>
                        <input
                          id="import-alias"
                          v-model="importKeyAlias"
                          :placeholder="t('settings.signingImport.aliasPlaceholder')"
                        />
                      </div>
                      <div class="form-field">
                        <label for="import-password">{{ t("settings.signingImport.password") }}</label>
                        <input
                          id="import-password"
                          v-model="importKeyPassword"
                          type="password"
                          autocomplete="off"
                        />
                      </div>
                      <div class="module-actions">
                        <button type="button" :disabled="busy" @click="importSigningMaterials">
                          {{ t("settings.signingImport.import") }}
                        </button>
                        <span v-if="importMessage" class="ok small">{{ importMessage }}</span>
                      </div>
                    </div>
                  </section>

                  <section class="module">
                    <div class="module-head">
                      <h3>{{ t("settings.about") }}</h3>
                    </div>
                    <div class="about-head">
                      <img :src="logoUrl" alt="" class="about-logo" />
                      <div>
                        <strong>{{ t("app.title") }}</strong>
                        <span>{{ t("app.subtitle") }}</span>
                      </div>
                    </div>
                    <dl class="meta-list">
                      <div class="meta-row">
                        <dt>{{ t("settings.about.version") }}</dt>
                        <dd>v{{ appVersion }} · Dev</dd>
                      </div>
                      <div class="meta-row">
                        <dt>{{ t("settings.about.license") }}</dt>
                        <dd>{{ t("settings.about.licenseValue") }}</dd>
                      </div>
                      <div class="meta-row">
                        <dt>{{ t("settings.about.stack") }}</dt>
                        <dd>{{ t("settings.about.stackValue") }}</dd>
                      </div>
                    </dl>
                    <div class="about-links">
                      <button
                        type="button"
                        class="about-link"
                        @click="openProjectLink('https://github.com/LanceC417/yopu-helper')"
                      >
                        <strong>{{ t("settings.about.github") }}</strong>
                        <small>{{ t("settings.about.githubHint") }}</small>
                      </button>
                      <button
                        type="button"
                        class="about-link"
                        @click="openProjectLink('https://github.com/sponsors/LanceC417')"
                      >
                        <strong>{{ t("settings.about.donate") }}</strong>
                        <small>{{ t("settings.about.donateHint") }}</small>
                      </button>
                    </div>
                    <p class="about-note">
                      {{ t("settings.about.desc") }} {{ t("settings.about.notices") }}
                    </p>
                  </section>
                </div>
              </div>
            </template>
          </div>

          <p class="foot">{{ t("footer.disclaimer") }}</p>
        </section>
      </div>
    </main>

    <div
      v-if="splashVisible"
      class="splash"
      :class="{ leaving: splashLeaving }"
      aria-hidden="true"
    >
      <img :src="logoUrl" alt="" class="splash-logo" />
    </div>
  </div>
</template>

<style scoped>
.page {
  position: relative;
  min-height: 100vh;
  overflow-x: hidden;
  color: var(--fg);
  font-size: 14px;
}

.bg {
  position: fixed;
  inset: 0;
  z-index: 0;
  pointer-events: none;
  background:
    radial-gradient(900px 520px at 72% 18%, var(--bg-glow-1), transparent 60%),
    radial-gradient(700px 500px at 12% 88%, var(--bg-glow-2), transparent 60%);
  transition: background 0.2s;
}

.staff {
  position: fixed;
  inset: 0;
  z-index: 0;
  pointer-events: none;
  opacity: var(--staff-opacity);
  background: repeating-linear-gradient(
    to bottom,
    transparent 0 46px,
    var(--staff-line) 46px 47px,
    transparent 47px 54px,
    var(--staff-line) 54px 55px,
    transparent 55px 62px,
    var(--staff-line) 62px 63px,
    transparent 63px 70px,
    var(--staff-line) 70px 71px,
    transparent 71px 78px,
    var(--staff-line) 78px 79px,
    transparent 79px 150px
  );
}

.wrap {
  position: relative;
  z-index: 1;
  width: 100%;
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 32px 24px;
}

.shell {
  width: 100%;
  max-width: 1180px;
  margin: 0 auto;
  opacity: 0;
  transition: opacity 0.28s ease;
}
.shell.ready {
  opacity: 1;
}

.splash {
  position: fixed;
  inset: 0;
  z-index: 100;
  display: grid;
  place-items: center;
  background: var(--bg);
  opacity: 1;
  transition: opacity 0.28s ease;
}
.splash.leaving {
  opacity: 0;
  pointer-events: none;
}
.splash-logo {
  width: 108px;
  height: 108px;
  filter: drop-shadow(0 14px 28px rgba(0, 0, 0, 0.2));
  animation: splash-in 0.36s ease-out both;
}
@keyframes splash-in {
  from {
    opacity: 0;
    transform: scale(0.94);
  }
  to {
    opacity: 1;
    transform: scale(1);
  }
}

.topbar {
  display: flex;
  align-items: center;
  gap: 16px;
  margin-bottom: 26px;
}
.brand-text {
  flex: 1;
  min-width: 0;
}
.logo {
  width: 58px;
  height: 58px;
  flex-shrink: 0;
  filter: drop-shadow(0 6px 16px rgba(8, 20, 12, 0.16));
}
.about-logo {
  width: 52px;
  height: 52px;
  filter: none;
}
h1 {
  margin: 0;
  font-size: 30px;
  line-height: 1.15;
  letter-spacing: -0.02em;
}
h2 {
  margin: 0;
  font-size: 24px;
  line-height: 1.25;
  letter-spacing: -0.015em;
}
.subtitle {
  margin: 4px 0 0;
  color: var(--muted);
  font-size: 13.5px;
}
.pill-btn {
  padding: 8px 16px;
  font-size: 13px;
  border-radius: 999px;
  flex-shrink: 0;
}

.page-error {
  margin: 0 0 18px;
}

.layout {
  display: grid;
  grid-template-columns: 320px minmax(0, 1fr);
  gap: 22px;
  align-items: start;
}
.sidebar {
  display: flex;
  flex-direction: column;
  gap: 16px;
  min-width: 0;
}
.card {
  background: var(--panel-bg);
  border: 1px solid var(--panel-border);
  border-radius: 20px;
  padding: 24px;
  backdrop-filter: blur(10px);
  -webkit-backdrop-filter: blur(10px);
  box-shadow: var(--shadow-sm);
}
.flow-card {
  padding: 20px 14px 14px;
}
.flow-card .side-label {
  padding: 0 12px;
}
.side-label {
  margin-bottom: 14px;
  font-size: 14px;
  font-weight: 600;
  letter-spacing: 0.02em;
  color: var(--fg-soft);
}
.steps {
  display: flex;
  flex-direction: column;
  gap: 4px;
  list-style: none;
  padding: 0;
  margin: 0;
}
.steps li {
  display: flex;
  align-items: center;
  gap: 14px;
  padding: 13px 14px;
  border-radius: 14px;
  cursor: pointer;
  color: var(--muted);
  transition: background-color 0.15s, color 0.15s;
}
.steps li:hover {
  background: var(--panel-inset);
  color: var(--fg);
}
.steps li.active {
  background: linear-gradient(90deg, var(--step-active-from), var(--step-active-to));
  color: var(--step-active-fg);
  font-weight: 600;
  box-shadow: 0 8px 20px color-mix(in srgb, var(--step-active-from) 26%, transparent);
}
.steps li.done .step-num {
  background: var(--green-soft);
  color: var(--green);
  border-color: color-mix(in srgb, var(--green) 45%, transparent);
}
.steps li.locked {
  opacity: 0.45;
  cursor: not-allowed;
}
.steps li.locked:hover {
  background: none;
  color: var(--muted);
}
.step-num {
  display: grid;
  place-items: center;
  width: 28px;
  height: 28px;
  border-radius: 50%;
  border: 1.5px solid color-mix(in srgb, var(--muted) 50%, transparent);
  font-size: 13px;
  font-weight: 600;
  flex-shrink: 0;
  transition: background-color 0.15s, color 0.15s, border-color 0.15s;
}
.steps li.active .step-num {
  background: #fff;
  color: var(--step-active-from);
  border-color: #fff;
  font-weight: 700;
}
.step-label {
  font-size: 14px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.side-alert {
  margin: 0;
  padding: 11px 13px;
  border-radius: 14px;
  font-size: 12.5px;
  line-height: 1.6;
}

.settings-card {
  display: flex;
  align-items: center;
  gap: 12px;
  width: 100%;
  padding: 16px 18px;
  border-radius: 20px;
  text-align: left;
  background: var(--panel-bg);
  color: var(--fg);
  border: 1px solid var(--panel-border);
  backdrop-filter: blur(10px);
  -webkit-backdrop-filter: blur(10px);
  box-shadow: var(--shadow-sm);
  font-weight: 500;
  transition: border-color 0.15s, background-color 0.15s, box-shadow 0.15s;
}
.settings-card:hover:not(:disabled) {
  background: color-mix(in srgb, var(--panel-bg) 84%, var(--green) 16%);
  border-color: color-mix(in srgb, var(--green) 45%, var(--panel-border));
}
.settings-card.active,
.settings-card.active:hover:not(:disabled) {
  border-color: var(--green);
  background: linear-gradient(
    135deg,
    color-mix(in srgb, var(--green) 16%, var(--panel-bg)),
    var(--panel-bg)
  );
  box-shadow:
    0 0 0 3px color-mix(in srgb, var(--green) 14%, transparent),
    var(--shadow-sm);
}
.settings-icon {
  display: grid;
  place-items: center;
  width: 38px;
  height: 38px;
  border-radius: 12px;
  background: var(--panel-inset);
  color: var(--muted);
  flex-shrink: 0;
  transition: background-color 0.15s, color 0.15s;
}
.settings-icon svg {
  width: 20px;
  height: 20px;
}
.settings-card:hover .settings-icon,
.settings-card.active .settings-icon {
  background: var(--green-soft);
  color: var(--green);
}
.settings-copy {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
  flex: 1;
}
.settings-copy strong {
  font-size: 15px;
  font-weight: 600;
}
.settings-copy small {
  font-size: 12px;
  line-height: 1.4;
}
.settings-chevron {
  color: var(--muted);
  font-size: 20px;
  line-height: 1;
  flex-shrink: 0;
  transition: transform 0.15s, color 0.15s;
}
.settings-card:hover .settings-chevron,
.settings-card.active .settings-chevron {
  color: var(--green);
  transform: translateX(2px);
}

.tips-card .side-label {
  margin-bottom: 10px;
}
.tips-card p {
  margin: 0 0 10px;
  font-size: 12.5px;
  line-height: 1.75;
}
.tips-card p:last-child {
  margin-bottom: 0;
}

.content-panel {
  padding: 24px;
  min-width: 0;
  box-shadow: var(--shadow-md);
}
.step-content {
  display: flex;
  flex-direction: column;
  gap: 18px;
  align-items: stretch;
}
.section-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
}
.section-desc {
  margin: 8px 0 0;
  color: var(--muted);
  font-size: 14px;
  line-height: 1.7;
}
.section-footer {
  display: flex;
  justify-content: flex-end;
  padding-top: 2px;
}
.section-footer > button {
  padding: 12px 32px;
}

.row {
  display: flex;
  gap: 10px;
  align-items: center;
  width: 100%;
}
.row.wrap {
  flex-wrap: wrap;
}
.row input {
  flex: 1;
  min-width: 0;
}
.field {
  display: flex;
  flex-direction: column;
  gap: 9px;
}
.field-label {
  display: block;
  font-size: 13px;
  font-weight: 500;
  color: var(--fg-soft);
}
.connect-row {
  gap: 12px;
  align-items: stretch;
}
.connect-row input {
  padding: 13px 15px;
  font-size: 14px;
}
.connect-btn {
  white-space: nowrap;
}

.device-list {
  list-style: none;
  padding: 0;
  margin: 0;
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.device-list li {
  border: 1px solid var(--panel-border);
  border-radius: 14px;
  padding: 13px 15px;
  display: flex;
  flex-direction: column;
  gap: 4px;
  cursor: pointer;
  background: var(--panel-inset);
  transition: border-color 0.15s, background-color 0.15s, box-shadow 0.15s;
}
.device-list li:hover {
  border-color: color-mix(in srgb, var(--green) 45%, var(--panel-border));
}
.device-list li.selected {
  border-color: var(--green);
  background: color-mix(in srgb, var(--green-soft) 75%, transparent);
  box-shadow: 0 0 0 2px color-mix(in srgb, var(--green) 16%, transparent);
}
.device-main {
  display: flex;
  align-items: center;
  gap: 8px;
}
.device-main strong {
  font-size: 14.5px;
}
.tag {
  font-size: 11px;
  padding: 2px 8px;
  border-radius: 999px;
  background: color-mix(in srgb, var(--green) 14%, transparent);
  color: var(--green);
}

.empty-state {
  border: 1.5px dashed color-mix(in srgb, var(--border-strong) 85%, var(--green) 15%);
  border-radius: 16px;
  padding: 32px 24px;
  text-align: center;
  color: var(--muted);
  background: var(--panel-inset);
}
.empty-state > strong {
  display: block;
  color: var(--fg);
  font-size: 17px;
  font-weight: 600;
}
.empty-state > p {
  margin: 8px auto 0;
  max-width: 460px;
  font-size: 13.5px;
  line-height: 1.7;
  color: var(--muted);
}
.phone {
  position: relative;
  width: 64px;
  height: 104px;
  margin: 0 auto 16px;
  border: 2px solid var(--phone-border);
  border-radius: 14px;
  background: color-mix(in srgb, var(--panel-bg) 55%, transparent);
  flex-shrink: 0;
}
.phone-notch {
  position: absolute;
  left: 50%;
  top: 8px;
  transform: translateX(-50%);
  width: 26px;
  height: 4px;
  border-radius: 2px;
  background: var(--phone-border);
}
.phone-screen {
  position: absolute;
  inset: 24px 9px 12px;
  border-radius: 8px;
  display: flex;
  align-items: center;
  justify-content: center;
  background: linear-gradient(160deg, var(--phone-screen-1), var(--phone-screen-2));
  color: var(--green);
  font-size: 24px;
  line-height: 1;
  opacity: 0.9;
}
.guide {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 14px;
  margin-top: 22px;
  text-align: left;
}
.guide > div {
  background: var(--panel-inset);
  border: 1px solid var(--panel-border);
  border-radius: 12px;
  padding: 14px 16px;
  font-size: 13px;
  color: var(--muted);
  line-height: 1.7;
}
.guide b {
  display: block;
  margin-bottom: 4px;
  color: var(--fg-soft);
  font-size: 13.5px;
  font-weight: 600;
}

.setup-card,
.signin-card {
  border: 1px solid var(--panel-border);
  border-radius: 16px;
  padding: 18px;
  background: var(--panel-inset);
  display: flex;
  flex-direction: column;
  gap: 11px;
}
.setup-title {
  margin: 0;
  font-weight: 600;
  font-size: 15px;
}
.setup-card p,
.signin-card p {
  margin: 0;
}
.signin-row {
  display: flex;
  gap: 10px;
  flex-wrap: wrap;
}
.waiting {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 12px 14px;
  border-radius: 12px;
  background: var(--panel-inset);
  border: 1px solid var(--panel-border);
}
.waiting p {
  margin: 3px 0 0;
}
.spinner {
  width: 20px;
  height: 20px;
  border-radius: 50%;
  border: 2px solid var(--border-strong);
  border-top-color: var(--green);
  animation: spin 0.8s linear infinite;
  flex-shrink: 0;
}
@keyframes spin {
  to {
    transform: rotate(360deg);
  }
}
.uri-box {
  background: var(--field-bg);
  border: 1px solid var(--panel-border);
  border-radius: 12px;
  padding: 11px 13px;
}
.uri-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 6px;
}
.uri-value {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.uri-value code {
  font-size: 12px;
  word-break: break-all;
  color: var(--fg-soft);
}
.small-btn {
  padding: 5px 10px;
  font-size: 12px;
  flex-shrink: 0;
}
.status-pill {
  display: inline-flex;
  align-items: center;
  padding: 3px 9px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  white-space: nowrap;
}
.status-pill.ok {
  background: var(--green-soft);
  color: var(--green);
}
.status-pill.warn {
  background: var(--warn-soft);
  color: var(--warn);
}
.manual {
  border-top: 1px solid var(--panel-border);
  padding-top: 12px;
  font-size: 13px;
}
.manual summary {
  cursor: pointer;
  color: var(--muted);
  font-size: 12px;
  margin-bottom: 8px;
}
.manual .row {
  margin-top: 4px;
}
.divider {
  height: 1px;
  background: var(--panel-border);
}
.sub-section {
  display: flex;
  flex-direction: column;
  gap: 10px;
  align-items: flex-start;
}
.sub-section p {
  margin: 0;
  font-size: 13px;
  color: var(--muted);
  line-height: 1.6;
}
.card-inset {
  background: var(--panel-inset);
  border: 1px solid var(--panel-border);
  border-radius: 14px;
  padding: 16px;
}
.info-list {
  display: grid;
  grid-template-columns: 88px 1fr;
  gap: 8px 14px;
  margin: 0;
  font-size: 13.5px;
}
.info-list dt {
  color: var(--muted);
}
.info-list dd {
  margin: 0;
  word-break: break-word;
}
.alert {
  border-radius: 12px;
  padding: 10px 14px;
  font-size: 13px;
  line-height: 1.6;
  margin: 0;
}
.alert.error {
  background: var(--error-soft);
  color: var(--error-fg);
}
.alert.warn {
  background: var(--warn-soft);
  color: var(--warn);
}
.alert.ok {
  background: var(--green-soft);
  color: var(--green);
}
.progress {
  width: 100%;
  border: 1px solid var(--panel-border);
  border-radius: 12px;
  overflow: hidden;
  position: relative;
  height: 34px;
  background: var(--panel-inset);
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
  font-size: 12px;
  font-weight: 500;
  color: var(--fg);
}

/* 设置页 */
.settings-panel {
  display: flex;
  flex-direction: column;
  gap: 20px;
  min-width: 0;
}
.settings-nav {
  display: flex;
  flex-wrap: wrap;
  align-self: flex-start;
  gap: 4px;
  max-width: 100%;
  padding: 4px;
  border-radius: 14px;
  background: var(--panel-inset);
  border: 1px solid var(--panel-border);
}
.settings-nav button {
  background: transparent;
  color: var(--fg-soft);
  border: 0;
  border-radius: 10px;
  padding: 9px 15px;
  font-size: 13.5px;
  font-weight: 500;
  text-align: center;
  transition: background-color 0.15s, color 0.15s;
}
.settings-nav button:hover:not(:disabled) {
  background: color-mix(in srgb, var(--surface) 45%, transparent);
  color: var(--fg);
}
.settings-nav button.active,
.settings-nav button.active:hover:not(:disabled) {
  background: linear-gradient(90deg, var(--step-active-from), var(--step-active-to));
  color: var(--step-active-fg);
  font-weight: 600;
  box-shadow: var(--shadow-sm);
}
.settings-main {
  display: flex;
  flex-direction: column;
  gap: 18px;
  min-width: 0;
  width: 100%;
  max-width: 800px;
}
.settings-section {
  display: flex;
  flex-direction: column;
  gap: 16px;
  min-width: 0;
}
.segmented {
  display: inline-flex;
  padding: 4px;
  border-radius: 12px;
  background: var(--panel-inset);
  border: 1px solid var(--panel-border);
  align-self: flex-start;
  gap: 3px;
}
.segmented.wide {
  display: flex;
  width: 100%;
  max-width: 480px;
}
.segmented button {
  flex: 1;
  background: transparent;
  color: var(--fg);
  border: 0;
  border-radius: 9px;
  padding: 9px 14px;
  font-size: 13.5px;
}
.segmented button:hover:not(:disabled) {
  background: color-mix(in srgb, var(--surface) 55%, transparent);
}
.segmented button.active {
  background: var(--surface);
  font-weight: 600;
  box-shadow: var(--shadow-sm);
}
.why-card {
  background: var(--panel-inset);
  border: 1px solid var(--panel-border);
  border-radius: 14px;
  padding: 14px 16px;
}
.why-card p {
  margin: 5px 0 0;
  line-height: 1.7;
}
.guide-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.guide-list li {
  display: flex;
  gap: 10px;
  align-items: flex-start;
  font-size: 13px;
  line-height: 1.6;
  color: var(--fg-soft);
}
.guide-num {
  display: grid;
  place-items: center;
  width: 21px;
  height: 21px;
  border-radius: 50%;
  background: var(--green-soft);
  color: var(--green);
  font-size: 11px;
  font-weight: 700;
  flex-shrink: 0;
  margin-top: 1px;
}
.form-grid {
  display: grid;
  grid-template-columns: 1fr;
  gap: 8px;
  width: 100%;
  max-width: 660px;
}
.form-grid .row {
  margin-bottom: 4px;
}
.about-head {
  display: flex;
  align-items: center;
  gap: 14px;
}
.about-list {
  display: grid;
  grid-template-columns: 100px 1fr;
  gap: 8px 14px;
  margin: 0;
  font-size: 13.5px;
}
.about-list dt {
  color: var(--fg);
  font-weight: 500;
}
.about-list dd {
  margin: 0;
  word-break: break-word;
}
.about-links {
  display: grid;
  gap: 8px;
  margin-top: 12px;
}
.about-bottom {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-top: 16px;
}
.about-bottom .section-desc {
  margin: 0;
}
.about-link {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 2px;
  width: 100%;
  text-align: left;
  padding: 12px 14px;
}
.muted {
  color: var(--muted);
}
.small {
  font-size: 12.5px;
}
.ok {
  color: var(--green);
}
footer {
  margin-top: 26px;
  font-size: 12.5px;
  color: var(--muted);
  line-height: 1.6;
  text-align: center;
}

@media (min-width: 1600px) {
  .wrap {
    padding: 40px 32px;
  }
  .shell {
    max-width: 1320px;
  }
  .layout {
    grid-template-columns: 360px minmax(0, 1fr);
    gap: 28px;
  }
  .page {
    font-size: 15px;
  }
  h1 {
    font-size: 34px;
  }
  h2 {
    font-size: 28px;
  }
  .subtitle {
    font-size: 14.5px;
  }
  .card {
    padding: 30px;
  }
  .flow-card {
    padding: 24px 16px 16px;
  }
  .content-panel {
    padding: 30px;
  }
  .settings-card {
    padding: 20px 22px;
  }
  .settings-copy strong {
    font-size: 16px;
  }
  .steps li {
    padding: 15px 16px;
  }
  .step-label {
    font-size: 15px;
  }
  .side-label {
    font-size: 15px;
    margin-bottom: 16px;
  }
  .section-desc {
    font-size: 15px;
  }
  .empty-state {
    padding: 38px 28px;
  }
  .guide > div {
    padding: 16px 18px;
    font-size: 14px;
  }
  .tips-card p {
    font-size: 13.5px;
  }
}

@media (max-width: 860px) {
  .wrap {
    align-items: flex-start;
    padding: 20px 14px;
  }
  .topbar {
    gap: 14px;
    margin-bottom: 20px;
  }
  .logo {
    width: 52px;
    height: 52px;
  }
  h1 {
    font-size: 26px;
  }
  h2 {
    font-size: 23px;
  }
  .layout {
    grid-template-columns: minmax(0, 1fr);
    gap: 16px;
  }
  .sidebar {
    gap: 12px;
  }
  .flow-card {
    padding: 14px 12px;
  }
  .flow-card .side-label {
    padding: 0 4px;
    margin-bottom: 10px;
  }
  .steps {
    flex-direction: row;
    gap: 6px;
  }
  .steps li {
    flex: 1;
    min-width: 0;
    justify-content: center;
    gap: 8px;
    padding: 9px 8px;
    border-radius: 12px;
  }
  .step-num {
    width: 24px;
    height: 24px;
    font-size: 12px;
  }
  .step-label {
    font-size: 12.5px;
    white-space: normal;
    text-align: center;
    line-height: 1.25;
    overflow: visible;
  }
  .settings-card {
    padding: 13px 16px;
    border-radius: 16px;
  }
  .settings-icon {
    width: 34px;
    height: 34px;
    border-radius: 10px;
  }
  .settings-icon svg {
    width: 18px;
    height: 18px;
  }
  .tips-card {
    display: none;
  }
  .content-panel {
    padding: 20px;
  }
  .section-head {
    flex-wrap: wrap;
  }
  .guide {
    grid-template-columns: 1fr;
    gap: 12px;
  }
  .settings-nav {
    align-self: stretch;
  }
  .settings-nav button {
    flex: 1 1 auto;
  }
}

@media (max-width: 520px) {
  .wrap {
    padding: 16px 10px;
  }
  .logo {
    width: 44px;
    height: 44px;
  }
  h1 {
    font-size: 22px;
  }
  h2 {
    font-size: 20px;
  }
  .card,
  .content-panel {
    padding: 16px;
    border-radius: 18px;
  }
  .flow-card {
    padding: 12px 10px;
  }
  .settings-card {
    padding: 12px 14px;
    gap: 10px;
  }
  .steps li {
    flex-direction: column;
    gap: 3px;
    padding: 8px 4px;
  }
  .step-label {
    display: none;
  }
  .row {
    flex-wrap: wrap;
  }
  .row > input {
    flex-basis: 100%;
  }
  .connect-btn {
    width: 100%;
  }
  .segmented.wide {
    max-width: none;
  }
}

/* 固定左右布局与竖向设置模块 */
.page {
  height: 100vh;
  min-height: 0;
  overflow: hidden;
}
.shell {
  position: relative;
  z-index: 1;
  width: 100%;
  max-width: 1180px;
  height: 100vh;
  margin: 0 auto;
  padding: 28px 24px 16px;
  display: flex;
  flex-direction: column;
}
.topbar {
  flex: 0 0 auto;
  gap: 16px;
  margin-bottom: 20px;
}
.logo {
  width: 56px;
  height: 56px;
}
.layout {
  flex: 1;
  min-height: 0;
  display: grid;
  grid-template-columns: 320px minmax(0, 1fr);
  grid-template-rows: minmax(0, 1fr);
  gap: 22px;
  align-items: start;
}
.sidebar {
  align-self: start;
  min-width: 0;
  max-height: 100%;
  display: flex;
  flex-direction: column;
  gap: 14px;
  overflow-y: auto;
  padding-right: 1px;
}
.sidebar::-webkit-scrollbar {
  display: none;
  width: 0;
}
.stage {
  align-self: stretch;
  height: 100%;
  min-height: 0;
  overflow-y: auto;
  overscroll-behavior: contain;
  padding-right: 4px;
  scrollbar-width: thin;
  scrollbar-color: var(--thumb, rgba(47, 122, 87, 0.28)) transparent;
}
.stage::-webkit-scrollbar {
  display: block;
  width: 8px;
}
.stage::-webkit-scrollbar-track {
  background: transparent;
}
.stage::-webkit-scrollbar-thumb {
  background: var(--thumb, rgba(47, 122, 87, 0.28));
  border-radius: 999px;
  border: 2px solid transparent;
  background-clip: padding-box;
}
.flow-card {
  padding: 16px 10px 10px;
  flex-shrink: 0;
}
.flow-card .side-label {
  padding: 0 10px;
  margin-bottom: 10px;
}
.side-label {
  margin-bottom: 12px;
  font-size: 13.5px;
  font-weight: 600;
  letter-spacing: 0.02em;
  color: var(--fg-soft);
}
.steps li {
  gap: 12px;
  padding: 11px 12px;
  border-radius: 13px;
}
.steps li.done .step-num {
  background: var(--green-soft);
  color: var(--green);
  border-color: color-mix(in srgb, var(--green) 45%, transparent);
}
.steps li.locked {
  opacity: 0.45;
  cursor: not-allowed;
}
.steps li.locked:hover {
  background: none;
  color: var(--muted);
}
.step-num {
  width: 26px;
  height: 26px;
  font-size: 12.5px;
}
.step-label {
  font-size: 13.5px;
}
.settings-card {
  gap: 11px;
  padding: 13px 15px;
  border-radius: 18px;
  flex-shrink: 0;
}
.settings-icon {
  width: 34px;
  height: 34px;
  border-radius: 11px;
}
.settings-icon svg {
  width: 18px;
  height: 18px;
}
.settings-copy {
  gap: 2px;
}
.settings-copy strong {
  font-size: 14.5px;
}
.settings-copy small {
  font-size: 11.5px;
  line-height: 1.4;
}
.settings-chevron {
  font-size: 19px;
}
.tips-card {
  padding: 16px 18px;
  flex-shrink: 0;
}
.tips-card .side-label {
  margin-bottom: 7px;
}
.tips-card p {
  margin: 0 0 8px;
  font-size: 12px;
  line-height: 1.68;
}
.tips-card p:last-child {
  margin-bottom: 0;
}
.content-panel {
  padding: 24px 26px;
  min-width: 0;
}
.step-content {
  gap: 16px;
  min-width: 0;
}
.section-head {
  gap: 16px;
}
.section-desc {
  margin: 6px 0 0;
  font-size: 13.5px;
  line-height: 1.68;
}
.section-footer {
  padding-top: 2px;
}
.section-footer > button {
  padding: 10px 28px;
}
.foot {
  margin: 14px auto 2px;
  text-align: center;
  color: var(--muted);
  font-size: 12px;
  line-height: 1.6;
}

.empty-state {
  padding: 24px 22px 20px;
  color: var(--muted);
}
.empty-state > strong {
  font-size: 16px;
}
.empty-state > p {
  margin: 6px auto 0;
  max-width: 400px;
  font-size: 12.5px;
  line-height: 1.65;
}
.phone {
  width: 60px;
  height: 98px;
  margin: 0 auto 12px;
  border: 2px solid var(--phone-border);
  border-radius: 14px;
}
.phone-notch {
  top: 7px;
  width: 24px;
  height: 4px;
}
.phone-screen {
  inset: 21px 8px 10px;
  border-radius: 8px;
  display: grid;
  place-items: center;
  opacity: 1;
}
.phone-screen svg {
  width: 28px;
  height: 28px;
  filter: drop-shadow(0 2px 3px rgba(0, 0, 0, 0.24));
}
.device-list li {
  padding: 13px 15px;
}
.device-list li.selected {
  box-shadow: 0 0 0 2px color-mix(in srgb, var(--green) 16%, transparent);
}

.connection {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.connection-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}
.field-label {
  font-size: 13px;
  font-weight: 500;
  color: var(--fg-soft);
}
.auto-hint {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 11.5px;
  color: var(--muted);
}
.auto-hint i {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--green);
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--green) 18%, transparent);
  flex-shrink: 0;
}
.segmented {
  display: inline-flex;
  padding: 4px;
  gap: 3px;
  border-radius: 12px;
  background: var(--panel-inset);
  border: 1px solid var(--panel-border);
  align-self: flex-start;
}
.segmented button {
  flex: none;
  background: transparent;
  color: var(--fg-soft);
  border: 0;
  border-radius: 9px;
  padding: 8px 14px;
  font-size: 13px;
  font-weight: 500;
  white-space: nowrap;
}
.segmented button:hover:not(:disabled) {
  background: color-mix(in srgb, var(--surface) 45%, transparent);
}
.segmented button.active,
.segmented button.active:hover:not(:disabled) {
  background: var(--surface);
  color: var(--fg);
  font-weight: 600;
  box-shadow: var(--shadow-sm);
}
.method-switch {
  align-self: flex-start;
}
.method-panel {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.method-note {
  display: flex;
  gap: 10px;
  align-items: flex-start;
  padding: 11px 13px;
  border: 1px solid var(--panel-border);
  border-radius: 12px;
  background: var(--panel-inset);
  font-size: 12.5px;
  color: var(--muted);
  line-height: 1.62;
}
.method-note p {
  margin: 0;
}
.method-icon {
  width: 28px;
  height: 28px;
  border-radius: 9px;
  background: var(--green-soft);
  color: var(--green);
  display: grid;
  place-items: center;
  flex-shrink: 0;
}
.method-icon svg {
  width: 16px;
  height: 16px;
}
.connect-row {
  display: flex;
  gap: 10px;
  align-items: stretch;
}
.connect-row input {
  flex: 1;
  min-width: 0;
  padding: 10px 13px;
  font-size: 13.5px;
  border-radius: 10px;
}
.connect-btn {
  white-space: nowrap;
  padding: 10px 18px;
}
.method-help {
  margin: 0;
  color: var(--muted);
  font-size: 12px;
  line-height: 1.62;
}

/* 设置：移动端式竖向模块 */
.settings-panel {
  gap: 16px;
}
.modules {
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.module {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 17px 19px;
  border: 1px solid var(--panel-border);
  border-radius: 16px;
  background: var(--panel-inset);
}
.module-head {
  display: flex;
  flex-direction: column;
  gap: 3px;
}
.module-head-inline {
  flex-direction: row;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}
.module-head h3 {
  margin: 0;
  font-size: 15px;
  font-weight: 600;
}
.module-head p {
  margin: 0;
  color: var(--muted);
  font-size: 12.5px;
  line-height: 1.58;
}
.module-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  flex-wrap: wrap;
}
.row-label {
  color: var(--fg-soft);
  font-size: 13px;
  font-weight: 500;
}
.module-row .segmented {
  flex: 0 1 340px;
  min-width: 240px;
  max-width: 100%;
}
.module-row .segmented button {
  flex: 1;
}
.status-pill {
  display: inline-flex;
  align-items: center;
  padding: 3px 9px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  white-space: nowrap;
}
.status-pill.ok {
  background: var(--green-soft);
  color: var(--green);
}
.status-pill.warn {
  background: var(--warn-soft);
  color: var(--warn);
}
.account-form {
  display: flex;
  flex-direction: column;
  gap: 9px;
  width: 100%;
  max-width: 520px;
}
.saved-import {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 10px 12px;
  border: 1px solid var(--panel-border);
  border-radius: 12px;
  background: var(--panel-inset);
}
.saved-import .compact-head p {
  margin: 3px 0 0;
  color: var(--muted);
  font-size: 12.5px;
  line-height: 1.58;
}
.form-field {
  display: flex;
  flex-direction: column;
  gap: 5px;
}
.form-field label {
  color: var(--muted);
  font-size: 11.5px;
  font-weight: 500;
}
.form-field input {
  padding: 8px 11px;
  font-size: 12.5px;
  border-radius: 9px;
}
.input-with-btn {
  display: flex;
  gap: 8px;
  align-items: center;
}
.input-with-btn input {
  flex: 1;
  min-width: 0;
}
.input-with-btn button {
  padding: 8px 11px;
  font-size: 12px;
  border-radius: 9px;
  white-space: nowrap;
}
.module-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
}
.module-actions button {
  padding: 8px 13px;
  font-size: 12.5px;
  border-radius: 10px;
}
.module-actions .ghost {
  padding-left: 8px;
  padding-right: 8px;
}
.mini-details {
  border-top: 1px solid var(--panel-border);
  padding-top: 8px;
  margin-top: 2px;
  color: var(--muted);
  font-size: 12px;
}
.mini-details summary {
  cursor: pointer;
  font-size: 11.5px;
  color: var(--muted);
}
.mini-details p {
  margin: 6px 0 0;
  line-height: 1.62;
}
.about-head {
  display: flex;
  align-items: center;
  gap: 11px;
}
.about-head .about-logo {
  width: 40px;
  height: 40px;
  flex-shrink: 0;
  filter: none;
}
.about-head strong {
  display: block;
  font-size: 14px;
  font-weight: 600;
}
.about-head span {
  display: block;
  margin-top: 2px;
  color: var(--muted);
  font-size: 11.5px;
}
.meta-list {
  margin: 0;
  border: 1px solid var(--panel-border);
  border-radius: 12px;
  background: color-mix(in srgb, var(--panel-bg) 45%, transparent);
  overflow: hidden;
  display: flex;
  flex-direction: column;
}
.meta-row {
  display: flex;
  gap: 12px;
  padding: 8px 12px;
  font-size: 12.5px;
  border-bottom: 1px solid var(--panel-border);
}
.meta-row:last-child {
  border-bottom: 0;
}
.meta-row dt {
  width: 76px;
  flex-shrink: 0;
  color: var(--muted);
}
.meta-row dd {
  margin: 0;
  color: var(--fg);
  word-break: break-word;
}
.about-links {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 10px;
  margin-top: 0;
}
button.about-link {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 2px;
  padding: 10px 12px;
  text-align: left;
  border: 1px solid var(--panel-border);
  border-radius: 12px;
  background: var(--surface);
  color: var(--fg);
  font-weight: 400;
}
button.about-link:hover:not(:disabled) {
  border-color: var(--border-strong);
  background: var(--panel-inset);
}
.about-link strong {
  font-size: 12.5px;
  font-weight: 600;
}
.about-link small {
  font-size: 11.5px;
  color: var(--muted);
}
.about-note {
  margin: 0;
  color: var(--muted);
  font-size: 12px;
  line-height: 1.65;
}

/* 其他步骤的紧凑样式 */
.compact-card {
  display: flex;
  flex-direction: column;
  gap: 11px;
  padding: 15px 17px;
  border: 1px solid var(--panel-border);
  border-radius: 16px;
  background: var(--panel-inset);
}
.compact-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}
.compact-head strong {
  display: block;
  font-size: 14px;
  font-weight: 600;
}
.compact-head p {
  margin: 3px 0 0;
  color: var(--muted);
  font-size: 12.5px;
  line-height: 1.58;
}
.small-action {
  padding: 6px 12px;
  font-size: 12px;
  border-radius: 10px;
  flex-shrink: 0;
}
.form-stack {
  display: flex;
  flex-direction: column;
  gap: 9px;
  width: 100%;
  max-width: 520px;
}
.sub-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  flex-wrap: wrap;
}
.sub-row strong {
  display: block;
  font-size: 13.5px;
  font-weight: 600;
}
.sub-row p {
  margin: 3px 0 0;
  color: var(--muted);
  font-size: 12.5px;
  line-height: 1.55;
}
.signin-row {
  display: flex;
  gap: 10px;
  flex-wrap: wrap;
}
.signin-card .compact-head .status-pill {
  margin-top: 2px;
}
.uri-box {
  background: var(--field-bg);
  border: 1px solid var(--panel-border);
  border-radius: 12px;
  padding: 11px 13px;
}
.uri-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 6px;
}
.uri-value code {
  font-size: 12px;
}
.small-btn {
  padding: 5px 10px;
  font-size: 12px;
  flex-shrink: 0;
}
.compact-card .waiting {
  padding: 12px 14px;
}
.compact-card .waiting p {
  margin: 3px 0 0;
}
.mini-details.manual {
  border-top: 1px solid var(--panel-border);
}
.pick-box {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 9px;
  padding: 26px 20px;
  border: 1.5px dashed color-mix(in srgb, var(--border-strong) 85%, var(--green) 15%);
  border-radius: 16px;
  background: var(--panel-inset);
  text-align: center;
}
.pick-box svg {
  width: 42px;
  height: 42px;
}
.pick-box strong {
  font-size: 14.5px;
  font-weight: 600;
}
.pick-box p {
  margin: 0;
  color: var(--muted);
  font-size: 12.5px;
  line-height: 1.6;
}
.pick-box button {
  padding: 8px 16px;
  font-size: 12.5px;
  border-radius: 10px;
}
.summary-list {
  display: flex;
  flex-direction: column;
  border: 1px solid var(--panel-border);
  border-radius: 14px;
  overflow: hidden;
  background: var(--panel-inset);
}
.summary-row {
  display: flex;
  justify-content: space-between;
  gap: 16px;
  padding: 10px 14px;
  font-size: 12.5px;
  border-bottom: 1px solid var(--panel-border);
  word-break: break-word;
}
.summary-row:last-child {
  border-bottom: 0;
}
.summary-row span:first-child {
  color: var(--muted);
  flex-shrink: 0;
}
.summary-row span:last-child {
  text-align: right;
}
.progress {
  width: 100%;
  border: 1px solid var(--panel-border);
  border-radius: 12px;
  overflow: hidden;
  position: relative;
  height: 34px;
  background: var(--panel-inset);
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
  font-size: 12px;
  font-weight: 500;
  color: var(--fg);
}
.alert {
  border-radius: 12px;
  padding: 10px 14px;
  font-size: 13px;
  line-height: 1.6;
  margin: 0;
}
.alert.ok {
  background: var(--green-soft);
  color: var(--green);
}
.alert.warn {
  background: var(--warn-soft);
  color: var(--warn);
}

@media (min-width: 1600px) {
  .shell {
    max-width: 1320px;
    padding: 32px 32px 20px;
  }
  .layout {
    grid-template-columns: 360px minmax(0, 1fr);
    gap: 28px;
  }
  .content-panel {
    padding: 30px;
  }
  .card {
    padding: 26px;
  }
  .flow-card {
    padding: 18px 12px 12px;
  }
  .tips-card {
    padding: 18px 20px;
  }
  .steps li {
    padding: 13px 14px;
  }
  .step-label {
    font-size: 14.5px;
  }
  .empty-state {
    padding: 28px 24px 24px;
  }
  .module {
    padding: 19px 22px;
  }
  .section-desc {
    font-size: 14.5px;
  }
  .content-panel {
    padding: 30px;
  }
  h2 {
    font-size: 28px;
  }
}

@media (max-width: 860px) {
  .page {
    height: auto;
    min-height: 100vh;
    overflow: visible;
  }
  .shell {
    height: auto;
    min-height: 100vh;
    padding: 20px 14px;
  }
  .topbar {
    margin-bottom: 18px;
  }
  .logo {
    width: 50px;
    height: 50px;
  }
  h1 {
    font-size: 25px;
  }
  .layout {
    flex: none;
    grid-template-columns: minmax(0, 1fr);
    grid-template-rows: auto;
    gap: 14px;
  }
  .sidebar {
    max-height: none;
    overflow: visible;
    gap: 11px;
  }
  .flow-card {
    padding: 13px 11px;
  }
  .steps {
    flex-direction: row;
    gap: 6px;
  }
  .steps li {
    flex: 1;
    min-width: 0;
    justify-content: center;
    gap: 8px;
    padding: 9px 8px;
    border-radius: 12px;
  }
  .step-num {
    width: 23px;
    height: 23px;
    font-size: 12px;
  }
  .step-label {
    font-size: 12.5px;
    white-space: normal;
    text-align: center;
    line-height: 1.25;
    overflow: visible;
  }
  .settings-card {
    padding: 12px 15px;
    border-radius: 16px;
  }
  .tips-card {
    display: none;
  }
  .stage {
    height: auto;
    min-height: 0;
    overflow: visible;
    padding-right: 0;
  }
  .content-panel {
    padding: 20px;
  }
  .section-head {
    flex-wrap: wrap;
  }
  h2 {
    font-size: 23px;
  }
}

@media (max-width: 520px) {
  .steps li {
    flex-direction: column;
    gap: 3px;
    padding: 8px 4px;
  }
  .step-label {
    display: none;
  }
  .card,
  .content-panel {
    padding: 16px;
    border-radius: 18px;
  }
  .flow-card {
    padding: 12px 10px;
  }
  .module {
    padding: 15px;
  }
  h2 {
    font-size: 20px;
  }
  .connect-row {
    flex-wrap: wrap;
  }
  .connect-row input {
    flex-basis: 100%;
  }
  .connect-btn {
    width: 100%;
  }
  .module-row .segmented {
    flex-basis: 100%;
    min-width: 0;
  }
  .about-links {
    grid-template-columns: 1fr;
  }
  .row {
    flex-wrap: wrap;
  }
  .row > input {
    flex-basis: 100%;
  }
}

.auth-block {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 14px;
  border: 1px solid var(--border);
  border-radius: 14px;
  background: var(--surface-soft, transparent);
}

.auth-block .compact-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}

</style>

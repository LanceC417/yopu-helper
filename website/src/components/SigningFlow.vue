<script setup>
import { computed, ref } from 'vue';

const modes = [
  {
    id: 'service',
    tab: 'Service Account',
    tag: '推荐',
    hint: '私有密钥 JSON + appId',
    title: '导入一次密钥，\n之后自动签发。',
    desc: '在华为开发者联盟创建服务账号并下载私有密钥 JSON，填写项目 appId。有谱助手在本机签发 PS256 JWT，直接调用官方 Connect API。',
    bullets: [
      '无需打开浏览器登录',
      '私钥 JSON 存入系统安全存储',
      '本地 JWT 直接调用官方 Connect API',
    ],
    prepare: 'AGC 服务账号私有密钥 JSON 与项目 appId',
    stamp: '私钥不离开系统安全存储，JWT 在本机签发',
    nodes: [
      { where: '本机', title: '服务账号私有密钥 JSON', detail: '包含 key_id、private_key 与 sub_account，导入后只保存在系统安全存储。' },
      { where: '本机', title: '签发 PS256 JWT', detail: '使用私钥在本地签发有效期 1 小时的 JWT，作为 Bearer 凭据。' },
      { where: 'AGC', title: '官方 Connect API', detail: '注册目标设备 UDID，申请调试证书与绑定设备的调试 Profile。' },
      { where: '本机', title: '调试证书 + Profile', detail: '下载并保存在应用数据目录，解析 Profile 的实际到期时间。' },
      { where: '本机', title: '签名 HAP', detail: '桌面端调用 hap-sign-tool；移动端使用内置纯 Rust 签名核心。' },
      { where: '目标设备', title: '通过 hdc 安装', detail: '安装完成后记录 Profile 到期日，在到期前提醒续签。' },
    ],
  },
  {
    id: 'oauth',
    tab: 'OAuth 授权码',
    tag: '自动续期',
    hint: 'client_id + 浏览器授权',
    title: '在浏览器里授权，\n回到本机继续。',
    desc: '填写你自己的 OAuth 应用 client_id，在系统浏览器完成华为账号授权。本机回环回调自动接收授权码并换取 token，到期前自动续期。',
    bullets: [
      '浏览器完成授权，工具不经手密码',
      '默认回环地址自动回跳；仅支持 https 时可手动粘贴授权码',
      '支持可选 client_secret 与 refresh_token 自动续期',
    ],
    prepare: '你在华为开发者联盟创建的 OAuth 应用 client_id',
    stamp: '登录只在华为官方页面完成，token 存入系统安全存储',
    nodes: [
      { where: '浏览器', title: '华为官方 OAuth 授权', detail: '在系统浏览器打开授权页，由你确认授权；本工具不接触账号密码。' },
      { where: '本机', title: '回环回调自动接收', detail: '默认监听 http://127.0.0.1:17840/callback，授权后自动回跳并换取 token。' },
      { where: '本机', title: '换取并续期 token', detail: 'access_token 到期前用 refresh_token 自动续期；可选提交 client_secret。' },
      { where: 'AGC', title: '官方 Connect API', detail: '注册目标设备 UDID，申请调试证书与绑定设备的调试 Profile。' },
      { where: '本机', title: '调试证书 + Profile', detail: '保存在应用数据目录，优先采用 AGC 返回的到期时间。' },
      { where: '目标设备', title: '签名并通过 hdc 安装', detail: '本机完成签名后安装，记录到期日并在到期前提醒续签。' },
    ],
  },
  {
    id: 'imported',
    tab: '导入本地材料',
    tag: '离线',
    hint: 'p12 / p7b 离线签名',
    title: '不登录、不联网，\n用本地材料签名。',
    desc: '当你已经用 DevEco Studio 生成过调试签名材料，或登录与 AGC 接口暂时不可用时，直接导入本地材料离线签名。',
    bullets: [
      '登录或 AGC 接口不可用时仍可离线签名',
      '桌面端与移动端都支持导入',
      'Profile 到期后需重新导入新的 .p7b',
    ],
    prepare: 'DevEco 生成的 .p12 / .p7b；桌面端另需 .cer 与 keyAlias',
    stamp: '移动端内置 Rust 核心支持 HAP v1 / v2 / v3，已通过官方 verify-app 校验',
    nodes: [
      { where: '本地文件', title: 'DevEco 生成的签名材料', detail: '提前在 DevEco Studio 完成一次自动签名，取得 .p12、.p7b 等文件。' },
      { where: '本机', title: '导入并解析', detail: '桌面端口令存入系统钥匙串；移动端只在本机解析，不保存明文口令。' },
      { where: '本机', title: '离线签名 HAP', detail: '桌面端调用 hap-sign-tool；移动端由内置纯 Rust 签名核心完成 v1 / v2 / v3 签名。' },
      { where: '目标设备', title: '通过 hdc 安装', detail: '无需登录华为账号，直接安装到目标设备并解析 Profile 到期时间。' },
    ],
  },
];

const activeId = ref('service');
const activeMode = computed(() => modes.find((mode) => mode.id === activeId.value) ?? modes[0]);

const principles = [
  {
    title: '不内置任何凭证',
    body: '当前版本不内置、不共享维护者的 client_id、私钥或证书，全部使用你自己的账号配置。',
  },
  {
    title: '材料只留在本机',
    body: '密钥在本机生成，证书、Profile 与签名产物保存在宿主应用数据目录，不上传。',
  },
  {
    title: '系统级安全存储',
    body: '桌面端使用系统钥匙串，HarmonyOS 使用 AssetStoreKit，Android 使用 Keystore 加密。',
  },
  {
    title: '日志默认脱敏',
    body: '不输出 token、完整 UDID 或证书内容；目标设备也必须由你主动授权连接。',
  },
];
</script>

<template>
  <div class="signing-flow">
    <div class="mode-tabs" role="group" aria-label="选择签名认证方式">
      <button
        v-for="mode in modes"
        :key="mode.id"
        type="button"
        class="mode-tab"
        :class="{ 'is-active': activeId === mode.id }"
        :aria-pressed="activeId === mode.id"
        @click="activeId = mode.id"
      >
        <span class="mode-tab__text">
          <strong>{{ mode.tab }}</strong>
          <small>{{ mode.hint }}</small>
        </span>
        <span class="mode-tab__tag">{{ mode.tag }}</span>
      </button>
    </div>

    <Transition name="flow" mode="out-in">
      <div :key="activeMode.id" class="flow-card">
        <div class="flow-info">
          <h3 class="flow-info__title">{{ activeMode.title }}</h3>
          <p class="flow-info__desc">{{ activeMode.desc }}</p>

          <ul class="flow-info__bullets">
            <li v-for="bullet in activeMode.bullets" :key="bullet">
              <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
                <path
                  d="m3.2 8.4 3 3 6.6-6.8"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="2.1"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                />
              </svg>
              <span>{{ bullet }}</span>
            </li>
          </ul>

          <div class="flow-info__prepare">
            <span>你需要准备</span>
            <strong>{{ activeMode.prepare }}</strong>
          </div>
        </div>

        <div class="flow-diagram">
          <div class="flow-diagram__head">
            <span>签名链路</span>
            <span class="flow-diagram__badge">0 个内置凭证</span>
          </div>

          <ol class="flow-nodes">
            <li
              v-for="(node, index) in activeMode.nodes"
              :key="node.title"
              class="flow-node"
              :class="{ 'is-final': index === activeMode.nodes.length - 1 }"
            >
              <div class="flow-node__rail" aria-hidden="true">
                <span class="flow-node__dot">{{ index + 1 }}</span>
                <span v-if="index < activeMode.nodes.length - 1" class="flow-node__line"></span>
              </div>
              <div class="flow-node__content">
                <span class="flow-node__where">{{ node.where }}</span>
                <strong>{{ node.title }}</strong>
                <p>{{ node.detail }}</p>
              </div>
            </li>
          </ol>

          <p class="flow-stamp">
            <svg viewBox="0 0 20 20" width="15" height="15" aria-hidden="true">
              <rect
                x="4.5"
                y="9"
                width="11"
                height="8"
                rx="2"
                fill="none"
                stroke="currentColor"
                stroke-width="1.6"
              />
              <path
                d="M7.2 9V6.8a2.8 2.8 0 0 1 5.6 0V9"
                fill="none"
                stroke="currentColor"
                stroke-width="1.6"
                stroke-linecap="round"
              />
            </svg>
            {{ activeMode.stamp }}
          </p>
        </div>
      </div>
    </Transition>

    <div class="principles">
      <article v-for="(item, index) in principles" :key="item.title" class="principle">
        <span class="principle__mark" aria-hidden="true">0{{ index + 1 }}</span>
        <h3>{{ item.title }}</h3>
        <p>{{ item.body }}</p>
      </article>
    </div>

    <div class="renewal">
      <div class="renewal__copy">
        <h3>到期之前，先提醒你。</h3>
        <p>
          Profile 过期后，已安装的应用将无法启动。四端使用同一套提醒阈值，并在首页或设置中给出续签入口。调试证书未实名有效期 14 天，实名后 1 年，且不能续期，只能重新申请。
        </p>
      </div>
      <div class="renewal__numbers">
        <div class="renewal__number">
          <strong>7</strong>
          <span>天前提醒<small>实名账号</small></span>
        </div>
        <div class="renewal__number">
          <strong>3</strong>
          <span>天前提醒<small>未实名 · 导入材料 · 未知</small></span>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.mode-tabs {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 10px;
}

.mode-tab {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  min-width: 0;
  padding: 15px 16px;
  border: 1px solid var(--line);
  border-radius: 16px;
  background: rgba(251, 252, 249, 0.62);
  text-align: left;
  transition:
    background-color 0.2s ease,
    border-color 0.2s ease,
    color 0.2s ease,
    box-shadow 0.2s ease;
}

.mode-tab:hover {
  border-color: var(--line-strong);
  background: var(--white);
}

.mode-tab.is-active {
  border-color: var(--ink);
  background: var(--ink);
  box-shadow: 0 18px 34px -22px rgba(9, 12, 10, 0.7);
  color: #fff;
}

.mode-tab__text {
  display: flex;
  flex-direction: column;
  min-width: 0;
  line-height: 1.35;
}

.mode-tab__text strong {
  font-size: 0.94rem;
  font-weight: 700;
  letter-spacing: -0.02em;
}

.mode-tab__text small {
  margin-top: 3px;
  overflow: hidden;
  color: var(--muted);
  font-size: 0.72rem;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.mode-tab.is-active .mode-tab__text small {
  color: var(--muted-dark);
}

.mode-tab__tag {
  flex: none;
  padding: 3px 9px;
  border-radius: 999px;
  background: var(--green);
  color: var(--ink);
  font-size: 0.65rem;
  font-weight: 700;
  line-height: 1.4;
}

.flow-card {
  display: grid;
  grid-template-columns: minmax(0, 0.86fr) minmax(0, 1.14fr);
  min-height: 576px;
  margin-top: 14px;
  overflow: hidden;
  border: 1px solid var(--line);
  border-radius: 26px;
  background: var(--white);
}

.flow-info {
  display: flex;
  flex-direction: column;
  padding: clamp(26px, 3.4vw, 44px);
  background:
    radial-gradient(circle at 8% 96%, rgba(0, 200, 83, 0.16), transparent 38%),
    var(--ink);
  color: #fff;
}

.flow-info__title {
  font-size: clamp(1.65rem, 2.8vw, 2.3rem);
  font-weight: 850;
  line-height: 1.2;
  letter-spacing: -0.045em;
  white-space: pre-line;
}

.flow-info__desc {
  max-width: 42ch;
  margin-top: 16px;
  color: var(--muted-dark);
  font-size: 0.9rem;
  line-height: 1.85;
}

.flow-info__bullets {
  display: grid;
  gap: 10px;
  margin-top: 24px;
}

.flow-info__bullets li {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  color: rgba(255, 255, 255, 0.86);
  font-size: 0.85rem;
  line-height: 1.65;
}

.flow-info__bullets svg {
  flex: none;
  margin-top: 3px;
  color: var(--green-bright);
}

.flow-info__prepare {
  margin-top: auto;
  padding: 14px 16px;
  border: 1px solid rgba(255, 255, 255, 0.11);
  border-radius: 14px;
  background: rgba(255, 255, 255, 0.055);
}

.flow-info__prepare span {
  display: block;
  color: rgba(255, 255, 255, 0.58);
  font-size: 0.68rem;
  font-weight: 600;
  letter-spacing: 0.03em;
}

.flow-info__prepare strong {
  display: block;
  margin-top: 4px;
  color: #fff;
  font-size: 0.82rem;
  font-weight: 620;
  line-height: 1.6;
  overflow-wrap: anywhere;
}

.flow-diagram {
  display: flex;
  flex-direction: column;
  padding: clamp(22px, 3vw, 36px);
  background-image: radial-gradient(rgba(9, 12, 10, 0.075) 1px, transparent 1px);
  background-size: 22px 22px;
}

.flow-diagram__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding-bottom: 14px;
  border-bottom: 1px solid var(--line);
  font-size: 0.8rem;
  font-weight: 650;
}

.flow-diagram__badge {
  padding: 3px 9px;
  border: 1px solid var(--line);
  border-radius: 999px;
  background: var(--white);
  color: var(--green-ink);
  font-size: 0.66rem;
  font-weight: 700;
}

.flow-nodes {
  display: flex;
  flex: 1;
  flex-direction: column;
  padding-top: 16px;
}

.flow-node {
  display: grid;
  grid-template-columns: 26px minmax(0, 1fr);
  gap: 12px;
  padding-bottom: 14px;
}

.flow-node:last-child {
  padding-bottom: 0;
}

.flow-node__rail {
  display: flex;
  flex-direction: column;
  align-items: center;
}

.flow-node__dot {
  display: grid;
  flex: none;
  place-items: center;
  width: 24px;
  height: 24px;
  border: 1px solid var(--line-strong);
  border-radius: 50%;
  background: var(--white);
  color: var(--ink);
  font-family: "Archivo Variable", sans-serif;
  font-size: 0.66rem;
  font-weight: 700;
  line-height: 1;
}

.flow-node__line {
  flex: 1;
  width: 1px;
  margin: 4px 0;
  background: repeating-linear-gradient(
    to bottom,
    var(--line-strong) 0 3px,
    transparent 3px 7px
  );
}

.flow-node__content {
  padding-top: 1px;
}

.flow-node__where {
  display: inline-block;
  margin-bottom: 2px;
  padding: 1px 6px;
  border-radius: 5px;
  background: var(--paper-deep);
  color: var(--muted);
  font-size: 0.62rem;
  font-weight: 650;
  line-height: 1.5;
}

.flow-node__content strong {
  display: block;
  font-size: 0.92rem;
  font-weight: 720;
  letter-spacing: -0.015em;
  line-height: 1.5;
}

.flow-node__content p {
  margin-top: 2px;
  color: var(--muted);
  font-size: 0.77rem;
  line-height: 1.65;
}

.flow-node.is-final .flow-node__dot {
  border-color: var(--green);
  background: var(--green);
  color: var(--ink);
}

.flow-node.is-final .flow-node__content {
  padding: 10px 12px;
  border: 1px solid rgba(8, 117, 57, 0.18);
  border-radius: 12px;
  background: var(--green-wash);
}

.flow-node.is-final .flow-node__where {
  background: rgba(255, 255, 255, 0.72);
  color: var(--green-ink);
}

.flow-stamp {
  display: flex;
  align-items: flex-start;
  gap: 9px;
  margin-top: 16px;
  padding-top: 14px;
  border-top: 1px solid var(--line);
  color: var(--muted);
  font-size: 0.74rem;
  line-height: 1.6;
}

.flow-stamp svg {
  flex: none;
  margin-top: 2px;
  color: var(--green-ink);
}

.principles {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  margin-top: clamp(32px, 4vw, 48px);
  border-top: 1px solid var(--line-strong);
  border-bottom: 1px solid var(--line-strong);
}

.principle {
  padding: 22px 22px 24px;
  border-right: 1px solid var(--line);
}

.principle:first-child {
  padding-left: 0;
}

.principle:last-child {
  padding-right: 0;
  border-right: 0;
}

.principle__mark {
  color: var(--green-ink);
  font-family: "Archivo Variable", sans-serif;
  font-size: 0.7rem;
  font-stretch: 108%;
  font-weight: 700;
  letter-spacing: 0.05em;
}

.principle h3 {
  margin-top: 8px;
  font-size: 1rem;
  font-weight: 750;
  letter-spacing: -0.02em;
}

.principle p {
  margin-top: 7px;
  color: var(--muted);
  font-size: 0.81rem;
  line-height: 1.75;
}

.renewal {
  display: grid;
  grid-template-columns: minmax(0, 1.16fr) minmax(0, 0.84fr);
  gap: clamp(24px, 4vw, 56px);
  align-items: center;
  margin-top: clamp(36px, 5vw, 56px);
  padding: clamp(26px, 4vw, 46px);
  border-radius: 26px;
  background: var(--green);
  color: var(--ink);
}

.renewal__copy h3 {
  font-size: clamp(1.65rem, 3vw, 2.5rem);
  font-weight: 880;
  letter-spacing: -0.045em;
  line-height: 1.15;
}

.renewal__copy p {
  max-width: 56ch;
  margin-top: 12px;
  color: rgba(9, 12, 10, 0.76);
  font-size: 0.89rem;
  line-height: 1.8;
}

.renewal__numbers {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}

.renewal__number {
  display: flex;
  align-items: flex-end;
  gap: 10px;
  padding: 18px 16px;
  border: 1px solid rgba(9, 12, 10, 0.16);
  border-radius: 18px;
  background: rgba(255, 255, 255, 0.25);
}

.renewal__number strong {
  font-family: "Archivo Variable", sans-serif;
  font-size: clamp(2.7rem, 4.8vw, 4rem);
  font-weight: 800;
  letter-spacing: -0.055em;
  line-height: 0.82;
}

.renewal__number span {
  display: flex;
  flex-direction: column;
  font-size: 0.8rem;
  font-weight: 700;
  line-height: 1.35;
}

.renewal__number small {
  margin-top: 3px;
  color: rgba(9, 12, 10, 0.66);
  font-size: 0.67rem;
  font-weight: 550;
  white-space: nowrap;
}

.flow-enter-active,
.flow-leave-active {
  transition:
    opacity 0.16s ease,
    transform 0.16s ease;
}

.flow-enter-from {
  opacity: 0;
  transform: translateY(6px);
}

.flow-leave-to {
  opacity: 0;
}

@media (max-width: 960px) {
  .flow-card {
    grid-template-columns: 1fr;
    min-height: 0;
  }

  .flow-info__prepare {
    margin-top: 26px;
  }

  .principles {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .principle:nth-child(2) {
    padding-right: 0;
    border-right: 0;
  }

  .principle:nth-child(3) {
    padding-left: 0;
    border-top: 1px solid var(--line);
  }

  .principle:nth-child(4) {
    border-top: 1px solid var(--line);
  }

  .renewal {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 680px) {
  .mode-tabs {
    grid-template-columns: 1fr;
    gap: 7px;
  }

  .mode-tab {
    padding: 12px 14px;
  }

  .mode-tab__text {
    flex-direction: row;
    align-items: baseline;
    gap: 10px;
  }

  .mode-tab__text small {
    margin-top: 0;
  }

  .flow-card {
    border-radius: 20px;
  }

  .flow-diagram {
    padding: 20px 16px;
  }

  .principles {
    grid-template-columns: 1fr;
  }

  .principle,
  .principle:first-child,
  .principle:nth-child(2),
  .principle:nth-child(3),
  .principle:nth-child(4) {
    padding: 18px 0;
    border-right: 0;
    border-top: 0;
    border-bottom: 1px solid var(--line);
  }

  .principle:last-child {
    border-bottom: 0;
  }

  .renewal {
    border-radius: 20px;
    padding: 24px 20px;
  }
}

@media (max-width: 380px) {
  .mode-tab__text small {
    display: none;
  }

  .renewal__number {
    flex-direction: column;
    align-items: flex-start;
    gap: 8px;
    padding: 14px 12px;
  }
}
</style>

<script setup>
import { ref } from 'vue';
import SiteHeader from '../components/SiteHeader.vue';
import SiteFooter from '../components/SiteFooter.vue';
import HeroTransfer from '../components/HeroTransfer.vue';
import WizardDemo from '../components/WizardDemo.vue';
import SigningFlow from '../components/SigningFlow.vue';

const stats = [
  { value: '4', unit: '种', label: '宿主形态', note: '电脑或手机，都能作为安装起点', wide: false },
  { value: '4', unit: '步', label: '走完向导', note: '连接 → 签名 → 选包 → 安装', wide: false },
  { value: 'v1–v3', unit: '', label: 'HAP 签名能力', note: '移动端内置纯 Rust 签名核心', wide: true },
  { value: '0', unit: '个', label: '内置凭证', note: '不共享维护者的 client_id 与私钥', wide: false },
];

const hosts = [
  {
    id: 'macos',
    glyph: 'laptop',
    name: 'macOS',
    version: 'macOS 26.0',
    tone: 'ready',
    status: '已在本机运行',
    build: 'Tauri 2 + Vue 3 + Rust',
    hdc: '调用本机 hdc，可手动指定路径',
    sign: '调用官方 hap-sign-tool',
    artifact: '.dmg',
    note: '可构建并已在本机运行，首个 dmg 已通过校验。',
  },
  {
    id: 'windows',
    glyph: 'window',
    name: 'Windows',
    version: 'Windows 10 及以上',
    tone: 'pending',
    status: '可构建 · 待运行时验证',
    build: 'Tauri 2 + Vue 3 + Rust',
    hdc: '调用本机 hdc，可手动指定路径',
    sign: '调用官方 hap-sign-tool',
    artifact: '.msi / .exe',
    note: '需要 WebView2；运行时与完整流程仍待真机或实机验证。',
  },
  {
    id: 'android',
    glyph: 'android',
    name: 'Android',
    version: 'Android 16（API 36）',
    tone: 'pending',
    status: '可构建 · 待真机验证',
    build: 'Kotlin + Jetpack Compose',
    hdc: '内置 Rust hdc，经 JNI 进程内运行',
    sign: '内置纯 Rust HAP 签名核心',
    artifact: '.apk',
    note: '无需外部工具或 JRE；真实设备运行时与端到端安装待验证。',
  },
  {
    id: 'harmony',
    glyph: 'harmony',
    name: 'HarmonyOS',
    version: 'HarmonyOS 7（API 26）',
    tone: 'ready',
    status: '已真机验证启动与界面',
    build: 'ArkTS 原生 + NAPI',
    hdc: '内置 Rust hdc，经 NAPI 进程内运行',
    sign: '内置纯 Rust HAP 签名核心',
    artifact: '.hap（本地构建）',
    note: '真机已验证启动页、沉浸光感界面、设置页与原生连接校验路径。',
  },
];

const statusGroups = [
  {
    id: 'done',
    tone: 'done',
    title: '已经落地',
    note: '代码与构建已就绪',
    items: [
      '四端统一流程、界面、设置页与续期提醒',
      '桌面端 hdc 调用与 hap-sign-tool 签名封装',
      '移动端内置 Rust hdc 与 HAP v1 / v2 / v3 签名核心',
      '移动端签名产物通过官方 hap-sign-tool verify-app 校验',
      'macOS 本机运行与 .dmg 打包验证',
    ],
  },
  {
    id: 'pending',
    tone: 'pending',
    title: '仍待真机验证',
    note: '不把未验证说成已稳定',
    items: [
      '真实华为账号的 OAuth / Service Account 登录与 AGC 字段',
      'Windows 10+ 桌面端的运行时与完整安装流程',
      'Android 16 设备上的运行时加载与端到端安装',
      '第二台目标鸿蒙设备上的完整授权与安装链路',
    ],
  },
  {
    id: 'limits',
    tone: 'limits',
    title: '明确的边界',
    note: '不会绕过的限制',
    items: [
      '不做“设备给自己安装”，宿主必须来自另一台设备',
      '不绕过实名状态、设备配额、证书数量与 Profile 有效期',
      '移动端暂不支持 ZIP64 与 pluginId 相关字段的 HAP',
      'HarmonyOS HAP 需在本地用 DevEco 构建后随版本发布',
    ],
  },
];

const faqs = [
  {
    q: '有谱助手是华为官方工具吗？',
    a: '不是。它是独立维护的开发中项目，与华为公司无关，也不是应用市场替代品。工具只通过官方 Connect API 与开源 hdc / hap-sign-tool 完成调试签名和安装，不提供绕过签名校验或盗版分发能力。',
  },
  {
    q: '为什么不内置 OAuth client_id 或私钥？',
    a: '华为要求每个应用使用自己的凭据；共享维护者凭证既不安全，也可能违反平台条款。所有 client_id、client_secret、Service Account 私钥与证书都由你自行配置，只保存在本机的系统安全存储中。',
  },
  {
    q: '一定要安装 DevEco Studio 吗？',
    a: '移动端不需要：Android 与 HarmonyOS 宿主已内置原生 hdc 与纯 Rust 签名核心。桌面端运行签名安装时仍需本机可用的 hdc 与 hap-sign-tool（DevEco Studio 自带）；如果不在标准路径，可以在设置中手动指定 hdc 路径或恢复自动探测。',
  },
  {
    q: '调试签名能用多久？',
    a: '官方调试证书对未实名开发者有效期为 14 天，完成实名认证后为 1 年，且不能续期，只能重新申请。Profile 的到期时间以 AGC 返回的 expireTime 或 Profile 文件内有效期为准；接口未返回时按 14 天保守估计。到期前 7 天（实名账号）或 3 天（未实名、导入材料、无可靠实名来源标“未知”）开始提醒。',
  },
  {
    q: '手机能给自己安装应用吗？',
    a: '不能，本工具不提供“设备给自己安装”。必须由另一台设备作为宿主：电脑或手机都可以，通过 USB 或无线调试连接目标设备，再完成签名与安装。',
  },
  {
    q: '移动端签名有什么限制？',
    a: '移动端内置签名核心仅支持 P-256 / ECDSA，不支持 ZIP64 与 pluginId 相关字段。遇到这类 HAP 时，请改用桌面端调用官方 hap-sign-tool。移动端签名产物已通过官方 hap-sign-tool verify-app 校验。',
  },
  {
    q: '现在可以下载了吗？',
    a: '项目仍在开发中，暂未开放公开下载。后续测试版产物、校验和与发布说明会统一公布；HarmonyOS HAP 因 SDK 限制需在本地构建。并非每个版本都有全部产物，请以实际发布说明为准。',
  },
];

const openFaq = ref(0);

function toggleFaq(index) {
  openFaq.value = openFaq.value === index ? null : index;
}
</script>

<template>
  <div id="top"></div>
  <SiteHeader />

  <main>
    <section class="hero" aria-labelledby="hero-title">
      <div class="container hero__grid">
        <div class="hero__copy">
          <p class="hero__meta">
            <span class="hero__pill"><i aria-hidden="true"></i>开发中 · 占位预览</span>
            <span class="hero__meta-text">首个测试版准备中</span>
          </p>
          <h1 id="hero-title" class="hero__title">
            把 <span class="hap-inline">HAP</span>，<br />
            装进另一台<br />
            鸿蒙。
          </h1>
          <p class="hero__lead">
            有谱助手把连接设备、申请调试签名、签名安装收进四步向导。不必每次都打开电脑——手机本身也能当宿主。桌面端复用本机的 hdc 与 hap-sign-tool，移动端两者都内置。
          </p>
          <div class="hero__actions">
            <a class="btn btn--primary" href="#download">
              获取有谱助手
              <svg viewBox="0 0 20 20" width="16" height="16" aria-hidden="true">
                <path
                  d="M10 3v9m0 0 3.5-3.5M10 12 6.5 8.5M4 15.5h12"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="1.8"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                />
              </svg>
            </a>
            <a class="btn btn--ghost" href="#status">
              查看当前进度
            </a>
          </div>
          <p class="hero__note">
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
            不内置任何账号凭证，私钥与证书只留在你的设备上。
          </p>
        </div>

        <HeroTransfer class="hero__visual" />
      </div>

      <div class="container">
        <div class="stats" role="list" aria-label="项目关键事实">
          <div v-for="stat in stats" :key="stat.label" class="stat" role="listitem">
            <div class="stat__value" :class="{ 'stat__value--wide': stat.wide }">
              <strong>{{ stat.value }}</strong>
              <span v-if="stat.unit">{{ stat.unit }}</span>
            </div>
            <p class="stat__label">{{ stat.label }}</p>
            <p class="stat__note">{{ stat.note }}</p>
          </div>
        </div>
      </div>
    </section>

    <section id="demo" class="section section--ink demo-section">
      <div class="container">
        <div class="section-head">
          <h2 class="section-title">四步，<br />从连接到装好。</h2>
          <p class="section-lead">
            不必先配一整套开发环境。让目标设备打开开发者模式与无线调试，剩下的交给向导：发现设备、准备签名、选择 HAP、签名安装。
          </p>
        </div>
        <WizardDemo />
      </div>
    </section>

    <section id="hosts" class="section hosts-section">
      <div class="container">
        <div class="section-head">
          <h2 class="section-title">手边有什么，<br />就拿什么当宿主。</h2>
          <p class="section-lead">
            宿主只负责发现目标、签名并安装，自己不需要安装 HAP。四端共用同一套流程与安全边界，差别在底层实现。
          </p>
        </div>

        <div class="hosts-rack">
          <article
            v-for="host in hosts"
            :key="host.id"
            class="host"
            :class="`host--${host.tone}`"
          >
            <header class="host__top">
              <span class="host__glyph" aria-hidden="true">
                <svg v-if="host.glyph === 'laptop'" viewBox="0 0 28 28" width="25" height="25">
                  <rect
                    x="5.5"
                    y="5.5"
                    width="17"
                    height="11.5"
                    rx="2"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="1.8"
                  />
                  <path
                    d="M2.8 20h22.4l-1.8 2.8H4.6z"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="1.8"
                    stroke-linejoin="round"
                  />
                </svg>
                <svg v-else-if="host.glyph === 'window'" viewBox="0 0 28 28" width="25" height="25">
                  <rect x="4.5" y="5" width="8" height="8" rx="1.6" fill="currentColor" />
                  <rect x="15.5" y="5" width="8" height="8" rx="1.6" fill="none" stroke="currentColor" stroke-width="1.8" />
                  <rect x="4.5" y="16" width="8" height="8" rx="1.6" fill="none" stroke="currentColor" stroke-width="1.8" />
                  <rect x="15.5" y="16" width="8" height="8" rx="1.6" fill="currentColor" />
                </svg>
                <svg v-else-if="host.glyph === 'android'" viewBox="0 0 28 28" width="25" height="25">
                  <circle cx="14" cy="14" r="8.5" fill="none" stroke="currentColor" stroke-width="1.8" />
                  <circle cx="14" cy="14" r="3" fill="currentColor" />
                  <path
                    d="M10.5 3.8 12 6.4m5.5-2.6L16 6.4"
                    stroke="currentColor"
                    stroke-width="1.8"
                    stroke-linecap="round"
                  />
                </svg>
                <svg v-else viewBox="0 0 28 28" width="25" height="25">
                  <rect
                    x="7.5"
                    y="3.5"
                    width="13"
                    height="21"
                    rx="3"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="1.8"
                  />
                  <path
                    d="M11 18.5c1.2-3.2 2.4-5 3-5s1.8 1.8 3 5"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="1.8"
                    stroke-linecap="round"
                    stroke-linejoin="round"
                  />
                  <circle cx="14" cy="7.5" r="1" fill="currentColor" />
                </svg>
              </span>
              <span class="host__state">
                <i aria-hidden="true"></i>
                {{ host.status }}
              </span>
            </header>

            <h3 class="host__name">{{ host.name }}</h3>
            <p class="host__min">最低版本 <strong>{{ host.version }}</strong></p>

            <dl class="host__specs">
              <div>
                <dt>实现</dt>
                <dd>{{ host.build }}</dd>
              </div>
              <div>
                <dt>设备连接</dt>
                <dd>{{ host.hdc }}</dd>
              </div>
              <div>
                <dt>签名方式</dt>
                <dd>{{ host.sign }}</dd>
              </div>
              <div>
                <dt>发布产物</dt>
                <dd><code>{{ host.artifact }}</code></dd>
              </div>
            </dl>

            <p class="host__note">{{ host.note }}</p>
          </article>
        </div>

        <p class="hosts-foot">
          移动端内置 hdc 与签名核心，不依赖外部工具或 JRE；桌面端运行签名安装时，需要本机可用的 hdc 与 hap-sign-tool（DevEco Studio 自带）。
        </p>
      </div>
    </section>

    <section id="signing" class="section section--deep">
      <div class="container">
        <div class="section-head">
          <h2 class="section-title">签名，<br />不离开这台设备。</h2>
          <p class="section-lead">
            HAP 能否安装，取决于调试证书与绑定目标 UDID 的 Profile。有谱助手把申请、续签与签名串成一条链路，也把安全边界说清楚。
          </p>
        </div>
        <SigningFlow />
      </div>
    </section>

    <section id="status" class="section status-section">
      <div class="container">
        <div class="section-head">
          <h2 class="section-title">先把边界<br />说清楚。</h2>
          <p class="section-lead">
            这是一个仍在开发中的项目。哪些已经落地，哪些还要真机验证，哪些不会做，都写在这里。
          </p>
        </div>

        <div class="status-grid">
          <article
            v-for="group in statusGroups"
            :key="group.id"
            class="status-col"
            :class="`status-col--${group.tone}`"
          >
            <header class="status-col__head">
              <h3>{{ group.title }}</h3>
              <span>{{ group.note }}</span>
            </header>
            <ul class="checklist">
              <li v-for="item in group.items" :key="item">
                <span class="checklist__mark" aria-hidden="true">
                  <svg v-if="group.tone === 'done'" viewBox="0 0 16 16" width="11" height="11">
                    <path
                      d="m3.2 8.4 3 3 6.6-6.8"
                      fill="none"
                      stroke="currentColor"
                      stroke-width="2.1"
                      stroke-linecap="round"
                      stroke-linejoin="round"
                    />
                  </svg>
                  <i v-else-if="group.tone === 'pending'"></i>
                  <i v-else class="dash"></i>
                </span>
                <span>{{ item }}</span>
              </li>
            </ul>
          </article>
        </div>
      </div>
    </section>

    <section id="faq" class="section faq-section">
      <div class="container faq-layout">
        <div class="faq-intro">
          <h2 class="section-title">常见问题</h2>
          <p class="section-lead">
            关于凭证、有效期、限制与下载，这里给出直接的回答。
          </p>
        </div>

        <div class="faq-list">
          <article
            v-for="(item, index) in faqs"
            :key="item.q"
            class="faq-item"
            :class="{ 'is-open': openFaq === index }"
          >
            <h3>
              <button
                :id="`faq-q-${index}`"
                type="button"
                class="faq-item__q"
                :aria-expanded="openFaq === index"
                :aria-controls="`faq-a-${index}`"
                @click="toggleFaq(index)"
              >
                <span>{{ item.q }}</span>
                <span class="faq-item__icon" aria-hidden="true"></span>
              </button>
            </h3>
            <div
              :id="`faq-a-${index}`"
              class="faq-item__panel"
              role="region"
              :aria-labelledby="`faq-q-${index}`"
              :inert="openFaq !== index || undefined"
            >
              <div class="faq-item__inner">
                <p>{{ item.a }}</p>
              </div>
            </div>
          </article>
        </div>
      </div>
    </section>

    <section id="download" class="download">
      <div class="container download__grid">
        <div class="download__copy">
          <p class="download__status"><i aria-hidden="true"></i>首个测试版准备中</p>
          <h2 class="download__title">手边这台设备，<br />就够当宿主。</h2>
          <p class="download__lead">
            测试版仍在准备中。正式发布后，各平台产物、SHA-256 校验和与变更记录会统一提供。
          </p>
          <div class="download__actions">
            <span class="btn download__pending">测试版下载暂未开放</span>
            <a class="btn btn--outline-light" href="#faq">
              查看常见问题
            </a>
          </div>
          <p class="download__fine">
            当前处于首个测试版准备阶段，并非每个版本都有全部产物。首次安装时系统可能提示“未知开发者”，这是未购买代码签名证书的独立项目常见现象，后续请核对发布说明附带的 SHA-256 校验和。
          </p>
        </div>

        <div class="download__art" aria-hidden="true">
          <div class="ticket">
            <div class="ticket__head">
              <span>发布产物</span>
              <span>测试版计划</span>
            </div>
            <ul class="ticket__list">
              <li>
                <strong>macOS</strong>
                <span>.dmg</span>
                <em>26.0+</em>
              </li>
              <li>
                <strong>Windows</strong>
                <span>.msi / .exe</span>
                <em>10+</em>
              </li>
              <li>
                <strong>Android</strong>
                <span>.apk</span>
                <em>16+</em>
              </li>
              <li>
                <strong>HarmonyOS</strong>
                <span>.hap</span>
                <em>本地构建</em>
              </li>
            </ul>
            <div class="ticket__foot">
              <span>开发中 · 非最终产物</span>
              <span>SHA-256 随发布提供</span>
            </div>
          </div>
        </div>
      </div>
    </section>
  </main>

  <SiteFooter />
</template>

<style scoped>
/* Hero */
.hero {
  position: relative;
  overflow: hidden;
  padding-top: clamp(34px, 4.6vw, 64px);
  padding-bottom: clamp(26px, 3.6vw, 44px);
}

.hero::before {
  position: absolute;
  inset: 0;
  background-image: radial-gradient(rgba(9, 12, 10, 0.15) 1px, transparent 1px);
  background-size: 25px 25px;
  content: "";
  pointer-events: none;
  -webkit-mask-image: linear-gradient(180deg, rgba(0, 0, 0, 0.72), transparent 74%);
  mask-image: linear-gradient(180deg, rgba(0, 0, 0, 0.72), transparent 74%);
}

.hero::after {
  position: absolute;
  top: -210px;
  right: -140px;
  width: 640px;
  height: 640px;
  border-radius: 50%;
  background: radial-gradient(circle, rgba(0, 200, 83, 0.24), rgba(0, 200, 83, 0) 68%);
  content: "";
  filter: blur(10px);
  pointer-events: none;
}

.hero__grid {
  position: relative;
  z-index: 1;
  display: grid;
  grid-template-columns: minmax(0, 1.04fr) minmax(0, 0.96fr);
  gap: clamp(28px, 4.4vw, 64px);
  align-items: center;
}

.hero__meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  margin-bottom: clamp(18px, 2.8vw, 28px);
}

.hero__pill {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 5px 12px;
  border: 1px solid var(--line-strong);
  border-radius: 999px;
  background: rgba(251, 252, 249, 0.62);
  font-size: 0.76rem;
  font-weight: 620;
  line-height: 1.4;
}

.hero__pill i {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--amber);
  box-shadow: 0 0 0 3px rgba(224, 154, 26, 0.2);
}

.hero__meta-text {
  color: var(--muted);
  font-size: 0.76rem;
  font-weight: 520;
}

.hero__title {
  font-size: clamp(3.3rem, 7.1vw, 6.5rem);
  font-weight: 900;
  line-height: 0.98;
  letter-spacing: -0.065em;
}

.hap-inline {
  display: inline-block;
  margin-inline: 0.02em;
  padding: 0.01em 0.16em 0.05em;
  border-radius: 0.16em;
  background: var(--green);
  box-shadow: 0 14px 26px -14px rgba(0, 128, 53, 0.65);
  color: var(--ink);
  font-family: "Archivo Variable", sans-serif;
  font-size: 0.88em;
  font-stretch: 112%;
  font-weight: 850;
  letter-spacing: -0.045em;
  line-height: 0.9;
  transform: rotate(-2.2deg) translateY(-0.02em);
}

.hero__lead {
  max-width: 35em;
  margin-top: clamp(20px, 2.6vw, 28px);
  color: #414b43;
  font-size: clamp(1rem, 1.14vw, 1.08rem);
  font-weight: 450;
  line-height: 1.88;
}

.hero__actions {
  display: flex;
  flex-wrap: wrap;
  gap: 11px;
  margin-top: clamp(24px, 3vw, 32px);
}

.hero__note {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  margin-top: 20px;
  color: var(--muted);
  font-size: 0.78rem;
  line-height: 1.6;
}

.hero__note svg {
  flex: none;
  margin-top: 2px;
  color: var(--green-ink);
}

.hero__visual {
  min-width: 0;
}

.stats {
  position: relative;
  z-index: 1;
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  margin-top: clamp(40px, 5.2vw, 68px);
  border-top: 1px solid var(--line-strong);
  border-bottom: 1px solid var(--line-strong);
}

.stat {
  padding: 22px 24px 24px;
  border-left: 1px solid var(--line);
}

.stat:first-child {
  padding-left: 0;
  border-left: 0;
}

.stat__value {
  display: flex;
  align-items: baseline;
  gap: 7px;
  line-height: 1;
}

.stat__value strong {
  font-family: "Archivo Variable", sans-serif;
  font-size: clamp(2.6rem, 3.9vw, 3.5rem);
  font-weight: 800;
  letter-spacing: -0.055em;
  line-height: 0.9;
}

.stat__value--wide strong {
  font-size: clamp(2.05rem, 3.2vw, 2.9rem);
  font-stretch: 106%;
  letter-spacing: -0.05em;
}

.stat__value span {
  color: var(--muted);
  font-size: 0.82rem;
  font-weight: 650;
}

.stat__label {
  margin-top: 13px;
  font-size: 0.92rem;
  font-weight: 700;
  letter-spacing: -0.015em;
  line-height: 1.4;
}

.stat__note {
  margin-top: 3px;
  color: var(--muted);
  font-size: 0.76rem;
  line-height: 1.65;
}

/* Demo */
.demo-section {
  overflow: hidden;
  background:
    radial-gradient(circle at 92% -4%, rgba(0, 200, 83, 0.14), transparent 34%),
    var(--ink);
}

/* Hosts */
.hosts-section {
  background: var(--paper);
}

.hosts-rack {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  overflow: hidden;
  border: 1px solid var(--line-strong);
  border-radius: 26px;
  background: var(--white);
}

.host {
  position: relative;
  display: flex;
  flex-direction: column;
  min-width: 0;
  padding: 26px 24px 24px;
  border-left: 1px solid var(--line);
  transition: background-color 0.25s ease;
}

.host:first-child {
  border-left: 0;
}

.host::before {
  position: absolute;
  top: 0;
  left: 0;
  right: 0;
  height: 3px;
  background: var(--green);
  content: "";
  transform: scaleX(0);
  transform-origin: left center;
  transition: transform 0.3s ease;
}

.host:hover {
  background: #f4f9f5;
}

.host:hover::before {
  transform: scaleX(1);
}

.host__top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.host__glyph {
  display: grid;
  flex: none;
  place-items: center;
  width: 46px;
  height: 46px;
  border-radius: 13px;
  background: var(--ink);
  color: var(--green-bright);
}

.host__state {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 9px;
  border: 1px solid var(--line);
  border-radius: 999px;
  background: var(--white);
  color: #445047;
  font-size: 0.66rem;
  font-weight: 600;
  line-height: 1.5;
  text-align: right;
}

.host__state i {
  flex: none;
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--amber);
}

.host--ready .host__state i {
  background: var(--green);
}

.host__name {
  margin-top: 22px;
  font-size: clamp(1.7rem, 2.5vw, 2.15rem);
  font-weight: 860;
  letter-spacing: -0.045em;
  line-height: 1.1;
}

.host__min {
  margin-top: 8px;
  color: var(--muted);
  font-size: 0.76rem;
  line-height: 1.5;
}

.host__min strong {
  color: var(--ink);
  font-weight: 650;
}

.host__specs {
  display: grid;
  gap: 11px;
  margin-top: 22px;
  padding-top: 18px;
  border-top: 1px solid var(--line);
}

.host__specs dt {
  color: var(--muted);
  font-size: 0.67rem;
  font-weight: 550;
  letter-spacing: 0.02em;
  line-height: 1.5;
}

.host__specs dd {
  margin-top: 2px;
  font-size: 0.82rem;
  font-weight: 560;
  line-height: 1.6;
}

.host__specs code {
  font-family: "Archivo Variable", "Noto Sans SC Variable", sans-serif;
  font-size: 0.8rem;
  font-weight: 700;
}

.host__note {
  margin-top: auto;
  padding-top: 20px;
  color: var(--muted);
  font-size: 0.77rem;
  line-height: 1.7;
}

.hosts-foot {
  max-width: 82ch;
  margin-top: 20px;
  color: var(--muted);
  font-size: 0.8rem;
  line-height: 1.8;
}

/* Status */
.status-section {
  background: var(--paper-soft);
}

.status-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
}

.status-col {
  padding: 4px 30px 0;
  border-left: 1px solid var(--line);
}

.status-col:first-child {
  padding-left: 0;
  border-left: 0;
}

.status-col:last-child {
  padding-right: 0;
}

.status-col__head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  margin-bottom: 22px;
}

.status-col__head h3 {
  font-size: 1.12rem;
  font-weight: 780;
  letter-spacing: -0.025em;
  line-height: 1.3;
}

.status-col__head span {
  padding: 3px 9px;
  border: 1px solid var(--line);
  border-radius: 999px;
  color: var(--muted);
  font-size: 0.66rem;
  font-weight: 550;
  line-height: 1.5;
}

.status-col--done .status-col__head h3::before,
.status-col--pending .status-col__head h3::before,
.status-col--limits .status-col__head h3::before {
  display: inline-block;
  width: 7px;
  height: 7px;
  margin-right: 8px;
  border-radius: 50%;
  content: "";
  vertical-align: 2px;
}

.status-col--done .status-col__head h3::before {
  background: var(--green);
}

.status-col--pending .status-col__head h3::before {
  background: var(--amber);
}

.status-col--limits .status-col__head h3::before {
  border: 1.5px solid var(--muted);
  background: transparent;
}

.checklist {
  display: grid;
  gap: 14px;
}

.checklist li {
  display: flex;
  align-items: flex-start;
  gap: 11px;
  font-size: 0.86rem;
  line-height: 1.7;
}

.checklist__mark {
  display: grid;
  flex: none;
  place-items: center;
  width: 20px;
  height: 20px;
  margin-top: 2px;
  border: 1px solid var(--line-strong);
  border-radius: 50%;
}

.status-col--done .checklist__mark {
  border-color: var(--green-ink);
  background: var(--green);
  color: var(--ink);
}

.status-col--pending .checklist__mark {
  border-color: rgba(135, 84, 0, 0.25);
  background: #fbf0db;
}

.checklist__mark i {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--amber);
}

.checklist__mark i.dash {
  width: 8px;
  height: 1.5px;
  border-radius: 2px;
  background: var(--muted);
}

.arrow-link {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding-bottom: 3px;
  border-bottom: 1px solid var(--ink);
  font-size: 0.87rem;
  font-weight: 650;
  line-height: 1.5;
  transition:
    color 0.2s ease,
    border-color 0.2s ease;
}

.arrow-link svg {
  transition: transform 0.2s ease;
}

.arrow-link:hover {
  border-color: var(--green-ink);
  color: var(--green-ink);
}

.arrow-link:hover svg {
  transform: translateX(3px);
}

/* FAQ */
.faq-section {
  border-top: 1px solid var(--line);
  background: var(--paper);
}

.faq-layout {
  display: grid;
  grid-template-columns: minmax(0, 0.72fr) minmax(0, 1.28fr);
  gap: clamp(32px, 6vw, 96px);
  align-items: start;
}

.faq-intro {
  position: sticky;
  top: calc(var(--site-header-height, 120px) + 24px);
}

.faq-intro .section-lead {
  margin-top: 20px;
}

.faq-intro .arrow-link {
  margin-top: 26px;
}

.faq-item {
  border-top: 1px solid var(--line-strong);
}

.faq-item:last-child {
  border-bottom: 1px solid var(--line-strong);
}

.faq-item__q {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 20px;
  width: 100%;
  padding: 21px 0;
  font-size: clamp(0.98rem, 1.25vw, 1.1rem);
  font-weight: 700;
  letter-spacing: -0.02em;
  line-height: 1.5;
  text-align: left;
  transition: color 0.2s ease;
}

.faq-item__q:hover,
.faq-item.is-open .faq-item__q {
  color: var(--ink);
}

.faq-item__q:hover {
  color: var(--green-ink);
}

.faq-item__icon {
  position: relative;
  flex: none;
  width: 24px;
  height: 24px;
  border: 1px solid var(--line-strong);
  border-radius: 50%;
  transition:
    background-color 0.22s ease,
    border-color 0.22s ease;
}

.faq-item__icon::before,
.faq-item__icon::after {
  position: absolute;
  top: 50%;
  left: 50%;
  width: 10px;
  height: 1.5px;
  border-radius: 2px;
  background: var(--ink);
  content: "";
  transform: translate(-50%, -50%);
  transition:
    transform 0.22s ease,
    opacity 0.22s ease,
    background-color 0.22s ease;
}

.faq-item__icon::after {
  transform: translate(-50%, -50%) rotate(90deg);
}

.faq-item.is-open .faq-item__icon {
  border-color: var(--green);
  background: var(--green);
}

.faq-item.is-open .faq-item__icon::after {
  opacity: 0;
  transform: translate(-50%, -50%) rotate(0deg);
}

.faq-item__panel {
  display: grid;
  grid-template-rows: 0fr;
  transition: grid-template-rows 0.28s ease;
}

.faq-item.is-open .faq-item__panel {
  grid-template-rows: 1fr;
}

.faq-item__inner {
  min-height: 0;
  overflow: hidden;
}

.faq-item__inner p {
  max-width: 64ch;
  padding: 0 44px 24px 0;
  color: var(--muted);
  font-size: 0.9rem;
  line-height: 1.88;
}

/* Download */
.download {
  position: relative;
  overflow: hidden;
  scroll-margin-top: calc(var(--site-header-height, 120px) + 8px);
  padding-block: clamp(84px, 9vw, 128px);
  background:
    radial-gradient(circle at 14% 110%, rgba(0, 200, 83, 0.24), transparent 38%),
    var(--ink);
  color: #fff;
}

.download::before {
  position: absolute;
  inset: 0;
  background-image: radial-gradient(rgba(255, 255, 255, 0.07) 1px, transparent 1px);
  background-size: 26px 26px;
  content: "";
  pointer-events: none;
  -webkit-mask-image: linear-gradient(90deg, rgba(0, 0, 0, 0.9), transparent 72%);
  mask-image: linear-gradient(90deg, rgba(0, 0, 0, 0.9), transparent 72%);
}

.download__grid {
  position: relative;
  z-index: 1;
  display: grid;
  grid-template-columns: minmax(0, 1.04fr) minmax(0, 0.96fr);
  gap: clamp(36px, 6vw, 88px);
  align-items: center;
}

.download__status {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 5px 12px;
  border: 1px solid rgba(255, 255, 255, 0.18);
  border-radius: 999px;
  color: rgba(255, 255, 255, 0.76);
  font-size: 0.75rem;
  font-weight: 560;
}

.download__status i {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--green);
  box-shadow: 0 0 0 3px rgba(0, 200, 83, 0.2);
}

.download__title {
  margin-top: 22px;
  font-size: clamp(2.5rem, 5.3vw, 4.8rem);
  font-weight: 900;
  letter-spacing: -0.06em;
  line-height: 1.02;
}

.download__lead {
  max-width: 40ch;
  margin-top: 18px;
  color: var(--muted-dark);
  font-size: clamp(0.96rem, 1.1vw, 1.04rem);
  line-height: 1.85;
}

.download__actions {
  display: flex;
  flex-wrap: wrap;
  gap: 11px;
  margin-top: 28px;
}

.download__pending {
  cursor: default;
  border-color: rgba(255, 255, 255, 0.2);
  background: rgba(255, 255, 255, 0.12);
  color: rgba(255, 255, 255, 0.84);
}

.download__fine {
  max-width: 56ch;
  margin-top: 22px;
  color: rgba(255, 255, 255, 0.46);
  font-size: 0.76rem;
  line-height: 1.8;
}

.download__art {
  min-width: 0;
  perspective: 1000px;
}

.ticket {
  width: min(100%, 430px);
  margin-left: auto;
  padding: 22px 24px 18px;
  border: 1px solid rgba(255, 255, 255, 0.14);
  border-radius: 22px;
  background: rgba(255, 255, 255, 0.055);
  box-shadow: 0 36px 70px -30px rgba(0, 0, 0, 0.8);
  -webkit-backdrop-filter: blur(8px);
  backdrop-filter: blur(8px);
  transform: rotate(2.2deg);
}

.ticket__head,
.ticket__foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  color: rgba(255, 255, 255, 0.46);
  font-size: 0.7rem;
  font-weight: 550;
  line-height: 1.5;
}

.ticket__head span:first-child {
  color: rgba(255, 255, 255, 0.86);
  font-size: 0.8rem;
  font-weight: 650;
}

.ticket__list {
  margin: 16px 0;
  border-top: 1px solid rgba(255, 255, 255, 0.12);
}

.ticket__list li {
  display: grid;
  grid-template-columns: minmax(0, 1.05fr) minmax(0, 1fr) auto;
  align-items: baseline;
  gap: 10px;
  padding: 14px 0;
  border-bottom: 1px dashed rgba(255, 255, 255, 0.14);
}

.ticket__list strong {
  font-size: 0.98rem;
  font-weight: 720;
  letter-spacing: -0.02em;
}

.ticket__list span {
  color: var(--green-bright);
  font-family: "Archivo Variable", "Noto Sans SC Variable", sans-serif;
  font-size: 0.82rem;
  font-weight: 620;
}

.ticket__list em {
  color: rgba(255, 255, 255, 0.46);
  font-family: "Archivo Variable", "Noto Sans SC Variable", sans-serif;
  font-size: 0.72rem;
  font-style: normal;
  font-weight: 550;
  white-space: nowrap;
}

.ticket__foot {
  color: rgba(255, 255, 255, 0.4);
  font-family: "Archivo Variable", "Noto Sans SC Variable", sans-serif;
  font-size: 0.66rem;
}

@media (max-width: 1024px) {
  .hosts-rack {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .host {
    border-bottom: 1px solid var(--line);
  }

  .host:nth-child(odd) {
    border-left: 0;
  }

  .host:nth-child(n + 3) {
    border-bottom: 0;
  }

  .host:nth-child(1),
  .host:nth-child(2) {
    border-bottom: 1px solid var(--line);
  }
}

@media (max-width: 960px) {
  .hero__grid {
    grid-template-columns: 1fr;
    gap: 34px;
  }

  .hero__visual {
    width: 100%;
    max-width: 640px;
  }

  .stats {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .stat {
    padding: 20px 20px 22px;
  }

  .stat:nth-child(odd) {
    padding-left: 0;
    border-left: 0;
  }

  .stat:nth-child(even) {
    padding-right: 0;
  }

  .stat:nth-child(n + 3) {
    border-top: 1px solid var(--line);
  }

  .status-grid {
    grid-template-columns: 1fr;
  }

  .status-col,
  .status-col:first-child,
  .status-col:last-child {
    padding: 26px 0;
    border-top: 1px solid var(--line);
    border-left: 0;
  }

  .status-col:first-child {
    padding-top: 0;
    border-top: 0;
  }

  .status-col:last-child {
    padding-bottom: 0;
  }

  .status-col__head {
    margin-bottom: 18px;
  }

  .faq-layout {
    grid-template-columns: 1fr;
    gap: 36px;
  }

  .faq-intro {
    position: static;
  }

  .download__grid {
    grid-template-columns: 1fr;
    gap: 44px;
  }

  .ticket {
    margin-left: 0;
    transform: rotate(0deg);
  }
}

@media (max-width: 640px) {
  .hosts-rack {
    grid-template-columns: 1fr;
    border-radius: 20px;
  }

  .host,
  .host:nth-child(1),
  .host:nth-child(2),
  .host:nth-child(n + 3),
  .host:nth-child(odd) {
    padding: 24px 20px;
    border-top: 1px solid var(--line);
    border-left: 0;
    border-bottom: 0;
  }

  .host:first-child {
    border-top: 0;
  }

  .host__name {
    margin-top: 18px;
  }

  .faq-item__inner p {
    padding-right: 8px;
  }

  .ticket {
    padding: 18px 18px 15px;
    border-radius: 18px;
  }

  .ticket__list li {
    grid-template-columns: minmax(0, 1fr) auto;
    row-gap: 3px;
    padding: 12px 0;
  }

  .ticket__list span {
    grid-column: 1;
    grid-row: 2;
  }

  .ticket__list em {
    grid-column: 2;
    grid-row: 1 / span 2;
    align-self: center;
  }
}

@media (max-width: 520px) {
  .hero__title {
    font-size: clamp(3rem, 15.5vw, 4.3rem);
  }

  .hero__actions .btn,
  .download__actions .btn {
    flex: 1 1 100%;
  }

  .stats {
    margin-top: 36px;
  }

  .stat {
    padding: 17px 14px 18px;
  }

  .stat:nth-child(even) {
    padding-right: 0;
  }

  .stat:nth-child(odd) {
    padding-right: 14px;
  }

  .stat__value strong {
    font-size: 2.45rem;
  }

  .stat__value--wide strong {
    font-size: 1.85rem;
  }

  .stat__label {
    margin-top: 10px;
    font-size: 0.86rem;
  }

  .stat__note {
    font-size: 0.72rem;
  }
}
</style>

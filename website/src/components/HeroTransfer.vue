<script setup>
import { computed, ref } from 'vue';

const hosts = [
  {
    id: 'macos',
    tab: 'macOS',
    mark: 'mac',
    name: 'MacBook',
    spec: 'Tauri 2 + Vue 3',
    detail: '本机 hdc · hap-sign-tool',
    link: 'USB 或无线调试',
    min: 'macOS 26.0+',
    kind: 'desktop',
  },
  {
    id: 'windows',
    tab: 'Windows',
    mark: 'win',
    name: 'Windows PC',
    spec: 'Tauri 2 + Vue 3',
    detail: '本机 hdc · hap-sign-tool',
    link: 'USB 或无线调试',
    min: 'Windows 10+',
    kind: 'desktop',
  },
  {
    id: 'android',
    tab: 'Android',
    mark: 'A',
    name: 'Android 手机',
    spec: 'Kotlin + Compose',
    detail: '内置 Rust hdc 与签名核心',
    link: '无线调试',
    min: 'Android 16+',
    kind: 'phone',
  },
  {
    id: 'harmony',
    tab: 'HarmonyOS',
    mark: 'H',
    name: '鸿蒙手机',
    spec: 'ArkTS 原生',
    detail: '内置 Rust hdc 与签名核心',
    link: '无线调试',
    min: 'HarmonyOS 7+',
    kind: 'phone',
  },
];

const activeId = ref('macos');
const activeHost = computed(() => hosts.find((host) => host.id === activeId.value) ?? hosts[0]);
</script>

<template>
  <div class="transfer-wrap">
    <aside class="transfer" aria-label="四种宿主的传输链路示意">
      <div class="transfer__head">
        <span class="transfer__title">宿主 → 目标鸿蒙设备</span>
        <span class="transfer__live">
          <i aria-hidden="true"></i>
          链路演示
        </span>
      </div>

      <div class="transfer__tabs" role="group" aria-label="选择宿主平台">
        <button
          v-for="host in hosts"
          :key="host.id"
          type="button"
          class="transfer__tab"
          :class="{ 'is-active': activeId === host.id }"
          :aria-pressed="activeId === host.id"
          @click="activeId = host.id"
        >
          {{ host.tab }}
        </button>
      </div>

      <div class="transfer__stage">
        <div class="host-node">
          <span class="node-label">宿主设备</span>
          <div class="host-glyph" aria-hidden="true">
            <svg v-if="activeHost.kind === 'desktop'" viewBox="0 0 96 72">
              <rect
                x="19"
                y="7"
                width="58"
                height="40"
                rx="5"
                fill="rgba(255,255,255,.05)"
                stroke="rgba(255,255,255,.55)"
                stroke-width="1.6"
              />
              <path
                d="M9 52h78l-5 8H14z"
                fill="rgba(255,255,255,.1)"
                stroke="rgba(255,255,255,.55)"
                stroke-width="1.6"
                stroke-linejoin="round"
              />
              <text
                x="48"
                y="32"
                text-anchor="middle"
                fill="#ffffff"
                font-family="Archivo Variable, sans-serif"
                font-size="13"
                font-weight="800"
                letter-spacing=".02em"
              >
                {{ activeHost.mark }}
              </text>
            </svg>
            <svg v-else viewBox="0 0 96 72">
              <rect
                x="31"
                y="1"
                width="34"
                height="70"
                rx="8"
                fill="rgba(255,255,255,.05)"
                stroke="rgba(255,255,255,.55)"
                stroke-width="1.6"
              />
              <rect
                x="35.5"
                y="9"
                width="25"
                height="48"
                rx="3"
                fill="rgba(0,200,83,.1)"
              />
              <text
                x="48"
                y="38"
                text-anchor="middle"
                fill="#3ce880"
                font-family="Archivo Variable, sans-serif"
                font-size="14"
                font-weight="800"
              >
                {{ activeHost.mark }}
              </text>
              <circle cx="48" cy="64" r="1.8" fill="rgba(255,255,255,.55)" />
            </svg>
          </div>
          <strong class="host-node__name">{{ activeHost.name }}</strong>
          <span class="host-node__spec">{{ activeHost.spec }}</span>
          <span class="host-node__detail">{{ activeHost.detail }}</span>
        </div>

        <div class="transfer__lane" aria-hidden="true">
          <span class="lane-end lane-end--start"></span>
          <span class="lane-end lane-end--finish"></span>
          <span class="lane-packet">HAP</span>
        </div>

        <div class="target-node">
          <span class="node-label node-label--target">目标设备</span>
          <div class="phone" aria-hidden="true">
            <span class="phone__speaker"></span>
            <div class="phone__screen">
              <span v-for="index in 9" :key="index" class="app-dot" :class="{ 'app-dot--new': index === 5 }"></span>
            </div>
          </div>
          <span class="target-node__label">鸿蒙手机</span>
          <span class="target-node__sub">无线调试 · 已授权</span>
        </div>
      </div>

      <div class="transfer__foot">
        <span class="transfer__foot-item">
          <i aria-hidden="true"></i>
          {{ activeHost.link }}
        </span>
        <span class="transfer__foot-item transfer__foot-item--muted">{{ activeHost.min }}</span>
      </div>
    </aside>
    <p class="transfer-hint">切换平台，查看四种宿主各自的形态。</p>
  </div>
</template>

<style scoped>
.transfer-wrap {
  min-width: 0;
}

.transfer {
  position: relative;
  overflow: hidden;
  padding: 22px 22px 18px;
  border: 1px solid rgba(255, 255, 255, 0.09);
  border-radius: 30px;
  background:
    radial-gradient(circle at 88% 68%, rgba(0, 200, 83, 0.18), transparent 42%),
    var(--ink);
  box-shadow: 0 36px 70px -36px rgba(9, 12, 10, 0.62);
  color: var(--white);
}

.transfer::before {
  position: absolute;
  inset: 0;
  background-image:
    linear-gradient(rgba(255, 255, 255, 0.035) 1px, transparent 1px),
    linear-gradient(90deg, rgba(255, 255, 255, 0.035) 1px, transparent 1px);
  background-size: 28px 28px;
  content: "";
  pointer-events: none;
  -webkit-mask-image: linear-gradient(to bottom, rgba(0, 0, 0, 0.8), transparent 72%);
  mask-image: linear-gradient(to bottom, rgba(0, 0, 0, 0.8), transparent 72%);
}

.transfer__head,
.transfer__tabs,
.transfer__stage,
.transfer__foot {
  position: relative;
  z-index: 1;
}

.transfer__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.transfer__title {
  color: rgba(255, 255, 255, 0.72);
  font-size: 0.78rem;
  font-weight: 560;
  letter-spacing: 0.01em;
}

.transfer__live {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 4px 10px;
  border: 1px solid rgba(255, 255, 255, 0.12);
  border-radius: 999px;
  color: rgba(255, 255, 255, 0.7);
  font-size: 0.68rem;
  font-weight: 560;
}

.transfer__live i {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--green);
  box-shadow: 0 0 0 0 rgba(0, 200, 83, 0.55);
  animation: live-pulse 2.4s ease-out infinite;
}

.transfer__tabs {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 3px;
  margin-top: 16px;
  padding: 4px;
  border: 1px solid rgba(255, 255, 255, 0.08);
  border-radius: 999px;
  background: rgba(255, 255, 255, 0.05);
}

.transfer__tab {
  min-width: 0;
  height: 36px;
  padding: 0 6px;
  border-radius: 999px;
  color: rgba(255, 255, 255, 0.64);
  font-family: "Archivo Variable", "Noto Sans SC Variable", sans-serif;
  font-size: 0.76rem;
  font-weight: 600;
  letter-spacing: -0.01em;
  transition:
    background-color 0.2s ease,
    color 0.2s ease;
}

.transfer__tab:hover {
  color: #fff;
}

.transfer__tab.is-active {
  background: var(--white);
  color: var(--ink);
  font-weight: 700;
}

.transfer__stage {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(56px, 0.62fr) auto;
  align-items: center;
  gap: 8px;
  min-height: 248px;
  margin-top: 14px;
  padding: 18px 18px 14px;
  border: 1px solid rgba(255, 255, 255, 0.08);
  border-radius: 22px;
  background: rgba(255, 255, 255, 0.035);
}

.host-node,
.target-node {
  display: flex;
  flex-direction: column;
  align-items: center;
  min-width: 0;
  text-align: center;
}

.node-label {
  align-self: flex-start;
  margin-bottom: 13px;
  color: rgba(255, 255, 255, 0.55);
  font-size: 0.68rem;
  font-weight: 560;
  letter-spacing: 0.04em;
  line-height: 1;
}

.node-label--target {
  align-self: center;
}

.host-glyph {
  display: grid;
  place-items: center;
  width: 88px;
  height: 70px;
  margin-bottom: 11px;
  border-radius: 18px;
  background: rgba(255, 255, 255, 0.045);
  box-shadow: inset 0 0 0 1px rgba(255, 255, 255, 0.06);
}

.host-glyph svg {
  width: 76px;
  height: 58px;
}

.host-node__name {
  max-width: 100%;
  font-size: 1.02rem;
  font-weight: 750;
  letter-spacing: -0.025em;
  line-height: 1.3;
}

.host-node__spec {
  margin-top: 5px;
  color: var(--green-bright);
  font-family: "Archivo Variable", sans-serif;
  font-size: 0.72rem;
  font-weight: 600;
  line-height: 1.4;
}

.host-node__detail {
  margin-top: 4px;
  color: rgba(255, 255, 255, 0.58);
  font-size: 0.65rem;
  line-height: 1.5;
}

.transfer__lane {
  position: relative;
  align-self: center;
  height: 96px;
  margin-top: 16px;
}

.transfer__lane::before {
  position: absolute;
  top: 50%;
  left: 7px;
  right: 7px;
  border-top: 1.5px dashed rgba(255, 255, 255, 0.24);
  content: "";
}

.lane-end {
  position: absolute;
  top: 50%;
  width: 8px;
  height: 8px;
  margin-top: -4px;
  border: 1.5px solid rgba(255, 255, 255, 0.5);
  border-radius: 50%;
  background: var(--ink);
  z-index: 1;
}

.lane-end--start {
  left: 3px;
}

.lane-end--finish {
  right: 3px;
  border-color: var(--green);
  background: var(--green);
  box-shadow: 0 0 0 4px rgba(0, 200, 83, 0.16);
}

.lane-packet {
  position: absolute;
  top: 50%;
  left: 0;
  display: grid;
  place-items: center;
  width: 38px;
  height: 27px;
  border-radius: 7px;
  background: var(--green);
  box-shadow:
    0 0 0 4px rgba(0, 200, 83, 0.14),
    0 0 22px rgba(0, 200, 83, 0.4);
  color: var(--ink);
  font-family: "Archivo Variable", sans-serif;
  font-size: 0.58rem;
  font-stretch: 112%;
  font-weight: 850;
  letter-spacing: 0.03em;
  line-height: 1;
  opacity: 0;
  transform: translateY(-50%);
  animation: packet-move 4.8s cubic-bezier(0.5, 0.05, 0.38, 1) infinite;
  z-index: 2;
}

.phone {
  position: relative;
  display: flex;
  flex-direction: column;
  width: 78px;
  height: 150px;
  padding: 12px 6px 8px;
  border: 1.5px solid rgba(255, 255, 255, 0.48);
  border-radius: 19px;
  background: #0b100d;
  box-shadow:
    0 14px 30px rgba(0, 0, 0, 0.42),
    inset 0 0 0 1px rgba(255, 255, 255, 0.05);
}

.phone__speaker {
  position: absolute;
  top: 6px;
  left: 50%;
  width: 18px;
  height: 3px;
  border-radius: 99px;
  background: rgba(255, 255, 255, 0.28);
  transform: translateX(-50%);
}

.phone__screen {
  display: grid;
  flex: 1;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 6px;
  align-content: center;
  padding: 4px;
}

.app-dot {
  aspect-ratio: 1;
  border-radius: 5px;
  background: rgba(255, 255, 255, 0.13);
}

.app-dot:nth-child(2n) {
  background: rgba(255, 255, 255, 0.2);
}

.app-dot:nth-child(3n) {
  background: rgba(255, 255, 255, 0.09);
}

.app-dot--new {
  background: var(--green);
  box-shadow: 0 0 14px rgba(0, 200, 83, 0.65);
  opacity: 0;
  animation: app-arrive 4.8s cubic-bezier(0.5, 0.05, 0.38, 1) infinite;
}

.target-node__label {
  margin-top: 10px;
  font-size: 0.76rem;
  font-weight: 650;
  line-height: 1.3;
}

.target-node__sub {
  margin-top: 4px;
  color: rgba(255, 255, 255, 0.58);
  font-size: 0.64rem;
  white-space: nowrap;
}

.transfer__foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-top: 14px;
  padding: 0 4px;
  font-size: 0.7rem;
}

.transfer__foot-item {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  color: rgba(255, 255, 255, 0.72);
}

.transfer__foot-item i {
  width: 5px;
  height: 5px;
  border-radius: 50%;
  background: var(--green);
}

.transfer__foot-item--muted {
  color: rgba(255, 255, 255, 0.56);
  font-family: "Archivo Variable", sans-serif;
  font-weight: 550;
}

.transfer-hint {
  margin-top: 12px;
  color: var(--muted);
  font-size: 0.78rem;
  text-align: right;
}

@keyframes packet-move {
  0% {
    left: 0;
    opacity: 0;
  }
  8% {
    left: 4px;
    opacity: 1;
  }
  70% {
    left: calc(100% - 38px);
    opacity: 1;
  }
  80% {
    left: calc(100% - 30px);
    opacity: 0;
  }
  100% {
    left: calc(100% - 30px);
    opacity: 0;
  }
}

@keyframes app-arrive {
  0%,
  70% {
    background: rgba(255, 255, 255, 0.13);
    box-shadow: none;
    opacity: 0;
    transform: scale(0.4);
  }
  78% {
    background: var(--green);
    box-shadow: 0 0 18px rgba(0, 200, 83, 0.8);
    opacity: 1;
    transform: scale(1.16);
  }
  86%,
  100% {
    background: var(--green);
    box-shadow: 0 0 14px rgba(0, 200, 83, 0.55);
    opacity: 1;
    transform: scale(1);
  }
}

@keyframes live-pulse {
  0% {
    box-shadow: 0 0 0 0 rgba(0, 200, 83, 0.55);
  }
  70%,
  100% {
    box-shadow: 0 0 0 7px rgba(0, 200, 83, 0);
  }
}

@media (max-width: 420px) {
  .transfer {
    padding: 18px 15px 15px;
    border-radius: 24px;
  }

  .transfer__stage {
    grid-template-columns: minmax(0, 1fr) 44px auto;
    gap: 4px;
    padding: 16px 10px 12px;
  }

  .transfer__tab {
    font-size: 0.66rem;
    height: 34px;
  }

  .host-glyph {
    width: 72px;
    height: 62px;
  }

  .host-glyph svg {
    width: 64px;
    height: 50px;
  }

  .host-node__name {
    font-size: 0.9rem;
  }

  .host-node__spec {
    font-size: 0.65rem;
  }

  .host-node__detail {
    font-size: 0.6rem;
  }

  .phone {
    width: 68px;
    height: 134px;
  }

  .lane-packet {
    width: 32px;
    height: 24px;
    font-size: 0.52rem;
  }

  .target-node__sub {
    font-size: 0.58rem;
  }

  .transfer-hint {
    text-align: left;
    padding-left: 4px;
  }
}

@media (prefers-reduced-motion: reduce) {
  .lane-packet,
  .app-dot--new,
  .transfer__live i {
    animation: none;
  }

  .lane-packet {
    left: calc(50% - 19px);
    opacity: 1;
  }

  .app-dot--new {
    background: var(--green);
    opacity: 1;
  }
}
</style>

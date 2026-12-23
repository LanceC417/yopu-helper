<script setup>
import { computed, ref } from 'vue';

const modes = [
  {
    id: 'original', tab: '保留原签名', tag: '自动判断', hint: '已有适用的签名',
    title: '保留原签名，\n直接安装。',
    desc: '个人华为账号登录后，助手在本机检查包名、签名信息和目标设备。原签名适用时，直接交给设备安装。',
    bullets: ['无需申请新证书', '安装时由目标系统最终校验', '不会因安装失败而自动卸载或重试'],
    prepare: '适用于当前设备的已签名 HAP', stamp: '安装包只发送给你确认的设备',
    nodes: [
      { where: '华为', title: '登录账号', detail: '在华为页面确认授权。' },
      { where: '本机', title: '确认应用和设备', detail: '核对安装包和目标设备是否发生变化。' },
      { where: '本机', title: '检查原签名', detail: '调试包还会检查授权范围和有效期。' },
      { where: '目标设备', title: '安装并返回结果', detail: '无法确认结果时，先检查设备上的应用。' },
    ],
  },
  {
    id: 'online', tab: '自动签名', tag: '待联调', hint: '账号有团队调试权限',
    title: '需要签名时，\n助手准备材料。',
    desc: '助手尝试按包名和设备申请调试授权。未关联市场应用的签发能力仍待平台确认和真机验证，实际结果取决于账号权限和设备配额。',
    bullets: ['登录后确认开发团队', '私钥在本机生成', '签名和安装完成后记录到期日'],
    prepare: '华为账号、有权测试的应用和调试设备', stamp: '调试签发待真机验证',
    nodes: [
      { where: '华为', title: '确认授权', detail: '核对开发团队和调试权限。' },
      { where: '本机', title: '准备材料', detail: '查找可复用的材料，按需向华为申请调试授权。' },
      { where: '本机', title: '签名', detail: '使用内置签名工具处理安装包。' },
      { where: '目标设备', title: '安装', detail: '确认安装结果，再记录续签信息。' },
    ],
  },
  {
    id: 'imported', tab: '使用已有材料', tag: '开发者', hint: '兼容已有调试项目',
    title: '登录后，\n沿用已有材料。',
    desc: '如果已有 DevEco 生成的证书与调试授权，可在设置的开发者选项中导入。导入不会替代个人华为登录。',
    bullets: ['检查密钥和证书是否匹配', '核对调试授权有效期', '过期后需要重新导入'],
    prepare: '已有调试签名材料', stamp: '导入前请核对应用和设备',
    nodes: [
      { where: '华为', title: '登录账号', detail: '通过华为授权页面完成登录。' },
      { where: '本机', title: '导入并检查', detail: '检查证书与调试授权是否匹配。' },
      { where: '本机', title: '签名', detail: '桌面导入方式仍需要外部签名工具。' },
      { where: '目标设备', title: '安装', detail: '由设备检查签名和安装条件。' },
    ],
  },
];

const activeId = ref('original');
const activeMode = computed(() => modes.find((mode) => mode.id === activeId.value) ?? modes[0]);

const principles = [
  {
    title: '不内置任何凭证',
    body: '账号授权由你确认，发行包不应包含共享私钥或个人凭据。',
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
    <div class="mode-tabs" role="group" aria-label="查看签名处理流程">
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

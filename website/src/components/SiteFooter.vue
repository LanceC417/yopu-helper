<script setup>
import logoUrl from '../assets/yopu-logo.svg';

const columns = [
  {
    title: '产品',
    links: [
      { label: '功能演示', href: '#demo' },
      { label: '四种宿主', href: '#hosts' },
      { label: '签名链路', href: '#signing' },
      { label: '当前进度', href: '#status' },
      { label: '常见问题', href: '#faq' },
      { label: 'GitHub 源码', href: 'https://github.com/LanceC417/yopu-helper' },
    ],
  },
  {
    title: '项目状态',
    notes: ['开发中，内容仅供参考', 'GPL-3.0-only 开源', '非华为官方工具'],
  },
];
</script>

<template>
  <footer class="site-footer">
    <div class="container">
      <div class="site-footer__top">
        <div class="site-footer__brand">
          <a class="site-footer__logo" href="#top" aria-label="回到页面顶部">
            <img :src="logoUrl" alt="" width="44" height="44" />
            <span>
              <strong>有谱助手</strong>
              <small>YOPU HELPER</small>
            </span>
          </a>
          <p>把 HAP 装进另一台鸿蒙设备。四种宿主共用一套四步流程，凭证只留在你的设备上。</p>
        </div>

        <div class="site-footer__cols">
          <div v-for="column in columns" :key="column.title" class="site-footer__col">
            <h3>{{ column.title }}</h3>
            <ul v-if="column.links">
              <li v-for="link in column.links" :key="link.label">
                <a :href="link.href">
                  {{ link.label }}
                </a>
              </li>
            </ul>
            <ul v-else class="site-footer__notes">
              <li v-for="note in column.notes" :key="note">
                <span>{{ note }}</span>
              </li>
            </ul>
          </div>
        </div>
      </div>

      <div class="site-footer__bottom">
        <p>© 2026 有谱助手 · 项目开发中</p>
        <p class="site-footer__disclaimer">
          非华为官方产品，与华为公司无关。HarmonyOS、华为等名称归其权利人所有，仅用于说明兼容性。
        </p>
      </div>
    </div>
  </footer>
</template>

<style scoped>
.site-footer {
  padding: clamp(52px, 6vw, 76px) 0 26px;
  border-top: 1px solid rgba(255, 255, 255, 0.08);
  background: #070a08;
  color: #fff;
}

.site-footer__top {
  display: grid;
  grid-template-columns: minmax(0, 0.86fr) minmax(0, 1.14fr);
  gap: clamp(32px, 6vw, 88px);
}

.site-footer__logo {
  display: inline-flex;
  align-items: center;
  gap: 12px;
}

.site-footer__logo img {
  border-radius: 11px;
}

.site-footer__logo span {
  display: flex;
  flex-direction: column;
  line-height: 1;
}

.site-footer__logo strong {
  font-size: 1.18rem;
  font-weight: 800;
  letter-spacing: -0.025em;
}

.site-footer__logo small {
  margin-top: 6px;
  color: rgba(255, 255, 255, 0.42);
  font-family: "Archivo Variable", sans-serif;
  font-size: 0.58rem;
  font-stretch: 112%;
  font-weight: 700;
  letter-spacing: 0.13em;
}

.site-footer__brand p {
  max-width: 30ch;
  margin-top: 18px;
  color: rgba(255, 255, 255, 0.5);
  font-size: 0.86rem;
  line-height: 1.8;
}

.site-footer__cols {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 24px;
}

.site-footer__col h3 {
  color: rgba(255, 255, 255, 0.54);
  font-size: 0.72rem;
  font-weight: 600;
  letter-spacing: 0.04em;
}

.site-footer__col ul {
  display: grid;
  gap: 9px;
  margin-top: 15px;
}

.site-footer__col a {
  color: rgba(255, 255, 255, 0.8);
  font-size: 0.84rem;
  transition: color 0.2s ease;
}

.site-footer__col a:hover {
  color: var(--green-bright);
}

.site-footer__col span {
  color: rgba(255, 255, 255, 0.64);
  font-size: 0.84rem;
  line-height: 1.6;
}

.site-footer__bottom {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 20px;
  margin-top: clamp(40px, 5vw, 60px);
  padding-top: 22px;
  border-top: 1px solid rgba(255, 255, 255, 0.09);
  color: rgba(255, 255, 255, 0.54);
  font-size: 0.72rem;
  line-height: 1.7;
}

.site-footer__disclaimer {
  max-width: 62ch;
  text-align: right;
}

@media (max-width: 900px) {
  .site-footer__top {
    grid-template-columns: 1fr;
  }

  .site-footer__brand p {
    max-width: 46ch;
  }

  .site-footer__bottom {
    flex-direction: column;
    gap: 8px;
  }

  .site-footer__disclaimer {
    text-align: left;
  }
}

@media (max-width: 480px) {
  .site-footer__cols {
    gap: 28px 20px;
  }
}
</style>

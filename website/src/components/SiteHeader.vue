<script setup>
import { onBeforeUnmount, onMounted, ref, watch } from 'vue';
import logoUrl from '../assets/yopu-logo.svg';

const navItems = [
  { id: 'demo', href: '#demo', label: '功能演示' },
  { id: 'hosts', href: '#hosts', label: '四种宿主' },
  { id: 'signing', href: '#signing', label: '签名链路' },
  { id: 'status', href: '#status', label: '当前进度' },
  { id: 'faq', href: '#faq', label: '常见问题' },
];

const scrolled = ref(false);
const menuOpen = ref(false);
const activeId = ref('');
const headerEl = ref(null);
let headerObserver;

const sectionIds = [...navItems.map((item) => item.id), 'download'];

function updateActive() {
  const marker = window.innerHeight * 0.38;
  let current = '';
  for (const id of sectionIds) {
    const el = document.getElementById(id);
    if (!el) continue;
    const rect = el.getBoundingClientRect();
    if (rect.top <= marker && rect.bottom > marker) {
      current = id;
      break;
    }
  }
  activeId.value = current;
}

function onScroll() {
  scrolled.value = window.scrollY > 12;
  updateActive();
}

function closeMenu() {
  menuOpen.value = false;
}

function onKeydown(event) {
  if (event.key === 'Escape') closeMenu();
}

function onResize() {
  if (window.innerWidth > 960) closeMenu();
  updateActive();
}

watch(menuOpen, (open) => {
  document.body.classList.toggle('is-locked', open);
});

onMounted(() => {
  onScroll();
  window.addEventListener('scroll', onScroll, { passive: true });
  window.addEventListener('keydown', onKeydown);
  window.addEventListener('resize', onResize);

  if (headerEl.value) {
    const syncHeaderHeight = () => {
      document.documentElement.style.setProperty(
        '--site-header-height',
        `${headerEl.value.offsetHeight}px`,
      );
    };
    syncHeaderHeight();
    headerObserver = new ResizeObserver(syncHeaderHeight);
    headerObserver.observe(headerEl.value);
  }
});

onBeforeUnmount(() => {
  window.removeEventListener('scroll', onScroll);
  window.removeEventListener('keydown', onKeydown);
  window.removeEventListener('resize', onResize);
  headerObserver?.disconnect();
  document.documentElement.style.removeProperty('--site-header-height');
  document.body.classList.remove('is-locked');
});
</script>

<template>
  <header ref="headerEl" class="site-header" :class="{ 'is-scrolled': scrolled, 'is-open': menuOpen }">
    <div class="dev-notice" role="note" aria-label="网站状态通知">
      <div class="container dev-notice__inner">
        <svg class="dev-notice__icon" viewBox="0 0 20 20" width="16" height="16" aria-hidden="true">
          <path
            d="M10 2.5 18.2 16.6H1.8L10 2.5Z"
            fill="none"
            stroke="currentColor"
            stroke-width="1.7"
            stroke-linejoin="round"
          />
          <path d="M10 7.2v4.4" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" />
          <circle cx="10" cy="13.9" r="0.95" fill="currentColor" />
        </svg>
        <span class="dev-notice__tag">开发中</span>
        <strong class="dev-notice__text">项目开发中非最终结果，页面内容仅供参考</strong>
      </div>
    </div>

    <div class="container site-header__inner">
      <a class="brand" href="#top" aria-label="有谱助手首页" @click="closeMenu">
        <img class="brand__logo" :src="logoUrl" alt="" width="38" height="38" />
        <span class="brand__text">
          <strong>有谱助手</strong>
          <span>YOPU HELPER</span>
        </span>
      </a>

      <nav class="site-nav" aria-label="主要导航">
        <a
          v-for="item in navItems"
          :key="item.id"
          class="nav-link"
          :class="{ 'is-active': activeId === item.id }"
          :href="item.href"
          :aria-current="activeId === item.id ? 'location' : undefined"
        >
          {{ item.label }}
        </a>
      </nav>

      <div class="site-header__actions">
        <a class="header-download" href="#download" @click="closeMenu">
          下载
          <svg viewBox="0 0 20 20" width="15" height="15" aria-hidden="true">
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
        <button
          class="menu-toggle"
          type="button"
          :aria-expanded="menuOpen"
          aria-controls="mobile-menu"
          :aria-label="menuOpen ? '关闭菜单' : '打开菜单'"
          @click="menuOpen = !menuOpen"
        >
          <span></span>
          <span></span>
        </button>
      </div>
    </div>

    <div id="mobile-menu" class="mobile-menu" :inert="!menuOpen || undefined">
      <nav class="mobile-menu__nav" aria-label="移动端导航">
        <a
          v-for="(item, index) in navItems"
          :key="item.id"
          :href="item.href"
          class="mobile-menu__link"
          @click="closeMenu"
        >
          <span class="mobile-menu__index">0{{ index + 1 }}</span>
          {{ item.label }}
          <svg viewBox="0 0 20 20" width="18" height="18" aria-hidden="true">
            <path
              d="M4 10h12m0 0-4.5-4.5M16 10l-4.5 4.5"
              fill="none"
              stroke="currentColor"
              stroke-width="1.6"
              stroke-linecap="round"
              stroke-linejoin="round"
            />
          </svg>
        </a>
      </nav>
      <div class="mobile-menu__actions">
        <a class="btn btn--primary" href="#download" @click="closeMenu">获取有谱助手</a>
      </div>
      <p class="mobile-menu__note">已开源 · 测试版待发布 · 非华为官方工具</p>
    </div>
  </header>
</template>

<style scoped>
.dev-notice {
  border-bottom: 1px solid rgba(9, 12, 10, 0.2);
  background: linear-gradient(90deg, #f7c95c 0%, #f0b32e 52%, #f5c44b 100%);
  color: var(--ink);
}

.dev-notice__inner {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: center;
  gap: 6px 10px;
  min-height: 44px;
  padding: 8px 0;
  text-align: center;
}

.dev-notice__icon {
  flex: none;
}

.dev-notice__tag {
  display: inline-flex;
  align-items: center;
  height: 22px;
  padding: 0 8px;
  border-radius: 999px;
  background: var(--ink);
  color: #ffd76e;
  font-size: 0.68rem;
  font-weight: 750;
  letter-spacing: 0.08em;
  line-height: 1;
}

.dev-notice__text {
  font-size: 0.86rem;
  font-weight: 760;
  letter-spacing: 0.015em;
  line-height: 1.55;
}

.site-header {
  position: sticky;
  top: 0;
  z-index: 60;
  border-bottom: 1px solid transparent;
  transition:
    background-color 0.25s ease,
    border-color 0.25s ease;
}

.site-header.is-scrolled,
.site-header.is-open {
  border-bottom-color: var(--line);
  background: rgba(237, 240, 234, 0.9);
  -webkit-backdrop-filter: blur(18px) saturate(1.3);
  backdrop-filter: blur(18px) saturate(1.3);
}

.site-header__inner {
  display: flex;
  align-items: center;
  gap: 24px;
  height: 76px;
}

.brand {
  display: inline-flex;
  align-items: center;
  gap: 11px;
  flex: none;
}

.brand__logo {
  width: 38px;
  height: 38px;
}

.brand__text {
  display: flex;
  flex-direction: column;
  line-height: 1;
}

.brand__text strong {
  font-size: 1.04rem;
  font-weight: 800;
  letter-spacing: -0.02em;
}

.brand__text span {
  margin-top: 5px;
  color: var(--muted);
  font-family: "Archivo Variable", sans-serif;
  font-size: 0.56rem;
  font-stretch: 112%;
  font-weight: 700;
  letter-spacing: 0.13em;
}

.site-nav {
  display: flex;
  align-items: center;
  gap: clamp(16px, 2vw, 30px);
  margin-left: auto;
}

.nav-link {
  position: relative;
  padding: 8px 0;
  color: var(--muted);
  font-size: 0.88rem;
  font-weight: 560;
  white-space: nowrap;
  transition: color 0.2s ease;
}

.nav-link::after {
  position: absolute;
  left: 50%;
  bottom: 0;
  width: 5px;
  height: 5px;
  border-radius: 50%;
  background: var(--green);
  content: "";
  opacity: 0;
  transform: translate(-50%, 4px);
  transition:
    opacity 0.2s ease,
    transform 0.2s ease;
}

.nav-link:hover,
.nav-link.is-active {
  color: var(--ink);
}

.nav-link.is-active::after {
  opacity: 1;
  transform: translate(-50%, 0);
}

.site-header__actions {
  display: flex;
  align-items: center;
  gap: 10px;
  flex: none;
}

.header-download {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  height: 40px;
  padding: 0 17px;
  border-radius: 999px;
  background: var(--ink);
  color: var(--white);
  font-size: 0.84rem;
  font-weight: 650;
  transition:
    background-color 0.2s ease,
    color 0.2s ease;
}

.header-download:hover {
  background: var(--green);
  color: var(--ink);
}

.menu-toggle {
  display: none;
  position: relative;
  width: 42px;
  height: 42px;
  border: 1px solid var(--line-strong);
  border-radius: 50%;
}

.menu-toggle span {
  position: absolute;
  top: 50%;
  left: 50%;
  width: 17px;
  height: 1.7px;
  border-radius: 2px;
  background: var(--ink);
  transition: transform 0.22s ease;
}

.menu-toggle span:first-child {
  transform: translate(-50%, calc(-50% - 3.5px));
}

.menu-toggle span:last-child {
  transform: translate(-50%, calc(-50% + 3.5px));
}

.is-open .menu-toggle span:first-child {
  transform: translate(-50%, -50%) rotate(45deg);
}

.is-open .menu-toggle span:last-child {
  transform: translate(-50%, -50%) rotate(-45deg);
}

.mobile-menu {
  display: none;
}

@media (max-width: 1080px) {
  .site-nav {
    gap: 16px;
  }
}

@media (max-width: 960px) {
  .site-nav {
    display: none;
  }

  .site-header__actions {
    margin-left: auto;
  }

  .menu-toggle {
    display: inline-block;
  }

  .mobile-menu {
    display: flex;
    position: absolute;
    top: 100%;
    left: 0;
    right: 0;
    flex-direction: column;
    height: calc(100dvh - 100%);
    padding: 8px var(--gutter) 32px;
    overflow-y: auto;
    border-top: 1px solid var(--line);
    background: var(--paper);
    opacity: 0;
    visibility: hidden;
    transform: translateY(-10px);
    transition:
      opacity 0.22s ease,
      transform 0.22s ease,
      visibility 0.22s;
  }

  .is-open .mobile-menu {
    opacity: 1;
    visibility: visible;
    transform: translateY(0);
  }

  .mobile-menu__nav {
    display: flex;
    flex-direction: column;
  }

  .mobile-menu__link {
    display: flex;
    align-items: center;
    gap: 16px;
    padding: 19px 0;
    border-bottom: 1px solid var(--line);
    font-size: 1.35rem;
    font-weight: 700;
    letter-spacing: -0.03em;
  }

  .mobile-menu__link svg {
    margin-left: auto;
    color: var(--muted);
  }

  .mobile-menu__index {
    color: var(--green-ink);
    font-family: "Archivo Variable", sans-serif;
    font-size: 0.72rem;
    font-stretch: 112%;
    font-weight: 700;
    letter-spacing: 0.04em;
  }

  .mobile-menu__actions {
    display: grid;
    grid-template-columns: 1fr;
    gap: 10px;
    margin-top: 28px;
  }

  .mobile-menu__note {
    margin-top: 20px;
    color: var(--muted);
    font-size: 0.78rem;
    text-align: center;
  }
}

@media (max-width: 520px) {
  .dev-notice__inner {
    min-height: 40px;
    gap: 5px 8px;
    padding: 7px 0;
  }

  .dev-notice__text {
    font-size: 0.79rem;
  }

  .site-header__inner {
    height: 66px;
  }

  .mobile-menu {
    padding-top: 4px;
  }

  .brand__logo {
    width: 34px;
    height: 34px;
  }
}
</style>

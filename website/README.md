# 有谱助手官网

主仓库 `website/` 下的 Vue 3 + Vite 产品官网，包含产品介绍、可交互的四步向导演示、四种宿主规格、签名链路与安全边界、项目进度、常见问题以及下载入口。

## 本地开发

```bash
npm install
npm run dev
```

开发服务器默认地址为 `http://127.0.0.1:5173/`。

## 构建

```bash
npm run build
npm run preview
```

构建产物输出到 `dist/`。

## 目录

```text
website/
├── index.html
├── vite.config.js
├── public/
│   └── favicon.svg
└── src/
    ├── main.js
    ├── assets/yopu-logo.svg
    ├── components/
    │   ├── SiteHeader.vue      顶部导航与移动端菜单
    │   ├── HeroTransfer.vue    首屏四端传输链路演示
    │   ├── WizardDemo.vue      可交互的四步向导演示
    │   ├── SigningFlow.vue     三种签名方式的签名链路与提醒
    │   └── SiteFooter.vue      页脚
    ├── pages/HomePage.vue      首页各内容区块
    └── styles/site.css         设计变量与基础样式
```

公开图片等静态资源放在 `public/` 下，通过 `/文件名` 引用；新增多页入口时在 `vite.config.js` 的 `rollupOptions.input` 和 `src/main.js` 的 `pages` 中登记。

## 部署

Cloudflare Pages 直接连接主仓库：

- Root directory：`website`
- Build command：`npm ci && npm run build`
- Build output directory：`dist`

# 有谱助手（youpu-helper）

开源鸿蒙 HAP 侧载安装工具：连接设备 → 配置华为账号或导入本地签名材料 → 选择 HAP 包 → 自动签名安装。

> **非官方声明**：本工具不是华为官方产品，与华为公司无关。HarmonyOS、华为等名称归其权利人所有；本工具仅在说明兼容性时提及。

本项目是 monorepo 中的桌面宿主端（macOS / Windows）；完整说明见仓库根目录 [README.md](../../README.md) 与 [docs/](../../docs/README.md)。

## 它做什么

鸿蒙设备上安装未上架应用（如自研工具的未签名 HAP），官方路径是 DevEco Studio 自动签名 + 调试安装，步骤繁琐。有谱助手把这条链路收成四步向导：

1. **连接设备**：通过 hdc 发现 USB / 无线调试设备，读取 UDID、型号、系统版本；可在设置中手动指定或自动探测 hdc 路径。
2. **准备签名**：
   - 推荐 **Service Account**：导入 AGC 服务账号私有密钥 JSON 并填写 `appId`，本地签发 PS256 JWT 调用官方 Connect API；
   - 或 **OAuth**：在华为官方 OAuth 页面登录（本工具不经手密码），支持 `refresh_token` 自动续期与可选 `client_secret`；
   - 或 **导入本地签名材料**：导入 DevEco 生成的 `.p12`、`.cer`、`.p7b`，填写 keyAlias 与口令，离线签名。
   在线方式可注册设备、申请调试证书与调试 Profile。
3. **选择 HAP 包**：解析包名、版本、模块、设备类型。
4. **签名安装**：用开源 hap-sign-tool 以调试证书 + Profile 签名，hdc 安装到设备；Profile 到期前提醒续期（官方调试证书：未实名 14 天、实名 1 年；Profile 到期以 AGC 返回或 Profile 文件为准；到期提醒阈值：实名 7 天、未实名/导入材料 3 天）。

## 原理与边界

- hdc 与 hap-sign-tool 均为 OpenHarmony 开源工具，本项目只以子进程方式调用，不打包、不链接任何华为专有二进制。
- OAuth token、client_secret、Service Account JSON 与导入材料口令存入系统钥匙串（macOS Keychain / Windows 凭据管理器 / Linux Secret Service），不明文落盘。
- 私钥与证书只存在你本机应用数据目录，绝不上传。
- 华为签名服务器仅接受中国大陆 IP，境外网络环境下申请证书会被拒绝。
- 调试 Profile 到期后，已安装应用将无法启动，需重新签名安装（续期）。
- 官方 Connect API 字段与错误码仍需使用真实账号验证；首个测试版仍属测试性质。

## OAuth / Service Account 配置

开源发行版不内置任何维护者的 OAuth client_id 或服务账号密钥。可在 **设置 → 华为账号登录** 中配置，OAuth 也支持环境变量：

```bash
export YOUPU_OAUTH_CLIENT_ID="your-client-id"
export YOUPU_OAUTH_REDIRECT_URI="http://127.0.0.1:17840/callback"
export YOUPU_OAUTH_CLIENT_SECRET="optional-secret"
```

默认回调地址为 `http://127.0.0.1:17840/callback`。请在华为开发者联盟的 OAuth 应用里登记同一个回调地址；点击登录后，浏览器授权完成会自动回跳到本机并换取 token，无需手动复制授权码。如果控制台只接受 `https://` 回调地址，填写该地址后应用会退回“手动粘贴授权码”的流程。设置页也提供“复制回调地址”按钮。

client_id 是公共标识而非秘密；任何 secret、私钥、证书都不要提交到仓库。环境变量优先级高于应用内设置。

Service Account 配置无需上述环境变量：在设置页切换认证方式为 Service Account，选择 AGC 下载的私有密钥 JSON 并填写 `appId` 后导入。私钥仅保存在系统安全存储中。

## 风险提示

- 侧载安装绕过应用市场审核，只安装你信任来源的 HAP 包。
- 调试证书与 Profile 绑定你的华为账号，请勿分享给他人；账号下的设备与证书数量有上限。
- 华为可能调整 Connect API，导致在线申请功能暂时不可用；此时可导入 DevEco 本地签名材料作为降级路径。
- 使用本工具产生的任何后果由使用者自行承担，详见 GPL-3.0 许可证的无担保条款。

## 构建

前置：Node.js 20+、Rust stable、Tauri 2 系统依赖（见 [Tauri 官方文档](https://v2.tauri.app/start/prerequisites/)）。运行时还需本机有 hdc 与 hap-sign-tool（安装 DevEco Studio 即自带），签名工具为 jar 时还需 Java 17+。

从仓库根目录运行：

```bash
npm install --prefix apps/desktop
npm run desktop:tauri -- dev    # 开发运行
npm run desktop:tauri -- build  # 打包当前平台
npm run desktop:build           # 仅前端类型检查与构建
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml
```

在 `apps/desktop` 目录内也可直接运行 `npm install`、`npm run tauri dev`、`npm run tauri build`、`npm run build`。

在仓库根目录运行 `npm run icons:generate` 可重新生成桌面、Android、鸿蒙全套图标：macOS 的 `icon.icns` 使用满版 `logo-macos.svg`，桌面/Windows 使用透明 `logo.svg`，手机端使用白底 `logo-mobile.svg`（由系统蒙版裁切圆角，避免透明底在启动器上发黑）。

## 项目结构

```
src/                  Vue 3 前端（四步向导与设置）
src-tauri/src/
  hdc.rs              设备发现 / UDID / 无线连接 / 安装（支持手动 hdc 路径）
  agc.rs              Service Account / OAuth + 官方 Connect API 接口层
  service_account.rs  PS256 Service Account JWT
  sign.rs             hap-sign-tool 签名封装与本地材料导入
  hap.rs              HAP 包解析
  state.rs            会话状态、钥匙串存储、续期判断
  commands.rs         Tauri commands
  error.rs            统一错误类型
scripts/              图标生成脚本
```

## 许可证

GPL-3.0-only，见 [LICENSE](../../LICENSE) 与 [NOTICE](../../NOTICE)。

# 有谱助手（youpu-helper）

开源鸿蒙 HAP 侧载安装工具：连接设备 → 登录华为账号 → 选择 HAP 包 → 自动签名安装。

> **非官方声明**：本工具不是华为官方产品，与华为公司无关。HarmonyOS、华为等名称归其权利人所有；本工具仅在说明兼容性时提及。

## 它做什么

鸿蒙设备上安装未上架应用（如自研工具的未签名 HAP），官方路径是 DevEco Studio 自动签名 + 调试安装，步骤繁琐。有谱助手把这条链路收成四步向导：

1. **连接设备**：通过开源工具 hdc 发现 USB / 无线调试设备，读取 UDID、型号、系统版本。
2. **登录华为账号**：在华为官方 OAuth 页面登录（本工具不经手密码），随后注册设备、申请调试证书与调试 Profile。
3. **选择 HAP 包**：解析包名、版本、模块、设备类型。
4. **签名安装**：用开源 hap-sign-tool 以调试证书 + Profile 签名，hdc 安装到设备；Profile 到期前提醒续期（实名账号 180 天，未实名 14 天）。

## 原理与边界

- hdc 与 hap-sign-tool 均为 OpenHarmony 开源工具，本项目只以子进程方式调用，不打包、不链接任何华为专有二进制。
- 登录只走 OAuth 授权，token 存入系统钥匙串（macOS Keychain / Windows 凭据管理器 / Linux Secret Service），不明文落盘。
- 私钥与证书只存在你本机应用数据目录，绝不上传。
- 华为签名服务器仅接受中国大陆 IP，境外网络环境下申请证书会被拒绝。
- 调试 Profile 到期后，已安装应用将无法启动，需重新签名安装（续期）。

## 风险提示

- 侧载安装绕过应用市场审核，只安装你信任来源的 HAP 包。
- 调试证书与 Profile 绑定你的华为账号，请勿分享给他人；账号下的设备与证书数量有上限。
- 本工具调用的 AGC 接口为 DevEco 自动签名背后的未公开接口，华为可能随时变更，导致功能暂时不可用。
- 使用本工具产生的任何后果由使用者自行承担，详见 GPL-3.0 许可证的无担保条款。

## 构建

前置：Node.js 20+、Rust stable、Tauri 2 系统依赖（见 [Tauri 官方文档](https://v2.tauri.app/start/prerequisites/)）。运行时还需本机有 hdc 与 hap-sign-tool（安装 DevEco Studio 即自带），签名工具为 jar 时还需 Java 17+。

```bash
npm install
npm run tauri icon <logo.png 路径>   # 首次克隆后生成 src-tauri/icons 全套图标
npm run tauri dev     # 开发运行
npm run tauri build   # 打包发布
```

只验证前端：

```bash
npm run build
```

Rust 单元测试（包解析、错误映射、hdc 输出解析、续期判断）：

```bash
cd src-tauri && cargo test
```

## 项目结构

```
src/                  Vue 3 前端（四步向导）
src-tauri/src/
  hdc.rs              设备发现 / UDID / 无线连接 / 安装
  agc.rs              华为 OAuth + AGC 接口层（注册设备/证书/Profile）
  sign.rs             hap-sign-tool 签名封装
  hap.rs              HAP 包解析
  state.rs            会话状态、钥匙串 token、续期判断
  commands.rs         Tauri commands
  error.rs            统一错误类型
```

## 许可证

GPL-3.0-only，见 [LICENSE](LICENSE)。

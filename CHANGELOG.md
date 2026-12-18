# 变更日志

本项目的所有重要变更都会记录在此文件。格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [Unreleased]

### 新增

- 四端 monorepo 结构：`apps/desktop`、`apps/android`、`apps/harmony`、`docs`
- 桌面端设置页手动指定 `hdc` 路径与恢复自动探测
- 桌面端、Android、HarmonyOS 统一支持 AGC **Service Account**（PS256 JWT）与官方 Connect API（设备注册 v2、证书 / Profile 申请 v3）
- 三端 OAuth 登录支持可选 `client_secret`，`refresh_token` 在 access_token 到期前自动续期
- 三端本地签名材料导入（降级路径）：桌面端导入 p12 / cer / p7b + keyAlias，移动端导入 p12 / p7b（内置纯 Rust PKCS#12 解析），支持离线签名与 Profile 到期解析
- 移动端内置 Rust HAP v1 / v2 / v3 签名核心，校验密钥与证书是否匹配
- 四端按当前签名来源显示 Profile 到期提醒和续期入口
- Android 16（API 36）宿主端：Compose 界面、HAP 选择与解析、内置原生 hdc（JNI + Rust）、认证 / 签名服务与设置页
- HarmonyOS 7（API 26）宿主端：ArkTS 界面、HAP 选择与沙箱复制、内置原生 hdc（NAPI + Rust）、认证 / 签名服务与设置页
- Android CI 工作流：构建 debug APK 并运行 lint
- OAuth client_id / 回调地址可在应用内配置，桌面端也可通过环境变量提供；开源版不内置维护者凭证
- 开源治理文件：CONTRIBUTING、CODE_OF_CONDUCT、SECURITY、ROADMAP、Issue/PR 模板
- GitHub Release 工作流：手动构建 macOS dmg、Windows msi/exe、Android debug APK；`v*` 标签创建带 SHA-256 的草稿 Release；HAP 因 DevEco SDK 限制不在托管运行器构建
- README 与 docs（签名、使用、架构、构建、路线图）同步首个测试版状态与限制说明

### 变更

- 桌面端迁移到 `apps/desktop`，macOS 最低版本提升到 26.0
- 补充 Tauri `custom-protocol` feature，修复 `tauri build` 的 release 打包路径
- 许可证替换为 GNU GPL-3.0 完整文本，并新增 NOTICE
- 四端在线签名共用内置 Rust 核心，桌面旧版离线材料导入保留 hap-sign-tool；签名状态与续期按来源分别处理。
- 首页改为先选 HAP、再连接设备与登录，按包名查询唯一获授权的鸿蒙应用；新增安装记录与一键续签入口。
- 统一应用品牌图标与鸿蒙中英文显示名（有谱助手 / YHelper），鸿蒙启动屏对齐统一规范。
- macOS 独立 DMG 打包固定 Finder 拖拽布局及圆角卷图标，保持应用自身图标不变。

### 修复

- HarmonyOS 分片保存长凭据和恢复日志，处理旧账号归属冲突及中断后的恢复。
- 修复恢复日志残留时修改 App ID 或切换认证方式导致重启后账号不可用的问题。
- 修复包含大量转义字符的单项凭据保存后无法清除的问题。
- 启动时按页查询资产别名，减少空存储上的重复查询。
- 账号查询、授权应用核验、签名材料恢复和续签失败路径补充防护及回归。

## [0.1.0] - 2026-12-14

### 新增

- Tauri 2 + Vue 3 桌面端四步向导：连接设备、登录华为账号、选择 HAP、签名安装
- hdc 设备发现、无线连接、UDID 读取与安装
- hap-sign-tool 签名封装与 HAP 清单解析
- 系统钥匙串 token 存储与 Profile 续期提醒
- keyring 平台后端、应用图标与系统浏览器 OAuth 打开修复

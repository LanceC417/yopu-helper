# 路线图

路线图表达方向，不构成时间承诺。优先级以 issue、真机反馈和签名链路验证结果为准。

## v0.1 桌面端 MVP

- [x] 四步向导：连接设备 → 登录 → 选择 HAP → 签名安装
- [x] hdc 设备发现、无线连接、UDID 读取、安装
- [x] HAP 清单解析与 hap-sign-tool 签名封装
- [x] 系统钥匙串 token 存储与 Profile 续期提醒
- [x] macOS / Windows 构建

## v0.2 桌面端可用性

- [x] 本地回环 OAuth 回调，去掉手工粘贴 code
- [x] OAuth client_id / redirect URI 可配置，不内置维护者凭证；支持可选 client_secret 与 refresh_token 自动续期
- [x] 设置页手动指定 hdc 路径 / 恢复自动探测
- [x] 导入 DevEco 生成的 p12 / cer / p7b（桌面端因调用 hap-sign-tool 需要证书与 keyAlias），作为 AGC 自动化暂不可用时的降级路径
- [x] 迁移到 AGC Service Account + 官方 Connect API（v2 设备、v3 证书 / Profile）
- [x] 签名材料与设备注册的可验证错误提示
- [x] GitHub Releases 自动构建 dmg / msi / exe / APK（HAP 仍需本地构建）

## v0.3 Android 宿主

- [x] Android 16 宿主端脚手架：Compose 界面、HAP 选择与清单解析、CI 构建
- [x] 移植 Rust 原生 hdc 客户端（JNI 桥接，随 APK 打包，见 [docs/hdc.md](docs/hdc.md)）
- [x] 连接目标设备、读取 UDID 与安装已签名 HAP 的实现
- [x] 安装日志与失败诊断
- [x] Service Account / OAuth（含 refresh_token 自动续期）、官方 Connect API 材料申请
- [x] 内置 Rust HAP v1/v2/v3 签名核心与本地 p12 / p7b 导入
- [x] 首页 Profile 到期提醒与续签引导
- [x] CI 构建 debug APK
- [ ] 真实 Android 16 设备上的运行时加载、登录与端到端安装验证

## v0.4 HarmonyOS 宿主

- [x] ArkTS 原生界面、HAP 选择与沙箱复制
- [x] 落地 NAPI + Rust 原生 hdc 客户端（进程内主机）
- [x] 连接目标设备、读取 UDID 与安装已签名 HAP 的实现
- [x] Service Account / OAuth（含 refresh_token 自动续期）、官方 Connect API 材料申请
- [x] 内置 Rust HAP v1/v2/v3 签名核心与本地 p12 / p7b 导入
- [x] 首页 Profile 到期提醒与续签引导
- [x] DevEco / hvigor 构建说明与产物发布策略
- [ ] 用第二台目标鸿蒙设备完成真实授权与 HAP 安装验证

## v0.5 移动端签名

- [x] HarmonyOS / Android：内置纯 Rust 签名核心（P-256、CMS、ZIP 重写与签名块），经 NAPI / JNI 供移动端调用
- [x] 支持 HAP v1 / v2 / v3 代码签名（fs-verity、page-info、原生库段、`.pages.info` 与 ZIP 对齐）
- [x] 移动端签名产物通过官方 `hap-sign-tool verify-app` 校验（v1 / v2 / v3 与混合场景）
- [x] 移动端接入华为 OAuth 与 AGC Service Account、官方 Connect API 调试证书 / Profile 申请、材料缓存复用与到期解析
- [x] 移动端 OAuth refresh_token 自动续期与可选 client_secret
- [x] 移动端本地签名材料导入（p12 / p7b）与离线签名
- [ ] 使用真实华为账号在真机上验证登录、Service Account、API 字段、签名与安装链路
- [ ] 移动端与桌面端签名结果互验
- [ ] ZIP64 / pluginId 场景支持（当前绕过：使用桌面端 hap-sign-tool）

## 首个测试版（准备中）

- [x] 四端功能与界面文案对齐
- [x] README、使用说明、签名与构建文档同步
- [ ] 用户本机测试 macOS DMG、HarmonyOS HAP、Android APK 后发布首个测试版
- [ ] Windows 运行时验证

## v1.0 稳定版

- [ ] 四端统一的使用文档与故障排查
- [ ] 端到端真机测试矩阵
- [ ] 发布产物校验和、签名与可复现构建说明
- [ ] 第三方许可证清单与合规审查

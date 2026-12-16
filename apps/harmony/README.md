# HarmonyOS 宿主端

HarmonyOS 7 / API 26 及以上的有谱助手宿主端，使用 ArkTS + ArkUI 实现。

## 状态

已实现启动页、沉浸光感界面、设置页、HAP 选择与沙箱复制，以及内置原生 hdc 传输层（进程内 TCP 主机 + NAPI 桥接）。可将已签名 HAP 安装到另一台开启无线调试的鸿蒙设备。

已接入：

- 华为账号：AGC Service Account（导入私有密钥 JSON + `appId`，本地 PS256 JWT 调用官方 Connect API）与 OAuth（AssetStoreKit 保存 token / client_secret / Service Account JSON，支持 `refresh_token` 自动续期）；
- 官方 Connect API 调试设备注册、证书与 Profile 申请、材料缓存与到期解析；
- 内置纯 Rust HAP v1/v2/v3 签名核心（含 fs-verity、page-info、原生库段、ZIP 对齐与 `.pages.info`），产物已通过官方 `hap-sign-tool verify-app` 校验；
- 本地签名材料导入（`.p12` + `.p7b`，原生 PKCS#12 解析，离线签名）；
- 首页 Profile 到期提醒条与设置页续期/重新导入引导。

HarmonyOS 手机/平板上的普通第三方应用不能执行随包附带的 ELF 二进制（公开 SDK 没有 execve 通道，`childProcessManager` 只加载 `.so` 入口且不支持手机）。因此本端采用 **NAPI 原生库 + 进程内 hdc 主机** 的路线，而不是桌面端的子进程模型。详见 [docs/hdc.md](../../docs/hdc.md)。

## 构建

要求 DevEco Studio 26.0.1（内置 HarmonyOS SDK API 26、hvigor 6.26.22、Node、JBR），以及 Rust stable 与目标 `aarch64-unknown-linux-ohos`（`rustup target add aarch64-unknown-linux-ohos`）。CMake 会在构建 HAP 时自动调用 Cargo 编译 `native/hdc_bridge` 并链接为 `libyoupu_hdc.so`。

```bash
npm run harmony:assemble
# 或
apps/harmony/hvigorw --mode module -p product=default -p buildMode=debug assembleHap --no-daemon
```

`hvigorw` 会优先读取 `DEVECO_HOME`，否则在 macOS 的 `/Applications/DevEco-Studio.app/Contents` 等常见位置查找 DevEco Studio。Windows 下设置 `DEVECO_HOME`（例如 `C:\Program Files\Huawei\DevEco Studio`）。

产物：`entry/build/default/outputs/default/entry-default-unsigned.hap`

ArkTS/资源构建使用 DevEco 自带的 SDK、Node、JBR 与 hvigor；内置 hdc 原生库由 Cargo 交叉编译，首次构建需解析 Rust 依赖。产物同时包含 `entry-default-signed.hap`（本机配置签名后）与 `entry-default-unsigned.hap`。未签名 HAP 不能安装到真机；签名规则见 [docs/signing.md](../../docs/signing.md)。

## 版本命名

DevEco 26.0.1 自带 SDK 的平台版本是 `26.0.1`，但 HarmonyOS 7.0.0 手机上报的 API 版本是 `26.0.0`。工程把 `compatibleSdkVersion` / `targetSdkVersion` 设为 `26.0.0`，`modelVersion` 保持 `26.0.1`。版本号使用点分数字字符串，不要写成 `7.0.0(26)` 或 `26.0.1(26)`；后两种写法会被 hvigor 拒绝（错误 00308018）。若把最低版本写成 `26.0.1`，在 7.0.0 真机上安装会报 00401019（compatibleSdkVersion 与设备 apiVersion 不匹配）。

## 结构

```
AppScope/                    应用级配置与图标
entry/src/main/ets/
  entryability/              UIAbility
  pages/                     主界面与设置页
  theme/                     调色板与 API 26 沉浸材质封装
  hap/HapStore.ets           文件选择与沙箱复制
  hdc/HdcTransport.ets       原生 hdc / 签名 / 凭据解析封装
  services/AuthService.ets   华为账号（Service Account / OAuth）与 Connect API
  services/SigningService.ets 调试签名材料申请、缓存、导入与签名安装
  services/MaterialStore.ets 本地 p12 / p7b / JSON 文件选择与沙箱复制
  i18n/AppStrings.ets        中英文字符串
entry/src/main/cpp/          CMake + NAPI 桥接（libyoupu_hdc.so）
native/hdc_transport/        MIT 改编的进程内 hdc 传输库
native/hdc_bridge/           Rust staticlib：hdc FFI、签名核心、PKCS#12、PS256 JWT
entry/src/main/resources/    字符串、颜色、媒体与页面清单
```

## 许可

GPL-3.0-only。内置的 hdc / Rust 客户端保留其 MIT 或 Apache-2.0 notices，详见仓库 `THIRD_PARTY_NOTICES.md`。

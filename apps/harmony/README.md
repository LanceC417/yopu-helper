# HarmonyOS 宿主端

HarmonyOS 7 / API 26 及以上的有谱助手宿主端，使用 ArkTS + ArkUI 实现。

通过 NAPI 调用进程内 [hdc 传输库](../../docs/hdc.md) 和 Rust 签名核心。首次安装宿主需要另一台设备。使用步骤和旧账号恢复见[使用说明](../../docs/usage.md)，安全存储和分片规则见[签名说明](../../docs/signing.md#鸿蒙凭据恢复)。

## 构建

在仓库根目录运行 `npm run harmony:assemble`。Windows 请将 `DEVECO_HOME` 指向 DevEco Studio 安装目录。工具链、产物和回归测试见[构建指南](../../docs/build.md#harmonyos)。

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
entry/src/main/cpp/          CMake + NAPI 桥接（libyopu_hdc.so）
native/hdc_transport/        MIT 改编的进程内 hdc 传输库
native/hdc_bridge/           Rust staticlib：hdc FFI、签名核心、PKCS#12、PS256 JWT
entry/src/main/resources/    字符串、颜色、媒体与页面清单
```

## 许可

GPL-3.0-only。内置的 hdc / Rust 客户端保留其 MIT 或 Apache-2.0 notices，详见仓库 `THIRD_PARTY_NOTICES.md`。

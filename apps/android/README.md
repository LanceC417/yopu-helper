# Android 宿主端

Android 16（API 36）及以上的有谱助手宿主端，用 Kotlin + Jetpack Compose 实现。

## 状态

界面、启动页（圆角完整 logo + 应用名/副标题）、设置页（含 GitHub 与捐赠链接）与 HAP 选择/解析已就位，应用图标与界面 logo 与其他端统一为黑底圆角完整图标。

已接入：

- 进程内原生 hdc：复用 `apps/harmony/native/hdc_bridge`（含 MIT 改编的 hdc 传输库），通过 `src/main/cpp` 的 CMake/JNI 桥接编译为 `libyoupu_hdc.so` 并随 APK 打包，无需外部 hdc 可执行文件；
- 华为账号：AGC Service Account（导入私有密钥 JSON + `appId`，本地 PS256 JWT）与 OAuth（Keystore AES-GCM 保存 token / client_secret / Service Account 凭据，`refresh_token` 自动续期）；
- 官方 Connect API 调试设备注册、证书与 Profile 申请、材料缓存与到期解析；
- 内置纯 Rust HAP v1/v2/v3 签名核心（含 fs-verity、page-info、原生库段、ZIP 对齐与 `.pages.info`）；
- 本地签名材料导入（`.p12` + `.p7b`，原生 PKCS#12 解析，离线签名）；
- 首页 Profile 到期提醒条与设置页续期引导。

API 与 HarmonyOS 端对齐。运行时加载、真实账号登录与端到端安装尚待真实 Android 设备验证。

## 构建

要求 JDK 17、Android SDK Platform 36、Build-Tools 36.0.0、Android NDK 30.0.16248370、SDK CMake 3.31.6，以及 Rust stable 与 `aarch64-linux-android` 目标（`rustup target add aarch64-linux-android`）。CMake 会调用 Cargo 交叉编译原生 hdc 库。

```bash
npm run android:assemble
# 或
apps/android/gradlew -p apps/android assembleDebug
```

产物：`app/build/outputs/apk/debug/app-debug.apk`

测试与静态检查：

```bash
apps/android/gradlew -p apps/android testDebugUnitTest
apps/android/gradlew -p apps/android lintDebug
```

CI 工作流 `.github/workflows/android.yml` 会完成构建、单元测试、lint 并上传 APK。

## 结构

```
app/src/main/java/com/youpu/helper/
  MainActivity.kt          入口
  ui/                      Compose 界面（首页、设置页、字符串）
  hdc/                     内置 hdc 的 Kotlin 封装（JNI 调用 libyoupu_hdc.so）
  service/                 AuthService.kt（Service Account / OAuth / Connect API）
                           SigningService.kt（材料申请、缓存、导入、签名安装）
  hap/                     HAP 选择、校验与解析（复制到 filesDir/hap 沙箱）
app/src/main/cpp/          CMake + JNI 桥接，编译 Rust 静态库为 libyoupu_hdc.so
```

## 许可

GPL-3.0-only。内置的 Rust hdc 传输库改编自 MIT 许可的 Muka Rust HDC，许可证与改动说明见仓库 `THIRD_PARTY_NOTICES.md` 与 `apps/harmony/native/hdc_transport/`。

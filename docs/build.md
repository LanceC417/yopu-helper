# 构建

## 桌面端

前置：

- Node.js 20+
- Rust stable
- Tauri 2 系统依赖（[官方文档](https://v2.tauri.app/start/prerequisites/)）

```bash
npm install --prefix apps/desktop
npm run desktop:build                 # 仅前端类型检查与构建
npm run desktop:tauri -- dev          # 开发运行
npm run desktop:tauri -- build        # 打包当前平台
```

首次克隆后如缺少图标，或修改图标源文件后，生成三端全套图标：

```bash
npm run icons:generate
```

该命令使用 `icon-manifest.json` 生成桌面/Android/鸿蒙图标，并单独用 `logo-macos.svg` 生成满版 `icon.icns`，避免 macOS 26+ 给透明图标套上灰色系统底板。四端 App 图标与界面 logo 统一采用黑底 + 白色提手 + 有谱 / YOUPU 的完整图标；界面 logo 四角透明，App 图标由系统裁切圆角。

Rust 测试：

```bash
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml
cargo test --manifest-path apps/harmony/native/hdc_bridge/Cargo.toml --lib
```

后者覆盖移动端共享 Rust 核心：hdc FFI、HAP v1/v2/v3 签名核心、PKCS#12 导入、Profile 有效期解析与 Service Account PS256 JWT。

产物位置：

- macOS：`apps/desktop/src-tauri/target/release/bundle/dmg/`
- Windows：`apps/desktop/src-tauri/target/release/bundle/msi/` 与 `nsis/`

### 发布与签名

- 未配置代码签名证书时，macOS 产物为未签名应用，首次打开需在“系统设置 → 隐私与安全性”中放行；Windows 可能触发 SmartScreen。
- 发布前应计算 SHA-256 并写入 Release 说明。
- CI 见 `.github/workflows/ci.yml`；Release 工作流见 `.github/workflows/release.yml`。

## Android

要求：

- JDK 17（Temurin 17 已验证；不要用 JDK 21+ 除非确认 AGP 兼容性）
- Android SDK Platform 36、Build-Tools 36.0.0
- Android NDK 30.0.16248370、SDK CMake 3.31.6（Gradle 中已指定版本）
- Rust stable 与 `aarch64-linux-android` 目标（`rustup target add aarch64-linux-android`）
- Gradle 9.6.1（仓库内 wrapper）
- AGP 9.4.1、Kotlin 2.5.0、Compose BOM 2026.06.01
- 原生库需满足 16 KB page size（`p_align >= 2**14`）

Gradle 的 `externalNativeBuild` 会调用 `src/main/cpp/CMakeLists.txt`，CMake 再调用 Cargo 交叉编译 `apps/harmony/native/hdc_bridge` 为 `aarch64-linux-android` 静态库，并链接 JNI 桥接生成 `libyoupu_hdc.so` 随 APK 打包。首次构建需可用的 Cargo 依赖缓存或网络。

```bash
npm run android:assemble
# 或
apps/android/gradlew -p apps/android assembleDebug
```

产物：`apps/android/app/build/outputs/apk/debug/app-debug.apk`

单元测试与 lint：

```bash
apps/android/gradlew -p apps/android testDebugUnitTest lintDebug
```

`local.properties` 不入库；CI 通过 `ANDROID_HOME` / `sdkmanager` 提供 SDK。GitHub Actions 使用 Temurin 17、Rust（含 `aarch64-linux-android` 目标）与 `android-actions/setup-android` 安装 `platforms;android-36`、`build-tools;36.0.0`、`cmake;3.31.6`、`ndk;30.0.16248370`。

移动端共享 Rust 核心 `apps/harmony/native/hdc_bridge` 的依赖包含 `p256`、`rsa`、`sha2`、`flate2`、`zip`、`aes`、`cbc`、`block-padding`、`hmac`、`sha1`、`serde` / `serde_json`、`base64` 等，首次交叉编译需可用的 Cargo 依赖缓存或网络。

版本上限说明：AGP 9.5.3、Gradle 9.9.4 超出 Kotlin 2.5.0 的已验证范围；Compose BOM 2026.12.00 要求 compileSdk 37。升级前需重新验证。

## HarmonyOS

要求：

- DevEco Studio 26.0.1 或兼容版本
- HarmonyOS SDK API 26
- hvigor 6.26.22 或兼容版本
- Rust stable，且已安装 HarmonyOS 交叉目标：`rustup target add aarch64-unknown-linux-ohos`
- CMake 会自动调用 `cargo`（默认查找 `~/.cargo/bin` 与 Homebrew rustup 路径）；原生库首次构建需要可用的 Cargo 依赖缓存或网络

使用 DevEco 打开 `apps/harmony`，或在已安装 DevEco Studio 的环境中：

```bash
npm run harmony:assemble
# 或
apps/harmony/hvigorw --mode module -p product=default -p buildMode=debug assembleHap --no-daemon
```

`apps/harmony/hvigorw` 会优先使用 `DEVECO_HOME`，否则自动查找 macOS 的 `/Applications/DevEco-Studio.app/Contents`。ArkTS 与资源构建使用 DevEco 自带的 SDK、Node、JBR 与 hvigor；内置 hdc 原生库由 CMake 调用 Cargo 交叉编译 `apps/harmony/native/hdc_bridge`，首次构建需解析 Rust 依赖。

产物：`apps/harmony/entry/build/default/outputs/default/entry-default-unsigned.hap`

DevEco 26.0.1 的 SDK 平台版本是 `26.0.1`，但 HarmonyOS 7.0.0 真机上报 API 版本 `26.0.0`；工程使用 `compatibleSdkVersion` / `targetSdkVersion` = `26.0.0`，`modelVersion` = `26.0.1`。版本号不要写成 `7.0.0(26)` 或 `26.0.1(26)`，会被 hvigor 以错误 00308018 拒绝；`compatibleSdkVersion: "26.0.1"` 在 7.0.0 真机上会触发安装错误 00401019。未签名 HAP 不能直接安装到真机。签名需要用户自己的调试证书与 Profile，规则见 [signing.md](signing.md)。

## CI 与发布

`CI` 工作流在 macOS 与 Windows 上运行前端构建和 Rust 测试；`Android` 工作流（`.github/workflows/android.yml`）在 Ubuntu 上安装 JDK 17、Android 36 SDK、NDK、CMake 与 Rust Android 目标，构建 debug APK 并运行单元测试与 lint，上传 APK 与 lint 报告。

`Release` 工作流（`.github/workflows/release.yml`）：

- `workflow_dispatch`：构建 macOS dmg、Windows msi/exe 与 Android debug APK，作为 workflow artifact 上传，不创建 Release。
- `v*` 标签：构建后生成 `SHA256SUMS.txt`，创建带全部产物的草稿 Release；标签版本必须与根 `package.json` 一致。
- 构建不读取签名证书或账号凭证；macOS / Windows 产物未签名，Android 为 debug 签名。

HarmonyOS 构建依赖 DevEco Studio 的专有 SDK，不能直接在 GitHub 托管运行器上完成；需要 DevEco 的贡献者按上面的命令本地构建，或在自托管运行器上补充工作流。因此 HAP 不在自动构建范围内。

产物命名：

```
youpu-helper-<version>-macos-<arch>.dmg
youpu-helper-<version>-windows-<arch>.msi
youpu-helper-<version>-windows-<arch>-setup.exe
youpu-helper-<version>-android-debug.apk
youpu-helper-<version>-harmonyos-unsigned.hap
```

签名材料、私钥、token 与本地 SDK 路径不得出现在仓库或 CI 日志中。

# 构建

## 桌面端

前置：

- 建议 Node.js 24，与源码检查一致。使用锁定的 TypeScript 6 和 vue-tsc 3.4.5。升级 TypeScript 大版本前需验证 Vue 类型检查和使用编译器 API 的行为测试。
- Rust stable
- Tauri 2 系统依赖（[官方文档](https://v2.tauri.app/start/prerequisites/)）

```bash
npm ci --prefix apps/desktop
npm run desktop:build                 # 仅前端类型检查与构建
npm run desktop:tauri -- dev          # 开发运行
npm run desktop:dmg                   # macOS 打包 DMG（固定 Finder 安装布局）
npm run desktop:tauri -- build        # Windows 打包
```

首次克隆后如缺少图标，或修改图标源文件后，生成四端图标：

```bash
npm run icons:generate
```

只需编辑 `apps/desktop/src/assets/logo.svg`。生成脚本共用同一套提手和文字排版，为 macOS 和鸿蒙输出满版黑底，为 Windows 和应用内界面保留透明圆角，为 Android 自适应图标生成带安全留白的彩色和单色前景。

Rust 测试：

```bash
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml
```

产物位置：

- macOS：`apps/desktop/src-tauri/target/release/bundle/dmg/`
- Windows：`apps/desktop/src-tauri/target/release/bundle/msi/` 与 `nsis/`

macOS DMG 使用独立打包脚本，将 Tauri 构建的 .app 原样复制进磁盘映像，固定 900×480 Finder 安装窗口、160px 图标和 Applications 拖拽位置，并为挂载卷单独生成透明圆角 ICNS。不会依赖 Finder AppleScript、也不会改写应用本身的满版图标。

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

Gradle 的 `externalNativeBuild` 会调用 `src/main/cpp/CMakeLists.txt`，CMake 再调用 Cargo 交叉编译 `apps/harmony/native/hdc_bridge` 为 `aarch64-linux-android` 静态库，并链接 JNI 桥接生成 `libyopu_hdc.so` 随 APK 打包。首次构建需可用的 Cargo 依赖缓存或网络。

```bash
npm run android:assemble
# 或
apps/android/gradlew -p apps/android assembleDebug
```

产物：`apps/android/app/build/outputs/apk/debug/app-debug.apk`

单元测试与 lint：

```bash
apps/android/gradlew -p apps/android testDebugUnitTest lintDebug
python3 scripts/android-upgrade-behavior-review.py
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
apps/harmony/hvigorw --mode module -p product=development -p buildMode=debug assembleHap --no-daemon
```

`apps/harmony/hvigorw` 会优先使用 `DEVECO_HOME`，否则自动查找 macOS 的 `/Applications/DevEco-Studio.app/Contents`。ArkTS 与资源构建使用 DevEco 自带的 SDK、Node、JBR 与 hvigor；内置 hdc 原生库由 CMake 调用 Cargo 交叉编译 `apps/harmony/native/hdc_bridge`，首次构建需解析 Rust 依赖。

调试产物：`apps/harmony/entry/build/development/outputs/default/entry-default-unsigned.hap` 或本机签名后的 `entry-default-signed.hap`。正式测试包需为 `default + release` 单独绑定发布 Profile 并执行 assembleApp，不能使用 Debug 签名上传。

SDK 和目标版本见[版本基线](versions.md#harmonyos-端)。版本号使用点分数字字符串，带括号的写法会触发 hvigor 错误 00308018。真机安装需要先用自己的调试证书和 Profile [签名](signing.md)。

## 鸿蒙回归测试

在仓库根目录运行以下命令。行为测试使用桌面端依赖中的 TypeScript 编译器和模拟系统接口。Rust 测试使用合成材料，无需个人签名配置。

```bash
npm ci --prefix apps/desktop
for test in scripts/*.cjs; do node "$test" || exit 1; done
cargo test --locked --manifest-path apps/harmony/native/hdc_bridge/Cargo.toml --lib
cargo test --manifest-path apps/harmony/native/hdc_transport/hdc-protocol/Cargo.toml --lib
cargo test --manifest-path apps/harmony/native/hdc_transport/hdc/Cargo.toml --lib
```

[测试夹具](../apps/harmony/native/hdc_bridge/src/test_materials.rs)在独立临时目录中生成 P-256 测试密钥、自签证书、PKCS#12 和 CMS Profile，覆盖签名、口令解析、有效期与错误材料处理。固定盐和 IV 仅用于测试可重复性。不要把真实凭据加入仓库。

### 使用本机 SDK 产物验证安装判断

已有调试签名 HAP 时，可用以下命令核对原包中的设备授权和证书。未签名 HAP 用于本地签名测试。通过环境变量传入路径，不会修改原文件或安装到设备。先确认两个文件存在，避免只跑了合成样本。

```bash
out="$PWD/apps/harmony/entry/build/development/outputs/default"
bridge=apps/harmony/native/hdc_bridge/Cargo.toml
test -s "$out/entry-default-signed.hap" && \
  YOPU_TEST_SIGNED_HAP="$out/entry-default-signed.hap" cargo test --locked --manifest-path "$bridge" --lib install_route
test -s "$out/entry-default-unsigned.hap" && \
  YOPU_TEST_UNSIGNED_HAP="$out/entry-default-unsigned.hap" cargo test --locked --manifest-path "$bridge" --lib desktop_key_signs_package
```

本轮鸿蒙编译清理后 ArkTS 仅剩 SDK 原生库接口验证提示，Rust 传输库正常构建无警告；SDK BiSheng 参数提示保留。平台特定代码按实际目标限定，未对编译器全局关闭诊断。

### 四端联调验收

macOS、Windows、Android、HarmonyOS 分开记录以下结果。默认使用[开发工具登录通道](huawei-access.md)，内置 `1007`。模拟接口不能证明真实账号可获得所需的华为授权。鸿蒙页面入口为 `entry/src/main/ets/pages/Index.ets`，启动和回跳还需验证 `EntryAbility.ets`。

| 场景 | 预期行为 | 现有本地证据与待验项 |
| --- | --- | --- |
| 启动、登录和取消 | 登录前提示华为页面可能显示 DevEco Studio。未登录或退出后不能安装，包括原签名包和已导入材料。取消后可重试 | 检查各端首页及服务层。鸿蒙对照 `AuthService.ets`、`startHuaweiLogin` 和 `cancelHuaweiLogin`。授权回跳、切后台和冷启动需实测 |
| 连接与重连 | 首次授权后尝试重连。相同地址换设备时停止安装 | Rust 连接状态测试。真机更换设备、撤销授权和断网需实测 |
| 选择包和安装 | 保留适用的原签名。需要重签时只为有权限的应用申请。材料、包或设备变化时终止 | SDK 文件和合成样本验证本地判断。鸿蒙对照 `SigningService.ets` 和原生桥。平台申请、目标系统验签与实际安装需实测 |
| 我的应用及续签 | 核对原包、设备和账号，签发时间未延长时提示。失败后不覆盖旧可用材料 | 续签绑定和恢复测试。真实过期、重登、跨账号和重试需实测 |
| 设置与异常提示 | 开发者设置默认收起。检查错误、取消、完成和返回后的按钮状态 | 鸿蒙脚本使用模拟接口。浅深色、键盘、窄窗口、大字体、长列表与系统栏遮挡需在模拟器及真机复核 |

## CI 与发布

`CI` 工作流在 macOS 与 Windows 上运行前端构建和 Rust 测试，并在 Ubuntu 上运行鸿蒙行为测试与原生单元测试。`Android` 工作流（`.github/workflows/android.yml`）在 Ubuntu 上安装 JDK 17、Android 36 SDK、NDK、CMake 与 Rust Android 目标，构建 debug APK 并运行单元测试与 lint，上传 APK 与 lint 报告。

`Release` 工作流（`.github/workflows/release.yml`）：

- `workflow_dispatch`：构建 macOS dmg、Windows msi/exe 与 Android debug APK，作为 workflow artifact 上传，不创建 Release。
- `v*` 标签：构建后生成 `SHA256SUMS.txt`，创建带全部产物的草稿 Release；标签版本必须与根 `package.json` 一致。
- 构建不读取签名证书或账号凭证；macOS / Windows 产物未签名，Android 为 debug 签名。

HarmonyOS 构建依赖 DevEco Studio 的专有 SDK，不能直接在 GitHub 托管运行器上完成；需要 DevEco 的贡献者按上面的命令本地构建，或在自托管运行器上补充工作流。因此 HAP 不在自动构建范围内。

产物命名：

```
yopu-helper-<version>-macos-<arch>.dmg
yopu-helper-<version>-windows-<arch>.msi
yopu-helper-<version>-windows-<arch>-setup.exe
yopu-helper-<version>-android-debug.apk
yopu-helper-<version>-harmonyos-unsigned.hap
```

签名材料、私钥、token 与本地 SDK 路径不得出现在仓库或 CI 日志中。

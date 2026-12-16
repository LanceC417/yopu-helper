# hdc 接入

[hdc](https://gitee.com/openharmony/developtools_hdc) 是 OpenHarmony 的设备连接工具，用来发现设备、执行 shell 命令和安装 HAP。本项目的四种宿主最终都要通过 hdc 或兼容客户端与目标设备通信。hdc 采用 Apache-2.0 许可。

## 协议事实

以下内容来自上游源码（`developtools_hdc`，提交 `fb114f4e`）与可运行的开源客户端，用来约束各端实现：

- 默认端口 TCP 8710；目标设备的无线调试页面可能显示其他端口，以设备显示为准。
- 帧头 11 字节：`HW` 魔数、协议版本 `0x01`、大端 `headSize` / `dataSize`；随后是 protobuf 风格的 `PayloadProtect`（`channelId`、`commandFlag`、`checkSum`、`vCode=0x09`）与 payload。
- 握手包含 6 个字段的 `SessionHandShake`。
- 主机鉴权使用 RSA-3072 PSS/SHA-512。主机自行生成密钥对，目标设备弹出系统授权框并保存主机公钥；不需要华为账号或 DevEco 的内置凭据。
- `install` 走 `CMD_APP_INIT` / `CMD_APP_CHECK` / `CMD_APP_BEGIN` / `CMD_APP_DATA` / `CMD_APP_FINISH`，最终在设备端调用 `bm install -p`。
- 每个命令使用独立 channel；文件发送与安装可以复用同一套通道逻辑。

## 桌面端

macOS / Windows 端把 hdc 作为子进程调用：

- 自动在 DevEco Studio、OpenHarmony SDK 的常见安装路径中查找 `hdc`；
- 支持 USB 与无线调试（`IP:端口`）；
- 安装使用 `hdc -t <target> install -r <path>`；
- hdc 不存在或执行失败时给出中文错误提示。

桌面端不打包 hdc 二进制，用户随 DevEco Studio 安装即可获得。

## Android

### 当前实现

Android 端采用与 HarmonyOS 端相同的 **进程内 Rust hdc 主机 + JNI 桥接**，不打包或执行外部 hdc 可执行文件：

- 复用 `apps/harmony/native/hdc_transport`（MIT 改编）与 `apps/harmony/native/hdc_bridge` 的校验/命令逻辑；
- `apps/android/app/src/main/cpp/CMakeLists.txt` 调用 Cargo 交叉编译 `aarch64-linux-android` 静态库，并由 `hdc/jni_bridge.cpp` 导出 hdc、签名与凭据解析 JNI 方法；
- Gradle `externalNativeBuild` 自动构建并打包 `libyoupu_hdc.so`（arm64-v8a）；Kotlin 侧 `NativeHdcClient` 通过 `System.loadLibrary("youpu_hdc")` 调用；
- 与 HarmonyOS 端一致：回环端口 `127.0.0.1:38710`，RSA 主机密钥存放在应用沙箱，只接受局域网私有 IPv4（10/8、172.16/12、192.168/16）、端口 1024–65535，HAP 必须位于 `filesDir` 沙箱内（`filesDir/hap`）；
- 连接先 `tconn` 再读取 `const.product.model` 并识别未授权提示；安装执行 `-t <target> install -r <hap>`，检查 `[Fail]` / `[ERROR]` 等失败标记。

### 备选方案（未采用）

- 交叉编译官方 hdc 主机并从 `nativeLibraryDir` 执行：需要自行处理 libuv/OpenSSL/lz4/securec 与 daemon 生命周期，且执行权限依赖未文档化约定，风险高于进程内库。
- 纯 Kotlin 重写协议：主机侧帧、鉴权、通道与安装状态机工作量大，且现有参考实现多为设备端 daemon，不能直接复制。

## HarmonyOS

### 硬约束

普通第三方 HarmonyOS 应用**不能执行随包附带的任意 ELF**：

- 公开 SDK 没有 exec/spawn/fork API；
- `childProcessManager.startNativeChildProcess` 只加载 `.so` 并调用导出入口，且不支持手机（错误 801）；
- `cliManager.execCmd` 需要 `EXEC_CLI_TOOL`（system_basic，需要签名 ACL）或 `EXEC_PUBLIC_CLI_TOOL`（仅 2in1）；
- `module.json5` 的 `executableBinaryPaths` 只在 PC/2in1 生效，且没有公开的启动 API。

因此桌面端“子进程 + stdio”的架构不能直接移植到手机。

### 首选路线：NAPI + Rust hdc 主机

已经有可运行的开源先例：QSStore（MIT）把 MIT 许可的 `muka_rust_hdc`（固定提交 `4a2d9c42`）适配为 HarmonyOS NAPI 原生库，在应用进程内启动 TCP 主机（如 `127.0.0.1:38710`），主机密钥保存在应用沙箱，暴露连接、UDID、安装等窄接口。AMCL（GPL-3.0）也使用同一客户端核心。

落地要点：

- 用 HarmonyOS NDK / CMake 把 Rust 核心编译为 staticlib，再链接进 NAPI 模块；
- 保留 MIT 许可证与上游版权声明；
- ArkTS 侧通过 async NAPI 调用 `connect(ip, port)`、`install(sandboxHapPath)`、`disconnect`；
- 安装前先把 HAP 复制到应用沙箱；
- 目标设备通常会弹出“允许/始终允许”授权框，需要等待用户确认；
- 目标设备的无线调试 daemon 通常一次只服务一个主机，安装完成后应释放连接；
- 长耗时安装在真机退到后台时可能需要 continuous task（`DATA_TRANSFER`），届时补 `KEEP_BACKGROUND_RUNNING` 权限与 `backgroundModes`。

### 备选路线：纯 ArkTS 协议客户端

API 26 已提供 `socket.TCPSocket` 与 `cryptoFramework` 的 RSA-3072 / PSS / SHA-512 能力，协议层可以纯 ArkTS 实现。但目前没有发现可参考的 ArkTS 主机实现，全部状态机都要新写，大文件传输性能也未验证，因此不作为第一版路线。

### 当前实现

`apps/harmony` 已接入进程内原生 hdc 主机，不再依赖外部可执行文件：

- `apps/harmony/native/hdc_transport/`：由 Muka Rust HDC（MIT）改编的传输库，保留 `LICENSE.upstream` 与 `README.md` 说明改动；
- `apps/harmony/native/hdc_bridge/`：Rust staticlib，暴露 hdc 连接 / 安装 / 断开的窄 FFI，以及移动端共享的签名核心、PKCS#12 解析、Profile 有效期解析与 Service Account PS256 JWT FFI；
- `apps/harmony/entry/src/main/cpp/`：CMake 构建 `libyoupu_hdc.so`（链入 Rust staticlib），通过 NAPI 异步 worker 暴露 `connectHdc` / `installHap` / `disconnectHdc` 及签名 / 凭据解析接口；
- `apps/harmony/entry/src/main/ets/hdc/HdcTransport.ets`：ArkTS 侧封装，沙箱根目录为 `filesDir`，主机的 RSA 密钥落盘在应用沙箱；进程内主机监听 `127.0.0.1:38710`（占用时自动回退空闲端口）；
- `apps/harmony/entry/src/main/ets/hap/HapStore.ets`：先把选中的 HAP 复制到 `filesDir/hap/`，再进行校验与安装；
- `apps/harmony/entry/src/main/module.json5` 已启用 `ohos.arkui.UIMaterial.state`；界面使用 `Navigation` 标题栏 `GRADUAL_BLUR` 与 `HdsTabs` 悬浮 Dock 两套 API 26 沉浸光感写法。

安全约束：Rust 桥接只接受私有 IPv4（10/8、172.16/12、192.168/16）与 1024–65535 端口；HAP 必须位于应用沙箱内且扩展名为 `.hap`；安装命令超时 300 秒；所有命令串行执行，异常与 panic 转成错误返回 ArkTS，不向界面伪造成功。

## 开源参考与许可

| 项目 | 语言 | 许可 | 用途 |
| --- | --- | --- | --- |
| [developtools_hdc](https://gitee.com/openharmony/developtools_hdc) | C++ | Apache-2.0 | 官方协议与主机实现 |
| [muka_rust_hdc](https://github.com/Attect/muka_rust_hdc) | Rust | MIT | 可嵌入的 TCP 主机核心 |
| [QSStore](https://github.com/thx853068675-dev/QSStore) | Rust + ArkTS | MIT | HarmonyOS NAPI 集成先例 |
| [AMCL](https://github.com/LZZLHY/amcl) | C++ / Rust / ArkTS | GPL-3.0 | NAPI + 授权等待流程先例 |
| [hdc-on-android](https://github.com/lmxxf/hdc-on-android) | C++ / CMake | Apache-2.0 | Android 交叉编译宏与源码清单 |
| [hdc-remote-kit](https://github.com/yabi-zzh/hdc-remote-kit) | Go | Apache-2.0 | 帧与鉴权流程的独立实现参考 |
| HOA / Harmoid | Kotlin | 无许可证 | 仅作协议阅读，**不得复制** |

## 通用注意事项

- 目标设备必须开启开发者模式与无线调试，并允许宿主连接；完全无人值守的安装在系统层面不成立。
- HAP 文件可能没有标准 MIME 类型；移动端选择文件后按扩展名与 ZIP 内容校验，并复制到应用沙箱目录再交给传输层。
- 长耗时安装应放在前台服务或等价机制中，避免应用退到后台被系统杀死。
- hdc 采用 Apache-2.0；如内置或修改其代码，发布时需附带对应源代码、许可证与构建说明。

## 验证状态

- HarmonyOS：HAP 已在本机用 DevEco 26.0.1 构建、签名并安装到 HarmonyOS 真机；已验证启动页、沉浸光感与渐变模糊、设置页、滚动布局与原生 hdc 校验/连接失败路径（`libyoupu_hdc.so` 正常加载并被调用）。尚未用第二台目标鸿蒙设备完成真实授权与 HAP 安装，这是下一步需要借设备验证的里程碑。
- Android：debug APK 已在本机构建通过，包内已包含 `lib/arm64-v8a/libyoupu_hdc.so` 并导出 JNI 符号；JVM 单元测试与 lint 通过。尚未在真实 Android 16 设备上验证运行时加载与连接/安装路径。
- 端到端安装（目标设备授权弹窗 + 大文件传输 + `bm install` 结果）仍待第二台目标设备验证。

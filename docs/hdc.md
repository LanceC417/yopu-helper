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

- 复用 `apps/harmony/native/hdc_transport`（MIT 改编）与 `apps/harmony/native/hdc_bridge` 的校验/命令逻辑；
- `apps/android/app/src/main/cpp/CMakeLists.txt` 调用 Cargo 交叉编译 `aarch64-linux-android` 静态库，并由 `hdc/jni_bridge.cpp` 导出 hdc、签名与凭据解析 JNI 方法；
- Gradle `externalNativeBuild` 自动构建并打包 `libyopu_hdc.so`（arm64-v8a）；Kotlin 侧 `NativeHdcClient` 通过 `System.loadLibrary("yopu_hdc")` 调用；
- 与 HarmonyOS 端一致：回环端口 `127.0.0.1:38710`，RSA 主机密钥存放在应用沙箱，只接受局域网私有 IPv4（10/8、172.16/12、192.168/16）、端口 1024–65535，HAP 必须位于 `filesDir` 沙箱内（`filesDir/hap`）；
- 连接先 `tconn` 再读取 `const.product.model` 并识别未授权提示；安装执行 `-t <target> install -r <hap>`，检查 `[Fail]` / `[ERROR]` 等失败标记。

## HarmonyOS

### 硬约束

普通第三方 HarmonyOS 应用**不能执行随包附带的任意 ELF**：

- 公开 SDK 没有 exec/spawn/fork API；
- `childProcessManager.startNativeChildProcess` 只加载 `.so` 并调用导出入口，且不支持手机（错误 801）；
- `cliManager.execCmd` 需要 `EXEC_CLI_TOOL`（system_basic，需要签名 ACL）或 `EXEC_PUBLIC_CLI_TOOL`（仅 2in1）；
- `module.json5` 的 `executableBinaryPaths` 只在 PC/2in1 生效，且没有公开的启动 API。

因此桌面端“子进程 + stdio”的架构不能直接移植到手机。

### 当前实现

`apps/harmony` 已接入进程内原生 hdc 主机，不再依赖外部可执行文件：

- `apps/harmony/native/hdc_transport/`：由 Muka Rust HDC（MIT）改编的传输库，保留 `LICENSE.upstream` 与 `README.md` 说明改动；
- `apps/harmony/native/hdc_bridge/`：Rust staticlib，暴露 hdc 连接 / 安装 / 断开的窄 FFI，以及移动端共享的签名核心、PKCS#12 解析、Profile 有效期解析与 Service Account PS256 JWT FFI；
- `apps/harmony/entry/src/main/cpp/`：CMake 构建 `libyopu_hdc.so`（链入 Rust staticlib），通过 NAPI 异步 worker 暴露 `connectHdc` / `installHap` / `disconnectHdc` 及签名 / 凭据解析接口；
- `apps/harmony/entry/src/main/ets/hdc/HdcTransport.ets`：ArkTS 侧封装，沙箱根目录为 `filesDir`，主机的 RSA 密钥落盘在应用沙箱；进程内主机监听 `127.0.0.1:38710`（占用时自动回退空闲端口）；
- `apps/harmony/entry/src/main/ets/hap/HapStore.ets`：先把选中的 HAP 复制到 `filesDir/hap/`，再进行校验与安装。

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

双机测试需覆盖首次授权、大文件传输以及目标设备的 `bm install` 结果，进度见[路线图](../ROADMAP.md)。

# 架构

## 问题

鸿蒙设备要安装未上架的 HAP，官方路径是 DevEco Studio 自动签名 + hdc 调试安装。对普通用户来说，这条链路要求一台装有开发工具的电脑，步骤多、概念多。

有谱助手把“工具”从电脑里拿出来，放进用户手上已有的设备：

> 一台宿主设备负责发现目标、签名、安装；目标设备只需要打开开发者模式和无线调试。

这解决的是“给**其他**鸿蒙设备安装”的问题。设备无法在没有任何外部工具的情况下给自己安装应用，所以本项目不做自安装。

## 四种宿主

```mermaid
flowchart LR
    subgraph Hosts[宿主设备]
        Mac[macOS<br/>Tauri]
        Win[Windows<br/>Tauri]
        Android[Android 16+<br/>Kotlin + Compose]
        Harmony[HarmonyOS 7+<br/>ArkTS]
    end

    subgraph Target[目标 HarmonyOS 设备]
        Daemon[hdc daemon<br/>无线调试 8710]
        Installer[系统安装器]
    end

    Mac -->|hdc over USB / TCP| Daemon
    Win -->|hdc over USB / TCP| Daemon
    Android -->|hdc over TCP| Daemon
    Harmony -->|hdc over TCP| Daemon
    Daemon --> Installer
```

| 宿主 | 实现 | hdc 接入方式 | 签名方式 |
| --- | --- | --- | --- |
| macOS | Tauri 2 + Vue 3 + Rust | 调用本机 hdc 子进程（可在设置中指定路径） | 子进程调用 hap-sign-tool |
| Windows | Tauri 2 + Vue 3 + Rust | 调用本机 hdc 子进程（可在设置中指定路径） | 子进程调用 hap-sign-tool |
| Android | Kotlin + Jetpack Compose | JNI + Rust hdc 核心，应用进程内 TCP，随 APK 打包 | 内置纯 Rust HAP v1/v2/v3 签名核心 |
| HarmonyOS | ArkTS 原生 | NAPI + Rust hdc 核心，应用进程内 TCP，随 HAP 打包 | 内置纯 Rust HAP v1/v2/v3 签名核心 |

移动端共用 `apps/harmony/native/hdc_transport`（MIT 改编的 hdc 传输库）与 `apps/harmony/native/hdc_bridge`（Rust 静态库：hdc FFI、P-256/ECDSA 签名、HAP v1/v2/v3 签名块、PKCS#12 解析、Profile 有效期解析、Service Account PS256 JWT），分别通过 NAPI 与 JNI 暴露给 ArkTS / Kotlin。详见 [hdc.md](hdc.md)。

## 统一流程

四端使用同一套状态机：

1. **连接目标**：发现设备，或输入 `IP:端口`；读取 UDID、型号、系统版本。
2. **准备签名**：选择 Service Account 或 OAuth 登录用户自己的华为开发者账号，注册目标 UDID，申请调试证书与 Profile；也可导入 DevEco 生成的本地签名材料离线签名。
3. **选择 HAP**：解析包名、版本、模块、设备类型与大小。
4. **签名安装**：用调试证书和 Profile 签名 HAP，通过 hdc 安装到目标设备。
5. **续期**：Profile 到期前提醒并重新申请（移动端还会提示并引导重新导入），避免已安装应用无法启动。

```mermaid
sequenceDiagram
    participant H as 宿主
    participant T as 目标设备
    participant A as 华为 AGC
    H->>T: hdc 连接 / 读取 UDID
    H->>A: Service Account JWT 或 OAuth 登录（用户账号）
    H->>A: 注册 UDID、申请调试证书与 Profile
    A-->>H: 证书 + Profile
    H->>H: 本地签名 HAP（v1/v2/v3）
    H->>T: hdc install
    T-->>H: 安装结果
```

## 签名边界

- 调试证书和 Profile 由**用户自己的**华为开发者账号申请，与目标设备 UDID 绑定；也可由用户导入自己在 DevEco 生成的本地材料。
- 证书、私钥、Profile 只存在宿主本地，不上传。
- 项目不内置、不共享任何维护者的 client_id、密钥或证书；OAuth / Service Account 凭据必须由使用者自行配置，或由项目以公开、中立的公共客户端方式提供。
- 四端统一支持 Service Account、OAuth（含 `refresh_token` 自动续期与可选 `client_secret`）以及官方 Connect API；移动端通过内置纯 Rust 签名核心完成 v1/v2/v3 签名，详见 [signing.md](signing.md)。

## 安全与隐私

- 登录在华为官方 OAuth 页面完成，工具不接触密码。
- token、client_secret 与 Service Account 私钥存系统安全存储（桌面端为系统钥匙串；移动端为 AssetStoreKit / Android Keystore 加密存储）。
- 日志默认脱敏：不输出 token、完整 UDID、证书内容。
- 目标设备必须由用户主动开启无线调试并授权宿主；工具不绕过系统确认。

## 非目标

- 不做“设备给自己安装”。
- 不绕过华为的实名、设备配额、证书数量与 Profile 有效期限制。
- 不分发华为专有二进制；hdc、hap-sign-tool 等开源工具按各自许可证使用。
- 不提供应用市场替代或盗版分发能力。

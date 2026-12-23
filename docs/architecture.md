# 架构

宿主负责连接、签名和安装。目标鸿蒙设备需启用开发者模式并授权连接。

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
| macOS | Tauri 2 + Vue 3 + Rust | 内置 Rust HDC，支持指定外部路径 | 在线使用内置 Rust 核心，离线导入使用 hap-sign-tool |
| Windows | Tauri 2 + Vue 3 + Rust | 内置 Rust HDC，支持指定外部路径 | 在线使用内置 Rust 核心，离线导入使用 hap-sign-tool |
| Android | Kotlin + Jetpack Compose | JNI + Rust hdc 核心，应用进程内 TCP，随 APK 打包 | 内置纯 Rust HAP v1/v2/v3 签名核心 |
| HarmonyOS | ArkTS 原生 | NAPI + Rust hdc 核心，应用进程内 TCP，随 HAP 打包 | 内置纯 Rust HAP v1/v2/v3 签名核心 |

四端共用 `apps/harmony/native/hdc_transport`（MIT 改编的 hdc 传输库）与 `apps/harmony/native/hdc_bridge`（Rust 静态库：hdc FFI、P-256/ECDSA 签名、HAP v1/v2/v3 签名块、PKCS#12 解析、Profile 有效期解析、Service Account PS256 JWT），桌面直接使用 Rust，移动端分别通过 NAPI 与 JNI 暴露给 ArkTS / Kotlin。详见 [hdc.md](hdc.md)。

## 统一流程

下图以需要在线签名的情况为例。保留原签名或使用手动导入的材料时无需申请新材料。

1. 登录个人华为账号，已有会话时自动检查有效期。
2. 连接目标并确认设备。选择并解析 HAP，保留原始包名。
3. 点击安装。助手检查原签名，适用时直接交由设备校验。
4. 需要在线签名时，确认唯一团队，默认按包名和设备申请材料。平台 OAuth 还要查询对应应用。签名安装成功后记录续签信息。
5. 续签时核对原应用、账号和设备，重新申请 Profile 并安装，比较到期时间。

```mermaid
sequenceDiagram
    participant H as 宿主
    participant T as 目标设备
    participant A as 华为 AGC
    H->>A: 个人华为账号登录
    H->>T: hdc 连接 / 读取 UDID
    H->>H: 解析 HAP 并检查原签名
    H->>A: 查询团队，平台 OAuth 另查应用 ID
    H->>A: 注册 UDID、申请调试证书与 Profile
    A-->>H: 证书 + Profile
    H->>H: 本地签名 HAP（v1/v2/v3）
    H->>T: hdc install
    T-->>H: 安装结果
```

## 安全与隐私

- 默认使用开发工具通道 1007，可切换至平台 OAuth。旧服务账号和本地材料均不能替代登录。OAuth 登录在华为页面完成，工具不接触用户密码。
- 桌面端使用系统钥匙串，Android 使用 Keystore 加密，HarmonyOS 使用 AssetStoreKit。签名私钥留在宿主。
- 账号恢复与材料校验分别进行。恢复失败时暂停签名安装，防止跨账号使用旧材料。详细规则见[签名说明](signing.md)。
- 日志默认脱敏：不输出 token、完整 UDID、证书内容。
- 目标设备必须由用户主动开启无线调试并授权宿主；工具不绕过系统确认。

## 非目标

- 不做“设备给自己安装”。
- 不绕过华为的实名、设备配额、证书数量与 Profile 有效期限制。
- 不分发华为专有二进制；hdc、hap-sign-tool 等开源工具按各自许可证使用。
- 不提供应用市场替代或盗版分发能力。

# 签名

## 为什么需要签名

HarmonyOS 安装 HAP 时会校验签名与 Profile。调试安装要求 Profile 绑定目标设备 UDID，并由华为信任链签发。用普通自签证书替代调试 Profile 通常无法通过系统校验；本项目不提供绕过签名校验的能力。

## 调试签名的组成

一次可安装的调试签名通常包含：

| 材料 | 说明 |
| --- | --- |
| 私钥 | 本地生成，保存在宿主应用数据目录，不上传 |
| 调试证书 `.cer` | 用本地 CSR 向华为 AGC 申请 |
| 调试 Profile `.p7b` | 绑定证书、包名与目标设备 UDID，含有效期 |
| 签名后的 HAP | 桌面端由 hap-sign-tool 签名；移动端由内置 Rust 签名核心签名 |

签名块格式、摘要算法与 Profile 字段以 OpenHarmony `hapsigner` / `hap-sign-tool` 的实现为准。桌面端调用官方开源工具；移动端内置纯 Rust 实现的 HAP v1 / v2 / v3 签名核心（无 JRE / OpenSSL 依赖），产物已通过官方 `hap-sign-tool verify-app` 校验。

## 有效期：14 天、1 年，还是 180 天

华为 AGC 官方文档（2026-10 更新）明确的是**调试证书**有效期：

- **未实名**开发者：**14 天**
- 完成**实名认证**：**1 年**

调试证书不能续期；证书过期会使已签发的 Profile 失效，需要重新申请证书与 Profile。

关于“实名后调试 Profile 180 天”的说法，目前**没有找到官方文档依据**，可能与其他有效期规则混淆。调试 Profile 的到期时间应以 AGC 接口返回的 `expireTime`（以及 Profile 内的 `validity.not-after`）为准。本项目在接口未返回到期时间时按 14 天保守估计，避免高估有效期导致应用到期后无法启动。

注册账号只是获得申请调试签名的资格，实名认证才决定 14 天还是 1 年。设备注册数量、调试证书数量同样受账号配额限制。

Profile 过期后，已安装应用将无法启动；需要重新申请 Profile，重新签名并安装。

### 到期提醒

四端使用同一套续期判断：

- 实名账号（`verified = true`）：到期前 **7 天**开始提醒；
- 未实名账号或导入的本地材料（`verified = false`）：到期前 **3 天**开始提醒；
- 已过期：提示必须续签后重新签名安装。

桌面端在向导与设置中显示 Profile 到期日和提醒；Android / HarmonyOS 端在首页顶部显示续期提醒条，并在设置页显示状态。在线材料可直接点击续签重新申请 Profile；导入的本地材料会引导到设置中重新导入新的 `.p7b`。

## AGC 官方接口与配额

调试签名链路使用华为 AGC 官方 Connect API（基础地址 `https://connect-api.cloud.huawei.com/api`）：

| 步骤 | 接口 |
| --- | --- |
| 转换 / 获取令牌（OAuth） | `POST https://oauth-login.cloud.huawei.com/oauth2/v3/token` |
| 注册设备 | `POST /publish/v2/device` |
| 分页查询设备 ID | `GET /publish/v2/device/list` |
| 申请调试证书 | `POST /publish/v3/cert` |
| 申请调试 Profile | `POST /publish/v3/provision` |

实现要点：

- 设备注册重复时（错误码 `204144772`）按成功处理，再通过设备列表查出 `id`。
- 证书申请提交本地生成的 CSR（统一为 `NEW CERTIFICATE REQUEST` 头），从响应下载 `certDownloadUrl`。
- Profile 申请绑定证书 ID、`appId` 与设备 ID 列表，从响应下载 `provisionDownloadUrl`；到期时间优先取 `expireTime`，缺失时解析 `.p7b` 内的有效期，再缺失时按 14 天保守估计。
- 官方响应信封为 `{"ret":{"code":0,"msg":"..."}}`，部分旧接口为 `code/message`；401 视为登录过期，403 且无业务错误码时提示可能是网络区域或权限限制。
- 常见错误码：`204144765` 证书配额已满、`204144764` 设备配额已满、`204144776` 未注册调试设备。

> 上述接口路径、字段与错误码已按官方文档在四端统一实现，但尚未用真实华为开发者账号逐项验证，首次真机测试时如遇字段差异需要按实际响应调整。

已知配额限制：

- 每个账号最多 3 张调试证书
- 每个账号最多 100 台注册设备
- 每个应用最多 100 个 Profile
- 每个调试 Profile 最多绑定 100 台设备
- 证书不能续期；到期前需要新证书 + 新 Profile，并重新签名

UDID 可在目标设备开启开发者模式与 USB 调试后，通过宿主端的 hdc 执行 `hdc shell bm get --udid` 获取；多设备时先 `hdc list targets`，再用 `hdc -t <key> shell bm get --udid`。移动端通过内置 hdc 传输层读取 UDID。

## 认证方式

四端均支持两种认证方式，可在设置页切换。

### Service Account（推荐）

用户在华为开发者联盟创建服务账号并下载私有密钥 JSON（含 `key_id`、`private_key`、`sub_account`、可选 `token_uri`），同时填写 AGC 项目应用 `appId`。应用本地用私钥签发 PS256 JWT（有效期 1 小时），作为 `Authorization: Bearer <JWT>` 调用 Connect API。私钥 JSON 存入系统安全存储，绝不上传。

### OAuth 授权码（兼容旧配置）

用户在系统浏览器完成华为 OAuth 登录，工具不接触密码。登录后保存 `access_token` 与 `refresh_token`：

- `access_token` 到期前 120 秒内或已过期时，自动用 `refresh_token` 换取新令牌；响应未返回新的 `refresh_token` 时沿用旧值。
- 如 OAuth 应用配置了 `client_secret`，换取与续期令牌时会一并提交；secret 只存系统安全存储。
- 桌面端支持环境变量 `YOUPU_OAUTH_CLIENT_ID`、`YOUPU_OAUTH_REDIRECT_URI`、`YOUPU_OAUTH_CLIENT_SECRET`，优先级高于应用内设置（Service Account 凭据通过设置页导入）。
- 桌面端默认监听 `http://127.0.0.1:17840/callback` 本机回环回调，授权后自动换取 token；非回环 `https://` 回调退回手动粘贴授权码。
- 移动端同样支持浏览器授权、回环回调与手动粘贴授权码兜底。

无论哪种方式，都**不得读取或复用 DevEco Studio 内置的 client_id/secret**；这既涉及账号安全，也可能违反华为条款。开源发行版不内置任何维护者凭证。

## 自动化流程（已实现）

1. 在设置中选择 Service Account 或 OAuth 并完成配置；也可导入本地签名材料直接离线签名。
2. 通过 hdc 读取目标设备 UDID。
3. 在用户账号下注册该 UDID。
4. 本地生成密钥对与 CSR。
5. 向 AGC 申请调试证书。
6. 按包名 + UDID 申请调试 Profile。
7. 本地签名 HAP（桌面端调用 hap-sign-tool，移动端调用内置 Rust 签名核心）。
8. 通过 hdc 安装到目标设备。
9. 记录到期时间，到期前提醒续期。

## 当前状态与边界

- 桌面端、HarmonyOS 宿主与 Android 宿主均已具备 Service Account、系统浏览器 OAuth 登录（含 refresh_token 自动续期与可选 client_secret）、本机回环自动回调与手动粘贴兜底。
- 手机端已提供 Profile 到期提醒与续签引导；桌面端沿用 Profile 到期提醒。
- 导入本地签名材料（降级路径）已在三端实现，详见下文。
- OAuth / API client 凭证与 Service Account 私钥必须由使用者自行配置。开源项目不内置、不共享维护者的 client_id、secret 或证书。
- 工具不会从 DevEco Studio 提取账号凭证、client_id 或私钥。
- 无法绕过：实名状态、设备/证书配额、证书与 Profile 有效期、华为对中国大陆 IP 的限制。
- 移动端支持两种安装方式：登录或导入材料后「签名并安装」（自动申请/复用调试证书与 Profile，或直接使用导入材料并在本地签名后安装），或「直接安装已签名 HAP」。

## 移动端签名

桌面端调用 `hap-sign-tool.jar`；移动端没有 JRE，因此签名核心以纯 Rust 实现并编译进内置 hdc 动态库，通过 NAPI / JNI 暴露给 ArkTS / Kotlin：

- P-256 密钥对与 CSR 生成、ECDSA-SHA256 签名。
- HAP v1 签名：ZIP EOCD 解析与旧签名块剥离、1 MiB 分块摘要、`unsignedHapDigest` 小端编码、PKCS#7/CMS SignedData 构造、Profile 块（`0x20000002`）与签名方案块（`0x20000000`）及尾部签名块。
- HAP v2 / v3 代码签名：按 `compatibleVersion` 选择 v3（`<hap sign block>` 尾部）或 v2（`HAP Sig Block 42`）；生成 fs-verity Merkle 树、PageInfoExtension、`HapInfoSegment`、原生库段（`.an` / `libs/*`），写入签名属性块（`0x20000003` 内的代码签名子块 `0x30000001`）、Profile 块（`0x20000002`）与签名方案块（`0x20000000`，含摘要对与 CMS）；重写 ZIP 条目并做 4K 对齐与 `.pages.info` 位图，同时按规则重算摘要并生成新的 EOCD。
- 产物已用官方 `hap-sign-tool verify-app` 校验通过（v1、v2、v3、混合 deflate/stored 原生库、极小 HAP 与对已有 v3 包重签等场景）。
- 已知限制：仅支持 P-256 / ECDSA；不支持 ZIP64 HAP；未实现 `pluginId` 相关字段。遇到上述 HAP 时请改用桌面端 hap-sign-tool。

**材料缓存与复用**

- 私钥、CSR、调试证书、调试 Profile 保存在宿主应用私有目录 `signing/`，签名产物写入 `signed/`。
- 当目标 UDID、包名一致且 Profile 未过期（且来源为在线申请）时复用已有材料；证书仍有效但 Profile 申请失败时，会重新生成密钥并申请证书后重试一次。
- 调试 Profile 到期时间以 AGC 返回值为准；缺失时优先解析 Profile 文件，再按 14 天保守估计。

**本地材料导入（降级路径，已实现）**

当登录或 AGC 接口不可用，或想离线复用 DevEco Studio 生成的调试签名时，可导入本地材料：

- 先用 DevEco Studio 完成一次自动签名，得到 `.p12`、`.p7b`（桌面端还需要 `.cer` 与 keyAlias）。
- 桌面端在设置「导入签名材料（降级）」中选择 `p12`、`cer`、`p7b`，填写 keyAlias 与口令后导入。桌面端由官方 `hap-sign-tool` 签名，因此仍需要证书文件与别名。
- Android / HarmonyOS 在设置「导入签名材料（降级路径）」中选择 `.p12` 与 `.p7b` 并填写 p12 口令；原生 Rust 解析 PKCS#12（支持 PBES2 / PBKDF2 / AES-CBC 及未加密 keyBag/certBag）导出私钥与证书，之后离线签名。
- 导入成功后自动解析 Profile 到期时间；到期前按未实名为 3 天阈值提醒。Profile 过期后需要重新导入新的 `.p7b`。
- 桌面端口令存入系统钥匙串；移动端只在本机解析 p12，不保存明文口令。

**凭证安全存储**

- 桌面端：OAuth token、client_secret、Service Account JSON、导入材料口令存入系统钥匙串（macOS Keychain / Windows 凭据管理器 / Linux Secret Service）。
- HarmonyOS：OAuth token、client_secret、Service Account JSON 存入 AssetStoreKit（`DEVICE_FIRST_UNLOCKED`）。
- Android：OAuth token、client_secret、Service Account JSON 使用 Android Keystore AES-GCM 加密后存入应用私有 SharedPreferences。

**仍需真机验证**

- 华为 OAuth 登录、Service Account 调用与 AGC 调试设备/证书/Profile 申请链路需使用真实账号在手机上验证（构建与本地签名校验已完成）。
- HarmonyOS 7 / Android 16 上的安装策略与 v2/v3 签名接受情况需真机确认；Android 宿主运行时与端到端安装尚未在真实 Android 设备验证。
- Windows 桌面端尚未做运行时验证。

## 安全要求

- 私钥只在本地生成和保存；证书、Profile 不离开宿主设备。
- OAuth token、client_secret、Service Account 私钥存系统安全存储（桌面端钥匙串 / HarmonyOS AssetStoreKit / Android Keystore），不写明文日志。
- 日志中的 UDID、token、证书内容必须脱敏。
- 不要把自己的调试证书或 Profile 分享给他人：它们绑定你的账号与设备。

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
| 签名后的 HAP | 四端在线流程使用内置 Rust 核心，桌面离线导入使用 hap-sign-tool |

## 有效期与提醒

调试证书和 Profile 各有有效期。证书到期后需要重新申请证书及 Profile，再签名安装。设备与证书配额以开发者账号控制台为准。

- 在线下载和本地导入都解析 Profile 的 `validity.not-after`。解析失败、缺少时间或已过期时保留旧材料。
- 移动端在线申请同时收到 `expireTime` 时，采用两者中较早的时间。桌面端使用 Profile 解析值。
- 提醒按当前生效材料计算。仅当可信来源明确已实名时才按到期前 7 天提醒。当前各端都使用到期前 3 天的提醒阈值。`verified=false` 表示没有可信的实名状态来源，无法据此判断账号是否实名。

## 认证方式

四端默认内置开发工具标识 `1007`。用户在华为页面授权后，助手根据当前团队、包名、开发证书与目标设备申请调试 Profile，无需预先关联市场应用。续签会重新申请 Profile。未关联签发可能改变 `appIdentifier`，不能保证覆盖安装或保留数据。详见[登录通道和验收步骤](huawei-access.md)。下文介绍可选的平台 OAuth。

### 华为账号登录

维护者需先确认[平台 OAuth 授权](https://developer.huawei.com/consumer/en/doc/appgallery-connect-guides/agcapi-getstarted-0000001111845114/)、回调地址、应用查询及[调试 Profile 申请](https://developer.huawei.com/consumer/en/doc/app/agc-help-provision-api-apply-provision-0000002271000689/)权限。客户端请求 AGC 的 `publish` 和 `develop` 授权范围。默认仓库未配置获批的客户端，真实账号尚待联调。

**待验证的接口组合**　[鸿蒙包名查询](https://developer.huawei.com/consumer/cn/doc/app/agc-help-publish-api-appid-list-0000002271000617/)列出服务账号和 API 客户端，支持类型 7。[通用查询文档](https://developer.huawei.com/consumer/en/doc/appgallery-connect-references/agcapi-appid-list-0000001111845086/)列出 OAuth 请求头，但没有列出类型 7。需向华为确认平台 OAuth 是否可查鸿蒙应用，以及相应的设备、证书和 Profile 权限。查询失败时停止申请，不自动切换账号。

桌面与 Android 构建可读取 `YOPU_OAUTH_CLIENT_ID`，鸿蒙通过 `entry/src/main/resources/base/element/string.json` 的 `oauth_client_id` 设置公开标识。禁止将客户端密钥或服务账号私钥打入安装包。

### 个人登录与旧材料

四端安装和续签均要求有效的个人华为账号会话。旧版服务账号相关代码用于兼容历史配置，不能代替个人登录。导入 DevEco 材料只改变签名来源。

### OAuth 回调与令牌

用户在系统浏览器完成华为 OAuth 登录，工具不接触密码。登录后保存 `access_token` 与 `refresh_token`：

- `access_token` 到期前 120 秒内或已过期时，自动用 `refresh_token` 换取新令牌；响应未返回新的 `refresh_token` 时沿用旧值。
- 如 OAuth 应用配置了 `client_secret`，换取与续期令牌时会一并提交；secret 只存系统安全存储。
- 桌面端支持环境变量 `YOPU_OAUTH_CLIENT_ID`、`YOPU_OAUTH_REDIRECT_URI`、`YOPU_OAUTH_CLIENT_SECRET`，优先级高于应用内设置（Service Account 凭据通过设置页导入）。
- 桌面端默认监听 `http://127.0.0.1:17840/callback` 本机回环回调，授权后自动换取 token；非回环 `https://` 回调退回手动粘贴授权码。
- 移动端同样支持浏览器授权、回环回调与手动粘贴授权码兜底。

## 安装前检查

登录后从 HAP 读取签名信息和包名。调试包检查生效时间、到期时间和目标设备，发布包保留原签名交给目标系统核验。未签名或调试授权过期、设备不匹配的包进入签名流程。无法识别的签名会提示错误。续签明确要求重新申请，不复用原包签名。

## 平台 OAuth 自动化申请流程

1. 读取 HAP 包名，通过内置 HDC 读取目标设备 UDID。
2. OAuth 模式查询团队，按包名筛选 HarmonyOS 应用。如果返回的是显示名，再查应用详情核对团队、应用 ID 和包名。团队或应用不唯一时停止。
3. 检查已有签名材料。需要申请时注册或查询设备、复用证书或在本机生成密钥和 CSR 申请证书。
4. 用设备 ID、证书 ID 和应用 ID 申请调试 Profile，校验材料并在宿主本机签名。
5. 安装成功后保存记录。续签会重新请求 Profile，签发时间未延长时给出提示。

## AGC 官方接口与配额

调试签名链路使用华为 AGC 官方 Connect API（基础地址 `https://connect-api.cloud.huawei.com/api`）：

| 步骤 | 接口 |
| --- | --- |
| 转换 / 获取令牌（OAuth） | `POST https://oauth-login.cloud.huawei.com/oauth2/v3/token` |
| OAuth 查询团队 | `GET /ups/user-permission-service/v1/user-team-list` |
| 按包名查询应用 | `GET /publish/v2/appid-list?packageName=…&packageTypes=7` |
| 核对应用归属 | `GET /cds/app-distirbution/v1/all/app-brief-info/list?appId=…` |
| 注册设备 | `POST /publish/v2/device` |
| 分页查询设备 ID | `GET /publish/v2/device/list` |
| 申请调试证书 | `POST /publish/v3/cert` |
| 申请调试 Profile | `POST /publish/v3/provision` |

实现要点：

- 设备注册重复时（错误码 `204144772`）按成功处理，再通过设备列表查出 `id`。
- 证书申请提交本地生成的 CSR（统一为 `NEW CERTIFICATE REQUEST` 头），从响应下载 `certDownloadUrl`。
- Profile 申请提交证书 ID、`appId` 与设备 ID 列表，从 `provisionDownloadUrl` 下载材料。
- 官方响应信封为 `{"ret":{"code":0,"msg":"..."}}`，部分旧接口为 `code/message`；401 视为登录过期，403 且无业务错误码时提示可能是网络区域或权限限制。
- 常见错误码：`204144765` 证书配额已满、`204144764` 设备配额已满、`204144776` 未注册调试设备。

以上为客户端使用的字段和错误处理，仍需使用获授权的真实项目验证。OAuth 登录后也需要项目的 Connect API 权限。

遇到网络异常、权限不足、限额或响应解析失败时保留旧材料。仅当接口明确指出复用的证书无效时，才生成候选密钥并申请新证书，重试一次 Profile 申请。

UDID 可在目标设备开启开发者模式与 USB 调试后，通过宿主端的 hdc 执行 `hdc shell bm get --udid` 获取；多设备时先 `hdc list targets`，再用 `hdc -t <key> shell bm get --udid`。移动端通过内置 hdc 传输层读取 UDID。

## 本地材料导入

- 先用 DevEco Studio 完成一次自动签名，得到 `.p12`、`.p7b`（桌面端还需要 `.cer` 与 keyAlias）。
- 桌面端在设置「导入签名材料（降级）」中选择 `p12`、`cer`、`p7b`，填写 keyAlias 与口令后导入。桌面端由官方 `hap-sign-tool` 签名，因此仍需要证书文件与别名。
- Android / HarmonyOS 在设置「导入签名材料（降级路径）」中选择 `.p12` 与 `.p7b` 并填写 p12 口令；原生 Rust 解析 PKCS#12（支持 PBES2 / PBKDF2 / AES-CBC 及未加密 keyBag/certBag）导出私钥与证书，之后离线签名。

切换来源会保留另一来源的材料。桌面端导入口令保存在系统钥匙串，移动端在本机解析 PKCS#12。Profile 到期后需替换 `.p7b`。

## 材料校验与复用

- 在线缓存同时校验认证身份、认证方式、`appId`、包名、目标 UDID、证书、版本和有效期。切换账号或设备后重新核对。
- 移动端先写入独立目录并完成校验，随后切换当前版本。中途失败时保留原版本。签名结果单独输出，源 HAP 保持不变。
- 解析 Profile 时检查 CMS / PKCS#7 SignedData 结构和有效期。移动端签名前还会比对私钥导出的公钥与叶证书公钥。
- 重新签名时核对开发证书、包名和设备授权。原包安装前的本地检查仅用于选择安装方式，签发链和最终可安装性由目标系统校验。
- 安装包使用原始 `bundleName`。更改应用展示名不会改写包名。变更包名后需要重新申请 Profile。

## 内置签名

桌面在线签名和移动端签名共用 Rust 核心。移动端通过 NAPI / JNI 调用。

- P-256 密钥对与 CSR 生成、ECDSA-SHA256 签名。
- HAP v1 签名：ZIP EOCD 解析与旧签名块剥离、1 MiB 分块摘要、`unsignedHapDigest` 小端编码、PKCS#7/CMS SignedData 构造、Profile 块（`0x20000002`）与签名方案块（`0x20000000`）及尾部签名块。
- HAP v2 / v3 按 `compatibleVersion` 选择签名格式，生成 fs-verity Merkle 树及代码签名块，并重写 ZIP 对齐和摘要。
- 已知限制：仅支持 P-256 / ECDSA；不支持 ZIP64 HAP；未实现 `pluginId` 相关字段。上述 HAP 需要另行使用支持该格式的签名工具。

## 凭据存储

- 桌面端使用 macOS 钥匙串或 Windows 凭据管理器。
- Android 使用 Keystore 管理密钥，经 AES-GCM 加密后保存在应用私有存储中。
- HarmonyOS 将 OAuth 令牌、`client_secret`、Service Account JSON 和恢复日志写入 AssetStoreKit。

### 鸿蒙凭据恢复

一条物理记录的 `SECRET` 为 1–1024 字节。长值使用两代分片，先写入并核验新分片，再切换清单。单项逻辑值最多 32,768 字节，恢复日志最多 57,344 字节，均按 UTF-8 计数。单项旧值经 JSON 转义后超限时，元数据与原值分段编码，仍保存在受保护存储中。多项合并超限时拒绝提交并保留原状态。

启动时分页读取别名，核对清单后清理未引用的分片。恢复时核对绑定记录、实际凭据和事务日志。修改应用 ID 或认证方式前先处理遗留日志。无法确认归属时暂停使用相关凭据，见[鸿蒙旧账号恢复](usage.md#鸿蒙旧账号恢复)。

## 安全要求

- 私钥只在本地生成和保存；证书、Profile 不离开宿主设备。
- OAuth token、client_secret、Service Account 私钥存系统安全存储（桌面端钥匙串 / HarmonyOS AssetStoreKit / Android Keystore），不写明文日志。
- 日志中的 UDID、token、证书内容必须脱敏。
- 不要把自己的调试证书或 Profile 分享给他人：它们绑定你的账号与设备。

# 华为登录与未关联应用调试签发

四端默认使用实验性开发工具登录，内置 `1007`。华为页面可能显示 DevEco Studio，有谱助手会在本机保存用户授权，用于申请和续签调试签名。个人登录不可跳过。平台 OAuth 作为可选通道保留。尚未确认第三方共用标识的许可范围，也未完成真实账号联调。

## 公开资料能确认什么

| 对照 | 结论 |
| --- | --- |
| [Connect API 使用入门](https://developer.huawei.com/consumer/cn/doc/AppGallery-connect-Guides/agcapi-getstarted-0000001111845114/) | 平台类开发者需申请 OAuth 敏感 Scope。最终权限还受用户团队角色影响。 |
| [申请 Profile](https://developer.huawei.com/consumer/en/doc/app/agc-help-provision-api-apply-provision-0000002271000689/) | 公开的 `publish/v3/provision` 支持 OAuth，调试类型也要求应用 ID。只获批该 Scope 无法证明能给未登记的包签发。 |
| [DevEco 自动签名](https://developer.huawei.com/consumer/cn/doc/doccenter-deveco-studio/ide-signing-auto) | 支持未关联注册应用的调试签名。重新签发可能改变应用标识 `appIdentifier`。需要稳定标识的功能应使用关联签名。 |
| [官方 CLI 命令](https://developer.huawei.com/consumer/cn/doc/harmonyos-guides/ide-deveco-cli-options/) 与本机 `@deveco/deveco-cli` 1.3.0-stable | 支持浏览器登录、查询团队、生成工程签名材料。本机包中的实现走 IDE 测试签发，按次生成登录校验值。CLI 面向桌面，依赖开发工具链，无法直接覆盖移动端。 |
| [小白登录](https://github.com/likuai2010/auto-installer/blob/690bcba65db1716cfbdfed587f66f20151be1939/flutter/hap_installer/lib/hdc/loginhuawei.dart#L11-L71) 和 [会话与团队](https://github.com/likuai2010/auto-installer/blob/690bcba65db1716cfbdfed587f66f20151be1939/flutter/hap_installer/lib/hdc/EcoServices.dart#L154-L211) | 浏览器打开 DevEco 授权页，临时回调换取开发工具会话，获取用户访问令牌并查询团队。入口带固定应用标识和固定校验值，端口随机。其中的标识与下方本机 Studio 样本一致。公开仓库不能证明第三方授权条款或发布包使用了相同实现。 |
| [小白申请参数](https://github.com/likuai2010/auto-installer/blob/690bcba65db1716cfbdfed587f66f20151be1939/flutter/hap_installer/lib/hdc/EcoServices.dart#L239-L269) 和 [材料准备](https://github.com/likuai2010/auto-installer/blob/690bcba65db1716cfbdfed587f66f20151be1939/flutter/hap_installer/lib/hdc/EcoServices.dart#L315-L383) | 按包名、证书和设备申请 IDE 调试授权。未查到先查询目标应用 ID 的步骤。[早期桌面](https://github.com/likuai2010/auto-installer/blob/0927735a43b89f4adc006a98fb4c803de536357e/core/ecoService.js#L129-L141)、[Flutter](https://github.com/likuai2010/auto-installer/blob/24388dd86e6c3c7cab83fc27d3e6f4f9cb1b7801/flutter/hap_installer/lib/hdc/EcoServices.dart#L242-L259)、[鸿蒙分支](https://github.com/likuai2010/auto-installer/blob/874719b4c6ea5bdfd7cb88f6c643d3c33b2f6717/flutter/hap_installer/lib/hdc/EcoServices.dart#L198-L215)也有这一路径。 |

## 登录标识核对

此处的 `appid` 标识登录所用的开发工具。用户仍须在华为页面登录，调试签发还需要当前团队、证书和设备授权。它与 HAP 的包名、市场应用 ID 和 Profile 中的 `appIdentifier` 分属不同环节。

| 样本 | 登录标识 | 核对位置 |
| --- | --- | --- |
| 小白 `feature/new-ux`，提交 `690bcba` | `1007` | [登录页构造](https://github.com/likuai2010/auto-installer/blob/690bcba65db1716cfbdfed587f66f20151be1939/flutter/hap_installer/lib/hdc/loginhuawei.dart#L11-L12)与[临时凭据交换](https://github.com/likuai2010/auto-installer/blob/690bcba65db1716cfbdfed587f66f20151be1939/flutter/hap_installer/lib/hdc/EcoServices.dart#L154-L159)使用相同值。另核对了 master 的交换参数和两个 Flutter 分支的登录页。 |
| 本机 DevEco Studio 26.0.1 | `1007` | `plugins/harmony/lib/login-26.0.1.450.jar` 中的 `HiAiLoginService` 同时包含 `ARK_APP_ID` 常量与该值的登录 URL 模板。 |
| 本机 `@deveco/deveco-cli` 1.3.0-stable | `1009` | `dist/cli.js` 第 2 行定义 `APP_ID`，第 1273 行的登录和换票逻辑引用配置中的该值。 |

小白源码把 Studio 使用的标识直接带进浏览器登录流程，未要求用户申请独立 OAuth 客户端。这个观察能解释其客户端如何构造请求。华为公开文档明确要求申请的是 Connect API OAuth 敏感 Scope。未查到开发工具通道对第三方开放共用这些标识的说明，也未查到第三方必须另领一个数字标识的规定。不能由源码推断小白运营方有无另行取得许可、服务端放行条件，或推断有谱必须申请独立 IDE 标识。

## 向华为确认的两件事

1. **开发工具标识的适用范围**。优先确认是否允许第三方共用，以及能否以有谱身份在 macOS、Windows、Android、HarmonyOS 发行客户端，使用开发者个人授权、回环回调和未关联应用调试签发。尚未找到对第三方公开分配 IDE 标识的自助流程。若华为提供其他 SDK 或接口，应按获批协议调整适配层。不要把其他工具的标识、会话或签名私钥打进产品。
2. **公开 Connect API 能开放哪些接口**。按照上方使用入门的 OAuth 客户端章节，向 `agconnect@huawei.com` 提交官方 Scope 申请表。当前 OAuth 分支请求 `agc/develop` 和 `agc/publish`。官方表格中 publish 涉及 Android 发布等用途，需要确认鸿蒙包名查询、应用详情及团队查询的实际授权范围。若权限不足应停止，不能切换到另一身份继续。

### 沟通草稿（未发送）

**邮件主题**　[申请开通OAuth服务]-[公司名称]-[开发者账号]-[服务器应用ID]

华为开发者服务团队，您好！

我们在开发有谱助手，面向个人开发者在已授权的鸿蒙设备上测试其有权调试的应用。用户通过华为页面登录，选择应用并确认设备。密钥由宿主本地生成，客户端向华为申请调试证书和 Profile，使用本机密钥完成签名。

希望确认以下事项。

- 第三方工具能否使用未关联注册应用的调试签发能力，在账号所属团队内按包名、个人开发证书与用户选定的调试设备申请 Profile？是否有正式 SDK、开发工具客户端登记流程、支持地区和四端分发要求？
- 通过 Connect API OAuth 查询用户团队、鸿蒙应用与设备，申请调试证书和 Profile，需要哪些 Scope？是否支持鸿蒙应用类型 7、个人开发者团队以及不带应用 ID 的调试签发？
- 桌面与移动宿主是否可使用系统浏览器、本机回环回调和公共客户端登录？是否支持 PKCE？需要服务端换票时应采用哪种配置？重新签发时能否保持应用标识并支持保留数据的覆盖安装？

谢谢！

附件请使用官方页面提供的 `Connect API Scope Application Form.xlsx`，不附密钥或登录凭据。

## 有谱的配置和实现

| 平台 | 平台 OAuth | 实验性 IDE 通道 |
| --- | --- | --- |
| macOS / Windows | `YOPU_OAUTH_CLIENT_ID` | `YOPU_DEVECO_APP_ID` |
| Android | 构建环境 `YOPU_OAUTH_CLIENT_ID` | 构建环境 `YOPU_DEVECO_APP_ID` |
| HarmonyOS | [基础资源](../apps/harmony/entry/src/main/resources/base/element/string.json) 中的 `oauth_client_id` | 同文件的 `deveco_app_id` |

默认构建无需设置环境变量。桌面与 Android 需要覆盖标识时只设置其中一列。鸿蒙优先使用非空的 `oauth_client_id`。开发工具通道使用本机回调，默认端口为 `17840`，无需配置客户端密钥。已有的自定义设置可能覆盖内置值。

[共享适配器](../apps/harmony/native/hdc_bridge/src/deveco.rs) 只处理请求与响应，不直接联网。三套宿主使用自身的 HTTPS 客户端，阻止重定向。IDE 会话只在专用通道刷新，旧 OAuth 令牌不混用。首次登录经[本机回调](../apps/harmony/native/hdc_bridge/src/oauth_callback.rs)校验本次随机值、主机、站点和取消状态。首版仅处理中国大陆站点和唯一团队。接口按公开源码推导，平台支持情况和响应格式仍需联调。

IDE 流程按开发工具标识、用户身份和团队限制证书复用。Profile 另绑定包名和设备。同一用户重新登录后可续签原记录，操作中更换会话则停止。出站签发请求只含包名、证书、确认的单台设备、授权名称及适用的权限字段，不携带虚构的应用 ID。没有自动删证、注册市场应用或卸载重装的操作。暂未实现小白内置的受限权限清单，不能假定依赖这些权限的包可用。

## 验收顺序

1. 离线执行 `cargo test --locked --manifest-path apps/harmony/native/hdc_bridge/Cargo.toml --lib deveco`、同命令将过滤词改为 `ide_tests`，以及 `node scripts/harmony-signing-behavior-review.cjs`。回环测试需要本机监听权限。覆盖模拟登录、刷新、回调、签发请求和错误处理。
2. 选择对应构建，仅用有权测试的账号和未关联测试包。查看授权页的客户端名称和授权范围，确认取消、拒绝和过期后可恢复。切换团队或账号后旧票据不得继续使用。
3. 在同一宿主验证原签名安装、未关联包首次申请和再次签发。核对实际 Profile 的包名、开发证书、UDID、权限和期限。记录两次 `appIdentifier` 是否一致，检查覆盖安装、启动和测试数据是否保留。失败时保留旧安装。
4. 四端分别记录结果。只记录阶段、脱敏错误码和是否匹配。不要提交令牌、临时下载链接、完整标识、证书或私钥。

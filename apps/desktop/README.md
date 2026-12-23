# 桌面宿主端

macOS 和 Windows 使用 Tauri 2、Vue 3 和 Rust。默认使用内置 HDC 连接设备，在线申请的材料由内置 Rust 核心签名。导入旧版离线材料仍需外部签名工具。详见[构建指南](../../docs/build.md)和[使用说明](../../docs/usage.md)。

## 华为登录配置

默认使用[开发工具登录](../../docs/huawei-access.md)，内置 `1007`。如需替换可设置 `YOPU_DEVECO_APP_ID`。以下为可选的平台 OAuth 配置。打包时可通过 `YOPU_OAUTH_CLIENT_ID` 注入获批的公开客户端 ID。自定义配置见[签名说明](../../docs/signing.md)。以下环境变量也可在本机运行时设置。

```bash
export YOPU_OAUTH_CLIENT_ID="your-client-id"
export YOPU_OAUTH_REDIRECT_URI="http://127.0.0.1:17840/callback"
export YOPU_OAUTH_CLIENT_SECRET="optional-secret"
```

默认回调地址为 `http://127.0.0.1:17840/callback`。使用平台 OAuth 时请在华为开发者联盟的 OAuth 应用里登记同一个回调地址；点击登录后，浏览器授权完成会自动回跳到本机并换取 token，无需手动复制授权码。如果控制台只接受 `https://` 回调地址，填写该地址后应用会退回“手动粘贴授权码”的流程。设置页也提供“复制回调地址”按钮。

client_id 是公共标识而非秘密；任何 secret、私钥、证书都不要提交到仓库。环境变量优先级高于应用内设置。

每次安装和续签都需要可用的个人华为登录会话。服务账号、已有签名和导入材料均不能跳过登录。

## 风险提示

- 侧载安装绕过应用市场审核，只安装你信任来源的 HAP 包。
- 调试证书与 Profile 绑定你的华为账号，请勿分享给他人；账号下的设备与证书数量有上限。
- 华为可能调整 Connect API，导致在线申请功能暂时不可用；此时可导入 DevEco 本地签名材料作为降级路径。
- 使用本工具产生的任何后果由使用者自行承担，详见 GPL-3.0 许可证的无担保条款。

## 构建

在仓库根目录安装依赖后，使用 `npm run desktop:tauri -- dev` 开发调试。详见[桌面构建和打包](../../docs/build.md#桌面端)。

## 项目结构

```
src/                  Vue 3 前端（安装、我的应用与设置）
src-tauri/src/
  hdc.rs              设备发现 / UDID / 无线连接 / 安装（支持手动 hdc 路径）
  agc.rs              Service Account / OAuth + 官方 Connect API 接口层
  service_account.rs  PS256 Service Account JWT
  sign.rs             在线材料的内置签名与离线导入工具兼容
  hap.rs              HAP 包解析
  state.rs            会话状态、钥匙串存储、续期判断
  import_store.rs     本地导入材料的保存和切换
  online_store.rs     在线签名材料的保存和切换
  commands.rs         Tauri commands
  error.rs            统一错误类型
scripts/              图标生成脚本
```

## 许可证

GPL-3.0-only，见 [LICENSE](../../LICENSE) 与 [NOTICE](../../NOTICE)。

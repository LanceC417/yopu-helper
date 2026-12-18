# 有谱助手（yopu-helper）

[![CI](https://github.com/LanceC417/yopu-helper/actions/workflows/ci.yml/badge.svg)](https://github.com/LanceC417/yopu-helper/actions/workflows/ci.yml)
[![Release](https://github.com/LanceC417/yopu-helper/actions/workflows/release.yml/badge.svg)](https://github.com/LanceC417/yopu-helper/actions/workflows/release.yml)
[![License: GPL-3.0-only](https://img.shields.io/badge/license-GPL--3.0-only-blue.svg)](LICENSE)

把 HAP 包安装到**别的**鸿蒙设备：一台宿主设备负责发现目标、签名、安装，目标设备只需打开开发者模式与无线调试。

> **非官方声明**：本工具不是华为官方产品，与华为公司无关。HarmonyOS、华为等名称归其权利人所有；本工具仅在说明兼容性时提及。

## 选择宿主

| 平台 | 最低版本 | 安装包 | 开发说明 |
| --- | --- | --- | --- |
| macOS | 26.0 | `.dmg` | [桌面端](apps/desktop/README.md) |
| Windows | 10，需 WebView2 | `.msi` 或 `.exe` | [桌面端](apps/desktop/README.md) |
| Android | 16（API 36） | `.apk` | [Android](apps/android/README.md) |
| HarmonyOS | 7（API 26） | `.hap`，首次安装需签名和另一台设备 | [HarmonyOS](apps/harmony/README.md) |

首个公开测试版仍在准备中。可用安装包以 [GitHub Releases](https://github.com/LanceC417/yopu-helper/releases) 为准。

## 快速开始

1. 在首页选择可信的 `.hap`。桌面端也可以直接拖入。
2. 在目标设备开启开发者模式，连接 USB（桌面端）或无线调试，按提示允许连接。
3. 使用已获授权的版本登录华为账号，核对应用和目标设备后点击安装。助手按包名查询应用，申请调试签名并在本机签名。
4. 再次连接原设备，在「我的应用」中选择「一键续签」。桌面端请保留原路径下的安装包。

**当前限制**　仓库默认未配置华为平台 OAuth 客户端。自动申请需要平台授权，登录账号还需对该包名对应的 AGC 应用有权限。当前无法为任意第三方 HAP 自动申请签名。已有材料可[离线导入](docs/signing.md#本地材料导入)，移动端也能直接安装已签名的兼容包。

## 文档

- [安装与排错](docs/usage.md) · [账号、签名和续期](docs/signing.md)
- [系统要求](docs/versions.md) · [构建与测试](docs/build.md) · [架构](docs/architecture.md)
- [发布流程](docs/RELEASING.md) · [变更日志](CHANGELOG.md)

## 参与贡献

欢迎代码、文档、测试设备反馈与兼容性报告。先读 [CONTRIBUTING.md](CONTRIBUTING.md)、[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) 和 [ROADMAP.md](ROADMAP.md)。安全问题请按 [SECURITY.md](SECURITY.md) 私密报告。

## 许可证

GPL-3.0-only，见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)。第三方组件与许可证见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

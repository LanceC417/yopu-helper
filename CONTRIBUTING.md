# 贡献指南

感谢你愿意参与有谱助手。这个项目解决的是“把 HAP 装到另一台鸿蒙设备”这一条具体链路，欢迎代码、文档、测试设备反馈和兼容性报告。

## 先读这些

- [README](README.md)：项目定位与支持矩阵
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)：社区行为准则
- [SECURITY.md](SECURITY.md)：安全问题报告方式
- [docs/](docs/)：架构、构建、签名与使用说明

## 开发环境

桌面端：

```bash
npm install --prefix apps/desktop
npm run desktop:build
npm run desktop:tauri -- dev
```

Rust 检查与测试：

```bash
cargo check --manifest-path apps/desktop/src-tauri/Cargo.toml
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml
```

Android 与 HarmonyOS 端的工具链要求见 [docs/build.md](docs/build.md)。

## 分支与提交

- 从 `main` 切出功能分支，分支名建议 `feat/…`、`fix/…`、`docs/…`。
- 提交信息使用 Conventional Commits：`feat: …`、`fix: …`、`docs: …`、`refactor: …`、`test: …`、`chore: …`。
- 一个提交只做一件事；格式化、重命名等噪音改动尽量独立。
- 提交前运行与改动相关的构建和测试。

## Pull Request

- 说明“改了什么、为什么改、怎么验证的”。
- 涉及界面改动时附截图或录屏；涉及设备链路时注明机型、系统版本和 hdc 版本。
- 不要提交签名材料、账号 token、设备 UDID、私有日志或任何凭证。
- 新增依赖需说明用途与许可证，并确认与 GPL-3.0-only 兼容。

## 安全与隐私

- 证书、Profile、私钥、OAuth token、client secret 一律不得入库。
- 日志中不得出现完整 UDID、账号标识或 token；调试输出请脱敏。
- 发现安全问题请走私密报告渠道，不要公开开 issue。

## 文档语言

项目文档以中文为主，代码标识符、提交类型和对外协议字段使用英文。新增用户可见文案请保持中文、准确、可操作。

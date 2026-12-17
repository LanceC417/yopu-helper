# 发布流程

本项目通过 GitHub Releases 分发构建产物。发布前请逐项完成下面的检查。

## 版本号

遵循语义化版本：

- `0.x`：开发阶段，接口与安装流程可能变化
- `1.0.0`：四端核心链路稳定
- 修复：`PATCH`；向后兼容的新功能：`MINOR`；不兼容变更：`MAJOR`

同步更新：

- 根 `package.json`、`apps/desktop/package.json` 与 Tauri 配置中的版本
- Android `versionCode` / `versionName`
- HarmonyOS `versionCode` / `versionName`
- [CHANGELOG.md](../CHANGELOG.md)

## 发布前检查

- [ ] 完成[鸿蒙回归测试](build.md#鸿蒙回归测试)，核对目标版本的远端 CI 结果
- [ ] `cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml` 通过
- [ ] `npm run desktop:build` 通过
- [ ] Android `assembleDebug` / `assembleRelease` 通过
- [ ] HarmonyOS `assembleHap` 通过
- [ ] 桌面端在 macOS / Windows 实机启动并走通连接流程
- [ ] Android / HarmonyOS 在真机走通连接与安装（或明确标注未验证）
- [ ] 更新 [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)
- [ ] 检查仓库无证书、token、client secret、完整 UDID
- [ ] 确认 `LICENSE`、`NOTICE`、`SECURITY.md` 链接有效

## 产物命名

```
yopu-helper-<version>-macos-<arch>.dmg
yopu-helper-<version>-windows-<arch>.msi
yopu-helper-<version>-windows-<arch>-setup.exe
yopu-helper-<version>-android-debug.apk
yopu-helper-<version>-harmonyos-unsigned.hap
```

自动构建会为上传到 Release 的产物生成 `SHA256SUMS.txt`；本地产物可手动校验：

```bash
shasum -a 256 <artifact>
```

## 自动构建

`.github/workflows/release.yml` 提供可重复的自动构建：

| 触发方式 | 行为 |
| --- | --- |
| Actions → Release → Run workflow | 构建 macOS dmg、Windows msi/exe 与 Android debug APK，作为 workflow artifact 保存 14 天；不创建 Release |
| 推送 `v<version>` 标签 | 构建后生成 `SHA256SUMS.txt`，创建带全部产物的**草稿** Release，需人工检查后发布 |

- 标签版本必须与根 `package.json` 的 `version` 一致，否则发布任务失败。
- 手动运行会同时构建三端；私有仓库的 Actions 分钟数按平台倍率计算（macOS 10x、Windows 2x），仓库公开后适用 GitHub 的公开仓库政策。
- 工作流只使用 `GITHUB_TOKEN`，不接收签名证书、keystore、token 或华为账号凭证。
- HarmonyOS HAP 不在托管运行器构建：DevEco Studio 的专有 SDK 无法安装到 GitHub 托管环境。需要按 [build.md](build.md) 本地构建，或后续接入自托管运行器。
- macOS / Windows 产物未签名；Android 为 debug 签名。签名状态见下文。

## 签名策略

- **macOS**：没有 Developer ID 证书时发布未签名/adhoc 产物，并在 Release 说明中写明首次打开方式；不要伪造签名。
- **Windows**：没有代码签名证书时可能触发 SmartScreen，需在说明中写明。
- **Android**：预览版可提供 debug APK；正式 APK 需由发布者用自己的 keystore 签名，keystore 与口令不得入库。
- **HarmonyOS**：不发布维护者个人调试证书签名的 HAP；提供 unsigned HAP 或由使用者用自己的 AGC 调试证书签名。若要发布已签名 HAP，必须使用项目自己的、可公开审计的发布证书，并说明有效期与设备绑定规则。

## GitHub Release

1. 确认 `main` 通过 CI，且版本号已同步（见上）。
2. 需要先验证 Windows 或 Android 产物时，在 Actions 中手动运行 `Release`，下载 workflow artifacts。
3. 打标签并推送：

   ```bash
   git tag -a v<version> -m "v<version>"
   git push origin v<version>
   ```

4. 等待 `Release` 工作流完成；它会创建草稿 Release，附上产物与 `SHA256SUMS.txt`。
5. 检查草稿内容后再发布，至少确认：
   - 变更摘要（链接 CHANGELOG）
   - 产物列表与 SHA-256
   - 最低系统版本
   - 安装/升级/卸载说明
   - 已知问题与未验证项
   - 签名状态与未签名提示
   - 如需 HarmonyOS HAP，按 [build.md](build.md) 本地构建并手动上传
6. 发布后下载一次产物，核对校验和与启动。

## 发布后

- 监控 issue 与安全报告
- 在 README 中更新最新版本下载链接（如使用固定链接）
- 如发现严重问题，发布补丁版本，不覆盖旧产物

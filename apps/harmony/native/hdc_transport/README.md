# 内置 hdc 传输层（HarmonyOS）

本目录由 [Muka Rust HDC](https://github.com/Attect/muka_rust_hdc)（固定提交 `4a2d9c42059b3ff346f4d3f533cf781a5fbe70ba`）改编，基准参考了 [QSStore](https://github.com/thx853068675-dev/QSStore) 的 HarmonyOS 进程内主机适配（MIT）。上游许可文本保留在 [LICENSE.upstream](LICENSE.upstream)。

改动说明：

- 将命令行主机改为应用进程内的 TCP 主机，仅监听 `127.0.0.1`，主机 RSA 密钥保存在应用沙箱；
- crate 名称改为 `youpu-hdc-transport` / `youpu_hdc_transport`，通过 `apps/harmony/native/hdc_bridge` 的静态库桥接暴露给 NAPI；
- 仅向 ArkTS 暴露连接、安装沙箱内 HAP、断开三类窄接口；
- 保留上游的 USB 与转发实现，不向 ArkTS 暴露。

本目录以 MIT 许可分发，整体项目仍以 GPL-3.0-only 发布。详见仓库 `THIRD_PARTY_NOTICES.md`。

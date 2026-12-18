# 第三方组件与许可证

有谱助手以 GPL-3.0-only 发布。下表列出直接依赖与外部工具；完整的传递依赖及版本锁定见 `apps/desktop/package-lock.json`、`apps/desktop/src-tauri/Cargo.lock` 以及各移动端工程的锁文件。

发布前应重新生成并核对本清单。发现遗漏或许可证不兼容时，请开 issue。

## 桌面端 Rust 依赖

| 组件 | 许可证 |
| --- | --- |
| [libusb](https://github.com/libusb/libusb)（libusb1-sys vendored，桌面 USB 连接） | LGPL-2.1 或更新版本，发布前核对上游 COPYING、对应源码及重新链接材料 |
| tauri | Apache-2.0 OR MIT |
| tauri-build | Apache-2.0 OR MIT |
| tauri-plugin-dialog | Apache-2.0 OR MIT |
| tauri-plugin-opener | Apache-2.0 OR MIT |
| keyring | MIT OR Apache-2.0 |
| reqwest | MIT OR Apache-2.0 |
| serde / serde_json / serde_urlencoded | MIT OR Apache-2.0 |
| tokio | MIT |
| thiserror | MIT OR Apache-2.0 |
| base64 | MIT OR Apache-2.0 |
| dirs | MIT OR Apache-2.0 |
| zip | MIT |
| rsa | MIT OR Apache-2.0 |
| sha2 | MIT OR Apache-2.0 |
| rand | MIT OR Apache-2.0 |
| url | MIT OR Apache-2.0 |

## 桌面端前端依赖

| 组件 | 许可证 |
| --- | --- |
| Vue | MIT |
| @tauri-apps/api | Apache-2.0 OR MIT |
| @tauri-apps/plugin-dialog | MIT OR Apache-2.0 |
| Vite | MIT |
| TypeScript | Apache-2.0 |
| @vitejs/plugin-vue | MIT |
| vue-tsc | MIT |

## 共享核心与移动端内置组件

| 组件 | 位置 | 许可证 | 说明 |
| --- | --- | --- | --- |
| Muka Rust HDC（适配版 `yopu-hdc-transport`） | `apps/harmony/native/hdc_transport/` | MIT | 改编自 [Attect/muka_rust_hdc](https://github.com/Attect/muka_rust_hdc) 固定提交 `4a2d9c42059b3ff346f4d3f533cf781a5fbe70ba`；上游许可全文见同目录 `LICENSE.upstream`，改动说明见同目录 `README.md` |
| QSStore HarmonyOS 集成参考 | — | MIT | 进程内 hdc 主机与 NAPI 桥接方式参考 [QSStore](https://github.com/thx853068675-dev/QSStore)，本仓库仅保留改编后的传输库与独立编写的桥接代码 |
| Android JNI 桥接 | `apps/android/app/src/main/cpp/hdc/` | GPL-3.0-only | 本项目独立编写，调用同一 Rust 静态库 |
| hdc-protocol（上游子 crate） | `apps/harmony/native/hdc_transport/hdc-protocol/` | MIT | 随 Muka Rust HDC 一同保留 |
| Rust crate 依赖（传输层） | 随 `libyopu_hdc.so` 静态链接 | MIT / Apache-2.0（逐包见 Cargo.lock） | 包括 tokio、tracing、thiserror、anyhow、bytes、rand、rusb、libusb1-sys、libc、sha2、base64、zip 等 |
| Rust crate 依赖（共享签名 / 凭据核心） | 随 `libyopu_hdc.so` 静态链接 | MIT / Apache-2.0（逐包见 Cargo.lock） | p256（Apache-2.0 OR MIT）、rsa（MIT OR Apache-2.0）、sha2、flate2（MIT OR Apache-2.0）、zip（MIT）、aes（MIT OR Apache-2.0）、cbc（MIT OR Apache-2.0）、block-padding（MIT OR Apache-2.0）、hmac（MIT OR Apache-2.0）、sha1（MIT OR Apache-2.0）、serde / serde_json、base64 等 |

`libyopu_hdc.so` 随 HarmonyOS HAP 与 Android APK 分发（两份产物分别链接同一 Rust 传输库及签名 / 凭据核心），上游 MIT 许可文本与源代码已随仓库提供，满足 MIT 的署名与许可保留要求。本项目自身的 Rust 代码（`apps/harmony/native/hdc_bridge/`、`apps/desktop/src-tauri/`）以 GPL-3.0-only 发布。

## 外部工具（不随本项目分发）

| 工具 | 用途 | 许可证 |
| --- | --- | --- |
| [hdc](https://gitee.com/openharmony/developtools_hdc) | 设备连接与安装 | Apache-2.0（OpenHarmony） |
| [hap-sign-tool](https://gitee.com/openharmony/developtools_hapsigner) | HAP 签名 | Apache-2.0（OpenHarmony） |

桌面端仅在指定外部 hdc 或导入离线签名材料时调用相应工具，默认使用内置的 Rust 传输和签名核心。HarmonyOS 与 Android 端均不分发官方 hdc 二进制，而是内置上述 MIT 改编的 Rust 传输库（分别以 NAPI / JNI 桥接）。

## 平台 SDK

- Apple SDK、Windows SDK、Android SDK、HarmonyOS SDK 归各自权利人所有，本项目不重新分发。
- HarmonyOS / OpenHarmony 名称与标识归华为及相关权利人所有。

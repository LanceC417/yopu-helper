# Android 宿主端

Android 16（API 36）及以上的有谱助手宿主端，用 Kotlin + Jetpack Compose 实现。

通过 JNI 调用与鸿蒙端共用的 [Rust 传输库](../../docs/hdc.md)和签名核心。可连接另一台鸿蒙设备，在线申请或导入调试材料后签名安装，也可直接安装已签名的 HAP。详见[使用说明](../../docs/usage.md)和[签名说明](../../docs/signing.md)。

## 构建

在仓库根目录运行 `npm run android:assemble`。NDK、Rust 交叉编译目标、产物和测试命令见[构建指南](../../docs/build.md#android)。

## 结构

```
app/src/main/java/com/yopu/helper/
  MainActivity.kt          入口
  ui/                      Compose 界面（首页、设置页、字符串）
  hdc/                     内置 hdc 的 Kotlin 封装（JNI 调用 libyopu_hdc.so）
  service/                 AuthService.kt（Service Account / OAuth / Connect API）
                           SigningService.kt（材料申请、缓存、导入、签名安装）
  hap/                     HAP 选择、校验与解析（复制到 filesDir/hap 沙箱）
app/src/main/cpp/          CMake + JNI 桥接，编译 Rust 静态库为 libyopu_hdc.so
```

## 许可

GPL-3.0-only。内置的 Rust hdc 传输库改编自 MIT 许可的 Muka Rust HDC，许可证与改动说明见仓库 `THIRD_PARTY_NOTICES.md` 与 `apps/harmony/native/hdc_transport/`。

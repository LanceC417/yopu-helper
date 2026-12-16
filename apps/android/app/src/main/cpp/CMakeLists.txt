cmake_minimum_required(VERSION 3.22)
project(yopu_hdc_android LANGUAGES C CXX)

find_program(YOPU_CARGO cargo
  PATHS "$ENV{HOME}/.cargo/bin" /opt/homebrew/opt/rustup/bin
  REQUIRED)
get_filename_component(YOPU_CARGO_DIR "${YOPU_CARGO}" DIRECTORY)
get_filename_component(YOPU_COMPILER_DIR "${CMAKE_CXX_COMPILER}" DIRECTORY)
set(YOPU_ANDROID_CC "${YOPU_COMPILER_DIR}/aarch64-linux-android36-clang")
set(YOPU_ANDROID_LINKER "${YOPU_COMPILER_DIR}/aarch64-linux-android36-clang++")
set(YOPU_RUST_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../harmony/native/hdc_bridge")
set(YOPU_RUST_LIB "${YOPU_RUST_DIR}/target/aarch64-linux-android/release/libyopu_hdc_bridge.a")

add_custom_target(yopu_rust_hdc
  BYPRODUCTS "${YOPU_RUST_LIB}"
  COMMAND "${CMAKE_COMMAND}" -E env
    "PATH=${YOPU_CARGO_DIR}:$ENV{PATH}"
    "CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=${YOPU_ANDROID_LINKER}"
    "CC_aarch64_linux_android=${YOPU_ANDROID_CC}"
    "CXX_aarch64_linux_android=${YOPU_ANDROID_LINKER}"
    "AR_aarch64_linux_android=${YOPU_COMPILER_DIR}/llvm-ar"
    "${YOPU_CARGO}" build --release --target aarch64-linux-android
  WORKING_DIRECTORY "${YOPU_RUST_DIR}"
  VERBATIM)

add_library(yopu_hdc SHARED
  hdc/jni_bridge.cpp)
add_dependencies(yopu_hdc yopu_rust_hdc)
target_compile_features(yopu_hdc PRIVATE cxx_std_17)
target_compile_options(yopu_hdc PRIVATE -Wall -Wextra -ffunction-sections -fdata-sections)
set_target_properties(yopu_hdc PROPERTIES
  C_VISIBILITY_PRESET hidden
  CXX_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN ON)
target_link_options(yopu_hdc PRIVATE -Wl,--gc-sections -Wl,--exclude-libs,ALL -Wl,--strip-all)
target_link_libraries(yopu_hdc PRIVATE "${YOPU_RUST_LIB}" log)

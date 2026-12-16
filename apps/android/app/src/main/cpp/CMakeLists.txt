cmake_minimum_required(VERSION 3.22)
project(youpu_hdc_android LANGUAGES C CXX)

find_program(YOUPU_CARGO cargo
  PATHS "$ENV{HOME}/.cargo/bin" /opt/homebrew/opt/rustup/bin
  REQUIRED)
get_filename_component(YOUPU_CARGO_DIR "${YOUPU_CARGO}" DIRECTORY)
get_filename_component(YOUPU_COMPILER_DIR "${CMAKE_CXX_COMPILER}" DIRECTORY)
set(YOUPU_ANDROID_CC "${YOUPU_COMPILER_DIR}/aarch64-linux-android36-clang")
set(YOUPU_ANDROID_LINKER "${YOUPU_COMPILER_DIR}/aarch64-linux-android36-clang++")
set(YOUPU_RUST_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../harmony/native/hdc_bridge")
set(YOUPU_RUST_LIB "${YOUPU_RUST_DIR}/target/aarch64-linux-android/release/libyoupu_hdc_bridge.a")

add_custom_target(youpu_rust_hdc
  BYPRODUCTS "${YOUPU_RUST_LIB}"
  COMMAND "${CMAKE_COMMAND}" -E env
    "PATH=${YOUPU_CARGO_DIR}:$ENV{PATH}"
    "CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=${YOUPU_ANDROID_LINKER}"
    "CC_aarch64_linux_android=${YOUPU_ANDROID_CC}"
    "CXX_aarch64_linux_android=${YOUPU_ANDROID_LINKER}"
    "AR_aarch64_linux_android=${YOUPU_COMPILER_DIR}/llvm-ar"
    "${YOUPU_CARGO}" build --release --target aarch64-linux-android
  WORKING_DIRECTORY "${YOUPU_RUST_DIR}"
  VERBATIM)

add_library(youpu_hdc SHARED
  hdc/jni_bridge.cpp)
add_dependencies(youpu_hdc youpu_rust_hdc)
target_compile_features(youpu_hdc PRIVATE cxx_std_17)
target_compile_options(youpu_hdc PRIVATE -Wall -Wextra -ffunction-sections -fdata-sections)
set_target_properties(youpu_hdc PROPERTIES
  C_VISIBILITY_PRESET hidden
  CXX_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN ON)
target_link_options(youpu_hdc PRIVATE -Wl,--gc-sections -Wl,--exclude-libs,ALL -Wl,--strip-all)
target_link_libraries(youpu_hdc PRIVATE "${YOUPU_RUST_LIB}" log)

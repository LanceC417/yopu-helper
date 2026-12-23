cmake_minimum_required(VERSION 3.18)
project(yopu_hdc LANGUAGES C CXX)

find_program(YOPU_CARGO cargo
  PATHS "$ENV{HOME}/.cargo/bin" /opt/homebrew/opt/rustup/bin
  REQUIRED)
get_filename_component(YOPU_CARGO_DIR "${YOPU_CARGO}" DIRECTORY)
get_filename_component(YOPU_COMPILER_DIR "${CMAKE_CXX_COMPILER}" DIRECTORY)
set(YOPU_OHOS_LINKER "${YOPU_COMPILER_DIR}/aarch64-unknown-linux-ohos-clang")
set(YOPU_RUST_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../../native/hdc_bridge")
set(YOPU_RUST_LIB "${YOPU_RUST_DIR}/target/aarch64-unknown-linux-ohos/release/libyopu_hdc_bridge.a")

# BiSheng's target wrappers default to the HMS overlay. Cargo's C/C++ build
# scripts need the same full sysroot used by the OHOS CMake toolchain.
if(NOT EXISTS "${CMAKE_SYSROOT}/usr/include/assert.h")
  message(FATAL_ERROR "Missing OHOS native SDK headers in CMAKE_SYSROOT: ${CMAKE_SYSROOT}")
endif()
set(YOPU_SYSROOT_FLAG "--sysroot=\"${CMAKE_SYSROOT}\"")

add_custom_target(yopu_rust_hdc
  BYPRODUCTS "${YOPU_RUST_LIB}"
  COMMAND "${CMAKE_COMMAND}" -E env
    "PATH=${YOPU_CARGO_DIR}:$ENV{PATH}"
    "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_OHOS_LINKER=${YOPU_OHOS_LINKER}"
    "CC_aarch64_unknown_linux_ohos=${YOPU_OHOS_LINKER}"
    "CXX_aarch64_unknown_linux_ohos=${YOPU_COMPILER_DIR}/aarch64-unknown-linux-ohos-clang++"
    "CC_SHELL_ESCAPED_FLAGS=1"
    "CFLAGS_aarch64_unknown_linux_ohos=$ENV{CFLAGS_aarch64_unknown_linux_ohos} ${YOPU_SYSROOT_FLAG}"
    "CXXFLAGS_aarch64_unknown_linux_ohos=$ENV{CXXFLAGS_aarch64_unknown_linux_ohos} ${YOPU_SYSROOT_FLAG}"
    "AR_aarch64_unknown_linux_ohos=${YOPU_COMPILER_DIR}/llvm-ar"
    "${YOPU_CARGO}" build --release --target aarch64-unknown-linux-ohos
  WORKING_DIRECTORY "${YOPU_RUST_DIR}"
  VERBATIM)

add_library(yopu_hdc SHARED
  hdc/napi_bridge.cpp)
add_dependencies(yopu_hdc yopu_rust_hdc)
target_compile_features(yopu_hdc PRIVATE cxx_std_17)
target_compile_options(yopu_hdc PRIVATE -Wall -Wextra -ffunction-sections -fdata-sections)
set_target_properties(yopu_hdc PROPERTIES
  C_VISIBILITY_PRESET hidden
  CXX_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN ON)
target_link_options(yopu_hdc PRIVATE -Wl,--gc-sections -Wl,--exclude-libs,ALL)
set(YOPU_NATIVE_EXPORTS "${CMAKE_CURRENT_SOURCE_DIR}/hdc.exports.map")
set_property(TARGET yopu_hdc APPEND PROPERTY LINK_DEPENDS "${YOPU_NATIVE_EXPORTS}")
target_link_options(yopu_hdc PRIVATE
  "$<$<CONFIG:Release>:-Wl,--version-script,${YOPU_NATIVE_EXPORTS}>"
  "$<$<CONFIG:Release>:-Wl,--strip-all>")
target_link_libraries(yopu_hdc PRIVATE "${YOPU_RUST_LIB}" libace_napi.z.so z dl m)

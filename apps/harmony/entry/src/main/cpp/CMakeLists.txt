cmake_minimum_required(VERSION 3.18)
project(youpu_hdc LANGUAGES C CXX)

find_program(YOUPU_CARGO cargo
  PATHS "$ENV{HOME}/.cargo/bin" /opt/homebrew/opt/rustup/bin
  REQUIRED)
get_filename_component(YOUPU_CARGO_DIR "${YOUPU_CARGO}" DIRECTORY)
get_filename_component(YOUPU_COMPILER_DIR "${CMAKE_CXX_COMPILER}" DIRECTORY)
set(YOUPU_OHOS_LINKER "${YOUPU_COMPILER_DIR}/aarch64-unknown-linux-ohos-clang")
set(YOUPU_RUST_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../../native/hdc_bridge")
set(YOUPU_RUST_LIB "${YOUPU_RUST_DIR}/target/aarch64-unknown-linux-ohos/release/libyoupu_hdc_bridge.a")

add_custom_target(youpu_rust_hdc
  BYPRODUCTS "${YOUPU_RUST_LIB}"
  COMMAND "${CMAKE_COMMAND}" -E env
    "PATH=${YOUPU_CARGO_DIR}:$ENV{PATH}"
    "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_OHOS_LINKER=${YOUPU_OHOS_LINKER}"
    "CC_aarch64_unknown_linux_ohos=${YOUPU_OHOS_LINKER}"
    "CXX_aarch64_unknown_linux_ohos=${YOUPU_COMPILER_DIR}/aarch64-unknown-linux-ohos-clang++"
    "AR_aarch64_unknown_linux_ohos=${YOUPU_COMPILER_DIR}/llvm-ar"
    "${YOUPU_CARGO}" build --release --target aarch64-unknown-linux-ohos
  WORKING_DIRECTORY "${YOUPU_RUST_DIR}"
  VERBATIM)

add_library(youpu_hdc SHARED
  hdc/napi_bridge.cpp)
add_dependencies(youpu_hdc youpu_rust_hdc)
target_compile_features(youpu_hdc PRIVATE cxx_std_17)
target_compile_options(youpu_hdc PRIVATE -Wall -Wextra -ffunction-sections -fdata-sections)
set_target_properties(youpu_hdc PROPERTIES
  C_VISIBILITY_PRESET hidden
  CXX_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN ON)
target_link_options(youpu_hdc PRIVATE -Wl,--gc-sections -Wl,--exclude-libs,ALL)
set(YOUPU_NATIVE_EXPORTS "${CMAKE_CURRENT_SOURCE_DIR}/hdc.exports.map")
set_property(TARGET youpu_hdc APPEND PROPERTY LINK_DEPENDS "${YOUPU_NATIVE_EXPORTS}")
target_link_options(youpu_hdc PRIVATE
  "$<$<CONFIG:Release>:-Wl,--version-script,${YOUPU_NATIVE_EXPORTS}>"
  "$<$<CONFIG:Release>:-Wl,--strip-all>")
target_link_libraries(youpu_hdc PRIVATE "${YOUPU_RUST_LIB}" libace_napi.z.so z dl m)

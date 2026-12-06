# SPDX-License-Identifier: GPL-2.0-or-later
cmake_minimum_required(VERSION 3.20)

if(NOT DEFINED ENV{PICO_SDK_PATH} OR NOT EXISTS "$ENV{PICO_SDK_PATH}/external/pico_sdk_import.cmake")
  message(FATAL_ERROR "Set PICO_SDK_PATH to a Pico SDK checkout")
endif()
if(NOT IS_ABSOLUTE "${TINY_CRYPTO_RUST_ARCHIVE}" OR NOT EXISTS "${TINY_CRYPTO_RUST_ARCHIVE}")
  message(FATAL_ERROR "Set TINY_CRYPTO_RUST_ARCHIVE to the absolute path of libpico_aes128.a")
endif()

# Build the ELF with the SDK's normal startup. Package it with picotool separately.
set(PICO_NO_PICOTOOL 1)
include("$ENV{PICO_SDK_PATH}/external/pico_sdk_import.cmake")
project(tiny_crypto_rust_pico C CXX ASM)
if(NOT PICO_BOARD MATCHES "^(pico|pico2)$")
  message(FATAL_ERROR "This example uses the onboard GPIO LED on Pico and Pico 2")
endif()
pico_sdk_init()

add_executable(tiny-crypto-rust-pico main.c)
target_link_libraries(tiny-crypto-rust-pico PRIVATE "${TINY_CRYPTO_RUST_ARCHIVE}" pico_stdlib)
set_target_properties(tiny-crypto-rust-pico PROPERTIES LINKER_LANGUAGE C)
if(PICO_PLATFORM MATCHES "^(rp2040|rp2350-arm-s)$")
  # The SDK and Rust archive use different enum ABIs. Only uint32_t crosses the boundary.
  target_link_options(tiny-crypto-rust-pico PRIVATE "LINKER:--no-enum-size-warning")
endif()
target_link_options(tiny-crypto-rust-pico PRIVATE "LINKER:-z,noexecstack")
pico_enable_stdio_usb(tiny-crypto-rust-pico 0)
pico_enable_stdio_uart(tiny-crypto-rust-pico 1)

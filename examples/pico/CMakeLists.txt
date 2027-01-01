# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
#
# examples/signed_image.c on a Raspberry Pi Pico 2 (RP2350). See
# docs/embedded-sizes.md. Set PICO_SDK_PATH and choose PICO_PLATFORM:
# rp2350-arm-s (default) or rp2350-riscv.
cmake_minimum_required(VERSION 3.24)

if(NOT DEFINED ENV{PICO_SDK_PATH} OR NOT EXISTS "$ENV{PICO_SDK_PATH}/external/pico_sdk_import.cmake")
  message(FATAL_ERROR "Set PICO_SDK_PATH to a Pico SDK checkout")
endif()
set(PICO_BOARD pico2 CACHE STRING "Pico board")
include("$ENV{PICO_SDK_PATH}/external/pico_sdk_import.cmake")
project(tiny_crypto_pico_example C CXX ASM)
pico_sdk_init()

# Build ECDSA P-256 verification and SHA-256. Every other choice keeps the
# library default, and the linker drops what the program never calls.
set(TINY_CRYPTO_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(TINY_CRYPTO_BUILD_SPLIT_SECTIONS ON CACHE BOOL "" FORCE)
set(TINY_CRYPTO_ENABLE_SHA256 ON CACHE BOOL "")
set(TINY_CRYPTO_ENABLE_EC ON CACHE BOOL "")
set(TINY_CRYPTO_EC_ENABLE_P256 ON CACHE BOOL "")
add_subdirectory(../.. tiny-crypto-c)

add_executable(signed_image main.c ../signed_image.c)
# The example keeps its own main. Rename it so this program can report on it.
set_source_files_properties(../signed_image.c PROPERTIES
  COMPILE_DEFINITIONS main=signed_image_example)
target_link_libraries(signed_image PRIVATE tiny-crypto-c pico_stdlib)
pico_enable_stdio_uart(signed_image 1)
pico_enable_stdio_usb(signed_image 0)
pico_add_extra_outputs(signed_image)

# Compile the hardware adapters of ports/rp2350 against the SDK.
add_library(tiny_crypto_rp2350_ports OBJECT ../../ports/rp2350/sha256.c ../../ports/rp2350/trng.c)
# The adapters take the headers alone. The library above carries the software digest, and its
# interface definitions would name TC_SHA256_HARDWARE_DIGEST a second time.
target_include_directories(tiny_crypto_rp2350_ports PRIVATE ../../src)
target_compile_definitions(tiny_crypto_rp2350_ports PRIVATE
  TC_ENABLE_AES=0 TC_ENABLE_SHA256=1 TC_SHA256_HARDWARE_DIGEST=1)
target_link_libraries(tiny_crypto_rp2350_ports PRIVATE pico_stdlib pico_sha256)

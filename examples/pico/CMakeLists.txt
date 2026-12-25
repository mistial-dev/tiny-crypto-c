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

#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
build_root=$(mktemp -d)
trap 'rm -rf "$build_root"' EXIT

cat > "$build_root/toolchain.cmake" <<'CMAKE'
set(CMAKE_SYSTEM_NAME Generic)
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
set(CMAKE_C_COMPILER arm-none-eabi-gcc)
CMAKE

# Link the same public example for the Arm cores on both chips. Omit
# board startup so the report accounts for the exchange and its dependencies.
for cpu in cortex-m0plus cortex-m33; do
  build="$build_root/$cpu"
  flags=(-mcpu="$cpu" -mthumb -ffunction-sections -fdata-sections -fstack-usage)
  cmake -S "$root" -B "$build" -DCMAKE_TOOLCHAIN_FILE="$build_root/toolchain.cmake" \
    -DCMAKE_BUILD_TYPE=MinSizeRel -DCMAKE_C_FLAGS="${flags[*]}" \
    -DTINY_CRYPTO_RESOURCE_PROFILE=micro -DTINY_CRYPTO_BUILD_TESTS=OFF \
    -DTINY_CRYPTO_ENABLE_AES=ON -DTINY_CRYPTO_AES_ENABLE_DYNAMIC=ON \
    -DTINY_CRYPTO_AES_ENABLE_ECB=ON -DTINY_CRYPTO_AES_ENABLE_CBC=ON \
    -DTINY_CRYPTO_AES_ENABLE_CMAC=ON -DTINY_CRYPTO_AES_KEY_BITS=128 \
    -DTINY_CRYPTO_AES_DYNAMIC_WIDTHS=128 \
    -DTINY_CRYPTO_ENABLE_SCP=ON -DTINY_CRYPTO_SCP_ENABLE_01=OFF \
    -DTINY_CRYPTO_SCP_ENABLE_02=OFF -DTINY_CRYPTO_SCP_ENABLE_03=ON \
    -DTINY_CRYPTO_SCP_ENABLE_11=OFF -DTINY_CRYPTO_SCP03_AES_WIDTHS=128 \
    -DTINY_CRYPTO_SCP03_ENABLE_HOST=ON -DTINY_CRYPTO_SCP03_ENABLE_CARD=ON \
    -DTINY_CRYPTO_SCP03_ENABLE_S8=ON -DTINY_CRYPTO_SCP03_ENABLE_S16=OFF
  cmake --build "$build" --parallel 4
  cmake --install "$build" --prefix "$build/install"

  arm-none-eabi-gcc "${flags[@]}" -Os -Werror=implicit-function-declaration \
    -I "$build/install/include" "$root/examples/scp03_exchange.c" \
    "$build/libtiny-crypto-c.a" -nostartfiles -Wl,--gc-sections,-e,main -o "$build/exchange.elf"

  printf '\n%s AES-128 SCP03 linked sections\n' "$cpu"
  arm-none-eabi-size "$build/exchange.elf"
  printf '%s SCP03 and example stack frames (bytes per function)\n' "$cpu"
  find "$build" \( -name 'scp03.c.su' -o -name 'scp_aes_message.c.su' -o -name '*scp03_exchange.su' \) \
    -exec cat {} + | sort -k2,2nr
done

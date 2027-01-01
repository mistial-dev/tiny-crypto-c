#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT

# Hold the full feature set and linker flags fixed. Only split sections vary.
flags=(-mcpu=cortex-m4 -mthumb)
for split in OFF ON; do
  cmake -S "$root" -B "$build/$split" -DCMAKE_SYSTEM_NAME=Generic \
    -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY -DCMAKE_C_COMPILER=arm-none-eabi-gcc \
    -DCMAKE_BUILD_TYPE=MinSizeRel -DCMAKE_C_FLAGS="${flags[*]}" \
    -DTINY_CRYPTO_BUILD_TESTS=OFF -DTINY_CRYPTO_RESOURCE_PROFILE=desktop \
    -DTINY_CRYPTO_BUILD_SPLIT_SECTIONS="$split" -DTINY_CRYPTO_X509_NAME_UNICODE=OFF \
    -DTINY_CRYPTO_AES_HARDWARE_BLOCK=ON
  cmake --build "$build/$split" --target tiny-crypto-c --parallel 4
done
cmp "$build/OFF/install-include/tiny_crypto/build_config.h" "$build/ON/install-include/tiny_crypto/build_config.h"

check_flash() {
  local entry=$1 budget=$2 split image bytes baseline
  for split in OFF ON; do
    image="$build/$split/$entry.elf"
    arm-none-eabi-gcc "${flags[@]}" -nostartfiles -Wl,--gc-sections,-e,"$entry" \
      -o "$image" "$build/$split/libtiny-crypto-c.a"
    # An absent entry point can link an empty image with only a warning.
    arm-none-eabi-nm "$image" | grep -E " T ${entry}$"
    bytes=$(arm-none-eabi-size "$image" | awk 'NR == 2 {print $1 + $2}')
    if [[ "$split" == OFF ]]; then
      baseline=$bytes
    fi
  done
  printf '%s uses %s of %s flash bytes (%s without split sections)\n' "$entry" "$bytes" "$budget" "$baseline"
  (( bytes > 0 && bytes <= budget && bytes <= baseline ))
}

check_flash TC_SHA256_digest 3072
check_flash TC_SHA512_digest 4096
check_flash TC_X509_name_equal 12288

# The linker must retain a configured callback reached from an enabled operation.
cat > "$build/hook.c" <<'HOOK'
#include <tiny_crypto/crypto_hal.h>
TC_status TC_crypto_hal_aes_encrypt_block(const uint8_t* key, size_t key_bytes, uint8_t block[16])
{
  (void)key;
  (void)key_bytes;
  (void)block;
  return TC_RESULT_UNSUPPORTED;
}
HOOK
arm-none-eabi-gcc "${flags[@]}" -nostartfiles -Wl,--gc-sections,-e,TC_AES_ECB_encrypt \
  -include "$build/ON/install-include/tiny_crypto/build_config.h" -I"$root/src" \
  "$build/hook.c" "$build/ON/libtiny-crypto-c.a" -o "$build/aes.elf"
arm-none-eabi-nm "$build/aes.elf" | grep ' T TC_AES_ECB_encrypt$'
arm-none-eabi-nm "$build/aes.elf" | grep ' T TC_crypto_hal_aes_encrypt_block$'

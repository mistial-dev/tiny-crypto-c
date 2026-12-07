# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
# Check the installed headers and archive against a build with one direction
# of each mode selected. The existing mode tests cover their full vectors.
function(run)
  execute_process(COMMAND ${ARGV} RESULT_VARIABLE status OUTPUT_VARIABLE output ERROR_VARIABLE error)
  if(NOT status EQUAL 0)
    message(FATAL_ERROR "${ARGV} exited ${status}\n${output}\n${error}")
  endif()
endfunction()

file(REMOVE_RECURSE "${BINARY_DIR}")
run("${CMAKE_COMMAND}" -S "${SOURCE_DIR}" -B "${BINARY_DIR}/library"
  "-DCMAKE_C_COMPILER=${C_COMPILER}" -DCMAKE_BUILD_TYPE=Release
  -DCMAKE_COMPILE_WARNING_AS_ERROR=ON -DCMAKE_INSTALL_LIBDIR=lib
  -DTINY_CRYPTO_BUILD_TESTS=OFF -DTINY_CRYPTO_BUILD_BENCHMARKS=OFF
  -DTINY_CRYPTO_AES_ENABLE_ECB=OFF -DTINY_CRYPTO_AES_ENABLE_CBC=OFF -DTINY_CRYPTO_AES_ENABLE_CTR=OFF
  -DTINY_CRYPTO_AES_ENABLE_ECB_ENCRYPT=ON -DTINY_CRYPTO_AES_ENABLE_CBC_DECRYPT=ON
  -DTINY_CRYPTO_AES_ENABLE_DYNAMIC=ON -DTINY_CRYPTO_AES_DYNAMIC_CBC=OFF
  -DTINY_CRYPTO_AES_DYNAMIC_WIDTHS=128-192-256
  -DTINY_CRYPTO_AES_DYNAMIC_BLOCK_ENCRYPT_WIDTHS=128
  -DTINY_CRYPTO_AES_DYNAMIC_BLOCK_DECRYPT_WIDTHS=none
  -DTINY_CRYPTO_AES_DYNAMIC_CBC_ENCRYPT_WIDTHS=128
  -DTINY_CRYPTO_AES_DYNAMIC_CBC_DECRYPT_WIDTHS=none
  -DTINY_CRYPTO_AES_DYNAMIC_CMAC_WIDTHS=none -DTINY_CRYPTO_AES_DYNAMIC_CMAC_VERIFY_WIDTHS=256
  -DTINY_CRYPTO_ENABLE_DES=ON -DTINY_CRYPTO_DES_ENABLE_CTR=OFF
  -DTINY_CRYPTO_DES_ENABLE_ECB_DECRYPT=ON -DTINY_CRYPTO_DES_ENABLE_CBC_DECRYPT_INVERSE=ON
  -DTINY_CRYPTO_DES_ENABLE_CFB1_ENCRYPT=ON -DTINY_CRYPTO_DES_ENABLE_CFB8_DECRYPT=ON
  -DTINY_CRYPTO_DES_ENABLE_CFB64_DECRYPT=ON)
run("${CMAKE_COMMAND}" --build "${BINARY_DIR}/library" --config Release --parallel 4)
run("${CMAKE_COMMAND}" --install "${BINARY_DIR}/library" --config Release --prefix "${BINARY_DIR}/prefix")

set(archive "${BINARY_DIR}/prefix/lib/libtiny-crypto-c.a")
execute_process(COMMAND "${NM}" -g "${archive}" OUTPUT_VARIABLE symbols COMMAND_ERROR_IS_FATAL ANY)
foreach(symbol TC_AES_ECB_encrypt TC_AES_CBC_decrypt TC_AES_dynamic_encrypt
    TC_AES_dynamic_CBC_encrypt TC_AES_dynamic_CMAC_verify TC_DES_ECB_decrypt
    TC_DES_CBC_decrypt_inverse TC_DES_CFB1_encrypt TC_DES_CFB8_decrypt TC_DES_CFB64_decrypt)
  if(NOT symbols MATCHES "[ \t]T[ \t]_?${symbol}\n")
    message(FATAL_ERROR "Selected symbol is missing: ${symbol}")
  endif()
endforeach()
foreach(symbol TC_AES_ECB_decrypt TC_AES_CBC_encrypt TC_AES_dynamic_decrypt
    TC_AES_dynamic_CBC_decrypt TC_AES_dynamic_CMAC_init TC_DES_ECB_encrypt
    TC_DES_CBC_encrypt TC_DES_CBC_decrypt TC_DES_CBC_encrypt_inverse
    TC_DES_CFB1_decrypt TC_DES_CFB8_encrypt TC_DES_CFB64_encrypt)
  if(symbols MATCHES "[ \t]T[ \t]_?${symbol}\n")
    message(FATAL_ERROR "Unselected symbol is defined: ${symbol}")
  endif()
endforeach()

foreach(language c cpp)
  if(language STREQUAL "c")
    set(compiler "${C_COMPILER}")
    set(standard "c99")
  else()
    set(compiler "${CXX_COMPILER}")
    set(standard "c++11")
  endif()
  run("${compiler}" "-std=${standard}" -Wall -Wextra -Werror -I "${BINARY_DIR}/prefix/include"
    "${SOURCE_DIR}/tests/cmake/cipher_directions.${language}" "${archive}"
    -o "${BINARY_DIR}/directions-${language}")
  run("${BINARY_DIR}/directions-${language}")
endforeach()

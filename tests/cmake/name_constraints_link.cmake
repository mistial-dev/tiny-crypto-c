# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later

if(NOT SOURCE_DIR OR NOT BINARY_DIR OR NOT C_COMPILER)
  message(FATAL_ERROR "SOURCE_DIR, BINARY_DIR and C_COMPILER are required")
endif()
# Start from a fresh tree so cache entries from earlier runs cannot apply.
file(REMOVE_RECURSE "${BINARY_DIR}")
file(MAKE_DIRECTORY "${BINARY_DIR}")
# Name constraint checks on their own must link every source they use.
file(WRITE "${BINARY_DIR}/link.c" "#include <tiny_crypto/x509.h>
int main(void)
{
  int permitted = 0;
  return TC_X509_name_constraints_check(0, 0, 0, 0, 0, &permitted) != TC_TLV_ARGUMENT;
}
")

function(run label)
  execute_process(COMMAND ${ARGN}
      OUTPUT_VARIABLE output ERROR_VARIABLE error RESULT_VARIABLE result)
  if(NOT result EQUAL 0)
    message(FATAL_ERROR "${label} failed: ${output}\n${error}")
  endif()
endfunction()

run(configure "${CMAKE_COMMAND}" -S "${SOURCE_DIR}" -B "${BINARY_DIR}/build"
    -DTINY_CRYPTO_BUILD_TESTS=OFF -DCMAKE_COMPILE_WARNING_AS_ERROR=ON
    -DTINY_CRYPTO_ENABLE_X509=OFF
    -DTINY_CRYPTO_ENABLE_X509_PATH=OFF
    -DTINY_CRYPTO_ENABLE_TLV=ON
    -DTINY_CRYPTO_ENABLE_DER=ON
    -DTINY_CRYPTO_ENABLE_X509_NAMES=ON
    -DTINY_CRYPTO_X509_NAME_OPERATIONS=constraints-check)
run(build "${CMAKE_COMMAND}" --build "${BINARY_DIR}/build" --target tiny-crypto-c --parallel 4)
run(install "${CMAKE_COMMAND}" --install "${BINARY_DIR}/build" --prefix "${BINARY_DIR}/prefix")
file(GLOB_RECURSE archive "${BINARY_DIR}/prefix/*tiny-crypto-c.a")
run(link "${C_COMPILER}" -std=c99 -I "${BINARY_DIR}/prefix/include" "${BINARY_DIR}/link.c"
    ${archive} -o "${BINARY_DIR}/link")
run(execute "${BINARY_DIR}/link")

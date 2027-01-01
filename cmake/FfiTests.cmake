# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
# Native host ABI tests. They link a static copy of tiny-crypto-c-ffi, so every
# ffi/ source runs under the selected sanitizers.

get_target_property(tc_ffi_library_sources tiny-crypto-c-ffi SOURCES)
tc_add_configured_test_library(tiny-crypto-c-test-host ${tc_ffi_library_sources})
target_compile_definitions(tiny-crypto-c-test-host PUBLIC TC_FFI_BUILD
  ${TC_PUBLIC_DEFINITIONS})
target_include_directories(tiny-crypto-c-test-host PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}/ffi ${CMAKE_CURRENT_SOURCE_DIR}/src
  ${CMAKE_CURRENT_BINARY_DIR}/install-include)

# The emulated card needs secure messaging and runtime-width AES.
if("TC_ENABLE_PIV_SM=1" IN_LIST TC_PUBLIC_DEFINITIONS
   AND "TC_AES_ENABLE_DYNAMIC=1" IN_LIST TC_PUBLIC_DEFINITIONS)
  tc_add_c_test(test_ffi_piv_link tiny-crypto-c-test-host tests/ffi/piv_link.c
    tests/support/sm_card.c tests/support/sm_card_session.c)
  target_include_directories(test_ffi_piv_link PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests/support)
  tc_sm_fixture_header(test_ffi_piv_link)
endif()

# Every AEAD case uses AES-GCM, and a suite that runs no case fails.
if("TC_AES_ENABLE_GCM=1" IN_LIST TC_PUBLIC_DEFINITIONS)
  tc_add_c_test(test_ffi_host_aead tiny-crypto-c-test-host tests/ffi/host_aead.c)
endif()
tc_add_c_test(test_ffi_host_status tiny-crypto-c-test-host tests/ffi/host_status.c)
tc_add_c_test(test_ffi_host_state tiny-crypto-c-test-host tests/ffi/host_state.c)
if("TC_ENABLE_PIV_CARD_CHECK=1" IN_LIST TC_PUBLIC_DEFINITIONS)
  tc_add_c_test(test_ffi_host_piv_report tiny-crypto-c-test-host tests/ffi/host_piv_report.c)
  target_compile_definitions(test_ffi_host_piv_report PRIVATE
    TC_VECTOR_DIR="${PROJECT_SOURCE_DIR}/tests/vectors")
endif()

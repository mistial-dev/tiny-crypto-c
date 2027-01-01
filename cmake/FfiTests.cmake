# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
# Native host ABI tests. They link a static copy of tiny-crypto-c-ffi, so every
# ffi/ source runs under the selected sanitizers.

get_target_property(tc_ffi_library_sources tiny-crypto-c-ffi SOURCES)
tc_add_test_library(tiny-crypto-c-test-host ${tc_ffi_library_sources})
target_compile_definitions(tiny-crypto-c-test-host PUBLIC TC_FFI_BUILD
  ${TC_PUBLIC_DEFINITIONS})
target_include_directories(tiny-crypto-c-test-host PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}/ffi ${CMAKE_CURRENT_SOURCE_DIR}/src
  ${CMAKE_CURRENT_BINARY_DIR}/install-include)

tc_add_c_test(test_ffi_piv_link tiny-crypto-c-test-host tests/ffi/piv_link.c
  tests/support/sm_card.c tests/support/sm_card_session.c)
target_include_directories(test_ffi_piv_link PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests/support)
tc_sm_fixture_header(test_ffi_piv_link)

tc_add_c_test(test_ffi_host_aead tiny-crypto-c-test-host tests/ffi/host_aead.c)
tc_add_c_test(test_ffi_host_status tiny-crypto-c-test-host tests/ffi/host_status.c)
tc_add_c_test(test_ffi_host_state tiny-crypto-c-test-host tests/ffi/host_state.c)
tc_add_c_test(test_ffi_host_piv_report tiny-crypto-c-test-host tests/ffi/host_piv_report.c)
target_compile_definitions(test_ffi_host_piv_report PRIVATE
  TC_VECTOR_DIR="${PROJECT_SOURCE_DIR}/tests/vectors")

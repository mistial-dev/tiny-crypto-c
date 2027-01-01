# SPDX-License-Identifier: GPL-2.0-or-later
cmake_minimum_required(VERSION 3.24)
project(credential_check LANGUAGES C)
find_package(tiny-crypto-c CONFIG REQUIRED)
# The PC/SC transport. Card commands come from the library.
add_library(credential_pcsc STATIC ../credential_pcsc.c)
target_link_libraries(credential_pcsc PUBLIC tiny-crypto-c::tiny-crypto-c)
add_executable(credential_check ../credential_check.c)
target_link_libraries(credential_check PRIVATE credential_pcsc)
add_executable(twic_authenticate ../twic_authenticate.c ../credential_system.c
  ../credential_validate.c ../credential_object.c ../cms_reader.c ../cms_validate.c
  ../pki_input.c ../x509_revocation.c)
target_link_libraries(twic_authenticate PRIVATE credential_pcsc)
if(APPLE)
  find_library(PCSC_LIBRARY PCSC REQUIRED)
  target_link_libraries(credential_pcsc PUBLIC ${PCSC_LIBRARY})
elseif(UNIX)
  # memory locking and core limits are outside strict C99 on these systems.
  add_compile_definitions(_DEFAULT_SOURCE)
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(PCSC REQUIRED IMPORTED_TARGET libpcsclite)
  target_link_libraries(credential_pcsc PUBLIC PkgConfig::PCSC)
else()
  message(FATAL_ERROR "This utility requires POSIX memory locking and core-file controls")
endif()
set_target_properties(credential_pcsc credential_check twic_authenticate PROPERTIES C_STANDARD 99
  C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
enable_testing()
add_test(NAME credential_check_help COMMAND credential_check --help)
add_test(NAME credential_check_arguments COMMAND ${CMAKE_COMMAND}
  -DCOMMAND=$<TARGET_FILE:credential_check> -DEXPECTED=2
  -P ${CMAKE_CURRENT_SOURCE_DIR}/../expect_exit.cmake)
add_test(NAME twic_authenticate_help COMMAND twic_authenticate --help)
add_test(NAME twic_authenticate_arguments COMMAND ${CMAKE_COMMAND}
  -DCOMMAND=$<TARGET_FILE:twic_authenticate> -DEXPECTED=2
  -P ${CMAKE_CURRENT_SOURCE_DIR}/../expect_exit.cmake)

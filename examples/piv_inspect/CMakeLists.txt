# SPDX-License-Identifier: GPL-2.0-or-later
cmake_minimum_required(VERSION 3.24)
project(piv_inspect LANGUAGES C)
find_package(tiny-crypto-c CONFIG REQUIRED)
# The flow and its text output. Card commands and checks come from the
# library.
add_library(piv_inspect_flow STATIC ../piv_inspect.c ../piv_inspect_trust.c ../piv_inspect_crl.c
  ../piv_inspect_print_objects.c ../piv_inspect_print_certificates.c
  ../piv_inspect_print_report.c)
target_link_libraries(piv_inspect_flow PUBLIC tiny-crypto-c::tiny-crypto-c)
# The PC/SC transport and the host services of the command.
add_executable(piv_inspect ../piv_inspect_main.c ../credential_pcsc.c ../credential_system.c
  ../pki_input.c)
target_link_libraries(piv_inspect PRIVATE piv_inspect_flow)
if(APPLE)
  find_library(PCSC_LIBRARY PCSC REQUIRED)
  target_link_libraries(piv_inspect PRIVATE ${PCSC_LIBRARY})
elseif(UNIX)
  # Terminal and memory controls are outside strict C99 on these systems.
  add_compile_definitions(_DEFAULT_SOURCE)
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(PCSC REQUIRED IMPORTED_TARGET libpcsclite)
  target_link_libraries(piv_inspect PRIVATE PkgConfig::PCSC)
else()
  message(FATAL_ERROR "This utility requires POSIX terminals, memory locking and core-file controls")
endif()
set_target_properties(piv_inspect_flow piv_inspect PROPERTIES C_STANDARD 99
  C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
enable_testing()
add_test(NAME piv_inspect_help COMMAND piv_inspect --help)
add_test(NAME piv_inspect_arguments COMMAND ${CMAKE_COMMAND}
  -DCOMMAND=$<TARGET_FILE:piv_inspect> -DEXPECTED=2
  -P ${CMAKE_CURRENT_SOURCE_DIR}/../expect_exit.cmake)
add_test(NAME piv_inspect_unknown_option COMMAND ${CMAKE_COMMAND}
  -DCOMMAND=$<TARGET_FILE:piv_inspect> -DEXPECTED=2 "-DARGUMENTS=--reader;x;--anchor;a;--bogus;y"
  -P ${CMAKE_CURRENT_SOURCE_DIR}/../expect_exit.cmake)
add_test(NAME piv_inspect_duplicate_option COMMAND ${CMAKE_COMMAND}
  -DCOMMAND=$<TARGET_FILE:piv_inspect> -DEXPECTED=2
  "-DARGUMENTS=--reader;x;--anchor;a;--reader;y"
  -P ${CMAKE_CURRENT_SOURCE_DIR}/../expect_exit.cmake)

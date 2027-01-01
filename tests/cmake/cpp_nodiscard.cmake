# SPDX-License-Identifier: GPL-2.0-or-later
# Checks that discarding a C++ wrapper status is diagnosed. Each line of
# tests/cpp/nodiscard_compile.cpp marked DISCARDED must draw an unused-result
# warning, and no other line may. C++11 uses warn_unused_result and C++17 uses
# [[nodiscard]], so both standards are checked. GCC reports unused results
# during code generation, so the check compiles an object in place of
# -fsyntax-only. EXTRA_FLAGS adds target flags, for example for avr-g++.
# MSVC is checked as C++17, where it reports C4834 or C4858.
set(source "${SOURCE_DIR}/tests/cpp/nodiscard_compile.cpp")
file(STRINGS "${source}" source_lines)
set(expected "")
set(line_number 0)
foreach(line IN LISTS source_lines)
  math(EXPR line_number "${line_number} + 1")
  if(line MATCHES "/\\* DISCARDED \\*/")
    list(APPEND expected ${line_number})
  endif()
endforeach()
list(LENGTH expected expected_count)
if(expected_count EQUAL 0)
  message(FATAL_ERROR "No DISCARDED lines found in ${source}")
endif()

file(MAKE_DIRECTORY "${BINARY_DIR}")
# The compiled list covers the footgun wrappers too.
list(APPEND EXTRA_FLAGS -DTC_FOOTGUN_SHORT_TAGS=1 -DTC_FOOTGUN_EAX_PRIME=1 -DTC_FOOTGUN_RSA_RAW=1)
if(MSVC_COMPILER)
  set(standards 17)
  # A Visual Studio generator runs tests without the compiler environment, so
  # cl.exe finds no standard headers. Take INCLUDE from the toolset's own
  # vcvarsall.bat, which sits beside the compiler's VC directory.
  if(NOT DEFINED ENV{INCLUDE})
    get_filename_component(compiler_dir "${CXX_COMPILER}" DIRECTORY)
    get_filename_component(target_arch "${compiler_dir}" NAME)
    get_filename_component(vc_dir "${compiler_dir}/../../../../../.." ABSOLUTE)
    set(vcvars "${vc_dir}/Auxiliary/Build/vcvarsall.bat")
    if(EXISTS "${vcvars}")
      file(TO_NATIVE_PATH "${vcvars}" vcvars_native)
      file(TO_NATIVE_PATH "${BINARY_DIR}/nodiscard_include.bat" script_native)
      file(WRITE "${BINARY_DIR}/nodiscard_include.bat"
        "@call \"${vcvars_native}\" ${target_arch} >nul\r\n@echo %INCLUDE%\r\n")
      execute_process(COMMAND cmd /c "${script_native}"
        OUTPUT_VARIABLE include_path OUTPUT_STRIP_TRAILING_WHITESPACE)
      set(ENV{INCLUDE} "${include_path}")
    endif()
  endif()
else()
  set(standards 11 17)
endif()
foreach(standard IN LISTS standards)
  if(MSVC_COMPILER)
    set(command "${CXX_COMPILER}" ${EXTRA_FLAGS} /nologo /std:c++${standard} /W3 /c
      "/Fo${BINARY_DIR}/nodiscard_compile_${standard}.obj" /I "${SOURCE_DIR}/src" "${source}")
    set(pattern "nodiscard_compile\\.cpp\\([0-9]+[,0-9]*\\) *: warning C48(34|58)")
  else()
    set(command "${CXX_COMPILER}" ${EXTRA_FLAGS} -std=c++${standard} -c
      -o "${BINARY_DIR}/nodiscard_compile_${standard}.o"
      -Wunused-result -fno-diagnostics-color -I "${SOURCE_DIR}/src" "${source}")
    set(pattern "nodiscard_compile\\.cpp:[0-9]+:[0-9]+: warning: [^\n]*\\[-Wunused-result\\]")
  endif()
  execute_process(COMMAND ${command}
    RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE errors)
  if(result)
    message(FATAL_ERROR "C++${standard} compile failed:\n${output}${errors}")
  endif()
  # MSVC writes diagnostics to standard output.
  string(APPEND errors "${output}")
  string(REGEX MATCHALL "${pattern}" diagnostics "${errors}")
  set(warned "")
  foreach(diagnostic IN LISTS diagnostics)
    string(REGEX REPLACE "^nodiscard_compile\\.cpp[:(]([0-9]+).*" "\\1" warned_line "${diagnostic}")
    list(APPEND warned ${warned_line})
  endforeach()
  list(REMOVE_DUPLICATES warned)
  list(SORT warned COMPARE NATURAL)
  if(NOT warned STREQUAL expected)
    set(missing ${expected})
    if(warned)
      list(REMOVE_ITEM missing ${warned})
    endif()
    set(extra ${warned})
    list(REMOVE_ITEM extra ${expected})
    message(FATAL_ERROR "C++${standard} unused-result diagnostics differ.\n"
      "Lines without a warning: ${missing}\nUnexpected warning lines: ${extra}\n${errors}")
  endif()
endforeach()

# SPDX-License-Identifier: GPL-2.0-or-later
# Run COMMAND with the ;-separated ARGUMENTS and require EXPECTED as its exit
# status. CTest's WILL_FAIL also accepts a crash.
execute_process(COMMAND "${COMMAND}" ${ARGUMENTS} RESULT_VARIABLE status)
if(NOT status STREQUAL EXPECTED)
  message(FATAL_ERROR "${COMMAND} exited with '${status}', expected ${EXPECTED}")
endif()

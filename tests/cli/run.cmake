# Runs cidrmatch once and compares its standard output and exit status.
#   CIDRMATCH  path to the executable
#   ARGS       arguments separated by "|"
#   INPUT      file connected to standard input
#   EXPECTED   file with the expected standard output (empty: no output)
#   RC         expected exit status
cmake_minimum_required(VERSION 3.14)

string(REPLACE "|" ";" args "${ARGS}")
execute_process(
    COMMAND "${CIDRMATCH}" ${args}
    INPUT_FILE "${INPUT}"
    OUTPUT_VARIABLE out
    ERROR_VARIABLE err
    RESULT_VARIABLE rc)
string(REPLACE "\r\n" "\n" out "${out}")

if(NOT "${rc}" STREQUAL "${RC}")
    message(FATAL_ERROR
        "exit status ${rc}, expected ${RC}\nstdout:\n${out}\nstderr:\n${err}")
endif()

set(want "")
if(NOT "${EXPECTED}" STREQUAL "")
    file(READ "${EXPECTED}" want)
    string(REPLACE "\r\n" "\n" want "${want}")
endif()
if(NOT "${out}" STREQUAL "${want}")
    message(FATAL_ERROR
        "stdout differs\n--- got ---\n${out}--- expected ---\n${want}")
endif()

cmake_minimum_required(VERSION 3.16)
project(permission-auditor LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(SANITIZE "Build with AddressSanitizer and UBSan" OFF)

add_compile_options(-Wall -Wextra -Wpedantic -Werror)
if(SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all -g)
  add_link_options(-fsanitize=address,undefined)
endif()

# Everything except main, so the unit tests can link it too.
add_library(auditor STATIC
  src/accounts.cpp
  src/escape.cpp
  src/options.cpp
  src/output.cpp
  src/rules.cpp
  src/scanner.cpp
)
target_include_directories(auditor PUBLIC src)

add_executable(permission-auditor src/main.cpp)
target_link_libraries(permission-auditor PRIVATE auditor)

enable_testing()

add_executable(unit-tests tests/unit_tests.cpp)
target_link_libraries(unit-tests PRIVATE auditor)
add_test(NAME unit COMMAND unit-tests)

add_executable(scan-tests tests/scan_tests.cpp)
target_link_libraries(scan-tests PRIVATE auditor)
add_test(NAME scan COMMAND scan-tests)

find_package(Python3 REQUIRED COMPONENTS Interpreter)
add_test(NAME end-to-end
  COMMAND Python3::Interpreter ${CMAKE_SOURCE_DIR}/tests/end_to_end.py
          $<TARGET_FILE:permission-auditor> -v)

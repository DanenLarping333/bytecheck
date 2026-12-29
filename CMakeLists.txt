cmake_minimum_required(VERSION 3.28)
project(bytecheck VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(BYTECHECK_ENABLE_SANITIZERS "Enable ASan/UBSan when supported by the compiler" OFF)

set(BYTECHECK_COMMON_WARNINGS "")
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  list(APPEND BYTECHECK_COMMON_WARNINGS
    -Wall
    -Wextra
    -Wpedantic
    -Wconversion
    -Wsign-conversion
    -Wshadow
  )
endif()

set(BYTECHECK_CORE_SOURCES
  src/scanner.cpp
  src/path_policy.cpp
  src/engine.cpp
  src/report.cpp
)

if(WIN32)
  list(APPEND BYTECHECK_CORE_SOURCES src/fs_adapter_win.cpp)
else()
  list(APPEND BYTECHECK_CORE_SOURCES src/fs_adapter_posix.cpp)
endif()

add_library(bytecheck_core STATIC ${BYTECHECK_CORE_SOURCES})
target_include_directories(bytecheck_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_compile_options(bytecheck_core PRIVATE ${BYTECHECK_COMMON_WARNINGS})

if(BYTECHECK_ENABLE_SANITIZERS AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(bytecheck_core PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
  target_link_options(bytecheck_core PUBLIC -fsanitize=address,undefined)
endif()

add_executable(bytecheck src/main.cpp)
target_link_libraries(bytecheck PRIVATE bytecheck_core)
if(WIN32)
  target_link_libraries(bytecheck PRIVATE shell32)
endif()
target_compile_options(bytecheck PRIVATE ${BYTECHECK_COMMON_WARNINGS})

include(CTest)
if(BUILD_TESTING)
  add_executable(scanner_test tests/scanner_test.cpp)
  target_link_libraries(scanner_test PRIVATE bytecheck_core)
  target_compile_options(scanner_test PRIVATE ${BYTECHECK_COMMON_WARNINGS})
  add_test(NAME scanner_test COMMAND scanner_test)

  add_executable(adapter_test tests/adapter_test.cpp)
  target_link_libraries(adapter_test PRIVATE bytecheck_core)
  target_compile_options(adapter_test PRIVATE ${BYTECHECK_COMMON_WARNINGS})
  add_test(NAME adapter_test COMMAND adapter_test)

  add_executable(cli_test tests/cli_test.cpp)
  target_link_libraries(cli_test PRIVATE bytecheck_core)
  target_compile_options(cli_test PRIVATE ${BYTECHECK_COMMON_WARNINGS})
  target_compile_definitions(cli_test PRIVATE
    BYTECHECK_BIN_PATH="$<TARGET_FILE:bytecheck>"
    BYTECHECK_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
  )
  add_test(NAME cli_test COMMAND cli_test)
endif()

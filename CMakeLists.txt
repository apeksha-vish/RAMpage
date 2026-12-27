cmake_minimum_required(VERSION 3.20)

project(RAMpage LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(RAMPAGE_BUILD_TESTS "Build RAMpage automated tests" ON)

add_library(rampage_core STATIC
    src/core/CpuCalculator.cpp
    src/core/MetadataCache.cpp
    src/core/ProtectionPolicy.cpp
    src/core/SnapshotStore.cpp
    src/system/PollingWorker.cpp
    src/system/ProcessController.cpp
    src/system/ProcessScanner.cpp
    src/system/Win32ProcessApi.cpp
    src/app/ConsoleView.cpp
)

target_include_directories(rampage_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

if(WIN32)
    target_compile_definitions(rampage_core PUBLIC
        WIN32_LEAN_AND_MEAN
        NOMINMAX
    )
    target_link_libraries(rampage_core PUBLIC
        psapi
        user32
        advapi32
    )
endif()

if(MSVC)
    target_compile_options(rampage_core PRIVATE /W4 /permissive- /utf-8)
else()
    target_compile_options(rampage_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(RAMpage
    src/main.cpp
)
target_link_libraries(RAMpage PRIVATE rampage_core)

if(MSVC)
    target_compile_options(RAMpage PRIVATE /W4 /permissive- /utf-8)
else()
    target_compile_options(RAMpage PRIVATE -Wall -Wextra -Wpedantic)
endif()

if(RAMPAGE_BUILD_TESTS)
    enable_testing()

    add_executable(rampage_disposable_target
        tests/disposable_target.cpp
    )

    add_executable(rampage_tests
        tests/test_main.cpp
    )
    target_link_libraries(rampage_tests PRIVATE rampage_core)
    add_dependencies(rampage_tests rampage_disposable_target)

    if(MSVC)
        target_compile_options(rampage_tests PRIVATE /W4 /permissive- /utf-8)
    else()
        target_compile_options(rampage_tests PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    add_test(NAME rampage_tests COMMAND rampage_tests)
endif()

cmake_minimum_required(VERSION 3.14)

project(cidrset
    VERSION 0.1.0
    DESCRIPTION "IPv4/IPv6 CIDR sets with longest-prefix match"
    HOMEPAGE_URL "https://github.com/thanhan92f1/cidrset"
    LANGUAGES C)

set(CIDRSET_TOP_LEVEL OFF)
if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
    set(CIDRSET_TOP_LEVEL ON)
endif()

option(CIDRSET_BUILD_TESTS "Build the unit tests" ${CIDRSET_TOP_LEVEL})
option(CIDRSET_INSTALL "Generate install rules" ${CIDRSET_TOP_LEVEL})
option(CIDRSET_WERROR "Treat compiler warnings as errors" OFF)
option(CIDRSET_SANITIZE "Build with AddressSanitizer and UBSan (GCC/Clang)" OFF)
option(CIDRSET_BUILD_TOOLS "Build the cidrmatch command line tool" ${CIDRSET_TOP_LEVEL})
option(CIDRSET_BUILD_BENCH "Build the lookup benchmark" OFF)
option(CIDRSET_FUZZ "Build the libFuzzer target (Clang only)" OFF)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(CIDRSET_TOP_LEVEL)
    # Keep executables and DLLs together so tests find a shared build.
    set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/bin")
endif()

include(GNUInstallDirs)

if(CIDRSET_SANITIZE)
    if(MSVC)
        message(FATAL_ERROR "CIDRSET_SANITIZE is only supported with GCC/Clang")
    endif()
    add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all
                        -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

if(CIDRSET_FUZZ)
    if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "CIDRSET_FUZZ requires Clang (libFuzzer)")
    endif()
    add_compile_options(-fsanitize=fuzzer-no-link,address,undefined
                        -fno-sanitize-recover=all -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

# Warning flags applied to every target of this project.
function(cidrset_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4)
        if(CIDRSET_WERROR)
            target_compile_options(${target} PRIVATE /WX)
        endif()
        target_compile_definitions(${target} PRIVATE _CRT_SECURE_NO_WARNINGS)
    else()
        target_compile_options(${target} PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes
            -Wmissing-prototypes -Wpointer-arith -Wcast-qual)
        if(CIDRSET_WERROR)
            target_compile_options(${target} PRIVATE -Werror)
        endif()
    endif()
endfunction()

add_library(cidrset
    src/addr.c
    src/set.c)
add_library(cidrset::cidrset ALIAS cidrset)
target_include_directories(cidrset PUBLIC
    $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
target_compile_definitions(cidrset PRIVATE CIDRSET_BUILDING)
if(BUILD_SHARED_LIBS)
    target_compile_definitions(cidrset PUBLIC CIDRSET_SHARED)
endif()
set_target_properties(cidrset PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
    C_VISIBILITY_PRESET hidden)
cidrset_warnings(cidrset)

if(CIDRSET_BUILD_TOOLS)
    add_executable(cidrmatch tools/cidrmatch.c)
    target_link_libraries(cidrmatch PRIVATE cidrset::cidrset)
    cidrset_warnings(cidrmatch)
endif()

if(CIDRSET_BUILD_BENCH)
    add_executable(cidrset_bench bench/bench.c)
    target_link_libraries(cidrset_bench PRIVATE cidrset::cidrset)
    cidrset_warnings(cidrset_bench)
endif()

if(CIDRSET_FUZZ)
    add_executable(fuzz_cidr fuzz/fuzz_cidr.c)
    target_link_libraries(fuzz_cidr PRIVATE cidrset::cidrset)
    target_link_options(fuzz_cidr PRIVATE -fsanitize=fuzzer)
endif()

if(CIDRSET_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

if(CIDRSET_INSTALL)
    include(CMakePackageConfigHelpers)

    install(TARGETS cidrset
        EXPORT cidrsetTargets
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
        INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
    install(DIRECTORY include/cidrset DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
    if(TARGET cidrmatch)
        install(TARGETS cidrmatch RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    endif()
    install(EXPORT cidrsetTargets
        NAMESPACE cidrset::
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/cidrset)

    configure_package_config_file(
        cmake/cidrsetConfig.cmake.in
        ${PROJECT_BINARY_DIR}/cidrsetConfig.cmake
        INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/cidrset)
    write_basic_package_version_file(
        ${PROJECT_BINARY_DIR}/cidrsetConfigVersion.cmake
        COMPATIBILITY SameMinorVersion)
    install(FILES
        ${PROJECT_BINARY_DIR}/cidrsetConfig.cmake
        ${PROJECT_BINARY_DIR}/cidrsetConfigVersion.cmake
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/cidrset)

    if(BUILD_SHARED_LIBS)
        set(CIDRSET_PC_CFLAGS "-DCIDRSET_SHARED")
    else()
        set(CIDRSET_PC_CFLAGS "")
    endif()
    configure_file(cmake/cidrset.pc.in ${PROJECT_BINARY_DIR}/cidrset.pc @ONLY)
    install(FILES ${PROJECT_BINARY_DIR}/cidrset.pc
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)
endif()

cmake_minimum_required(VERSION 3.20)

# Project definition
project(KnishIOClientCPP
    VERSION 2.5.0
    DESCRIPTION "KnishIO DLT Client SDK for C++"
    HOMEPAGE_URL "https://github.com/knishio"
    LANGUAGES CXX C  # Enable C for mlkem-native integration
)

# Modern C++ standards
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# C standards for mlkem-native
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# Emit compile_commands.json for clang-tidy (the `lint` target below) + IDE tooling.
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Build configuration
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
    set_property(CACHE CMAKE_BUILD_TYPE PROPERTY STRINGS "Debug" "Release" "MinSizeRel" "RelWithDebInfo")
endif()

# Tune for the building machine's exact CPU. Correct for local builds, and WRONG for
# any binary that will be distributed: -march=native emits instructions for the build
# host's microarchitecture, so a release built on a CI runner can SIGILL on a user's
# older CPU. Defaults ON so local and benchmark builds are byte-for-byte unchanged;
# the publish workflow sets it OFF to produce portable release artifacts.
option(KNISHIO_NATIVE_ARCH "Optimize for the build host's CPU (-march=native). Turn OFF for distributable binaries." ON)
option(KNISHIO_USE_KCORE "Use the KnishIO Crypto Core (kcore) for WOTS+ chains/address and ML-KEM" OFF)
option(KNISHIO_ENABLE_SANITIZERS "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

if(KNISHIO_NATIVE_ARCH)
    set(_KNISHIO_ARCH_FLAGS " -march=native -mtune=native")
else()
    set(_KNISHIO_ARCH_FLAGS "")
    message(STATUS "KNISHIO_NATIVE_ARCH=OFF — building portable binaries (no -march=native)")
endif()

# Compiler-specific optimizations
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    # Performance optimizations for Release builds
    set(CMAKE_CXX_FLAGS_RELEASE "-O3${_KNISHIO_ARCH_FLAGS} -DNDEBUG")
    set(CMAKE_CXX_FLAGS_RELWITHDEBINFO "-O2 -g${_KNISHIO_ARCH_FLAGS} -DNDEBUG")
    
    # Security hardening flags
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fstack-protector-strong -D_FORTIFY_SOURCE=2")
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fPIE -fPIC")
    
    # Warning flags
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -Wextra -Wpedantic")
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wshadow -Wconversion -Wsign-conversion")
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wunused -Wformat=2")
    
elseif(CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
    # MSVC optimizations and warnings
    set(CMAKE_CXX_FLAGS_RELEASE "/O2 /DNDEBUG")
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} /W4 /permissive-")
    
    # Security flags for MSVC
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} /GS /DYNAMICBASE /NXCOMPAT")
endif()

# Sanitizers apply to every target defined below (library, tests, examples) and to the link.
if(KNISHIO_ENABLE_SANITIZERS)
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")   # GNU, Clang, AppleClang
        add_compile_options(-fsanitize=address -fsanitize=undefined)
        add_link_options(-fsanitize=address -fsanitize=undefined)
    else()
        message(FATAL_ERROR "KNISHIO_ENABLE_SANITIZERS needs GCC or Clang, not ${CMAKE_CXX_COMPILER_ID}")
    endif()
endif()

# Include directories
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/src)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/include)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/src/third_party)

# mlkem-native include directories for ML-KEM (both parameter sets) JavaScript compatibility
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/external/mlkem-native/mlkem/src)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/external/mlkem-native/mlkem)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/external/mlkem-native/test)

# Find required dependencies
find_package(PkgConfig REQUIRED)

# Find libsodium
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
if(NOT SODIUM_FOUND)
    # Fallback for systems without pkg-config
    find_library(SODIUM_LIBRARY NAMES sodium libsodium REQUIRED)
    find_path(SODIUM_INCLUDE_DIR NAMES sodium.h REQUIRED)
    
    # Create imported target manually
    add_library(PkgConfig::SODIUM UNKNOWN IMPORTED)
    set_target_properties(PkgConfig::SODIUM PROPERTIES
        IMPORTED_LOCATION ${SODIUM_LIBRARY}
        INTERFACE_INCLUDE_DIRECTORIES ${SODIUM_INCLUDE_DIR}
    )
endif()

# Required dependencies
find_package(CURL REQUIRED)
find_package(Threads REQUIRED)
# OpenSSL for portable AES-256-GCM (EVP) — replaces libsodium's AES-NI-gated AEAD
# so ML-KEM message decrypt runs on any platform (mirrors the C SDK).
find_package(OpenSSL REQUIRED)

message(STATUS "Found CURL: HTTP client support enabled")
set(KNISHIO_HTTP_SUPPORT ON)

# Configure header file
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/src/knishio_config.h.in"
    "${CMAKE_CURRENT_BINARY_DIR}/include/knishio_config.h"
)
include_directories("${CMAKE_CURRENT_BINARY_DIR}/include")

# mlkem-native source file for multilevel FIPS 203 compatibility
set(MLKEM_NATIVE_SOURCES
    src/crypto/mlkem_native_multilevel.c
)
# mldsa-native v2.1.0 (FIPS 204), ML-DSA-87 only, portable C, prefix mldsa87. The unit selects its
# configuration file by a path relative to mldsa-native's own sources and every other include is
# relative and quoted, so it needs no include directory and cannot pick up mlkem-native's headers
# of the same names (sys.h, common.h) through the global -I list above.
if(NOT EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/external/mldsa-native/mldsa/mldsa_native.c)
    message(FATAL_ERROR "external/mldsa-native is missing: run `git submodule update --init external/mldsa-native`")
endif()
set(MLDSA_NATIVE_SOURCES
    src/crypto/mldsa_native_unit.c
)
# Source files
set(KNISHIO_SOURCES
    src/Atom.cpp
    src/Molecule.cpp
    src/Wallet.cpp
    src/MlDsa.cpp
    src/TokenUnit.cpp
    src/crypto.cpp
    src/crypto_bigint.cpp
    src/utility.cpp
    src/KnishIOClient.cpp
    src/Recovery.cpp
    src/http/GraphQLClient.cpp
    src/response/Response.cpp
    src/query/Query.cpp
    src/query/QueryBalance.cpp
    src/mutation/Mutation.cpp
    src/third_party/Keccak/Keccak-readable-and-compact.cpp
    src/storage/StorageBackend.cpp
    src/storage/SecretEnvelope.cpp
    src/storage/SecretStorageProvider.cpp
    ${MLKEM_NATIVE_SOURCES}
    ${MLDSA_NATIVE_SOURCES}
)

# Create the main library (SHARED — the VERSION/SOVERSION properties below imply a .dylib;
# the SHARED keyword was previously omitted, so it silently built a static .a. The explicit
# static variant is knishio-client-cpp-static below.)
add_library(knishio-client-cpp SHARED ${KNISHIO_SOURCES})

# Set library properties
set_target_properties(knishio-client-cpp PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
    OUTPUT_NAME "knishio-client-cpp"
    EXPORT_NAME "ClientCPP"
)

# Target compile features
target_compile_features(knishio-client-cpp PUBLIC cxx_std_20)

# mlkem-native configuration for ML-KEM multilevel build
target_compile_definitions(knishio-client-cpp PUBLIC
    HAVE_MLKEM_NATIVE=1
    MLK_CONFIG_MULTILEVEL_BUILD=1
    MLK_CONFIG_NO_SUPERCOP=1
    MLK_CONFIG_NO_RANDOMIZED_API=1
)

# Link libraries
target_link_libraries(knishio-client-cpp
    PUBLIC
        PkgConfig::SODIUM
        OpenSSL::Crypto
        CURL::libcurl
        Threads::Threads
)

# Include directories for the target
target_include_directories(knishio-client-cpp
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src/third_party>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/include>
        $<INSTALL_INTERFACE:include>
        $<INSTALL_INTERFACE:include/knishio>
)

# HTTP client support (optional - only if source file exists)
if(KNISHIO_HTTP_SUPPORT AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/src/http_client.cpp")
    target_sources(knishio-client-cpp PRIVATE src/http_client.cpp)
    target_link_libraries(knishio-client-cpp PUBLIC CURL::libcurl)
    target_compile_definitions(knishio-client-cpp PUBLIC KNISHIO_HTTP_SUPPORT=1)
    message(STATUS "HTTP client implementation: enabled")
elseif(KNISHIO_HTTP_SUPPORT)
    message(STATUS "HTTP client implementation: disabled (source file not found)")
    set(KNISHIO_HTTP_SUPPORT OFF)
endif()

# Create static library variant
add_library(knishio-client-cpp-static STATIC ${KNISHIO_SOURCES})
set_target_properties(knishio-client-cpp-static PROPERTIES
    OUTPUT_NAME "knishio-client-cpp-static"
    EXPORT_NAME "ClientCPPStatic"
)
target_compile_features(knishio-client-cpp-static PUBLIC cxx_std_20)

target_compile_definitions(knishio-client-cpp-static PUBLIC
    HAVE_MLKEM_NATIVE=1
    MLK_CONFIG_MULTILEVEL_BUILD=1
    MLK_CONFIG_NO_SUPERCOP=1
    MLK_CONFIG_NO_RANDOMIZED_API=1
)

target_link_libraries(knishio-client-cpp-static
    PUBLIC
        PkgConfig::SODIUM
        OpenSSL::Crypto
        CURL::libcurl
        Threads::Threads
)
target_include_directories(knishio-client-cpp-static
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src/third_party>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/include>
        $<INSTALL_INTERFACE:include>
        $<INSTALL_INTERFACE:include/knishio>
)

if(KNISHIO_HTTP_SUPPORT AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/src/http_client.cpp")
    target_sources(knishio-client-cpp-static PRIVATE src/http_client.cpp)
    target_link_libraries(knishio-client-cpp-static PUBLIC CURL::libcurl)
    target_compile_definitions(knishio-client-cpp-static PUBLIC KNISHIO_HTTP_SUPPORT=1)
endif()

# Optional kcore backend: WOTS+ chains/address and ML-KEM go through the shared KnishIO Crypto
# Core when it is linked; the SDK's own mlkem-native and SHAKE code stays compiled for the OFF
# build, ineligible inputs, and every other SHAKE call. Set CMAKE_PREFIX_PATH to the extracted
# KnishIOCryptoCore package root. The static library's export still names KnishIO::kcore-static,
# so the installed package config finds kcore again (KNISHIO_CONFIG_DEPS).
set(KNISHIO_CONFIG_DEPS "")
if(KNISHIO_USE_KCORE)
    find_package(KnishIOCryptoCore 0.2.1 CONFIG REQUIRED)
    # ML-DSA-87 entered kcore in 0.3.0; with an older kcore the vendored mldsa-native signs.
    if(KnishIOCryptoCore_VERSION VERSION_GREATER_EQUAL 0.3.0)
        set(KNISHIO_KCORE_HAS_MLDSA ON)
        message(STATUS "kcore: ML-DSA-87 through kcore")
    else()
        set(KNISHIO_KCORE_HAS_MLDSA OFF)
        message(STATUS "kcore: ML-DSA-87 through the vendored mldsa-native (kcore < 0.3.0)")
    endif()
    foreach(_knishio_lib knishio-client-cpp knishio-client-cpp-static)
        target_link_libraries(${_knishio_lib} PRIVATE KnishIO::kcore-static)
        target_compile_definitions(${_knishio_lib} PRIVATE KNISHIO_HAVE_KCORE=1)
        if(KNISHIO_KCORE_HAS_MLDSA)
            target_compile_definitions(${_knishio_lib} PRIVATE KNISHIO_KCORE_HAS_MLDSA=1)
        endif()
    endforeach()
    # kcore.h gives kcore_* default visibility, so without this the shared library would
    # re-export the whole kcore API next to the SDK's own.
    if(APPLE)
        target_link_options(knishio-client-cpp PRIVATE "LINKER:-load_hidden,$<TARGET_FILE:KnishIO::kcore-static>")
    elseif(NOT WIN32)
        target_link_options(knishio-client-cpp PRIVATE "LINKER:--exclude-libs,libkcore.a")
    endif()
    string(APPEND KNISHIO_CONFIG_DEPS "find_dependency(KnishIOCryptoCore ${KnishIOCryptoCore_VERSION} CONFIG)\n")
    message(STATUS "kcore: KnishIOCryptoCore ${KnishIOCryptoCore_VERSION}")
endif()

# Create alias targets
add_library(KnishIO::ClientCPP ALIAS knishio-client-cpp)
add_library(KnishIO::ClientCPPStatic ALIAS knishio-client-cpp-static)

# Testing support
option(KNISHIO_BUILD_TESTS "Build KnishIO tests" ON)
if(KNISHIO_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

# Examples
option(KNISHIO_BUILD_EXAMPLES "Build KnishIO examples" ON)
if(KNISHIO_BUILD_EXAMPLES)
    add_executable(query_balance_example examples/query_balance.cpp)
    target_link_libraries(query_balance_example 
        PRIVATE 
            knishio-client-cpp
            CURL::libcurl
            PkgConfig::SODIUM
            Threads::Threads
    )
    target_include_directories(query_balance_example
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}
            ${CMAKE_CURRENT_SOURCE_DIR}/src
            ${CMAKE_CURRENT_SOURCE_DIR}/include
            ${CMAKE_CURRENT_SOURCE_DIR}/src/third_party
    )
endif()

# Documentation support
find_package(Doxygen QUIET)
if(DOXYGEN_FOUND)
    option(KNISHIO_BUILD_DOCS "Build KnishIO documentation" OFF)
    if(KNISHIO_BUILD_DOCS)
        add_subdirectory(docs)
    endif()
endif()

# Installation
include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

# Install targets
install(TARGETS knishio-client-cpp knishio-client-cpp-static
    EXPORT KnishIOClientCPPTargets
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

# Install the public headers as a tree that mirrors how they include each other. The
# top-level headers sit in include/knishio/ and include "TokenUnit.h" as a sibling; the rest
# include "exception/…", "storage/…", "query/…" and "third_party/…" relative to
# include/knishio, which the exported targets put on the include path next to include/.
# include/storage/*.h are in-tree "../../src/storage/…" wrappers and are not installed: the
# real src/storage headers are.
install(FILES
    src/Atom.h
    src/AtomsNotFoundException.h
    src/KnishIOClient.h
    src/MlDsa.h
    src/Molecule.h
    src/Recovery.h
    src/TokenUnit.h
    src/Wallet.h
    src/crypto.h
    src/crypto_bigint.h
    src/utility.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/knishio
)
install(FILES src/exception/KnishIOException.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/knishio/exception
)
install(FILES
    src/storage/SecretEnvelope.h
    src/storage/SecretStorageException.h
    src/storage/SecretStorageProvider.h
    src/storage/SecureMemory.h
    src/storage/StorageBackend.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/knishio/storage
)
install(FILES include/http/GraphQLClient.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/knishio/http
)
install(FILES include/response/Response.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/knishio/response
)
install(FILES include/query/Query.h include/query/QueryBalance.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/knishio/query
)
install(FILES include/mutation/Mutation.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/knishio/mutation
)

# Install third-party headers
install(DIRECTORY src/third_party/
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/knishio/third_party
    FILES_MATCHING PATTERN "*.h" PATTERN "*.hpp"
)

# Install config header
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/include/knishio_config.h"
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/knishio
)

# Create and install CMake config files
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/KnishIOClientCPPConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)

configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/KnishIOClientCPPConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/KnishIOClientCPPConfig.cmake"
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/KnishIOClientCPP
    PATH_VARS CMAKE_INSTALL_INCLUDEDIR CMAKE_INSTALL_LIBDIR
)

install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/KnishIOClientCPPConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/KnishIOClientCPPConfigVersion.cmake"
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/KnishIOClientCPP
)

install(EXPORT KnishIOClientCPPTargets
    FILE KnishIOClientCPPTargets.cmake
    NAMESPACE KnishIO::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/KnishIOClientCPP
)

# Package configuration
set(CPACK_PACKAGE_NAME "KnishIOClientCPP")
set(CPACK_PACKAGE_VERSION ${PROJECT_VERSION})
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY ${PROJECT_DESCRIPTION})
set(CPACK_PACKAGE_VENDOR "KnishIO")
set(CPACK_PACKAGE_CONTACT "support@knishio.com")
set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_CURRENT_SOURCE_DIR}/LICENSE")
set(CPACK_RESOURCE_FILE_README "${CMAKE_CURRENT_SOURCE_DIR}/README.md")

# Platform-specific packaging
if(WIN32)
    set(CPACK_GENERATOR "ZIP;NSIS")
elseif(APPLE)
    set(CPACK_GENERATOR "ZIP;DragNDrop")
else()
    set(CPACK_GENERATOR "TGZ;DEB;RPM")
endif()

# C++ SDK Self-Test executable (follows JavaScript SDK pattern with modern C++20)
add_executable(cpp_self_test self-test-compatible.cpp)
target_link_libraries(cpp_self_test PRIVATE
    knishio-client-cpp-static
    PkgConfig::SODIUM
    Threads::Threads
)
target_include_directories(cpp_self_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

# Modern C++20 features and optimization
target_compile_features(cpp_self_test PRIVATE cxx_std_20)
target_compile_definitions(cpp_self_test PRIVATE
    KNISHIO_SELF_TEST_BUILD
    _GNU_SOURCE  # Enable GNU extensions for better compatibility
)

# Add compiler-specific flags for self-test
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    target_compile_options(cpp_self_test PRIVATE
        -fconcepts-diagnostics-depth=3  # Better concepts error messages (GCC only)
        -ftemplate-backtrace-limit=50   # Better template error reporting
    )
elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    target_compile_options(cpp_self_test PRIVATE
        -ftemplate-backtrace-limit=50   # Better template error reporting
    )
endif()

# Install self-test binary
install(TARGETS cpp_self_test DESTINATION bin)

# clang-tidy static-analysis lint gate (cycle 114). Lints the project sources under
# src/ (EXCLUDING src/third_party vendored code) against the conservative .clang-tidy
# baseline (bugprone-/performance-* real-bug checks; the readability/modernize/
# cppcoreguidelines style firehose is left off). Read-only (no --fix) → cannot move the
# frozen self-test molecular hashes. Run: `cmake --build build --target lint`.
find_program(CLANG_TIDY_EXE NAMES clang-tidy HINTS /opt/homebrew/opt/llvm/bin)
if(CLANG_TIDY_EXE)
    file(GLOB_RECURSE KNISHIO_LINT_SOURCES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp)
    list(FILTER KNISHIO_LINT_SOURCES EXCLUDE REGEX "/third_party/")
    # On macOS the build uses Apple clang (/usr/bin/c++), whose implicit SDK sysroot
    # differs from Homebrew LLVM clang-tidy → pass the SDK sysroot so <string> etc. resolve.
    set(KNISHIO_TIDY_EXTRA "")
    if(APPLE)
        execute_process(COMMAND xcrun --show-sdk-path
            OUTPUT_VARIABLE KNISHIO_MACOS_SDK OUTPUT_STRIP_TRAILING_WHITESPACE)
        set(KNISHIO_TIDY_EXTRA --extra-arg=-isysroot${KNISHIO_MACOS_SDK})
    endif()
    add_custom_target(lint
        COMMAND ${CLANG_TIDY_EXE} ${KNISHIO_TIDY_EXTRA} -p ${CMAKE_BINARY_DIR} ${KNISHIO_LINT_SOURCES}
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
        COMMENT "Running clang-tidy static analysis (lint gate)"
        VERBATIM)
else()
    message(STATUS "  clang-tidy: NOT found — `lint` target unavailable")
endif()

include(CPack)

# Print configuration summary
message(STATUS "")
message(STATUS "KnishIO Client C++ SDK Configuration Summary:")
message(STATUS "  Version: ${PROJECT_VERSION}")
message(STATUS "  Build type: ${CMAKE_BUILD_TYPE}")
message(STATUS "  C++ standard: ${CMAKE_CXX_STANDARD}")
message(STATUS "  Compiler: ${CMAKE_CXX_COMPILER_ID}")
message(STATUS "  libsodium: ${SODIUM_LIBRARIES}")
message(STATUS "  HTTP support: ${KNISHIO_HTTP_SUPPORT}")
message(STATUS "  Build tests: ${KNISHIO_BUILD_TESTS}")
if(DOXYGEN_FOUND)
    message(STATUS "  Build docs: ${KNISHIO_BUILD_DOCS}")
endif()
message(STATUS "  Install prefix: ${CMAKE_INSTALL_PREFIX}")
message(STATUS "")
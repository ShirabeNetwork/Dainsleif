cmake_minimum_required(VERSION 3.22)

project(Dainsleif
    VERSION 0.1.0
    DESCRIPTION "Standalone modular Android TLS trust-policy testing toolkit (GPLv3)"
    LANGUAGES C CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(DAINSLEIF_BUILD_TESTS "Build host C++20 unit and integration tests" ON)
option(DAINSLEIF_BUILD_COMMUNITY_EXAMPLES "Build compile-time community TLS provider examples (wolfSSL/LibreSSL/mbedTLS)" OFF)
option(DAINSLEIF_ENABLE_SANITIZERS "Enable ASan/UBSan on host builds (non-Android)" OFF)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

# Common compiler & Android 16 KB ELF page alignment flags
add_library(dainsleif_build_options INTERFACE)

target_compile_options(dainsleif_build_options INTERFACE
    -Wall
    -Wextra
    -Wpedantic
    -Wshadow
    -Wno-unused-parameter
    -fvisibility=hidden
)

if(ANDROID)
    # Mandatory Android 15/16 16 KB ELF page alignment
    target_link_options(dainsleif_build_options INTERFACE
        -Wl,-z,max-page-size=16384
        -Wl,-z,common-page-size=16384
        -Wl,--gc-sections
    )
    target_compile_options(dainsleif_build_options INTERFACE
        -ffunction-sections
        -fdata-sections
    )
    include(FetchAndroidPrefabDeps)
    dainsleif_resolve_android_deps()
    message(STATUS "[Dainsleif] Android ABI=${ANDROID_ABI} ShadowHook=${DAINSLEIF_HAVE_SHADOWHOOK} ByteHook=${DAINSLEIF_HAVE_BYTEHOOK} LSPlant=${DAINSLEIF_HAVE_LSPLANT}")
else()
    if(DAINSLEIF_ENABLE_SANITIZERS)
        target_compile_options(dainsleif_build_options INTERFACE
            -fsanitize=address,undefined
            -fno-omit-frame-pointer
        )
        target_link_options(dainsleif_build_options INTERFACE
            -fsanitize=address,undefined
        )
    endif()
endif()

# Core shared library: libdainsleif_core.so (and static/object linkage for tests)
add_subdirectory(core)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/engines/CMakeLists.txt")
    add_subdirectory(engines)
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tls_providers/CMakeLists.txt")
    add_subdirectory(tls_providers)
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/adapters/CMakeLists.txt")
    add_subdirectory(adapters)
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/loaders/CMakeLists.txt")
    add_subdirectory(loaders)
endif()

if(DAINSLEIF_BUILD_TESTS AND NOT ANDROID)
    enable_testing()
    add_subdirectory(tests)
endif()

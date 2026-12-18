# SPDX-License-Identifier: GPL-3.0-or-later
# Dainsleif Dual Loaders:
#   - Root: libdainsleif_zygisk.so (Zygisk API v4 + Root Companion Unix Socket)
#   - Non-Root: libdainsleif_embedded.so (JNI_OnLoad / constructor / controlled config)

add_library(dainsleif_loader_common STATIC
    common/loader_bootstrap.cpp
)
target_include_directories(dainsleif_loader_common PUBLIC
    ${CMAKE_SOURCE_DIR}
)
target_link_libraries(dainsleif_loader_common
    PUBLIC dainsleif_adapters dainsleif_tls_providers dainsleif_engines dainsleif_core
    PRIVATE dainsleif_build_options
)

# Testable Zygisk Companion protocol, root server, and pre/post specialize controller
add_library(dainsleif_zygisk_core STATIC
    dainsleif-zygisk/companion_protocol.cpp
    dainsleif-zygisk/companion_server.cpp
    dainsleif-zygisk/zygisk_loader.cpp
)
target_include_directories(dainsleif_zygisk_core PUBLIC
    ${CMAKE_SOURCE_DIR}
)
target_link_libraries(dainsleif_zygisk_core
    PUBLIC dainsleif_loader_common
    PRIVATE dainsleif_build_options
)

# Root Zygisk API v4 loadable shared module: libdainsleif_zygisk.so
add_library(dainsleif_zygisk SHARED
    dainsleif-zygisk/zygisk_module_entry.cpp
)
target_include_directories(dainsleif_zygisk PUBLIC
    ${CMAKE_SOURCE_DIR}
)
target_link_libraries(dainsleif_zygisk
    PRIVATE dainsleif_zygisk_core dainsleif_build_options
)
if(ANDROID)
    find_library(ANDROID_LOG_LIB log)
    target_link_libraries(dainsleif_zygisk PRIVATE ${ANDROID_LOG_LIB})
endif()

# Testable Non-Root embedded loader logic
add_library(dainsleif_embedded_core STATIC
    dainsleif-embedded/embedded_loader.cpp
)
target_include_directories(dainsleif_embedded_core PUBLIC
    ${CMAKE_SOURCE_DIR}
)
target_link_libraries(dainsleif_embedded_core
    PUBLIC dainsleif_zygisk_core dainsleif_loader_common
    PRIVATE dainsleif_build_options
)

# Non-Root Embedded loadable shared library: libdainsleif_embedded.so
add_library(dainsleif_embedded SHARED
    dainsleif-embedded/embedded_jni_entry.cpp
)
target_include_directories(dainsleif_embedded PUBLIC
    ${CMAKE_SOURCE_DIR}
)
target_link_libraries(dainsleif_embedded
    PRIVATE dainsleif_embedded_core dainsleif_build_options
)
if(ANDROID)
    find_library(ANDROID_LOG_LIB log)
    find_library(ANDROID_NATIVE_LIB android)
    target_link_libraries(dainsleif_embedded PRIVATE ${ANDROID_LOG_LIB} ${ANDROID_NATIVE_LIB})
endif()

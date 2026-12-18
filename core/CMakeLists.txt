add_library(dainsleif_core SHARED
    logging/logger.cpp
    policy/sha256.cpp
    policy/policy_engine.cpp
    config/config.cpp
    diagnostics/diagnostics.cpp
    adapter_manager/adapter_manager.cpp
    lifecycle/runtime.cpp
)

target_include_directories(dainsleif_core PUBLIC
    ${CMAKE_SOURCE_DIR}
)

target_link_libraries(dainsleif_core PRIVATE
    dainsleif_build_options
)

if(ANDROID)
    find_library(ANDROID_LOG_LIB log)
    target_link_libraries(dainsleif_core PRIVATE ${ANDROID_LOG_LIB})
endif()

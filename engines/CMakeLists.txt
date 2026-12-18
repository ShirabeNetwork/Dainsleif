add_library(dainsleif_engines STATIC
    native/native_engine.cpp
    native/shadowhook/shadowhook_backend.cpp
    native/mock_native_backend.cpp
    art/lsplant/art_engine.cpp
    art/lsplant/lsplant_backend.cpp
    art/lsplant/mock_art_backend.cpp
)

target_include_directories(dainsleif_engines PUBLIC
    ${CMAKE_SOURCE_DIR}
)

target_link_libraries(dainsleif_engines
    PUBLIC dainsleif_core
    PRIVATE dainsleif_build_options
)

if(ANDROID)
    if(DAINSLEIF_HAVE_SHADOWHOOK)
        target_compile_definitions(dainsleif_engines PRIVATE DAINSLEIF_HAVE_SHADOWHOOK=1)
        target_link_libraries(dainsleif_engines PRIVATE shadowhook::shadowhook)
    endif()
    if(DAINSLEIF_HAVE_BYTEHOOK)
        target_compile_definitions(dainsleif_engines PRIVATE DAINSLEIF_HAVE_BYTEHOOK=1)
        target_link_libraries(dainsleif_engines PRIVATE bytehook::bytehook)
    endif()
    if(DAINSLEIF_HAVE_LSPLANT)
        target_compile_definitions(dainsleif_engines PRIVATE DAINSLEIF_HAVE_LSPLANT=1)
        target_link_libraries(dainsleif_engines PRIVATE lsplant::lsplant)
    endif()
endif()

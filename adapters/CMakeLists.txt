add_library(dainsleif_adapters STATIC
    conscrypt/conscrypt_adapter.cpp
    okhttp/okhttp_adapter.cpp
    cronet_official/cronet_adapter.cpp
    flutter/flutter_adapter.cpp
    maui/maui_adapter.cpp
    webview/webview_adapter.cpp
    registry.cpp
)

target_include_directories(dainsleif_adapters PUBLIC
    ${CMAKE_SOURCE_DIR}
)

target_link_libraries(dainsleif_adapters
    PUBLIC dainsleif_tls_providers dainsleif_engines dainsleif_core
    PRIVATE dainsleif_build_options
)

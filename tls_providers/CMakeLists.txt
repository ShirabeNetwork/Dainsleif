add_library(dainsleif_tls_providers STATIC
    provider_api/tls_provider_registry.cpp
    boringssl/boringssl_provider.cpp
    openssl/openssl_provider.cpp
)

target_include_directories(dainsleif_tls_providers PUBLIC
    ${CMAKE_SOURCE_DIR}
)

target_link_libraries(dainsleif_tls_providers
    PUBLIC dainsleif_engines dainsleif_core
    PRIVATE dainsleif_build_options
)

if(DAINSLEIF_BUILD_COMMUNITY_EXAMPLES)
    add_library(dainsleif_community_tls_examples STATIC
        community_examples/wolfssl_provider_example.cpp
        community_examples/libressl_provider_example.cpp
        community_examples/mbedtls_provider_example.cpp
    )
    target_include_directories(dainsleif_community_tls_examples PUBLIC
        ${CMAKE_SOURCE_DIR}
    )
    target_link_libraries(dainsleif_community_tls_examples
        PUBLIC dainsleif_tls_providers
        PRIVATE dainsleif_build_options
    )
endif()

add_executable(dainsleif_core_tests
    core_tests.cpp
)
target_link_libraries(dainsleif_core_tests PRIVATE
    dainsleif_core
    dainsleif_build_options
)
add_test(NAME dainsleif_core_tests COMMAND dainsleif_core_tests)

if(TARGET dainsleif_engines)
    add_executable(dainsleif_engines_tests
        engines_tests.cpp
    )
    target_link_libraries(dainsleif_engines_tests PRIVATE
        dainsleif_engines
        dainsleif_core
        dainsleif_build_options
    )
    add_test(NAME dainsleif_engines_tests COMMAND dainsleif_engines_tests)
endif()

if(TARGET dainsleif_tls_providers)
    add_executable(dainsleif_tls_providers_tests
        tls_providers_tests.cpp
    )
    target_link_libraries(dainsleif_tls_providers_tests PRIVATE
        dainsleif_tls_providers
        dainsleif_engines
        dainsleif_core
        dainsleif_build_options
    )
    add_test(NAME dainsleif_tls_providers_tests COMMAND dainsleif_tls_providers_tests)
endif()

if(TARGET dainsleif_adapters)
    add_executable(dainsleif_adapters_tests
        adapters_tests.cpp
    )
    target_link_libraries(dainsleif_adapters_tests PRIVATE
        dainsleif_adapters
        dainsleif_tls_providers
        dainsleif_engines
        dainsleif_core
        dainsleif_build_options
    )
    add_test(NAME dainsleif_adapters_tests COMMAND dainsleif_adapters_tests)
endif()

if(TARGET dainsleif_embedded_core)
    add_executable(dainsleif_loaders_tests
        loaders_tests.cpp
    )
    target_link_libraries(dainsleif_loaders_tests PRIVATE
        dainsleif_embedded_core
        dainsleif_zygisk_core
        dainsleif_loader_common
        dainsleif_adapters
        dainsleif_tls_providers
        dainsleif_engines
        dainsleif_core
        dainsleif_build_options
    )
    add_test(NAME dainsleif_loaders_tests COMMAND dainsleif_loaders_tests)

    add_executable(dainsleif_e2e_integration_tests
        e2e_integration_tests.cpp
    )
    target_link_libraries(dainsleif_e2e_integration_tests PRIVATE
        dainsleif_embedded_core
        dainsleif_zygisk_core
        dainsleif_loader_common
        dainsleif_adapters
        dainsleif_tls_providers
        dainsleif_engines
        dainsleif_core
        dainsleif_build_options
    )
    if(TARGET dainsleif_community_tls_examples)
        add_dependencies(dainsleif_e2e_integration_tests dainsleif_community_tls_examples)
        target_compile_definitions(dainsleif_e2e_integration_tests PRIVATE
            DAINSLEIF_WITH_COMMUNITY_EXAMPLES=1
        )
        if(APPLE)
            target_link_libraries(dainsleif_e2e_integration_tests PRIVATE
                -Wl,-force_load,$<TARGET_FILE:dainsleif_community_tls_examples>
            )
        else()
            target_link_libraries(dainsleif_e2e_integration_tests PRIVATE
                -Wl,--whole-archive dainsleif_community_tls_examples -Wl,--no-whole-archive
            )
        endif()
    endif()
    add_test(NAME dainsleif_e2e_integration_tests COMMAND dainsleif_e2e_integration_tests)
endif()

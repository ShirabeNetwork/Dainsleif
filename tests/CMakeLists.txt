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

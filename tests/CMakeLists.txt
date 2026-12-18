add_executable(dainsleif_core_tests
    core_tests.cpp
)

target_link_libraries(dainsleif_core_tests PRIVATE
    dainsleif_core
    dainsleif_build_options
)

add_test(NAME dainsleif_core_tests COMMAND dainsleif_core_tests)

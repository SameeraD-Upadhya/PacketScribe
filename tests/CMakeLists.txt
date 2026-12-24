function(packetscribe_add_test target_name source_file)
    add_executable(${target_name} ${source_file})
    target_include_directories(${target_name}
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}
            ${CMAKE_SOURCE_DIR}/include
    )
    target_link_libraries(${target_name}
        PRIVATE
            packetscribe_analysis
            packetscribe_core
    )
    packetscribe_apply_options(${target_name})
    add_test(NAME ${target_name} COMMAND ${target_name})
endfunction()

packetscribe_add_test(test_smoke test_smoke.cpp)
packetscribe_add_test(test_fixtures test_fixtures.cpp)
packetscribe_add_test(test_reader test_reader.cpp)
packetscribe_add_test(test_decoders test_decoders.cpp)
packetscribe_add_test(test_flow_table test_flow_table.cpp)
packetscribe_add_test(test_tcp_metrics test_tcp_metrics.cpp)
packetscribe_add_test(test_dns test_dns.cpp)
packetscribe_add_test(test_e2e test_e2e.cpp)
packetscribe_add_test(test_corrupt test_corrupt.cpp)
packetscribe_add_test(test_random_scenarios test_random_scenarios.cpp)
packetscribe_add_test(test_memory_bound test_memory_bound.cpp)

add_executable(bench_large_capture bench_large_capture.cpp)
target_include_directories(bench_large_capture
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/include
)
target_link_libraries(bench_large_capture
    PRIVATE
        packetscribe_analysis
        packetscribe_core
)
packetscribe_apply_options(bench_large_capture)

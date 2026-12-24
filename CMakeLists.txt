cmake_minimum_required(VERSION 3.21)

project(PacketScribe
    VERSION 1.0.0
    DESCRIPTION "Offline PCAPng analyser"
    LANGUAGES C CXX
)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(PACKETSCRIBE_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" ON)
option(PACKETSCRIBE_ENABLE_ASAN "Enable AddressSanitizer" OFF)
option(PACKETSCRIBE_ENABLE_UBSAN "Enable UndefinedBehaviorSanitizer (GCC/Clang)" OFF)
option(PACKETSCRIBE_BUILD_TESTS "Build PacketScribe tests" ON)

include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/CompilerOptions.cmake)

# Core C library (streaming PCAPng reader + protocol decoders)
add_library(packetscribe_core STATIC
    src/core/version.c
    src/core/byte_reader.c
    src/core/status.c
    src/core/pcapng_reader.c
    src/core/decoder.c
    src/core/stream.c
)
target_include_directories(packetscribe_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)
packetscribe_apply_options(packetscribe_core)

# Analysis C++ library (flow table, TCP metrics, DNS, CSV export, config)
add_library(packetscribe_analysis STATIC
    src/analysis/version.cpp
    src/analysis/flow_table.cpp
    src/analysis/tcp_metrics.cpp
    src/analysis/dns.cpp
    src/analysis/exporter.cpp
    src/analysis/config.cpp
    src/analysis/pipeline.cpp
)
target_include_directories(packetscribe_analysis
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(packetscribe_analysis
    PUBLIC
        packetscribe_core
)
packetscribe_apply_options(packetscribe_analysis)

# CLI executable
add_executable(packetscribe
    src/cli/main.cpp
)
target_link_libraries(packetscribe
    PRIVATE
        packetscribe_analysis
        packetscribe_core
)
packetscribe_apply_options(packetscribe)

if(PACKETSCRIBE_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

include(GNUInstallDirs)
install(TARGETS packetscribe
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
install(FILES config/default.ini
    DESTINATION ${CMAKE_INSTALL_DATADIR}/packetscribe/config
)
install(FILES scripts/plot.py scripts/requirements.txt scripts/compare_tshark.py
    DESTINATION ${CMAKE_INSTALL_DATADIR}/packetscribe/scripts
)

set(CPACK_PACKAGE_NAME "PacketScribe")
set(CPACK_PACKAGE_VERSION ${PROJECT_VERSION})
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY ${PROJECT_DESCRIPTION})
include(CPack)


cmake_minimum_required(VERSION 3.24)

project(packet_analyzer
    VERSION 1.0.0
    DESCRIPTION "Cross-platform packet analyzer"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    add_compile_options(/W4 /permissive-)
else()
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

find_path(PCAP_INCLUDE_DIR NAMES pcap.h)
find_library(PCAP_LIBRARY NAMES wpcap pcap)

if(NOT PCAP_INCLUDE_DIR OR NOT PCAP_LIBRARY)
    message(FATAL_ERROR
        "Npcap/libpcap was not found. "
        "Install Npcap with the developer components or provide "
        "PCAP_INCLUDE_DIR and PCAP_LIBRARY manually."
    )
endif()

add_library(packet_analyzer_core
    src/packet_parser.cpp
    src/filter.cpp
    src/statistics.cpp
    src/exporter.cpp
    src/capture.cpp
)

target_include_directories(packet_analyzer_core
    PUBLIC
        "${PROJECT_SOURCE_DIR}/include"
        "${PCAP_INCLUDE_DIR}"
)

target_link_libraries(packet_analyzer_core
    PUBLIC
        "${PCAP_LIBRARY}"
)

if(WIN32)
    find_library(PCAP_PACKET_LIBRARY NAMES Packet)

    if(PCAP_PACKET_LIBRARY)
        target_link_libraries(packet_analyzer_core
            PUBLIC
                "${PCAP_PACKET_LIBRARY}"
        )
    endif()

    target_link_libraries(packet_analyzer_core
        PUBLIC
            ws2_32
    )
endif()

add_executable(packet-analyzer
    src/main.cpp
)

target_link_libraries(packet-analyzer
    PRIVATE
        packet_analyzer_core
)

enable_testing()

add_executable(packet-analyzer-tests
    tests/test_parser.cpp
)

target_link_libraries(packet-analyzer-tests
    PRIVATE
        packet_analyzer_core
)

add_test(
    NAME packet_parser
    COMMAND packet-analyzer-tests
)

include(GNUInstallDirs)

install(
    TARGETS packet-analyzer
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)
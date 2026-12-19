
cmake_minimum_required(VERSION 3.24)

project(packet_analyzer
    VERSION 1.0.0
    DESCRIPTION "Cross-platform packet analyzer"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Threads REQUIRED)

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

target_compile_features(packet_analyzer_core PUBLIC cxx_std_20)

target_link_libraries(packet_analyzer_core
    PUBLIC
        "${PCAP_LIBRARY}"
        Threads::Threads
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

if(MSVC)
    target_compile_options(packet_analyzer_core PRIVATE /W4 /permissive-)
else()
    target_compile_options(packet_analyzer_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(packet-analyzer
    src/main.cpp
)

target_link_libraries(packet-analyzer
    PRIVATE
        packet_analyzer_core
)

if(MSVC)
    target_compile_options(packet-analyzer PRIVATE /W4 /permissive-)
else()
    target_compile_options(packet-analyzer PRIVATE -Wall -Wextra -Wpedantic)
endif()

enable_testing()

add_executable(packet-analyzer-tests
    tests/test_parser.cpp
)

target_link_libraries(packet-analyzer-tests
    PRIVATE
        packet_analyzer_core
)

if(MSVC)
    target_compile_options(packet-analyzer-tests PRIVATE /W4 /permissive-)
else()
    target_compile_options(packet-analyzer-tests PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_test(
    NAME packet_parser
    COMMAND packet-analyzer-tests
)

include(GNUInstallDirs)

install(
    TARGETS packet-analyzer
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)
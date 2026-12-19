
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace packet_analyzer {

    enum class Protocol {
        Unknown,
        Ethernet,
        ARP,
        IPv4,
        IPv6,
        TCP,
        UDP,
        ICMP,
        ICMPv6
    };

    struct PacketInfo {
        std::uint64_t number = 0;
        std::uint64_t timestamp_seconds = 0;
        std::uint32_t timestamp_nanoseconds = 0;

        std::uint32_t captured_length = 0;
        std::uint32_t original_length = 0;

        Protocol protocol = Protocol::Unknown;

        std::string source;
        std::string destination;

        std::uint16_t source_port = 0;
        std::uint16_t destination_port = 0;

        std::string application;
        std::string tcp_flags;

        bool ipv4 = false;
        bool ipv6 = false;
        bool arp = false;

        std::vector<std::uint8_t> raw;
    };

}

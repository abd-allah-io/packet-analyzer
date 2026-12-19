
#pragma once

#include "types.hpp"

#include <cstddef>
#include <cstdint>
#include <string>

namespace packet_analyzer {

    class PacketParser {
    public:
        PacketInfo parse(
            const std::uint8_t* data,
            std::size_t length,
            std::uint64_t number,
            std::uint64_t timestamp_seconds,
            std::uint32_t captured_length,
            std::uint32_t original_length
        ) const;

        static std::string format_ipv4(const std::uint8_t* data);

        static std::string format_ipv6(const std::uint8_t* data);

        static std::string format_mac(const std::uint8_t* data);

        static std::string detect_application(
            std::uint8_t protocol,
            std::uint16_t source_port,
            std::uint16_t destination_port
        );

        static std::string tcp_flags(std::uint16_t flags);
    };

}

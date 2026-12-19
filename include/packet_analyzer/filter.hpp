
#pragma once

#include "types.hpp"

#include <cstdint>
#include <optional>
#include <string>

namespace packet_analyzer {

    class PacketFilter {
    public:
        bool parse(const std::string& expression);

        bool matches(const PacketInfo& packet) const;

        bool empty() const;

    private:
        std::optional<Protocol> protocol_;
        std::optional<Protocol> ip_version_;

        std::optional<std::string> host_;
        std::optional<std::uint16_t> port_;
        std::optional<std::string> application_;
    };

}

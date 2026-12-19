
#pragma once

#include "types.hpp"

#include <string>
#include <vector>

namespace packet_analyzer {

    class Exporter {
    public:
        static bool csv(
            const std::string& filename,
            const std::vector<PacketInfo>& packets
        );

        static bool json(
            const std::string& filename,
            const std::vector<PacketInfo>& packets
        );
    };

}

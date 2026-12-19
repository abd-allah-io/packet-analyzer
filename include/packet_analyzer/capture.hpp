
#pragma once

#include "types.hpp"

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace packet_analyzer {

    class Capture {
    public:
        using Callback = std::function<bool(const PacketInfo&)>;

        static std::vector<std::string> interfaces();

        static bool read_file(
            const std::string& filename,
            const Callback& callback,
            std::uint64_t limit = 0
        );

        static bool live(
            const std::string& interface_name,
            const Callback& callback,
            const std::string& bpf_filter = "",
            std::uint64_t limit = 0
        );
    };

}

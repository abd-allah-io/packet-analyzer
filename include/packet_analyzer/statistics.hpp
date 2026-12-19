
#pragma once

#include "types.hpp"

#include <cstdint>
#include <map>
#include <string>

namespace packet_analyzer {

    class Statistics {
    public:
        void add(const PacketInfo& packet);

        void print() const;

        std::uint64_t packets() const;
        std::uint64_t bytes() const;

    private:
        std::uint64_t packets_ = 0;
        std::uint64_t bytes_ = 0;

        std::map<std::string, std::uint64_t> protocols_;
        std::map<std::string, std::uint64_t> applications_;
    };

}


#include "packet_analyzer/statistics.hpp"

#include <cstdint>
#include <iostream>
#include <limits>
#include <string>

namespace packet_analyzer {

    namespace {

        std::string protocol_name(Protocol protocol)
        {
            switch (protocol) {
            case Protocol::Ethernet: return "Ethernet";
            case Protocol::ARP: return "ARP";
            case Protocol::IPv4: return "IPv4";
            case Protocol::IPv6: return "IPv6";
            case Protocol::TCP: return "TCP";
            case Protocol::UDP: return "UDP";
            case Protocol::ICMP: return "ICMP";
            case Protocol::ICMPv6: return "ICMPv6";
            default: return "Unknown";
            }
        }

        void increment_saturated(std::uint64_t& value)
        {
            if (value < std::numeric_limits<std::uint64_t>::max()) {
                ++value;
            }
        }

        void add_saturated(std::uint64_t& value, std::uint64_t amount)
        {
            const auto maximum = std::numeric_limits<std::uint64_t>::max();

            if (amount > maximum - value) {
                value = maximum;
                return;
            }

            value += amount;
        }

    }

    void Statistics::add(const PacketInfo& packet)
    {
        increment_saturated(packets_);
        add_saturated(bytes_, packet.original_length);

        increment_saturated(protocols_[packet.protocol]);

        if (!packet.application.empty()) {
            increment_saturated(applications_[packet.application]);
        }
    }

    void Statistics::print() const
    {
        std::cout << "\n========== Statistics ==========\n";
        std::cout << "Packets: " << packets_ << '\n';
        std::cout << "Bytes:   " << bytes_ << '\n';

        if (packets_ == 0) {
            std::cout << "\nNo packets were captured.\n";
            std::cout << "================================\n";
            return;
        }

        std::cout << "\nProtocols:\n";

        for (const auto& [protocol, count] : protocols_) {
            std::cout
                << "  " << protocol_name(protocol)
                << ": " << count << '\n';
        }

        if (!applications_.empty()) {
            std::cout << "\nApplications:\n";

            for (const auto& [name, count] : applications_) {
                std::cout << "  " << name << ": " << count << '\n';
            }
        }

        std::cout << "================================\n";
    }

    std::uint64_t Statistics::packets() const
    {
        return packets_;
    }

    std::uint64_t Statistics::bytes() const
    {
        return bytes_;
    }

}

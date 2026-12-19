
#include "packet_analyzer/packet_parser.hpp"

#include <cstdint>
#include <iostream>
#include <vector>

using namespace packet_analyzer;

namespace {

    bool check(bool condition, const char* message)
    {
        if (!condition) {
            std::cerr << "FAILED: " << message << '\n';
        }

        return condition;
    }

    std::vector<std::uint8_t> ipv4_tcp_packet()
    {
        return {
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00,
            0x45, 0x00, 0x00, 0x28, 0, 1, 0, 0, 64, 6, 0, 0,
            192, 168, 1, 10, 192, 168, 1, 20,
            0x30, 0x39, 0x01, 0xBB, 0, 0, 0, 1, 0, 0, 0, 0,
            0x50, 0x12, 0xFF, 0xFF, 0, 0, 0, 0
        };
    }

    bool test_ipv4_tcp(PacketParser& parser)
    {
        const auto packet = ipv4_tcp_packet();

        const auto parsed = parser.parse(
            packet.data(),
            packet.size(),
            1,
            123456,
            static_cast<std::uint32_t>(packet.size()),
            static_cast<std::uint32_t>(packet.size())
        );

        bool ok = true;

        ok &= check(parsed.protocol == Protocol::TCP, "IPv4 TCP protocol");
        ok &= check(parsed.ipv4, "IPv4 flag");
        ok &= check(parsed.source == "192.168.1.10", "IPv4 source address");
        ok &= check(parsed.destination == "192.168.1.20", "IPv4 destination address");
        ok &= check(
            parsed.source_port == 12345 && parsed.destination_port == 443,
            "TCP ports"
        );
        ok &= check(parsed.tcp_flags == "SYN ACK", "TCP flags");
        ok &= check(parsed.application == "HTTPS/TLS", "application label");
        ok &= check(parsed.number == 1, "packet number");
        ok &= check(parsed.timestamp_seconds == 123456, "packet timestamp");

        return ok;
    }

    bool test_truncated_tcp(PacketParser& parser)
    {
        auto packet = ipv4_tcp_packet();
        packet.resize(30);

        const auto parsed = parser.parse(
            packet.data(),
            packet.size(),
            2,
            0,
            static_cast<std::uint32_t>(packet.size()),
            60
        );

        return check(
            parsed.protocol == Protocol::IPv4,
            "truncated TCP packet stays IPv4"
        );
    }

    bool test_ipv4_fragment(PacketParser& parser)
    {
        auto packet = ipv4_tcp_packet();

        packet[20] = 0x00;
        packet[21] = 0x01;

        const auto parsed = parser.parse(
            packet.data(),
            packet.size(),
            3,
            0,
            static_cast<std::uint32_t>(packet.size()),
            static_cast<std::uint32_t>(packet.size())
        );

        return check(
            parsed.protocol == Protocol::IPv4,
            "non-initial IPv4 fragment is not parsed as TCP"
        );
    }

    bool test_vlan(PacketParser& parser)
    {
        const auto packet = ipv4_tcp_packet();

        std::vector<std::uint8_t> vlan(packet.begin(), packet.end());

        vlan.insert(
            vlan.begin() + 14,
            { 0x00, 0x01, 0x08, 0x00 }
        );

        vlan[12] = 0x81;
        vlan[13] = 0x00;
        vlan[16] = 0x08;
        vlan[17] = 0x00;

        const auto parsed = parser.parse(
            vlan.data(),
            vlan.size(),
            4,
            0,
            static_cast<std::uint32_t>(vlan.size()),
            static_cast<std::uint32_t>(vlan.size())
        );

        return check(parsed.protocol == Protocol::TCP, "802.1Q VLAN packet");
    }

    bool test_ipv6_extension(PacketParser& parser)
    {
        std::vector<std::uint8_t> packet(14 + 40 + 8 + 20, 0);

        packet[12] = 0x86;
        packet[13] = 0xDD;

        packet[14] = 0x60;
        packet[18] = 0;
        packet[19] = 28;

        packet[20] = 0;
        packet[54] = 6;
        packet[55] = 0;

        packet[62] = 0x13;
        packet[63] = 0x88;
        packet[64] = 0x01;
        packet[65] = 0xBB;

        packet[74] = 0x50;
        packet[75] = 0x10;

        const auto parsed = parser.parse(
            packet.data(),
            packet.size(),
            5,
            0,
            static_cast<std::uint32_t>(packet.size()),
            static_cast<std::uint32_t>(packet.size())
        );

        bool ok = true;

        ok &= check(parsed.protocol == Protocol::TCP, "IPv6 hop-by-hop extension");
        ok &= check(parsed.ipv6, "IPv6 flag");
        ok &= check(
            parsed.source_port == 5000 && parsed.destination_port == 443,
            "IPv6 TCP ports after extension header"
        );

        return ok;
    }

    bool test_invalid_frames(PacketParser& parser)
    {
        const std::uint8_t packet[] = { 0, 1, 2 };

        const auto parsed = parser.parse(
            packet,
            sizeof(packet),
            6,
            0,
            sizeof(packet),
            sizeof(packet)
        );

        return check(
            parsed.protocol == Protocol::Unknown,
            "short Ethernet frame is rejected"
        );
    }

} 

int main()
{
    PacketParser parser;

    bool ok = true;

    ok &= test_ipv4_tcp(parser);
    ok &= test_truncated_tcp(parser);
    ok &= test_ipv4_fragment(parser);
    ok &= test_vlan(parser);
    ok &= test_ipv6_extension(parser);
    ok &= test_invalid_frames(parser);

    return ok ? 0 : 1;
}

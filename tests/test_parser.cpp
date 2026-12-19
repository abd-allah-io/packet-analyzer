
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

    void write_u32(
        std::vector<std::uint8_t>& packet,
        std::size_t offset,
        std::uint32_t value
    )
    {
        packet[offset] = static_cast<std::uint8_t>(value >> 24);
        packet[offset + 1] = static_cast<std::uint8_t>(value >> 16);
        packet[offset + 2] = static_cast<std::uint8_t>(value >> 8);
        packet[offset + 3] = static_cast<std::uint8_t>(value);
    }

    PacketInfo parse_packet(
        PacketParser& parser,
        const std::vector<std::uint8_t>& packet,
        std::uint64_t number = 1,
        std::uint32_t original_length = 0
    )
    {
        if (original_length == 0) {
            original_length = static_cast<std::uint32_t>(packet.size());
        }

        return parser.parse(
            packet.data(),
            packet.size(),
            number,
            123456,
            static_cast<std::uint32_t>(packet.size()),
            original_length
        );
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

    std::vector<std::uint8_t> ipv4_udp_packet()
    {
        return {
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00,
            0x45, 0x00, 0x00, 0x1C, 0, 1, 0, 0, 64, 17, 0, 0,
            192, 168, 1, 10, 192, 168, 1, 20,
            0x30, 0x39, 0x00, 0x35, 0x00, 0x08, 0, 0
        };
    }

    std::vector<std::uint8_t> ipv6_packet()
    {
        std::vector<std::uint8_t> packet(14 + 40 + 20, 0);

        packet[12] = 0x86;
        packet[13] = 0xDD;

        packet[14] = 0x60;
        packet[18] = 0;
        packet[19] = 20;
        packet[20] = 6;

        packet[54] = 0x13;
        packet[55] = 0x88;
        packet[56] = 0x01;
        packet[57] = 0xBB;
        packet[66] = 0x50;
        packet[67] = 0x10;

        return packet;
    }

    std::vector<std::uint8_t> ipv6_jumbogram(
        std::uint8_t transport_protocol,
        std::uint32_t jumbo_length
    )
    {
        std::vector<std::uint8_t> packet(14 + 40 + 8 + 20, 0);

        packet[12] = 0x86;
        packet[13] = 0xDD;

        packet[14] = 0x60;
        packet[18] = 0;
        packet[19] = 0;
        packet[20] = 0;

        packet[54] = transport_protocol;
        packet[55] = 0;
        packet[56] = 0xC2;
        packet[57] = 4;

        write_u32(packet, 58, jumbo_length);

        if (transport_protocol == 6) {
            packet[62] = 0x13;
            packet[63] = 0x88;
            packet[64] = 0x01;
            packet[65] = 0xBB;
            packet[74] = 0x50;
            packet[75] = 0x10;
        }
        else if (transport_protocol == 17) {
            packet[62] = 0x13;
            packet[63] = 0x88;
            packet[64] = 0x00;
            packet[65] = 0x35;
            packet[66] = 0;
            packet[67] = 0;
        }

        return packet;
    }

    bool test_ipv4_tcp(PacketParser& parser)
    {
        const auto packet = ipv4_tcp_packet();
        const auto parsed = parse_packet(parser, packet);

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
        ok &= check(parsed.raw.size() == packet.size(), "raw packet data");

        return ok;
    }

    bool test_truncated_tcp(PacketParser& parser)
    {
        auto packet = ipv4_tcp_packet();
        packet.resize(30);

        const auto parsed = parse_packet(parser, packet, 2, 60);

        return check(
            parsed.protocol == Protocol::IPv4,
            "truncated TCP header is not decoded"
        );
    }

    bool test_invalid_tcp_header(PacketParser& parser)
    {
        auto packet = ipv4_tcp_packet();
        packet[46] = 0x40;

        const auto parsed = parse_packet(parser, packet);

        return check(
            parsed.protocol == Protocol::IPv4,
            "invalid TCP data offset is rejected"
        );
    }

    bool test_ipv4_fragment(PacketParser& parser)
    {
        auto packet = ipv4_tcp_packet();

        packet[20] = 0x00;
        packet[21] = 0x01;

        const auto parsed = parse_packet(parser, packet);

        return check(
            parsed.protocol == Protocol::IPv4,
            "non-initial IPv4 fragment is not parsed as TCP"
        );
    }

    bool test_ipv4_invalid_length(PacketParser& parser)
    {
        auto packet = ipv4_tcp_packet();

        packet[16] = 0;
        packet[17] = 10;

        const auto parsed = parse_packet(parser, packet);

        return check(
            parsed.protocol == Protocol::IPv4,
            "invalid IPv4 total length is rejected"
        );
    }

    bool test_udp(PacketParser& parser)
    {
        const auto packet = ipv4_udp_packet();
        const auto parsed = parse_packet(parser, packet);

        bool ok = true;

        ok &= check(parsed.protocol == Protocol::UDP, "IPv4 UDP protocol");
        ok &= check(
            parsed.source_port == 12345 && parsed.destination_port == 53,
            "UDP ports"
        );
        ok &= check(parsed.application == "DNS", "UDP DNS detection");

        return ok;
    }

    bool test_invalid_udp_short_length(PacketParser& parser)
    {
        auto packet = ipv4_udp_packet();
        packet[38] = 0;
        packet[39] = 7;

        const auto parsed = parse_packet(parser, packet);

        return check(
            parsed.protocol == Protocol::IPv4,
            "UDP length smaller than header is rejected"
        );
    }

    bool test_invalid_udp_excessive_length(PacketParser& parser)
    {
        auto packet = ipv4_udp_packet();
        packet[38] = 0;
        packet[39] = 20;

        const auto parsed = parse_packet(parser, packet);

        return check(
            parsed.protocol == Protocol::IPv4,
            "UDP length exceeding IPv4 payload is rejected"
        );
    }

    bool test_truncated_udp_payload(PacketParser& parser)
    {
        auto packet = ipv4_udp_packet();

        packet[16] = 0;
        packet[17] = 36;
        packet[38] = 0;
        packet[39] = 16;

        const auto parsed = parse_packet(parser, packet, 1, 50);

        return check(
            parsed.protocol == Protocol::UDP,
            "UDP header is decoded when payload capture is truncated"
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

        const auto parsed = parse_packet(parser, vlan);

        return check(parsed.protocol == Protocol::TCP, "802.1Q VLAN packet");
    }

    bool test_double_vlan(PacketParser& parser)
    {
        auto packet = ipv4_tcp_packet();

        packet.insert(packet.begin() + 14, {
            0x00, 0x01, 0x81, 0x00,
            0x00, 0x02, 0x08, 0x00
            });

        packet[12] = 0x88;
        packet[13] = 0xA8;

        const auto parsed = parse_packet(parser, packet);

        return check(parsed.protocol == Protocol::TCP, "stacked VLAN tags");
    }

    bool test_ipv6_tcp(PacketParser& parser)
    {
        const auto packet = ipv6_packet();
        const auto parsed = parse_packet(parser, packet);

        bool ok = true;

        ok &= check(parsed.protocol == Protocol::TCP, "IPv6 TCP protocol");
        ok &= check(parsed.ipv6, "IPv6 flag");
        ok &= check(
            parsed.source_port == 5000 && parsed.destination_port == 443,
            "IPv6 TCP ports"
        );

        return ok;
    }

    bool test_ipv6_extension(PacketParser& parser)
    {
        auto packet = ipv6_packet();

        packet.insert(packet.begin() + 54, 8, 0);

        packet[19] = 28;
        packet[20] = 0;
        packet[54] = 6;
        packet[55] = 0;

        const auto parsed = parse_packet(parser, packet);

        return check(
            parsed.protocol == Protocol::TCP,
            "IPv6 hop-by-hop extension"
        );
    }

    bool test_ipv6_multiple_extensions(PacketParser& parser)
    {
        auto packet = ipv6_packet();

        packet.insert(packet.begin() + 54, 16, 0);

        packet[19] = 36;
        packet[20] = 0;

        packet[54] = 60;
        packet[55] = 0;

        packet[62] = 6;
        packet[63] = 0;

        const auto parsed = parse_packet(parser, packet);

        return check(
            parsed.protocol == Protocol::TCP,
            "multiple IPv6 extension headers"
        );
    }

    bool test_ipv6_fragment(PacketParser& parser)
    {
        auto packet = ipv6_packet();

        packet.insert(packet.begin() + 54, 8, 0);

        packet[19] = 28;
        packet[20] = 44;
        packet[54] = 6;
        packet[56] = 0;
        packet[57] = 8;

        const auto parsed = parse_packet(parser, packet);

        return check(
            parsed.protocol == Protocol::IPv6,
            "non-initial IPv6 fragment is not parsed as TCP"
        );
    }

    bool test_ipv6_zero_payload(PacketParser& parser)
    {
        auto packet = ipv6_packet();

        packet[18] = 0;
        packet[19] = 0;

        const auto parsed = parse_packet(parser, packet);

        return check(
            parsed.protocol == Protocol::IPv6,
            "IPv6 zero payload is not decoded as transport"
        );
    }

    bool test_ipv6_jumbogram_tcp(PacketParser& parser)
    {
        constexpr std::uint32_t jumbo_length = 65536;

        const auto packet = ipv6_jumbogram(6, jumbo_length);
        const auto parsed = parse_packet(
            parser,
            packet,
            1,
            static_cast<std::uint32_t>(14 + 40 + jumbo_length)
        );

        bool ok = true;

        ok &= check(parsed.ipv6, "Jumbogram IPv6 flag");
        ok &= check(parsed.protocol == Protocol::TCP, "IPv6 Jumbogram TCP");
        ok &= check(
            parsed.source_port == 5000 && parsed.destination_port == 443,
            "Jumbogram TCP ports"
        );

        return ok;
    }

    bool test_ipv6_jumbogram_udp(PacketParser& parser)
    {
        constexpr std::uint32_t jumbo_length = 65544;

        const auto packet = ipv6_jumbogram(17, jumbo_length);
        const auto parsed = parse_packet(
            parser,
            packet,
            1,
            static_cast<std::uint32_t>(14 + 40 + jumbo_length)
        );

        bool ok = true;

        ok &= check(parsed.protocol == Protocol::UDP, "IPv6 Jumbogram UDP");
        ok &= check(
            parsed.source_port == 5000 && parsed.destination_port == 53,
            "Jumbogram UDP ports"
        );
        ok &= check(parsed.application == "DNS", "Jumbogram UDP application");

        return ok;
    }

    bool test_ipv6_jumbogram_missing_option(PacketParser& parser)
    {
        auto packet = ipv6_jumbogram(6, 65536);

        packet[56] = 1;
        packet[57] = 0;

        const auto parsed = parse_packet(parser, packet);

        return check(
            parsed.protocol == Protocol::IPv6,
            "Jumbogram without Jumbo Payload option is rejected"
        );
    }

    bool test_ipv6_jumbogram_invalid_length(PacketParser& parser)
    {
        auto packet = ipv6_jumbogram(6, 65535);

        const auto parsed = parse_packet(parser, packet);

        return check(
            parsed.protocol == Protocol::IPv6,
            "Jumbo Payload length not greater than 65535 is rejected"
        );
    }

    bool test_ipv6_jumbogram_duplicate_option(PacketParser& parser)
    {
        auto packet = ipv6_jumbogram(6, 65536);

        packet.insert(packet.begin() + 62, 8, 0);

        packet[55] = 1;
        packet[62] = 0xC2;
        packet[63] = 4;
        write_u32(packet, 64, 65536);
        packet[70] = 0xC2;
        packet[71] = 4;
        write_u32(packet, 72, 65536);

        const auto parsed = parse_packet(parser, packet);

        return check(
            parsed.protocol == Protocol::IPv6,
            "duplicate Jumbo Payload options are rejected"
        );
    }

    bool test_ipv6_jumbogram_fragment_header(PacketParser& parser)
    {
        auto packet = ipv6_jumbogram(6, 65536);

        packet[54] = 44;

        packet.insert(packet.begin() + 62, 8, 0);
        packet[62] = 6;

        const auto parsed = parse_packet(parser, packet);

        return check(
            parsed.protocol == Protocol::IPv6,
            "Fragment Header in Jumbogram is rejected"
        );
    }

    bool test_arp(PacketParser& parser)
    {
        const std::vector<std::uint8_t> packet = {
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x06,
            0x00, 0x01, 0x08, 0x00, 6, 4, 0, 1,
            0, 1, 2, 3, 4, 5, 192, 168, 1, 10,
            6, 7, 8, 9, 10, 11, 192, 168, 1, 20
        };

        const auto parsed = parse_packet(parser, packet);

        bool ok = true;

        ok &= check(parsed.protocol == Protocol::ARP, "ARP protocol");
        ok &= check(parsed.arp, "ARP flag");
        ok &= check(parsed.source == "192.168.1.10", "ARP sender address");
        ok &= check(parsed.destination == "192.168.1.20", "ARP target address");

        return ok;
    }

    bool test_invalid_arp(PacketParser& parser)
    {
        auto packet = std::vector<std::uint8_t>{
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x06,
            0x00, 1, 0x08, 0, 6, 4, 0, 1,
            0, 1, 2, 3, 4, 5, 192, 168, 1, 10,
            6, 7, 8, 9, 10, 11, 192, 168, 1, 20
        };

        const auto parsed = parse_packet(parser, packet);

        return check(
            parsed.protocol == Protocol::Unknown,
            "unsupported ARP protocol type is rejected"
        );
    }

    bool test_ipv6_formatting()
    {
        const std::uint8_t all_zero[16] = {};
        const std::uint8_t leading_zero[16] = {
            0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 1
        };
        const std::uint8_t trailing_zero[16] = {
            0x20, 0x01, 0x0D, 0xB8,
            0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0
        };
        const std::uint8_t middle_zero[16] = {
            0x20, 0x01, 0x0D, 0xB8,
            0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 1
        };

        bool ok = true;

        ok &= check(
            PacketParser::format_ipv6(all_zero) == "::",
            "IPv6 all-zero formatting"
        );
        ok &= check(
            PacketParser::format_ipv6(leading_zero) == "::1",
            "IPv6 leading zero compression"
        );
        ok &= check(
            PacketParser::format_ipv6(trailing_zero) == "2001:db8::",
            "IPv6 trailing zero compression"
        );
        ok &= check(
            PacketParser::format_ipv6(middle_zero) == "2001:db8::1",
            "IPv6 middle zero compression"
        );
        ok &= check(
            PacketParser::format_ipv6(nullptr).empty(),
            "IPv6 null input"
        );

        return ok;
    }

    bool test_invalid_frames(PacketParser& parser)
    {
        const std::vector<std::uint8_t> packet = { 0, 1, 2 };
        const auto parsed = parse_packet(parser, packet);

        return check(
            parsed.protocol == Protocol::Unknown,
            "short Ethernet frame is rejected"
        );
    }

    bool test_null_input(PacketParser& parser)
    {
        const auto parsed = parser.parse(
            nullptr,
            0,
            10,
            0,
            0,
            0
        );

        return check(
            parsed.protocol == Protocol::Unknown && parsed.raw.empty(),
            "null packet input"
        );
    }

}

int main()
{
    PacketParser parser;

    bool ok = true;

    ok &= test_ipv4_tcp(parser);
    ok &= test_truncated_tcp(parser);
    ok &= test_invalid_tcp_header(parser);
    ok &= test_ipv4_fragment(parser);
    ok &= test_ipv4_invalid_length(parser);

    ok &= test_udp(parser);
    ok &= test_invalid_udp_short_length(parser);
    ok &= test_invalid_udp_excessive_length(parser);
    ok &= test_truncated_udp_payload(parser);

    ok &= test_vlan(parser);
    ok &= test_double_vlan(parser);

    ok &= test_ipv6_tcp(parser);
    ok &= test_ipv6_extension(parser);
    ok &= test_ipv6_multiple_extensions(parser);
    ok &= test_ipv6_fragment(parser);
    ok &= test_ipv6_zero_payload(parser);

    ok &= test_ipv6_jumbogram_tcp(parser);
    ok &= test_ipv6_jumbogram_udp(parser);
    ok &= test_ipv6_jumbogram_missing_option(parser);
    ok &= test_ipv6_jumbogram_invalid_length(parser);
    ok &= test_ipv6_jumbogram_duplicate_option(parser);
    ok &= test_ipv6_jumbogram_fragment_header(parser);

    ok &= test_arp(parser);
    ok &= test_invalid_arp(parser);
    ok &= test_ipv6_formatting();

    ok &= test_invalid_frames(parser);
    ok &= test_null_input(parser);

    return ok ? 0 : 1;
}

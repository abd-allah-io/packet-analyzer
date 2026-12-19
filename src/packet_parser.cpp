
#include "packet_analyzer/packet_parser.hpp"

#include <algorithm>
#include <array>
#include <iomanip>
#include <limits>
#include <sstream>
#include <string>

namespace packet_analyzer {
    namespace {

        bool has_bytes(
            std::size_t length,
            std::size_t offset,
            std::size_t needed
        )
        {
            return offset <= length && needed <= length - offset;
        }

        std::uint16_t read_u16(const std::uint8_t* data)
        {
            return static_cast<std::uint16_t>(
                (static_cast<std::uint16_t>(data[0]) << 8) |
                data[1]
                );
        }

        std::uint32_t read_u32(const std::uint8_t* data)
        {
            return
                (static_cast<std::uint32_t>(data[0]) << 24) |
                (static_cast<std::uint32_t>(data[1]) << 16) |
                (static_cast<std::uint32_t>(data[2]) << 8) |
                static_cast<std::uint32_t>(data[3]);
        }

        bool is_ipv6_extension_header(std::uint8_t protocol)
        {
            return protocol == 0 ||
                protocol == 43 ||
                protocol == 44 ||
                protocol == 51 ||
                protocol == 60 ||
                protocol == 135;
        }

        bool read_jumbo_payload_length(
            const std::uint8_t* data,
            std::size_t offset,
            std::size_t header_size,
            std::uint32_t& payload_length,
            bool& found
        )
        {
            if (header_size < 8 ||
                offset > std::numeric_limits<std::size_t>::max() - header_size) {
                return false;
            }

            const auto end = offset + header_size;
            std::size_t position = offset + 2;

            found = false;
            payload_length = 0;

            while (position < end) {
                const auto type = data[position];

                if (type == 0) {
                    ++position;
                    continue;
                }

                if (!has_bytes(end, position, 2)) {
                    return false;
                }

                const auto option_length =
                    static_cast<std::size_t>(data[position + 1]);

                if (!has_bytes(end, position + 2, option_length)) {
                    return false;
                }

                if (type == 0xC2) {
                    if (found ||
                        option_length != 4 ||
                        (position - offset) % 4 != 2) {
                        return false;
                    }

                    payload_length = read_u32(data + position + 2);

                    if (payload_length <= 65535) {
                        return false;
                    }

                    found = true;
                }

                position += 2 + option_length;
            }

            return true;
        }

        void parse_transport(
            PacketInfo& packet,
            const std::uint8_t* data,
            std::size_t captured_end,
            std::size_t declared_end,
            std::size_t offset,
            std::uint8_t protocol,
            bool fragmented_payload = false,
            bool jumbogram = false
        )
        {
            if (offset > declared_end || offset > captured_end) {
                return;
            }

            const auto declared_remaining = declared_end - offset;

            if (protocol == 6) {
                if (declared_remaining < 20 ||
                    !has_bytes(captured_end, offset, 20)) {
                    return;
                }

                const auto header_length =
                    static_cast<std::size_t>(data[offset + 12] >> 4) * 4;

                if (header_length < 20 ||
                    header_length > declared_remaining ||
                    !has_bytes(captured_end, offset, header_length)) {
                    return;
                }

                packet.source_port = read_u16(data + offset);
                packet.destination_port = read_u16(data + offset + 2);
                packet.protocol = Protocol::TCP;

                const auto flags = static_cast<std::uint16_t>(
                    (static_cast<std::uint16_t>(data[offset + 12] & 0x01) << 8) |
                    data[offset + 13]
                    );

                packet.tcp_flags = PacketParser::tcp_flags(flags);
                packet.application = PacketParser::detect_application(
                    protocol,
                    packet.source_port,
                    packet.destination_port
                );

                return;
            }

            if (protocol == 17) {
                if (declared_remaining < 8 ||
                    !has_bytes(captured_end, offset, 8)) {
                    return;
                }

                const auto udp_length =
                    static_cast<std::size_t>(read_u16(data + offset + 4));

                if (udp_length == 0) {
                    if (!jumbogram || declared_remaining <= 65535) {
                        return;
                    }
                }
                else if (udp_length < 8 ||
                    (!fragmented_payload && udp_length > declared_remaining)) {
                    return;
                }

                packet.source_port = read_u16(data + offset);
                packet.destination_port = read_u16(data + offset + 2);
                packet.protocol = Protocol::UDP;

                packet.application = PacketParser::detect_application(
                    protocol,
                    packet.source_port,
                    packet.destination_port
                );

                return;
            }

            if (protocol == 1 || protocol == 58) {
                if (declared_remaining < 4 ||
                    !has_bytes(captured_end, offset, 4)) {
                    return;
                }

                if (protocol == 1) {
                    packet.protocol = Protocol::ICMP;
                    packet.application = "ICMP";
                }
                else {
                    packet.protocol = Protocol::ICMPv6;
                    packet.application = "ICMPv6";
                }
            }
        }

    }

    PacketInfo PacketParser::parse(
        const std::uint8_t* data,
        std::size_t length,
        std::uint64_t number,
        std::uint64_t timestamp_seconds,
        std::uint32_t captured_length,
        std::uint32_t original_length
    ) const
    {
        PacketInfo packet;

        packet.number = number;
        packet.timestamp_seconds = timestamp_seconds;
        packet.captured_length = captured_length;
        packet.original_length = original_length;

        if (data == nullptr || length == 0) {
            return packet;
        }

        packet.raw.assign(data, data + length);

        if (!has_bytes(length, 0, 14)) {
            return packet;
        }

        packet.protocol = Protocol::Ethernet;

        std::size_t offset = 14;
        std::uint16_t ether_type = read_u16(data + 12);

        while (ether_type == 0x8100 ||
            ether_type == 0x88A8 ||
            ether_type == 0x9100) {
            if (!has_bytes(length, offset, 4)) {
                return packet;
            }

            ether_type = read_u16(data + offset + 2);
            offset += 4;
        }

        if (ether_type == 0x0806) {
            if (!has_bytes(length, offset, 28)) {
                return packet;
            }

            const auto hardware_type = read_u16(data + offset);
            const auto protocol_type = read_u16(data + offset + 2);
            const auto hardware_length = data[offset + 4];
            const auto protocol_length = data[offset + 5];
            const auto operation = read_u16(data + offset + 6);

            if (hardware_type != 1 ||
                protocol_type != 0x0800 ||
                hardware_length != 6 ||
                protocol_length != 4 ||
                (operation != 1 && operation != 2)) {
                return packet;
            }

            packet.protocol = Protocol::ARP;
            packet.arp = true;
            packet.source = format_ipv4(data + offset + 14);
            packet.destination = format_ipv4(data + offset + 24);

            return packet;
        }

        if (ether_type == 0x0800) {
            packet.protocol = Protocol::IPv4;
            packet.ipv4 = true;

            if (!has_bytes(length, offset, 20)) {
                return packet;
            }

            const auto version_ihl = data[offset];
            const auto version = version_ihl >> 4;

            const auto header_length =
                static_cast<std::size_t>(version_ihl & 0x0F) * 4;

            if (version != 4 ||
                header_length < 20 ||
                !has_bytes(length, offset, header_length)) {
                return packet;
            }

            const auto total_length =
                static_cast<std::size_t>(read_u16(data + offset + 2));

            if (total_length < header_length ||
                total_length > std::numeric_limits<std::size_t>::max() - offset) {
                return packet;
            }

            const auto declared_end = offset + total_length;
            const auto captured_end = offset +
                std::min(length - offset, total_length);

            packet.source = format_ipv4(data + offset + 12);
            packet.destination = format_ipv4(data + offset + 16);

            const auto transport_protocol = data[offset + 9];
            const auto fragment_field = read_u16(data + offset + 6);
            const auto fragment_offset = fragment_field & 0x1FFF;
            const bool more_fragments = (fragment_field & 0x2000) != 0;

            offset += header_length;

            if (fragment_offset != 0) {
                return packet;
            }

            parse_transport(
                packet,
                data,
                captured_end,
                declared_end,
                offset,
                transport_protocol,
                more_fragments
            );

            return packet;
        }

        if (ether_type == 0x86DD) {
            packet.protocol = Protocol::IPv6;
            packet.ipv6 = true;

            if (!has_bytes(length, offset, 40) ||
                (data[offset] >> 4) != 6) {
                return packet;
            }

            const auto payload_length = read_u16(data + offset + 4);

            packet.source = format_ipv6(data + offset + 8);
            packet.destination = format_ipv6(data + offset + 24);

            std::uint8_t next_header = data[offset + 6];

            offset += 40;

            bool jumbogram = false;
            bool hop_by_hop_allowed = next_header == 0;
            bool hop_by_hop_seen = false;

            std::size_t actual_payload_length = payload_length;

            if (payload_length == 0 && next_header == 0) {
                if (!has_bytes(length, offset, 2)) {
                    return packet;
                }

                const auto header_size =
                    (static_cast<std::size_t>(data[offset + 1]) + 1) * 8;

                if (!has_bytes(length, offset, header_size)) {
                    return packet;
                }

                std::uint32_t jumbo_length = 0;
                bool found_jumbo_option = false;

                if (!read_jumbo_payload_length(
                    data,
                    offset,
                    header_size,
                    jumbo_length,
                    found_jumbo_option
                ) || !found_jumbo_option) {
                    return packet;
                }

                actual_payload_length = jumbo_length;
                jumbogram = true;
            }
            else if (payload_length != 0 && next_header == 0) {
                if (!has_bytes(length, offset, 2)) {
                    return packet;
                }

                const auto header_size =
                    (static_cast<std::size_t>(data[offset + 1]) + 1) * 8;

                if (!has_bytes(length, offset, header_size)) {
                    return packet;
                }

                std::uint32_t jumbo_length = 0;
                bool found_jumbo_option = false;

                if (!read_jumbo_payload_length(
                    data,
                    offset,
                    header_size,
                    jumbo_length,
                    found_jumbo_option
                ) || found_jumbo_option) {
                    return packet;
                }
            }

            if (actual_payload_length >
                std::numeric_limits<std::size_t>::max() - offset) {
                return packet;
            }

            const auto declared_end = offset + actual_payload_length;
            const auto captured_end = offset +
                std::min(length - offset, actual_payload_length);

            bool fragmented_payload = false;

            for (int count = 0; count < 16; ++count) {
                if (next_header == 0 ||
                    next_header == 43 ||
                    next_header == 60 ||
                    next_header == 135) {
                    if (next_header == 0) {
                        if (!hop_by_hop_allowed || hop_by_hop_seen) {
                            return packet;
                        }

                        hop_by_hop_seen = true;
                        hop_by_hop_allowed = false;
                    }

                    if (!has_bytes(captured_end, offset, 2) ||
                        !has_bytes(declared_end, offset, 2)) {
                        return packet;
                    }

                    const auto header_size =
                        (static_cast<std::size_t>(data[offset + 1]) + 1) * 8;

                    if (!has_bytes(captured_end, offset, header_size) ||
                        !has_bytes(declared_end, offset, header_size)) {
                        return packet;
                    }

                    next_header = data[offset];
                    offset += header_size;

                    continue;
                }

                if (next_header == 44) {
                    if (jumbogram ||
                        !has_bytes(captured_end, offset, 8) ||
                        !has_bytes(declared_end, offset, 8)) {
                        return packet;
                    }

                    const auto fragment = read_u16(data + offset + 2);
                    const bool non_initial = (fragment & 0xFFF8) != 0;

                    fragmented_payload = (fragment & 0x0001) != 0;

                    next_header = data[offset];
                    offset += 8;

                    if (non_initial) {
                        return packet;
                    }

                    continue;
                }

                if (next_header == 51) {
                    if (!has_bytes(captured_end, offset, 2) ||
                        !has_bytes(declared_end, offset, 2)) {
                        return packet;
                    }

                    const auto header_size =
                        (static_cast<std::size_t>(data[offset + 1]) + 2) * 4;

                    if (!has_bytes(captured_end, offset, header_size) ||
                        !has_bytes(declared_end, offset, header_size)) {
                        return packet;
                    }

                    next_header = data[offset];
                    offset += header_size;

                    continue;
                }

                break;
            }

            if (is_ipv6_extension_header(next_header)) {
                return packet;
            }

            parse_transport(
                packet,
                data,
                captured_end,
                declared_end,
                offset,
                next_header,
                fragmented_payload,
                jumbogram
            );

            return packet;
        }

        return packet;
    }

    std::string PacketParser::format_ipv4(const std::uint8_t* data)
    {
        if (data == nullptr) {
            return {};
        }

        std::ostringstream out;

        out << static_cast<unsigned>(data[0]) << '.'
            << static_cast<unsigned>(data[1]) << '.'
            << static_cast<unsigned>(data[2]) << '.'
            << static_cast<unsigned>(data[3]);

        return out.str();
    }

    std::string PacketParser::format_ipv6(const std::uint8_t* data)
    {
        if (data == nullptr) {
            return {};
        }

        std::array<std::uint16_t, 8> groups{};

        for (std::size_t i = 0; i < groups.size(); ++i) {
            groups[i] = read_u16(data + i * 2);
        }

        std::size_t best_start = groups.size();
        std::size_t best_length = 0;

        for (std::size_t i = 0; i < groups.size();) {
            if (groups[i] != 0) {
                ++i;
                continue;
            }

            const auto start = i;

            while (i < groups.size() && groups[i] == 0) {
                ++i;
            }

            const auto run_length = i - start;

            if (run_length >= 2 && run_length > best_length) {
                best_start = start;
                best_length = run_length;
            }
        }

        std::string result;

        for (std::size_t i = 0; i < groups.size();) {
            if (i == best_start) {
                result += "::";
                i += best_length;
                continue;
            }

            if (!result.empty() && result.back() != ':') {
                result += ':';
            }

            std::ostringstream group;
            group << std::hex << groups[i];

            result += group.str();
            ++i;
        }

        return result;
    }

    std::string PacketParser::format_mac(const std::uint8_t* data)
    {
        if (data == nullptr) {
            return {};
        }

        std::ostringstream out;

        out << std::hex << std::setfill('0');

        for (int i = 0; i < 6; ++i) {
            if (i != 0) {
                out << ':';
            }

            out << std::setw(2)
                << static_cast<unsigned>(data[i]);
        }

        return out.str();
    }

    std::string PacketParser::detect_application(
        std::uint8_t protocol,
        std::uint16_t source_port,
        std::uint16_t destination_port
    )
    {
        const auto matches = [protocol](std::uint16_t port) {
            switch (port) {
            case 20:
            case 21:
            case 22:
            case 23:
            case 25:
            case 80:
            case 110:
            case 143:
            case 443:
            case 993:
            case 995:
                return protocol == 6;

            case 53:
                return protocol == 6 || protocol == 17;

            case 67:
            case 68:
            case 123:
                return protocol == 17;

            default:
                return false;
            }
            };

        const auto port = matches(destination_port)
            ? destination_port
            : matches(source_port) ? source_port : 0;

        switch (port) {
        case 20:
        case 21:
            return "FTP";
        case 22:
            return "SSH";
        case 23:
            return "Telnet";
        case 25:
            return "SMTP";
        case 53:
            return "DNS";
        case 67:
        case 68:
            return "DHCP";
        case 80:
            return "HTTP";
        case 110:
            return "POP3";
        case 123:
            return "NTP";
        case 143:
            return "IMAP";
        case 443:
            return "HTTPS/TLS";
        case 993:
            return "IMAPS";
        case 995:
            return "POP3S";
        default:
            return {};
        }
    }

    std::string PacketParser::tcp_flags(std::uint16_t flags)
    {
        std::string result;

        if (flags & 0x100) result += "NS ";
        if (flags & 0x002) result += "SYN ";
        if (flags & 0x010) result += "ACK ";
        if (flags & 0x001) result += "FIN ";
        if (flags & 0x004) result += "RST ";
        if (flags & 0x008) result += "PSH ";
        if (flags & 0x020) result += "URG ";
        if (flags & 0x040) result += "ECE ";
        if (flags & 0x080) result += "CWR ";

        if (!result.empty()) {
            result.pop_back();
        }

        return result;
    }

}

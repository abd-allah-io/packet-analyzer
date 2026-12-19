
#include "packet_analyzer/packet_parser.hpp"

#include <array>
#include <iomanip>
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

        void parse_transport(
            PacketInfo& packet,
            const std::uint8_t* data,
            std::size_t length,
            std::size_t offset,
            std::uint8_t protocol
        )
        {
            if (protocol == 6) {
                if (!has_bytes(length, offset, 20)) {
                    return;
                }

                const auto header_length =
                    static_cast<std::size_t>(data[offset + 12] >> 4) * 4;

                if (header_length < 20 ||
                    !has_bytes(length, offset, header_length)) {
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
                if (!has_bytes(length, offset, 8)) {
                    return;
                }

                const auto udp_length = read_u16(data + offset + 4);

                if (udp_length < 8) {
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
                if (!has_bytes(length, offset, 4)) {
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

            if (total_length < header_length) {
                return packet;
            }

            const auto available_length =
                length - offset < total_length
                ? length - offset
                : total_length;

            const auto ip_end = offset + available_length;

            packet.source = format_ipv4(data + offset + 12);
            packet.destination = format_ipv4(data + offset + 16);

            const auto transport_protocol = data[offset + 9];
            const auto fragment_field = read_u16(data + offset + 6);
            const auto fragment_offset = fragment_field & 0x1FFF;

            offset += header_length;

            
            if (fragment_offset != 0) {
                return packet;
            }

            
            if (transport_protocol == 6 ||
                transport_protocol == 17 ||
                transport_protocol == 1) {
                parse_transport(
                    packet,
                    data,
                    ip_end,
                    offset,
                    transport_protocol
                );
            }

            return packet;
        }

        
        if (ether_type == 0x86DD) {
            packet.protocol = Protocol::IPv6;
            packet.ipv6 = true;

            if (!has_bytes(length, offset, 40) ||
                (data[offset] >> 4) != 6) {
                return packet;
            }

            const auto payload_length =
                static_cast<std::size_t>(read_u16(data + offset + 4));

            const auto available_payload =
                length - offset - 40 < payload_length
                ? length - offset - 40
                : payload_length;

            const auto ip_end = offset + 40 + available_payload;

            packet.source = format_ipv6(data + offset + 8);
            packet.destination = format_ipv6(data + offset + 24);

            std::uint8_t next_header = data[offset + 6];

            offset += 40;

            // Process supported IPv6 extension headers.
            for (int count = 0; count < 16; ++count) {
                
                if (next_header == 0 ||
                    next_header == 43 ||
                    next_header == 60 ||
                    next_header == 135) {
                    if (!has_bytes(ip_end, offset, 2)) {
                        return packet;
                    }

                    const auto header_size =
                        (static_cast<std::size_t>(data[offset + 1]) + 1) * 8;

                    if (!has_bytes(ip_end, offset, header_size)) {
                        return packet;
                    }

                    next_header = data[offset];
                    offset += header_size;

                    continue;
                }

                // Fragment header.
                if (next_header == 44) {
                    if (!has_bytes(ip_end, offset, 8)) {
                        return packet;
                    }

                    const auto fragment = read_u16(data + offset + 2);
                    const bool non_initial = (fragment & 0xFFF8) != 0;

                    next_header = data[offset];
                    offset += 8;

                    if (non_initial) {
                        return packet;
                    }

                    continue;
                }

                // Authentication Header.
                if (next_header == 51) {
                    if (!has_bytes(ip_end, offset, 2)) {
                        return packet;
                    }

                    const auto header_size =
                        (static_cast<std::size_t>(data[offset + 1]) + 2) * 4;

                    if (!has_bytes(ip_end, offset, header_size)) {
                        return packet;
                    }

                    next_header = data[offset];
                    offset += header_size;

                    continue;
                }

                break;
            }

            // Only decode supported IPv6 transport protocols.
            if (next_header == 6 ||
                next_header == 17 ||
                next_header == 58) {
                parse_transport(
                    packet,
                    data,
                    ip_end,
                    offset,
                    next_header
                );
            }

            return packet;
        }

        // Unsupported EtherTypes remain Unknown.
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

            if (run_length > best_length && run_length >= 2) {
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

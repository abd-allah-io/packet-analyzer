
#include "packet_analyzer/exporter.hpp"

#include <cstddef>
#include <fstream>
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

        bool valid_packet(const PacketInfo& packet)
        {
            return packet.timestamp_nanoseconds < 1000000000;
        }

        std::string escape_csv(const std::string& value)
        {
            std::string result;

            if (value.size() <=
                std::numeric_limits<std::size_t>::max() - 2) {
                result.reserve(value.size() + 2);
            }

            result += '"';

            for (const char character : value) {
                if (character == '"') {
                    result += "\"\"";
                }
                else {
                    result += character;
                }
            }

            result += '"';
            return result;
        }

        std::string escape_json(const std::string& value)
        {
            static constexpr char hex[] = "0123456789abcdef";

            std::string result;
            result.reserve(value.size());

            for (const unsigned char character : value) {
                switch (character) {
                case '"':
                    result += "\\\"";
                    break;
                case '\\':
                    result += "\\\\";
                    break;
                case '\b':
                    result += "\\b";
                    break;
                case '\f':
                    result += "\\f";
                    break;
                case '\n':
                    result += "\\n";
                    break;
                case '\r':
                    result += "\\r";
                    break;
                case '\t':
                    result += "\\t";
                    break;
                default:
                    if (character < 0x20) {
                        result += "\\u00";
                        result += hex[character >> 4];
                        result += hex[character & 0x0F];
                    }
                    else {
                        result += static_cast<char>(character);
                    }
                    break;
                }
            }

            return result;
        }

        bool finish_file(std::ofstream& file)
        {
            file.flush();

            if (!file) {
                return false;
            }

            file.close();

            return !file.fail();
        }

        std::ofstream open_output_file(const std::string& filename)
        {
            return std::ofstream(
                filename,
                std::ios::out | std::ios::binary | std::ios::trunc
            );
        }

    }

    bool Exporter::csv(
        const std::string& filename,
        const std::vector<PacketInfo>& packets
    )
    {
        if (filename.empty()) {
            return false;
        }

        for (const auto& packet : packets) {
            if (!valid_packet(packet)) {
                return false;
            }
        }

        auto file = open_output_file(filename);

        if (!file.is_open()) {
            return false;
        }

        file
            << "number,timestamp,timestamp_nanoseconds,"
            << "captured_length,original_length,protocol,"
            << "source,destination,source_port,destination_port,"
            << "application,tcp_flags\n";

        if (!file) {
            return false;
        }

        for (const auto& packet : packets) {
            file
                << packet.number << ','
                << packet.timestamp_seconds << ','
                << packet.timestamp_nanoseconds << ','
                << packet.captured_length << ','
                << packet.original_length << ','
                << escape_csv(protocol_name(packet.protocol)) << ','
                << escape_csv(packet.source) << ','
                << escape_csv(packet.destination) << ','
                << packet.source_port << ','
                << packet.destination_port << ','
                << escape_csv(packet.application) << ','
                << escape_csv(packet.tcp_flags)
                << '\n';

            if (!file) {
                return false;
            }
        }

        return finish_file(file);
    }

    bool Exporter::json(
        const std::string& filename,
        const std::vector<PacketInfo>& packets
    )
    {
        if (filename.empty()) {
            return false;
        }

        for (const auto& packet : packets) {
            if (!valid_packet(packet)) {
                return false;
            }
        }

        auto file = open_output_file(filename);

        if (!file.is_open()) {
            return false;
        }

        file << "[\n";

        if (!file) {
            return false;
        }

        for (std::size_t i = 0; i < packets.size(); ++i) {
            const auto& packet = packets[i];

            file
                << "  {\n"
                << "    \"number\": " << packet.number << ",\n"
                << "    \"timestamp\": " << packet.timestamp_seconds << ",\n"
                << "    \"timestamp_nanoseconds\": "
                << packet.timestamp_nanoseconds << ",\n"
                << "    \"captured_length\": " << packet.captured_length << ",\n"
                << "    \"original_length\": " << packet.original_length << ",\n"
                << "    \"protocol\": \"" << protocol_name(packet.protocol) << "\",\n"
                << "    \"source\": \"" << escape_json(packet.source) << "\",\n"
                << "    \"destination\": \"" << escape_json(packet.destination) << "\",\n"
                << "    \"source_port\": " << packet.source_port << ",\n"
                << "    \"destination_port\": " << packet.destination_port << ",\n"
                << "    \"application\": \"" << escape_json(packet.application) << "\",\n"
                << "    \"tcp_flags\": \"" << escape_json(packet.tcp_flags) << "\"\n"
                << "  }";

            if (i + 1 < packets.size()) {
                file << ',';
            }

            file << '\n';

            if (!file) {
                return false;
            }
        }

        file << "]\n";

        return finish_file(file);
    }

}

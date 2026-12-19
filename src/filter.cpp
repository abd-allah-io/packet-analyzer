
#include "packet_analyzer/filter.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <sstream>
#include <string>
#include <utility>

namespace packet_analyzer {

    namespace {

        std::string lower(std::string value)
        {
            std::transform(
                value.begin(),
                value.end(),
                value.begin(),
                [](unsigned char c) {
                    return static_cast<char>(std::tolower(c));
                }
            );

            return value;
        }

        Protocol protocol_from_string(const std::string& value)
        {
            const auto normalized = lower(value);

            if (normalized == "tcp") return Protocol::TCP;
            if (normalized == "udp") return Protocol::UDP;
            if (normalized == "icmp") return Protocol::ICMP;
            if (normalized == "icmpv6") return Protocol::ICMPv6;
            if (normalized == "arp") return Protocol::ARP;
            if (normalized == "ipv4") return Protocol::IPv4;
            if (normalized == "ipv6") return Protocol::IPv6;

            return Protocol::Unknown;
        }

        bool valid_port(const std::string& value, std::uint16_t& port)
        {
            if (value.empty()) {
                return false;
            }

            unsigned int number = 0;

            for (const unsigned char c : value) {
                if (!std::isdigit(c)) {
                    return false;
                }

                number = number * 10 + (c - '0');

                if (number > 65535) {
                    return false;
                }
            }

            port = static_cast<std::uint16_t>(number);
            return true;
        }

        bool compatible_protocols(
            const std::optional<Protocol>& protocol,
            const std::optional<Protocol>& ip_version
        )
        {
            if (!protocol.has_value() || !ip_version.has_value()) {
                return true;
            }

            if (protocol == Protocol::ARP) {
                return false;
            }

            if (protocol == Protocol::ICMP &&
                ip_version == Protocol::IPv6) {
                return false;
            }

            if (protocol == Protocol::ICMPv6 &&
                ip_version == Protocol::IPv4) {
                return false;
            }

            return true;
        }

    }

    bool PacketFilter::parse(const std::string& expression)
    {
        std::optional<Protocol> protocol;
        std::optional<Protocol> ip_version;

        std::optional<std::string> host;
        std::optional<std::uint16_t> port;
        std::optional<std::string> application;

        std::stringstream stream(expression);
        std::string token;

        while (stream >> token) {
            const auto parsed_protocol = protocol_from_string(token);

            if (parsed_protocol != Protocol::Unknown) {
                if (parsed_protocol == Protocol::IPv4 ||
                    parsed_protocol == Protocol::IPv6) {

                    if (ip_version.has_value()) {
                        return false;
                    }

                    ip_version = parsed_protocol;
                }
                else {
                    if (protocol.has_value()) {
                        return false;
                    }

                    protocol = parsed_protocol;
                }

                continue;
            }

            const auto separator = token.find('=');

            if (separator == std::string::npos ||
                separator == 0 ||
                separator == token.size() - 1) {
                return false;
            }

            const auto key = lower(token.substr(0, separator));
            const auto value = token.substr(separator + 1);

            if (key == "host" || key == "ip") {
                if (host.has_value()) {
                    return false;
                }

                host = value;
            }
            else if (key == "port") {
                std::uint16_t parsed_port = 0;

                if (port.has_value() ||
                    !valid_port(value, parsed_port)) {
                    return false;
                }

                port = parsed_port;
            }
            else if (key == "app") {
                if (application.has_value()) {
                    return false;
                }

                application = value;
            }
            else {
                return false;
            }
        }

        if (!compatible_protocols(protocol, ip_version)) {
            return false;
        }

        protocol_ = protocol;
        ip_version_ = ip_version;
        host_ = std::move(host);
        port_ = port;
        application_ = std::move(application);

        return true;
    }

    bool PacketFilter::matches(const PacketInfo& packet) const
    {
        if (protocol_.has_value() &&
            packet.protocol != protocol_.value()) {
            return false;
        }

        if (ip_version_.has_value()) {
            if (ip_version_ == Protocol::IPv4 && !packet.ipv4) {
                return false;
            }

            if (ip_version_ == Protocol::IPv6 && !packet.ipv6) {
                return false;
            }
        }

        if (host_.has_value()) {
            const auto requested_host = lower(host_.value());

            if (lower(packet.source) != requested_host &&
                lower(packet.destination) != requested_host) {
                return false;
            }
        }

        if (port_.has_value()) {
            if (packet.source_port != port_.value() &&
                packet.destination_port != port_.value()) {
                return false;
            }
        }

        if (application_.has_value()) {
            if (lower(packet.application) !=
                lower(application_.value())) {
                return false;
            }
        }

        return true;
    }

    bool PacketFilter::empty() const
    {
        return !protocol_.has_value() &&
            !ip_version_.has_value() &&
            !host_.has_value() &&
            !port_.has_value() &&
            !application_.has_value();
    }

}


#include "packet_analyzer/filter.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <optional>
#include <sstream>
#include <string>
#include <utility>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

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

        std::optional<std::string> normalize_ip(const std::string& value)
        {
            if (value.empty()) {
                return std::nullopt;
            }

            std::array<char, INET6_ADDRSTRLEN> buffer{};

#ifdef _WIN32
            IN_ADDR address4{};

            if (InetPtonA(AF_INET, value.c_str(), &address4) == 1) {
                if (InetNtopA(
                    AF_INET,
                    &address4,
                    buffer.data(),
                    static_cast<DWORD>(buffer.size())
                ) != nullptr) {
                    return std::string(buffer.data());
                }
            }

            IN6_ADDR address6{};

            if (InetPtonA(AF_INET6, value.c_str(), &address6) == 1) {
                if (InetNtopA(
                    AF_INET6,
                    &address6,
                    buffer.data(),
                    static_cast<DWORD>(buffer.size())
                ) != nullptr) {
                    return lower(buffer.data());
                }
            }
#else
            struct in_addr address4 {};

            if (inet_pton(AF_INET, value.c_str(), &address4) == 1) {
                if (inet_ntop(
                    AF_INET,
                    &address4,
                    buffer.data(),
                    static_cast<socklen_t>(buffer.size())
                ) != nullptr) {
                    return std::string(buffer.data());
                }
            }

            struct in6_addr address6 {};

            if (inet_pton(AF_INET6, value.c_str(), &address6) == 1) {
                if (inet_ntop(
                    AF_INET6,
                    &address6,
                    buffer.data(),
                    static_cast<socklen_t>(buffer.size())
                ) != nullptr) {
                    return lower(buffer.data());
                }
            }
#endif

            return std::nullopt;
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

                const unsigned int digit = c - '0';

                if (number > (65535U - digit) / 10U) {
                    return false;
                }

                number = number * 10U + digit;
            }

            port = static_cast<std::uint16_t>(number);
            return true;
        }

        bool compatible_protocols(
            const std::optional<Protocol>& protocol,
            const std::optional<Protocol>& ip_version
        )
        {
            if (!protocol.has_value()) {
                return true;
            }

            const auto selected = protocol.value();

            if (selected == Protocol::ARP) {
                return !ip_version.has_value();
            }

            if (selected == Protocol::ICMP) {
                return !ip_version.has_value() ||
                    ip_version.value() == Protocol::IPv4;
            }

            if (selected == Protocol::ICMPv6) {
                return !ip_version.has_value() ||
                    ip_version.value() == Protocol::IPv6;
            }

            return true;
        }

        bool supports_ports(const std::optional<Protocol>& protocol)
        {
            return !protocol.has_value() ||
                protocol.value() == Protocol::TCP ||
                protocol.value() == Protocol::UDP;
        }

        bool is_transport_protocol(Protocol protocol)
        {
            return protocol == Protocol::TCP ||
                protocol == Protocol::UDP;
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
                separator == token.size() - 1 ||
                token.find('=', separator + 1) != std::string::npos) {
                return false;
            }

            const auto key = lower(token.substr(0, separator));
            const auto value = token.substr(separator + 1);

            if (key == "host" || key == "ip") {
                if (host.has_value()) {
                    return false;
                }

                host = normalize_ip(value);

                if (!host.has_value()) {
                    return false;
                }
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

                application = lower(value);
            }
            else {
                return false;
            }
        }

        if (!compatible_protocols(protocol, ip_version)) {
            return false;
        }

        if (port.has_value() && !supports_ports(protocol)) {
            return false;
        }

        if (protocol == Protocol::ARP && application.has_value()) {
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
            if (ip_version_.value() == Protocol::IPv4 && !packet.ipv4) {
                return false;
            }

            if (ip_version_.value() == Protocol::IPv6 && !packet.ipv6) {
                return false;
            }
        }

        if (host_.has_value()) {
            const auto source = normalize_ip(packet.source);
            const auto destination = normalize_ip(packet.destination);

            if ((!source.has_value() || source.value() != host_.value()) &&
                (!destination.has_value() || destination.value() != host_.value())) {
                return false;
            }
        }

        if (port_.has_value()) {
            if (!is_transport_protocol(packet.protocol) ||
                (packet.source_port != port_.value() &&
                    packet.destination_port != port_.value())) {
                return false;
            }
        }

        if (application_.has_value() &&
            lower(packet.application) != application_.value()) {
            return false;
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

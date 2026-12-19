
#include "packet_analyzer/capture.hpp"
#include "packet_analyzer/exporter.hpp"
#include "packet_analyzer/filter.hpp"
#include "packet_analyzer/statistics.hpp"

#include <charconv>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

using namespace packet_analyzer;

namespace {

    void print_help()
    {
        std::cout << R"(Packet Analyzer
===============

Usage:
  packet-analyzer --help
  packet-analyzer --interfaces

  packet-analyzer --file capture.pcap
  packet-analyzer --file capture.pcap --count 100
  packet-analyzer --file capture.pcap --filter "tcp"
  packet-analyzer --file capture.pcap --filter "port=443"

  packet-analyzer --interface <name>
  packet-analyzer --interface <name> --bpf "tcp port 443"
  packet-analyzer --interface <name> --filter "tcp"

  packet-analyzer --file capture.pcap --export-csv packets.csv
  packet-analyzer --file capture.pcap --export-json packets.json

Options:
  --help, -h           Show this help message.
  --interfaces         List available capture interfaces.
  --file <path>        Read packets from a PCAP file.
  --interface <name>   Capture packets from a live interface.
  --count <number>     Maximum number of packets to process.
                       Use 0 for unlimited capture.
  --bpf <expression>   Apply a live capture BPF filter.
  --filter <expr>      Apply a local packet filter.
  --export-csv <path>  Export matching packets to CSV.
  --export-json <path> Export matching packets to JSON.

Local filter syntax:
  tcp, udp, icmp, icmpv6, arp, ipv4, ipv6
  host=192.168.1.10
  ip=192.168.1.10
  port=443
  app=HTTPS/TLS

Multiple conditions are combined with AND.

Live capture BPF examples:
  tcp
  udp
  tcp port 443
  host 192.168.1.10
  port 53

Notes:
  --bpf is only available with --interface.
  --filter works with both offline and live capture.
  --count limits packets read, not packets matching the local filter.
)";
    }

    bool parse_count(std::string_view value, std::uint64_t& result)
    {
        if (value.empty()) {
            return false;
        }

        std::uint64_t parsed = 0;

        const auto [end, error] = std::from_chars(
            value.data(),
            value.data() + value.size(),
            parsed
        );

        if (error != std::errc{} || end != value.data() + value.size()) {
            return false;
        }

        result = parsed;
        return true;
    }

    bool get_option_value(
        int& index,
        int argc,
        char** argv,
        const std::string& option,
        std::string& value
    )
    {
        if (index + 1 >= argc) {
            std::cerr << "Missing value for " << option << ".\n";
            return false;
        }

        value = argv[++index];

        if (value.empty()) {
            std::cerr << "Empty value for " << option << ".\n";
            return false;
        }

        return true;
    }

    bool same_path(
        const std::string& first,
        const std::string& second
    )
    {
        std::error_code error;

        const auto first_path = std::filesystem::weakly_canonical(
            first,
            error
        );

        if (error) {
            error.clear();

            const auto absolute_first =
                std::filesystem::absolute(first, error);

            if (error) {
                return first == second;
            }

            const auto absolute_second =
                std::filesystem::absolute(second, error);

            if (error) {
                return first == second;
            }

            return absolute_first.lexically_normal() ==
                absolute_second.lexically_normal();
        }

        const auto second_path = std::filesystem::weakly_canonical(
            second,
            error
        );

        if (error) {
            error.clear();

            const auto absolute_first =
                std::filesystem::absolute(first, error);

            if (error) {
                return first == second;
            }

            const auto absolute_second =
                std::filesystem::absolute(second, error);

            if (error) {
                return first == second;
            }

            return absolute_first.lexically_normal() ==
                absolute_second.lexically_normal();
        }

#ifdef _WIN32
        auto first_string = first_path.generic_wstring();
        auto second_string = second_path.generic_wstring();

        for (auto& character : first_string) {
            if (character >= L'A' && character <= L'Z') {
                character += L'a' - L'A';
            }
        }

        for (auto& character : second_string) {
            if (character >= L'A' && character <= L'Z') {
                character += L'a' - L'A';
            }
        }

        return first_string == second_string;
#else
        return first_path == second_path;
#endif
    }

    PacketInfo make_export_record(const PacketInfo& packet)
    {
        PacketInfo record;

        record.number = packet.number;
        record.timestamp_seconds = packet.timestamp_seconds;
        record.timestamp_nanoseconds = packet.timestamp_nanoseconds;
        record.captured_length = packet.captured_length;
        record.original_length = packet.original_length;
        record.protocol = packet.protocol;
        record.source = packet.source;
        record.destination = packet.destination;
        record.source_port = packet.source_port;
        record.destination_port = packet.destination_port;
        record.application = packet.application;
        record.tcp_flags = packet.tcp_flags;
        record.ipv4 = packet.ipv4;
        record.ipv6 = packet.ipv6;
        record.arp = packet.arp;

        return record;
    }

    void print_packet(const PacketInfo& packet)
    {
        std::cout << '[' << packet.number << "] "
            << packet.source;

        if (packet.source_port != 0) {
            std::cout << ':' << packet.source_port;
        }

        std::cout << " -> " << packet.destination;

        if (packet.destination_port != 0) {
            std::cout << ':' << packet.destination_port;
        }

        std::cout << " | ";

        switch (packet.protocol) {
        case Protocol::TCP:
            std::cout << "TCP";
            break;
        case Protocol::UDP:
            std::cout << "UDP";
            break;
        case Protocol::ICMP:
            std::cout << "ICMP";
            break;
        case Protocol::ICMPv6:
            std::cout << "ICMPv6";
            break;
        case Protocol::ARP:
            std::cout << "ARP";
            break;
        case Protocol::IPv4:
            std::cout << "IPv4";
            break;
        case Protocol::IPv6:
            std::cout << "IPv6";
            break;
        case Protocol::Ethernet:
            std::cout << "Ethernet";
            break;
        default:
            std::cout << "Unknown";
            break;
        }

        if (!packet.application.empty()) {
            std::cout << " | " << packet.application;
        }

        if (!packet.tcp_flags.empty()) {
            std::cout << " | " << packet.tcp_flags;
        }

        std::cout << " | "
            << packet.original_length
            << " bytes\n";
    }

}

int main(int argc, char** argv)
{
    if (argc <= 1) {
        print_help();
        return 0;
    }

    std::string filename;
    std::string interface_name;
    std::string bpf;
    std::string filter_expression;
    std::string csv_file;
    std::string json_file;

    std::uint64_t count = 0;

    bool help_requested = false;
    bool interfaces_requested = false;

    bool file_provided = false;
    bool interface_provided = false;
    bool bpf_provided = false;
    bool filter_provided = false;
    bool count_provided = false;
    bool csv_provided = false;
    bool json_provided = false;

    for (int i = 1; i < argc; ++i) {
        const std::string argument = argv[i];

        if (argument == "--help" || argument == "-h") {
            help_requested = true;
            continue;
        }

        if (argument == "--interfaces") {
            if (interfaces_requested) {
                std::cerr << "Duplicate option: --interfaces\n";
                return 1;
            }

            interfaces_requested = true;
            continue;
        }

        if (argument == "--file") {
            if (file_provided) {
                std::cerr << "Duplicate option: --file\n";
                return 1;
            }

            file_provided = true;

            if (!get_option_value(i, argc, argv, argument, filename)) {
                return 1;
            }

            continue;
        }

        if (argument == "--interface") {
            if (interface_provided) {
                std::cerr << "Duplicate option: --interface\n";
                return 1;
            }

            interface_provided = true;

            if (!get_option_value(i, argc, argv, argument, interface_name)) {
                return 1;
            }

            continue;
        }

        if (argument == "--bpf") {
            if (bpf_provided) {
                std::cerr << "Duplicate option: --bpf\n";
                return 1;
            }

            bpf_provided = true;

            if (!get_option_value(i, argc, argv, argument, bpf)) {
                return 1;
            }

            continue;
        }

        if (argument == "--filter") {
            if (filter_provided) {
                std::cerr << "Duplicate option: --filter\n";
                return 1;
            }

            filter_provided = true;

            if (!get_option_value(i, argc, argv, argument, filter_expression)) {
                return 1;
            }

            continue;
        }

        if (argument == "--count") {
            if (count_provided) {
                std::cerr << "Duplicate option: --count\n";
                return 1;
            }

            count_provided = true;

            std::string value;

            if (!get_option_value(i, argc, argv, argument, value)) {
                return 1;
            }

            if (!parse_count(value, count)) {
                std::cerr << "Invalid count: " << value << '\n';
                return 1;
            }

            continue;
        }

        if (argument == "--export-csv") {
            if (csv_provided) {
                std::cerr << "Duplicate option: --export-csv\n";
                return 1;
            }

            csv_provided = true;

            if (!get_option_value(i, argc, argv, argument, csv_file)) {
                return 1;
            }

            continue;
        }

        if (argument == "--export-json") {
            if (json_provided) {
                std::cerr << "Duplicate option: --export-json\n";
                return 1;
            }

            json_provided = true;

            if (!get_option_value(i, argc, argv, argument, json_file)) {
                return 1;
            }

            continue;
        }

        std::cerr << "Unknown argument: " << argument << "\n\n";
        print_help();
        return 1;
    }

    if (help_requested) {
        if (argc != 2) {
            std::cerr << "--help cannot be combined with other options.\n";
            return 1;
        }

        print_help();
        return 0;
    }

    if (interfaces_requested) {
        if (argc != 2) {
            std::cerr << "--interfaces cannot be combined with other options.\n";
            return 1;
        }

        const auto devices = Capture::interfaces();

        if (devices.empty()) {
            std::cerr << "No capture interfaces found.\n";
            return 1;
        }

        std::cout << "Capture interfaces:\n\n";

        for (const auto& device : devices) {
            std::cout << "  " << device << '\n';
        }

        return 0;
    }

    if (file_provided && interface_provided) {
        std::cerr << "Choose either --file or --interface, not both.\n";
        return 1;
    }

    if (!file_provided && !interface_provided) {
        std::cerr << "You must specify --file or --interface.\n";
        return 1;
    }

    if (bpf_provided && !interface_provided) {
        std::cerr << "--bpf can only be used with --interface.\n";
        return 1;
    }

    if (csv_provided && json_provided &&
        same_path(csv_file, json_file)) {
        std::cerr << "CSV and JSON output paths must be different.\n";
        return 1;
    }

    if (file_provided) {
        if (csv_provided && same_path(filename, csv_file)) {
            std::cerr << "CSV output cannot overwrite the input capture file.\n";
            return 1;
        }

        if (json_provided && same_path(filename, json_file)) {
            std::cerr << "JSON output cannot overwrite the input capture file.\n";
            return 1;
        }
    }

    PacketFilter filter;

    if (!filter.parse(filter_expression)) {
        std::cerr << "Invalid local filter: "
            << filter_expression << '\n';
        return 1;
    }

    Statistics statistics;
    std::vector<PacketInfo> packets;

    const auto callback = [&](const PacketInfo& packet) -> bool {
        if (!filter.matches(packet)) {
            return true;
        }

        statistics.add(packet);

        if (csv_provided || json_provided) {
            packets.push_back(make_export_record(packet));
        }

        print_packet(packet);

        return true;
        };

    bool success = false;

    if (file_provided) {
        success = Capture::read_file(
            filename,
            callback,
            count
        );
    }
    else {
        success = Capture::live(
            interface_name,
            callback,
            bpf,
            count
        );
    }

    if (!success) {
        return 1;
    }

    statistics.print();

    if (csv_provided) {
        if (!Exporter::csv(csv_file, packets)) {
            std::cerr << "Failed to export CSV.\n";
            return 1;
        }

        std::cout << "CSV exported to: " << csv_file << '\n';
    }

    if (json_provided) {
        if (!Exporter::json(json_file, packets)) {
            std::cerr << "Failed to export JSON.\n";
            return 1;
        }

        std::cout << "JSON exported to: " << json_file << '\n';
    }

    return 0;
}

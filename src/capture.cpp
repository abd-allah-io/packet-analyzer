
#include "packet_analyzer/capture.hpp"
#include "packet_analyzer/packet_parser.hpp"

#include <pcap.h>

#include <cstdint>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

namespace packet_analyzer {

    namespace {

        using CaptureHandle = std::unique_ptr<pcap_t, decltype(&pcap_close)>;

        using DeviceList = std::unique_ptr<
            pcap_if_t,
            decltype(&pcap_freealldevs)
        >;

        constexpr int capture_snap_length = 65535;
        constexpr int capture_timeout_ms = 1000;

        bool process_packets(
            pcap_t* handle,
            const Capture::Callback& callback,
            std::uint64_t limit
        )
        {
            if (handle == nullptr) {
                std::cerr << "Invalid capture handle.\n";
                return false;
            }

            if (!callback) {
                std::cerr << "Invalid packet callback.\n";
                return false;
            }

            PacketParser parser;

            std::uint64_t number = 0;
            std::uint64_t processed = 0;

            while (limit == 0 || processed < limit) {
                pcap_pkthdr* header = nullptr;
                const u_char* data = nullptr;

                const int result = pcap_next_ex(
                    handle,
                    &header,
                    &data
                );

                if (result == 0) {
                    continue;
                }

                if (result == -2) {
                    break;
                }

                if (result == -1) {
                    std::cerr
                        << "Capture error: "
                        << pcap_geterr(handle)
                        << '\n';

                    return false;
                }

                if (result != 1) {
                    std::cerr
                        << "Unexpected result from packet capture: "
                        << result
                        << '\n';

                    return false;
                }

                if (header == nullptr ||
                    (header->caplen > 0 && data == nullptr)) {
                    std::cerr << "Invalid packet data received.\n";
                    return false;
                }

                if (header->caplen > header->len) {
                    std::cerr << "Captured packet length exceeds original length.\n";
                    return false;
                }

                ++number;
                ++processed;

                const auto timestamp =
                    header->ts.tv_sec < 0
                    ? 0
                    : static_cast<std::uint64_t>(header->ts.tv_sec);

                const PacketInfo packet = parser.parse(
                    data,
                    header->caplen,
                    number,
                    timestamp,
                    header->caplen,
                    header->len
                );

                if (!callback(packet)) {
                    break;
                }
            }

            return true;
        }

        bool supports_ethernet(pcap_t* handle)
        {
            const int link_type = pcap_datalink(handle);

            if (link_type == DLT_EN10MB) {
                return true;
            }

            if (link_type == -1) {
                std::cerr
                    << "Unable to determine capture link type: "
                    << pcap_geterr(handle)
                    << '\n';

                return false;
            }

            std::cerr
                << "Unsupported link type: "
                << link_type
                << ". This build currently supports Ethernet captures only.\n";

            return false;
        }

    }

    std::vector<std::string> Capture::interfaces()
    {
        std::vector<std::string> result;

        char error_buffer[PCAP_ERRBUF_SIZE] = {};

        pcap_if_t* raw_devices = nullptr;

        if (pcap_findalldevs(
            &raw_devices,
            error_buffer
        ) != 0) {

            std::cerr
                << "Unable to list capture interfaces: "
                << error_buffer
                << '\n';

            return result;
        }

        DeviceList devices(
            raw_devices,
            &pcap_freealldevs
        );

        for (auto* device = devices.get();
            device != nullptr;
            device = device->next) {

            if (device->name != nullptr) {
                result.emplace_back(device->name);
            }
        }

        return result;
    }

    bool Capture::read_file(
        const std::string& filename,
        const Callback& callback,
        std::uint64_t limit
    )
    {
        if (filename.empty()) {
            std::cerr << "Capture filename cannot be empty.\n";
            return false;
        }

        if (!callback) {
            std::cerr << "Invalid packet callback.\n";
            return false;
        }

        char error_buffer[PCAP_ERRBUF_SIZE] = {};

        CaptureHandle handle(
            pcap_open_offline(
                filename.c_str(),
                error_buffer
            ),
            &pcap_close
        );

        if (!handle) {
            std::cerr
                << "Unable to open capture file: "
                << error_buffer
                << '\n';

            return false;
        }

        if (!supports_ethernet(handle.get())) {
            return false;
        }

        return process_packets(
            handle.get(),
            callback,
            limit
        );
    }

    bool Capture::live(
        const std::string& interface_name,
        const Callback& callback,
        const std::string& bpf_filter,
        std::uint64_t limit
    )
    {
        if (interface_name.empty()) {
            std::cerr << "Capture interface cannot be empty.\n";
            return false;
        }

        if (!callback) {
            std::cerr << "Invalid packet callback.\n";
            return false;
        }

        char error_buffer[PCAP_ERRBUF_SIZE] = {};

        CaptureHandle handle(
            pcap_open_live(
                interface_name.c_str(),
                capture_snap_length,
                1,
                capture_timeout_ms,
                error_buffer
            ),
            &pcap_close
        );

        if (!handle) {
            std::cerr
                << "Unable to open interface: "
                << error_buffer
                << '\n';

            return false;
        }

        if (!supports_ethernet(handle.get())) {
            return false;
        }

        if (!bpf_filter.empty()) {
            bpf_program program{};

            if (pcap_compile(
                handle.get(),
                &program,
                bpf_filter.c_str(),
                1,
                PCAP_NETMASK_UNKNOWN
            ) != 0) {

                std::cerr
                    << "Invalid BPF filter: "
                    << pcap_geterr(handle.get())
                    << '\n';

                return false;
            }

            const int filter_result = pcap_setfilter(
                handle.get(),
                &program
            );

            pcap_freecode(&program);

            if (filter_result != 0) {
                std::cerr
                    << "Unable to apply BPF filter: "
                    << pcap_geterr(handle.get())
                    << '\n';

                return false;
            }
        }

        return process_packets(
            handle.get(),
            callback,
            limit
        );
    }

}

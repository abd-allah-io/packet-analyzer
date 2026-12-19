# Packet Analyzer

A C++20 command-line tool for reading and inspecting network packets from PCAP files and live network interfaces.

## Features

- Read packets from PCAP files.
- Capture live traffic from network interfaces.
- Parse Ethernet and VLAN frames.
- Decode ARP, IPv4, IPv6, TCP, UDP, ICMP and ICMPv6.
- View source and destination addresses and ports.
- Identify common services by port number.
- Filter packets by protocol, host, IP address, port or application.
- Apply BPF filters during live capture.
- View packet and traffic statistics.
- Export packet data to CSV and JSON.

Application names are identified by port numbers. This does not confirm the actual application protocol. Encrypted traffic is not decrypted.

## Requirements

- C++20 compiler
- CMake 3.24 or newer
- Npcap on Windows or libpcap on Linux/macOS

On Windows, install Npcap with its developer components.

On Linux, install the libpcap development package for your distribution.

## Build

Clone the repository:

```bash
git clone https://github.com/USERNAME/packet-analyzer.git
cd packet-analyzer
```

Configure and build:

```bash
cmake -S . -B build
cmake --build build --config Release
```

Run the tests:

```bash
ctest --test-dir build --output-on-failure
```

## Usage

After building, run the executable from the build directory.

**Windows:**

```powershell
.\build\Release\packet-analyzer.exe --help
```

**Linux/macOS:**

```bash
./build/packet-analyzer --help
```

### Available commands

```bash
packet-analyzer --interfaces
packet-analyzer --file capture.pcap
packet-analyzer --file capture.pcap --count 100
packet-analyzer --file capture.pcap --filter "tcp port=443"
packet-analyzer --interface "<interface-name>"
packet-analyzer --interface "<interface-name>" --bpf "tcp port 443"
packet-analyzer --file capture.pcap --export-csv packets.csv
packet-analyzer --file capture.pcap --export-json packets.json
packet-analyzer --help
```

The commands above assume `packet-analyzer` is available in your PATH. Otherwise, use the executable path shown in the build instructions.

## Installation

CMake install support is included.

After building, install the executable with:

```bash
cmake --install build --config Release --prefix "<install-directory>"
```

To run `packet-analyzer` from any directory, add the installation's `bin` directory to your PATH.

No global installation or PATH changes are made automatically.

## Limitations

- Ethernet is the only supported link-layer format.
- Application identification is based on port numbers.
- Encrypted traffic is not decrypted.
- Live capture may require elevated permissions.

Only capture traffic on networks and devices you own or have permission to inspect.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
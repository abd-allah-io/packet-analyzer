# Packet Analyzer

A C++20 command-line tool for reading and inspecting network packets from PCAP files and live network interfaces.

## Features

- Read packets from PCAP files.
- Capture live traffic from network interfaces.
- Parse Ethernet and VLAN frames.
- Decode ARP, IPv4, IPv6, TCP, UDP, ICMP and ICMPv6.
- Display source and destination addresses and ports.
- Identify common services by port number.
- Filter packets by protocol, host, IP address, port or application.
- Apply BPF filters during live capture.
- Display packet and traffic statistics.
- Export packet data to CSV and JSON.

Application identification is based on port numbers. It does not confirm the actual application protocol. Encrypted traffic is not decrypted.

## Requirements

- C++20 compiler
- CMake 3.24 or newer
- Npcap on Windows or libpcap on Linux/macOS

On Windows, install Npcap with its developer components.

On Linux, install the libpcap development package for your distribution.

## Build

Clone the repository:

```bash
git clone https://github.com/abd-allah-io/packet-analyzer.git
cd packet-analyzer
```

Configure and build:

```bash
cmake -S . -B build
cmake --build build --config Release
```

Run the tests:

```bash
ctest --test-dir build -C Release --output-on-failure
```

## Usage

After building, run the executable:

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

packet-analyzer --file capture.pcap --filter "tcp"
packet-analyzer --file capture.pcap --filter "port=443"

packet-analyzer --interface "<interface-name>"
packet-analyzer --interface "<interface-name>" --bpf "tcp port 443"

packet-analyzer --file capture.pcap --export-csv packets.csv
packet-analyzer --file capture.pcap --export-json packets.json

packet-analyzer --help
```

These commands assume `packet-analyzer` is available in your PATH. Otherwise, use the executable path shown above.

### Local filter syntax

Supported examples:

```text
tcp
udp
icmp
icmpv6
arp
ipv4
ipv6
host=192.168.1.10
ip=192.168.1.10
port=443
app=HTTPS/TLS
```

Multiple conditions are combined with AND.

## Installation

CMake install support is included.

After building, install the executable with:

```bash
cmake --install build --config Release --prefix "<install-directory>"
```

Add the installation's `bin` directory to your PATH to run `packet-analyzer` from any directory.

No global installation or PATH changes are made automatically.

## Limitations

- Ethernet is the only supported link-layer format.
- Application identification is based on port numbers.
- Encrypted traffic is not decrypted.
- Live capture may require elevated permissions.

Only capture traffic on networks and devices you own or have permission to inspect.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).

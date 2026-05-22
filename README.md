# NetCut macOS - Network Controller

An interactive Python utility designed for macOS to scan the local Wi-Fi network, view connected devices, and temporarily disconnect (ARP spoof/poison) or restore network access for specific targets on the subnet.

> [!WARNING]
> This tool is intended for educational, testing, and authorized administrative purposes only. Do not use this tool on networks where you do not have explicit authorization to do so.

---

## Features

- **Network Discovery**: Automatic detection of the default network interface (usually `en0`), local IP/MAC addresses, and default gateway.
- **ARP Scanning**: Scans the subnet (e.g. `/24`) to identify active devices, displaying their IP address, MAC address, and hostname (if available via reverse DNS).
- **Network Cutting (ARP Spoofing)**: Disconnects selected targets from the router by sending poisoned ARP responses (spoofing the gateway's MAC to `00:00:00:00:00:00`).
- **Target Exclusion**: Automatically prevents you from cutting connection to your own machine or the router.
- **Connection Restoration**: Resolves connection issues for targets instantly by re-broadcasting the router's correct MAC address.
- **Tracked State**: Displays and manages lists of currently cut devices in real time.

---

## Prerequisites

- **Operating System**: macOS (designed specifically for macOS network utility commands like `ipconfig`, `ifconfig`, and `netstat`).
- **Python**: Python 3.x
- **Root Privileges**: Requires `sudo` (root) to construct and send raw network packets (ARP frames).

---

## Installation

1. Clone or download this repository:
   ```bash
   git clone https://github.com/ibrahimibniwan/netcut-macos.git
   cd netcut-macos
   ```

2. Install the required Python dependencies:
   ```bash
   sudo pip3 install scapy netifaces
   ```
   > *Note: Installing via `sudo pip3` is typically needed because the script must run under `sudo` to transmit raw network sockets, meaning the dependencies must be available to the root user.*

---

## Usage

Run the script with administrative privileges:

```bash
sudo python3 netcut.py
```

### Interactive Menu Options

Upon launching, the script scans the subnet and prints all active devices. It then presents a menu:

1. **Cut device(s)**: Input the corresponding numbers from the device list (comma-separated, e.g., `1,3,5`) or type `all` to cut internet access for all devices except your own and the gateway.
2. **Restore all cut devices**: Instantly restore network access to all currently targeted and tracked devices.
3. **Restore specific device**: Enter an IP address manually to send ARP restoration packets.
4. **Show current cut list**: Lists the active targets currently being spoofed.
5. **Exit**: Stop the script. (Note: Spoofed devices will recover automatically after their ARP cache timeout, usually ~1-2 minutes, or immediately if restored before exiting).

---

## Disclaimer

This software is provided "as is", without warranty of any kind. The author assumes no liability for any misuse, damage, or legal consequences resulting from the execution of this program. Use responsibly.

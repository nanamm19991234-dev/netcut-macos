Here is a clean, professionally formatted revision of your README. It improves readability, uses standard GitHub Markdown conventions, and highlights key sections so users can quickly understand and set up the tool.

---

# NetCut macOS - Network Controller

An interactive Python utility designed for macOS to scan the local Wi-Fi network, view connected devices, and temporarily disconnect or restore network access for specific targets on the subnet via ARP management.

> [!WARNING]
> This tool is intended for educational, testing, and authorized administrative purposes only. Do not use this tool on networks where you do not have explicit authorization to do so.

---

## Features

* **Network Discovery:** Automatic detection of the default network interface (usually en0), local IP/MAC addresses, and the default gateway.
* **ARP Scanning:** Scans the subnet (e.g., /24) to identify active devices, displaying their IP address, MAC address, and hostname (if available via reverse DNS).
* **Target Management:** Manages device connectivity on the local subnet by modifying ARP traffic parameters for designated targets.
* **Target Exclusion:** Automatically prevents you from inadvertently targeting your own machine or the default router.
* **Connection Restoration:** Instantly resolves connection states for targets by re-broadcasting the correct network routing tables.
* **Tracked State:** Displays and manages lists of currently modified devices in real time.

---

## Prerequisites

* **Operating System:** macOS (utilizes native network commands like ipconfig, ifconfig, and netstat).
* **Python:** Python 3.x
* **Root Privileges:** Requires administrative (sudo) privileges to construct and transmit raw network layer packets.

---

## Installation

1. **Clone the repository:**
```bash
git clone https://github.com/ibrahimibniwan/netcut-macos.git
cd netcut-macos


```



```

2. **Install dependencies:**
   ```bash
   sudo pip3 install scapy netifaces
   

```

> **Note:** Installing via sudo pip3 ensures that dependencies are available to the root environment, which is required for raw network socket access.

---

## Usage

Run the primary script with administrative privileges:

```bash
sudo python3 netcut.py

```

### Interactive Menu Options

Upon launching, the script scans the subnet, displays active devices, and presents an interactive menu:

| Option | Action Description |
| --- | --- |
| **Cut device(s)** | Input specific indices from the device list (e.g., 1,3,5) or type all to target all discoverable devices except your own and the gateway. |
| **Restore all cut devices** | Instantly restores original network access configurations for all currently tracked devices. |
| **Restore specific device** | Enter a specific target IP address manually to broadcast standard ARP restoration data. |
| **Show current cut list** | Displays a real-time list of active targets currently undergoing modifications. |
| **Exit** | Terminates the application. *(Note: Targeted devices will automatically recover standard behavior after their local cache timeout, typically 1–2 minutes, or immediately if manually restored before exiting).* |

---

## Disclaimer

This software is provided "as is", without warranty of any kind. The author assumes no liability for any misuse, damage, or legal consequences resulting from the execution of this program. Use responsibly.

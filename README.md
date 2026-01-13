# 🔍 Advanced WiFi Network Reconnaissance Tool

A comprehensive network scanning and device profiling tool for Kali Linux that discovers and analyzes all devices connected to the same WiFi network.

![Python Version](https://img.shields.io/badge/python-3.7%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-Kali%20Linux-red)

## ✨ Features

- 🎯 **Comprehensive Device Discovery** - ARP scanning to find all network devices
- 📊 **Detailed Device Profiling** - IP, MAC, hostname, manufacturer, OS detection
- 🔌 **Port Scanning** - Identifies 30+ common services and open ports
- 📱 **Device Classification** - Automatically categorizes devices (phones, computers, IoT)
- 🌐 **Connection Quality Testing** - Measures packet loss and latency
- 💾 **JSON Export** - Save results for analysis and reporting
- 🎨 **Color-Coded Output** - Easy-to-read terminal interface
- ⚡ **Multi-threaded Scanning** - Fast and efficient performance

## 📋 Information Gathered

For each device on the network:
- IP Address & MAC Address
- Hostname & Manufacturer
- Device Type (Mobile, Computer, Router, IoT, etc.)
- Operating System (Windows, Linux, Android, iOS, macOS)
- Open Ports & Running Services
- Connection Quality & Network Performance
- Scan Timestamp

## 🚀 Installation

### Prerequisites
- Kali Linux (or any Debian-based Linux)
- Python 3.7+
- Root/sudo privileges

### Install Dependencies
```bash
# Update package list
sudo apt update

# Install required packages
sudo apt install python3 python3-pip git -y

# Install Python libraries
pip3 install scapy requests
```

### Clone Repository
```bash
git clone https://github.com/YOUR_USERNAME/wifi-recon-tool.git
cd wifi-recon-tool
chmod +x wifi_recon.py
```

## 📖 Usage

### Basic Usage
```bash
# Interactive mode (recommended)
sudo python3 wifi_recon.py

# Specify interface directly
sudo python3 wifi_recon.py -i wlan0
sudo python3 wifi_recon.py -i usb0

# List available interfaces
sudo python3 wifi_recon.py --list
```

### Advanced Usage
```bash
# Scan and export to JSON
sudo python3 wifi_recon.py -i wlan0 -o network_scan.json

# Full command line options
sudo python3 wifi_recon.py --help
```

## 📸 Screenshots
```
╔══════════════════════════════════════════════════════════════════════╗
║        ADVANCED WIFI NETWORK RECONNAISSANCE TOOL v3.0                ║
║  Comprehensive Network Device Profiling & Analysis                   ║
╚══════════════════════════════════════════════════════════════════════╝

┌─ Device #1 ★ YOU ★ ─────────────────────────────────────
│
│  BASIC INFORMATION
│  ├─ IP Address:       192.168.1.100
│  ├─ MAC Address:      AA:BB:CC:DD:EE:FF
│  ├─ Hostname:         kali-laptop
│  └─ Manufacturer:     Intel Corporation
│
│  DEVICE CLASSIFICATION
│  ├─ Device Type:      Computer
│  └─ Operating System: Linux
│
│  NETWORK STATUS
│  ├─ Connection:       Excellent
│  ├─ Packet Loss:      0%
│  └─ Average RTT:      1.23ms
│
│  OPEN PORTS & SERVICES
│  ├─ Port 22     → SSH
│  └─ Port 80     → HTTP
```

## 🛠️ Command Line Options
```
usage: wifi_recon.py [-h] [-i INTERFACE] [-o OUTPUT] [-l]

Advanced WiFi Network Reconnaissance Tool

optional arguments:
  -h, --help            show this help message and exit
  -i INTERFACE, --interface INTERFACE
                        Network interface to scan
  -o OUTPUT, --output OUTPUT
                        Export results to JSON file
  -l, --list           List available interfaces
```

## 🔧 Troubleshooting

### Common Issues

**"Permission denied" error:**
```bash
# Always run with sudo
sudo python3 wifi_recon.py -i wlan0
```

**Scapy not found:**
```bash
# Install via apt (recommended for Kali)
sudo apt install python3-scapy

# Or via pip
pip3 install scapy
```

**No devices found:**
```bash
# Verify your interface is up
ip addr show

# Check you're connected to network
ping -c 3 8.8.8.8
```

## ⚖️ Legal Disclaimer

**⚠️ IMPORTANT: For Educational and Authorized Use Only**

This tool is designed for:
- Network administrators testing their own networks
- Security professionals with proper authorization
- Educational purposes in controlled environments
- Penetration testing with written permission

**Unauthorized network scanning may be illegal in your jurisdiction.**

You are responsible for:
- Obtaining proper authorization before scanning any network
- Complying with all applicable laws and regulations
- Using this tool ethically and responsibly

The authors assume no liability for misuse of this tool.

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

## 📝 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- Built with [Scapy](https://scapy.net/) - Powerful packet manipulation tool
- MAC vendor lookup via [macvendors.com](https://macvendors.com/) API
- Inspired by tools like nmap, arp-scan, and netdiscover

## 📧 Contact

For questions, suggestions, or issues, please open an issue on GitHub.

## ⭐ Show Your Support

If this tool helped you, please give it a star! ⭐

---

**Happy Scanning! 🔍**

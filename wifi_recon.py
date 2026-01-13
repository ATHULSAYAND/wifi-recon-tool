#!/usr/bin/env python3

"""
Advanced WiFi Network Reconnaissance Tool
Discovers and profiles all devices on the same network
"""

import subprocess
import re
import sys
import socket
import requests
import threading
import time
from datetime import datetime
from scapy.all import ARP, Ether, srp, sniff, IP, TCP
from concurrent.futures import ThreadPoolExecutor
import json
import argparse

class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    END = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'

class WiFiReconTool:
    def __init__(self, interface):
        self.interface = interface
        self.devices = []
        self.local_ip = self.get_local_ip()
        self.local_mac = self.get_local_mac()
        self.gateway_ip = self.get_gateway_ip()
        
    def get_local_ip(self):
        """Get local IP address"""
        try:
            result = subprocess.run(['ip', 'addr', 'show', self.interface], 
                                  capture_output=True, text=True)
            match = re.search(r'inet (\d+\.\d+\.\d+\.\d+)/', result.stdout)
            return match.group(1) if match else None
        except:
            return None
    
    def get_local_mac(self):
        """Get local MAC address"""
        try:
            result = subprocess.run(['ip', 'link', 'show', self.interface], 
                                  capture_output=True, text=True)
            match = re.search(r'link/ether ([0-9a-f:]+)', result.stdout)
            return match.group(1) if match else "Unknown"
        except:
            return "Unknown"
    
    def get_gateway_ip(self):
        """Get default gateway IP"""
        try:
            result = subprocess.run(['ip', 'route'], capture_output=True, text=True)
            match = re.search(r'default via (\d+\.\d+\.\d+\.\d+)', result.stdout)
            return match.group(1) if match else None
        except:
            return None
    
    def get_network_range(self):
        """Get network CIDR range"""
        try:
            result = subprocess.run(['ip', 'addr', 'show', self.interface], 
                                  capture_output=True, text=True)
            match = re.search(r'inet (\d+\.\d+\.\d+\.\d+)/(\d+)', result.stdout)
            if match:
                ip = match.group(1)
                cidr = match.group(2)
                base = '.'.join(ip.split('.')[:-1])
                return f"{base}.0/{cidr}"
        except:
            pass
        return None
    
    def get_manufacturer(self, mac):
        """Lookup device manufacturer from MAC address"""
        try:
            mac_clean = mac.upper().replace(':', '').replace('-', '')
            url = f"https://api.macvendors.com/{mac}"
            response = requests.get(url, timeout=2)
            if response.status_code == 200:
                return response.text.strip()
        except:
            pass
        
        # Fallback to local OUI database check
        mac_prefix = mac.upper()[:8]
        vendors = {
            '00:1A:11': 'Google',
            '28:6D:CD': 'Xiaomi',
            '44:4E:1A': 'Xiaomi',
            'AC:22:0B': 'Samsung',
            '00:50:56': 'VMware',
            '00:0C:29': 'VMware',
            '08:00:27': 'VirtualBox',
        }
        
        for prefix, vendor in vendors.items():
            if mac_prefix.startswith(prefix[:8]):
                return vendor
        
        return "Unknown"
    
    def get_hostname(self, ip):
        """Resolve hostname from IP"""
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            return hostname
        except:
            if ip == self.local_ip:
                try:
                    return socket.gethostname()
                except:
                    pass
            return "Unknown"
    
    def scan_ports(self, ip):
        """Scan common ports on target"""
        ports_to_scan = {
            20: 'FTP-Data', 21: 'FTP', 22: 'SSH', 23: 'Telnet',
            25: 'SMTP', 53: 'DNS', 67: 'DHCP', 68: 'DHCP',
            80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS',
            445: 'SMB', 548: 'AFP', 631: 'IPP', 993: 'IMAPS',
            995: 'POP3S', 1433: 'MSSQL', 3306: 'MySQL', 3389: 'RDP',
            5000: 'Flask', 5432: 'PostgreSQL', 5900: 'VNC',
            8000: 'HTTP-Alt', 8080: 'HTTP-Proxy', 8443: 'HTTPS-Alt',
            9090: 'WebAdmin', 27017: 'MongoDB'
        }
        
        open_ports = {}
        
        for port, service in ports_to_scan.items():
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.3)
                result = sock.connect_ex((ip, port))
                if result == 0:
                    open_ports[port] = service
                sock.close()
            except:
                pass
        
        return open_ports
    
    def detect_os(self, hostname, open_ports, mac):
        """Detect operating system"""
        host_lower = hostname.lower()
        
        # Check hostname patterns
        if any(x in host_lower for x in ['android', 'samsung', 'xiaomi', 'oppo', 'vivo', 'oneplus', 'realme']):
            return "Android"
        if any(x in host_lower for x in ['iphone', 'ipad', 'apple', 'macbook', 'mac-']):
            return "iOS/macOS"
        if any(x in host_lower for x in ['kali', 'ubuntu', 'debian', 'fedora', 'arch', 'linux']):
            return "Linux"
        if any(x in host_lower for x in ['windows', 'desktop', 'pc-', 'win10', 'win11']):
            return "Windows"
        
        # Check open ports
        if 3389 in open_ports or 445 in open_ports:
            return "Windows"
        if 22 in open_ports and 548 in open_ports:
            return "macOS"
        if 22 in open_ports and 445 not in open_ports:
            return "Linux/Unix"
        if 548 in open_ports:
            return "macOS"
        
        return "Unknown"
    
    def identify_device_type(self, ip, mac, hostname, open_ports):
        """Identify device type"""
        if ip == self.local_ip:
            return "This Machine (Scanner)"
        
        if ip == self.gateway_ip:
            return "Gateway/Router"
        
        host_lower = hostname.lower()
        
        # Mobile devices
        if any(x in host_lower for x in ['android', 'iphone', 'ipad', 'mobile', 'phone']):
            return "Mobile Device"
        
        # Computers
        if any(x in host_lower for x in ['desktop', 'laptop', 'pc', 'workstation', 'macbook']):
            return "Computer"
        
        # IoT and Smart Devices
        if any(x in host_lower for x in ['smart', 'iot', 'alexa', 'google-home', 'nest']):
            return "IoT/Smart Device"
        
        # Printers
        if 631 in open_ports or 'printer' in host_lower:
            return "Printer"
        
        # Servers
        if len(open_ports) > 5:
            return "Server"
        
        # Virtual Machines
        if any(x in mac.lower() for x in ['00:0c:29', '00:50:56', '08:00:27']):
            return "Virtual Machine"
        
        return "Unknown Device"
    
    def get_connection_quality(self, ip):
        """Check connection quality via ping"""
        try:
            result = subprocess.run(['ping', '-c', '3', '-W', '1', ip],
                                  capture_output=True, text=True)
            
            # Parse packet loss
            loss_match = re.search(r'(\d+)% packet loss', result.stdout)
            packet_loss = int(loss_match.group(1)) if loss_match else 100
            
            # Parse average RTT
            rtt_match = re.search(r'min/avg/max.*= [\d.]+/([\d.]+)/', result.stdout)
            avg_rtt = float(rtt_match.group(1)) if rtt_match else 0
            
            if packet_loss == 0:
                quality = "Excellent" if avg_rtt < 10 else "Good" if avg_rtt < 50 else "Fair"
            elif packet_loss < 30:
                quality = "Poor"
            else:
                quality = "Very Poor"
            
            return {
                'quality': quality,
                'packet_loss': f"{packet_loss}%",
                'avg_rtt': f"{avg_rtt:.2f}ms" if avg_rtt > 0 else "N/A"
            }
        except:
            return {'quality': 'Unknown', 'packet_loss': 'N/A', 'avg_rtt': 'N/A'}
    
    def arp_scan(self):
        """Perform ARP scan to discover devices"""
        network = self.get_network_range()
        if not network:
            return []
        
        print(f"{Colors.CYAN}[*] Performing ARP scan on {network}...{Colors.END}")
        
        arp = ARP(pdst=network)
        ether = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = ether/arp
        
        result = srp(packet, timeout=3, iface=self.interface, verbose=0)[0]
        
        devices = []
        for sent, received in result:
            devices.append({
                'ip': received.psrc,
                'mac': received.hwsrc
            })
        
        # Add local machine
        if self.local_ip:
            devices.append({
                'ip': self.local_ip,
                'mac': self.local_mac
            })
        
        return devices
    
    def enrich_device(self, device):
        """Gather detailed information about device"""
        ip = device['ip']
        mac = device['mac']
        
        print(f"{Colors.YELLOW}  → Profiling {ip}...{Colors.END}")
        
        # Gather all information
        hostname = self.get_hostname(ip)
        manufacturer = self.get_manufacturer(mac)
        open_ports = self.scan_ports(ip)
        os_type = self.detect_os(hostname, open_ports, mac)
        device_type = self.identify_device_type(ip, mac, hostname, open_ports)
        connection = self.get_connection_quality(ip)
        
        device.update({
            'hostname': hostname,
            'manufacturer': manufacturer,
            'open_ports': open_ports,
            'os': os_type,
            'device_type': device_type,
            'connection_quality': connection['quality'],
            'packet_loss': connection['packet_loss'],
            'avg_rtt': connection['avg_rtt'],
            'scan_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        })
        
        return device
    
    def scan(self):
        """Main scanning function"""
        print(f"\n{Colors.BOLD}{'='*75}{Colors.END}")
        print(f"{Colors.BOLD}{Colors.CYAN}  NETWORK RECONNAISSANCE INITIATED{Colors.END}")
        print(f"{Colors.BOLD}{'='*75}{Colors.END}")
        print(f"{Colors.GREEN}  Interface:     {self.interface}{Colors.END}")
        print(f"{Colors.GREEN}  Your IP:       {self.local_ip}{Colors.END}")
        print(f"{Colors.GREEN}  Your MAC:      {self.local_mac}{Colors.END}")
        print(f"{Colors.GREEN}  Gateway:       {self.gateway_ip}{Colors.END}")
        print(f"{Colors.GREEN}  Network Range: {self.get_network_range()}{Colors.END}")
        print(f"{Colors.BOLD}{'='*75}{Colors.END}\n")
        
        # Discover devices
        devices = self.arp_scan()
        
        if not devices:
            print(f"{Colors.RED}[!] No devices found on network{Colors.END}")
            return []
        
        print(f"{Colors.GREEN}[+] Discovered {len(devices)} device(s){Colors.END}\n")
        print(f"{Colors.CYAN}[*] Gathering detailed information (this may take 1-2 minutes)...{Colors.END}\n")
        
        # Enrich device information with threading
        with ThreadPoolExecutor(max_workers=5) as executor:
            self.devices = list(executor.map(self.enrich_device, devices))
        
        return self.devices
    
    def display_results(self):
        """Display comprehensive results"""
        print(f"\n{Colors.BOLD}{'='*75}{Colors.END}")
        print(f"{Colors.BOLD}{Colors.HEADER}  COMPLETE NETWORK DEVICE PROFILE{Colors.END}")
        print(f"{Colors.BOLD}{'='*75}{Colors.END}\n")
        
        for idx, device in enumerate(self.devices, 1):
            is_local = device['ip'] == self.local_ip
            is_gateway = device['ip'] == self.gateway_ip
            
            # Header
            header = f"Device #{idx}"
            if is_local:
                header += f" {Colors.GREEN}★ YOU ★{Colors.END}"
            elif is_gateway:
                header += f" {Colors.BLUE}[GATEWAY]{Colors.END}"
            
            print(f"{Colors.BOLD}┌─ {header} {'─' * (60 - len(f'Device #{idx}'))}{Colors.END}")
            print(f"│")
            
            # Basic Info
            print(f"│  {Colors.CYAN}BASIC INFORMATION{Colors.END}")
            print(f"│  ├─ IP Address:       {Colors.YELLOW}{device['ip']}{Colors.END}")
            print(f"│  ├─ MAC Address:      {Colors.YELLOW}{device['mac']}{Colors.END}")
            print(f"│  ├─ Hostname:         {device['hostname']}")
            print(f"│  └─ Manufacturer:     {device['manufacturer']}")
            print(f"│")
            
            # Device Classification
            print(f"│  {Colors.CYAN}DEVICE CLASSIFICATION{Colors.END}")
            print(f"│  ├─ Device Type:      {device['device_type']}")
            print(f"│  └─ Operating System: {device['os']}")
            print(f"│")
            
            # Network Info
            print(f"│  {Colors.CYAN}NETWORK STATUS{Colors.END}")
            print(f"│  ├─ Connection:       {device['connection_quality']}")
            print(f"│  ├─ Packet Loss:      {device['packet_loss']}")
            print(f"│  └─ Average RTT:      {device['avg_rtt']}")
            print(f"│")
            
            # Open Ports
            if device['open_ports']:
                print(f"│  {Colors.CYAN}OPEN PORTS & SERVICES{Colors.END}")
                ports_list = list(device['open_ports'].items())
                for i, (port, service) in enumerate(ports_list):
                    prefix = "├─" if i < len(ports_list) - 1 else "└─"
                    print(f"│  {prefix} Port {Colors.GREEN}{port:<6}{Colors.END} → {service}")
            else:
                print(f"│  {Colors.CYAN}OPEN PORTS & SERVICES{Colors.END}")
                print(f"│  └─ No open ports detected")
            
            print(f"│")
            print(f"│  {Colors.CYAN}SCAN INFO{Colors.END}")
            print(f"│  └─ Last Scanned:     {device['scan_time']}")
            print(f"│")
            print(f"└{'─' * 74}\n")
        
        # Summary
        print(f"{Colors.BOLD}{'='*75}{Colors.END}")
        print(f"{Colors.BOLD}{Colors.GREEN}  SUMMARY{Colors.END}")
        print(f"{Colors.BOLD}{'='*75}{Colors.END}")
        print(f"  Total Devices:        {len(self.devices)}")
        print(f"  Active Devices:       {sum(1 for d in self.devices if d['connection_quality'] != 'Very Poor')}")
        print(f"  Your Machine:         {self.local_ip}")
        print(f"  Gateway:              {self.gateway_ip}")
        print(f"{Colors.BOLD}{'='*75}{Colors.END}\n")
    
    def export_results(self, filename):
        """Export results to JSON"""
        with open(filename, 'w') as f:
            json.dump({
                'scan_info': {
                    'interface': self.interface,
                    'scanner_ip': self.local_ip,
                    'gateway': self.gateway_ip,
                    'scan_time': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                },
                'devices': self.devices
            }, f, indent=4)
        print(f"{Colors.GREEN}[+] Results exported to {filename}{Colors.END}\n")

def list_interfaces():
    """List available network interfaces"""
    try:
        result = subprocess.run(['ip', 'link', 'show'], capture_output=True, text=True)
        interfaces = []
        
        for line in result.stdout.split('\n'):
            match = re.search(r'^\d+: ([^:]+):', line)
            if match:
                iface = match.group(1)
                if iface != 'lo':
                    # Get IP
                    ip_result = subprocess.run(['ip', 'addr', 'show', iface],
                                             capture_output=True, text=True)
                    ip_match = re.search(r'inet (\d+\.\d+\.\d+\.\d+)/\d+', ip_result.stdout)
                    ip_addr = ip_match.group(1) if ip_match else "No IP"
                    
                    state = "UP" if "UP" in line else "DOWN"
                    interfaces.append({'name': iface, 'ip': ip_addr, 'state': state})
        
        return interfaces
    except:
        return []

def main():
    parser = argparse.ArgumentParser(
        description='Advanced WiFi Network Reconnaissance Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  sudo python3 wifi_recon.py -i wlan0
  sudo python3 wifi_recon.py -i usb0 -o network_scan.json
  sudo python3 wifi_recon.py --list
        '''
    )
    
    parser.add_argument('-i', '--interface', help='Network interface to scan')
    parser.add_argument('-o', '--output', help='Export results to JSON file')
    parser.add_argument('-l', '--list', action='store_true', help='List available interfaces')
    
    args = parser.parse_args()
    
    # Check root privileges
    if subprocess.run(['id', '-u'], capture_output=True, text=True).stdout.strip() != '0':
        print(f"{Colors.RED}[!] This tool requires root privileges. Run with sudo.{Colors.END}")
        sys.exit(1)
    
    # List interfaces
    if args.list:
        interfaces = list_interfaces()
        print(f"\n{Colors.BOLD}Available Network Interfaces:{Colors.END}\n")
        for iface in interfaces:
            print(f"  {iface['name']:<15} IP: {iface['ip']:<15} State: {iface['state']}")
        print()
        sys.exit(0)
    
    # Display banner
    print(f"""
{Colors.BOLD}{Colors.CYAN}
╔══════════════════════════════════════════════════════════════════════╗
║                                                                      ║
║        ADVANCED WIFI NETWORK RECONNAISSANCE TOOL v3.0                ║
║                                                                      ║
║  Comprehensive Network Device Profiling & Analysis                   ║
║  For Educational and Authorized Security Testing Only                ║
║                                                                      ║
╚══════════════════════════════════════════════════════════════════════╝
{Colors.END}
    """)
    
    # Get interface
    interface = args.interface
    if not interface:
        interfaces = list_interfaces()
        if not interfaces:
            print(f"{Colors.RED}[!] No network interfaces found{Colors.END}")
            sys.exit(1)
        
        print(f"{Colors.BOLD}Available Interfaces:{Colors.END}\n")
        for idx, iface in enumerate(interfaces, 1):
            print(f"  {idx}. {iface['name']:<15} IP: {iface['ip']:<15} [{iface['state']}]")
        
        try:
            choice = int(input(f"\n{Colors.YELLOW}Select interface number: {Colors.END}")) - 1
            interface = interfaces[choice]['name']
        except:
            print(f"{Colors.RED}[!] Invalid selection{Colors.END}")
            sys.exit(1)
    
    # Run scan
    scanner = WiFiReconTool(interface)
    scanner.scan()
    scanner.display_results()
    
    # Export option
    if args.output:
        scanner.export_results(args.output)
    else:
        save = input(f"{Colors.YELLOW}Save results to JSON? (y/n): {Colors.END}").strip().lower()
        if save == 'y':
            filename = input(f"{Colors.YELLOW}Enter filename [network_scan.json]: {Colors.END}").strip()
            scanner.export_results(filename or 'network_scan.json')

if __name__ == "__main__":
    main()

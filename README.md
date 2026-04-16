# 🔍 NetScan Pro

A powerful network port scanner and host discovery tool built for Kali Linux.

## Features
- Port scanning with multi-threading
- Host discovery (ping sweep)
- Service banner grabbing
- Network interface info (eth0 / wlan0)
- Nearby WiFi network scanning
- MAC address vendor identification
- Works on any interface — eth0, wlan0, VMs

## Requirements
- Python 3.x
- Kali Linux (or any Linux)
- Run as root for full features

## Installation
```bash
git clone https://github.com/malik7708/netscan-pro.git
cd netscan-pro
chmod +x network_scanner.py
```

## Usage
```bash
# Show your network info
sudo python3 network_scanner.py --info

# Find all devices on network
sudo python3 network_scanner.py --discover

# Scan a target
sudo python3 network_scanner.py 192.168.1.1

# Scan with preset ports + banners
sudo python3 network_scanner.py 192.168.1.1 --preset top100 --banners

# Save results
sudo python3 network_scanner.py 192.168.1.1 -p 1-1000 -o results.txt
```

## ⚠️ Legal Disclaimer
Only use on networks and systems you own or have explicit permission to test.
Unauthorized scanning is illegal.

## Author
Abd Ur Rehman — github.com/malik7708

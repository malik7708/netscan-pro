#!/usr/bin/env python3
"""
NetScan Pro - Network Scanner for Kali Linux
Works with eth0, wlan0, or any interface
"""

import socket, ipaddress, argparse, sys, re, subprocess, time, threading
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

class Color:
    RED="\033[91m"; GREEN="\033[92m"; YELLOW="\033[93m"; BLUE="\033[94m"
    MAGENTA="\033[95m"; CYAN="\033[96m"; WHITE="\033[97m"
    BOLD="\033[1m"; DIM="\033[2m"; RESET="\033[0m"

COMMON_SERVICES = {
    20:"FTP-Data",21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",
    67:"DHCP-Server",68:"DHCP-Client",69:"TFTP",80:"HTTP",110:"POP3",
    111:"RPC",119:"NNTP",123:"NTP",135:"MS-RPC",137:"NetBIOS-NS",
    138:"NetBIOS-DGM",139:"NetBIOS-SSN",143:"IMAP",161:"SNMP",
    162:"SNMP-Trap",179:"BGP",194:"IRC",389:"LDAP",443:"HTTPS",
    445:"SMB",465:"SMTPS",500:"IKE",514:"Syslog",515:"LPD",
    587:"SMTP-Submit",631:"IPP",636:"LDAPS",993:"IMAPS",995:"POP3S",
    1080:"SOCKS",1194:"OpenVPN",1433:"MSSQL",1521:"Oracle",1723:"PPTP",
    2049:"NFS",2082:"cPanel",2083:"cPanel-SSL",2181:"Zookeeper",
    2375:"Docker",2376:"Docker-TLS",3000:"Dev-Server",3306:"MySQL",
    3389:"RDP",3690:"SVN",4444:"Metasploit",4848:"GlassFish",
    5000:"Flask/UPnP",5432:"PostgreSQL",5601:"Kibana",5900:"VNC",
    5984:"CouchDB",6379:"Redis",6443:"K8s-API",6667:"IRC",
    7001:"WebLogic",7474:"Neo4j",8080:"HTTP-Alt",8081:"HTTP-Alt2",
    8443:"HTTPS-Alt",8888:"Jupyter",9000:"PHP-FPM",
    9200:"Elasticsearch",9300:"ES-Cluster",27017:"MongoDB",
    27018:"MongoDB-Shard",33060:"MySQL-X",
}

PRESET_PORTS = {
    "top100":[21,22,23,25,53,67,80,110,111,119,123,135,137,139,143,161,
              179,194,389,443,445,465,500,514,515,587,631,636,993,995,
              1080,1194,1433,1521,1723,2049,2082,2083,2181,2375,2376,
              3000,3306,3389,3690,4444,4848,5000,5432,5601,5900,5984,
              6379,6443,6667,7001,7474,8080,8081,8443,8888,9000,9200,
              9300,27017,27018,33060,20,69,88,902,989,990,992,1025,
              1026,1027,1028,1720,1900,2000,4000,5060,8000,10000],
    "web":[80,443,8080,8081,8443,8888,3000,5000,4000,8000],
    "db": [3306,5432,1433,1521,27017,6379,9200,5984,7474,9300],
    "ssh":[22,2222,2200,22222],
}

OUI_MAP = {
    "08:00:27":"VirtualBox","00:50:56":"VMware","00:0c:29":"VMware",
    "52:54:00":"QEMU/KVM","b8:27:eb":"Raspberry Pi","dc:a6:32":"Raspberry Pi",
    "e4:5f:01":"Raspberry Pi","00:1a:11":"Google","f4:f5:d8":"Google",
    "44:65:0d":"Amazon","18:b4:30":"Nest","fc:65:de":"Apple",
    "a4:c3:f0":"Apple","00:17:f2":"Apple","3c:22:fb":"Apple",
    "b4:e6:2d":"Samsung","f4:7b:5e":"Samsung","a0:99:9b":"Samsung",
    "00:1d:7e":"Cisco","00:1e:bd":"Cisco","e8:9f:80":"TP-Link",
    "50:c7:bf":"TP-Link","c0:4a:00":"TP-Link","18:d6:c7":"TP-Link",
    "00:14:22":"Dell","18:66:da":"Dell","14:18:77":"Dell",
    "00:1a:4b":"Huawei","48:db:50":"Huawei","54:89:98":"Huawei",
    "00:e0:4c":"Realtek","d8:07:b6":"Xiaomi","f8:a4:5f":"Xiaomi",
    "28:6c:07":"Xiaomi","38:a2:8c":"Xiaomi","00:11:32":"Synology",
    "90:9a:4a":"Ubiquiti","00:15:6d":"Ubiquiti","24:a4:3c":"Xiaomi",
}

# ─────────────────────────────────────────────────────────
def print_banner():
    print(f"""
{Color.CYAN}{Color.BOLD}
  ███╗   ██╗███████╗████████╗███████╗ ██████╗ █████╗ ███╗   ██╗
  ████╗  ██║██╔════╝╚══██╔══╝██╔════╝██╔════╝██╔══██╗████╗  ██║
  ██╔██╗ ██║█████╗     ██║   ███████╗██║     ███████║██╔██╗ ██║
  ██║╚██╗██║██╔══╝     ██║   ╚════██║██║     ██╔══██║██║╚██╗██║
  ██║ ╚████║███████╗   ██║   ███████║╚██████╗██║  ██║██║ ╚████║
  ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
{Color.RESET}{Color.YELLOW}
  ┌──────────────────────────────────────────────────────────┐
  │   Network Scanner + Host Discovery — Kali Linux          │
  │   Works on eth0 / wlan0 / any interface                  │
  └──────────────────────────────────────────────────────────┘{Color.RESET}
""")

# ─────────────────────────────────────────────────────────
# INTERFACE DETECTION
# ─────────────────────────────────────────────────────────
def run_cmd(cmd):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=15)
        return r.stdout.strip()
    except:
        return ""

def get_all_interfaces():
    """Get all active (non-loopback) network interfaces with their IP/CIDR."""
    out = run_cmd("ip addr show")
    interfaces = []
    current = None
    for line in out.splitlines():
        # Interface line
        iface_m = re.match(r'^\d+:\s+(\S+):', line)
        if iface_m:
            current = iface_m.group(1)
            continue
        # IP line
        ip_m = re.search(r'inet\s+(\d+\.\d+\.\d+\.\d+/\d+)', line)
        if ip_m and current and current != "lo":
            interfaces.append({
                "name": current,
                "cidr": ip_m.group(1),
                "ip":   ip_m.group(1).split("/")[0],
            })
    return interfaces

def get_interface_details(iface_name):
    """Get full details for a specific interface."""
    info = {"name": iface_name}
    ip_out = run_cmd(f"ip addr show {iface_name}")

    ip_m   = re.search(r'inet\s+(\d+\.\d+\.\d+\.\d+/\d+)', ip_out)
    mac_m  = re.search(r'link/ether\s+(\S+)', ip_out)
    info["cidr"] = ip_m.group(1) if ip_m else "N/A"
    info["ip"]   = ip_m.group(1).split("/")[0] if ip_m else "N/A"
    info["mac"]  = mac_m.group(1) if mac_m else "N/A"

    # IPv6
    ip6_m = re.search(r'inet6\s+([0-9a-f:]+/\d+)\s+scope global', ip_out)
    info["ipv6"] = ip6_m.group(1) if ip6_m else "N/A"

    # Gateway
    gw_out = run_cmd("ip route | grep default")
    gw_m = re.search(rf'default via\s+(\S+)\s+dev\s+{iface_name}', gw_out)
    if not gw_m:
        gw_m = re.search(r'default via\s+(\S+)', gw_out)
    info["gateway"] = gw_m.group(1) if gw_m else "N/A"

    # DNS
    dns_out = run_cmd("cat /etc/resolv.conf")
    dns = re.findall(r'nameserver\s+(\S+)', dns_out)
    info["dns"] = ", ".join(dns) if dns else "N/A"

    # Type: wifi or ethernet
    wifi_check = run_cmd(f"iw dev {iface_name} info 2>/dev/null")
    info["type"] = "WiFi" if wifi_check else "Ethernet/VM"

    # WiFi-specific info
    if info["type"] == "WiFi":
        info["ssid"]        = run_cmd(f"iwgetid {iface_name} --raw 2>/dev/null") or "N/A"
        info["bssid"]       = run_cmd(f"iwgetid {iface_name} --ap --raw 2>/dev/null") or "N/A"
        iw = run_cmd(f"iwconfig {iface_name} 2>/dev/null")
        def fw(pat): m=re.search(pat,iw); return m.group(1).strip() if m else "N/A"
        info["signal"]      = fw(r'Signal level[=:](-?\d+\s*dBm)') or fw(r'Signal level[=:](-?\d+)')+" dBm"
        info["frequency"]   = fw(r'Frequency[=:](\S+\s*\S*)')
        info["bit_rate"]    = fw(r'Bit Rate[=:](\S+\s*\S*)')
        info["link_quality"]= fw(r'Link Quality[=:](\S+)')
    else:
        # Ethernet speed
        speed = run_cmd(f"cat /sys/class/net/{iface_name}/speed 2>/dev/null")
        info["speed"] = speed + " Mbps" if speed and speed != "-1" else "N/A"
        duplex = run_cmd(f"cat /sys/class/net/{iface_name}/duplex 2>/dev/null")
        info["duplex"] = duplex if duplex else "N/A"

    return info

def get_vendor(mac):
    if not mac or mac == "N/A": return "N/A"
    prefix = mac[:8].lower()
    for k, v in OUI_MAP.items():
        if prefix == k.lower(): return v
    return "Unknown"

# ─────────────────────────────────────────────────────────
# DISPLAY FUNCTIONS
# ─────────────────────────────────────────────────────────
def signal_bar(sig_str):
    try:
        val = int(re.search(r'-?\d+', str(sig_str)).group())
        bars = int(val/20) if val > 0 else max(0, min(5, int((val+90)/12)))
        col = Color.GREEN if bars>=4 else Color.YELLOW if bars>=2 else Color.RED
        return f"{col}{'█'*bars}{'░'*(5-bars)}{Color.RESET}"
    except: return "░░░░░"

def print_interface_info(info):
    itype = info.get("type","Unknown")
    icon  = "📶" if itype=="WiFi" else "🔌"
    name  = info["name"]

    def row(label, val, vc=Color.WHITE):
        print(f"  {Color.DIM}{label:<18}{Color.RESET} {vc}{val}{Color.RESET}")

    print(f"\n{Color.BOLD}{Color.CYAN}  ╔══ {icon} Interface: {name} [{itype}] {'═'*max(1,35-len(name)-len(itype))}╗{Color.RESET}")
    row("IP Address",  info.get("ip","N/A"),   Color.GREEN+Color.BOLD)
    row("Subnet/CIDR", info.get("cidr","N/A"))
    row("IPv6",        info.get("ipv6","N/A"), Color.DIM)
    row("MAC Address", info.get("mac","N/A"))
    row("Vendor",      get_vendor(info.get("mac","N/A")), Color.YELLOW)
    row("Gateway",     info.get("gateway","N/A"), Color.YELLOW)
    row("DNS Servers", info.get("dns","N/A"))

    if itype == "WiFi":
        print(f"  {Color.DIM}{'─'*50}{Color.RESET}")
        row("SSID",        info.get("ssid","N/A"),  Color.CYAN+Color.BOLD)
        row("BSSID (AP)",  info.get("bssid","N/A"))
        row("Signal",      f"{info.get('signal','N/A')}  {signal_bar(info.get('signal',''))}")
        row("Link Quality",info.get("link_quality","N/A"))
        row("Frequency",   info.get("frequency","N/A"))
        row("Bit Rate",    info.get("bit_rate","N/A"))
    else:
        print(f"  {Color.DIM}{'─'*50}{Color.RESET}")
        row("Link Speed",  info.get("speed","N/A"),  Color.CYAN)
        row("Duplex",      info.get("duplex","N/A"))

    print(f"{Color.BOLD}{Color.CYAN}  ╚{'═'*58}╝{Color.RESET}")

def print_all_interfaces(ifaces):
    print(f"\n{Color.BOLD}{Color.BLUE}  ╔══ All Active Network Interfaces ({'═'*24}╗{Color.RESET}")
    print(f"\n  {Color.BOLD}{'IFACE':<12} {'IP ADDRESS':<18} {'CIDR':<20} TYPE{Color.RESET}")
    print(f"  {Color.DIM}{'─'*60}{Color.RESET}")
    for iface in ifaces:
        wifi_check = run_cmd(f"iw dev {iface['name']} info 2>/dev/null")
        itype = f"{Color.CYAN}WiFi{Color.RESET}" if wifi_check else f"{Color.YELLOW}Ethernet{Color.RESET}"
        print(f"  {Color.GREEN}{iface['name']:<12}{Color.RESET}"
              f"{Color.WHITE}{iface['ip']:<18}{Color.RESET}"
              f"{Color.DIM}{iface['cidr']:<20}{Color.RESET}"
              f"{itype}")
    print(f"{Color.BOLD}{Color.BLUE}  ╚{'═'*58}╝{Color.RESET}")

def security_color(sec):
    if "WPA3" in sec or "WPA2" in sec: return f"{Color.GREEN}{sec}{Color.RESET}"
    elif "WPA" in sec:                 return f"{Color.YELLOW}{sec}{Color.RESET}"
    elif "Open" in sec:                return f"{Color.RED}Open ⚠{Color.RESET}"
    else:                              return f"{Color.DIM}{sec}{Color.RESET}"

def scan_nearby_wifi(iface_name):
    """Scan nearby WiFi networks (only works if WiFi interface present)."""
    networks = []
    out = run_cmd("nmcli -t -f SSID,BSSID,FREQ,SIGNAL,SECURITY dev wifi list 2>/dev/null")
    if out:
        for line in out.splitlines():
            parts = line.split(":")
            if len(parts) >= 5:
                ssid     = parts[0].strip() or "<Hidden>"
                # BSSID has colons so rejoin carefully
                # nmcli escapes colons in BSSID with backslash
                freq     = parts[-3].strip() if len(parts) >= 5 else "N/A"
                signal   = parts[-2].strip()
                security = parts[-1].strip() or "Open"
                networks.append({"ssid":ssid,"freq":freq,
                                  "signal":signal+"%","security":security})
        if networks: return networks
    # fallback iwlist
    out2 = run_cmd(f"iwlist {iface_name} scan 2>/dev/null")
    for cell in out2.split("Cell ")[1:]:
        ssid_m = re.search(r'ESSID:"([^"]*)"', cell)
        freq_m = re.search(r'Frequency[=:](\S+)', cell)
        sig_m  = re.search(r'Signal level[=:](-?\d+)', cell)
        enc_m  = re.search(r'Encryption key[=:](\S+)', cell)
        ie_m   = re.findall(r'IE:.*?(WPA\S*|RSN)', cell)
        sec = "Open"
        if enc_m and enc_m.group(1).lower() == "on":
            sec = "/".join(ie_m) if ie_m else "WEP"
        networks.append({
            "ssid":    ssid_m.group(1) if ssid_m else "<Hidden>",
            "freq":    freq_m.group(1) if freq_m else "N/A",
            "signal":  (sig_m.group(1)+" dBm") if sig_m else "N/A",
            "security": sec,
        })
    return networks

def print_nearby_networks(networks):
    if not networks:
        print(f"\n  {Color.YELLOW}No nearby WiFi networks found.{Color.RESET}"); return
    print(f"\n{Color.BOLD}{Color.MAGENTA}  ╔══ Nearby WiFi Networks: {len(networks)} found {'═'*24}╗{Color.RESET}")
    print(f"\n  {Color.BOLD}{'#':<4} {'SSID':<30} {'SIGNAL':<12} {'SECURITY':<20} FREQ{Color.RESET}")
    print(f"  {Color.DIM}{'─'*72}{Color.RESET}")
    for i, net in enumerate(networks, 1):
        ssid = net.get("ssid","<Hidden>")[:29]
        sig  = net.get("signal","N/A")
        sec  = net.get("security","N/A")
        freq = net.get("freq","N/A")
        print(f"  {Color.DIM}{i:<4}{Color.RESET}{Color.WHITE}{ssid:<30}{Color.RESET}"
              f"{signal_bar(sig)} {Color.DIM}{sig:<7}{Color.RESET}"
              f"  {security_color(sec):<30}  {Color.DIM}{freq}{Color.RESET}")
    print(f"\n  {Color.DIM}Signal: {Color.GREEN}█████{Color.RESET}{Color.DIM}=Strong  "
          f"{Color.YELLOW}███░░{Color.RESET}{Color.DIM}=Medium  "
          f"{Color.RED}█░░░░{Color.RESET}{Color.DIM}=Weak{Color.RESET}")
    print(f"{Color.BOLD}{Color.MAGENTA}  ╚{'═'*58}╝{Color.RESET}")

# ─────────────────────────────────────────────────────────
# HOST DISCOVERY
# ─────────────────────────────────────────────────────────
def get_arp_table():
    out = run_cmd("arp -n 2>/dev/null || ip neigh show 2>/dev/null")
    arp = {}
    for line in out.splitlines():
        ip_m  = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
        mac_m = re.search(r'([0-9a-fA-F]{2}[:\-]){5}[0-9a-fA-F]{2}', line)
        if ip_m and mac_m:
            arp[ip_m.group(1)] = mac_m.group(0).lower()
    return arp

def resolve_hostname_safe(ip):
    try: return socket.gethostbyaddr(ip)[0]
    except: return None

def discover_hosts(cidr, threads=150):
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        print(f"{Color.RED}[!] Invalid CIDR: {cidr}{Color.RESET}"); return []

    hosts = list(net.hosts())
    if len(hosts) > 254:
        print(f"  {Color.YELLOW}[!] Large network. Scanning first 254 hosts.{Color.RESET}")
        hosts = hosts[:254]

    print(f"\n{Color.BOLD}  ── HOST DISCOVERY on {cidr} {'─'*max(1,28-len(cidr))}{Color.RESET}")
    print(f"  {Color.DIM}Pinging {len(hosts)} addresses with {threads} threads...{Color.RESET}\n")

    live, lock = [], threading.Lock()
    scanned = [0]

    def ping(ip):
        r = subprocess.run(
            ["ping","-c","1","-W","1",str(ip)],
            capture_output=True, text=True
        )
        with lock:
            scanned[0] += 1
            pct = int((scanned[0]/len(hosts))*30)
            sys.stdout.write(
                f"\r  {Color.DIM}[{'█'*pct}{'░'*(30-pct)}]{Color.RESET} "
                f"{Color.WHITE}{scanned[0]}/{len(hosts)}{Color.RESET} "
                f"  {Color.GREEN}Live: {len(live)}{Color.RESET}"
            )
            sys.stdout.flush()
        return str(ip) if r.returncode == 0 else None

    with ThreadPoolExecutor(max_workers=threads) as ex:
        for res in as_completed([ex.submit(ping, ip) for ip in hosts]):
            v = res.result()
            if v:
                with lock: live.append(v)

    sys.stdout.write(f"\r{' '*70}\r"); sys.stdout.flush()
    return sorted(live, key=lambda x: socket.inet_aton(x))

def print_live_hosts(live, arp):
    if not live:
        print(f"\n  {Color.YELLOW}No live hosts found on this network.{Color.RESET}")
        print(f"  {Color.DIM}Tip: Try increasing timeout or check firewall rules.{Color.RESET}")
        return

    print(f"\n{Color.BOLD}{Color.GREEN}  ╔══ Live Hosts: {len(live)} found {'═'*max(1,38-len(str(len(live))))}╗{Color.RESET}")
    print(f"\n  {Color.BOLD}{'IP ADDRESS':<18} {'HOSTNAME':<25} {'MAC ADDRESS':<20} VENDOR{Color.RESET}")
    print(f"  {Color.DIM}{'─'*75}{Color.RESET}")

    for ip in live:
        host   = resolve_hostname_safe(ip) or f"{Color.DIM}N/A{Color.RESET}"
        mac    = arp.get(ip, "N/A")
        vendor = get_vendor(mac)
        # Highlight our own IP
        marker = f"{Color.YELLOW}◄ YOU{Color.RESET}" if ip == get_my_ip() else ""
        print(f"  {Color.GREEN}✔ {Color.BOLD}{ip:<16}{Color.RESET}  "
              f"{Color.CYAN}{host:<25}{Color.RESET}  "
              f"{Color.WHITE}{mac:<20}{Color.RESET}  "
              f"{Color.YELLOW}{vendor:<15}{Color.RESET} {marker}")

    print(f"\n{Color.BOLD}{Color.GREEN}  ╚{'═'*58}╝{Color.RESET}")

def get_my_ip():
    out = run_cmd("ip route get 1.1.1.1 2>/dev/null")
    m = re.search(r'src\s+(\S+)', out)
    return m.group(1) if m else ""

# ─────────────────────────────────────────────────────────
# PORT SCANNER
# ─────────────────────────────────────────────────────────
def resolve_host(target):
    try:    return socket.gethostbyname(target)
    except: print(f"{Color.RED}[!] Cannot resolve: {target}{Color.RESET}"); sys.exit(1)

def grab_banner(ip, port, timeout=2):
    try:
        s = socket.socket(); s.settimeout(timeout); s.connect((ip, port))
        b = s.recv(1024).decode(errors='ignore').strip(); s.close()
        return b[:60] if b else None
    except: return None

def scan_port(ip, port, timeout, banners):
    r = {"port":port,"state":"closed",
         "service":COMMON_SERVICES.get(port,"unknown"),"banner":None}
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        if s.connect_ex((ip, port)) == 0:
            r["state"] = "open"
            if banners: r["banner"] = grab_banner(ip, port, timeout)
        s.close()
    except: pass
    return r

def print_result(r, show_closed):
    if r["state"] == "open":
        banner = f" {Color.DIM}» {r['banner']}{Color.RESET}" if r["banner"] else ""
        print(f"  {Color.BOLD}{r['port']:<7}{Color.RESET}"
              f" {Color.GREEN}{Color.BOLD}OPEN  {Color.RESET}"
              f" {Color.CYAN}{r['service']:<20}{Color.RESET}{banner}")
    elif show_closed:
        print(f"  {Color.DIM}{r['port']:<7} {Color.RED}CLOSED{Color.RESET}"
              f" {Color.DIM}{r['service']}{Color.RESET}")

def run_scan(target, ports, timeout, threads, show_closed, banners, output_file):
    ip = resolve_host(target)
    print(f"\n{Color.BOLD}  ╔══ Port Scan ═══════════════════════════════════════════╗{Color.RESET}")
    print(f"  {Color.BOLD}  Target  : {Color.CYAN}{target}{Color.RESET}" +
          (f"  {Color.DIM}({ip}){Color.RESET}" if target != ip else ""))
    print(f"  {Color.BOLD}  Ports   : {Color.WHITE}{len(ports)}{Color.RESET}  "
          f"{Color.BOLD}Threads : {Color.WHITE}{threads}{Color.RESET}  "
          f"{Color.BOLD}Timeout : {Color.WHITE}{timeout}s{Color.RESET}")
    print(f"\n  {Color.DIM}{'─'*58}{Color.RESET}")
    print(f"  {Color.BOLD}{'PORT':<7} {'STATE':<8} {'SERVICE':<20} BANNER{Color.RESET}")
    print(f"  {Color.DIM}{'─'*58}{Color.RESET}\n")

    open_ports, closed_ports = [], []
    t0 = time.time(); scanned = 0; total = len(ports)

    with ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(scan_port, ip, p, timeout, banners): p for p in ports}
        for f in as_completed(futures):
            r = f.result(); scanned += 1
            if r["state"] == "open":
                open_ports.append(r)
                # Print open port immediately (clear progress line first)
                sys.stdout.write(f"\r{' '*70}\r")
                print_result(r, show_closed)
            else:
                closed_ports.append(r)
                if show_closed:
                    sys.stdout.write(f"\r{' '*70}\r")
                    print_result(r, show_closed)
            pct = int((scanned/total)*30)
            sys.stdout.write(
                f"\r  {Color.DIM}[{'█'*pct}{'░'*(30-pct)}] {scanned}/{total}{Color.RESET}"
                f"  {Color.GREEN}Open: {len(open_ports)}{Color.RESET}"
            )
            sys.stdout.flush()

    elapsed = time.time() - t0
    sys.stdout.write(f"\r{' '*70}\r"); sys.stdout.flush()

    print(f"\n  {Color.DIM}{'─'*58}{Color.RESET}")
    print(f"\n{Color.BOLD}  ── SUMMARY ─────────────────────────────────────────────{Color.RESET}")
    print(f"  {Color.GREEN}Open   : {len(open_ports)}{Color.RESET}   "
          f"{Color.RED}Closed : {len(closed_ports)}{Color.RESET}   "
          f"{Color.YELLOW}Time   : {elapsed:.2f}s{Color.RESET}")

    if open_ports:
        print(f"\n{Color.BOLD}  ── OPEN PORTS ──────────────────────────────────────────{Color.RESET}")
        for r in sorted(open_ports, key=lambda x: x["port"]):
            banner = f"  {Color.DIM}» {r['banner']}{Color.RESET}" if r["banner"] else ""
            print(f"  {Color.GREEN}✔{Color.RESET} {Color.BOLD}{r['port']:<7}{Color.RESET}"
                  f"{Color.CYAN}{r['service']:<20}{Color.RESET}{banner}")
    else:
        print(f"\n  {Color.YELLOW}No open ports found.{Color.RESET}")

    print(f"\n  {Color.DIM}Completed: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{Color.RESET}")
    print(f"{Color.BOLD}  ╚{'═'*58}╝{Color.RESET}\n")

    if output_file:
        with open(output_file, "w") as fh:
            fh.write(f"NetScan Pro — {target} ({ip})\n{'='*40}\n")
            fh.write(f"Date: {datetime.now()}\n\nOPEN PORTS:\n")
            for r in sorted(open_ports, key=lambda x: x["port"]):
                fh.write(f"  {r['port']:<7} {r['service']}\n")
        print(f"  {Color.GREEN}[✔] Saved to: {output_file}{Color.RESET}\n")

def parse_ports(s):
    ports = set()
    for p in s.split(","):
        p = p.strip()
        if "-" in p:
            a,b = p.split("-",1); ports.update(range(int(a),int(b)+1))
        else:
            ports.add(int(p))
    return sorted(ports)

# ─────────────────────────────────────────────────────────
# ARGUMENT PARSER
# ─────────────────────────────────────────────────────────
def build_parser():
    p = argparse.ArgumentParser(
        prog="network_scanner",
        formatter_class=argparse.RawTextHelpFormatter,
        description="NetScan Pro — Works with eth0, wlan0, or any interface",
        epilog=f"""
{Color.GREEN}── YOUR SETUP (eth0 / VirtualBox) ─────────────────────────{Color.RESET}
  python3 network_scanner.py --info                  # Show your network info
  python3 network_scanner.py --discover              # Find all devices on network
  python3 network_scanner.py --discover --scan-hosts # Discover + port scan all
  python3 network_scanner.py 192.168.18.1            # Scan your router
  python3 network_scanner.py 192.168.18.1 -p 1-1000  # Scan port range

{Color.MAGENTA}── IF YOU HAVE WiFi (wlan0) ────────────────────────────────{Color.RESET}
  python3 network_scanner.py --info --nearby         # Show WiFi + nearby networks

{Color.CYAN}── PORT SCANNING ───────────────────────────────────────────{Color.RESET}
  python3 network_scanner.py 192.168.18.1 --preset top100
  python3 network_scanner.py 192.168.18.1 -p 22,80,443 --banners
  python3 network_scanner.py 192.168.18.1 -p 1-65535 -t 500 -o results.txt

{Color.YELLOW}Presets: top100 | web | db | ssh{Color.RESET}
"""
    )
    n = p.add_argument_group("Network Discovery")
    n.add_argument("--info",       action="store_true", help="Show all network interfaces and details")
    n.add_argument("--discover",   action="store_true", help="Find all live hosts on your network")
    n.add_argument("--nearby",     action="store_true", help="Scan nearby WiFi networks (needs wlan0)")
    n.add_argument("--net",        default=None,        help="Manually set network CIDR, e.g. 192.168.18.0/24")
    n.add_argument("--iface",      default=None,        help="Use specific interface, e.g. eth0, wlan0")
    n.add_argument("--scan-hosts", action="store_true", help="Port scan all discovered live hosts")

    s = p.add_argument_group("Port Scanning")
    s.add_argument("target",       nargs="?", default=None, help="Target IP or hostname")
    s.add_argument("-p","--ports", default=None, help="Ports: 80 | 22-443 | 22,80,443")
    s.add_argument("--preset",     choices=list(PRESET_PORTS.keys()), help="Port preset")
    s.add_argument("-t","--threads",type=int, default=150, help="Threads (default:150)")
    s.add_argument("--timeout",    type=float, default=1.5, help="Timeout seconds (default:1.5)")
    s.add_argument("--show-closed",action="store_true", help="Show closed ports too")
    s.add_argument("--banners",    action="store_true", help="Grab service banners")
    s.add_argument("-o","--output",default=None, help="Save results to file")
    return p

# ─────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────
def main():
    print_banner()
    parser = build_parser()
    args = parser.parse_args()
    threads = min(max(args.threads, 1), 1000)

    # ── Network discovery / info mode ─────────────────────
    if args.info or args.discover or args.nearby:
        # Get all interfaces
        all_ifaces = get_all_interfaces()
        if not all_ifaces:
            print(f"{Color.RED}[!] No active network interfaces found.{Color.RESET}")
            sys.exit(1)

        # Pick interface: manual > auto-detect
        if args.iface:
            chosen = next((i for i in all_ifaces if i["name"]==args.iface), None)
            if not chosen:
                print(f"{Color.RED}[!] Interface '{args.iface}' not found or has no IP.{Color.RESET}")
                print(f"    Available: {', '.join(i['name'] for i in all_ifaces)}")
                sys.exit(1)
        else:
            # Prefer wlan0 for WiFi tasks, otherwise first available
            wlan = next((i for i in all_ifaces if i["name"].startswith("wlan")), None)
            chosen = wlan if (args.nearby and wlan) else all_ifaces[0]

        print_all_interfaces(all_ifaces)
        details = get_interface_details(chosen["name"])
        print_interface_info(details)

        # Nearby WiFi
        if args.nearby:
            if details["type"] != "WiFi":
                print(f"\n  {Color.YELLOW}[!] --nearby needs a WiFi interface (wlan0).{Color.RESET}")
                print(f"  {Color.DIM}    You are on {chosen['name']} ({details['type']}).{Color.RESET}")
                print(f"  {Color.DIM}    Connect a USB WiFi adapter to enable this.{Color.RESET}")
            else:
                print(f"\n  {Color.YELLOW}[*] Scanning nearby WiFi networks...{Color.RESET}")
                nets = scan_nearby_wifi(chosen["name"])
                print_nearby_networks(nets)

        # Host discovery
        if args.discover:
            cidr = args.net or details.get("cidr","N/A")
            if cidr == "N/A":
                print(f"{Color.RED}[!] Cannot determine CIDR. Use --net 192.168.x.0/24{Color.RESET}")
                sys.exit(1)
            live = discover_hosts(cidr, threads=min(threads,200))
            arp  = get_arp_table()
            print_live_hosts(live, arp)

            if args.scan_hosts and live:
                ports = parse_ports(args.ports) if args.ports else \
                        PRESET_PORTS.get(args.preset, PRESET_PORTS["top100"])
                print(f"\n{Color.BOLD}{Color.CYAN}  ── PORT SCANNING ALL LIVE HOSTS ──────────────────────{Color.RESET}")
                for h in live:
                    print(f"\n{Color.BOLD}  ┌─ {h} {'─'*max(1,50-len(h))}{Color.RESET}")
                    run_scan(h, ports, args.timeout, threads,
                             args.show_closed, args.banners, None)
        return

    # ── Port scan mode ─────────────────────────────────────
    if not args.target:
        parser.print_help()
        print(f"\n{Color.YELLOW}  Quick start for your setup:{Color.RESET}")
        print(f"  {Color.CYAN}python3 network_scanner.py --info{Color.RESET}              # see your network")
        print(f"  {Color.CYAN}python3 network_scanner.py --discover{Color.RESET}          # find all devices")
        print(f"  {Color.CYAN}python3 network_scanner.py 192.168.18.1{Color.RESET}        # scan your router")
        print()
        sys.exit(0)

    ports = parse_ports(args.ports) if args.ports else \
            PRESET_PORTS.get(args.preset, PRESET_PORTS["top100"])
    run_scan(args.target, ports, args.timeout, threads,
             args.show_closed, args.banners, args.output)

if __name__ == "__main__":
    main()

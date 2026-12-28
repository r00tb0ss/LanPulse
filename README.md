# LanPulse

**Real-time LAN mapper and security dashboard** — a self-hosted, live view of your home or lab network, viewed from
any browser. Discover every device and see how they connect with live traffic on each link, watch attacks on a live
world map, catch scanners in a built-in honeypot, scan for vulnerabilities, and get an at-a-glance security score and an
alert the moment something inside your network is compromised.

[![Support LanPulse on Ko-fi](https://img.shields.io/badge/Ko--fi-Support%20LanPulse-ff5e5b?logo=ko-fi&logoColor=white)](https://ko-fi.com/r00tb0ss)

> **Source code and releases:** https://github.com/r00tb0ss/LanPulse
>
> **Project page with full feature tour and screenshots:** https://r00tb0ss.github.io/LanPulse/

![LanPulse operations-center view](docs/images/noc.png)

![Network topology with live traffic](docs/images/topology.png)

![LanPulse threats dashboard](docs/images/threats.png)

![Honeypot view](docs/images/honeypot.png)

![AI Security Analyst](docs/images/analyst.png)

Licensed under **GPL-2.0-or-later**. Runs on Ubuntu, Debian or a 64-bit Raspberry Pi.

## Features

- **Multi-network discovery:** manage separate directly attached and routed private IPv4 ranges with per-network approval and route-aware scanning
- **Live map** of every device on your LAN, updated every 10 seconds
- **Device-type icons**: router, access point, PC, Mac, phone, tablet, printer, TV, camera, NAS, console, smart speaker, IoT, Raspberry Pi, server and more
- **Device details**: IP, MAC, vendor, hostname, latency, OS guess (or pick the OS yourself from a drop-down of Windows, Linux and more), open ports (web ports are clickable), first/last seen and IP history
- **24-hour history** for each device: an uptime bar and a latency chart (kept for 7 days)
- **Trusted devices**: anything new shows a red dashed ring until you trust it
- **Watched devices**: get an alert when an important device goes offline or comes back
- **Threats view**: live world attack map of who is hitting your public IP, which LAN device they target, and an investigation panel for each attacker (location, ISP/ASN, abuse score, Shodan data, what they tried, block rules), with on-demand AI investigation, user-approved Nmap/OpenVAS scans of affected LAN devices, and a separate authorized-public-IPv4 scan workflow (manual target entry, ownership/permission attestation, bounded Nmap or OpenVAS profile, and saved results)
- **Four map views**, opening on **Topology** (internet, gateway, switches, access points, then the devices on each, with Wi-Fi signal, SSIDs, ports and VLAN zones; UniFi is read automatically, compatible routers and switches can provide read-only SNMP v2c / LLDP neighbour and port data, and manual connections remain available as a fallback; exports to SVG, PNG, draw.io and CSV) plus rings, tiles and a sortable table. Virtual machines are drawn under their host, devices behind a non-UniFi access point or switch hang under it, switches and access points can be dragged, and the toolbar bars can be reordered
- **Hypervisor-aware topology**: optional read-only Proxmox VE and VMware ESXi / vCenter inventory, matching guest virtual NIC MACs to discovered devices; VM power state and guest OS are shown where VMware reports them. VMware supports standalone ESXi without requiring vCenter; its optional pyVmomi SDK is installed on Python 3.10+ and never blocks the core install. API-confirmed guest links are marked high confidence; ambiguous host mappings are left unresolved.
- **Inside-the-LAN detection**: network sweeps (nmap/Fing), TCP port scans and host-discovery sweeps against other LAN hosts, router impersonation (ARP spoofing), IP conflicts, port scans against the LanPulse server, and any LAN device touching a honeypot, listed under **Network > Activity > Security**
- **Exploit and flood detection**: well-known exploits (Log4Shell, Shellshock, the router and camera exploits IoT botnets use, EternalBlue, Redis and Docker takeovers, download-and-run commands, SQL and command injection) in traffic reaching the LanPulse server, floods (SYN, UDP, ping, amplification) against it, attack waves on your internet line, and devices flooding out as part of a botnet, under **Threats > Exploits and floods**. It only reads: scans and the inside-the-LAN detection are unchanged. Without a mirror port it only sees attacks that reach the LanPulse server or cross your router, and the card says so
- **See all traffic**: Settings > See all traffic says whether LanPulse can see traffic between your other devices, walks you through a switch mirror port for UniFi, Proxmox, other managed switches or no managed switch, and on a UniFi switch can set the mirror up for you with a preview, one changed port and an undo. A second network card (the **mirror card**) receives the copies
- **New exploits feed**: Vulns > New exploits lists, once a day, what was added to Metasploit, Exploit-DB, CISA's Known Exploited Vulnerabilities list and NVD (CVEs with public exploit code), and marks the entries that match your devices. Every entry links to its source; nothing is written by AI
- **Smart detection**: each device is fingerprinted (what it is and what it does, with a confidence level and every clue behind it), LanPulse learns each device's normal destinations, ports, DNS names, hours and volume, and flags big departures after a learning period. Related warnings about one device are grouped into a scored **incident** with its evidence; **Explain with AI** can summarise it. Detection is rule- and statistics-based, and LanPulse never blocks anything by itself
- **Per-device alert mute**: silence a device that is noisy on purpose (a honeypot, say) while LanPulse keeps scanning it and recording everything
- **One-click blocking** of attackers on your UniFi gateway (UDM, UDM Pro, UCG) through an IP group
- **Research-scanner tagging**: Shodan, Censys, Shadowserver and others are verified by forward-confirmed reverse DNS (plus GreyNoise) and shown in grey
- **IPS view**: what your UDM's intrusion prevention recognized (Mirai, router exploits, SSH scans...)
- **Honeypot**: built-in decoy Telnet, FTP, SMB, RDP and MySQL (optional SSH and HTTP) that log probes and credentials; a hit from inside your LAN flags a likely-compromised device
- **Honeypot sensors**: add a Raspberry Pi, Linux box or container running Cowrie (SSH/Telnet) with optional FTP and web decoys from a one-line command; every attacker session is recorded and every captured file is analysed statically (never run)
- **Honeypot investigation intelligence**: grouped credential analytics, captured-file hash intelligence (SHA-256, SHA-1 and MD5), static malware analysis, SSH HASSH client-fingerprint summaries, related-session navigation, score-band filters and sorting for captured sessions and samples, and compact recent-results lists with in-panel View all expansion. HASSH groups SSH client handshakes; it is not proof of a unique identity.
- **Dedicated YARA scanner and persistent results**: the Honeypot > YARA view reports engine health, loaded rule files, detection-rule count and captured-file scan results. Each sample exposes scan status, rules scanned, match count and scan time; expandable details show matching rule names and descriptions when present. Scan status, match count, timestamp and active ruleset fingerprint are persisted. Results are reused while the ruleset is unchanged and refreshed when it changes.
- **Automated YARA malware matching**: installs YARA with LanPulse, provisions the curated YARA Forge Core rules, verifies and validates each package before activation, checks for updates weekly, preserves your custom rules separately and keeps the last working package if an update fails. Captured files are scanned as bytes and never executed; a match is an investigation lead, not proof of malware. No YARA match does not prove a sample is safe.
- **Optional Ghidra deep analysis** (off by default): install Ghidra from **Settings > Ghidra** and LanPulse can run its headless analyzer on captured Linux and Windows programs, one at a time or automatically for each new capture. Results live in **Honeypot > Artifacts > Deep analysis**, with Ghidra and AI analyst tabs and a printable per-file report: the processor, function count, functions worth a look (scored on the network and process calls, direct kernel calls, telling strings and XOR decoding they contain), decompiled C for the most suspicious ones, the text the code uses, and indicators found in it. Direct kernel calls in static binaries are named (full tables for ARM, AArch64, MIPS, x86, x86-64, PowerPC, SPARC and RISC-V). UPX-packed files are unpacked first, stripped Go programs get their function names back from the Go runtime's own table (even when a bot has altered its header to hide it), and standard-library code (Go, Rust, C++ runtime) is left out of the flagged list so the author's code stands out. Windows API calls typical of droppers and injectors are flagged too. A Mirai-style encrypted string table is found and decrypted when it uses a known scheme (classic Mirai XOR, or the seeded generator of the 2026 arm5 variant), so C2 domains hidden there show up as indicators. The AI malware analyst sees the same report, and its **Investigate step by step** mode lets the model browse Ghidra's results itself with read-only tools (functions, callers, strings, raw bytes, and LanPulse's fixed XOR, RC4, base64 and Mirai decryptors), with every step shown. Its reports are made of claims that cite their evidence, and LanPulse drops or downgrades any claim the evidence doesn't support. It never runs the sample or code the model writes, and it stops after 14 steps or 15 minutes. Programs built for a processor Ghidra can't load (such as ARCompact) are recognised up front and marked **CPU not supported**, and other Ghidra failures name their cause. Ghidra only reads the file; each run is a sandboxed systemd service with no network, no root powers, a 3 GB memory cap and a 20-minute limit, and the download is checked against a pinned SHA-256. Needs about 4 GB of memory, so it is not offered on small boards.
- **AI Attack Intelligence**: adds a separate behavioral assessment to detailed honeypot sessions, distinguishing automation signals from AI-related text indicators, with a score, confidence and evidence. AI-related text is not treated as proof that an attacker used AI; it does not change the existing danger score or automatically block anyone. Requires command/session telemetry such as Cowrie.
- **Shell-script and archive analysis**: obfuscated shell scripts (and typed honeypot commands) are rewritten by reading alone, undoing joined variables, per-processor loops, base64, hex, escapes, reversed or ROT13 text, `${IFS}` and quoted command names, and LanPulse lists what each script downloads and the program names it fetches for each processor. Captured zip, tar, gzip, bzip2 and xz archives are unpacked in memory (zip-bomb safe: 200 files, 64 MB, three levels and 15 seconds at most) and every file inside is analysed and kept as its own sample, so it gets YARA and Ghidra too. Cut-off or damaged gzip, bzip2 and xz captures are still analysed as far as they unpack and are marked **Partial**. Well-known installer scripts are recognised so they don't score like malware. Nothing is ever run or written to disk.
- **Malware families and exploits named**: captured files are named as Mirai (including forks that hide their strings with one-byte XOR, added keys or shifted letters), Gafgyt/Bashlite, Mozi, Hajime, XorDDoS, BillGates/Elknot, Outlaw, RedTail, Diicot, TeamTNT, Kaiji/Chaos, P2PInfect, Sysrv, RapperBot, AISURU/AIRASHI, perfctl, Prometei, PumaBot, IRC bots, miners, reverse shells and PHP web shells, from markers public reports tie to each family. The whole program is searched, including strings its code builds on the stack. Router, camera and server exploits they carry (Huawei HG532, Realtek, GPON, Hikvision, TP-Link Archer, Zyxel, Log4Shell and many more) are named with their CVE. A named family always scores at least 60, and an exact MalwareBazaar hit at least 75
- **Honeypot intelligence workspace**: the Honeypot tab is organized into Overview, Activity, Sessions, Attackers, Campaigns, Artifacts and Sensors. Attacker profiles summarize each source IP with its full session history, campaign correlation links sources that share observable evidence (a captured file, an SSH client fingerprint, an SSH key or a file-transfer host), session timelines are reconstructed from the recorded evidence, and captured shell scripts get static behavior findings with the source lines behind them. All of it describes observed evidence, not who is behind an address.
- **Confirmed vulnerabilities**: safe active checks (nmap NSE) prove flaws version matching misses, such as EternalBlue on unpatched Windows, ranked above version guesses
- **Real Metasploit modules only**: every suggested module is checked against Metasploit's current module list and links to its source on GitHub; modules changed in the last 90 days are marked **new**, with a reminder to run `msfupdate`
- **OpenVAS integration**: install and drive Greenbone's vulnerability scanner from Settings > Scanner for real, accurate vulnerability tests. The full result set is imported, each finding shows which sources reported it (NVD matching, nmap NSE, OpenVAS, Vulners, LanPulse signatures) and low-confidence OpenVAS results are labelled rather than hidden. Greenbone can also run on a separate Linux host over a verified SSH tunnel (experimental)
- **Guided setup** wizard on first run, and lateral-movement detection
- **AI Security Analyst**: ask questions in plain language using Ollama, any OpenAI-compatible server or Anthropic. For honeypot and threat investigations, AI can inspect all retained raw attack records, attempted usernames/passwords, Cowrie sessions and commands, captured malware analysis, YARA results, and available runtime telemetry. A dedicated malware analyst investigates individual captured samples, while Threat Map investigations correlate attacker activity with affected LAN devices and vulnerability findings. Hosted OpenAI-compatible and Anthropic providers require explicit one-time approval before any retained raw evidence is sent; the confirmation names the sensitive categories involved, and permission can be revoked in the analyst settings. Local Ollama needs no cloud consent and keeps prompts on your network. When evidence exceeds the configured model context, LanPulse reports that explicitly rather than silently dropping records
- **AI-assisted active scanning**: from a Threat Map investigation, explicitly launch Nmap or OpenVAS against a private LAN device that the selected threat actually reached. Requires dashboard authentication and a separate confirmation. Public attacker IPs and arbitrary third-party systems are never scanned
- **Daily summary** to any alert channel, and **quiet mode** (the bell in the top bar) to mute alerts for 1 hour, 4 hours or until 8 AM
- **Needs attention** on the Network view: failed service checks and unhealthy LanPulse data sources are listed in one place, with a shortcut to Services
- **Health board** on the Services tab: shows whether each data source LanPulse depends on (router logs, UniFi, SNMP, Pi-hole, vulnerability data, honeypot sensors) is working, when it last reported, and what to check when it isn't, plus a low disk space warning for the data folder that is also written to the log
- **Device traffic on the attack map**: live arcs showing where each device connects (Google, Netflix, Amazon...), top destinations and busiest devices, and an alert when a device contacts an IP that attacked you
- **Security warnings** for risky services: Telnet, VNC, FTP, exposed databases, Docker API, old SSH, HTTP-only admin pages
- **Works with many routers**: UniFi, pfSense/OPNsense, OpenWrt/Linux, MikroTik, Fortinet-style firewalls or anything that can send syslog or JSON (see [Supported routers](#supported-routers))
- **Alerts** by ntfy push, Telegram, webhook (Discord, Slack, Home Assistant), email or IRC
- **Login** with a hashed password, plus optional HTTPS; changing the password signs out every other session. With HTTPS on, LanPulse makes its own certificate authority: download it from Settings > System and install it on your devices once, and the browser warning goes away
- **Verified updates and backups**: downloaded releases are checked against a published SHA-256 checksum before they are installed, the previous version is restored automatically if an update fails, and data backups are verified archives you create and download from Settings
- **Works offline**: map and icon libraries are stored locally
- **Responsive dashboard:** phone-friendly section navigation, stacked investigation panels, touch-sized controls, and mobile layouts across Network, Threats, DNS, Vulnerabilities, Services, Red Team and Honeypot. The live attack map keeps its geographic view, animated attack paths, filters and layers, with expanded/full-screen viewing available on smaller screens.
- Wake-on-LAN, saved map layout, CSV export, search and filters

See [Authorized public IP scanning](docs/authorized-public-scanning.md) for target restrictions, approval requirements, scan profiles, and result handling.

## Install (Ubuntu 22.04 / 24.04)

```bash
unzip lanpulse.zip && cd lanpulse
chmod +x install.sh
sudo ./install.sh
```

The installer asks whether you want a login and HTTPS. Then open `http://<ubuntu-ip>:8080` (or `https://`) from another computer on the same network.

Re-running `install.sh` upgrades LanPulse and keeps your devices, history and settings. Once installed, later updates come from **Settings > Update > Check for updates**.

### Uninstall

```bash
sudo /opt/lanpulse/uninstall.sh            # or ./uninstall.sh from the unzipped release
```

It lists what it will remove and asks before doing anything. It stops and removes LanPulse's systemd services
(the dashboard and its update, OpenVAS, YARA and Ghidra helpers), `/opt/lanpulse` with its data, `/etc/lanpulse`,
`/etc/default/lanpulse`, the helper scripts in `/usr/local/sbin`, the monthly GeoIP job and the dashboard backups in
`/var/backups/lanpulse`. It offers to save your data first, and asks about the optional parts it finds. Running it
again, or on a half-removed install, is safe.

| Option | What it does |
| --- | --- |
| `--keep-data[=FILE]` | Save the data folder and settings to a tarball first (default `/root/lanpulse-data-<date>.tar.gz`). Reinstall later with them: `sudo tar -xzf FILE -C /`, then `sudo ./install.sh`. |
| `--keep-backups` | Leave `/var/backups/lanpulse` in place. |
| `--openvas` | Also remove the OpenVAS (Greenbone) containers, their data volumes and images. Docker itself stays. |
| `--firewall` | Also remove the ufw rules the installer added (the dashboard port and 514/udp, from private ranges). |
| `--sensor` | Also remove a Cowrie honeypot sensor installed on this same machine (container or native), with its captures. |
| `--all` | `--openvas --firewall --sensor` |
| `--yes` | Don't ask. Only the optional parts named on the command line are removed. |
| `--dry-run` | Show what would be removed and change nothing. |

System packages the installer added (nmap, avahi-utils, Docker, Java and so on) are left installed, because other
software may use them; remove any you don't need with `sudo apt remove`.

## First steps

1. Devices found in the first scan are trusted automatically. Anything that joins later shows a red dashed ring.
2. Click the gear icon, then **Where to send**, turn on a channel and press **Save & send test**.
3. Open important devices (NAS, cameras, server) and press **Watch** to be told when they go offline.
4. Arrange the map, press the lock icon to freeze it, then the save icon to keep that layout for everyone.

## Attack map (Threats view)

LanPulse can't see internet traffic by itself, so it listens to sources that do:

1. **Router firewall logs (recommended).** In your router, log blocked inbound (WAN) traffic and send it to remote syslog at the LanPulse machine's IP, **UDP port 514**.
   - OpenWrt: System > Logging > External system log server, and enable logging on the WAN zone (Network > Firewall > Zones > wan > Enable logging).
   - pfSense / OPNsense: Status > System Logs > Settings > Remote logging, include Firewall events.
   - UniFi: Settings > CyberSecure / System Logging > SIEM server (syslog), and enable firewall logging on rules.
   - MikroTik: `/system logging action add name=nm target=remote remote=<ip>` plus a logging rule for `firewall`.
   - Linux/UFW routers: forward kernel logs with rsyslog.
2. **Honeypot or script.** POST JSON to `/api/threats/ingest` with header `X-API-Key` (key is in Settings > Threats):
   ```json
   {"src": "203.0.113.9", "dst_port": 23, "service": "telnet", "detail": "login root/admin",
    "sensor": "esp32-honeypot", "lan_ip": "192.168.1.50"}
   ```
   Send one object or a list. Honeypot hits show as "Honeypot" and don't trigger "attack reached" alerts.
3. **Port forwards.** List them in Settings > Threats so attacks on forwarded ports are tied to the right device.

Attackers are placed on the map with the free DB-IP City Lite database (refreshed monthly). Investigating an IP also queries ip-api.com, Shodan InternetDB and, if you add a free key, AbuseIPDB. Attack data is kept for 30 days.

## Network topology

![Network topology](docs/images/topology.png)

The **Network** tab opens on a topology map: Internet, gateway, switches, access points, then every device on its own
cable.

- **UniFi:** connect your gateway in Settings and LanPulse reads the real connections (read-only): which switch port or
  access point each device uses, Wi-Fi signal, SSID, band, channel and link speed, switch ports and PoE, and your VLANs.
  The API key must come from the local console (**Network > Settings > Control Plane > Integrations**), not unifi.ui.com.
- **Other routers and switches (SNMP):** in Settings > UniFi, add the addresses of your routers or switches and a
  read-only SNMP v2c community. LanPulse reads LLDP neighbours and the switch MAC table (read-only, private addresses
  only, about every two minutes) to place switches, access points and wired devices under the right port. Turn on SNMP
  and LLDP on the device first. SNMP v2c sends the community in clear text, so use a read-only one on your LAN. It is
  tested against a simulated agent, not yet widely against real hardware, so please report what you see.
- **By hand:** anything not found automatically is assumed to connect to the gateway. Click a device and choose where it
  connects, its role (switch, access point, device) and whether it's wired or Wi-Fi. Add zones (VLANs or subnets) by
  network range under **Zones**. UniFi data wins over SNMP, and what you set by hand wins over both.
- **Traffic:** turn it on to see packets travel along each cable toward the switch or access point, bigger and faster
  with more traffic, colored green to red. With UniFi it shows real throughput (Mbps) per device and per switch or access
  point uplink, and holds each link's recent peak so it doesn't blink. Without it, it counts the connections each device
  opened in the last hour from your router's firewall logs (see Supported routers).
- **Drag** devices to arrange them (saved in your browser, **Reset** puts them back), pinch or use +/- to zoom, and use
  the minimap. In the Spread view switches, access points and the router can be dragged too, taking everything beneath
  them along. **Spread** off groups devices into boxes instead. The map says how many devices it is drawing ("41 of 73").
- **Virtual machines** are drawn under their host. LanPulse recognises VM network cards by their hypervisor's address
  prefix (Proxmox, VMware, KVM, Hyper-V and others), and the Proxmox and VMware inventory below confirms the links. You
  can also give a device the **VM host** role under **Set connection**.
- **Non-UniFi access points and switches** (a TP-Link Archer in access point mode, a Dell switch): when one UniFi port is
  shared by exactly one such device plus ordinary devices, those devices are drawn under it. If two share a port,
  nothing is moved; use **Connected to**.
- **Toolbar layout:** the topology toolbar bars can be dragged into the order you like (saved in your browser, with a
  reset).
- **UniFi rate limits:** fast 5-second refreshes run only while Traffic is on, and a gateway that answers "too many
  requests" is reported as rate limiting, not as a wrong password.
- **Focus** a device to light up its path to the internet. Color by device type, status, risk, zone, Wi-Fi signal or new
  devices. **Changes** lists what joined, left, moved or roamed.
- **Export** to SVG, PNG (icons are left out), draw.io or CSV.

![Access point details](docs/images/topology_ap.png)

### Multiple networks and routed discovery

LanPulse can inventory multiple private IPv4 networks from the host's interface addresses and routing table. Open
**Settings > System** to review detected ranges, approve networks you own or are authorized to scan, and explicitly
enable scanning. The existing primary interface/subnet remains the only network automatically enabled when upgrading
an older configuration; newly detected networks require approval.

- Directly attached networks use ARP discovery on the selected interface.
- Routed networks use Nmap host discovery bound to the route's egress interface; ARP is never broadcast across a router.
- You can add a manual private IPv4 CIDR for a routed segment. It remains paused until a matching live route exists; if multiple equally specific routes exist, pin the range to an interface.
- If a route or interface disappears, scanning pauses for that range rather than silently using another path.
- Overlapping enabled ranges require confirmation on both entries before either is scanned.
- Active discovery is currently limited to private IPv4 ranges of at most 16,384 addresses per scan. IPv6 ranges
  can appear in inventory but are not actively swept by this feature.

Only approve networks that you own or are explicitly authorized to assess. Saving a range does not start an immediate
one-off scan; the normal discovery scheduler uses the saved approvals.

### Hypervisor inventory

Optional read-only inventory is configured in **Settings > UniFi**:

- **Proxmox VE:** add the private API address and a dedicated API token. The built-in `PVEAuditor` role is sufficient for inventory. LanPulse reads the cluster node list, guest inventory and each QEMU/LXC configuration; it does not start, stop, clone or reconfigure guests.
- **VMware ESXi / vCenter:** add the private API address and a dedicated read-only account. Standalone ESXi is supported without vCenter. The optional `pyvmomi` SDK is installed in LanPulse's virtual environment on Python 3.10+; it is not required for the rest of LanPulse.
- **TLS:** certificate verification is enabled by default. Disable it only for a trusted endpoint with a self-signed certificate.
- **Matching:** a guest is placed under a physical host only when its API-reported virtual NIC MAC matches a discovered LAN device and the host relationship is unambiguous. Proxmox cluster size is read from the cluster node list; a guest inventory containing VMs from only one node is not treated as proof of a single-node cluster. VMware vCenter guests are matched to their reported ESXi host name; standalone ESXi can use its own API endpoint.
- **Validation:** use each connection's **Save & test** action to check read permissions and inventory access. A successful mocked CI test is not a substitute for testing against your hypervisor. In particular, live compatibility with older ESXi releases such as 6.5 U3 still needs validation against the actual environment.

The integration is inventory-only. It does not scan guest IPs or perform actions inside VMs.

## Device traffic layer

Switch the attack map to **Device traffic** or **Both** to see where your devices connect. It needs your router to log new outbound connections. On a UDM, create one policy in Settings > Policy Engine: Action Allow, Source zone Internal, Destination zone External, Connection state New, Syslog Logging on. Destination owners and locations come from the free DB-IP ASN Lite and City Lite databases (attribution: IP Geolocation by DB-IP, https://db-ip.com). Traffic is stored as per-minute totals for 7 days.

## One-click blocking on UniFi

1. In UniFi, create an API key (Settings > Control Plane > Integrations) and paste it in LanPulse under Settings > UniFi. A local-only admin account also works.
2. Press **Save & test**, then block any attacker from its panel. That creates the IP group **LanPulse Blocklist** on the gateway.
3. In UniFi's Policy Engine, create one policy: Action Block, Source zone External with the IP group *LanPulse Blocklist* (use the group name shown in Settings > UniFi), Destination zone **Internal**, Protocol All. Internal matters: forwarded traffic, such as your honeypot's, arrives External to Internal. Rules you create sit above UniFi's automatic port-forward allows, so this one wins.

From then on, **Block on UDM** in an attacker's panel takes effect immediately. **Unblock** removes the address again.

The **blocked** badge only means an IP is in the group. LanPulse can't see your firewall rules, so if a blocked IP keeps reaching your network the badge turns red ("blocked, still connecting"): that means the policy above is missing or wrong.

### Supported routers

LanPulse is designed to work across brands rather than require a particular router. Device discovery, port scanning,
the honeypot, OpenVAS and the AI Security Analyst run independently of the router. For the attack map and device-traffic
view, LanPulse can read firewall events sent to it over remote syslog (UDP, default port 514), or accept structured
events through its JSON ingest API.

#### Routers LanPulse already supports

| Router / firewall | Log format | What works |
|---|---|---|
| **UniFi** (UDM, UDM Pro, UCG) | netfilter, CEF (IPS) | Firewall events, attack map, device traffic, IPS view, automatic topology and one-click blocking |
| **pfSense / OPNsense** | filterlog | Firewall events and attack map; enable **Log** on the rules you want to monitor |
| **OpenWrt / DD-WRT / Linux routers** (iptables, nftables, UFW) | netfilter | Firewall events and attack map; add LOG rules and forward them with rsyslog |
| **MikroTik RouterOS** | firewall log | Firewall events and attack map; add a logging rule with a prefix containing `drop` or `accept` |
| **Fortinet / SonicWall / Sophos / WatchGuard** | key=value | Firewall events when logs include `srcip`, `dstip`, `dstport` and `action` |
| **Other systems and custom integrations** | JSON | Send events to `/api/threats/ingest` from scripts, IDS tools or other log processors |

#### Other router brands

TP-Link, ASUS, Netgear, Linksys, Zyxel, GL.iNet and Cisco equipment may also be usable, depending on the exact
model, firmware and available logging options. These are not blanket model-by-model compatibility claims: a router
needs to provide remote firewall logs in a format LanPulse understands, or have a supported firmware/log-forwarding
method. GL.iNet devices running OpenWrt are especially promising; Cisco and other business firewalls commonly offer
syslog, but their event formats still need to match a supported parser or be converted to JSON.

#### What to expect from each integration level

| Integration level | What you get |
|---|---|
| **Basic — any router** | LAN device discovery, device details, port and OS scanning, security checks, honeypot, vulnerability scanning and alerts |
| **Firewall-log integration** | Attack map, inbound/outbound firewall events, and device-traffic insights where the required events are logged |
| **Advanced topology** | Automatic switch-port, access-point and client relationships when the router/network equipment exposes supported UniFi or SNMP/LLDP data |

To connect a router that supports remote syslog, point its remote logging destination at the LanPulse server's IP
address and UDP port **514**, then enable logging on the firewall rules you want to monitor. The exact menu names vary
by manufacturer; the Attack map section above includes examples for common platforms.

The Network topology view reads real connections automatically from UniFi. For other routers and switches, LanPulse
can use read-only SNMP v2c and LLDP to discover neighbours and switch MAC-table relationships, but real-hardware
coverage is still being expanded. Otherwise, set device connections and network zones manually in the Network view.

**Important limitations:** many consumer routers running stock firmware do not expose remote firewall logs. They can
still use LanPulse's basic discovery and scanning features, but without usable firewall events the attack map and
device-traffic view cannot show that router's traffic. One-click attacker blocking currently requires a UniFi gateway;
LanPulse does not automatically change firewall rules on other brands.

## Threats inside your network

LanPulse watches ARP traffic (which every device broadcasts) and connections to its own server. It flags a device that looks up many addresses quickly (a network scan), claims to be your router (ARP spoofing), shares an IP with another device, or port-scans the LanPulse server. Honeypot hits and UDM IPS events from LAN addresses also appear here. Devices that legitimately scan, such as a phone running Fing, can be allowed from their device panel. Thresholds are in Settings > Threats.

LanPulse also watches the TCP SYN traffic it can see for port scans against other LAN hosts and TCP host-discovery
sweeps. These are listed under **Network > Activity > Security** with severity, source, target and time. Reserved and
documentation address ranges are never counted as LAN targets.

## Exploit attempts and floods

**Threats > Exploits and floods** lists attacks that try to break into a device or knock it offline:

- **Exploit attempts.** The first few data packets of each connection that reaches the LanPulse server are checked
  against a short list of well-known exploits: Log4Shell, Shellshock, Spring4Shell, OGNL (Struts / Confluence),
  WebLogic, F5, Citrix and Exchange exploits, the router, DVR and camera exploits IoT botnets spread with (GPON,
  Huawei HG532, Realtek, Netgear, D-Link, Hikvision, Zyxel, JAWS), MS08-067, EternalBlue and DoublePulsar, Meterpreter-style
  payload stages sent to a machine that was just exploited, Redis and Docker API
  takeovers, ADB shells, PHP exploits, path traversal, SQL and command injection, and botnet download-and-run commands.
  Encrypted ports (HTTPS, SSH...) can't be read and are skipped.
- **Your router's IPS.** IPS hits that are exploits or DoS attacks are listed here too (no second alert).
- **Floods against the server.** Its own kernel counters are read every 5 seconds (small-packet rate, SYN cookies,
  queue overflows, UDP to closed ports, ping requests). Only when they jump does LanPulse take a 2-second capture to
  name the flood (SYN, UDP, ping, fragments, DNS/NTP/SSDP/Memcached amplification) and its sources.
- **Attack waves on your internet line.** A minute in the router log with far more attempts than usual from many
  addresses at once (one loud address is the existing burst alert).
- **A device flooding out.** One of your devices opening connections to one internet address at a rate no normal
  program does, from the router's outbound log: what a device recruited into a botnet does during a DDoS. Such devices
  also become a scored incident.

On a switched network the server only sees traffic addressed to it: an attack from one of your devices on another
(a Kali VM against a Windows VM, say) never reaches LanPulse or the router, and the card warns you about that and links
to [See all traffic](#see-all-traffic-mirror-port). Traffic between VMs on one Proxmox host
never reaches the switch at all: run `sh tools/proxmox-mirror.sh start <LanPulse VMID>` on the Proxmox host to copy it
to LanPulse (copies only; `stop` undoes it). LanPulse's own traffic (its
scans, a remote Greenbone), devices marked "allowed to scan", the "Never flag" IPs and attacks on a honeypot are never
flagged. Thresholds and an on/off switch are in Settings > Threats; the alert is "Exploit attempts and floods".

![Threats > Exploits and floods in demo mode: exploit attempts, floods, an attack wave, a device flooding out, the router's IPS hits and the warning that LanPulse can't see device-to-device traffic yet](docs/images/exploits.png)

## See all traffic (mirror port)

A switch only sends LanPulse its own traffic, so an attack from one of your devices on another (a Kali VM against a
Windows VM, a hacked camera against a NAS) never reaches it. The fix is a **mirror port**: the switch sends a copy of
one port's traffic to a spare port, where a second network card of the LanPulse machine listens.

**Settings > See all traffic** (also a step in the setup guide) handles this:

- It always says whether LanPulse can see traffic between your other devices right now, and turns green once mirrored
  traffic arrives.
- It works out what it is running on (UniFi connected, a Proxmox VM, SNMP switches) and opens the matching steps:
  **UniFi switch**, **Proxmox / VMs**, **Other managed switch** (Cisco, EdgeSwitch, MikroTik, Netgear, TP-Link,
  HPE/Aruba) or **No managed switch**.
- **Mirror card**: pick the second network card that receives the copies. LanPulse lists this machine's cards, marks the
  ones that are plugged in with no IP address as ready, brings the chosen one up without an address and checks its
  traffic for exploits the same way as the main card. A USB Ethernet adapter works.

**One-click mirror on UniFi switches.** Pick the port to watch (the uplink is suggested) and the spare port where the
mirror card is plugged in, then **Preview the change**. Nothing is sent until you press **Apply in UniFi**. Only that
one port's entry changes; every other port and setting goes back exactly as UniFi gave it. LanPulse only offers a
destination port that is plugged in with nothing else on it, refuses its own port, the uplink, ports with clients or
other UniFi devices, PoE-powered devices, aggregated ports and existing mirrors, and says why for each (a port that
receives a mirror stops carrying normal traffic). Apply refuses if the port changed after the preview, and **Undo** puts
the port back exactly as it was unless someone changed it by hand in the meantime. One LanPulse mirror at a time.

> **Status:** the UniFi write has been tested against a mocked controller, not yet against a real UniFi switch. It
> uses the device `port_overrides` setting with `op_mode: "mirror"` that community UniFi API clients document.
> LanPulse reads the port back after Apply and tells you if UniFi doesn't show the change. If you'd rather not let it
> write, set the mirror yourself in UniFi (Port Manager > the spare port > Mirroring).

![Settings > See all traffic: previewing a UniFi mirror of the uplink to the spare SFP port, with the mirror card below](docs/images/see_all_traffic.png)

**Router impersonation.** LanPulse learns your router's hardware address from its own scans (never from traffic it
overhears, which an attacker could send first) and then checks it on every sweep, in ARP traffic it sees, and in this
server's own ARP table. Anything else answering for the router's IP is reported and is never shown as the router on the
map. If you replace the router, LanPulse accepts the new one after the old one has been gone for an hour (with an alert),
or straight away with **Learn it again** in Settings > Threats.

**Rogue DHCP servers.** LanPulse watches the DHCP replies it overhears. You can also have it send a DHCP "discover"
every 15 minutes (Settings > Threats; off by default). It uses its own made-up hardware address (02:4C:50:…), never the
server's, and never requests an address. A DHCP server other than your router is reported with
the router and DNS server it hands out, since a rogue one can send devices to a fake gateway. If you run a second DHCP
server on purpose (a Pi-hole, say), add it under Settings > Threats > Allowed DHCP servers.

**Port changes.** After each port scan LanPulse compares the result with the last one. A newly opened port sends an
alert (higher priority for risky ones, and for classic backdoor ports such as 4444 or 31337); closed ports and software
version changes go on the device's timeline. A scan that suddenly finds nothing open isn't believed until the next scan
agrees, and switching a device between quick and thorough scans doesn't count as a change.

### Lateral movement

A device that tries to reach **5 or more different machines** on admin ports (SSH, Telnet, SMB, RDP, WinRM, VNC,
databases, NFS) within 10 minutes is flagged as **Possible lateral movement**, which is how an intruder spreads from
the first machine they break into. The threshold is adjustable in Settings > Threats.

LanPulse can only flag what it can see. It sees connections that your router logs between networks or VLANs
(on a UniFi gateway, enable logging on the inter-VLAN allow/block policies) and any traffic that reaches the LanPulse
server's network card, for example from a switch **mirror port**. Machines on the same switch talk directly, so
without a mirror port that traffic is invisible to any tool on the network, and the honeypot is the best tripwire.

## Device timeline

Each device panel has a **Timeline**: when it joined, came online or went offline, changed IP, opened or closed ports,
changed software versions, gained or lost vulnerabilities, triggered a threat, and the changes you made (trusting it,
renaming it, accepting a risk). Filter it by kind; the default hides online/offline. Kept for 90 days.

## Alert channels

| Channel | What you need |
|---|---|
| ntfy | A topic URL such as `https://ntfy.sh/your-secret-topic`. Install the ntfy app and subscribe to the same topic. |
| Telegram | Create a bot with @BotFather for the token. Message the bot, then get your chat ID from `https://api.telegram.org/bot<token>/getUpdates`. |
| Webhook | A Discord or Slack webhook URL, or any URL that accepts JSON. |
| Email | SMTP server, port (587 STARTTLS or 465 SSL), username and password. Gmail needs an app password. |
| IRC | Server, port, nickname and channel. Turn off certificate checks for a self-signed server. |

**Quiet mode.** The bell in the top bar mutes alert messages for 1 hour, 4 hours or until 8 AM, and turns them back on early if you want. Only the messages stop: detection and the dashboard carry on as normal, and the daily summary is still sent. Alerts raised while quiet mode is on are not sent afterwards.

## Options

Everything is set in the dashboard under **Settings > System**: how often devices are checked, when they count as
offline, port and OS scans, how many ports a quick scan checks, how often devices are re-scanned, parallel scans, the
network interface and subnet, and the web server's port, HTTPS and listen address. Scanning changes apply right away;
network and web server changes apply after you click **Restart now** there. Devices can also get a **Thorough scan**
(all 65,535 ports) from their panel.

`/etc/default/lanpulse` now only names the data folder. Options from older versions are moved into Settings > System
automatically the first time the new version starts (or when you re-run `install.sh`).

Locked out after changing the port or HTTPS? On the LanPulse machine:

```bash
sudo /opt/lanpulse/venv/bin/python /opt/lanpulse/app.py --data-dir /opt/lanpulse/data --reset-web
sudo systemctl restart lanpulse
```

That sets the web server back to `http://<this-ip>:8080` and keeps everything else.

Change the login from the command line:

```bash
sudo /opt/lanpulse/venv/bin/python /opt/lanpulse/app.py --data-dir /opt/lanpulse/data --set-password
```

## Backups and restore

The updater's rollback protects application files after a failed update; it is not a backup of network history and settings. Use **Settings > Backup > Create backup now** to create a verified data archive, then list and download completed archives from the same tab. Backups include consistent SQLite snapshots and are stored privately (default `/var/backups/lanpulse`). Restore is a deliberate maintenance operation performed from the command line: the service must be stopped, the archive is verified before replacement, and the previous data directory is preserved. Creating a backup needs a dashboard login, and only one backup runs at a time. No automatic backup schedule is configured. See [manual backup and restore](docs/backup-restore.md) for permissions, alternate locations and container guidance.

## Try it without scanning

```bash
python3 -m venv venv && ./venv/bin/pip install -r requirements.txt
./venv/bin/python app.py --demo --port 8080 --data-dir ./demo-data
```

Demo mode fills every view with made-up sample data, including captured files: a Mirai-style ARM bot with a finished
Ghidra analysis and step-by-step AI investigation, an obfuscated dropper script and an uploaded archive. Nothing in it is
real malware. Threats > Exploits and floods shows sample exploit attempts and floods, and Settings > See all traffic
has a demo UniFi switch with a spare SFP port so you can try the mirror preview, Apply and Undo (nothing is sent
anywhere). The New exploits feed doesn't download anything in demo mode. The screenshots in this README come from demo
mode; the New exploits screenshot is demo mode with the real feed downloaded.

## How it works

- **Presence**: ARP sweep with Scapy (finds devices that block ping).
- **Details**: nmap service and OS detection runs in the background on new devices and every hour after.
- **Names**: reverse DNS, mDNS (Avahi) and NetBIOS.
- **Vendors**: nmap's MAC prefix database.
- **Storage**: `/opt/lanpulse/data` holds devices, settings, history (SQLite) and the login.

Notes: it runs as root for ARP and OS detection. The Topology view draws your real connections when UniFi is connected; for other routers it assumes devices connect to the gateway until you choose otherwise. Wake-on-LAN needs it enabled in the target PC's BIOS and network settings.

Only scan networks you own or are allowed to scan.

## DNS lookups

The **DNS** tab shows what every device looks up, read from your DNS resolver's query log (supported sources: **Pi-hole** v6, or v5 with its API
token, and **AdGuard Home**): lookups and blocks over time, top domains, top blocked domains, a live list, and lookups per device. Each lookup is
checked against the abuse.ch URLhaus malware host list; a device looking up a malware domain raises an alert.
Connect it from the DNS tab: choose Pi-hole or AdGuard Home, then enter the address and password (Pi-hole's "App password" is the cleanest; AdGuard Home also needs its username). LanPulse only reads the query log. If almost every lookup comes
from your router, hand out the resolver as the DNS server directly (UniFi: Settings > Networks > DHCP > DNS Server) so it
can tell devices apart. Lookups are kept as per-minute totals for 7 days.

## Vulnerabilities

The **Vulnerabilities** tab matches the software versions found by the port scan against the NVD database, ranks flaws
on CISA's Known Exploited Vulnerabilities list first, and lists LanPulse's own findings (risky open services, end-of-life
Windows) beside them. Only product names (like "openbsd openssh") are sent to NVD. Without an NVD API key, the first
check takes about 7 seconds per product; a free key (Settings > API Keys) makes it about 8 times faster. Results are
cached for a week. Matching is by version number, so Linux packages that were patched without a version change can show
up as "may be patched". An alert goes out when a device gains an actively exploited flaw.

Each flaw is also checked against the Metasploit module list and Exploit-DB, and flaws with public exploit code rank
first, with the module names shown. Every module LanPulse suggests is checked against Metasploit's current module list
(Rapid7's `modules_metadata_base.json`, downloaded weekly), so a module that doesn't exist is never shown. Each name
links to its source file on GitHub, and modules changed in the last 90 days are marked **new**: an msfconsole that
hasn't been updated won't have those yet, so run `msfupdate` (on Kali, `sudo apt update && sudo apt install
metasploit-framework`). LanPulse recognises common server software by name when nmap gives no product ID,
and when it knows the software but not the exact version it lists only the flaws that have a Metasploit module or are
actively exploited, marked "version unknown". For lab machines and servers, turn on **Thorough scan** in the device's
panel: it checks all 65,535 ports with full version detection (a few minutes per device) and finds much more.

Old Windows is checked as an operating system too (Windows NT, 2000, XP, Server 2003, Vista, 7, Server 2008 and
2008 R2), using nmap's OS guess and the version Windows announces over file sharing. A scan can't see which Windows
updates are installed, so these list only flaws with a Metasploit module or on CISA's exploited list, marked
"patch level unknown". Newer Windows is left out for the same reason: it is patched monthly.

**Operating system labels.** nmap can only fingerprint a device from an answering port, so a PC that hides behind its
firewall gets no OS guess rather than a wrong one. nmap's database also has no Windows 11 and often calls one "Windows
Server 2019"; when that guess comes with signs of a PC (Windows' default DESKTOP-/LAPTOP- name, or port 7680) LanPulse
shows "Windows 10 or 11" instead. If it is still wrong, open the device and choose the real system under **Customize >
Operating system** (Windows 11 to XP and Server 2003-2022, Ubuntu, Debian, Raspberry Pi OS and other Linux, macOS, iOS,
Android and more). What you pick is kept and is not overwritten by scans.

### Confirmed findings (active checks)

Version matching can't see which patches are installed, so on **Thorough scans** LanPulse also runs nmap's safe
vulnerability scripts (for example `smb-vuln-ms17-010` for EternalBlue, plus checks for Heartbleed, POODLE and others)
and reads the Windows version from `smb-os-discovery`. Each finding carries a confidence tier: **Confirmed** (an active
check proved it), **Version match**, or **OS guess**. Confirmed findings rank first, show a Confirmed count and badge
on the Vulnerabilities tab, and weigh heavily in the Risk Profile. The checks are non-intrusive and exploit nothing.

Thorough scans also run nmap's `vulners` script, which looks up each detected service version at vulners.com and
adds serious (CVSS 7+) CVEs the NVD match missed. These are version-based, so they rank as **Version match**, not
Confirmed. Only the service's version identifier (CPE) is sent to vulners.com, never your IPs or device names; if the
LanPulse box has no internet access, the lookup is simply skipped.

![Vulnerabilities view](docs/images/vulns.png)

### New exploits feed

**Vulns > New exploits** is a daily list of what was just published: new modules in Rapid7's Metasploit list, new
Exploit-DB entries, CISA's Known Exploited Vulnerabilities list, and recently published NVD CVEs that NVD links to
public exploit code. Pick the last day, 7 days or 30 days, filter by source, or search. Every entry links to its source,
and nothing is invented or summarised by AI.

Each entry is checked against your devices: **affects** (the vulnerability check already lists that CVE for the
device), **runs it** (NVD or CISA lists the flaw for software the device runs; its version may already be fixed),
**targets** (a Metasploit target list or Exploit-DB title names the device's Windows version, such as "Windows XP SP3")
and **mentions** (a hint only). A new entry that affects, runs on or targets a device goes on its timeline and sends a
"vulns" alert once. The very first download only sets the baseline, so it doesn't send a burst of alerts.

Metasploit's list has no "added" date, so LanPulse remembers every module name and lists names that appear later as
new; the first download shows modules whose file changed in the last 30 days, labelled "added or updated". Unchanged
lists aren't downloaded again, NVD requests share the vulnerability check's rate limit (a free NVD key helps), and if
cisa.gov can't be reached CISA's list comes from CISA's own GitHub copy. Turn the feed off in Vulns > Settings.

![Vulns > New exploits: the last 30 days from Metasploit and CISA KEV, with the matches to your devices counted at the top](docs/images/exploit_feed.png)

### OpenVAS (accurate scanning)

For the most accurate results, LanPulse can install and use **OpenVAS** (Greenbone Community Edition), which runs tens
of thousands of real vulnerability tests instead of guessing from banners. Open **Settings > Scanner** and press
**Install OpenVAS**; progress shows live. It runs in Docker on the LanPulse box and needs about **4 GB RAM and 15 GB
free disk** (8 GB RAM and 40 GB free recommended). The first vulnerability-feed load takes **30-90 minutes**, after
which the panel shows *ready*. **Update feed now** in the same place fetches Greenbone's newest tests (published daily)
and shows how old the loaded ones are; it downloads only the feed, so scans, findings and settings stay. Then scan one device or all online devices, or enable a weekly rescan. Findings appear
in the Vulnerabilities tab; detections with quality of detection 80 or higher are marked **Confirmed**. Targets use
Greenbone's **Consider Alive** setting, because LanPulse only scans devices it has already found: Greenbone's default
ping check would otherwise skip Windows hosts that block ping and report them as "0 findings". A scan that comes back
with no results at all says OpenVAS didn't reach the host, and keeps that device's earlier findings. Only scan devices
you own: scans send many probes and can slow fragile or old devices. Existing installs need `sudo ./install.sh --upgrade`
once so the install helper is set up.

The Vulnerabilities tab has separate **Findings** and **OpenVAS scanner** views. LanPulse imports the complete OpenVAS
result set across report pages. Results below the Confirmed threshold are kept and labelled with their confidence instead
of being dropped, and duplicate CVE/port findings are merged while every source that reported them (NVD matching, nmap
NSE, OpenVAS, Vulners, LanPulse signatures) is shown.

**Remote Greenbone (experimental).** If the LanPulse box is too small for OpenVAS, Greenbone Community Edition can run on
a separate Linux host. In **Settings > Scanner**, LanPulse makes its own SSH key, shows the remote host's fingerprint for
you to trust explicitly, then installs, checks and removes Greenbone there over SSH with strict host-key checking. GMP is
reached through an SSH tunnel to the remote host's loopback interface and is never exposed. The local scanner stays the
default, and remote findings land in the same **Findings** view.

LanPulse also ships curated signatures for classic lab flaws (vsftpd 2.3.4 backdoor, UnrealIRCd 3.2.8.1 backdoor, distccd,
Samba usermap script, ProFTPD 1.3.3c, Java RMI, bindshell, DRb and r-services).

![OpenVAS scanner settings](docs/images/scanner.png)

## Honeypot

The **Honeypot** tab runs decoy services that no real device should ever touch. It is **off by default**; turn it on
under Settings on that tab. Telnet, FTP, SMB, RDP and MySQL are on by default; SSH and HTTP are optional (they need
their ports free). Every connection is logged with the credentials tried. Hits are split into **internal** (a device
on your LAN touched a decoy: likely compromised, alerts immediately) and **external**. External sensors, such as an
ESP32 honeypot, can post events to `/api/honeypot/ingest` using the ingest key shown in settings.

The red number on the Honeypot tab counts new internal hits since you last opened the view, and clears when you open it.
LanPulse's own nmap scans of a sensor are tagged **LanPulse's own scan** and are not counted as hits. If an internal
address touches a decoy on purpose (a monitoring box, say), open it and choose **Expected, don't flag it**.

The honeypot is low-interaction: it speaks just enough of each protocol to collect logins, never gives a shell or real
access, caps its logging under floods and escapes everything it records.

### Honeypot sensors: attacker sessions and malware analysis (optional)

For a more realistic trap, add a **sensor**: a Raspberry Pi, any Linux box or a container running
[Cowrie](https://github.com/cowrie/cowrie), a fake SSH/Telnet server that lets attackers "log in" and type commands.
On the Honeypot tab open **Sensors > Add sensor**, pick the kind and paste the one-line
command on the sensor. LanPulse then shows every attacker **session** (logins tried, a command-by-command replay, tags
mapped to MITRE ATT&CK) and every **file** they drop, analysed statically: hashes, file type and CPU, entropy, readable
strings, addresses and wallets inside, and family hints. Captured files are never run and never offered for download (you can read a whole file in the dashboard as plain text or a hex listing; content hidden with base64 or `\x` escapes is decoded for you, Linux programs show their libraries and imported functions, and YARA Forge Core rules are installed and updated automatically, with your own custom rules supported separately),
and addresses are shown defanged. The built-in honeypot above keeps working with or without a sensor. Put the sensor on
its own network away from your LAN; see [tools/pi-honeypot/README.md](tools/pi-honeypot/README.md).

In **Add sensor > Customize** you choose the ports, the fake hostname and OS, which logins work, resource limits and how
long data is kept, and you can switch on two more decoys that the sensor runs itself: an **FTP** server (default port
2121) and a **web** server (default port 2180) that accept logins and uploads and keep what is sent, so you can see
what attackers try to drop. They are small, read-only-by-design programs (no outbound connections, no shell, file and
store size caps, hard time limits per connection) that write the same session records as Cowrie, so everything shows up
in the same Sessions and Artifacts sections. Ports are 1024 or higher; forward the real port (21, 80) to them on your router.

### C2 intelligence and isolated runtime telemetry

**C2 Intelligence** separates extracted indicator candidates from network activity observed during a sample run. URLs, domains, IPs and commands found in attacker text or captured files are leads only: recorded commands are not proof that they executed, and static strings do not prove a connection occurred. Runtime observations are shown separately and confirm that a sample-run VM attempted the recorded DNS query or network connection; they do not, by themselves, prove that a destination is command-and-control. Indicators and hosting data cannot identify a malware author or operator.

To collect runtime observations, open **Honeypot > C2 Intelligence** and register a dedicated runtime sensor. The credential is shown once; LanPulse stores only its hash. After updating LanPulse, copy `/opt/lanpulse/tools/runtime_sensor.py` (or the equivalent `tools` path under your custom install directory) to a **disposable, isolated malware-analysis VM** with Python, Scapy and packet-capture privileges. The agent passively records outbound DNS names, TCP/UDP connection attempts, TLS SNI and HTTP Host headers. It does not execute samples, save packet captures, or collect request bodies or credentials.

Before a run, make sure the sample's SHA-256 already appears under **Honeypot > Artifacts**. Store the one-time token in a file readable only by the analysis account (`chmod 600`), then start the agent with a unique run ID:

```bash
python3 -m venv ~/runtime-sensor-venv
~/runtime-sensor-venv/bin/pip install scapy
sudo install -d -m 700 /etc/lanpulse
sudo bash -c 'umask 077; read -r -s -p "Paste sensor token: " TOKEN; printf "\\n"; printf "%s\\n" "$TOKEN" > /etc/lanpulse/runtime-token'
sudo ~/runtime-sensor-venv/bin/python runtime_sensor.py \
  --server-url https://LANPULSE-IP:8080 \
  --sensor-id isolated-lab-01 \
  --token-file /etc/lanpulse/runtime-token \
  --sample-sha256 CAPTURED-SAMPLE-SHA256 \
  --run-id lab-run-001 \
  --ca-cert /path/to/lanpulse-cert.pem
```

Use the LanPulse HTTPS certificate with `--ca-cert` when the server uses a self-signed certificate. HTTP is disabled by default; `--allow-http` exists only for a trusted, isolated management network. Keep malware VMs off your household LAN, do not bridge them to trusted devices, and restrict their egress to a controlled analysis gateway or sinkhole. Allow only the telemetry path from the sensor to LanPulse. Revoke a sensor immediately if its token is exposed.

### Investigating honeypot activity

The Honeypot tab is split into sections:

- **Overview**: totals, listener status, the activity timeline and an "Intelligence at a glance" summary. Each number opens the section behind it.
- **Activity**: recent hits with attack-type filters (credential attempts, protocol or request probes, connections only, internal sources), who is probing, the decoys hit with the hosts that contacted each one, countries, and the credentials tried.
- **Sessions**: every recorded attacker session with a command-by-command replay, a reconstructed timeline of the attack stages, and the separate AI Attack Intelligence assessment. Per-command timestamps are not recorded, so the timeline shows order of evidence, not exact timing.
- **Attackers**: one profile per source IP (sessions, logins, commands, files, services, usernames, client software) with that address's full session history. An IP address can be shared, proxied or reassigned, so a profile is not a person.
- **Campaigns**: sources that share the same observable evidence, such as a captured file hash, an SSH client fingerprint (HASSH), an SSH key or a file-transfer host, each with a confidence level. Widely shared addresses such as public DNS resolvers are ignored. A match shows shared evidence, not a proven common operator.
- **Artifacts**: captured files with hashes, static analysis and, for shell scripts, behavior findings with the source lines that triggered them (command-and-control, SSH scanning, embedded credentials, persistence and more), plus SSH fingerprints.
- **Sensors**: add, check and revoke sensors.

The tab opens in a few seconds even with months of history: what each session's commands reveal is worked out once when the session arrives, and Fingerprints, Campaigns and Attacker profiles fill in on their own with a loading note instead of holding up the rest of the tab.
- **Score filters and sorting**: narrow captured sessions and malware samples by score band (0–19 Low, 20–39 Guarded, 40–59 Elevated, 60–79 High, 80–100 Critical), then sort by newest, highest score or lowest score. This helps triage large collections; a score is an assessment, not proof of compromise.

Captured files are only ever inspected as bytes. They are never run. YARA Forge Core is installed with LanPulse, checked during installation, and refreshed weekly by a systemd timer. The managed package is SHA-256 verified and compiled before activation; failed updates preserve the last working rule set. Your own `.yar` and `.yara` files can be placed in `/opt/lanpulse/data/yara-rules/` (outside the `managed` subfolder) and are preserved during managed updates. The Honeypot captured-file view shows YARA engine status, managed/custom rule counts, package version and update errors. A YARA match is a lead for investigation, not a verdict. In **Settings > API Keys**, the existing **abuse.ch Auth-Key** is shared by ThreatFox and optional MalwareBazaar
SHA-256 lookups; no second key is needed. When you open a captured sample, LanPulse queries MalwareBazaar using
the SHA-256 only (the captured file is never uploaded), caches the result for 24 hours, and shows exact-hash
reputation separately from local YARA matches and observed honeypot behavior. A database miss is not a clean bill
of health. The shared key remains masked in settings. All provider credentials now live in one place: **Settings > API Keys**. This includes the separate **AbuseIPDB** reputation key, the shared **abuse.ch** key, the optional NVD key, cloud AI provider keys and the UniFi API key. Existing saved credentials are migrated automatically; there is no need to enter them again. AbuseIPDB and abuse.ch are different services and require different keys.


### Shell scripts and archives

Most attacks on a honeypot end with a dropper script that fetches the real bot. Attackers hide what those scripts do,
so LanPulse rewrites every captured script, and the commands typed in each session, by reading the text alone. It undoes
variables glued together (`a=ht; b=tp; $a$b://...`), loops that write out one download per processor, base64, hex
(`xxd -r -p`), `\x` and octal escapes, `$'...'` strings, reversed and ROT13 text handed to `sh` or `eval`, `${IFS}` in
place of spaces, and quotes or backslashes inside command names (`w'g'et`), following nested layers. The sample view
shows a **Deobfuscated script** section with each trick that was undone (with a before and after example), the rewritten
script, a table of **what it downloads** (wget, curl, tftp, ftpget and `/dev/tcp`, with the file name it saves to) and the
**program names built for each processor** (`sora.arm7`, `mirai.mpsl`…).

Captured **zip, tar, gzip, bzip2 and xz** archives, including combinations such as `.tar.gz` or a zip inside a zip up to
three levels, are unpacked in memory. Every file inside is listed with its type, family hint and score, and is kept as a
sample of its own, so it gets YARA, its own view and Ghidra deep analysis when automatic analysis is on. A file that came
out of an archive, or a program decoded from base64 inside a script, links back to where it was found.

Download URLs, addresses and domains found this way go into the file's indicators, the C2 candidates and the IOC export,
and the AI malware analyst sees the rewritten script, its downloads and the archive's contents. **Nothing is executed.**
Command output that can only be known by running something (`$(...)`, backticks) is left as written. Archives never touch
the disk, so member names such as `../../etc/cron.d/x` can't land anywhere. Archive size fields are not trusted: unpacking
stops at 200 files, 20 MB per file, 64 MB in total, three levels and 15 seconds, and decompression bombs are flagged.
Password-protected members are listed, not opened. A gzip, bzip2 or xz capture that was cut off, damaged partway or
padded with extra bytes is analysed as far as it unpacks and marked **Partial** in **Captured files**, with a note saying
why, since the start of a payload is still evidence.

Scoring tells real installers from droppers: printed advice (`echo "Run: curl ... | bash"`), ordinary shell such as
colour codes and loops, and routine install steps don't count as malicious. A script with several installer traits and
none of the warning signs (reverse shell, miner, planted SSH key, log wiping and others) has its routine steps capped,
and **Why this score?** says so.

![A captured dropper script rewritten, with each hiding trick undone and the builds it downloads for each processor](docs/images/dropper_script.png)

### Ghidra deep analysis (optional)

YARA and static analysis tell you what a captured file looks like. [Ghidra](https://ghidra-sre.org/), the NSA's open-source
reverse-engineering suite, tells you what its code does. LanPulse can run Ghidra's headless analyzer on captured Linux
and Windows programs. It is **off by default**.

**Turning it on.** Open **Settings > Ghidra** and press **Install**. LanPulse downloads Ghidra 12.1.4, checks it against a
pinned SHA-256 before unpacking anything, and installs Java 21 if the system has none. It needs about **4 GB of memory**,
so it is not offered on small boards such as a Raspberry Pi with less. Then press **Analyze with Ghidra** on a sample, or
switch on **Analyze new programs automatically** to queue every new capture. One file is analyzed at a time.

**Where to find it.** Open **Honeypot > Artifacts > Deep analysis**. It lists every program Ghidra has analyzed or has
queued, with a search box and filters (score 60+, YARA match, AI report, decrypted string table, queued or failed). Pick
one to see its **Ghidra** and **AI analyst** tabs. A file's own report under **Captured files** is split into **Summary**,
**Indicators** and **File** tabs and links to its deep analysis at the bottom. Every file has a **Report** button that opens
a printable analysis report (PDF too, when the server can make one) with the static triage, indicators, Ghidra results,
the AI investigation and the decompiled code; it is also in the Reports menu while the file is open. The report starts
with **what to do**, written by LanPulse from the evidence alone with no AI involved (addresses and domains to block,
device logins to change, how Mirai-style bots are cleared, what to search a real device for). The AI analyst's own
suggestions are listed separately, marked as AI-generated, and any port, path or host in them that isn't in the evidence is
flagged. Indicators include the file's SHA-256, SHA-1 and MD5.

![Honeypot > Artifacts > Deep analysis: the list of analyzed programs and a Mirai bot's Ghidra tab](docs/images/deep_analysis.png)

**What the report shows.** Each program's **Ghidra** tab shows:

- the processor, the function count and the **functions worth a look**, scored on the network and process calls, direct
  kernel calls, telling strings and XOR decoding they contain, with decompiled C for the most suspicious ones;
- **named kernel calls** in static IoT bots (`sys_connect`, `sys_fork`, `sys_kill`…), with full tables for ARM,
  AArch64, MIPS, x86, x86-64, PowerPC, SPARC and RISC-V, so tiny wrapper functions stop crowding the list;
- **decrypted Mirai string tables**: the C2 domain, ports and kill list Mirai keeps encrypted are recovered when the
  table uses a known scheme (classic Mirai XOR, or the seeded generator of the 2026 arm5 variant), and the domains are
  listed as indicators. When no known scheme fits, the report says why instead of guessing;
- **Go and Rust programs made readable**: stripped Go binaries get their function names back from the Go runtime's own
  table (so you see `main.attack`, not 3,000 `FUN_` entries), even when a bot overwrites the table's marker to hide it
  from analysis tools. Go's back-to-back strings are split at the addresses and lengths the code uses, and Go, Rust and
  C++ library code is left out of the flagged list so the author's own code stands out;
- **UPX unpacking** before analysis, so Ghidra reads the real program and not the unpacking stub (if a bot has damaged
  its UPX header, the packed file is analyzed as it is and the report says so);
- **Windows API flagging** for calls typical of droppers and injectors (VirtualAllocEx, WriteProcessMemory,
  CreateRemoteThread, URLDownloadToFile, registry and service persistence);
- the text the code uses, imported functions and the indicators found in them.

![Functions worth a look with Ghidra's decompiled C, and the decrypted Mirai string table with its C2 domains](docs/images/ghidra_report.png)

**Investigate step by step.** Next to **Analyze with AI** in a program's **AI analyst** tab, this button lets your configured AI model
work through the Ghidra results itself. It can list and open functions (callers, callees, strings, kernel calls and
decompiled C), search strings, read raw bytes at an address, and try LanPulse's fixed decryptors (XOR, single-byte XOR
search, RC4, base64 and the Mirai arm5 scheme). Every step shows what the model wanted to learn, the tool it picked and
what came back, and the run ends with a report: what the program does, the evidence, indicators, confidence
and defensive actions. The investigator reads a decrypted Mirai string table first when there is one, labels each function
by what it does (`FUN_00008218 (C2 connect loop)`), keeps high confidence for what it read directly, and gives a
port only when it sees one used as a port. The report is shown formatted, with the steps folded underneath, and finished
investigations are saved with the Ghidra report, so they survive restarts and updates. The tools are read-only and fixed: the model only chooses which one to run and with what checked
arguments, and **it never runs the sample or any code the model writes**. While it runs, the view shows what the model is
doing (waiting for its first answer, thinking, writing its next move, running a tool, checking claims) and how long it has
taken, and **Stop investigating** stops the model at once. A run stops after 14 steps, 15 minutes or about
120,000 tokens, and you can stop it any time. It uses the AI provider and API key you set up for the analyst; hosted
providers need the same cloud-evidence consent as the other AI features, and honeypot sessions and captured credentials
are not sent in this mode.

![The AI analyst tab: an Investigate step by step report with its six tool steps folded underneath](docs/images/ai_investigation.png)

**Checked claims.** Both **Analyze with AI** and **Investigate step by step** answer with claims, not free prose. Each
claim cites the evidence it rests on (a Ghidra function or string address, a decrypted string-table entry, a YARA rule,
the MalwareBazaar record, a script line or a runtime event) and is labelled **confirmed**, **likely** or
**speculative**; open questions get their own "not enough evidence" list. Before the report is shown, LanPulse checks
every claim against fixed rules: claims that cite nothing are dropped, C2 needs an outbound connect in the cited code (code
that only listens is called a listener), a port must be seen used as a port, "kills competing malware" needs process
listing plus kill calls (deleting its own hidden copies doesn't count), and a family name needs a YARA or MalwareBazaar
match. The same rules cover Windows, Go and Linux programs and behaviours such as encryption, persistence, injection,
credential theft, mining and spreading. The model then re-checks each claim against only its cited evidence. Confidence
can only go down, never up, and analysis runs at temperature 0. Details are in
[docs/ai-security-agent.md](docs/ai-security-agent.md).

**Processors Ghidra can't read.** LanPulse checks which ELF processors the installed Ghidra can load before it starts.
For anything else, such as a Mirai build for ARCompact, it says so plainly and marks the file **CPU not supported**;
static analysis and the AI analyst still work. When Ghidra stops without a report, LanPulse reads its log and names the
cause.

**Safety.** Ghidra only reads the file; nothing is executed or emulated. The web process never runs Ghidra itself. Each
analysis is a sandboxed systemd service with no network, no root powers, a read-only system, only its own job folder
visible, a 3 GB memory cap and a 20-minute limit. Values in the report come from an attacker's file, so they are capped
and stripped of control characters before they are stored or shown. After upgrading to a newer LanPulse, press
**Analyze again** on a sample to get the newest report.

![A file's printable analysis report](docs/images/sample_report.png)

![Honeypot](docs/images/honeypot.png)

## AI Security Analyst

The wand button in the top bar opens a chat that answers questions about your network ("What should I fix first?",
"What happened overnight?"). It is **off by default**. Choose a provider from the gear icon, press **Test**, then **Save
& enable**:

| Provider | Server address | Notes |
|---|---|---|
| Ollama | `http://localhost:11434` | Local; nothing leaves your network |
| OpenAI-compatible | `http://localhost:1234/v1` | LM Studio, vLLM, LocalAI, Groq, OpenRouter, OpenAI... needs an API key if hosted |
| Anthropic | `https://api.anthropic.com` | Needs an API key; no evidence is sent until you explicitly approve cloud evidence sharing |

The analyst is strictly read-only: it is given a built-in guide to everything LanPulse does (so "what can it do?" and
"where do I find...?" questions work) plus network context and the relevant retained evidence for the question. This can
include attempted honeypot usernames/passwords, raw threat events, complete Cowrie sessions and commands, captured
sample analysis, YARA matches, runtime telemetry, LAN device names and IPs, and authorized scan results. It cites what
it was given and can only explain; for fixes it gives steps for you to run. Database reads use bounded batches, and focused IP investigations use chunked analysis. For an address that
brute-forced logins, every login it tried goes into one table (counts, accepted logins, top usernames and passwords)
instead of being sent once per guess; long runs show about how many minutes are left, and **Answer now** writes the
answer from the parts already read and says which parts it covers. If a complete prompt cannot
safely fit the model context, LanPulse reports an explicit error rather than silently dropping records. Device names and banners are treated as
untrusted data. **Cloud privacy:** hosted OpenAI-compatible and Anthropic endpoints receive no retained evidence until
you approve a clear one-time confirmation. You can revoke that permission from the analyst configuration. If you
switch back to local Ollama, no cloud approval is needed and prompts stay on your network. API keys are stored on the
LanPulse box and masked in settings.

For a captured program that Ghidra has analyzed, **Investigate step by step** lets the analyst explore the program
itself with read-only tools, one visible step at a time. See [Ghidra deep analysis](#ghidra-deep-analysis-optional).

![AI Security Analyst](docs/images/analyst.png)

## Risk Profile (network security score)

A single **A–F grade** (0–100) for the whole network, shown at the top of the Red Team tab and in NOC mode. It rolls up
compromised devices, actively-exploited and exploitable vulnerabilities, end-of-life operating systems, default-credential
and cleartext services, risky exposed ports and untrusted devices. A **daily history** is kept so you can watch it climb as
you fix things, and the **Fix list** shows exactly what's costing you points, worst first. It's a prioritisation aid, not a
certification.

## Compromised-device detection

LanPulse cross-references your devices' **outbound** connections (from the firewall log) against abuse.ch's **Feodo Tracker**
list of known botnet command-and-control servers (free, no key). If one of your own devices connects out to a known C2, it's
flagged as **possibly compromised** — the strongest signal here that a device is infected. Most tools only watch inbound
attacks; this catches an already-infected device phoning home.

## Smart detection

Detection stays rule- and statistics-based, so every flag says why it was raised. AI only writes the summary you read.

- **Device fingerprinting.** Each device shows what it is and what it does (a VM host, a virtual machine, a DNS filter, a
  smart-home hub, a camera, a personal device…), how sure LanPulse is (confirmed, likely, weak) and every clue behind it:
  MAC vendor and virtual network cards, open ports and OS from nmap, DHCP and mDNS names, and its traffic. A **Device
  roles** list in the sidebar filters the map to one kind of device.
- **Normal behaviour per device.** LanPulse learns each device's usual internet destinations, ports, DNS names, active
  hours and connection volume from the router log and DNS. After a learning period (10 days by default, 7 or 14 in
  Settings > Alerts) it flags big departures: a new suspicious port, a quiet device reaching a new network, activity at
  an unusual hour, a volume spike or scan-like behaviour. **Mark as normal** adds it to the device's pattern. Laptops and
  phones that visit new places every day are only flagged for bursts.
- **Incidents.** Related warnings about one device (unusual behaviour, inside-network detections, honeypot hits, malware
  DNS lookups, connections to botnet servers or attackers, captured files) are grouped into one incident with a 0-100
  score and its evidence. **Explain with AI** writes a plain-English "what happened and what to do". Suggested steps are
  suggestions only: LanPulse never blocks or changes anything by itself. One alert is sent per incident, at the score you
  choose; unusual behaviour never alerts on its own.
- **Muting a device.** The device panel's **Mute alerts** button keeps a device that is noisy on purpose (such as a
  honeypot) out of Needs attention, Incidents, the counters and alert messages. It is still scanned and everything is
  still recorded.

LanPulse's own traffic is never profiled. Everything is kept in one small file (`smart.db`) with fixed size and age caps.

## Behavior anomalies

LanPulse learns each device's normal outbound behavior and alerts on deviations, after a 24-hour learning window:
- **New region** — a device connects to a country it has never talked to before ("your thermostat is now reaching Russia").
- **Traffic spike** — a device's outbound volume in the last hour is far above its own 7-day norm (possible exfiltration or
  beaconing).

## Wall-display (NOC) mode

The **screen icon** in the top bar opens a full-screen operations-center view for a TV or second monitor: the big security
grade, live stat tiles, the attack map, a compromised-device banner, a live activity feed and top attack sources, all
auto-refreshing. Press **Esc** to exit.

## Themes

**Settings → Appearance** offers nine looks: **Midnight** (the default dark), **Enterprise Light** (clean white),
**Ember** (warm black, copper glow), **Deep Ocean** (sea-green depths, aqua), **80s Hacker** (green phosphor on black),
**Midnight Synthwave** (neon magenta and cyan), **Frost** (cool slate, ice blue), **Sand** (warm paper, terracotta) and
**Crimson Noir** (the newest theme: pure black, white text, one red accent, square corners).
The choice is saved in your browser.

## Reports

Every tab has a professional, print-ready report, from the **Reports** button in the top bar or the **Report** button on the tab itself. The menu puts the current tab's report first.

- **Executive security report:** the score, what needs attention, and a short summary of every tab.
- **Network, Threats, DNS, Vulnerabilities, Services and Red Team:** one detailed report each.
- **Honeypot:** attacks, captured sessions (with attack timelines), attacker profiles, campaigns and shared evidence, malware samples with static analysis and YARA matches, and sensors.

Reports open as a clean page with a Print button (use **Save as PDF** in the print dialog), and download as a PDF when the optional `reportlab` package is installed (`sudo /opt/lanpulse/venv/bin/pip install reportlab`, then restart LanPulse). They are made from data LanPulse already holds: nothing is scanned or run, captured files are never executed, and indicators are defanged. A report contains real IP addresses and device names, so treat it as internal.

## Red Team

The **Red Team** tab turns what LanPulse already found into an offensive-recon workflow — it maps and plans only, and
**never runs an exploit**. Everything is built from data already scanned, so it adds no new traffic to your devices.

- **MITRE ATT&CK mapping** — open ports, services and vulnerabilities are mapped to ATT&CK techniques, grouped by tactic.
- **Broader Metasploit coverage** — indexes exploit and auxiliary modules, recovers CVEs from OpenVAS finding text when references are missing, and maps selected confirmed findings to relevant modules. Device totals count distinct module names; auxiliary scanners are not presented as exploits.
- **Metasploit hand-off** — each vulnerability with a module gets its `use` / `set RHOSTS` / `set RPORT` lines, with a
  copy button in the device panel. You run them yourself in your own `msfconsole`. LanPulse generates the text only, from
  module names it already identified, and device banners can never become commands.
- **Exports:**
  - **Metasploit resource script** (`.rc`) — pre-configures every exploitable finding; run with `msfconsole -r lanpulse.rc`.
    The `run` line for each module is left commented out, so nothing fires until you uncomment it.
  - **Nmap XML** — the stored scan as an nmap file, to `db_import` into Metasploit or another tool.
  - **Engagement report** (HTML) — findings per host with ATT&CK, open ports, vulnerabilities and severity, for a writeup.
- **Default-credential flagging** — services that commonly ship with default logins are flagged for you to check by hand.
  LanPulse never attempts a login.

- **MITRE ATT&CK, in depth** — click any technique for a built-in summary (what it is, why it mapped to your network,
  which hosts, detection and mitigation), plus a link to its full MITRE page. Export an **ATT&CK Navigator layer** (`.json`)
  to see your findings as the classic technique heatmap at mitre-attack.github.io/attack-navigator.
- **Exploitability score** — each host gets a 0-100 score from exploit availability and exposure, so the targets to look
  at first are obvious. It's a planning aid, not a measurement.
- **Cleartext-credential exposure** — open services that send logins in the clear (telnet, FTP, HTTP logins, POP3/IMAP,
  SNMP) are flagged, since a sniffer on the path could read them.
- **Per-CVE research links** — each vulnerability links out to Exploit-DB, a GitHub proof-of-concept search and CVE Details.

Use this only against systems you own or are explicitly authorised to test.

## Attacker intelligence (OSINT)

For the remote IPs attacking you (Threats tab → click an IP → Investigate), LanPulse gathers passive threat intelligence
from free sources — it never scans or connects back to the attacker.

- **Already included:** location and network owner (ip-api), reputation (AbuseIPDB, with your key), known-scanner labelling
  (GreyNoise), and what a scanner already recorded about the IP (Shodan InternetDB).
- **ThreatFox (abuse.ch)** — is the IP a known malware command-and-control or botnet address? Free, no key.
- **Tor exit node** — is the attacker coming through Tor? LanPulse keeps a daily copy of the exit-node list.
- **Auto-enrich** — your worst recent attackers are looked up in the background (Settings → Threats, on by default) so the
  intel is ready when you open them. It's throttled to be gentle on the free services.
- **IOC export** — download the attacker IPs as a plain block list (all, or only those that reached a LAN device) for your
  firewall or to share (Settings → Threats).

## Services

The **Services** tab is an up/down board: web pages (HTTP/HTTPS), open ports (TCP) and ping, each on its own interval,
with 24-hour and 7-day uptime, response times, an availability strip and outage history (30 days). After two failed checks in a row
a service counts as down and you get an alert, and another when it recovers. LanPulse suggests checks for things it
found (Plex, Pi-hole, your router, Proxmox, Home Assistant and more).

At the top of the tab, the **health board** shows LanPulse's own data sources: router logs, UniFi, SNMP, Pi-hole,
vulnerability data and honeypot sensors. Each one is marked working, needs attention, failing or not set up, with when
it last reported and a hint about what to check. A **Data disk** tile shows the free space on the disk that holds
LanPulse's data: it turns amber when space runs low (under 10% free, between 1 GB and 10 GB) and red when the disk is
nearly full (under 3% free, between 256 MB and 2 GB). The same check runs every 10 minutes and writes one line to the
log when the state changes, so `journalctl -u lanpulse` shows it even if nobody opens the dashboard.

## Updating

**From the dashboard, one click:** Settings > Update > **Check again** (it also checks by itself when you open the tab, if the last check is more than 6 hours old). The banner at the top says what happened last ("Updated v1.39.59 -> v1.39.60", "Update failed, v1.39.60 was restored", "v1.39.61 is available") and when LanPulse last checked, with a link to the release notes. LanPulse checks the [GitHub releases](https://github.com/r00tb0ss/LanPulse/releases), shows what's new, downloads the selected release and lets you click Install. GitHub is the primary source for current releases and the maintained `main` branch. Each release is published with a SHA-256 checksum: LanPulse checks the download against it, and the root-only helper checks the staged file again just before installing. A file that doesn't match is refused. This is an integrity check, not a publisher signature. Only the app's own files are replaced; your data and OpenVAS are untouched.

**Automatic updates** (Settings > Update, off by default): *Tell me when a new release is out* checks twice a day and sends one alert per new release to your notification channels. *Install new releases automatically (overnight)* also downloads a newer release, checks it against its published checksum and asks the root-only helper to install it between 03:00 and 05:00 server time, with the same backup and automatic rollback. It never installs an older version, never replaces a file you staged yourself, and never retries a version that failed once. It needs a dashboard login and the root-only helper, like any update from the dashboard.

**From the dashboard, manual:** download `lanpulse.zip` (and `lanpulse.zip.sha256`) from the release, then Settings > Update, choose or drop both files, check the version shown, and click Install. A zip that doesn't match the `.sha256` you chose is refused. A zip whose version is a published release must also match the checksum published with that release on GitHub or GitLab, whatever `.sha256` came with it. A zip that can't be checked either way is staged with a warning.
LanPulse backs up the current version, installs the update, restarts, and reloads the page. If the install fails,
the previous version is restored automatically and the log is shown. Updates need a dashboard login, because they
run with administrator rights. The web app itself can't change its own files: a separate root-only helper
(`lanpulse-update.path` / `lanpulse-update.service`) does the install when you click Install.

**From the terminal:** `unzip -o lanpulse.zip -d ~ && cd ~/lanpulse && chmod +x install.sh && sudo ./install.sh`
(add `--upgrade` to skip all questions). Your devices, history, settings, login and certificates are kept either way.

### GitLab mirror (for maintainers)

GitHub is the main repository. After CI passes on `main`, the **Mirror to GitLab** workflow pushes `main` and the tags
to [gitlab.com/r00tb0ss/lanpulse](https://gitlab.com/r00tb0ss/lanpulse), which rebuilds the GitLab Pages copy of the
project page and publishes the release there too. It needs one secret:

1. In GitLab, open your avatar > **Edit profile > Personal access tokens > Add new token**, give it only the
   **write_repository** scope and an expiry date (note the date: the mirror stops when the token expires).
2. In GitHub, open **Settings > Secrets and variables > Actions > New repository secret**, name it
   `GITLAB_MIRROR_TOKEN` and paste the token.
3. Run it once from **Actions > Mirror to GitLab > Run workflow**. After that it runs on its own.

Without the secret the workflow only prints a warning. It never force-pushes, so a commit made directly on GitLab makes it
stop with an error instead of being overwritten.

## Security

- **Set a login and use HTTPS.** The installer offers both. The first login can only be set on the LanPulse machine itself (the installer, or `app.py --set-password`), never from another device on the network. Without HTTPS, your password crosses the network in plain text.
  Changing the password signs out every other browser session.
- **Without a login,** LanPulse only answers to IP addresses and local names (`.lan`, `.local`, single-word names). This blocks
  DNS-rebinding attacks from web pages you visit. To use a real domain name, add it under Settings > System >
  Extra host names.
- **Changes from other web sites are refused.** Requests and live connections that come from another site (CSRF,
  cross-site WebSocket) are rejected.
- **Router logs are only accepted from your gateway** and addresses you allow (Settings > Threats). Syslog has no password,
  so this stops other devices from feeding in fake attacks. A device that forges the gateway's address can still get
  through, so treat attack data as information, not proof.
- **Names devices announce about themselves** (DHCP, mDNS, UPnP) are cleaned of control and invisible characters, and
  CSV exports are protected against spreadsheet formula injection.
- **The service runs in a systemd sandbox:** the system is read-only to it except its data folder, and it keeps only
  the network permissions it needs. If your system can't start it that way, the installer falls back and says so.
  To turn the sandbox off yourself: `sudo mv /etc/systemd/system/lanpulse.service.d/hardening.conf{,.off}` then
  `sudo systemctl daemon-reload && sudo systemctl restart lanpulse`.
- **Updates from the dashboard run with administrator rights.** They need a login, the root-only helper re-checks every
  zip (only plain files inside a `lanpulse` folder: no links, nothing outside it), verifies its SHA-256 checksum and backs up the current version first.
  Anyone who can log in can install an update, so use a strong password. To turn dashboard updates off on the machine
  itself: `sudo mv /etc/lanpulse/web-updates /etc/lanpulse/web-updates.off` (terminal installs still work).
- **Web server and network settings, and restarting, need a login,** so nobody else on your network can lock you out.
  LanPulse also refuses a port that another program already uses.
- **UniFi:** use a local-only admin account. LanPulse doesn't verify the UDM's self-signed certificate by default, so
  someone already inside your network could intercept that login.

## License

LanPulse is free software: you can redistribute it and/or modify it under the terms of the
**GNU General Public License as published by the Free Software Foundation, either version 2 of the License, or
(at your option) any later version.** See [`LICENSE`](LICENSE) for the full text.

LanPulse is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty
of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

Third-party software, data and services used by LanPulse keep their own licenses. See
[`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md). IP geolocation by [DB-IP](https://db-ip.com).

## Support

LanPulse is free and open source (GPL-2.0-or-later). If it helps you, you can [support it on Ko-fi](https://ko-fi.com/r00tb0ss). Bug reports, ideas and pull requests are just as welcome.

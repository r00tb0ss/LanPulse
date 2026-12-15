# LanPulse roadmap

What is planned next, in the order it is likely to ship. Releases are small and built one at a time. Dates are not promised, and the order can change. Last checked against the code at 1.39.79.

## Active: multi-network reliability
- Show per-network scan health: current state, last successful scan, duration, devices found and the most recent error.
- Make route changes easier to diagnose: show the selected interface and next hop, and clearly pause a network when its route disappears or changes.
- Expand regression coverage for VLAN interfaces, secondary addresses, multiple routed subnets, and the same private IP appearing on separate segments.
- Preserve stable device identity across network sightings: use MAC when available and network-scoped IP identity when it is not.

## Active: OpenVAS separation and workflow

- Keep local Greenbone Community Edition installation supported, but add an optional remote scanner connection so resource-intensive vulnerability scans can run on a separate host.
- Support remote GMP over an SSH tunnel to the remote gvmd Unix socket, using strict host-key verification and key-based authentication by default; keep secrets out of API responses and logs, and provide a connection/readiness test before enabling scans. Treat legacy GMP-over-TLS only as an explicit future compatibility option, not the default.
- Keep scanner operations isolated from dashboard request handling: bounded scan concurrency, persisted queue/history, cancellation of queued work, timeouts, and clear failure states.
- Add conservative local-scanner resource controls and health reporting so a scan-all request cannot silently starve LanPulse's monitoring services.
- Move target selection and scan operations out of Settings into a dedicated OpenVAS sub-tab under Vulnerabilities. Include host selection, scan-all for eligible online devices, queue/progress, findings, and history.
- Leave only scanner mode, connection credentials, readiness checks, and local install/remove controls in Settings.
- Preserve existing scan history and findings when changing from local to remote; do not silently switch scanner endpoints or launch queued scans during a connection change.

## 1. Malware analysis accuracy
- Fewer false alarms on well-known installers and admin scripts, which can still score 60 or more.
- Real captures in the AI report replay set (today it has four modelled samples), with Ghidra output from real programs, so the local model's own accuracy is measured too, not only LanPulse's checks of it.

## 2. Hardening and release safety
- Clearer, friendlier errors when a backup cannot be restored. (Restores are verified, but a failure still prints the raw error.)
- A "go back to the previous version" button. (A failed update already rolls itself back automatically.)
- Database upgrade checks and a start-up self-check that reports a broken setting plainly.
- Retention settings in one place. (Each part keeps its data for a fixed time today.)
- Fewer, larger releases, tried on a test instance first.

## 3. Better accuracy
- Rules that learn from dismissed findings, so a finding marked wrong on one device stops showing up on similar ones.
- Known-good address ranges for your own scanners and services. (Single devices can already be marked trusted, allowed to scan or a honeypot, and internal addresses can be marked expected in the Honeypot.)
- The same confidence labels (confirmed, likely, weak) on every finding. (Device roles, AI malware claims and confirmed vulnerabilities have them now.)

## 4. Smart detection, next steps
- Suggested blocks on the UDM, shown with the evidence behind them in an incident. Nothing is ever blocked without your approval.
- Small ESP32 and Pico W sensors that watch Bluetooth (BLE) activity and report to LanPulse. (Wi-Fi has its own section below.)
- A small **traffic sensor program** for a second machine (a Raspberry Pi, or a PC on another switch). It watches the traffic its own switch port or mirror port sees, runs the same exploit and flood checks, and sends only the findings to LanPulse. For networks where LanPulse can't get a mirror port itself, or with several switches. (1.39.91 added Settings > See all traffic: a blind check, steps per switch type, and a one-click UniFi mirror.)
- Local-first AI on a Raspberry Pi or a mini PC, so incident summaries never leave the network.

## 5. Alerts
- Quiet-hours schedules. (Quiet mode can be switched on by hand for a set time.)
- A weekly summary next to the daily one.
- A small settings export and import file.

## 6. Everyday use
- A first-run checklist driven by the health board, picking up where the setup guide leaves off.
- Search across devices, addresses, sessions and findings from one box.

## Wi-Fi attack detection
- A **Wi-Fi** tab fed by small wireless sensors that count 802.11 management frames (never anyone's traffic) and report a summary every few seconds. LanPulse flags:
  - deauthentication and disassociation floods, naming the access point and the devices being kicked off;
  - evil twins: an open or weaker copy of your network, or your own access point's address advertising weaker security;
  - unknown access points broadcasting your network name, after a short learning period, with "Mine" and "Neighbour" buttons;
  - beacon floods, probe-answering (karma) access points and authentication floods.
- Sensor: an ESP32 needs no extra hardware (any board, including the Cheap Yellow Display). It joins your Wi-Fi, listens in promiscuous mode on that channel, and buffers what it heard if an attacker knocks it off. A Linux box with a monitor-mode USB adapter is the option for 5 GHz.
- Alerts under a new "Wireless attacks" rule. Separate from nmap scanning, inside-the-LAN detection and smart detection, and changes none of them.
- Open questions for when this is picked up: is a monitor-mode USB adapter available (the Pi Zero 2 W's built-in Wi-Fi can't do monitor mode without patched firmware), and are the access points on one 2.4 GHz channel or several (an ESP32 hears one channel, so one sensor per channel)?
- A working first version (backend, tab, ESP32 sketch, Linux sensor, tests) was built on 2026-12-14 and parked as a patch in the project files (`wifi-detection/`), not merged.

## Modular multi-protocol honeypots
- Add separately isolated, independently managed sensor services that report into LanPulse's existing honeypot evidence and analysis workflow.
- Start with a safe HTTP/HTTPS web honeypot for fake login panels, common admin paths, request metadata and exploit-probe capture.
- Add RDP, SMB, FTP and database protocol sensors (MySQL, PostgreSQL and Redis) in later stages.
- Use one versioned event format across sensors, retaining original requests, commands, session metadata and sample hashes for investigation and AI evidence.
- Provide sensor inventory, health, configuration, updates and per-sensor event counts in LanPulse.
- Keep sensors isolated from production networks, deny outbound access by default, quarantine uploads, and never execute captured payloads. External AI sharing remains explicit opt-in.

## Later
User roles, an audit log, optional two-factor login, API tokens, a metrics endpoint, several sites in one dashboard, Docker and Debian packages, a written threat model with a security policy, and an independent security test.

## Already shipped
- **Smart detection** (1.39.56 to 1.39.58): device fingerprinting with roles and confidence, a learned normal-behaviour profile per device with "mark as normal", scored incidents that group related warnings with an AI-written explanation, one alert per incident, and honeypots recognised so their lure traffic is never learned or turned into incidents.
- **Malware analysis**: optional Ghidra deep analysis with named kernel calls, decrypted Mirai string tables, recovered Go function names and UPX unpacking; AI analysis and step-by-step investigation with every claim checked against the evidence, fitted to the model's context size, with live progress and a Stop button; readable rewrites of obfuscated shell scripts; captured archives opened and every file analysed, including cut-off ones; fewer false family names and command tags; a named family always scores at least 60, and older captured files are re-analysed after each rule change.
- **Alerts**: per-channel minimum severity and hourly limits, a test button for every channel, quiet mode, one-click block on the UDM from the threat map, and the Honeypot badge counting only new hits from your own network.
- **Topology**: virtual machines under their Proxmox or VMware host, draggable switches and access points, offline devices kept in place, and the dark map in every theme.
- **Hardening**: automatic pruning of old backups, a browser check in CI that opens every tab and fails on any JavaScript error, a low disk space warning on the health board, verified backups with a restore tool, backups that need a login and run one at a time, updates verified against a published SHA-256 checksum with automatic rollback when they fail, and password changes that rotate the session signing secret.
- **Everyday use**: health board, a first-run setup guide, honeypot hash and SSH fingerprint intelligence, attacker profiles and campaign correlation, grouped threat-feed events with expandable evidence, and responsive phone and tablet layouts.

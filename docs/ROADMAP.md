# LanPulse roadmap

What is planned next, in the order it is likely to ship. Releases are small and built one at a time. Dates are not promised, and the order can change.

## 1. Hardening and release checks
- Automatic pruning of old backups.
- Clearer, friendlier errors when a backup cannot be restored.
- An automated browser check in CI that opens every tab and fails on any JavaScript error.

## 2. Release safety
- Fewer, larger releases, tried on a test instance first.
- One-click return to the previous version.
- Database upgrade checks and a start-up self-check that reports a broken setting plainly.
- Retention settings. (The disk-space warning on the health board shipped in 1.39.33.)

## 3. Better accuracy
- A "this finding is wrong" button on each device, so repeats stop and the rules improve.
- A known-good list for your own scanners, devices and address ranges.
- Alerts based on each device's normal traffic (planned in detail under Smart detection below).
- The same confidence labels (confirmed, likely, weak) on every finding.

## 4. Alerts
- Quiet-hours schedules and routing by severity.
- A weekly summary next to the daily one.
- Block on UDM from honeypot sessions and map popups.
- Grouped alerts, a test button for every channel, and a small settings export and import file.

## 5. Everyday use
- A first-run checklist driven by the health board.
- Search across devices, addresses, sessions and findings from one box.

## 6. Smart detection
Detection stays rule- and statistics-based, so every alert can be explained. AI is only used to write the summary a person reads.
- Device fingerprinting: work out what each device is and what it does (phone, camera, TV, printer, server, IoT hub) from its MAC vendor, open ports, DHCP and mDNS names, and traffic patterns.
- Baseline and anomaly detection: keep a rolling profile per device of the destinations, ports and DNS names it uses, its active hours and its traffic volume, then flag big departures from that profile. A "mark as normal" button feeds back into the profile. Each device needs a week or two of learning before it alerts.
- Automatic triage: group related signals for a device (anomalies, honeypot hits, bad DNS lookups, flagged files) into one scored incident, with a plain-English summary written by the AI analyst.

## Later
User roles, an audit log, optional two-factor login, API tokens, a metrics endpoint, several sites in one dashboard, Docker and Debian packages, a written threat model with a security policy, and an independent security test.

Further out:
- Local-first AI that runs on a Raspberry Pi or a mini PC, so summaries never leave the network.
- Small ESP32 and Pico W sensors that watch Wi-Fi and Bluetooth (BLE) activity and report to LanPulse.
- Suggested blocks on the UDM Pro, shown with the evidence behind them. Nothing is ever blocked automatically without your approval.

## Already shipped recently
Health board, quiet mode, verified backups with a restore tool, honeypot hash and SSH fingerprint intelligence, honeypot attack filters with per-service host details, grouped threat-feed events with expandable evidence, and responsive phone/tablet layouts across the dashboard and topology. Password changes rotate the session signing secret; other existing sessions are invalidated while the changing browser receives a fresh session. Backups need a login and run one at a time, downloaded updates are verified against a published SHA-256 checksum before installation, and the Honeypot tab has attacker profiles, campaign correlation and a sectioned intelligence workspace.

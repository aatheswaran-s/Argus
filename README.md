# Argus

**A smart network port scanner that helps you understand a network.**

Point Argus at a host or a subnet and it scans and maps — a fast agentless
scan plus an inferred network discovery map of what's actually on the network.
Everything runs locally: live port scanning, network discovery mapping, device
fingerprinting, real CVE/KEV vulnerability intelligence, host risk scoring,
routing & segmentation awareness, decoy scanning, MAC spoofing, and a full
CLI — all on your own machine. No cloud account, and **no scan data ever
leaves your machine**: each local operator account gets its own encrypted
database.

Argus reports what it can actually measure. Where a result is inference rather
than measurement — a device type, an OS guess — it's labelled with a confidence
level instead of being presented as fact.

Styled as an enterprise network-ops tool (Grafana / Kibana / Wazuh-style),
not a hacker-terminal theme.

---

## About this project

Argus is a **personal learning project** — built to understand how network
scanning, device fingerprinting and vulnerability intelligence actually work by
implementing them, rather than to compete with nmap or a commercial NMS. The
README documents what it does and how it's put together.

Scan only networks and hosts you own or have explicit written permission to
test. Port scanning, MAC spoofing and decoy scanning can be illegal against
systems you don't control, and features like decoy scanning exist here to make
the technique understandable, not to hide activity from anyone.

---

## Features

### Live Port Scanning
Scan a target and watch results stream in live as ports are found, over
Server-Sent Events — no waiting for the scan to finish, no page refresh.

- Port presets: Top 20 / Common / Full range (1–65535) / Custom
- Live CLI command preview as you configure the form
- Adjustable timeout and thread count
- Banner grabbing on open ports
- Optional CVE vulnerability check
- Progress bar and elapsed timer
- Pre-fillable target via URL (`/scan?target=<ip>`)

### Host Risk Scoring
Every scanned host gets a single 0–100 risk score from its latest scan, so a
40-host network sorts into "these three first" instead of forty equal rows:

- each finding scores its CVSS base score × 2 (severity rating if no CVSS),
- each finding listed in CISA KEV adds +15 and floors the host at "High",
- each open port adds points by exposure (Telnet/RDP/databases highest).

Fully deterministic and explainable: the score comes with a line-by-line
breakdown of every point. It is shown (and sortable) on the Hosts page, in
full on each host's detail page, on scan reports, and in JSON/Markdown
exports. The network discovery map colours nodes by a simpler open-port tier,
since discovery does not look up CVEs.

### Encrypted, Per-Operator Storage
Every operator account (`argus user add`, or the sign-up page) gets its own
SQLite database, encrypted as a whole file with SQLCipher. The key is derived
from that account's password with Argon2id and never written to disk, so
accounts cannot read each other's scans — they cannot decrypt them. Sensitive
columns (scan targets, banners, finding details, device addresses) are
additionally field-encrypted with AES-256-GCM. A fresh install with no
accounts runs unauthenticated and stores data **unencrypted**; creating the
first account turns on the login gate and encryption.

### Gateway & Segment Awareness
Discovery detects the real gateway from the local routing and ARP tables, and
distinguishes hosts on your own segment from off-segment targets — so the
discovery map shows connections that actually exist rather than a decorative
hub-and-spoke. Remote targets are rendered differently and their reachability
is stated honestly.

### Network Discovery Map
Automatic discovery of every live device on the network using a four-tier
pipeline that degrades with privilege level, so it works whether or not you're
running as admin:

1. **ARP scan** (admin + Npcap/Scapy) — finds every device instantly, even behind a firewall
2. **ARP table read** — reads the OS ARP cache plus a broadcast ping refresh, captures MAC addresses
3. **Ping + TCP sweep** — parallel liveness check as a fallback
4. **Passive listening** — a receive-only sensor on mDNS, SSDP, LLMNR and NBNS that runs for the server's lifetime and never transmits. Modern phones are hardened against being *asked* but not against being *overheard*, so a device that answers none of the tiers above is still found when it announces itself. Needs no admin

A mode banner shows which tier is active, and
`/api/network-discovery/capabilities` reports which listeners are genuinely working — a
blocked protocol is named rather than quietly returning thin results.

**Two scan modes**, because announcements are sporadic — a device may go quiet
for minutes and then introduce itself unprompted:

- **Quick Scan** — the active sweep, then a deliberate **75-second listen
  window** before results are finalised. The wait is the technique: a phone
  that refuses every probe is still caught if it speaks up while you wait.
- **Monitor Mode** — the same sensor, left watching. The map updates live as
  devices appear, as a `?` resolves into a real name, and as quiet devices dim.
  A device going silent is dimmed, never deleted: passive listening can prove
  presence but never absence.

Monitoring stops on request, after two minutes with nobody watching, or after
six hours — and always says which.

Devices are also **remembered between scans**: every host ever seen is kept with
its first/last-seen timestamps, every name and service ever observed, and a
running sighting count — keyed on MAC where one is known, so a DHCP-reassigned
address does not split one device's history in two.

Every discovered device is fingerprinted for:

- **Device type** — router, printer, TV, mobile, laptop, desktop, server, IoT, unknown — each with an explicit **confidence** level, because classification is inference, not measurement
- **Vendor** — IEEE OUI lookup from the MAC address (Cisco, Apple, Dell, TP-Link, …). Devices with a **randomized MAC** are labelled as such rather than left blank: a self-generated address is registered to nobody, so no vendor exists to find. That is reported as a finding — it means the host runs a privacy-hardened OS (Android 10+, iOS 14+, Windows 10+, recent Linux) — not as a lookup failure
- **Operating system** — from service banners first, then MAC vendor, open ports, and TTL (shown with the evidence: `64 initial · 1 hop`)
- **Device name** — via NetBIOS (NBNS), mDNS, or reverse DNS
- **Risk level** — colour-coded per device from its open ports (discovery does not look up CVEs; scanned hosts get the full risk score above)

Devices can also be **tagged** with your own free-text labels (`office-printer`,
`kids-tablet`, `dont-touch`). Tags persist in the device memory table, show as
chips in the detail panel, and are matched by the search bar — so a network you
have actually looked at once stays organised the next time you scan it.

Rendered as an interactive React Flow graph: per-type icons, risk-coloured
directional edges, a layout switcher (Concentric / Tree / Force / Grid),
search/filter, PNG export, a table view that large device counts can switch
to instead of the graph, and a full device detail panel with one-click scan
shortcuts.

### Richer Service Probes (`--recon`)
Beyond the port and banner, opt-in deep probes pull real per-service detail:
HTTP `Server` / `X-Powered-By` / page title, TLS certificate inspection
(issuer, expiry, SANs), reverse DNS, and mDNS device info — turning "port 443
is open" into "nginx 1.18, self-signed cert expiring next month."

Identity signals feed the same pipeline: IEEE OUI vendor lookup, NetBIOS
(NBNS) computer names, and mDNS friendly names.

### Port Presets
Named presets on the scan form — Top 1024, Full range, Common, Web, Remote,
and an aggressive fast profile — so a scan is chosen by intent rather than by
memorizing port ranges.

### Overview, Hosts, Findings & Projects
- **Overview** — open findings, hosts affected, open ports and scans run, an
  activity chart, and the most exposed services.
- **Hosts** — one row per scanned host with its risk score, findings, ports and
  a findings trend; each host has a detail page with the score breakdown and a
  timeline of what changed between scans (ports opened/closed, findings
  new/gone).
- **Findings** — every finding across hosts, ordered by severity and CVSS, with
  a status (e.g. mark resolved) that survives rescans.
- **Projects** — group scans into engagements so unrelated networks are not
  added together; every page can be scoped to one project.

### Scan History
Every scan persists to SQLite. A Tabulator.js table with global search,
risk-level filtering, sorting, CSV/JSON export, and per-scan deletion. Each
scan opens into a detail page with stat cards, a ports table, a
vulnerabilities table, and full scan metadata.

### Security Reports
Every scan can generate a sectioned report: overview, open ports, detected
services, vulnerabilities with CVE references, and colour-coded
recommendations (e.g. "Telnet exposed — replace with SSH", "SMB exposed —
patch against EternalBlue"), printable to PDF from the browser. Scan history
tables export to CSV/JSON, and each scan exports to CSV, JSON or Markdown
(`/scans/{id}/export/{csv|json|md}`).

### Vulnerability Detection
Two layers:

1. **Port-risk rules** — flags dangerous open ports with no banner needed: Telnet, FTP, SMB/445+139 (EternalBlue-class), RDP/3389 (BlueKeep-class), MySQL, MSSQL, VNC, unencrypted HTTP, SMTP, SNMP
2. **CVE intelligence** — matches service banners (with fuzzy/range version matching) against a locally-synced feed pulled from NVD/OSV, enriched with CVSS score, severity rating, and CISA KEV (Known Exploited Vulnerabilities) status, so "OpenSSH 7.2" resolves to the actual CVEs it's exposed to — including which ones are being actively exploited. Refreshed on demand with `argus sync-vulns`, kept fully offline-first between syncs.

### Decoy Scanning & MAC Spoofing
- **Decoy scan** (`-D`) — hides the real source among N decoy IPs via Scapy
- **MAC spoofing** (`-m`) — changes the network adapter's MAC address before scanning, optionally impersonating a chosen vendor, with restore (`-r`) afterward
- Both require admin/root, and both are available from the scan form in the dashboard as well as the CLI

### Structured output & HTTP API
`--json` gives machine-readable CLI output, and the dashboard's HTTP API
(`POST /api/scan`, plus SSE result streams) exposes the same scan engine to
other tools. CLI and dashboard are thin adapters over one shared core, so
there's exactly one implementation of the scanning logic.

### Full CLI
The original command-line scanner is fully intact — same flags, same
output. `argus gui` launches the dashboard on top of the same engine.

---

## Not built yet

Planned, deliberately listed separately from the features above so this README
only ever claims what actually runs:

- **Arbitrary scan diffing** — compare any two scans (today only consecutive scans of one host are compared, on its detail page)
- **Alerts & scheduling** — notify on change; scheduled/periodic scans (Monitor Mode watches live, but does not alert)
- **AI summary** — plain-English "here's what matters, start here" over the results
- **Natural-language input** — English request → a concrete Argus scan, shown before it runs
- **UDP scanning** — currently TCP-only
- **PDF export** — reports print to PDF from the browser, but there is no PDF file export
- **Deeper probes** — SMB shares, DNS, SNMP, traceroute
- **Pentester tool bridges** — hand a discovered host straight to the tool you'd
  reach for next: a Wireshark capture pre-filtered to that host, a "send to Burp"
  action for web services, and an exportable `nmap -sV -O` command to cross-check
  findings against the reference scanner
- **Graph scale features** — compound nodes grouping hosts by segment/VLAN, and a
  minimap for large networks

---

## Page Tour

| Page | Route | Description |
|---|---|---|
| Overview | `/` | Open findings, hosts affected, activity, most exposed services |
| Projects | `/projects` | Engagements that scope every other page |
| Hosts | `/hosts` | Every scanned host with its risk score; `/hosts/{host}` for detail |
| Findings | `/findings` | Every finding, by severity and CVSS, with status |
| New Scan | `/scan` | Target input, port presets, live streaming results |
| Scans | `/scans` | Searchable/sortable scan table, filters, CSV/JSON export |
| Scan Detail | `/scans/{id}` | Full breakdown of a single scan, ports, vulns |
| Report | `/reports/{id}` | Sectioned security report with risk score, print-to-PDF |
| Network Discovery | `/network-discovery` | Live network discovery and interactive map |
| Help | `/help` | In-app usage reference |

---

## Quick Start

```bash
# 1. Install
git clone https://github.com/aatheswaran-s/Argus.git
cd Argus
pip install -e ".[web,crypto]"

# 2. Launch the dashboard
argus gui
```

Opens automatically at `http://127.0.0.1:8000`.

> Run as Administrator (Windows) / with `sudo` (Linux/macOS) for full
> ARP-based network discovery and MAC spoofing. Everything else works as a
> standard user.

The network discovery graph is a React bundle that is not committed; build it
once with `npm --prefix frontend/graph install && npm --prefix frontend/graph run build`
(the rest of the dashboard works without it).

### Tests

```bash
pip install -e ".[web,crypto,dev]"
pytest
```

The suite has 1,500+ tests and runs fully offline.

### CLI

```bash
argus 192.168.1.1                                              # basic scan (ports 1-1024)
argus 192.168.1.1 -p 22,80,443 -v                              # specific ports + vuln check
argus 192.168.1.1 -p 1-65535 -t 1.5 -T 200 -v -o results.txt   # full custom scan
argus 192.168.1.1 --aggressive                                 # fast preset
argus 192.168.1.1 -D 5 -m Apple -r                             # decoy scan + MAC spoof (admin)
argus 192.168.1.1 --recon                                      # + banners, TLS detail, reverse DNS
argus 192.168.1.1 --json                                       # machine-readable output
argus sync-vulns                                               # refresh the local CVE/KEV feed
argus user add alice                                           # create an operator account
argus gui                                                      # launch the dashboard
```

### CLI Reference

| Flag | Description | Default |
|---|---|---|
| `-p`, `--ports` | Port range (`1-1024`, `80,443,8080`, `1-65535`) | `1-1024` |
| `-t`, `--timeout` | Connection timeout (seconds) | `1.0` |
| `-T`, `--threads` | Number of scanner threads | `100` |
| `-v`, `--vuln-scan` | Run CVE lookup on open ports | off |
| `--no-vulns` | Skip vulnerability matching | off |
| `-o`, `--output` | Save report to file | auto-named |
| `--aggressive` | Fast preset: 0.3s timeout, 300 threads | off |
| `--delay` | Delay between probes (per worker thread, not scan-wide — see `RUNNING.md`) | `0` |
| `--ping-check` | Ping host first, abort if unreachable | off |
| `-D`, `--decoy` | Decoy scan with N fake source IPs (admin) | off |
| `-m`, `--mac` | Spoof MAC — vendor name or random (admin) | off |
| `-r`, `--restore-mac` | Restore original MAC after scan | off |
| `--json` | JSON output to stdout | off |

Run `argus --help` for the live reference.

---

## Tech Stack

| Component | Role |
|---|---|
| Python + FastAPI | Backend and scan engine |
| Server-Sent Events | Live result streaming |
| SQLite + SQLCipher | Per-operator encrypted scan history |
| Argon2id + AES-GCM | Key derivation and field encryption |
| React Flow | Interactive network discovery graph |
| Bootstrap 5 | UI framework |
| Tabulator.js | Sortable/filterable/exportable tables |
| Scapy | ARP scanning and decoy scanning |

All frontend assets (fonts, icons, JS libraries) are self-hosted, so Argus runs
fully offline. The only outbound request it ever makes is `argus sync-vulns`,
which downloads the public CVE/KEV feed — your scan data is never uploaded
anywhere.

---

## Requirements

- Python 3.12 (the version Argus is developed and tested on)
- Windows, macOS, or Linux
- Admin/root required for: ARP-based network discovery scanning, MAC spoofing, decoy scanning
- Everything else (CLI scans, dashboard, history, reports, risk scoring, network discovery, routing view) runs as a standard user
- No API keys and no cloud services; accounts are local only

---

## License

MIT — see [LICENSE](LICENSE).

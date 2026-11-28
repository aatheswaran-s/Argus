# Running Argus — Quick Reference

## One-time setup (do this once)

Navigate to the argus folder and install the package:

```powershell
cd path\to\Argus
pip install -e ".[web,crypto]"
```

After this, the `argus` command works from anywhere.

The dashboard's Bootstrap / Bootstrap Icons / Chart.js / Tabulator files are
tracked in the repo, so it renders fully styled out of the box —
`python scripts/fetch_vendor.py` is optional, only needed to bump a vendored
library to a newer version.

The network discovery graph is a separate bundle (React Flow) built from
`frontend/graph/` with `npm run build`, not fetched by this script. If a fresh
checkout is missing `frontend/static/vendor/graph/graph.js`, the rest of the
page still works — the graph area just says the bundle is missing.

---

## Admin vs Normal — What needs what

| Mode | Admin Required? | Why |
|------|----------------|-----|
| GUI dashboard | Optional | Admin enables full ARP scan (finds more devices) |
| CLI scan | No | Basic TCP connect scan works as standard user |
| Network Discovery — ARP mode | Yes | Raw packet sending requires elevated privileges |
| Network Discovery — Ping mode | No | Falls back automatically if not admin |

---

## Starting the GUI Dashboard

**With admin (recommended for network discovery / ARP scan):**

1. Open PowerShell as Administrator (Win+X → Terminal Admin)
2. Run:
```powershell
argus gui
```
Browser opens automatically at `http://127.0.0.1:8000`

**Without admin (CLI scan + basic network discovery still works):**
```powershell
argus gui
```

---

## CLI Scan Commands

No admin needed for basic scanning.

```powershell
# Basic scan (ports 1-1024)
argus 192.168.0.1

# Specific ports
argus 192.168.0.1 -p 80,443,22,3306

# Full port scan (all 65535 ports)
argus 192.168.0.1 -p 1-65535

# With vulnerability report
argus 192.168.0.1 -v

# Aggressive mode — timeout 0.3s, 300 threads (fast but noisy)
argus 192.168.0.1 --aggressive

# Slow/stealth mode — add delay between probes to reduce IDS noise
# (per worker thread, not scan-wide — see the note below)
argus 192.168.0.1 --delay 0.5

# Ping check — abort if host is unreachable before scanning
argus 192.168.0.1 --ping-check

# Custom threads and timeout
argus 192.168.0.1 -T 200 -t 2.0
```

`--delay` sleeps once per port, inside each worker thread — with the default
100 threads it is not a scan-wide gap between probes. Measured: 3 loopback
ports at `-T 1` (serial), no delay ≈ 1.0s wall time, `--delay 0.5` ≈ 2.6s (the
expected +1.5s floor).

```powershell
# Save vulnerability report to file
argus 192.168.0.1 -v -o report.txt

# Combine — aggressive full scan with vuln report saved to file
argus 192.168.0.1 -p 1-65535 --aggressive -v -o report.txt
```

---

## MAC Spoofing (requires admin PowerShell)

```powershell
# Spoof as a specific vendor
argus 192.168.0.1 -m Apple
argus 192.168.0.1 -m Cisco
argus 192.168.0.1 -m Dell

# Random vendor MAC
argus 192.168.0.1 -m

# Spoof + restore original MAC after scan
argus 192.168.0.1 -m Apple -r
```

Supported vendors: Apple, Cisco, Dell, Samsung, Intel, Huawei, TP-Link, Netgear, and more.

---

## Decoy Scan (requires Scapy + admin PowerShell)

Sends scan traffic from multiple fake IP addresses to obscure your real IP in target logs.

```powershell
# Default — 5 decoy IPs
argus 192.168.0.1 -D

# Custom number of decoys
argus 192.168.0.1 -D 10

# Combine with vuln scan
argus 192.168.0.1 -D 5 -v
```

---


## JSON Output (pipe-friendly)

Outputs clean JSON to stdout and suppresses all progress messages — useful for piping into other tools.

```powershell
# JSON output
argus 192.168.0.1 --json

# Pipe into Python's JSON formatter
argus 192.168.0.1 --json | python -m json.tool

# Save JSON to file
argus 192.168.0.1 --json > result.json

# JSON with full port range
argus 192.168.0.1 -p 1-65535 --json > result.json
```

Example output:
```json
{
  "target": "192.168.0.1",
  "start_time": "2026-06-29T12:00:00",
  "duration_seconds": 4.231,
  "ports_scanned": 1024,
  "open_count": 3,
  "open_ports": [
    {
      "port": 22,
      "protocol": "tcp",
      "state": "open",
      "service": "SSH",
      "banner": "SSH-2.0-OpenSSH_8.9",
      "vulnerabilities": []
    }
  ]
}
```

---

## Summary — Two commands to know

```powershell
argus gui                        # Launch web dashboard
argus <target>                   # CLI scan a single host
```

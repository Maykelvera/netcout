# 🔍 NetScout — Network Scanner

A lightweight network scanner written in **pure Python** (no external dependencies).
Supports ping sweep, port scanning, banner grabbing, OS detection, and JSON/CSV export.

---

## ✨ Features

| Feature | Description |
|---|---|
| **Ping Sweep** | Discover live hosts in a network range or CIDR block |
| **Port Scanner** | TCP connect scan with configurable ports and threading |
| **Banner Grabbing** | Detect service versions from open ports |
| **OS Detection** | Guess the OS from ICMP TTL values |
| **Export** | Save results as `JSON` or `CSV` |

---

## 🚀 Quick Start

```bash
# Clone the repo
git clone https://github.com/YOUR_USERNAME/netscout.git
cd netscout

# Run (no pip install needed!)
python netscout.py -t 192.168.1.0/24
```

---

## 📖 Usage

```
python netscout.py -t TARGET [options]
```

### Arguments

| Flag | Description | Default |
|---|---|---|
| `-t`, `--target` | IP, range, or CIDR (e.g. `192.168.1.0/24`) | **required** |
| `-p`, `--ports` | Ports: `common`, `80`, `1-1024`, `22,80,443` | `common` |
| `--timeout` | Probe timeout in seconds | `1.0` |
| `--threads` | Max concurrent threads | `100` |
| `--no-banner` | Skip banner grabbing | — |
| `--no-portscan` | Ping sweep only | — |
| `--export` | Export format: `json` or `csv` | — |
| `--output` | Output filename | auto-generated |
| `--no-color` | Disable ANSI colors | — |

---

## 🔧 Examples

```bash
# Scan a whole subnet (common ports)
python netscout.py -t 192.168.1.0/24

# Scan a single host, ports 1–1024
python netscout.py -t 192.168.1.1 -p 1-1024

# Scan specific ports and export to JSON
python netscout.py -t 192.168.1.0/24 -p 22,80,443,3306 --export json

# Ping sweep only, no port scan
python netscout.py -t 10.0.0.0/24 --no-portscan

# Fast scan (higher threads, lower timeout)
python netscout.py -t 192.168.1.0/24 --threads 200 --timeout 0.5

# Export to CSV with custom filename
python netscout.py -t 192.168.1.1 --export csv --output results.csv
```

---

## 📤 Export Formats

### JSON
```json
{
  "scan_info": {
    "target": "192.168.1.0/24",
    "started": "2024-01-15T10:30:00",
    "elapsed_s": 12.4
  },
  "hosts": [
    {
      "ip": "192.168.1.1",
      "hostname": "router.local",
      "ttl": 64,
      "latency": 1.2,
      "os_guess": "Linux/Unix (TTL=64-128)",
      "ports": [
        {
          "port": 80,
          "state": "open",
          "service": "HTTP",
          "banner": "Apache/2.4.51 (Unix)",
          "latency": 0.8
        }
      ]
    }
  ]
}
```

### CSV
```
ip,hostname,os_guess,port,state,service,banner,latency_ms
192.168.1.1,router.local,Linux/Unix,80,open,HTTP,Apache/2.4.51,0.8
192.168.1.1,router.local,Linux/Unix,443,open,HTTPS,,1.1
```

---

## 🛡️ OS Detection (TTL-based)

| TTL Range | Guess |
|---|---|
| 1–64 | Linux / Unix |
| 65–128 | Linux or Windows |
| 129–192 | Windows |
| 193–255 | Cisco / Solaris |

> TTL-based OS detection is a heuristic and not 100% accurate.

---

## ⚙️ Requirements

- Python **3.10+**
- Standard library only: `socket`, `subprocess`, `concurrent.futures`, `ipaddress`, `json`, `csv`

---

## ⚠️ Legal Disclaimer

This tool is intended for **authorized network auditing and educational purposes only**.
Always obtain written permission before scanning networks you do not own.
Unauthorized scanning may violate local laws and regulations.

---

## 📄 License

MIT License — see [LICENSE](LICENSE)

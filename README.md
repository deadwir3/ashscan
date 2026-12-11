<div align="center">

<br>

```
            ██                                    
  ▄▄▄       ██       ▄▄▄▄   ▄▄▄▄  ▄▄▄▄   ▄▄ ▄▄  
 ▀▀██▄▄   ██████   ██▀  ▀▀ ██  ▀▀  ▀▀██▄  ██▀▀██ 
  ▄▄▄ ██    ██  ▄▄  ▀█▄▄▄  ██     ▄█▀▀██  ██  ██ 
  ▀▀▀▀▀▀    ▀▀▀▀▀    ▀▀▀▀  ▀▀     ▀▀▄▄▀▀  ▀▀  ▀▀ 
```

**Stealth-first port scanner.**

SYN scan · service fingerprinting · OS detection · process masquerade · self-destruct

Single binary. Zero dependencies. Leave nothing.

<br>

[![Release](https://img.shields.io/github/v/release/deadwir3/ashscan?style=flat-square&color=white&labelColor=black)](https://github.com/deadwir3/ashscan/releases)
[![Go](https://img.shields.io/badge/Go-1.27-black?style=flat-square&labelColor=black)](https://go.dev)
[![License](https://img.shields.io/github/license/deadwir3/ashscan?style=flat-square&color=white&labelColor=black)](LICENSE)

</div>

---

### What it does

Drops onto a target, scans, identifies services, and disappears. On Linux it renames its process to `[kworker/0:1-events]`, overwrites its own command line in memory, and optionally deletes itself after execution.

```
$ ps aux | grep ashscan
root   1337  0.0  0.1  [kworker/0:1-events]
```

### Features

**Scanning**
- Raw SYN half-open scan (root) with automatic fallback to connect scan
- UDP scanning with protocol-specific payloads (DNS, NTP, SNMP, NetBIOS, SSDP, IKE)
- Top-N port mode (nmap frequency order) or custom ranges

**Fingerprinting**
- Active service detection: SSH, FTP, SMTP, MySQL, PostgreSQL, Redis, MongoDB, POP3, IMAP, HTTP
- TLS certificate extraction (version, cipher, CN, SANs, issuer, expiry)
- Passive OS fingerprint from SYN-ACK (TTL, window size, MSS, TCP options)

**Evasion**
- Process name masquerade via `prctl(PR_SET_NAME)` — appears as kernel worker thread
- Command line wipe via `/proc/self/mem` stack overwrite
- Randomized port order, configurable jitter, rate limiting
- Source port spoofing (53/80/443 for firewall bypass)
- Self-delete after execution (`-burn`)

**Output**
- Human-readable, JSON (unified AI-ingestible schema), CSV, greppable (nmap-style)
- Exit code 1 when open ports found — scriptable

---

### Install

**Binary (recommended)**

Download from [releases](https://github.com/deadwir3/ashscan/releases):

```bash
curl -sL https://github.com/deadwir3/ashscan/releases/latest/download/ashscan_linux_amd64.tar.gz | tar xz
chmod +x ashscan
```

**From source**

```bash
go install github.com/deadwir3/ashscan@latest
```

---

### Usage

```bash
# Quick scan — top 100 ports, auto-calibrated timeout
ashscan -h target.com -top 100

# SYN scan with service detection (requires root)
sudo ashscan -h target.com -syn -sV -top 100

# Full range with evasion — jitter, rate limit, spoofed source port
sudo ashscan -h target.com -syn -p 1-65535 -jitter 50ms -rate 500 -sport 53

# Scan, grab TLS certs, detect OS, output JSON
sudo ashscan -h target.com -syn -sV -tls -O -json -top 100

# Fire and forget — scan and self-destruct
sudo ashscan -h target.com -syn -sV -burn -top 100

# UDP scan
sudo ashscan -h target.com -sU

# Stealth config — slow, randomized, disappears
sudo ashscan -h target.com -syn -sV -burn -sport 443 -rate 100 -jitter 200ms -ttl 128 -top 100
```

### Flags

```
-h string       target host or IP
-p string       port list (22,80,443,8080-8090)
-top int        scan top N most common ports
-s int          start port (default 1)
-e int          end port (default 1024)
-t duration     timeout (0 = auto-calibrate)
-w int          workers, connect mode (default 200)
-c int          max concurrent dials (default = -w)
-syn            SYN half-open scan (requires root)
-sV             active service detection
-sU             UDP scan
-b              passive banner grab
-tls            grab TLS cert info on SSL ports
-O              OS fingerprint from SYN-ACK (requires -syn)
-sport int      source port for SYN scan (0=random, 53/80/443=stealth)
-ttl int        IP TTL for SYN packets (default 64)
-rate int       max probes/sec (0 = unlimited)
-jitter dur     max random delay between probes
-no-shuffle     sequential port order
-json           JSON output (unified schema)
-csv            CSV output
-grep           greppable output
-burn           delete binary after execution
```

---

### How it hides

| Technique | Detail |
|:----------|:-------|
| Process name | `prctl(PR_SET_NAME, "[kworker/0:1-events]")` — invisible in `ps`, `top`, `htop` |
| Command line | Locates argv on the stack via `/proc/self/maps`, overwrites through `/proc/self/mem` |
| Self-destruct | `-burn` removes the binary from disk after execution |
| Memory wipe | All scan results zeroed in memory before exit, forced GC |
| Source port spoof | `-sport 53` makes traffic look like DNS responses |
| TTL manipulation | `-ttl 128` mimics Windows host regardless of actual OS |

On non-Linux systems, masquerade functions are no-ops — the scanner still works, just without stealth.

---

### Comparison

| | ashscan | nmap | masscan | naabu | rustscan |
|:--|:--:|:--:|:--:|:--:|:--:|
| SYN scan | yes | yes | yes | yes | no |
| Service detection | 12 probes | 1000+ | no | no | via nmap |
| OS fingerprint | yes | yes | no | no | no |
| Process masquerade | yes | no | no | no | no |
| Cmdline wipe | yes | no | no | no | no |
| Self-destruct | yes | no | no | no | no |
| Source port spoof | yes | yes | yes | no | no |
| Zero dependencies | yes | no | yes | no | no |
| Single static binary | yes | no | yes | yes | yes |
| AI-ready JSON output | yes | XML | no | JSON | no |

---

### JSON output schema

```json
{
  "tool": "portscan",
  "target": "target.com",
  "started_at": "2026-12-10T03:00:00Z",
  "finished_at": "2026-12-10T03:00:12Z",
  "findings": [
    {
      "severity": "medium",
      "type": "open-port",
      "title": "Open port 22/tcp (ssh)",
      "url": "target.com:22",
      "evidence": "Service: ssh OpenSSH_9.6",
      "confidence": "high",
      "remediation": "Restrict access to port 22 or place behind firewall/VPN."
    }
  ],
  "stats": {
    "duration_ms": 12430,
    "requests_made": 100,
    "errors": 0
  }
}
```

---

### License

[MIT](LICENSE)

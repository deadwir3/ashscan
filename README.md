# ashscan

Reconnaissance scanner. Static binary, no dependencies, no install. Runs a scan, identifies services, and leaves nothing behind — process name masked, command line overwritten, results zeroed from heap, binary removed from disk.

```
$ ashscan -h 10.80.40.2 -syn -sV -tls -O -top 100

  10.80.40.2 — 100 ports in 4.218s [syn]
  OS guess: Linux

     22/tcp  ssh            OpenSSH_9.6p1
     80/tcp  http           nginx 1.25.4
    443/tcp  https          nginx 1.25.4  [TLS 1.3 assets.internal.net]
   3306/tcp  mysql          8.0.36
   6379/tcp  redis
   8443/tcp  https          caddy 2.7.6   [TLS 1.3 api.internal.net]

  6 open
```

```
$ ps aux | grep ashscan
$
$ cat /proc/1337/comm
kworker/u2:1
$ cat /proc/1337/cmdline
[kworker/u2:1-events]
```

---

## Get it

Download a binary from [releases](https://github.com/deadwir3/ashscan/releases), or build from source:

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ashscan .
```

From the toolkit root you can also use:

```bash
./build.sh portscan
```

Produces a ~6 MB static binary. Runs on Linux (amd64, arm64) and macOS. Process concealment is Linux-only; everything else works on both.

---

## Operation

**TCP — SYN** (half-open, needs root, IPv4):
```bash
ashscan -h TARGET -syn -top 100
```
Crafts raw IP/TCP packets. Sends SYN, captures SYN-ACK on a separate raw socket, immediately sends RST to tear down the half-open state. Never completes a handshake.

**TCP — connect** (unprivileged, any OS):
```bash
ashscan -h TARGET -top 100
```
Standard `connect()`. Falls back automatically when SYN mode fails.

**UDP** with protocol-specific payloads (DNS, NTP, SNMP, NetBIOS, SSDP, IKE):
```bash
ashscan -h TARGET -sU
```

**Service identification** — passive banner read + 12 active probes (SSH, FTP, SMTP, MySQL, PostgreSQL, Redis, MongoDB, POP3, IMAP, HTTP):
```bash
ashscan -h TARGET -syn -sV -top 100
```

**TLS inspection** — version, cipher suite, subject CN, SANs, issuer, expiry:
```bash
ashscan -h TARGET -syn -sV -tls -top 100
```

**OS inference** from SYN-ACK characteristics (TTL, window, MSS, wscale, SACK):
```bash
ashscan -h TARGET -syn -O -top 100
```

**Structured output** for automation:
```bash
ashscan -h TARGET -syn -sV -json    # unified JSON
ashscan -h TARGET -syn -sV -csv     # CSV
ashscan -h TARGET -syn -sV -grep    # greppable, one line per host
```
Exit code `1` when open ports found, `0` when clean.

---

## Timing and evasion

```
-rate 200          cap at 200 probes/sec
-jitter 100ms      random 0–100 ms pause between probes
-sport 53          fixed source port on SYN packets
-ttl 128           spoof TTL (128 = Windows default)
-no-shuffle        sequential port order (default is randomized)
-t 500ms           fixed timeout (default: auto-calibrated from RTT)
```

Combine as needed:
```bash
ashscan -h TARGET -syn -sV -rate 100 -jitter 200ms -sport 53 -ttl 128 -burn
```

---

## Concealment

All Linux-only. On other platforms the scanner runs normally without these layers.

**Process** — `prctl(PR_SET_NAME)` overwrites `comm` to `kworker/u2:1`. The name fits the 15-character kernel limit and matches a real workqueue thread pattern. Invisible in `ps`, `top`, `htop` — blends with hundreds of identical kernel workers.

**Command line** — Parses `/proc/self/maps` to locate the stack region, then writes through `/proc/self/mem` to overwrite the original `argv` memory with `[kworker/u2:1-events]`. Survives inspection via `/proc/pid/cmdline`.

**Memory** — Before exit, every result string (banners, versions, TLS fields) is zeroed at the backing array level through `unsafe.StringData` + `unsafe.Slice`, then the references are cleared. Followed by explicit `runtime.GC()`. Heap-allocated scan data does not survive in a memory dump taken after the process exits cleanly.

**Disk** — `-burn` calls `os.Remove` on its own executable path after all output is written. The binary is gone before the shell prompt returns.

---

## JSON schema

```json
{
  "tool": "ashscan",
  "target": "10.80.40.2",
  "started_at": "2026-12-10T03:00:00Z",
  "finished_at": "2026-12-10T03:00:04Z",
  "findings": [
    {
      "severity": "medium",
      "type": "open-port",
      "title": "Open port 3306/tcp (mysql)",
      "url": "10.80.40.2:3306",
      "evidence": "Service: mysql 8.0.36",
      "confidence": "high",
      "remediation": "Restrict access to port 3306 or place behind firewall/VPN."
    }
  ],
  "stats": {
    "duration_ms": 4218,
    "requests_made": 100,
    "errors": 0
  }
}
```

---

## All flags

```
-h string       target host or IP
-p string       port spec (22,80,443,8000-9000)
-top int        top N ports by frequency
-s int          range start (default 1)
-e int          range end (default 1024)
-t duration     timeout per probe (0 = auto)
-w int          connect workers (default 200)
-c int          max concurrent dials (0 = -w)
-syn            SYN scan (root, IPv4)
-sV             active service probes
-sU             UDP scan
-b              passive banner grab
-tls            TLS cert extraction
-O              OS guess from SYN-ACK
-rate int       probes/sec (0 = unlimited)
-jitter dur     random inter-probe delay
-sport int      SYN source port (0 = ephemeral)
-ttl int        IP TTL (default 64)
-no-shuffle     sequential port order
-json           JSON output
-csv            CSV output
-grep           greppable output
-burn           self-delete after run
```

---

## License

MIT

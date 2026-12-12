package main

import (
	"crypto/rand"
	"crypto/tls"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	mrand "math/rand"
	"net"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// ---------------------------------------------------------------- service map

//go:embed services.json
var servicesJSON []byte

var svc map[int]string

func init() {
	svc = make(map[int]string, 128)
	var raw map[string]string
	if err := json.Unmarshal(servicesJSON, &raw); err != nil {
		fmt.Fprintf(os.Stderr, "ashscan: warning: embedded services.json failed to parse (%v); falling back to the minimal built-in map\n", err)
	}
	for k, v := range raw {
		if p, err := strconv.Atoi(k); err == nil {
			svc[p] = v
		}
	}
	if len(svc) == 0 {
		// minimal fallback in case embed is stripped or corrupt
		svc = map[int]string{
			22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
			110: "pop3", 143: "imap", 443: "https", 445: "smb", 3306: "mysql",
			3389: "rdp", 5432: "postgres", 6379: "redis", 8080: "http-proxy",
		}
	}
}

// ---------------------------------------------------------------- top ports (nmap frequency order)

var topTCP = []int{
	80, 23, 443, 21, 22, 25, 3389, 110, 445, 139,
	143, 53, 135, 3306, 8080, 1723, 111, 995, 993, 5900,
	1025, 587, 8888, 199, 1720, 465, 548, 113, 81, 6001,
	10000, 514, 5060, 179, 1026, 2000, 8443, 8000, 32768, 554,
	26, 1433, 49152, 2001, 515, 8008, 49154, 1027, 5666, 646,
	5000, 5631, 631, 49153, 8081, 2049, 88, 79, 5800, 106,
	2121, 1110, 49155, 6000, 513, 990, 5357, 427, 49156, 543,
	544, 5101, 144, 7, 389, 8009, 3128, 444, 9999, 5009,
	7070, 5190, 3000, 5432, 1900, 3986, 13, 1029, 9, 5051,
	6646, 49157, 1028, 873, 1755, 2717, 4899, 9100, 119, 37,
}

var topUDP = []int{
	631, 161, 137, 123, 138, 1434, 445, 135, 67, 53,
	139, 500, 68, 520, 1900, 4500, 514, 49152, 162, 69,
}

// ---------------------------------------------------------------- types

type result struct {
	Port    int      `json:"port"`
	Proto   string   `json:"proto"`
	State   string   `json:"state"`
	Service string   `json:"service"`
	Version string   `json:"version,omitempty"`
	Banner  string   `json:"banner,omitempty"`
	TLS     *tlsInfo `json:"tls,omitempty"`
}

type tlsInfo struct {
	Version string   `json:"version"`
	Cipher  string   `json:"cipher"`
	CN      string   `json:"cn,omitempty"`
	SANs    []string `json:"sans,omitempty"`
	Issuer  string   `json:"issuer,omitempty"`
	Expiry  string   `json:"expiry,omitempty"`
}

// ---------------------------------------------------------------- unified AI output

type unifiedFinding struct {
	Severity    string `json:"severity"`
	Type        string `json:"type"`
	Title       string `json:"title"`
	URL         string `json:"url,omitempty"`
	Evidence    string `json:"evidence,omitempty"`
	Confidence  string `json:"confidence"`
	Remediation string `json:"remediation,omitempty"`
}

type unifiedStats struct {
	DurationMs   int64 `json:"duration_ms"`
	RequestsMade int   `json:"requests_made"`
	Errors       int   `json:"errors"`
}

type unifiedReport struct {
	Tool       string           `json:"tool"`
	Target     string           `json:"target"`
	StartedAt  string           `json:"started_at"`
	FinishedAt string           `json:"finished_at"`
	Findings   []unifiedFinding `json:"findings"`
	Stats      unifiedStats     `json:"stats"`
}

var riskyPorts = map[int]bool{
	21: true, 23: true, 445: true, 1433: true, 1434: true,
	3306: true, 3389: true, 5432: true, 6379: true, 9200: true,
	11211: true, 27017: true, 139: true, 135: true, 161: true,
}

func resultToFinding(r result, host string) unifiedFinding {
	sev := "info"
	if riskyPorts[r.Port] {
		sev = "medium"
	}
	title := fmt.Sprintf("Open port %d/%s (%s)", r.Port, r.Proto, r.Service)
	var evidence string
	if r.Version != "" {
		evidence = fmt.Sprintf("Service: %s %s", r.Service, r.Version)
	} else if r.Banner != "" {
		evidence = fmt.Sprintf("Banner: %s", r.Banner)
	} else {
		evidence = fmt.Sprintf("Service: %s", r.Service)
	}
	if r.TLS != nil {
		evidence += fmt.Sprintf(", TLS: %s CN=%s", r.TLS.Version, r.TLS.CN)
	}
	remed := ""
	if riskyPorts[r.Port] {
		remed = fmt.Sprintf("Restrict access to port %d or place behind firewall/VPN.", r.Port)
	}
	return unifiedFinding{
		Severity:    sev,
		Type:        "open-port",
		Title:       title,
		URL:         fmt.Sprintf("%s:%d", host, r.Port),
		Evidence:    evidence,
		Confidence:  "high",
		Remediation: remed,
	}
}

type osHint struct {
	TTL    int  `json:"ttl"`
	Window int  `json:"window"`
	MSS    int  `json:"mss"`
	WScale int  `json:"wscale"`
	SACK   bool `json:"sack"`
}

func (h *osHint) Guess() string {
	if h == nil || h.TTL == 0 {
		return ""
	}
	initTTL := 64
	if h.TTL > 64 && h.TTL <= 128 {
		initTTL = 128
	} else if h.TTL > 128 {
		initTTL = 255
	}
	switch {
	case initTTL == 128:
		if h.Window == 65535 || h.Window == 64240 {
			return "Windows 10+"
		}
		if h.Window == 8192 {
			return "Windows 7/2008"
		}
		return "Windows"
	case initTTL == 64 && h.WScale == 7:
		return "Linux"
	case initTTL == 64 && h.WScale == 6:
		return "macOS/FreeBSD"
	case initTTL == 64:
		return "Linux/Unix"
	case initTTL == 255:
		return "Solaris/Cisco"
	}
	return ""
}

// ---------------------------------------------------------------- checksum

func cksum(b []byte) uint16 {
	var s uint32
	for i := 0; i < len(b)-1; i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s > 0xffff {
		s = (s >> 16) + (s & 0xffff)
	}
	return ^uint16(s)
}

func tcpCksum(src, dst net.IP, tcp []byte) uint16 {
	ph := make([]byte, 12+len(tcp))
	copy(ph[0:4], src.To4())
	copy(ph[4:8], dst.To4())
	ph[9] = 6
	binary.BigEndian.PutUint16(ph[10:12], uint16(len(tcp)))
	copy(ph[12:], tcp)
	ph[12+16], ph[12+17] = 0, 0
	return cksum(ph)
}

// ---------------------------------------------------------------- packet craft

func craftSYN(srcIP, dstIP net.IP, srcPort, dstPort, ttl int) []byte {
	ts := uint32(time.Now().UnixMilli())
	opts := []byte{
		2, 4, 5, 0xb4,
		4, 2,
		8, 10, 0, 0, 0, 0, 0, 0, 0, 0,
		1,
		3, 3, 7,
	}
	binary.BigEndian.PutUint32(opts[8:12], ts)
	tcpLen := 20 + len(opts)

	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+tcpLen))
	ip[6] = 0x40
	ip[8] = byte(ttl)
	ip[9] = 6
	copy(ip[12:16], srcIP.To4())
	copy(ip[16:20], dstIP.To4())
	binary.BigEndian.PutUint16(ip[10:12], cksum(ip))

	tcp := make([]byte, tcpLen)
	binary.BigEndian.PutUint16(tcp[0:2], uint16(srcPort))
	binary.BigEndian.PutUint16(tcp[2:4], uint16(dstPort))
	seq := make([]byte, 4)
	rand.Read(seq)
	copy(tcp[4:8], seq)
	tcp[12] = byte(tcpLen/4) << 4
	tcp[13] = 0x02
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	copy(tcp[20:], opts)
	binary.BigEndian.PutUint16(tcp[16:18], tcpCksum(srcIP, dstIP, tcp))

	return append(ip, tcp...)
}

func craftRST(srcIP, dstIP net.IP, srcPort, dstPort int, seq uint32, ttl int) []byte {
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], 40)
	ip[6] = 0x40
	ip[8] = byte(ttl)
	ip[9] = 6
	copy(ip[12:16], srcIP.To4())
	copy(ip[16:20], dstIP.To4())
	binary.BigEndian.PutUint16(ip[10:12], cksum(ip))

	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], uint16(srcPort))
	binary.BigEndian.PutUint16(tcp[2:4], uint16(dstPort))
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	tcp[12] = 0x50
	tcp[13] = 0x04
	binary.BigEndian.PutUint16(tcp[16:18], tcpCksum(srcIP, dstIP, tcp))

	return append(ip, tcp...)
}

// ---------------------------------------------------------------- TCP option parsing + OS hint

func parseTCPOpts(opts []byte) (mss, wscale int, sack bool) {
	i := 0
	for i < len(opts) {
		kind := opts[i]
		if kind == 0 {
			return
		}
		if kind == 1 {
			i++
			continue
		}
		if i+1 >= len(opts) || opts[i+1] < 2 {
			return
		}
		optLen := int(opts[i+1])
		switch kind {
		case 2:
			if optLen == 4 && i+3 < len(opts) {
				mss = int(binary.BigEndian.Uint16(opts[i+2 : i+4]))
			}
		case 3:
			if optLen == 3 && i+2 < len(opts) {
				wscale = int(opts[i+2])
			}
		case 4:
			sack = true
		}
		i += optLen
	}
	return
}

// ---------------------------------------------------------------- source port selection

func pickSrcPort(spoof int) int {
	if spoof > 0 {
		return spoof
	}
	return 32768 + mrand.Intn(28000)
}

// ---------------------------------------------------------------- SYN scanner

func localAddr(dst net.IP) net.IP {
	c, err := net.Dial("udp4", net.JoinHostPort(dst.String(), "53"))
	if err != nil {
		return net.IPv4zero
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP
}

func synScan(dstIP net.IP, ports []int, timeout, jit time.Duration, rate, ttl, srcPortSpoof int, doOS bool, done *int64, abort chan struct{}) ([]result, *osHint) {
	src := localAddr(dstIP)
	ourSrcPort := pickSrcPort(srcPortSpoof)

	sendFd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  raw socket: %v\n", err)
		return nil, nil
	}
	defer syscall.Close(sendFd)
	syscall.SetsockoptInt(sendFd, syscall.IPPROTO_IP, syscall.IP_HDRINCL, 1)

	recvFd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  recv socket: %v\n", err)
		return nil, nil
	}
	defer syscall.Close(recvFd)
	var tv syscall.Timeval
	tv.Usec = 200000
	syscall.SetsockoptTimeval(recvFd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	open := make(map[int]bool)
	var hint *osHint
	var mu sync.Mutex
	stop := make(chan struct{})
	var recvWg sync.WaitGroup

	recvWg.Add(1)
	go func() {
		defer recvWg.Done()
		buf := make([]byte, 256)
		for {
			select {
			case <-stop:
				return
			default:
			}
			n, _, err := syscall.Recvfrom(recvFd, buf, 0)
			if err != nil || n < 40 {
				continue
			}
			ihl := int(buf[0]&0x0f) * 4
			if n < ihl+20 {
				continue
			}
			if !net.IP(buf[12:16]).Equal(dstIP) {
				continue
			}
			tcp := buf[ihl:]
			if tcp[13]&0x12 != 0x12 {
				continue
			}
			port := int(binary.BigEndian.Uint16(tcp[0:2]))
			ackNum := binary.BigEndian.Uint32(tcp[8:12])
			ourPort := int(binary.BigEndian.Uint16(tcp[2:4]))
			if ourPort != ourSrcPort {
				continue
			}
			mu.Lock()
			open[port] = true
			if doOS && hint == nil {
				dataOff := int(tcp[12]>>4) * 4
				h := &osHint{
					TTL:    int(buf[8]),
					Window: int(binary.BigEndian.Uint16(tcp[14:16])),
				}
				if dataOff > 20 && dataOff <= len(tcp) {
					h.MSS, h.WScale, h.SACK = parseTCPOpts(tcp[20:dataOff])
				}
				hint = h
			}
			mu.Unlock()
			rstDst := &syscall.SockaddrInet4{}
			copy(rstDst.Addr[:], dstIP.To4())
			rstDst.Port = port
			syscall.Sendto(sendFd, craftRST(src, dstIP, ourPort, port, ackNum, ttl), 0, rstDst)
		}
	}()

	minGap := time.Duration(0)
	if rate > 0 {
		minGap = time.Second / time.Duration(rate)
	}
	dst := &syscall.SockaddrInet4{}
	copy(dst.Addr[:], dstIP.To4())

	for _, p := range ports {
		select {
		case <-abort:
			goto drain
		default:
		}
		t := time.Now()
		dst.Port = p
		syscall.Sendto(sendFd, craftSYN(src, dstIP, ourSrcPort, p, ttl), 0, dst)
		atomic.AddInt64(done, 1)
		if minGap > 0 {
			if d := time.Since(t); d < minGap {
				time.Sleep(minGap - d)
			}
		}
		jitter(jit)
	}
drain:
	time.Sleep(timeout + 500*time.Millisecond)
	close(stop)
	recvWg.Wait()

	mu.Lock()
	defer mu.Unlock()
	var res []result
	for p := range open {
		s := svc[p]
		if s == "" {
			s = "unknown"
		}
		res = append(res, result{Port: p, Proto: "tcp", State: "open", Service: s})
	}
	return res, hint
}

// ---------------------------------------------------------------- TLS grabber

func grabTLS(ip string, port int, serverName string, timeout time.Duration) *tlsInfo {
	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: timeout},
		"tcp",
		net.JoinHostPort(ip, fmt.Sprint(port)),
		&tls.Config{
			InsecureSkipVerify: true,
			ServerName:         sniName(serverName),
		},
	)
	if err != nil {
		return nil
	}
	defer conn.Close()

	state := conn.ConnectionState()
	info := &tlsInfo{
		Version: tlsVersionName(state.Version),
		Cipher:  tls.CipherSuiteName(state.CipherSuite),
	}
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		info.CN = cert.Subject.CommonName
		info.SANs = cert.DNSNames
		info.Issuer = cert.Issuer.CommonName
		info.Expiry = cert.NotAfter.Format("2006-01-02")
	}
	return info
}

// sniName returns the value to use as the TLS SNI ServerName. Many hosts
// (Cloudflare, most vhosts) require SNI, so when the caller passed a hostname
// we forward it; when it is an IP literal we return "" so Go omits SNI.
func sniName(host string) string {
	if host == "" {
		return ""
	}
	if net.ParseIP(host) != nil {
		return ""
	}
	return host
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// ---------------------------------------------------------------- protocol probes

type protoProbe struct {
	send    []byte
	extract func([]byte) (svc, ver string)
}

var protoProbes = map[string]protoProbe{
	"smtp": {
		send: []byte("EHLO probe\r\n"),
		extract: func(b []byte) (string, string) {
			s := string(b)
			if strings.HasPrefix(s, "220") || strings.HasPrefix(s, "250") {
				ver := extractBetween(s, " ", " ")
				return "smtp", strings.TrimSpace(ver)
			}
			return "", ""
		},
	},
	"ftp": {
		send: nil,
		extract: func(b []byte) (string, string) {
			s := string(b)
			if !strings.HasPrefix(s, "220") {
				return "", ""
			}
			sl := strings.ToLower(s)
			for _, ftpd := range []string{"vsftpd", "proftpd", "pure-ftpd", "filezilla", "wu-ftpd"} {
				if idx := strings.Index(sl, ftpd); idx >= 0 {
					ver := extractVersion(s[idx:])
					return "ftp", ver
				}
			}
			if strings.Contains(sl, "ftp") {
				return "ftp", ""
			}
			return "", ""
		},
	},
	"ssh": {
		send: nil,
		extract: func(b []byte) (string, string) {
			s := string(b)
			if !strings.HasPrefix(s, "SSH-") {
				return "", ""
			}
			parts := strings.SplitN(s, "\n", 2)
			banner := strings.TrimSpace(parts[0])
			ver := ""
			if idx := strings.Index(banner, "-"); idx >= 0 {
				rest := banner[idx+1:]
				if idx2 := strings.Index(rest, "-"); idx2 >= 0 {
					ver = rest[idx2+1:]
				}
			}
			return "ssh", ver
		},
	},
	"mysql": {
		send: nil,
		extract: func(b []byte) (string, string) {
			if len(b) < 5 {
				return "", ""
			}
			payload := b[4:]
			if len(payload) < 1 || payload[0] == 0xff {
				return "", ""
			}
			if payload[0] == 10 || payload[0] == 9 {
				end := 0
				for i := 1; i < len(payload); i++ {
					if payload[i] == 0 {
						end = i
						break
					}
				}
				if end > 1 {
					return "mysql", string(payload[1:end])
				}
				return "mysql", ""
			}
			s := strings.ToLower(string(b))
			if strings.Contains(s, "mysql") || strings.Contains(s, "mariadb") {
				return "mysql", extractVersion(string(b))
			}
			return "", ""
		},
	},
	"redis": {
		send: []byte("PING\r\n"),
		extract: func(b []byte) (string, string) {
			s := string(b)
			if strings.HasPrefix(s, "+PONG") || strings.HasPrefix(s, "-NOAUTH") || strings.HasPrefix(s, "-ERR") {
				return "redis", ""
			}
			return "", ""
		},
	},
	"redis-info": {
		send: []byte("INFO server\r\n"),
		extract: func(b []byte) (string, string) {
			s := string(b)
			if strings.Contains(s, "redis_version:") {
				for _, line := range strings.Split(s, "\n") {
					if strings.HasPrefix(line, "redis_version:") {
						return "redis", strings.TrimSpace(strings.TrimPrefix(line, "redis_version:"))
					}
				}
			}
			return "", ""
		},
	},
	"pop3": {
		send: nil,
		extract: func(b []byte) (string, string) {
			s := string(b)
			if strings.HasPrefix(s, "+OK") {
				return "pop3", extractBetween(s, " ", "\r")
			}
			return "", ""
		},
	},
	"imap": {
		send: nil,
		extract: func(b []byte) (string, string) {
			s := strings.ToLower(string(b))
			if strings.Contains(s, "imap") || strings.Contains(s, "* ok") {
				return "imap", ""
			}
			return "", ""
		},
	},
	"postgres": {
		send: nil,
		extract: func(b []byte) (string, string) {
			s := strings.ToLower(string(b))
			if strings.Contains(s, "postgresql") || (len(b) > 0 && b[0] == 'E') {
				return "postgres", extractVersion(string(b))
			}
			return "", ""
		},
	},
	"http": {
		send: nil,
		extract: func(b []byte) (string, string) {
			s := string(b)
			sl := strings.ToLower(s)
			if !strings.Contains(sl, "http/") {
				return "", ""
			}
			for _, srv := range [][2]string{
				{"nginx/", "nginx"}, {"apache/", "apache"}, {"lighttpd/", "lighttpd"},
				{"litespeed", "litespeed"}, {"caddy", "caddy"}, {"iis/", "iis"},
			} {
				if idx := strings.Index(sl, srv[0]); idx >= 0 {
					return "http", srv[1] + " " + extractVersion(s[idx:])
				}
			}
			if srv := serverHeader(s); srv != "" {
				return "http", srv
			}
			return "http", ""
		},
	},
	"mongo": {
		send: nil,
		extract: func(b []byte) (string, string) {
			s := strings.ToLower(string(b))
			if strings.Contains(s, "mongo") || strings.Contains(s, "ismaster") {
				return "mongo", ""
			}
			return "", ""
		},
	},
}

func extractVersion(s string) string {
	start := -1
	for i, c := range s {
		if c >= '0' && c <= '9' {
			start = i
			break
		}
	}
	if start < 0 {
		return ""
	}
	end := start
	for i := start; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' || c == 'p' {
			end = i + 1
		} else {
			break
		}
	}
	v := strings.TrimRight(s[start:end], ".-_")
	if len(v) > 30 {
		v = v[:30]
	}
	return v
}

// serverHeader returns the value of the HTTP "Server:" response header, if
// present. Used so CDNs and unknown servers (e.g. "cloudflare") still surface
// a version string.
func serverHeader(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimRight(line, "\r")
		trimmed := strings.TrimSpace(line)
		if len(trimmed) < 7 || !strings.EqualFold(trimmed[:7], "server:") {
			continue
		}
		v := strings.TrimSpace(trimmed[7:])
		if v != "" {
			return v
		}
	}
	return ""
}

func extractBetween(s, start, end string) string {
	i := strings.Index(s, start)
	if i < 0 {
		return ""
	}
	s = s[i+len(start):]
	j := strings.Index(s, end)
	if j < 0 {
		if len(s) > 60 {
			return s[:60]
		}
		return s
	}
	return s[:j]
}

// ---------------------------------------------------------------- service detection

// probePort dispatches to a TLS-wrapped probe for TLS ports (443, 465, 993,
// ...) and to the plain-text probe otherwise. Speaking TLS first is required
// for HTTPS/IMAPS/... servers, which never emit a cleartext greeting.
func probePort(conn net.Conn, port int, ip, serverName string, active bool) (svc, version, banner string) {
	if !isTLSPort(port) {
		return probePortRaw(conn, port, ip, active)
	}

	tconn := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         sniName(serverName),
	})
	tconn.SetDeadline(time.Now().Add(3 * time.Second))
	if err := tconn.Handshake(); err != nil {
		return "", "", ""
	}

	buf := make([]byte, 1024)

	// Some TLS services (IMAPS/POP3S/SMTPS/FTPS) send a greeting immediately.
	tconn.SetReadDeadline(time.Now().Add(600 * time.Millisecond))
	if n, _ := tconn.Read(buf); n > 0 {
		banner = sanitize(string(buf[:n]))
		for _, name := range []string{"ftp", "smtp", "pop3", "imap", "http"} {
			s, v := protoProbes[name].extract(buf[:n])
			if s != "" {
				return s, v, banner
			}
		}
	}

	if !active {
		return "", "", banner
	}

	host := serverName
	if host == "" {
		host = ip
	}
	tconn.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
	tconn.Write([]byte("HEAD / HTTP/1.0\r\nHost: " + host + "\r\n\r\n"))
	tconn.SetReadDeadline(time.Now().Add(800 * time.Millisecond))
	if n, _ := tconn.Read(buf); n > 0 {
		b := sanitize(string(buf[:n]))
		if banner == "" {
			banner = b
		}
		s, v := protoProbes["http"].extract(buf[:n])
		if s != "" {
			return "https", v, banner
		}
		if strings.Contains(strings.ToLower(b), "http/") {
			return "https", "", banner
		}
	}
	return "", "", banner
}

func probePortRaw(conn net.Conn, port int, ip string, active bool) (svc, version, banner string) {
	conn.SetReadDeadline(time.Now().Add(800 * time.Millisecond))
	buf := make([]byte, 1024)
	n, _ := conn.Read(buf)

	raw := buf[:n]
	if n > 0 {
		banner = sanitize(string(raw))
		for _, name := range []string{"ssh", "ftp", "smtp", "mysql", "pop3", "imap", "postgres", "mongo", "http"} {
			probe := protoProbes[name]
			s, v := probe.extract(raw)
			if s != "" {
				return s, v, banner
			}
		}
	}

	if !active {
		return "", "", banner
	}

	portProbes := portToProbes(port)
	for _, name := range portProbes {
		probe, ok := protoProbes[name]
		if !ok || probe.send == nil {
			continue
		}
		conn.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
		conn.Write(probe.send)
		conn.SetReadDeadline(time.Now().Add(800 * time.Millisecond))
		n, _ = conn.Read(buf)
		if n > 0 {
			s, v := probe.extract(buf[:n])
			if s != "" {
				if banner == "" {
					banner = sanitize(string(buf[:n]))
				}
				return s, v, banner
			}
		}
	}

	conn.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
	conn.Write([]byte("HEAD / HTTP/1.0\r\nHost: " + ip + "\r\n\r\n"))
	conn.SetReadDeadline(time.Now().Add(800 * time.Millisecond))
	n, _ = conn.Read(buf)
	if n > 0 {
		b := sanitize(string(buf[:n]))
		if banner == "" {
			banner = b
		}
		s, v := protoProbes["http"].extract(buf[:n])
		if s != "" {
			return s, v, banner
		}
		if strings.Contains(strings.ToLower(b), "http/") {
			return "http", "", banner
		}
	}
	return "", "", banner
}

func portToProbes(port int) []string {
	switch port {
	case 21:
		return []string{"ftp"}
	case 22, 2222:
		return []string{"ssh"}
	case 25, 465, 587:
		return []string{"smtp"}
	case 110, 995:
		return []string{"pop3"}
	case 143, 993:
		return []string{"imap"}
	case 3306:
		return []string{"mysql"}
	case 5432:
		return []string{"postgres"}
	case 6379:
		return []string{"redis", "redis-info"}
	case 27017:
		return []string{"mongo"}
	default:
		return []string{"redis", "smtp"}
	}
}

func probeServices(ip, serverName string, results []result, timeout time.Duration, grabTLSF bool, quiet bool) {
	if !quiet {
		fmt.Fprintf(os.Stderr, "  probing %d open ports for services...\n", len(results))
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 20)
	for i := range results {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int) {
			defer wg.Done()
			defer func() { <-sem }()
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, fmt.Sprint(results[idx].Port)), timeout)
			if err != nil {
				return
			}
			s, v, b := probePort(conn, results[idx].Port, ip, serverName, true)
			conn.Close()
			if s != "" {
				results[idx].Service = s
			}
			if v != "" {
				results[idx].Version = v
			}
			if b != "" {
				results[idx].Banner = b
			}

			if grabTLSF && isTLSPort(results[idx].Port) {
				results[idx].TLS = grabTLS(ip, results[idx].Port, serverName, timeout)
			}
		}(i)
	}
	wg.Wait()
}

func isTLSPort(p int) bool {
	switch p {
	case 443, 8443, 465, 993, 995, 990, 636, 989, 5061:
		return true
	}
	return false
}

// ---------------------------------------------------------------- connect scanner

func sanitize(s string) string {
	if len(s) > 400 {
		s = s[:400]
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r >= 0x20 && r < 0x7f {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

func connectScan(ip, serverName string, ports []int, timeout, jit time.Duration, rate, workers, maxConn int, probeMode int, grabTLSF bool, done *int64, abort chan struct{}) []result {
	if maxConn <= 0 {
		maxConn = workers
	}
	sem := make(chan struct{}, maxConn)
	var res []result
	var mu sync.Mutex
	var wg sync.WaitGroup
	ch := make(chan int, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range ch {
				sem <- struct{}{}
				conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, fmt.Sprint(p)), timeout)
				if err != nil {
					<-sem
					atomic.AddInt64(done, 1)
					continue
				}
				r := result{Port: p, Proto: "tcp", State: "open"}
				if probeMode > 0 {
					s, v, b := probePort(conn, p, ip, serverName, probeMode == 2)
					if s != "" {
						r.Service = s
					}
					if v != "" {
						r.Version = v
					}
					if b != "" {
						r.Banner = b
					}
				}
				conn.Close()
				<-sem
				if r.Service == "" {
					r.Service = svc[p]
				}
				if r.Service == "" {
					r.Service = "unknown"
				}

				if grabTLSF && isTLSPort(p) {
					r.TLS = grabTLS(ip, p, serverName, timeout)
				}

				mu.Lock()
				res = append(res, r)
				mu.Unlock()
				atomic.AddInt64(done, 1)
			}
		}()
	}

	minGap := time.Duration(0)
	if rate > 0 {
		minGap = time.Second / time.Duration(rate)
	}
loop:
	for _, p := range ports {
		t := time.Now()
		select {
		case <-abort:
			break loop
		case ch <- p:
		}
		if minGap > 0 {
			if d := time.Since(t); d < minGap {
				time.Sleep(minGap - d)
			}
		}
		jitter(jit)
	}
	close(ch)
	wg.Wait()
	return res
}

// ---------------------------------------------------------------- UDP scanner

func udpPayload(port int) []byte {
	switch port {
	case 53:
		return []byte{
			0xAA, 0xAA, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x07, 'v', 'e', 'r', 's', 'i', 'o', 'n',
			0x04, 'b', 'i', 'n', 'd', 0x00,
			0x00, 0x10, 0x00, 0x03,
		}
	case 123:
		b := make([]byte, 48)
		b[0] = 0x1b
		return b
	case 161, 162:
		return []byte{
			0x30, 0x26, 0x02, 0x01, 0x01, 0x04, 0x06, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63,
			0xa0, 0x19, 0x02, 0x04, 0x00, 0x00, 0x00, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00,
			0x30, 0x0b, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x05, 0x00,
		}
	case 137:
		return []byte{
			0x80, 0xf0, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x20, 0x43, 0x4b, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
			0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
			0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x00, 0x00, 0x21,
			0x00, 0x01,
		}
	case 500:
		b := make([]byte, 28)
		rand.Read(b[:8])
		b[17] = 0x20
		b[18] = 0x20
		b[19] = 0x08
		b[27] = 0x1c
		return b
	case 1900:
		return []byte("M-SEARCH * HTTP/1.1\r\nHost: 239.255.255.250:1900\r\nST: ssdp:all\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\n\r\n")
	default:
		return []byte{0x00}
	}
}

func udpScan(ip string, ports []int, timeout time.Duration, done *int64, abort chan struct{}) []result {
	var res []result
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 50)

	for _, p := range ports {
		select {
		case <-abort:
			goto udpDone
		default:
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(port int) {
			defer wg.Done()
			defer func() { <-sem }()
			conn, err := net.DialTimeout("udp", net.JoinHostPort(ip, fmt.Sprint(port)), timeout)
			if err != nil {
				atomic.AddInt64(done, 1)
				return
			}
			defer conn.Close()
			conn.Write(udpPayload(port))
			conn.SetReadDeadline(time.Now().Add(timeout))
			buf := make([]byte, 1024)
			n, err := conn.Read(buf)
			if err != nil {
				if strings.Contains(err.Error(), "connection refused") {
					atomic.AddInt64(done, 1)
					return
				}
				s := svc[port]
				if s == "" {
					s = "unknown"
				}
				mu.Lock()
				res = append(res, result{Port: port, Proto: "udp", State: "open|filtered", Service: s})
				mu.Unlock()
				atomic.AddInt64(done, 1)
				return
			}
			s := svc[port]
			banner := ""
			if n > 0 {
				banner = sanitize(string(buf[:n]))
				for _, name := range []string{"ssh", "ftp", "smtp", "mysql", "pop3", "imap", "http"} {
					probe := protoProbes[name]
					if sv, _ := probe.extract(buf[:n]); sv != "" {
						s = sv
						break
					}
				}
			}
			if s == "" {
				s = "unknown"
			}
			mu.Lock()
			res = append(res, result{Port: port, Proto: "udp", State: "open", Service: s, Banner: banner})
			mu.Unlock()
			atomic.AddInt64(done, 1)
		}(p)
	}
udpDone:
	wg.Wait()
	return res
}

// ---------------------------------------------------------------- port parsing

func parsePorts(spec string) ([]int, error) {
	seen := make(map[int]bool)
	var ports []int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if idx := strings.Index(part, "-"); idx > 0 {
			startStr := strings.TrimSpace(part[:idx])
			endStr := strings.TrimSpace(part[idx+1:])
			if startStr == "" || endStr == "" {
				return nil, fmt.Errorf("invalid port range %q: expected start-end (e.g. 80-90)", part)
			}
			s, err := strconv.Atoi(startStr)
			if err != nil {
				return nil, fmt.Errorf("invalid port: %s", startStr)
			}
			e, err := strconv.Atoi(endStr)
			if err != nil {
				return nil, fmt.Errorf("invalid port: %s", endStr)
			}
			if s > e || s < 1 || e > 65535 {
				return nil, fmt.Errorf("invalid range: %s", part)
			}
			for p := s; p <= e; p++ {
				if !seen[p] {
					seen[p] = true
					ports = append(ports, p)
				}
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("invalid port: %s", part)
			}
			if !seen[p] {
				seen[p] = true
				ports = append(ports, p)
			}
		}
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("no valid ports in spec")
	}
	return ports, nil
}

// ---------------------------------------------------------------- evasion

func shuffle(ports []int) {
	mrand.Shuffle(len(ports), func(i, j int) { ports[i], ports[j] = ports[j], ports[i] })
}

func jitter(max time.Duration) {
	if max <= 0 {
		return
	}
	time.Sleep(time.Duration(mrand.Int63n(int64(max))))
}

// ---------------------------------------------------------------- anti-forensics

func wipeString(s *string) {
	n := len(*s)
	if n == 0 {
		return
	}
	p := unsafe.StringData(*s)
	b := unsafe.Slice(p, n)
	for i := range b {
		b[i] = 0
	}
	*s = ""
}

func wipeResult(r *result) {
	wipeString(&r.Banner)
	wipeString(&r.Version)
	r.Service = ""
	if r.TLS != nil {
		wipeString(&r.TLS.CN)
		wipeString(&r.TLS.Issuer)
		wipeString(&r.TLS.Expiry)
		for i := range r.TLS.SANs {
			wipeString(&r.TLS.SANs[i])
		}
		r.TLS.SANs = nil
		r.TLS.Cipher = ""
		r.TLS.Version = ""
		r.TLS = nil
	}
}

func selfDelete() {
	path, err := os.Executable()
	if err != nil {
		return
	}
	os.Remove(path)
}

func maskProcess() {
	maskProcessImpl()
}

// ---------------------------------------------------------------- calibrate

func calibrate(host string) time.Duration {
	for _, p := range []string{"443", "80", "22"} {
		t0 := time.Now()
		c, err := net.DialTimeout("tcp", net.JoinHostPort(host, p), 2*time.Second)
		if err == nil {
			c.Close()
			rtt := time.Since(t0) * 3
			if rtt < 250*time.Millisecond {
				rtt = 250 * time.Millisecond
			}
			return rtt
		}
	}
	return 800 * time.Millisecond
}

// ---------------------------------------------------------------- output formatting

func formatCSV(host, ip string, results []result) {
	fmt.Println("host,port,proto,state,service,version,banner,tls_version,tls_cn")
	for _, r := range results {
		b := strings.ReplaceAll(r.Banner, ",", ";")
		b = strings.ReplaceAll(b, "\n", " ")
		tlsV, tlsCN := "", ""
		if r.TLS != nil {
			tlsV = r.TLS.Version
			tlsCN = r.TLS.CN
		}
		fmt.Printf("%s,%d,%s,%s,%s,%s,%s,%s,%s\n", ip, r.Port, r.Proto, r.State, r.Service, r.Version, b, tlsV, tlsCN)
	}
}

// truncate shortens s to at most n runes, appending an ellipsis when cut.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 1 {
		return s[:n]
	}
	return s[:n-1] + "…"
}

func formatGrep(host, ip, osGuess string, elapsed time.Duration, results []result) {
	fmt.Printf("# scan %s\n", time.Now().Format("2006-01-02 15:04"))
	var parts []string
	for _, r := range results {
		ver := r.Version
		if ver != "" {
			ver = " " + ver
		}
		parts = append(parts, fmt.Sprintf("%d/%s/%s//%s%s//%s/", r.Port, r.State, r.Proto, r.Service, ver, r.Banner))
	}
	line := fmt.Sprintf("Host: %s (%s)\tPorts: %s", host, ip, strings.Join(parts, ", "))
	if osGuess != "" {
		line += "\tOS: " + osGuess
	}
	fmt.Println(line)
	fmt.Printf("# elapsed: %v, %d open\n", elapsed.Round(time.Millisecond), len(results))
}

// ---------------------------------------------------------------- main

// burnRequested is set once -burn is parsed so that finish() can honor it on
// every exit path. A plain `defer selfDelete()` inside main would never run:
// os.Exit terminates the process without executing deferred calls.
var burnRequested bool

// finish performs requested cleanup (self-delete) and exits with code. It
// replaces bare os.Exit calls so -burn reliably removes the binary.
func finish(code int) {
	if burnRequested {
		selfDelete()
	}
	os.Exit(code)
}

func die(msg string) {
	fmt.Fprintln(os.Stderr, "  "+msg)
	finish(1)
}

func main() {
	maskProcess()
	// deep-copy os.Args off stack before maskCmdline overwrites argv memory
	{
		args := make([]string, len(os.Args))
		for i, a := range os.Args {
			args[i] = string([]byte(a))
		}
		os.Args = args
	}

	host := flag.String("h", "", "target host or IP")
	portSpec := flag.String("p", "", "port list: 22,80,443,8080-8090")
	topN := flag.Int("top", 0, "scan top N most common ports")
	start := flag.Int("s", 1, "start port (legacy, prefer -p)")
	end := flag.Int("e", 1024, "end port (legacy, prefer -p)")
	timeout := flag.Duration("t", 0, "timeout (0 = auto-calibrate)")
	workers := flag.Int("w", 200, "workers (connect mode)")
	maxConn := flag.Int("c", 0, "max concurrent dials (connect mode, 0 = -w)")
	passive := flag.Bool("b", false, "passive banner grab")
	serviceV := flag.Bool("sV", false, "active service detection")
	synF := flag.Bool("syn", false, "SYN half-open scan (requires root)")
	osDetect := flag.Bool("O", false, "OS guess from SYN-ACK TTL/window (requires -syn)")
	udpF := flag.Bool("sU", false, "UDP scan")
	jitMax := flag.Duration("jitter", 0, "max random delay between probes")
	rateF := flag.Int("rate", 0, "max probes/sec (0 = unlimited)")
	noShuf := flag.Bool("no-shuffle", false, "sequential port order")
	jsonOut := flag.Bool("json", false, "JSON output (unified AI schema)")
	csvOut := flag.Bool("csv", false, "CSV output")
	grepOut := flag.Bool("grep", false, "greppable output")
	tlsF := flag.Bool("tls", false, "grab TLS cert info on SSL ports")
	ttlF := flag.Int("ttl", 64, "IP TTL for SYN packets")
	srcPort := flag.Int("sport", 0, "source port for SYN scan (0 = random ephemeral)")
	burn := flag.Bool("burn", false, "delete binary after execution")
	flag.Parse()
	maskCmdline()
	burnRequested = *burn

	if *host == "" {
		fmt.Fprintln(os.Stderr, "usage: ashscan -h <host> [options]")
		flag.PrintDefaults()
		finish(1)
	}
	if *workers < 1 {
		die("workers must be >= 1")
	}

	var tcpPorts, udpPorts []int
	if *portSpec != "" {
		p, err := parsePorts(*portSpec)
		if err != nil {
			die(err.Error())
		}
		tcpPorts = append([]int{}, p...)
		udpPorts = append([]int{}, p...)
	} else if *topN > 0 {
		n := *topN
		if n > len(topTCP) {
			n = len(topTCP)
		}
		tcpPorts = append([]int{}, topTCP[:n]...)
		n = *topN
		if n > len(topUDP) {
			n = len(topUDP)
		}
		udpPorts = append([]int{}, topUDP[:n]...)
	} else {
		if *start < 1 || *end > 65535 {
			die("ports must be 1-65535")
		}
		if *start > *end {
			die("start port must be <= end port")
		}
		for p := *start; p <= *end; p++ {
			tcpPorts = append(tcpPorts, p)
		}
		udpPorts = append([]int{}, topUDP...)
	}

	if !*noShuf {
		shuffle(tcpPorts)
		shuffle(udpPorts)
	}

	startedAt := time.Now()

	target := *host
	if ips, err := net.LookupHost(*host); err == nil && len(ips) > 0 {
		target = ips[0]
	}

	to := *timeout
	quiet := *jsonOut || *csvOut || *grepOut
	if to == 0 {
		to = calibrate(target)
		if !quiet {
			fmt.Fprintf(os.Stderr, "  timeout: %v (calibrated)\n", to.Round(time.Millisecond))
		}
	}

	totalTCP := int64(len(tcpPorts))
	totalUDP := int64(0)
	if *udpF {
		totalUDP = int64(len(udpPorts))
	}
	total := totalTCP + totalUDP
	var done int64

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, os.Interrupt)
	abort := make(chan struct{})
	go func() {
		<-sig
		close(abort)
		<-sig
		fmt.Fprintf(os.Stderr, "\n")
		finish(1)
	}()

	scanDone := make(chan struct{})
	var progressWg sync.WaitGroup
	if !quiet {
		progressWg.Add(1)
		go func() {
			defer progressWg.Done()
			tk := time.NewTicker(400 * time.Millisecond)
			defer tk.Stop()
			for {
				select {
				case <-tk.C:
					d := atomic.LoadInt64(&done)
					fmt.Fprintf(os.Stderr, "\r\033[K  %d/%d (%.0f%%)", d, total, float64(d)/float64(total)*100)
				case <-scanDone:
					fmt.Fprintf(os.Stderr, "\r\033[K")
					return
				case <-abort:
					fmt.Fprintf(os.Stderr, "\r\033[K")
					return
				}
			}
		}()
	}

	mode := "connect"
	var tcpRes []result
	var osG string
	t0 := time.Now()

	probeMode := 0
	if *serviceV {
		probeMode = 2
	} else if *passive {
		probeMode = 1
	}

	if *synF {
		mode = "syn"
		dstIP := net.ParseIP(target)
		if dstIP == nil {
			die("cannot resolve " + *host)
		}
		if dstIP.To4() == nil {
			die("SYN scan requires IPv4; " + *host + " resolves to IPv6")
		}
		var hint *osHint
		tcpRes, hint = synScan(dstIP, tcpPorts, to, *jitMax, *rateF, *ttlF, *srcPort, *osDetect, &done, abort)
		if tcpRes == nil {
			fmt.Fprintln(os.Stderr, "  SYN failed, falling back to connect")
			mode = "connect"
			done = 0
			tcpRes = connectScan(target, *host, tcpPorts, to, *jitMax, *rateF, *workers, *maxConn, probeMode, *tlsF, &done, abort)
		} else if (probeMode > 0 || *tlsF) && len(tcpRes) > 0 {
			probeServices(target, *host, tcpRes, to, *tlsF, quiet)
		}
		if hint != nil {
			osG = hint.Guess()
		}
	} else {
		tcpRes = connectScan(target, *host, tcpPorts, to, *jitMax, *rateF, *workers, *maxConn, probeMode, *tlsF, &done, abort)
	}

	var udpRes []result
	if *udpF {
		if !quiet {
			fmt.Fprintf(os.Stderr, "\r\033[K  UDP scan: %d ports...\n", len(udpPorts))
		}
		udpRes = udpScan(target, udpPorts, to, &done, abort)
	}

	elapsed := time.Since(t0)
	close(scanDone)
	progressWg.Wait()

	all := append(tcpRes, udpRes...)
	sort.Slice(all, func(i, j int) bool {
		if all[i].Proto != all[j].Proto {
			return all[i].Proto < all[j].Proto
		}
		return all[i].Port < all[j].Port
	})
	if all == nil {
		all = []result{}
	}

	if *jsonOut {
		finishedAt := time.Now()
		var findings []unifiedFinding
		for _, r := range all {
			findings = append(findings, resultToFinding(r, *host))
		}
		if findings == nil {
			findings = []unifiedFinding{}
		}
		rep := unifiedReport{
			Tool:       "ashscan",
			Target:     *host,
			StartedAt:  startedAt.UTC().Format(time.RFC3339),
			FinishedAt: finishedAt.UTC().Format(time.RFC3339),
			Findings:   findings,
			Stats: unifiedStats{
				DurationMs:   elapsed.Milliseconds(),
				RequestsMade: int(total),
				Errors:       0,
			},
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(rep)
	} else if *csvOut {
		formatCSV(*host, target, all)
	} else if *grepOut {
		formatGrep(*host, target, osG, elapsed, all)
	} else {
		hdr := *host
		if target != *host {
			hdr += " (" + target + ")"
		}
		fmt.Printf("\n  %s — %d ports in %v [%s]\n", hdr, total, elapsed.Round(time.Millisecond), mode)
		if osG != "" {
			fmt.Printf("  OS guess: %s\n", osG)
		}
		fmt.Println()

		if len(all) == 0 {
			fmt.Println("  no open ports")
		} else {
			for _, r := range all {
				state := ""
				if r.State != "open" {
					state = " (" + r.State + ")"
				}
				ver := ""
				if r.Version != "" {
					ver = " " + r.Version
				}
				line := fmt.Sprintf("  %5d/%-4s %-14s%s%s", r.Port, r.Proto, r.Service, ver, state)
				if r.TLS != nil {
					line += fmt.Sprintf("  [%s %s]", r.TLS.Version, r.TLS.CN)
				}
				if r.Banner != "" {
					line += "  " + truncate(r.Banner, 72)
				}
				fmt.Println(line)
			}
			fmt.Printf("\n  %d open\n\n", len(all))
		}
	}

	exitCode := 0
	if len(all) > 0 {
		exitCode = 1
	}

	for i := range all {
		wipeResult(&all[i])
	}
	all = nil
	runtime.GC()
	finish(exitCode)
}

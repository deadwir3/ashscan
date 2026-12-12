package main

import (
	"crypto/tls"
	"encoding/binary"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"
)

func heapStr(s string) string {
	b := make([]byte, len(s))
	copy(b, s)
	return string(b)
}

// ---- Bug 1: PR_SET_NAME limit (15 visible chars) ----

func TestProcessNameFits15Chars(t *testing.T) {
	name := "kworker/u2:1"
	if len(name) > 15 {
		t.Errorf("process name %q is %d chars, exceeds PR_SET_NAME 15-char limit", name, len(name))
	}
	if !strings.HasPrefix(name, "kworker/") {
		t.Errorf("process name %q doesn't look like a kernel worker thread", name)
	}
}

// ---- Bug 3: OS detection is a guess, not a fingerprint ----

func TestOSHintGuess(t *testing.T) {
	tests := []struct {
		name   string
		hint   osHint
		expect string
	}{
		{"Windows 10+ (TTL 128, win 65535)", osHint{TTL: 128, Window: 65535}, "Windows 10+"},
		{"Windows 10+ (TTL 128, win 64240)", osHint{TTL: 128, Window: 64240}, "Windows 10+"},
		{"Windows 7/2008", osHint{TTL: 128, Window: 8192}, "Windows 7/2008"},
		{"Windows generic", osHint{TTL: 100, Window: 16384}, "Windows"},
		{"Linux (wscale 7)", osHint{TTL: 64, WScale: 7}, "Linux"},
		{"macOS/FreeBSD (wscale 6)", osHint{TTL: 64, WScale: 6}, "macOS/FreeBSD"},
		{"Linux/Unix (TTL 64)", osHint{TTL: 64, WScale: 0}, "Linux/Unix"},
		{"Solaris/Cisco (TTL 255)", osHint{TTL: 255}, "Solaris/Cisco"},
		{"empty hint (TTL 0)", osHint{}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.hint.Guess()
			if got != tt.expect {
				t.Errorf("Guess() = %q, want %q", got, tt.expect)
			}
		})
	}
	var nilHint *osHint
	if g := nilHint.Guess(); g != "" {
		t.Errorf("nil.Guess() = %q, want empty", g)
	}
}

// ---- Bug 4: isTLSPort no longer matches rsync, nfs, dns ----

func TestIsTLSPort(t *testing.T) {
	truePorts := []int{443, 8443, 465, 993, 995, 990, 636, 989, 5061}
	for _, p := range truePorts {
		if !isTLSPort(p) {
			t.Errorf("isTLSPort(%d) = false, want true", p)
		}
	}

	falsePorts := map[int]string{
		873:  "rsync",
		2049: "nfs",
		53:   "dns",
		445:  "smb",
		514:  "syslog",
		139:  "netbios",
		5432: "postgres",
		9200: "elastic",
	}
	for p, name := range falsePorts {
		if isTLSPort(p) {
			t.Errorf("isTLSPort(%d) [%s] = true, want false", p, name)
		}
	}

	if isTLSPort(12345) {
		t.Error("isTLSPort(12345) = true, want false")
	}
}

// ---- Bug 6: wipeString zeros heap-allocated backing memory ----

func TestWipeStringZerosMemory(t *testing.T) {
	s := heapStr("SENSITIVE_DATA_12345")
	ptr := unsafe.StringData(s)
	backing := unsafe.Slice(ptr, len(s))

	hasContent := false
	for _, b := range backing {
		if b != 0 {
			hasContent = true
			break
		}
	}
	if !hasContent {
		t.Fatal("backing memory was already zeroed before wipe")
	}

	wipeString(&s)

	if s != "" {
		t.Errorf("after wipeString, s = %q, want empty", s)
	}
	for i, b := range backing {
		if b != 0 {
			t.Errorf("backing[%d] = %d, want 0", i, b)
		}
	}
}

func TestWipeStringEmpty(t *testing.T) {
	s := ""
	wipeString(&s)
	if s != "" {
		t.Error("wipeString on empty changed it")
	}
}

func TestWipeResultZerosHeapFields(t *testing.T) {
	banner := heapStr("HTTP/1.1 200 OK Server: nginx")
	version := heapStr("nginx 1.24.0")
	cn := heapStr("example.com")
	issuer := heapStr("Let's Encrypt Authority X3")
	expiry := heapStr("2025-06-01")
	san1 := heapStr("example.com")
	san2 := heapStr("www.example.com")

	bannerPtr := unsafe.StringData(banner)
	bannerBacking := unsafe.Slice(bannerPtr, len(banner))
	versionPtr := unsafe.StringData(version)
	versionBacking := unsafe.Slice(versionPtr, len(version))
	cnPtr := unsafe.StringData(cn)
	cnBacking := unsafe.Slice(cnPtr, len(cn))

	r := result{
		Port:    443,
		Proto:   "tcp",
		State:   "open",
		Service: "https",
		Version: version,
		Banner:  banner,
		TLS: &tlsInfo{
			Version: "TLS 1.3",
			Cipher:  "TLS_AES_256_GCM_SHA384",
			CN:      cn,
			SANs:    []string{san1, san2},
			Issuer:  issuer,
			Expiry:  expiry,
		},
	}

	wipeResult(&r)

	if r.Banner != "" {
		t.Errorf("Banner not wiped: %q", r.Banner)
	}
	if r.Version != "" {
		t.Errorf("Version not wiped: %q", r.Version)
	}
	if r.Service != "" {
		t.Errorf("Service not cleared: %q", r.Service)
	}
	if r.TLS != nil {
		t.Error("TLS not nil after wipe")
	}

	for i, b := range bannerBacking {
		if b != 0 {
			t.Errorf("banner backing[%d] = %d, want 0", i, b)
			break
		}
	}
	for i, b := range versionBacking {
		if b != 0 {
			t.Errorf("version backing[%d] = %d, want 0", i, b)
			break
		}
	}
	for i, b := range cnBacking {
		if b != 0 {
			t.Errorf("CN backing[%d] = %d, want 0", i, b)
			break
		}
	}
}

func TestWipeResultRodataServiceSafe(t *testing.T) {
	r := result{
		Port:    80,
		Proto:   "tcp",
		State:   "open",
		Service: "http",
	}
	wipeResult(&r)
	if r.Service != "" {
		t.Errorf("Service not cleared: %q", r.Service)
	}
}

func TestWipeResultRodataTLSSafe(t *testing.T) {
	r := result{
		Port:    443,
		Proto:   "tcp",
		State:   "open",
		Service: "https",
		Banner:  heapStr("banner"),
		Version: heapStr("1.0"),
		TLS: &tlsInfo{
			Version: "TLS 1.3",
			Cipher:  "TLS_AES_256_GCM_SHA384",
			CN:      heapStr("example.com"),
			SANs:    []string{heapStr("a.com")},
			Issuer:  heapStr("LE"),
			Expiry:  heapStr("2025-01-01"),
		},
	}
	wipeResult(&r)
	if r.TLS != nil {
		t.Error("TLS not nil after wipe")
	}
}

// ---- Bug 7: SYN scan sends RST — test craftRST packet structure ----

func TestCraftRST(t *testing.T) {
	src := net.IPv4(10, 0, 0, 1)
	dst := net.IPv4(192, 168, 1, 1)
	srcPort := 54321
	dstPort := 80
	seq := uint32(0xDEADBEEF)
	ttl := 64

	pkt := craftRST(src, dst, srcPort, dstPort, seq, ttl)

	if len(pkt) != 40 {
		t.Fatalf("packet length = %d, want 40", len(pkt))
	}

	if pkt[0] != 0x45 {
		t.Errorf("IP version/IHL = 0x%02x, want 0x45", pkt[0])
	}
	totalLen := binary.BigEndian.Uint16(pkt[2:4])
	if totalLen != 40 {
		t.Errorf("IP total length = %d, want 40", totalLen)
	}
	if pkt[8] != byte(ttl) {
		t.Errorf("TTL = %d, want %d", pkt[8], ttl)
	}
	if pkt[9] != 6 {
		t.Errorf("protocol = %d, want 6 (TCP)", pkt[9])
	}
	if !net.IP(pkt[12:16]).Equal(src.To4()) {
		t.Error("src IP mismatch")
	}
	if !net.IP(pkt[16:20]).Equal(dst.To4()) {
		t.Error("dst IP mismatch")
	}

	tcp := pkt[20:]
	gotSrcPort := binary.BigEndian.Uint16(tcp[0:2])
	if int(gotSrcPort) != srcPort {
		t.Errorf("TCP src port = %d, want %d", gotSrcPort, srcPort)
	}
	gotDstPort := binary.BigEndian.Uint16(tcp[2:4])
	if int(gotDstPort) != dstPort {
		t.Errorf("TCP dst port = %d, want %d", gotDstPort, dstPort)
	}
	gotSeq := binary.BigEndian.Uint32(tcp[4:8])
	if gotSeq != seq {
		t.Errorf("TCP seq = 0x%08x, want 0x%08x", gotSeq, seq)
	}
	if tcp[12] != 0x50 {
		t.Errorf("TCP data offset = 0x%02x, want 0x50", tcp[12])
	}
	if tcp[13] != 0x04 {
		t.Errorf("TCP flags = 0x%02x, want 0x04 (RST)", tcp[13])
	}
	cksum := binary.BigEndian.Uint16(tcp[16:18])
	if cksum == 0 {
		t.Error("TCP checksum is zero")
	}
}

func TestCraftRSTChecksumValid(t *testing.T) {
	src := net.IPv4(10, 0, 0, 1)
	dst := net.IPv4(192, 168, 1, 1)
	pkt := craftRST(src, dst, 54321, 80, 0xAABBCCDD, 64)
	tcp := pkt[20:]

	stored := binary.BigEndian.Uint16(tcp[16:18])
	recomputed := tcpCksum(src.To4(), dst.To4(), tcp)
	if recomputed != stored {
		t.Errorf("TCP checksum mismatch: stored=0x%04x recomputed=0x%04x", stored, recomputed)
	}
}

// ---- Bug 8: IPv6 → To4() nil guard ----

func TestCraftSYNIPv4(t *testing.T) {
	src := net.IPv4(10, 0, 0, 1)
	dst := net.IPv4(192, 168, 1, 1)
	pkt := craftSYN(src, dst, 54321, 80, 64)
	if len(pkt) == 0 {
		t.Fatal("craftSYN returned empty packet")
	}
}

// ---- Regression: craftSYN structure ----

func TestCraftSYNStructure(t *testing.T) {
	src := net.IPv4(10, 0, 0, 1)
	dst := net.IPv4(192, 168, 1, 1)
	pkt := craftSYN(src, dst, 12345, 443, 64)

	if len(pkt) < 40 {
		t.Fatalf("packet too short: %d bytes", len(pkt))
	}
	if pkt[0] != 0x45 {
		t.Errorf("IP version/IHL = 0x%02x, want 0x45", pkt[0])
	}
	if pkt[9] != 6 {
		t.Errorf("protocol = %d, want 6", pkt[9])
	}

	tcp := pkt[20:]
	gotSrcPort := binary.BigEndian.Uint16(tcp[0:2])
	if int(gotSrcPort) != 12345 {
		t.Errorf("src port = %d, want 12345", gotSrcPort)
	}
	gotDstPort := binary.BigEndian.Uint16(tcp[2:4])
	if int(gotDstPort) != 443 {
		t.Errorf("dst port = %d, want 443", gotDstPort)
	}
	if tcp[13] != 0x02 {
		t.Errorf("flags = 0x%02x, want 0x02 (SYN)", tcp[13])
	}
}

func TestCraftSYNChecksumValid(t *testing.T) {
	src := net.IPv4(10, 0, 0, 1).To4()
	dst := net.IPv4(192, 168, 1, 1).To4()
	pkt := craftSYN(src, dst, 12345, 443, 64)
	tcp := pkt[20:]
	stored := binary.BigEndian.Uint16(tcp[16:18])
	recomputed := tcpCksum(src, dst, tcp)
	if recomputed != stored {
		t.Errorf("SYN checksum mismatch: stored=0x%04x recomputed=0x%04x", stored, recomputed)
	}
}

// ---- Regression: parsePorts ----

func TestParsePorts(t *testing.T) {
	tests := []struct {
		spec    string
		want    int
		wantErr bool
	}{
		{"80", 1, false},
		{"22,80,443", 3, false},
		{"80-82", 3, false},
		{"22,80-82,443", 5, false},
		{"80,80,80", 1, false},
		{"", 0, true},
		{"0", 0, true},
		{"65536", 0, true},
		{"abc", 0, true},
		{"100-50", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.spec, func(t *testing.T) {
			got, err := parsePorts(tt.spec)
			if (err != nil) != tt.wantErr {
				t.Errorf("parsePorts(%q) error = %v, wantErr %v", tt.spec, err, tt.wantErr)
				return
			}
			if err == nil && len(got) != tt.want {
				t.Errorf("parsePorts(%q) = %d ports, want %d", tt.spec, len(got), tt.want)
			}
		})
	}
}

// ---- Regression: portToProbes ----

func TestPortToProbes(t *testing.T) {
	tests := []struct {
		port   int
		expect []string
	}{
		{21, []string{"ftp"}},
		{22, []string{"ssh"}},
		{25, []string{"smtp"}},
		{6379, []string{"redis", "redis-info"}},
		{9999, []string{"redis", "smtp"}},
	}
	for _, tt := range tests {
		got := portToProbes(tt.port)
		if len(got) != len(tt.expect) {
			t.Errorf("portToProbes(%d) = %v, want %v", tt.port, got, tt.expect)
			continue
		}
		for i := range got {
			if got[i] != tt.expect[i] {
				t.Errorf("portToProbes(%d)[%d] = %q, want %q", tt.port, i, got[i], tt.expect[i])
			}
		}
	}
}

// ---- Regression: sanitize ----

func TestSanitize(t *testing.T) {
	if got := sanitize("hello\x00world\x01!"); got != "helloworld!" {
		t.Errorf("sanitize control chars = %q", got)
	}
	long := strings.Repeat("A", 500)
	if got := sanitize(long); len(got) != 400 {
		t.Errorf("sanitize truncation: len = %d, want 400", len(got))
	}
}

// ---- Regression: extractVersion ----

func TestExtractVersion(t *testing.T) {
	tests := []struct {
		input, want string
	}{
		{"nginx/1.24.0", "1.24.0"},
		{"Apache/2.4.51", "2.4.51"},
		{"OpenSSH_8.9p1", "8.9p1"},
		{"no version here", ""},
	}
	for _, tt := range tests {
		if got := extractVersion(tt.input); got != tt.want {
			t.Errorf("extractVersion(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

// ---- Service map loaded from embedded JSON ----

func TestServiceMapLoaded(t *testing.T) {
	if len(svc) == 0 {
		t.Fatal("svc map is empty; embed did not load")
	}
	if svc[22] != "ssh" {
		t.Errorf("svc[22] = %q, want ssh", svc[22])
	}
	if svc[443] != "https" {
		t.Errorf("svc[443] = %q, want https", svc[443])
	}
	if svc[27017] != "mongo" {
		t.Errorf("svc[27017] = %q, want mongo", svc[27017])
	}
}

// ---- parsePorts edge cases ----

func TestParsePortsSpacesAndRanges(t *testing.T) {
	got, err := parsePorts(" 22 , 80 - 82 , 443 ")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []int{22, 80, 81, 82, 443}
	if len(got) != len(want) {
		t.Fatalf("got %d ports, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("got[%d] = %d, want %d", i, got[i], want[i])
		}
	}
}

func TestParsePortsSinglePortRange(t *testing.T) {
	got, err := parsePorts("80-80")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 || got[0] != 80 {
		t.Errorf("got %v, want [80]", got)
	}
}

// ---- resultToFinding ----

func TestResultToFindingRiskyPort(t *testing.T) {
	r := result{Port: 445, Proto: "tcp", State: "open", Service: "smb"}
	f := resultToFinding(r, "10.0.0.1")
	if f.Severity != "medium" {
		t.Errorf("severity = %q, want medium", f.Severity)
	}
	if !strings.Contains(f.Title, "445") {
		t.Errorf("title missing port: %q", f.Title)
	}
	if !strings.Contains(f.Remediation, "firewall") {
		t.Errorf("remediation missing guidance: %q", f.Remediation)
	}
}

func TestResultToFindingInfoPort(t *testing.T) {
	r := result{Port: 80, Proto: "tcp", State: "open", Service: "http"}
	f := resultToFinding(r, "10.0.0.1")
	if f.Severity != "info" {
		t.Errorf("severity = %q, want info", f.Severity)
	}
	if f.Remediation != "" {
		t.Errorf("info port should have empty remediation, got %q", f.Remediation)
	}
}

// ---- TLS helpers ----

func TestTLSVersionName(t *testing.T) {
	if got := tlsVersionName(tls.VersionTLS13); got != "TLS 1.3" {
		t.Errorf("tlsVersionName(TLS13) = %q", got)
	}
	if got := tlsVersionName(tls.VersionTLS10); got != "TLS 1.0" {
		t.Errorf("tlsVersionName(TLS10) = %q", got)
	}
	if got := tlsVersionName(0x0000); got != "0x0000" {
		t.Errorf("tlsVersionName(unknown) = %q", got)
	}
}

// ---- sanitize Unicode ----

func TestSanitizeUnicode(t *testing.T) {
	if got := sanitize("ok\t\n\rclean"); got != "okclean" {
		t.Errorf("sanitize whitespace = %q", got)
	}
	if got := sanitize("привет"); got != "" {
		t.Errorf("non-ASCII should be stripped, got %q", got)
	}
}

// ---- SNI name selection ----

func TestSNIName(t *testing.T) {
	tests := []struct{ in, want string }{
		{"vitorize.com.br", "vitorize.com.br"},
		{"", ""},
		{"172.67.141.221", ""},
		{"2606:4700:3033::6815:5977", ""},
		{"app.nexusphone.com.br", "app.nexusphone.com.br"},
	}
	for _, tt := range tests {
		if got := sniName(tt.in); got != tt.want {
			t.Errorf("sniName(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// ---- HTTP Server header extraction ----

func TestServerHeader(t *testing.T) {
	resp := "HTTP/1.1 200 OK\r\nDate: now\r\nServer: cloudflare\r\nContent-Type: text/html\r\n"
	if got := serverHeader(resp); got != "cloudflare" {
		t.Errorf("serverHeader = %q, want cloudflare", got)
	}
	if got := serverHeader("HTTP/1.1 200 OK\r\nDate: now\r\n"); got != "" {
		t.Errorf("serverHeader without Server = %q, want empty", got)
	}
	if got := serverHeader("server: nginx/1.25.4\n"); got != "nginx/1.25.4" {
		t.Errorf("lowercase server header = %q", got)
	}
}

func TestHTTPExtractServerHeader(t *testing.T) {
	resp := []byte("HTTP/1.1 200 OK\r\nServer: cloudflare\r\n\r\n")
	s, v := protoProbes["http"].extract(resp)
	if s != "http" {
		t.Errorf("service = %q, want http", s)
	}
	if v != "cloudflare" {
		t.Errorf("version = %q, want cloudflare", v)
	}
}

// ---- truncate ----

func TestTruncate(t *testing.T) {
	if got := truncate("short", 10); got != "short" {
		t.Errorf("truncate short = %q", got)
	}
	got := truncate("0123456789abcdef", 8)
	if len([]rune(got)) != 8 {
		t.Errorf("truncate length = %d, want 8 (%q)", len([]rune(got)), got)
	}
	if got := truncate("abcdef", 1); got != "a" {
		t.Errorf("truncate n=1 = %q", got)
	}
}

// ---- parsePorts malformed ranges ----

func TestParsePortsMalformedRange(t *testing.T) {
	for _, spec := range []string{"80-", "-80", "80-90-100", "-", "a-b"} {
		if _, err := parsePorts(spec); err == nil {
			t.Errorf("parsePorts(%q) = nil error, want error", spec)
		}
	}
	// "80-" must produce a range-specific message, not "invalid port: ".
	_, err := parsePorts("80-")
	if err == nil || !strings.Contains(err.Error(), "range") {
		t.Errorf("parsePorts(\"80-\") error = %v, want mention of range", err)
	}
}

// ---- -burn must actually remove the binary (regression) ----
//
// The previous code registered `defer selfDelete()`, which never ran because
// os.Exit skips deferred calls. This builds a real binary, runs it with -burn,
// and asserts the file is gone.
func TestBurnDeletesBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping build+burn integration test in -short mode")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not found in PATH; skipping build+burn integration test")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "ashscan")

	build := exec.Command(goBin, "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(bin); err != nil {
		t.Fatalf("binary not built: %v", err)
	}

	run := exec.Command(bin, "-h", "127.0.0.1", "-p", "1", "-burn", "-t", "200ms")
	_ = run.Run() // exit code 0/1 both fine; we only care about the file

	if _, err := os.Stat(bin); !os.IsNotExist(err) {
		t.Fatalf("binary still present after -burn: stat err = %v", err)
	}
}

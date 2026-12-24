package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testName = "fixture.example.invalid"

// opt appends one OPT record to a query and counts it in ARCOUNT.
func opt(req []byte, size uint16, version byte, do bool, rdata []byte) []byte {
	out := append([]byte{}, req...)
	binary.BigEndian.PutUint16(out[10:12], binary.BigEndian.Uint16(out[10:12])+1)
	flags := byte(0)
	if do {
		flags = 0x80
	}
	out = append(out, 0, 0, 41, byte(size>>8), byte(size), 0, version, flags, 0,
		byte(len(rdata)>>8), byte(len(rdata)))
	return append(out, rdata...)
}

func classQuery(name string, qtype, class uint16) []byte {
	req := buildQuery(name, qtype)
	binary.BigEndian.PutUint16(req[len(req)-2:], class)
	return req
}

func withFlags(req []byte, hi byte) []byte {
	req[2] = hi
	return req
}

type want struct {
	rcode  byte
	aa     bool
	an, ar int
}

func TestAnswerKinds(t *testing.T) {
	long := buildQuery(testName, qtypeA)
	two := append(buildQuery(testName, qtypeA), buildQuery("other."+testName, 28)[12:]...)
	two[5] = 2
	noQuestion := append([]byte{}, long[:12]...)
	noQuestion[5] = 0
	pointer := append(append([]byte{}, long[:12]...), 0xc0, 0x0c, 0, 1, 0, 1)
	edns := func(req []byte) []byte { return opt(req, 1232, 0, false, nil) }

	cases := map[string]struct {
		req  []byte
		want want
	}{
		"A":                    {long, want{0, true, 1, 0}},
		"A edns":               {edns(long), want{0, true, 1, 1}},
		"ANY":                  {buildQuery(testName, 255), want{0, true, 1, 0}},
		"AAAA":                 {buildQuery(testName, 28), want{0, true, 0, 0}},
		"AAAA edns":            {edns(buildQuery(testName, 28)), want{0, true, 0, 1}},
		"TXT":                  {buildQuery(testName, 16), want{0, true, 0, 0}},
		"TXT edns":             {edns(buildQuery(testName, 16)), want{0, true, 0, 1}},
		"MX":                   {buildQuery(testName, 15), want{0, true, 0, 0}},
		"unknown type":         {buildQuery(testName, 65280), want{0, true, 0, 0}},
		"short name TXT":       {buildQuery("a", 16), want{0, true, 0, 0}},
		"CH A":                 {classQuery(testName, qtypeA, 3), want{0, false, 0, 0}},
		"unknown class":        {classQuery(testName, qtypeA, 999), want{0, false, 0, 0}},
		"class ANY edns":       {edns(classQuery(testName, qtypeA, 255)), want{0, false, 0, 1}},
		"server name":          {classQuery("version.bind", 16, 3), want{rcodeRefused, false, 0, 0}},
		"two questions":        {two, want{rcodeRefused, false, 0, 0}},
		"no question":          {noQuestion, want{rcodeRefused, false, 0, 0}},
		"pointer as name":      {pointer, want{rcodeRefused, false, 0, 0}},
		"opcode STATUS":        {withFlags(buildQuery(testName, qtypeA), 0x11), want{rcodeNotImp, false, 0, 0}},
		"short name A":         {buildQuery("a", qtypeA), want{rcodeRefused, false, 0, 0}},
		"root A edns over cap": {edns(buildQuery("", qtypeA)), want{rcodeRefused, false, 0, 1}},
		"two OPT":              {edns(edns(long)), want{0, true, 1, 1}},
		"OPT announced only":   {withAR(long, 1), want{0, true, 1, 0}},
		"trailing bytes":       {append(append([]byte{}, long...), "junkjunk"...), want{0, true, 1, 0}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			resp := buildCappedResponse(c.req)
			if resp == nil {
				t.Fatal("no reply")
			}
			if len(resp) > responseCap(len(c.req)) {
				t.Fatalf("reply %d bytes for %d exceeds the cap", len(resp), len(c.req))
			}
			got := want{resp[3] & 0x0f, resp[2]&0x04 != 0,
				int(binary.BigEndian.Uint16(resp[6:8])), int(binary.BigEndian.Uint16(resp[10:12]))}
			if got != c.want {
				t.Fatalf("got %+v, want %+v", got, c.want)
			}
			if resp[3]&0x80 != 0 {
				t.Fatal("RA set")
			}
			if qd := int(binary.BigEndian.Uint16(resp[4:6])); qd > 0 {
				_, end, ok := readQuestions(c.req)
				if !ok || !bytes.HasPrefix(resp[12:], c.req[12:end]) {
					t.Fatal("question not echoed")
				}
			}
		})
	}
}

func withAR(req []byte, n uint16) []byte {
	out := append([]byte{}, req...)
	binary.BigEndian.PutUint16(out[10:12], n)
	return out
}

func TestUnreadableDatagramsGetNoReply(t *testing.T) {
	long := buildQuery(testName, qtypeA)
	for name, req := range map[string][]byte{
		"11 bytes":          long[:11],
		"header only":       long[:12],
		"truncated name":    long[:16],
		"no qtype":          long[:len(long)-4],
		"reserved label":    append(append([]byte{}, long[:12]...), 0x40, 'a', 0, 0, 1, 0, 1),
		"second missing":    withQD(long, 2),
		"too many":          withQD(long, maxQuestions+1),
		"itself a response": withFlags(buildQuery(testName, qtypeA), 0x81),
	} {
		if resp := buildCappedResponse(req); resp != nil {
			t.Errorf("%s: got a reply %x", name, resp)
		}
	}
}

func withQD(req []byte, n uint16) []byte {
	out := append([]byte{}, req...)
	binary.BigEndian.PutUint16(out[4:6], n)
	return out
}

func option(code uint16, value string) []byte {
	return append([]byte{byte(code >> 8), byte(code), 0, byte(len(value))}, value...)
}

func TestEDNSProfile(t *testing.T) {
	q := buildQuery(testName, qtypeA)
	_, end, _ := readQuestions(q)
	a := append(option(10, "SECRETCK"), option(8, "\x00\x01\x18\x00SUB")...)
	b := append(option(8, "\x00\x01\x18\x00SUB"), option(10, "SECRETCK")...)

	got := parseEDNS(opt(q, 4096, 0, true, a), end).fields()
	if got.Profile != "v0 do=1 size=1233-4096 opts=8,10" || got.EDNS != ednsPresent {
		t.Fatalf("profile = %+v", got)
	}
	if other := parseEDNS(opt(q, 4000, 0, true, b), end).fields(); other.Profile != got.Profile {
		t.Fatalf("option order changes the profile: %q and %q", other.Profile, got.Profile)
	}
	line, _ := json.Marshal(event{ednsFields: got})
	for _, leak := range []string{"SECRETCK", "SUB"} {
		if strings.Contains(string(line), leak) {
			t.Fatalf("option value %q in the event: %s", leak, line)
		}
	}
	// Version 0 and DO=0 must be present, not dropped as zero values.
	line, _ = json.Marshal(event{ednsFields: parseEDNS(opt(q, 512, 0, false, nil), end).fields()})
	for _, want := range []string{`"edns_version":0`, `"edns_do":false`, `"edns_udp_size":"0-512"`} {
		if !strings.Contains(string(line), want) {
			t.Fatalf("missing %s in %s", want, line)
		}
	}
	if s := parseEDNS(q, end).state; s != ednsAbsent {
		t.Fatalf("plain query: %s", s)
	}

	loop := append(withAR(q, 1), 0xc0, byte(len(q)), 0, 1, 0, 1, 0, 0, 0, 0, 0, 0)
	tooMany := bytes.Repeat(option(65001, ""), maxOptions+1)
	for name, req := range map[string][]byte{
		"announced only":   withAR(q, 1),
		"truncated record": opt(q, 1232, 0, false, a)[:len(q)+6],
		"truncated option": opt(q, 1232, 0, false, []byte{0, 10, 0, 8, 1}),
		"two OPT":          opt(opt(q, 1232, 0, false, nil), 1232, 0, false, nil),
		"too many options": opt(q, 1232, 0, false, tooMany),
		"too many records": withAR(q, maxRecords+1),
		"self pointer":     append(withAR(q, 2), loop[len(q):]...),
		"reserved label":   append(withAR(q, 1), 0x80, 0, 0),
	} {
		f := parseEDNS(req, end).fields()
		if f.EDNS != ednsMalformed || f.Profile != "" || f.Options != nil {
			t.Errorf("%s: %+v", name, f)
		}
	}
}

// The profile is observation only: whatever the OPT record says, the reply
// bytes are the same.
func TestReplyDoesNotDependOnProfile(t *testing.T) {
	for _, qtype := range []uint16{1, 28, 16, 255} {
		q := buildQuery(testName, qtype)
		base := buildCappedResponse(opt(q, 1232, 0, false, nil))
		for _, req := range [][]byte{
			opt(q, 512, 0, false, nil),
			opt(q, 4096, 1, true, nil),
			opt(q, 1232, 0, false, option(10, "ABCDEFGH")),
			opt(q, 1232, 0, false, append(option(8, "abcd"), option(12, "0000")...)),
		} {
			if got := buildCappedResponse(req); !bytes.Equal(got, base) {
				t.Fatalf("qtype %d: reply depends on the OPT content: %x / %x", qtype, got, base)
			}
		}
	}
}

// serve runs the real handler on a loopback socket.
func serve(t *testing.T) (*net.UDPConn, *logger, string) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	path := filepath.Join(t.TempDir(), "dns.json")
	log := newLogger(path)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			handlePacket(conn, addr, append([]byte{}, buf[:n]...), log, 53)
		}
	}()
	return conn, log, path
}

// Stock clients must understand the replies: dig where it is installed.
func TestStockDig(t *testing.T) {
	dig, err := exec.LookPath("dig")
	if err != nil {
		t.Skip("dig not installed")
	}
	conn, _, _ := serve(t)
	port := conn.LocalAddr().(*net.UDPAddr).Port
	run := func(args ...string) string {
		base := []string{"@127.0.0.1", "-p", strconv.Itoa(port), "+tries=1", "+timeout=2", "+norecurse", testName}
		out, err := exec.Command(dig, append(base, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("dig %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	for _, edns := range []string{"+edns=0", "+noedns"} {
		if out := run("A", edns); !strings.Contains(out, "status: NOERROR") || !strings.Contains(out, fakeAIP) {
			t.Errorf("A %s:\n%s", edns, out)
		}
		for _, qtype := range []string{"AAAA", "TXT"} {
			out := run(qtype, edns)
			if !strings.Contains(out, "status: NOERROR") || !strings.Contains(out, "ANSWER: 0") || strings.Contains(out, fakeAIP) {
				t.Errorf("%s %s:\n%s", qtype, edns, out)
			}
			if strings.Contains(out, "WARNING") || strings.Contains(out, "malformed") {
				t.Errorf("%s %s: dig complains:\n%s", qtype, edns, out)
			}
		}
	}
}

// A second client library (Go's own resolver) reads the same replies.
func TestGoResolver(t *testing.T) {
	conn, _, _ := serve(t)
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", conn.LocalAddr().String())
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := r.LookupIP(ctx, "ip4", testName+".")
	if err != nil || len(ips) != 1 || ips[0].String() != fakeAIP {
		t.Fatalf("A: %v %v", ips, err)
	}
	if ips, err := r.LookupIP(ctx, "ip6", testName+"."); err == nil {
		t.Fatalf("AAAA returned %v", ips)
	}
}

func FuzzRequest(f *testing.F) {
	q := buildQuery(testName, qtypeA)
	f.Add(q)
	f.Add(buildQuery("", 255))
	f.Add(opt(q, 1232, 0, true, option(10, "ABCDEFGH")))
	f.Add(opt(opt(q, 512, 1, false, nil), 512, 0, false, nil))
	f.Add(append(withAR(q, 1), 0xc0, byte(len(q)), 0, 41, 0, 0, 0, 0, 0, 0, 0, 0))
	f.Add(withQD(q, 3))
	f.Fuzz(func(t *testing.T, req []byte) {
		resp := buildCappedResponse(req)
		if resp != nil {
			if len(resp) < 12 || len(resp) > hardMaxBytes || float64(len(resp)) > float64(len(req))*ratioCap {
				t.Fatalf("reply %d bytes for %d", len(resp), len(req))
			}
		}
		if _, end, ok := readQuestions(req); ok {
			got := parseEDNS(req, end)
			if len(got.options) > maxOptions {
				t.Fatalf("%d options", len(got.options))
			}
			got.fields()
		}
		parseQuestion(req)
	})
}

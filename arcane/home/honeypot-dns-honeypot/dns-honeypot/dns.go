package main

// dns.go builds a DNS response for a raw query, with one rule this file
// exists to enforce: the response must never be usable as a UDP
// amplification vector (#238, #415). This sensor never contacts a real
// resolver at all (unlike T-Pot's ddospot, whose dns.py forwards every new
// query to a real upstream resolver and relays its real -- unbounded --
// response straight through; verified directly against ddospot's own
// source before deciding not to vendor it, see #415), so there is no
// upstream answer size to inherit in the first place. What this file adds
// on top of that is a second, independent belt-and-suspenders guarantee:
// even the small canned answer it constructs itself is capped in code, at
// a ratio far below anything that matters for real amplification abuse
// (see ratioCap below), not just "small in practice."

import (
	"encoding/binary"
	"strings"
)

const (
	// hardMaxBytes is the classic RFC 1035 non-EDNS UDP response ceiling.
	// Independent of ratioCap below -- either one alone would already
	// prevent amplification for realistically-sized queries; both are
	// enforced so neither has to be perfectly tuned on its own.
	hardMaxBytes = 512
	// ratioCap bounds the response to at most 1.5x the request's own byte
	// length -- far below any ratio that matters for real-world DDoS
	// amplification (historical DNS/NTP/memcached incidents abuse ratios
	// from ~28x into the tens of thousands; industry treats amplification
	// as a concern starting around 3x). 1.0 was considered and rejected:
	// this decoy's own reply always echoes the question verbatim (so the
	// question-echo portion of any response is exactly the request's own
	// remaining length after the 12-byte header) plus a fixed 16-byte
	// answer RR, so a 1.0 cap makes the answer mathematically unreachable
	// for every possible request (idealLen is always exactly reqLen+16,
	// which a 1.0 cap can never admit) -- safe, but a permanently
	// non-functional-looking decoy. 1.5 keeps the same "cannot realistically
	// amplify" guarantee while letting real-sized queries (roughly 32+
	// bytes, i.e. almost everything but the shortest single-letter names)
	// get an actual small answer instead of always falling back to REFUSED.
	ratioCap = 1.5

	rcodeNoError = 0
	rcodeNotImp  = 4
	rcodeRefused = 5
	qtypeA       = 1
	qtypeANY     = 255
	qclassIN     = 1
	qclassCH     = 3
	answerTTL    = 60
	fakeAIP      = "203.0.113.1" // TEST-NET-3 (RFC 5737): documentation range, never a routed real host.

	// maxQuestions and maxNameBytes bound the walk over a request.
	maxQuestions = 8
	maxNameBytes = 255

	// replyUDPSize is the payload size advertised in our own OPT record.
	replyUDPSize = 1232
	// Extended error codes (RFC 8914) sent with REFUSED to EDNS clients.
	edeNotReady    = 14
	edeInvalidData = 24
)

// responseCap returns the maximum number of bytes buildCappedResponse may
// return for a request of this length.
func responseCap(reqLen int) int {
	cap := int(float64(reqLen) * ratioCap)
	if cap > hardMaxBytes {
		cap = hardMaxBytes
	}
	return cap
}

// question is the first question of a request.
type question struct {
	// raw is the question's exact on-the-wire bytes (name + qtype + qclass),
	// echoed back verbatim rather than re-encoded -- simplest way to
	// guarantee the echoed question is byte-identical to what was asked.
	raw    []byte
	qtype  uint16
	qclass uint16
	name   string // best-effort decoded
	// compressed marks a name that ends in a compression pointer. A real
	// query has nothing earlier to point at; the pointer is never followed.
	compressed bool
}

// readQuestion reads one question starting at offset i and returns the offset
// behind it. It never follows a compression pointer, so it cannot loop.
func readQuestion(req []byte, i int) (question, int, bool) {
	start := i
	var q question
	var name []byte
	for {
		if i >= len(req) {
			return question{}, 0, false
		}
		labelLen := int(req[i])
		if labelLen&0xc0 == 0xc0 {
			i += 2
			q.compressed = true
			break
		}
		if labelLen&0xc0 != 0 {
			return question{}, 0, false // reserved label type
		}
		i++
		if labelLen == 0 {
			break
		}
		if i+labelLen > len(req) || i+labelLen-start >= maxNameBytes {
			return question{}, 0, false
		}
		if len(name) > 0 {
			name = append(name, '.')
		}
		name = append(name, req[i:i+labelLen]...)
		i += labelLen
	}
	if i+4 > len(req) {
		return question{}, 0, false
	}
	q.qtype = binary.BigEndian.Uint16(req[i : i+2])
	q.qclass = binary.BigEndian.Uint16(req[i+2 : i+4])
	q.raw = req[start : i+4]
	q.name = string(name)
	return q, i + 4, true
}

// readQuestions walks the whole question section. It returns the first
// question and the offset behind the last one; ok is false when the section
// does not hold what the header announces.
func readQuestions(req []byte) (first question, end int, ok bool) {
	if len(req) < 12 {
		return question{}, 0, false
	}
	qdcount := int(binary.BigEndian.Uint16(req[4:6]))
	if qdcount > maxQuestions {
		return question{}, 0, false
	}
	end = 12
	for n := 0; n < qdcount; n++ {
		q, next, ok := readQuestion(req, end)
		if !ok {
			return question{}, 0, false
		}
		if n == 0 {
			first = q
		}
		end = next
	}
	return first, end, true
}

// parseQuestion returns the first question for logging. A request without a
// question, or with a name that cannot be read in place, has none.
func parseQuestion(req []byte) (question, bool) {
	q, _, ok := readQuestions(req)
	if !ok || q.raw == nil || q.compressed {
		return question{}, false
	}
	return q, true
}

// parseHeaderFlags extracts OPCODE and RD from a request's 12-byte header.
// Which opcode an attacker sends (0=QUERY is normal traffic; IQUERY/STATUS/
// NOTIFY/UPDATE are non-standard probes worth telling apart in logs) is
// logged alongside the question.
func parseHeaderFlags(req []byte) (opcode byte, rd bool, ok bool) {
	if len(req) < 12 {
		return 0, false, false
	}
	return (req[2] & 0x78) >> 3, req[2]&0x01 != 0, true
}

// buildCappedResponse constructs a reply to req and never returns a slice
// longer than responseCap(len(req)). The name has an IPv4 address and nothing
// else: other types get an empty answer. A nil return means "do not reply":
// input that is not a readable query.
func buildCappedResponse(req []byte) []byte {
	if len(req) < 12 || req[2]&0x80 != 0 {
		return nil // too short, or itself a response
	}
	q, end, ok := readQuestions(req)
	if !ok {
		return nil
	}
	qdcount := binary.BigEndian.Uint16(req[4:6])
	opcode := req[2] & 0x78
	rd := req[2] & 0x01
	cd := req[3] & 0x10
	echo := req[12:end]
	// Only the presence of an OPT record shapes the reply; nothing else in
	// the additional section does.
	hasOPT := parseEDNS(req, end).hasOPT

	build := func(flags, rcode byte, qd uint16, question, answer, opt []byte) []byte {
		h := make([]byte, 12, 12+len(question)+len(answer)+len(opt))
		copy(h[0:2], req[0:2])
		h[2] = 0x80 | opcode | flags | rd // QR=1, echo opcode and RD
		h[3] = cd | rcode&0x0f            // RA=0: this sensor never recurses
		binary.BigEndian.PutUint16(h[4:6], qd)
		if len(answer) > 0 {
			binary.BigEndian.PutUint16(h[6:8], 1)
		}
		if len(opt) > 0 {
			binary.BigEndian.PutUint16(h[10:12], 1)
		}
		h = append(h, question...)
		h = append(h, answer...)
		return append(h, opt...)
	}
	// opt returns our OPT record for an EDNS client, with an extended error
	// code when ede is not zero.
	opt := func(ede uint16) []byte {
		if !hasOPT {
			return nil
		}
		o := []byte{0, 0, 41, replyUDPSize >> 8, replyUDPSize & 0xff, 0, 0, 0, 0, 0, 0}
		if ede != 0 {
			o[10] = 6
			o = append(o, 0, 15, 0, 2, byte(ede>>8), byte(ede))
		}
		return o
	}
	const aa = 0x04

	var ideal []byte
	switch {
	case opcode != 0:
		ideal = build(0, rcodeNotImp, qdcount, echo, nil, nil)
	case qdcount == 0:
		ideal = build(0, rcodeRefused, 0, nil, nil, opt(edeInvalidData))
	case qdcount > 1 || q.compressed || q.qclass == qclassCH && isServerName(q.name):
		ideal = build(0, rcodeRefused, qdcount, echo, nil, opt(edeNotReady))
	case q.qclass == qclassIN && (q.qtype == qtypeA || q.qtype == qtypeANY):
		// Answer name is a compression pointer at offset 12, the question
		// echoed right after the header.
		answer := make([]byte, 16) // ptr(2) + type(2) + class(2) + ttl(4) + rdlength(2) + rdata(4)
		answer[0], answer[1] = 0xc0, 0x0c
		binary.BigEndian.PutUint16(answer[2:4], qtypeA)
		binary.BigEndian.PutUint16(answer[4:6], qclassIN)
		binary.BigEndian.PutUint32(answer[6:10], answerTTL)
		binary.BigEndian.PutUint16(answer[10:12], 4)
		copy(answer[12:16], ipv4Bytes(fakeAIP))
		ideal = build(aa, rcodeNoError, qdcount, echo, answer, opt(0))
	case q.qclass == qclassIN:
		// The name exists, it just has no data of this type.
		ideal = build(aa, rcodeNoError, qdcount, echo, nil, opt(0))
	default:
		ideal = build(0, rcodeNoError, qdcount, echo, nil, opt(0))
	}

	// The amplification limits come first: fall back to smaller replies until
	// one fits.
	capBytes := responseCap(len(req))
	for _, resp := range [][]byte{
		ideal,
		build(0, rcodeRefused, qdcount, echo, nil, opt(0)),
		build(0, rcodeRefused, qdcount, echo, nil, nil),
		build(0, rcodeRefused, 0, nil, nil, nil),
	} {
		if len(resp) <= capBytes {
			return resp
		}
	}
	return nil
}

// isServerName reports the CHAOS names a server answers about itself.
func isServerName(name string) bool {
	name = strings.ToLower(name)
	return strings.HasSuffix(name, ".bind") || strings.HasSuffix(name, ".server")
}

func ipv4Bytes(s string) []byte {
	b := make([]byte, 4)
	n, part := 0, 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '.' {
			b[n] = byte(part)
			n++
			part = 0
			continue
		}
		part = part*10 + int(s[i]-'0')
	}
	return b
}

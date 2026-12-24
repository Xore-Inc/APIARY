package main

// edns.go reads the EDNS(0) OPT record (RFC 6891) of a request as a
// low-cardinality profile of the sending DNS implementation (#4484). Option
// values (cookies, padding, client subnet) are never kept, only option codes.

import (
	"encoding/binary"
	"slices"
	"strconv"
	"strings"
)

const (
	typeOPT = 41
	// maxRecords and maxOptions bound the walk over an attacker's datagram.
	maxRecords = 16
	maxOptions = 32

	// ednsSchema versions the meaning of the edns_* event fields.
	ednsSchema = 1

	ednsAbsent    = "absent"
	ednsPresent   = "present"
	ednsMalformed = "malformed"
)

type ednsInfo struct {
	state   string
	hasOPT  bool // a complete OPT record was seen, even in a malformed section
	version int
	do      bool
	udpSize int
	options []int // sorted, without duplicates
}

// ednsFields is the event shape. Everything but the state and the schema is
// set only for a well-formed OPT record.
type ednsFields struct {
	EDNS    string `json:"edns,omitempty"`
	Schema  int    `json:"edns_schema,omitempty"`
	Version *int   `json:"edns_version,omitempty"`
	DO      *bool  `json:"edns_do,omitempty"`
	UDPSize string `json:"edns_udp_size,omitempty"`
	Options []int  `json:"edns_options,omitempty"`
	Profile string `json:"edns_profile,omitempty"`
}

// skipName returns the offset behind the name at i. A compression pointer
// ends the name and is not followed, so a looping pointer cannot loop here.
func skipName(req []byte, i int) (int, bool) {
	start := i
	for i < len(req) && i-start < maxNameBytes {
		l := int(req[i])
		switch {
		case l == 0:
			return i + 1, true
		case l&0xc0 == 0xc0:
			return i + 2, i+2 <= len(req)
		case l&0xc0 != 0:
			return 0, false
		}
		i += 1 + l
	}
	return 0, false
}

// parseEDNS walks the records behind the question section, which ends at off.
func parseEDNS(req []byte, off int) ednsInfo {
	info := ednsInfo{state: ednsAbsent}
	if len(req) < 12 {
		info.state = ednsMalformed
		return info
	}
	beforeAdditional := int(binary.BigEndian.Uint16(req[6:8])) + int(binary.BigEndian.Uint16(req[8:10]))
	total := beforeAdditional + int(binary.BigEndian.Uint16(req[10:12]))
	bad := func() ednsInfo {
		return ednsInfo{state: ednsMalformed, hasOPT: info.hasOPT}
	}
	for n := 0; n < total; n++ {
		if n >= maxRecords {
			return bad()
		}
		nameEnd, ok := skipName(req, off)
		if !ok || nameEnd+10 > len(req) {
			return bad()
		}
		rtype := binary.BigEndian.Uint16(req[nameEnd:])
		rdlen := int(binary.BigEndian.Uint16(req[nameEnd+8:]))
		rdata := nameEnd + 10
		if rdata+rdlen > len(req) {
			return bad()
		}
		if rtype == typeOPT {
			// One OPT, in the additional section, owned by the root.
			second := info.hasOPT
			info.hasOPT = true
			if second || n < beforeAdditional || nameEnd != off+1 {
				return bad()
			}
			info.state = ednsPresent
			info.udpSize = int(binary.BigEndian.Uint16(req[nameEnd+2:]))
			info.version = int(req[nameEnd+5])
			info.do = req[nameEnd+6]&0x80 != 0
			count := 0
			for i := rdata; i < rdata+rdlen; {
				if count++; count > maxOptions || i+4 > rdata+rdlen {
					return bad()
				}
				info.options = append(info.options, int(binary.BigEndian.Uint16(req[i:])))
				i += 4 + int(binary.BigEndian.Uint16(req[i+2:]))
				if i > rdata+rdlen {
					return bad()
				}
			}
			slices.Sort(info.options)
			info.options = slices.Compact(info.options)
		}
		off = rdata + rdlen
	}
	return info
}

// udpSizeBucket keeps the advertised payload size low-cardinality.
func udpSizeBucket(n int) string {
	switch {
	case n <= 512:
		return "0-512"
	case n <= 1232:
		return "513-1232"
	case n <= 4096:
		return "1233-4096"
	}
	return "4097+"
}

func (info ednsInfo) fields() ednsFields {
	f := ednsFields{EDNS: info.state, Schema: ednsSchema}
	if info.state != ednsPresent {
		return f
	}
	f.Version, f.DO = &info.version, &info.do
	f.UDPSize = udpSizeBucket(info.udpSize)
	f.Options = info.options
	codes := make([]string, len(info.options))
	for i, c := range info.options {
		codes[i] = strconv.Itoa(c)
	}
	do := "0"
	if info.do {
		do = "1"
	}
	f.Profile = "v" + strconv.Itoa(info.version) + " do=" + do + " size=" + f.UDPSize + " opts=" + strings.Join(codes, ",")
	return f
}

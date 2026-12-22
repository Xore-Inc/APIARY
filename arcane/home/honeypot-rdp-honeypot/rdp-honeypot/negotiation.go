package main

// The start of an RDP connection as a Windows server with Network Level
// Authentication answers it (MS-RDPBCGR 2.2.1.2, "Server X.224 Connection
// Confirm"): a client that offers CredSSP gets it selected and moves on to TLS,
// any other client is told that CredSSP is required.

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"time"
)

const (
	protocolHybrid   = 0x02
	hybridRequired   = 0x05 // HYBRID_REQUIRED_BY_SERVER
	negotiationReq   = 0x01
	negotiationRsp   = 0x02
	negotiationFail  = 0x03
	negotiationFlags = 0x1f // what Windows Server 2016 and later announce
)

// isConnectionRequest reports whether data starts with a TPKT header and an
// X.224 Connection Request. A Windows server closes on anything else without
// an answer.
func isConnectionRequest(data []byte) bool {
	return len(data) >= 11 && data[0] == 0x03 && data[1] == 0x00 && data[5]&0xf0 == 0xe0
}

// requestedProtocols returns the RDP_NEG_REQ bitmask; ok is false when the
// client sent none (an RDP client older than version 5.2).
func requestedProtocols(data []byte) (mask uint32, ok bool) {
	if len(data) < 19 {
		return 0, false
	}
	tail := data[len(data)-8:]
	if tail[0] != negotiationReq || binary.LittleEndian.Uint16(tail[2:4]) != 8 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(tail[4:8]), true
}

// connectionConfirm builds the server's answer. startTLS is true when the
// client is expected to continue with a TLS handshake.
func connectionConfirm(data []byte) (reply []byte, startTLS bool) {
	if !isConnectionRequest(data) {
		return nil, false
	}
	mask, ok := requestedProtocols(data)
	if !ok {
		return []byte{0x03, 0x00, 0x00, 0x0b, 0x06, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00}, false
	}
	reply = []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00}
	kind, flags, value := byte(negotiationFail), byte(0), uint32(hybridRequired)
	if mask&protocolHybrid != 0 {
		kind, flags, value = negotiationRsp, negotiationFlags, protocolHybrid
	}
	reply = append(reply, kind, flags, 0x08, 0x00)
	return binary.LittleEndian.AppendUint32(reply, value), kind == negotiationRsp
}

const hostAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

// defaultHostname has the form Windows Setup gives a machine: WIN- and eleven
// random characters.
func defaultHostname() string {
	name := make([]byte, 11)
	rand.Read(name)
	for i, b := range name {
		name[i] = hostAlphabet[int(b)%len(hostAlphabet)]
	}
	return "WIN-" + string(name)
}

// remoteDesktopCertificate is self-signed in the machine's own name, valid for
// six months, like the one the Remote Desktop service makes for itself.
func remoteDesktopCertificate(host string, now time.Time) (tls.Certificate, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     now.AddDate(0, 6, -1),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

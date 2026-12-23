// Package passive builds call records from copies of SIP messages. The switch
// or a capture agent sends each message to Falcon in HEP version 3 and never
// waits for an answer, so Falcon can not delay or drop a call from here.
package passive

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"time"
)

// Packet is one captured SIP message.
type Packet struct {
	Src, Dst netip.Addr
	// At is when Falcon got it. The capture host has its own clock, and a
	// wrong one would move calls out of the score window.
	At  time.Time
	Key []byte
	SIP []byte
}

var errHEP = errors.New("not a HEP3 SIP packet")

// HEP3 chunk types, vendor 0.
const (
	chunkSrc4    = 3
	chunkDst4    = 4
	chunkSrc6    = 5
	chunkDst6    = 6
	chunkProto   = 11
	chunkKey     = 14
	chunkPayload = 15
	protoSIP     = 1
)

// DecodeHEP reads one HEP3 packet. The payload is not copied.
func DecodeHEP(b []byte) (Packet, error) {
	var p Packet
	if len(b) < 6 || string(b[:4]) != "HEP3" {
		return p, errHEP
	}
	if n := int(binary.BigEndian.Uint16(b[4:])); n < 6 || n > len(b) {
		return p, errHEP
	} else {
		b = b[6:n]
	}
	proto := byte(protoSIP)
	for len(b) >= 6 {
		vendor, kind, n := binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:]), int(binary.BigEndian.Uint16(b[4:]))
		if n < 6 || n > len(b) {
			return p, errHEP
		}
		v := b[6:n]
		b = b[n:]
		if vendor != 0 {
			continue
		}
		switch kind {
		case chunkSrc4, chunkSrc6:
			p.Src, _ = netip.AddrFromSlice(v)
		case chunkDst4, chunkDst6:
			p.Dst, _ = netip.AddrFromSlice(v)
		case chunkProto:
			if len(v) == 1 {
				proto = v[0]
			}
		case chunkKey:
			p.Key = v
		case chunkPayload:
			p.SIP = v
		}
	}
	if proto != protoSIP || len(p.SIP) == 0 || !p.Src.IsValid() || !p.Dst.IsValid() {
		return p, errHEP
	}
	p.Src, p.Dst = p.Src.Unmap(), p.Dst.Unmap()
	return p, nil
}

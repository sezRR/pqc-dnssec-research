package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// packet holds the header fields the summary needs from one captured frame.
type packet struct {
	ts      int64 // capture time, Unix nanoseconds
	wireLen int   // original frame length, link-layer header included
	tcp     bool
	srcPort uint16
	dstPort uint16
	flags   uint8  // TCP flags
	seq     uint32 // TCP sequence number
	payload int    // transport payload bytes
}

const (
	tcpSYN = 0x02
)

// critical reports a packet whose loss delays the answer: any UDP datagram,
// and TCP segments that carry data or SYN. Pure ACKs and the FIN of the
// teardown are not critical; their loss is repaired without delaying the
// answer, and duplicate ACKs are normal, so they never count as
// retransmissions either.
func (p packet) critical() bool {
	return !p.tcp || p.payload > 0 || p.flags&tcpSYN != 0
}

// readPcap parses a classic libpcap file (as written by tcpdump -w) with
// Ethernet or Linux cooked link types. Frames that are not IPv4/IPv6 TCP or
// UDP, and non-first IP fragments, are skipped.
func readPcap(r io.Reader) ([]packet, error) {
	br := bufio.NewReader(r)
	var global [24]byte
	if _, err := io.ReadFull(br, global[:]); err != nil {
		return nil, fmt.Errorf("pcap header: %w", err)
	}
	var order binary.ByteOrder
	nanos := false
	switch m := binary.LittleEndian.Uint32(global[:4]); m {
	case 0xa1b2c3d4, 0xa1b23c4d:
		order, nanos = binary.LittleEndian, m == 0xa1b23c4d
	case 0xd4c3b2a1, 0x4d3cb2a1:
		order, nanos = binary.BigEndian, m == 0x4d3cb2a1
	default:
		return nil, errors.New("not a classic pcap file (pcapng is unsupported)")
	}
	linkType := order.Uint32(global[20:24]) & 0x0fffffff
	var packets []packet
	var record [16]byte
	for {
		if _, err := io.ReadFull(br, record[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return packets, nil
			}
			if errors.Is(err, io.ErrUnexpectedEOF) {
				return packets, nil // capture stopped mid-record
			}
			return nil, err
		}
		sec, frac := int64(order.Uint32(record[0:4])), int64(order.Uint32(record[4:8]))
		capLen, origLen := order.Uint32(record[8:12]), order.Uint32(record[12:16])
		if capLen > 1<<18 {
			return nil, fmt.Errorf("implausible record length %d", capLen)
		}
		data := make([]byte, capLen)
		if _, err := io.ReadFull(br, data); err != nil {
			return packets, nil
		}
		if !nanos {
			frac *= 1000
		}
		p, ok := parseFrame(linkType, data)
		if !ok {
			continue
		}
		p.ts, p.wireLen = sec*1e9+frac, int(origLen)
		packets = append(packets, p)
	}
}

func parseFrame(linkType uint32, b []byte) (packet, bool) {
	var etherType uint16
	switch linkType {
	case 1: // Ethernet
		if len(b) < 14 {
			return packet{}, false
		}
		etherType, b = binary.BigEndian.Uint16(b[12:14]), b[14:]
		for etherType == 0x8100 && len(b) >= 4 { // 802.1Q VLAN tags
			etherType, b = binary.BigEndian.Uint16(b[2:4]), b[4:]
		}
	case 113: // Linux cooked capture v1
		if len(b) < 16 {
			return packet{}, false
		}
		etherType, b = binary.BigEndian.Uint16(b[14:16]), b[16:]
	case 276: // Linux cooked capture v2
		if len(b) < 20 {
			return packet{}, false
		}
		etherType, b = binary.BigEndian.Uint16(b[0:2]), b[20:]
	default:
		return packet{}, false
	}
	var proto uint8
	var l4Len int
	switch etherType {
	case 0x0800:
		if len(b) < 20 || b[0]>>4 != 4 {
			return packet{}, false
		}
		ihl := int(b[0]&0x0f) * 4
		if binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 || len(b) < ihl {
			return packet{}, false // non-first fragment: no transport header
		}
		proto, l4Len, b = b[9], int(binary.BigEndian.Uint16(b[2:4]))-ihl, b[ihl:]
	case 0x86dd:
		if len(b) < 40 {
			return packet{}, false
		}
		proto, l4Len, b = b[6], int(binary.BigEndian.Uint16(b[4:6])), b[40:]
	default:
		return packet{}, false
	}
	var p packet
	switch proto {
	case 6:
		if len(b) < 14 {
			return packet{}, false
		}
		p.tcp = true
		p.seq, p.flags = binary.BigEndian.Uint32(b[4:8]), b[13]
		p.payload = l4Len - int(b[12]>>4)*4
	case 17:
		if len(b) < 8 {
			return packet{}, false
		}
		p.payload = int(binary.BigEndian.Uint16(b[4:6])) - 8
	default:
		return packet{}, false
	}
	p.srcPort, p.dstPort = binary.BigEndian.Uint16(b[0:2]), binary.BigEndian.Uint16(b[2:4])
	p.payload = max(p.payload, 0)
	return p, true
}

package main

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"
)

const serverPort = 1053

// frame builds an Ethernet/IPv4 frame with a TCP or UDP header.
func frame(tcp bool, src, dst uint16, seq uint32, flags uint8, payload int) []byte {
	l4 := 8
	if tcp {
		l4 = 20
	}
	b := make([]byte, 14+20+l4+payload)
	binary.BigEndian.PutUint16(b[12:], 0x0800)
	ip := b[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(20+l4+payload))
	ip[9] = 17
	t := ip[20:]
	binary.BigEndian.PutUint16(t[0:], src)
	binary.BigEndian.PutUint16(t[2:], dst)
	if tcp {
		ip[9] = 6
		binary.BigEndian.PutUint32(t[4:], seq)
		t[12] = 5 << 4
		t[13] = flags
	} else {
		binary.BigEndian.PutUint16(t[4:], uint16(8+payload))
	}
	return b
}

// pcapFile writes frames as a microsecond-resolution little-endian pcap,
// truncating each record to snap bytes like tcpdump -s.
func pcapFile(snap int, ts []int64, frames [][]byte) []byte {
	var buf bytes.Buffer
	le := binary.LittleEndian
	head := make([]byte, 24)
	le.PutUint32(head[0:], 0xa1b2c3d4)
	le.PutUint16(head[4:], 2)
	le.PutUint16(head[6:], 4)
	le.PutUint32(head[16:], uint32(snap))
	le.PutUint32(head[20:], 1)
	buf.Write(head)
	for i, f := range frames {
		data := f[:min(len(f), snap)]
		rec := make([]byte, 16)
		le.PutUint32(rec[0:], uint32(ts[i]/1e9))
		le.PutUint32(rec[4:], uint32(ts[i]%1e9/1e3))
		le.PutUint32(rec[8:], uint32(len(data)))
		le.PutUint32(rec[12:], uint32(len(f)))
		buf.Write(rec)
		buf.Write(data)
	}
	return buf.Bytes()
}

func TestReadPcapTruncatedFrames(t *testing.T) {
	frames := [][]byte{
		frame(false, 40000, serverPort, 0, 0, 60),
		frame(true, serverPort, 40001, 7, 0x18, 1448), // PSH|ACK with data
	}
	data := pcapFile(96, []int64{1_000_000_123_000, 1_000_000_456_000}, frames)
	packets, err := readPcap(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(packets) != 2 {
		t.Fatalf("got %d packets", len(packets))
	}
	udp, tcp := packets[0], packets[1]
	if udp.tcp || udp.srcPort != 40000 || udp.payload != 60 || udp.wireLen != len(frames[0]) || udp.ts != 1_000_000_123_000 {
		t.Fatalf("UDP packet parsed wrong: %+v", udp)
	}
	if !tcp.tcp || tcp.dstPort != 40001 || tcp.seq != 7 || tcp.payload != 1448 || !tcp.critical() {
		t.Fatalf("TCP packet parsed wrong: %+v", tcp)
	}
}

func TestAttributeCountsCriticalPacketsAndRetransmissions(t *testing.T) {
	// Query 1: UDP port 5000 truncated, then TCP port 6000. Query 2 reuses
	// UDP port 5000 later and gets a plain UDP answer.
	q1 := &query{id: 1, start: 100, end: 200, outcome: "ok", udpAttempts: 1, udpPorts: []int{5000}, tcpPort: 6000}
	q2 := &query{id: 2, start: 300, end: 400, outcome: "ok", udpAttempts: 1, udpPorts: []int{5000}}
	p := func(ts int64, tcp bool, src, dst uint16, seq uint32, flags uint8, payload int) packet {
		return packet{ts: ts, wireLen: 100, tcp: tcp, srcPort: src, dstPort: dst, seq: seq, flags: flags, payload: payload}
	}
	packets := []packet{
		p(50, false, 4999, serverPort, 0, 0, 30),          // warmup: before any query
		p(110, false, 5000, serverPort, 0, 0, 30),         // q1 UDP query
		p(120, false, serverPort, 5000, 0, 0, 30),         // q1 TC reply
		p(130, true, 6000, serverPort, 1, tcpSYN, 0),      // q1 SYN
		p(140, true, 6000, serverPort, 1, tcpSYN, 0),      // q1 SYN retransmitted
		p(150, true, serverPort, 6000, 9, tcpSYN|0x10, 0), // q1 SYN-ACK
		p(160, true, 6000, serverPort, 2, 0x10, 0),        // q1 pure ACK: not critical
		p(170, true, 6000, serverPort, 2, 0x18, 40),       // q1 TCP query
		p(180, true, serverPort, 6000, 10, 0x18, 1448),    // q1 answer segment 1
		p(190, true, serverPort, 6000, 1458, 0x18, 1000),  // q1 answer segment 2
		p(195, true, 6000, serverPort, 42, 0x11, 0),       // q1 FIN before end: not critical
		p(250, true, serverPort, 6000, 3844, 0x11, 0),     // q1 server FIN after the answer
		p(310, false, 5000, serverPort, 0, 0, 30),         // q2 query on the reused port
		p(320, false, serverPort, 5000, 0, 0, 200),        // q2 answer
		p(330, true, 7777, 80, 0, 0, 0),                   // unrelated traffic
	}
	unattributed := attribute([]*query{q1, q2}, packets, serverPort)
	if unattributed != 2 {
		t.Errorf("unattributed = %d, want 2", unattributed)
	}
	if q1.packets != 11 || q1.critical != 8 || q1.retransmissions != 1 || !q1.affected() {
		t.Errorf("q1: packets=%d critical=%d retrans=%d", q1.packets, q1.critical, q1.retransmissions)
	}
	if q2.packets != 2 || q2.critical != 2 || q2.retransmissions != 0 || q2.affected() {
		t.Errorf("q2: packets=%d critical=%d retrans=%d", q2.packets, q2.critical, q2.retransmissions)
	}
}

func TestPercentileNearestRank(t *testing.T) {
	values := []float64{5, 1, 4, 2, 3}
	for _, c := range []struct{ p, want float64 }{{50, 3}, {95, 5}, {1, 1}, {100, 5}} {
		if got := percentile(values, c.p); got != c.want {
			t.Errorf("p%g = %g, want %g", c.p, got, c.want)
		}
	}
	if !math.IsNaN(percentile(nil, 50)) {
		t.Error("percentile of no data must be NaN")
	}
}

func TestParseNetemCounters(t *testing.T) {
	s := parseNetem("qdisc netem 8005: root refcnt 2 limit 10000 delay 20ms loss 30%\n" +
		" Sent 69552 bytes 710 pkt (dropped 291, overlimits 0 requeues 0)\n")
	if !s.ok || s.sent != 710 || s.dropped != 291 || math.Abs(s.lossPct()-29.07) > 0.01 {
		t.Fatalf("parsed %+v, loss %.2f", s, s.lossPct())
	}
}

func TestPredictedLossFollowsEquation(t *testing.T) {
	r := row{LossPct: 1, BaselineCritical: 46}
	if got := r.PredictedPct(); math.Abs(got-37.0) > 0.1 { // the report's SPHINCS+ example
		t.Fatalf("P(46, 0.01) = %.2f %%, want ≈ 37 %%", got)
	}
}

func TestParsePingAverage(t *testing.T) {
	for text, want := range map[string]float64{
		"20 packets transmitted, 19 packets received, 5% packet loss\nround-trip min/avg/max = 50.174/58.369/63.360 ms\n": 58.369,
		"rtt min/avg/max/mdev = 0.029/0.165/0.259/0.05 ms\n":                                                              0.165,
	} {
		if got := parsePingAvg(text); got != want {
			t.Errorf("parsePingAvg = %v, want %v", got, want)
		}
	}
	if !math.IsNaN(parsePingAvg("100% packet loss")) {
		t.Error("no summary line must give NaN")
	}
}

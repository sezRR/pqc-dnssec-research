package client

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// startServer serves one A record on UDP and TCP. The first dropUDP UDP
// queries get no reply; with truncate set, every UDP reply has TC=1.
func startServer(t *testing.T, dropUDP int64, truncate bool) string {
	t.Helper()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp", tcp.Addr().String())
	if err != nil {
		tcp.Close()
		t.Fatal(err)
	}
	var udpSeen atomic.Int64
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		_, isUDP := w.RemoteAddr().(*net.UDPAddr)
		if isUDP && udpSeen.Add(1) <= dropUDP {
			return // simulate a lost query or response
		}
		m := new(dns.Msg)
		m.SetReply(r)
		if isUDP && truncate {
			m.Truncated = true
		} else {
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IPv4(192, 0, 2, 1),
			})
		}
		w.WriteMsg(m)
	})
	for _, server := range []*dns.Server{{Listener: tcp, Handler: handler}, {PacketConn: udp, Handler: handler}} {
		ready := make(chan struct{})
		server.NotifyStartedFunc = func() { close(ready) }
		go server.ActivateAndServe()
		t.Cleanup(func() { server.Shutdown() })
		<-ready
	}
	return tcp.Addr().String()
}

func question() *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion("www.example.", dns.TypeA)
	q.SetEdns0(1232, true)
	return q
}

var fast = Options{UDPTimeout: 100 * time.Millisecond, UDPTries: 3, TCPTimeout: time.Second}

func TestUDPRetryAfterTimeout(t *testing.T) {
	server := startServer(t, 1, false)
	r, err := ExchangeWith(context.Background(), server, question(), fast)
	if err != nil {
		t.Fatal(err)
	}
	if r.UDPAttempts != 2 || len(r.UDPPorts) != 2 || r.UsedTCP || r.TCPPort != 0 {
		t.Fatalf("unexpected trace: attempts=%d ports=%v tcp=%v/%d", r.UDPAttempts, r.UDPPorts, r.UsedTCP, r.TCPPort)
	}
	if r.UDPTime < fast.UDPTimeout {
		t.Fatalf("UDP time %v does not include the timed-out attempt", r.UDPTime)
	}
	if r.WireBytes == 0 || r.WireBytes != r.UDPBytes {
		t.Fatalf("wire bytes %d, UDP bytes %d", r.WireBytes, r.UDPBytes)
	}
}

func TestUDPGivesUpAfterTries(t *testing.T) {
	server := startServer(t, 100, false)
	r, err := ExchangeWith(context.Background(), server, question(), fast)
	if err == nil || !IsTimeout(err) {
		t.Fatalf("expected a timeout, got %v", err)
	}
	if r == nil || r.UDPAttempts != fast.UDPTries || len(r.UDPPorts) != fast.UDPTries {
		t.Fatalf("failed exchange must keep its trace: %+v", r)
	}
}

func TestTruncationFallsBackToTCP(t *testing.T) {
	server := startServer(t, 0, true)
	r, err := ExchangeWith(context.Background(), server, question(), fast)
	if err != nil {
		t.Fatal(err)
	}
	if !r.UsedTCP || r.TCPPort == 0 || r.UDPAttempts != 1 || r.Message.Truncated {
		t.Fatalf("unexpected trace: %+v", r)
	}
	if r.UDPBytes == 0 || r.WireBytes <= r.UDPBytes {
		t.Fatalf("TC reply %d bytes should be smaller than TCP answer %d bytes", r.UDPBytes, r.WireBytes)
	}
}

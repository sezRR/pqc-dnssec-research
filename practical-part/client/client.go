// Package client provides the demo's explicit DNS UDP-to-TCP fallback.
package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/miekg/dns"
)

type Result struct {
	Message   *dns.Msg
	UsedTCP   bool
	UDPBytes  int
	WireBytes int // DNS message only; excludes TCP's two-byte length prefix

	// Transport trace. ExchangeWith fills it even when the exchange fails.
	UDPAttempts int
	UDPTime     time.Duration // all UDP attempts, including timed-out ones
	TCPTime     time.Duration // TCP connect, query, and response
	UDPPorts    []int         // local port of each UDP attempt that got a socket
	TCPPort     int           // local port of the fallback connection; 0 if none
}

// Options control per-transport timeouts and UDP retransmission.
type Options struct {
	UDPTimeout time.Duration // per UDP attempt
	UDPTries   int           // UDP attempts before giving up; values < 1 mean 1
	TCPTimeout time.Duration // whole TCP fallback, including the handshake
}

// DefaultOptions is the demo's original behavior: one UDP try, 3 s timeouts.
var DefaultOptions = Options{UDPTimeout: 3 * time.Second, UDPTries: 1, TCPTimeout: 3 * time.Second}

// Exchange starts over UDP and retries the same question over TCP on TC=1.
// miekg/dns does not perform this fallback automatically.
func Exchange(ctx context.Context, server string, question *dns.Msg) (*Result, error) {
	result, err := ExchangeWith(ctx, server, question, DefaultOptions)
	if err != nil {
		return nil, err
	}
	return result, nil
}

// ExchangeWith is Exchange with explicit options. A UDP attempt that times out
// is retried from a fresh socket, as stub resolvers do; any other error ends
// the exchange. The returned Result is never nil: its trace fields describe
// what was attempted, so callers can record failed exchanges too.
func ExchangeWith(ctx context.Context, server string, question *dns.Msg, opts Options) (*Result, error) {
	result := new(Result)
	if question == nil || len(question.Question) != 1 {
		return result, errors.New("exactly one DNS question required")
	}
	tries := max(opts.UDPTries, 1)
	var (
		message *dns.Msg
		size    int
		err     error
	)
	start := time.Now()
	for result.UDPAttempts < tries {
		result.UDPAttempts++
		var port int
		message, size, port, err = exchangeWire(ctx, "udp", server, question, opts.UDPTimeout)
		if port != 0 {
			result.UDPPorts = append(result.UDPPorts, port)
		}
		if err == nil || !IsTimeout(err) || ctx.Err() != nil {
			break
		}
	}
	result.UDPTime = time.Since(start)
	if err != nil {
		return result, fmt.Errorf("UDP query: %w", err)
	}
	result.Message, result.UDPBytes = message, size
	if message.Truncated {
		result.UsedTCP = true
		start = time.Now()
		message, size, result.TCPPort, err = exchangeWire(ctx, "tcp", server, question, opts.TCPTimeout)
		result.TCPTime = time.Since(start)
		if err != nil {
			return result, fmt.Errorf("TCP fallback: %w", err)
		}
		result.Message = message
	}
	if message.Truncated || message.Rcode != dns.RcodeSuccess || !message.Response ||
		message.Id != question.Id || len(message.Question) != 1 ||
		message.Question[0] != question.Question[0] {
		return result, errors.New("incomplete, unsuccessful, or mismatched DNS response")
	}
	result.WireBytes = size
	return result, nil
}

// IsTimeout reports whether err comes from an expired deadline.
func IsTimeout(err error) bool {
	var netErr net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) ||
		(errors.As(err, &netErr) && netErr.Timeout())
}

// Read the payload before decoding: Msg.Unpack does not retain compression
// layout, so repacking it cannot accurately measure received wire bytes.
// The timeout bounds the whole exchange, including a TCP handshake. The
// returned port is the socket's local port, or 0 if no socket was opened.
func exchangeWire(ctx context.Context, network, server string, question *dns.Msg, timeout time.Duration) (*dns.Msg, int, int, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	transport := &dns.Client{Net: network, Timeout: timeout}
	conn, err := transport.DialContext(ctx, server)
	if err != nil {
		return nil, 0, 0, err
	}
	defer conn.Close()
	port := localPort(conn.LocalAddr())
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, 0, port, err
		}
	}
	if opt := question.IsEdns0(); opt != nil && opt.UDPSize() >= 512 {
		conn.UDPSize = opt.UDPSize()
	}
	if err := conn.WriteMsg(question); err != nil {
		return nil, 0, port, contextError(ctx, err)
	}
	for {
		wire, err := conn.ReadMsgHeader(nil) // excludes TCP's length prefix
		if err != nil {
			return nil, 0, port, contextError(ctx, err)
		}
		message := new(dns.Msg)
		if err := message.Unpack(wire); err != nil {
			return nil, 0, port, err
		}
		if message.Id != question.Id {
			if network == "udp" {
				continue // same behavior as dns.Client.ExchangeContext
			}
			return nil, 0, port, dns.ErrId
		}
		return message, len(wire), port, nil
	}
}

// contextError reports a deadline instead of the "use of closed connection"
// error that AfterFunc's Close produces when the context expires first.
func contextError(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("%w (%v)", ctxErr, err)
	}
	return err
}

func localPort(addr net.Addr) int {
	switch a := addr.(type) {
	case *net.UDPAddr:
		return a.Port
	case *net.TCPAddr:
		return a.Port
	}
	return 0
}

// RRSet extracts the requested data and exactly one covering RRSIG. The
// verifier never accepts a bare answer, even if a server supplies the AD bit.
func RRSet(message *dns.Msg, name string, typeCode uint16) ([]dns.RR, *dns.RRSIG, error) {
	var records []dns.RR
	var signature *dns.RRSIG
	for _, rr := range message.Answer {
		if dns.CanonicalName(rr.Header().Name) != dns.CanonicalName(name) || rr.Header().Class != dns.ClassINET {
			continue
		}
		if rr.Header().Rrtype == typeCode {
			records = append(records, rr)
		}
		if sig, ok := rr.(*dns.RRSIG); ok && sig.TypeCovered == typeCode {
			if signature != nil {
				return nil, nil, errors.New("multiple covering signatures are unsupported in this demo")
			}
			signature = sig
		}
	}
	if len(records) == 0 || signature == nil {
		return nil, nil, errors.New("answer lacks the requested RRset or its RRSIG")
	}
	return records, signature, nil
}

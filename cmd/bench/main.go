package main

import (
	"encoding/csv"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/miekg/dns"
)

func main() {
	algo := flag.String("algo", "ecdsa", "Signature algorithm label (ecdsa or mldsa44)")
	server := flag.String("server", "1.1.1.1:53", "Target DNS server IP:port")
	zone := flag.String("zone", "cloudflare.com.", "Target DNS zone to query")
	delay := flag.Int("delay", 0, "Simulated one-way delay in ms (for logging)")
	loss := flag.Float64("loss", 0.0, "Simulated packet loss % (for logging)")
	count := flag.Int("count", 20, "Number of queries to send")
	outFile := flag.String("out", "results/test.csv", "Output CSV file path")
	flag.Parse()

	if err := os.MkdirAll(filepath.Dir(*outFile), 0755); err != nil {
		log.Fatalf("Failed to create output directory: %v", err)
	}

	file, err := os.Create(*outFile)
	if err != nil {
		log.Fatalf("Failed to create CSV: %v", err)
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	defer writer.Flush()

	header := []string{
		"query_id", "algo", "transport", "delay_ms", "loss_pct",
		"qname", "qtype", "total_latency_ms", "udp_rtt_ms", "tcp_rtt_ms",
		"verify_ms", "udp_bytes", "tcp_bytes", "rcode", "verified",
		"tc_triggered", "used_tcp",
	}
	if err := writer.Write(header); err != nil {
		log.Fatalf("Failed to write header: %v", err)
	}

	udpClient := &dns.Client{Net: "udp", UDPSize: 1232, Timeout: 3 * time.Second}
	tcpClient := &dns.Client{Net: "tcp", Timeout: 5 * time.Second}

	for i := 1; i <= *count; i++ {
		qname, qtype := pickQuery(i, *zone)

		msg := new(dns.Msg)
		msg.SetQuestion(dns.Fqdn(qname), qtype)
		msg.SetEdns0(1232, true)

		totalStart := time.Now()

		udpResp, udpRTT, err := udpClient.Exchange(msg, *server)
		if err != nil {
			log.Printf("[Query %d] UDP error: %v", i, err)
			continue
		}

		udpBytes := udpResp.Len()
		tcTriggered := udpResp.Truncated
		usedTCP := false
		var tcpRTT time.Duration
		tcpBytes := 0
		finalResp := udpResp

		if tcTriggered {
			usedTCP = true
			tcpResp, rtt, tcpErr := tcpClient.Exchange(msg, *server)
			if tcpErr != nil {
				log.Printf("[Query %d] TCP fallback error: %v", i, tcpErr)
				continue
			}
			tcpRTT = rtt
			tcpBytes = tcpResp.Len()
			finalResp = tcpResp
		}

		verifyStart := time.Now()
		verified := hasRRSIG(finalResp)
		verifyDuration := time.Since(verifyStart)
		totalLatency := time.Since(totalStart)

		transport := "udp"
		if usedTCP {
			transport = "tcp_fallback"
		}

		row := []string{
			fmt.Sprintf("%d", i),
			*algo,
			transport,
			fmt.Sprintf("%d", *delay),
			fmt.Sprintf("%.2f", *loss),
			qname,
			dns.TypeToString[qtype],
			fmt.Sprintf("%.3f", float64(totalLatency.Microseconds())/1000.0),
			fmt.Sprintf("%.3f", float64(udpRTT.Microseconds())/1000.0),
			fmt.Sprintf("%.3f", float64(tcpRTT.Microseconds())/1000.0),
			fmt.Sprintf("%.3f", float64(verifyDuration.Microseconds())/1000.0),
			fmt.Sprintf("%d", udpBytes),
			fmt.Sprintf("%d", tcpBytes),
			dns.RcodeToString[finalResp.Rcode],
			fmt.Sprintf("%t", verified),
			fmt.Sprintf("%t", tcTriggered),
			fmt.Sprintf("%t", usedTCP),
		}
		if err := writer.Write(row); err != nil {
			log.Printf("Failed to write row %d: %v", i, err)
		}
	}

	fmt.Printf("Done! Saved %d queries to %s\n", *count, *outFile)
}

func pickQuery(i int, zone string) (string, uint16) {
	z := strings.TrimSuffix(zone, ".")
	mod := i % 20
	if mod < 14 {
		return fmt.Sprintf("www.%s.", z), dns.TypeA
	} else if mod < 17 {
		return fmt.Sprintf("%s.", z), dns.TypeDNSKEY
	}
	return fmt.Sprintf("nx-%d.%s.", i, z), dns.TypeA
}

func hasRRSIG(resp *dns.Msg) bool {
	for _, rr := range resp.Answer {
		if rr.Header().Rrtype == dns.TypeRRSIG {
			return true
		}
	}
	for _, rr := range resp.Ns {
		if rr.Header().Rrtype == dns.TypeRRSIG {
			return true
		}
	}
	return false
}
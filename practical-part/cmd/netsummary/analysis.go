package main

import (
	"cmp"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// query is one row of a cell's queries.csv, plus what the capture adds.
type query struct {
	id              int
	config, qtype   string
	start, end      int64
	outcome         string
	latencyMS       float64
	udpAttempts     int
	tcpFallback     bool
	udpBytes        int
	tcpBytes        int
	udpPorts        []int
	tcpPort         int
	packets         int // all captured packets of the query, teardown included
	wireBytes       int // their frame bytes
	critical        int // packets up to the answer that carry data or SYN
	retransmissions int // TCP data/SYN segments seen again up to the answer
}

// affected reports a query that needed more than the loss-free exchange:
// a UDP retry, a TCP retransmission before the answer, or a failure.
func (q *query) affected() bool {
	return q.outcome != "ok" || q.udpAttempts > 1 || q.retransmissions > 0
}

// benchMeta mirrors the fields of cmd/bench's -meta file used here.
type benchMeta struct {
	Config         string   `json:"config"`
	QTypes         []string `json:"qtypes"`
	Count          int      `json:"count"`
	Warmup         int      `json:"warmup"`
	DelayMS        float64  `json:"delay_ms"`
	LossPct        float64  `json:"loss_pct"`
	UDPSize        int      `json:"udp_size"`
	UDPTimeoutMS   float64  `json:"udp_timeout_ms"`
	UDPTries       int      `json:"udp_tries"`
	TCPTimeoutMS   float64  `json:"tcp_timeout_ms"`
	KeyAttempts    int      `json:"key_auth_attempts"`
	ClientUserNS   int64    `json:"client_cpu_user_ns"`
	ClientSystemNS int64    `json:"client_cpu_system_ns"`
}

// netemStats are the counters of one ifb0 netem qdisc.
type netemStats struct {
	sent, dropped int64
	ok            bool
}

func (s netemStats) lossPct() float64 {
	if !s.ok || s.sent+s.dropped == 0 {
		return math.NaN()
	}
	return 100 * float64(s.dropped) / float64(s.sent+s.dropped)
}

// cell is one (configuration, delay, loss) directory of a matrix run.
type cell struct {
	name         string
	meta         benchMeta
	queries      []*query
	captured     bool
	unattributed int
	serverCPUNS  int64 // CoreDNS CPU time during the cell; -1 if unknown
	serverRSSKB  int64
	pingAvgMS    float64    // ICMP round trip on the shaped path; NaN if unknown
	tcClient     netemStats // client ifb0: server-to-client direction
	tcServer     netemStats // server ifb0: client-to-server direction
}

func loadCell(dir string, serverPort uint16) (*cell, error) {
	c := &cell{name: filepath.Base(dir), serverCPUNS: -1, pingAvgMS: math.NaN()}
	data, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &c.meta); err != nil {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	if c.queries, err = readQueries(filepath.Join(dir, "queries.csv")); err != nil {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	if f, err := os.Open(filepath.Join(dir, "capture.pcap")); err == nil {
		packets, err := readPcap(f)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", dir, err)
		}
		c.captured = true
		c.unattributed = attribute(c.queries, packets, serverPort)
	}
	if text, err := os.ReadFile(filepath.Join(dir, "server-cpu.txt")); err == nil {
		var before, after int64
		if _, err := fmt.Sscan(string(text), &before, &after); err == nil && after >= before {
			c.serverCPUNS = after - before
		}
	}
	if text, err := os.ReadFile(filepath.Join(dir, "server-mem.txt")); err == nil {
		if m := regexp.MustCompile(`VmRSS:\s+(\d+)`).FindSubmatch(text); m != nil {
			c.serverRSSKB, _ = strconv.ParseInt(string(m[1]), 10, 64)
		}
	}
	if text, err := os.ReadFile(filepath.Join(dir, "ping.txt")); err == nil {
		c.pingAvgMS = parsePingAvg(string(text))
	}
	c.tcClient = readNetem(filepath.Join(dir, "tc-client.txt"))
	c.tcServer = readNetem(filepath.Join(dir, "tc-server.txt"))
	return c, nil
}

var pingSummary = regexp.MustCompile(`min/avg/max(?:/[a-z]+)? = [\d.]+/([\d.]+)/`)

// parsePingAvg returns the average round trip from ping -q output.
func parsePingAvg(text string) float64 {
	m := pingSummary.FindStringSubmatch(text)
	if m == nil {
		return math.NaN()
	}
	v, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return math.NaN()
	}
	return v
}

var netemCounters = regexp.MustCompile(`Sent \d+ bytes (\d+) pkt \(dropped (\d+)`)

func readNetem(path string) netemStats {
	text, err := os.ReadFile(path)
	if err != nil {
		return netemStats{}
	}
	return parseNetem(string(text))
}

func parseNetem(text string) netemStats {
	m := netemCounters.FindStringSubmatch(text)
	if m == nil {
		return netemStats{}
	}
	sent, _ := strconv.ParseInt(m[1], 10, 64)
	dropped, _ := strconv.ParseInt(m[2], 10, 64)
	return netemStats{sent: sent, dropped: dropped, ok: true}
}

func readQueries(path string) ([]*query, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	head, err := r.Read()
	if err != nil {
		return nil, err
	}
	col := map[string]int{}
	for i, name := range head {
		col[name] = i
	}
	for _, name := range []string{"query_id", "config", "qtype", "start_unix_ns", "end_unix_ns", "outcome",
		"latency_ms", "udp_attempts", "tcp_fallback", "udp_bytes", "tcp_bytes", "udp_ports", "tcp_port"} {
		if _, ok := col[name]; !ok {
			return nil, fmt.Errorf("missing column %q", name)
		}
	}
	var queries []*query
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		get := func(name string) string { return rec[col[name]] }
		atoi := func(name string) int { v, _ := strconv.Atoi(get(name)); return v }
		atoi64 := func(name string) int64 { v, _ := strconv.ParseInt(get(name), 10, 64); return v }
		q := &query{
			id: atoi("query_id"), config: get("config"), qtype: get("qtype"),
			start: atoi64("start_unix_ns"), end: atoi64("end_unix_ns"), outcome: get("outcome"),
			udpAttempts: atoi("udp_attempts"), tcpFallback: get("tcp_fallback") == "true",
			udpBytes: atoi("udp_bytes"), tcpBytes: atoi("tcp_bytes"), tcpPort: atoi("tcp_port"),
		}
		q.latencyMS, _ = strconv.ParseFloat(get("latency_ms"), 64)
		for p := range strings.SplitSeq(get("udp_ports"), ";") {
			if port, err := strconv.Atoi(p); err == nil {
				q.udpPorts = append(q.udpPorts, port)
			}
		}
		queries = append(queries, q)
	}
	return queries, nil
}

// attribute assigns each captured packet to the query that used its client
// port: the latest such query that had started when the packet was captured.
// Packets of the warmup and of the key authentication match no query and are
// returned as unattributed. Packets captured after a query's answer (TCP
// teardown, late duplicates) count toward its traffic but not its critical
// packets or retransmissions.
func attribute(queries []*query, packets []packet, serverPort uint16) (unattributed int) {
	type portKey struct {
		tcp  bool
		port int
	}
	byPort := map[portKey][]*query{} // each list is in start order
	for _, q := range queries {
		for _, port := range q.udpPorts {
			byPort[portKey{false, port}] = append(byPort[portKey{false, port}], q)
		}
		if q.tcpPort != 0 {
			byPort[portKey{true, q.tcpPort}] = append(byPort[portKey{true, q.tcpPort}], q)
		}
	}
	type segment struct {
		q        *query
		src, dst uint16
		seq      uint32
		payload  int
		flags    uint8
	}
	seen := map[segment]bool{}
	for _, p := range packets {
		port := p.srcPort
		switch {
		case p.srcPort == serverPort:
			port = p.dstPort
		case p.dstPort != serverPort:
			unattributed++
			continue
		}
		list := byPort[portKey{p.tcp, int(port)}]
		i := sort.Search(len(list), func(i int) bool { return list[i].start > p.ts }) - 1
		if i < 0 {
			unattributed++
			continue
		}
		q := list[i]
		q.packets++
		q.wireBytes += p.wireLen
		if p.ts > q.end || !p.critical() {
			continue
		}
		q.critical++
		if p.tcp {
			s := segment{q, p.srcPort, p.dstPort, p.seq, p.payload, p.flags & tcpSYN}
			if seen[s] {
				q.retransmissions++
			}
			seen[s] = true
		}
	}
	return unattributed
}

// row is the summary of one query type within one cell.
type row struct {
	Config, QType         string
	DelayMS, LossPct      float64
	N, OK                 int
	Timeouts, Errors      int
	VerifyFailures        int
	Fallbacks, UDPRetries int
	Retransmitted         int // queries with a TCP retransmission before the answer
	Affected              int
	P50, P95, P99, Mean   float64 // latency of successful queries, ms
	ModelK                int     // round trips of eq. (latency): 1 UDP, 3 TCP fallback
	UDPBytes, TCPBytes    float64 // medians over successful queries
	Packets, WireBytes    float64 // medians over successful queries; NaN without capture
	Critical              float64 // median critical packets
	BaselineCritical      float64 // median critical packets at 0 % loss, same delay
	ServerCPUusPerQuery   float64
	ClientCPUusPerQuery   float64
	ServerRSSKB           int64
	PingRTTMS             float64 // ICMP round trip on the shaped path
	LossC2S, LossS2C      float64 // netem-measured loss per direction, %
	Unattributed          int
}

func (r row) RTTMS() float64 { return 2 * r.DelayMS }

// PredictedPct is eq. (loss), P = 1 - (1 - p)^n, with n the loss-free
// number of critical packets and p the configured per-packet loss.
func (r row) PredictedPct() float64 {
	if math.IsNaN(r.BaselineCritical) {
		return math.NaN()
	}
	return 100 * (1 - math.Pow(1-r.LossPct/100, r.BaselineCritical))
}

func pct(count, n int) float64 {
	if n == 0 {
		return math.NaN()
	}
	return 100 * float64(count) / float64(n)
}

func summarize(cells []*cell) []row {
	var rows []row
	for _, c := range cells {
		byType := map[string][]*query{}
		for _, q := range c.queries {
			byType[q.qtype] = append(byType[q.qtype], q)
		}
		types := slices.Clone(c.meta.QTypes)
		for t := range byType {
			if !slices.Contains(types, t) {
				types = append(types, t)
			}
		}
		sent := c.meta.Count + c.meta.Warmup + c.meta.KeyAttempts
		for _, t := range types {
			qs := byType[t]
			if len(qs) == 0 {
				continue
			}
			r := row{
				Config: c.meta.Config, QType: t, DelayMS: c.meta.DelayMS, LossPct: c.meta.LossPct,
				N: len(qs), ServerCPUusPerQuery: math.NaN(), ServerRSSKB: c.serverRSSKB,
				ClientCPUusPerQuery: float64(c.meta.ClientUserNS+c.meta.ClientSystemNS) / 1e3 / float64(max(c.meta.Count, 1)),
				LossC2S:             c.tcServer.lossPct(), LossS2C: c.tcClient.lossPct(), PingRTTMS: c.pingAvgMS,
				BaselineCritical: math.NaN(), Unattributed: c.unattributed,
			}
			if c.serverCPUNS >= 0 && sent > 0 {
				r.ServerCPUusPerQuery = float64(c.serverCPUNS) / 1e3 / float64(sent)
			}
			var latency, udp, tcp, packets, wire, critical []float64
			for _, q := range qs {
				switch q.outcome {
				case "ok":
					r.OK++
				case "timeout":
					r.Timeouts++
				case "verify_fail":
					r.VerifyFailures++
				default:
					r.Errors++
				}
				if q.tcpFallback {
					r.Fallbacks++
				}
				if q.udpAttempts > 1 {
					r.UDPRetries++
				}
				if q.retransmissions > 0 {
					r.Retransmitted++
				}
				if q.affected() {
					r.Affected++
				}
				if q.outcome != "ok" {
					continue
				}
				latency = append(latency, q.latencyMS)
				udp = append(udp, float64(q.udpBytes))
				if q.tcpFallback {
					tcp = append(tcp, float64(q.tcpBytes))
				}
				if c.captured {
					packets = append(packets, float64(q.packets))
					wire = append(wire, float64(q.wireBytes))
					critical = append(critical, float64(q.critical))
				}
			}
			r.P50, r.P95, r.P99 = percentile(latency, 50), percentile(latency, 95), percentile(latency, 99)
			r.Mean = mean(latency)
			r.UDPBytes, r.TCPBytes = percentile(udp, 50), percentile(tcp, 50)
			r.Packets, r.WireBytes, r.Critical = percentile(packets, 50), percentile(wire, 50), percentile(critical, 50)
			r.ModelK = 1
			if r.Fallbacks*2 > r.N {
				r.ModelK = 3
			}
			rows = append(rows, r)
		}
	}
	// eq. (loss) needs the loss-free packet count of the same path.
	baseline := map[string]float64{}
	key := func(r row) string { return fmt.Sprintf("%s|%s|%g", r.Config, r.QType, r.DelayMS) }
	for _, r := range rows {
		if r.LossPct == 0 {
			baseline[key(r)] = r.Critical
		}
	}
	for i := range rows {
		if n, ok := baseline[key(rows[i])]; ok {
			rows[i].BaselineCritical = n
		}
	}
	slices.SortStableFunc(rows, func(a, b row) int {
		return cmp.Or(cmp.Compare(a.Config, b.Config), cmp.Compare(a.QType, b.QType),
			cmp.Compare(a.DelayMS, b.DelayMS), cmp.Compare(a.LossPct, b.LossPct))
	})
	return rows
}

// percentile uses the nearest-rank method; NaN for no data.
func percentile(values []float64, p float64) float64 {
	if len(values) == 0 {
		return math.NaN()
	}
	sorted := slices.Clone(values)
	slices.Sort(sorted)
	rank := int(math.Ceil(p / 100 * float64(len(sorted))))
	return sorted[min(max(rank, 1), len(sorted))-1]
}

func mean(values []float64) float64 {
	if len(values) == 0 {
		return math.NaN()
	}
	sum := 0.0
	for _, v := range values {
		sum += v
	}
	return sum / float64(len(values))
}

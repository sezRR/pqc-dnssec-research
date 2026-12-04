// Command netsummary turns a scripts/run_matrix.sh run into tables. For every
// cell it reads the bench CSV and metadata, the packet capture, the CoreDNS
// CPU and memory samples, and the netem counters; it writes per-query packet
// statistics next to each cell, and summary.csv and summary.md for the run.
package main

import (
	"flag"
	"fmt"
	"log"
	"path/filepath"
)

func main() {
	dir := flag.String("dir", "", "run directory with one sub-directory per cell")
	port := flag.Uint("server-port", 1053, "DNS server port in the captures")
	flag.Parse()
	log.SetFlags(0)
	if *dir == "" || *port == 0 || *port > 65535 {
		log.Fatal("usage: netsummary -dir <run directory> [-server-port 1053]")
	}
	dirs, err := cellDirs(*dir)
	if err != nil {
		log.Fatal(err)
	}
	if len(dirs) == 0 {
		log.Fatalf("no cells with queries.csv in %s", *dir)
	}
	var cells []*cell
	for _, d := range dirs {
		c, err := loadCell(d, uint16(*port))
		if err != nil {
			log.Fatal(err)
		}
		if c.captured {
			if err := writeQueryPackets(filepath.Join(d, "query_packets.csv"), c.queries); err != nil {
				log.Fatal(err)
			}
		}
		cells = append(cells, c)
	}
	rows := summarize(cells)
	if err := writeSummaryCSV(filepath.Join(*dir, "summary.csv"), rows); err != nil {
		log.Fatal(err)
	}
	runID := filepath.Base(filepath.Clean(*dir))
	if err := writeSummaryMarkdown(filepath.Join(*dir, "summary.md"), runID, cells, rows); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%d cells, %d rows -> %s\n", len(cells), len(rows), filepath.Join(*dir, "summary.md"))
}

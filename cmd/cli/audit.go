package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/sebastian-mora/aegis/client"
	"github.com/sebastian-mora/aegis/internal/audit"
)

func auditCmd(args []string) {
	fs := flag.NewFlagSet("aegis audit", flag.ExitOnError)
	addCommonFlags(fs)
	days := fs.Int("days", 30, "Number of days of audit events to show")
	jsonOut := fs.Bool("json", false, "Output audit events in JSON format")
	fs.Parse(args)
	if fs.NArg() > 0 {
		fatalf("unexpected argument: %s", fs.Arg(0))
	}
	if *days <= 0 {
		fatalf("days must be greater than 0")
	}

	if err := runAudit(mustLoadConfig(), *days, jsonOut); err != nil {
		fatalf("%v", err)
	}
}

// runAudit prints the certificates signed in the last given number of days, newest first.
func runAudit(cfg ClientConfig, days int, jsonOut *bool) error {
	token, err := authenticate(cfg)
	if err != nil {
		return err
	}

	events, err := client.NewAegisClient(cfg.AegisEndpoint, token.AccessToken).ReadAuditEvents(days)
	if err != nil {
		return fmt.Errorf("failed to read audit events: %w", err)
	}

	if len(events) == 0 {
		fmt.Printf("No audit events in the last %d day(s).\n", days)
		return nil
	}

	slices.SortStableFunc(events, func(a, b audit.KeySignEvent) int {
		return b.SignedAt.Compare(a.SignedAt)
	})

	if *jsonOut {
		return writeAuditJSON(os.Stdout, events)
	}
	return writeAuditTable(os.Stdout, events)
}

func writeAuditTable(out io.Writer, events []audit.KeySignEvent) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "SIGNED AT\tEXPIRES AT\tSUBJECT\tPRINCIPALS\tSOURCE IP\tKEY ID")
	for _, e := range events {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
			formatAuditTime(e.SignedAt),
			formatAuditTime(e.ExpiresAt),
			e.Sub,
			strings.Join(e.Principals, ","),
			e.SourceIp,
			e.CertificateKeyId,
		)
	}
	return w.Flush()
}

func writeAuditJSON(out io.Writer, events []audit.KeySignEvent) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(events)
}

func formatAuditTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04:05 MST")
}

package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	tlsscanner "github.com/xquantumtrust/core/apps/tls-scanner"
	"github.com/xquantumtrust/core/packages/protocol"
)

type observer interface {
	Scan(context.Context, string) (protocol.Report, error)
}
type factory func(tlsscanner.Options) (observer, error)

func scan(args []string, stdout, stderr io.Writer, newScanner factory) int {
	flags := flag.NewFlagSet("qt scan", flag.ContinueOnError)
	flags.SetOutput(stderr)
	format := flags.String("format", "text", "text or json")
	public := flags.Bool("public", false, "require a globally routable address and TCP 443")
	port := flags.Int("port", 443, "TLS port")
	root := flags.String("ca-file", "", "explicit managed root PEM file")
	timeout := flags.Duration("timeout", 5*time.Second, "total observation timeout")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 1 || (*format != "text" && *format != "json") {
		fmt.Fprintln(stderr, "usage: qt scan [--format text|json] [--public] DOMAIN")
		return 2
	}
	domain, err := tlsscanner.Domain(flags.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	opts := tlsscanner.Options{Port: *port, Timeout: *timeout, PublicOnly: *public}
	if *root != "" {
		data, err := os.ReadFile(*root)
		if err != nil {
			fmt.Fprintln(stderr, "cannot read the specified CA file")
			return 2
		}
		opts.Roots = x509.NewCertPool()
		if !opts.Roots.AppendCertsFromPEM(data) {
			fmt.Fprintln(stderr, "CA file contains no certificates")
			return 2
		}
	}
	s, err := newScanner(opts)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	r, err := s.Scan(context.Background(), domain)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if *format == "json" {
		err = json.NewEncoder(stdout).Encode(r)
	} else {
		score := "unknown"
		if r.Score != nil {
			score = fmt.Sprintf("%d/100", *r.Score)
		}
		_, err = fmt.Fprintf(stdout, "%s  %s\nProtocol: %s\nKey exchange: %s\nObserved score: %s\n", r.Domain, r.Status, r.Protocol, r.KeyExchange, score)
		for _, f := range r.Findings {
			fmt.Fprintf(stdout, "%s  %s  %s\n", f.Field, f.Value, f.Classification)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "output could not be written")
		return 1
	}
	if r.Status != "ok" {
		fmt.Fprintf(stderr, "TLS observation failed: %s\n", r.Status)
		return 1
	}
	return 0
}

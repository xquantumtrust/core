package main

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	ca "github.com/xquantumtrust/core/packages/ca-core"
	"io"
	"os"
	"time"
)

func verifyChain(args []string, w io.Writer) error {
	f := flag.NewFlagSet("verify-chain", flag.ContinueOnError)
	r := f.String("root", "", "root certificate PEM")
	i := f.String("issuer", "", "intermediate certificate PEM")
	l := f.String("leaf", "", "service certificate PEM")
	n := f.String("name", "", "authorized DNS name")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected argument")
	}
	load := func(path string) (*x509.Certificate, error) {
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		b, err := io.ReadAll(io.LimitReader(file, 128<<10))
		if err != nil {
			return nil, err
		}
		cert, rest := pem.Decode(b)
		if cert == nil || cert.Type != "CERTIFICATE" || len(rest) != 0 {
			return nil, errors.New("expected one certificate")
		}
		return x509.ParseCertificate(cert.Bytes)
	}
	root, err := load(*r)
	if err != nil {
		return err
	}
	issuer, err := load(*i)
	if err != nil {
		return err
	}
	leaf, err := load(*l)
	if err != nil {
		return err
	}
	evidence, err := ca.VerifyManaged(root, issuer, leaf, *n, time.Now())
	if err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(evidence)
}

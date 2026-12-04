package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"os"
	"time"

	ca "github.com/xquantumtrust/core/packages/ca-core"
)

func readPublicFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 256<<10+1))
	if err != nil || len(b) > 256<<10 {
		return nil, errors.New("cannot read bounded public verification file")
	}
	return b, nil
}
func certificates(path string, limit int) ([]*x509.Certificate, error) {
	b, err := readPublicFile(path)
	if err != nil {
		return nil, err
	}
	var result []*x509.Certificate
	for b = bytes.TrimSpace(b); len(b) > 0; b = bytes.TrimSpace(b) {
		if !bytes.HasPrefix(b, []byte("-----BEGIN CERTIFICATE-----")) || len(result) >= limit {
			return nil, errors.New("invalid certificate bundle")
		}
		p, rest := pem.Decode(b)
		if p == nil || p.Type != "CERTIFICATE" {
			return nil, errors.New("invalid certificate PEM")
		}
		cert, err := x509.ParseCertificate(p.Bytes)
		if err != nil {
			return nil, err
		}
		result = append(result, cert)
		b = rest
	}
	if len(result) == 0 {
		return nil, errors.New("empty certificate bundle")
	}
	return result, nil
}
func verifyChain(args []string, w io.Writer) error {
	f := flag.NewFlagSet("verify-chain", flag.ContinueOnError)
	r := f.String("root", "", "root certificate PEM")
	i := f.String("issuer", "", "one intermediate or an overlap bundle of two intermediate certificates")
	l := f.String("leaf", "", "service certificate PEM")
	n := f.String("name", "", "authorized DNS name")
	crl := f.String("crl", "", "issuer's full DER revocation list")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected argument")
	}
	root, err := certificates(*r, 1)
	if err != nil {
		return err
	}
	issuers, err := certificates(*i, 2)
	if err != nil {
		return err
	}
	leaf, err := certificates(*l, 1)
	if err != nil {
		return err
	}
	now := time.Now()
	evidence, issuer, err := ca.VerifyTransition(root[0], issuers, leaf[0], *n, now)
	if err != nil {
		return err
	}
	if *crl != "" {
		data, err := readPublicFile(*crl)
		if err != nil {
			return err
		}
		if err = ca.CheckRevocation(issuer, leaf[0], data, now); err != nil {
			return err
		}
	}
	return json.NewEncoder(w).Encode(struct {
		ca.Evidence
		IssuerFingerprint string `json:"issuerFingerprint"`
	}{evidence, ca.IssuerFingerprint(issuer)})
}

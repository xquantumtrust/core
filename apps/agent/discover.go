package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"github.com/xquantumtrust/core/integrations"
	discovery "github.com/xquantumtrust/core/packages/crypto-discovery"
	"io"
	"os"
	"time"
)

func discover(args []string, w io.Writer) error {
	flags := flag.NewFlagSet("discover", flag.ContinueOnError)
	path := flags.String("config", "", "local JSON source configuration")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *path == "" || flags.NArg() != 0 {
		return errors.New("supply a source configuration")
	}
	report, err := sampleSources(context.Background(), *path, time.Now())
	if err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(report)
}
func sampleSources(ctx context.Context, path string, now time.Time) (discovery.Inventory, error) {
	var empty discovery.Inventory
	f, err := os.Open(path)
	if err != nil {
		return empty, errors.New("cannot read source configuration")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return empty, errors.New("invalid source configuration")
	}
	dec := json.NewDecoder(io.LimitReader(f, 1<<20))
	dec.DisallowUnknownFields()
	var cfg struct {
		Sources  []discovery.Source     `json:"sources"`
		Adapters []integrations.Adapter `json:"adapters,omitempty"`
	}
	if err := dec.Decode(&cfg); err != nil {
		return empty, errors.New("invalid source configuration")
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return empty, errors.New("trailing source configuration")
	}
	extra, problems, err := integrations.Sources(cfg.Adapters)
	if err != nil {
		return empty, err
	}
	report, err := discovery.Discover(ctx, append(cfg.Sources, extra...), now)
	if err != nil {
		return empty, err
	}
	report.Errors = append(report.Errors, problems...)
	return report, nil
}

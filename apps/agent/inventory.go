package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	discovery "github.com/xquantumtrust/core/packages/crypto-discovery"
	"github.com/xquantumtrust/core/packages/sdk"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func reportInventory(args []string) error {
	f := flag.NewFlagSet("report-inventory", flag.ContinueOnError)
	server := f.String("server", "", "registered HTTPS origin")
	state := f.String("state", "", "private enrolled agent state")
	trust := f.String("server-ca", "", "server trust bundle")
	identity := f.String("identity-ca", "", "agent issuer trust")
	config := f.String("config", "", "configured discovery sources")
	capacity := f.Int("capacity", 8, "maximum queued snapshots (1-32)")
	once := f.Bool("once", false, "perform one sampling cycle")
	period := f.Duration("interval", 5*time.Minute, "sampling period")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *config == "" || *capacity < 1 || *capacity > 32 || *period <= 0 {
		return errors.New("invalid inventory sampling configuration")
	}
	serverRoots, err := roots(*trust)
	if err != nil {
		return err
	}
	identityRoots, err := roots(*identity)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	client, err := sdk.OpenAgent(ctx, sdk.AgentConfig{Server: *server, StateDir: *state, ServerRoots: serverRoots, IdentityRoots: identityRoots}, nil)
	if err != nil {
		return err
	}
	defer client.Close()
	collect := func(ctx context.Context, now time.Time) (discovery.Inventory, error) {
		return sampleSources(ctx, *config, now)
	}
	for {
		bounded, end := context.WithTimeout(ctx, 30*time.Second)
		cycle, err := client.SyncInventory(bounded, *capacity, collect)
		end()
		if err != nil {
			return err
		}
		if err = json.NewEncoder(os.Stdout).Encode(cycle); err != nil {
			return err
		}
		if *once {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(*period):
		}
	}
}

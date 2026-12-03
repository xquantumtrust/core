package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"github.com/xquantumtrust/core/packages/protocol"
	"github.com/xquantumtrust/core/packages/sdk"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func roots(path string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(raw) {
		return nil, errors.New("invalid trust bundle")
	}
	return p, nil
}
func runAgent(args []string) error {
	f := flag.NewFlagSet("run", flag.ContinueOnError)
	server := f.String("server", "", "trusted HTTPS origin")
	state := f.String("state", "", "private state directory")
	ca := f.String("server-ca", "", "server trust bundle")
	agentCA := f.String("identity-ca", "", "agent issuer trust bundle")
	token := f.String("token-file", "", "one-time token file")
	once := f.Bool("once", false, "send one heartbeat")
	period := f.Duration("interval", time.Minute, "heartbeat interval")
	if err := f.Parse(args); err != nil {
		return err
	}
	sr, err := roots(*ca)
	if err != nil {
		return err
	}
	ir, err := roots(*agentCA)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	c, err := sdk.OpenAgent(ctx, sdk.AgentConfig{Server: *server, StateDir: *state, ServerRoots: sr, IdentityRoots: ir}, func() (string, error) { v, err := os.ReadFile(*token); return string(v), err })
	if err != nil {
		return err
	}
	defer c.Close()
	if *once {
		if err := c.Heartbeat(ctx, protocol.NewRequestID(), "agent-v1"); err != nil {
			return err
		}
		fmt.Println("online", c.ID())
		return nil
	}
	return c.Run(ctx, "agent-v1", *period)
}
